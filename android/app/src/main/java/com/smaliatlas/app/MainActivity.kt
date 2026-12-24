package com.smaliatlas.app
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.media.AudioAttributes
import android.media.SoundPool
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.provider.Settings
import android.util.Log
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.webkit.WebViewAssetLoader
import org.json.JSONObject
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
class MainActivity : Activity() {
private var webView: WebView? = null
private var filePathCallback: ValueCallback<Array<Uri>>? = null
@Volatile
private var pendingExport: String? = null
private val fileReader by lazy { ChunkedFileReader(contentResolver) }
private val deviceAi by lazy { LocalAiEngine(applicationContext) }
private val updateManager by lazy { UpdateManager(this) }
private val iconSwitcher by lazy { IconSwitcher(this) }
private var touchSoundPool: SoundPool? = null
private var touchSoundId = 0
@Volatile
private var touchSoundReady = false
companion object {
private const val TAG = "SmaliAtlas"
private const val REQ_PICK_FILE = 1001
private const val REQ_EXPORT_TEXT = 1003
private const val REQ_PICK_GGUF = 1004
private const val MAX_EXPORT_CHARS = 8 * 1024 * 1024
private const val MAX_ANNOTATIONS_BYTES = 1024 * 1024
private const val MAX_SETTINGS_BYTES = 16 * 1024
private const val BG = "#000000"
private const val FG = "#f2f2f2"
private const val START_URL = "https://appassets.androidplatform.net/assets/www/index.html"
private const val WEBVIEW_ATTEMPTS = 4
private const val WEBVIEW_RETRY_DELAY_MS = 150L
private val ALLOWED_GITHUB_PATH = Regex("^/ashdjah/smaliatlas(/releases/tag/[0-9A-Za-z][0-9A-Za-z._-]{0,79})?$")
private val ALLOWED_VIRUSTOTAL_PATH = Regex("^/gui/(home/upload|file/[0-9a-f]{64})$")
}
@SuppressLint("SetJavaScriptEnabled")
override fun onCreate(savedInstanceState: Bundle?) {
super.onCreate(savedInstanceState)
window.statusBarColor = Color.TRANSPARENT
window.navigationBarColor = Color.parseColor(BG)
val root = android.widget.FrameLayout(this).apply {
setBackgroundColor(Color.parseColor(BG))
layoutParams = ViewGroup.LayoutParams(
ViewGroup.LayoutParams.MATCH_PARENT,
ViewGroup.LayoutParams.MATCH_PARENT
)
}
// On Android 15+ (targetSdk 35) edge-to-edge is enforced; keep content
// clear of system bars, the keyboard and display cutouts on every side.
root.setOnApplyWindowInsetsListener { v, insets -> applyContentInsets(v, insets) }
val assetLoader = WebViewAssetLoader.Builder()
.setDomain("appassets.androidplatform.net")
.addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
.build()
val created = createWebViewWithRetry()
if (created != null) {
configureWebView(created, assetLoader)
webView = created
root.addView(
created,
android.widget.FrameLayout.LayoutParams(
ViewGroup.LayoutParams.MATCH_PARENT,
ViewGroup.LayoutParams.MATCH_PARENT
)
)
} else {
root.addView(buildFallbackView())
}
setContentView(root)
hideStatusBar()
initTouchSound()
created?.loadUrl(START_URL)
}
private fun applyContentInsets(view: View, insets: WindowInsets): WindowInsets {
if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
val cutout = insets.getInsets(WindowInsets.Type.displayCutout())
view.setPadding(
maxOf(bars.left, cutout.left),
maxOf(bars.top, cutout.top),
maxOf(bars.right, cutout.right),
maxOf(bars.bottom, cutout.bottom)
)
} else {
var cutLeft = 0
var cutTop = 0
var cutRight = 0
var cutBottom = 0
if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
insets.displayCutout?.let {
cutLeft = it.safeInsetLeft
cutTop = it.safeInsetTop
cutRight = it.safeInsetRight
cutBottom = it.safeInsetBottom
}
}
@Suppress("DEPRECATION")
view.setPadding(
maxOf(insets.systemWindowInsetLeft, cutLeft),
maxOf(insets.systemWindowInsetTop, cutTop),
maxOf(insets.systemWindowInsetRight, cutRight),
maxOf(insets.systemWindowInsetBottom, cutBottom)
)
}
return insets
}

private fun createWebViewWithRetry(): WebView? {
var lastError: Throwable? = null
for (attempt in 1..WEBVIEW_ATTEMPTS) {
try {
return WebView(this)
} catch (t: Throwable) {
lastError = t
Log.e(TAG, "WebView creation failed (attempt $attempt/$WEBVIEW_ATTEMPTS)", t)
if (attempt < WEBVIEW_ATTEMPTS) {
try {
Thread.sleep(WEBVIEW_RETRY_DELAY_MS)
} catch (_: InterruptedException) {
Thread.currentThread().interrupt()
break
}
}
}
}
Log.e(TAG, "Giving up on WebView creation", lastError)
return null
}
@SuppressLint("SetJavaScriptEnabled")
private fun configureWebView(view: WebView, assetLoader: WebViewAssetLoader) {
view.setBackgroundColor(Color.parseColor(BG))
view.settings.apply {
javaScriptEnabled = true
domStorageEnabled = false
databaseEnabled = false
useWideViewPort = true
loadWithOverviewMode = false
setSupportZoom(false)
builtInZoomControls = false
displayZoomControls = false
allowFileAccess = false
allowContentAccess = false
textZoom = 100
// Local AI servers may be plain HTTP on localhost/private networks; JS validates the URL first.
mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
}
view.addJavascriptInterface(Bridge(), "AndroidBridge")
view.webViewClient = object : WebViewClient() {
override fun shouldInterceptRequest(
webView: WebView,
request: WebResourceRequest
): WebResourceResponse? = assetLoader.shouldInterceptRequest(request.url)
override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
val url = request.url
return url.scheme != "https" || url.host != "appassets.androidplatform.net"
}
}
view.webChromeClient = object : WebChromeClient() {
override fun onShowFileChooser(
webView: WebView,
callback: ValueCallback<Array<Uri>>,
params: FileChooserParams
): Boolean {
filePathCallback?.onReceiveValue(null)
filePathCallback = callback
val multiple = params.mode == FileChooserParams.MODE_OPEN_MULTIPLE
if (startPicker(multiple)) return true
filePathCallback = null
callback.onReceiveValue(null)
return false
}
}
}
private fun buildFallbackView(): View {
val box = LinearLayout(this).apply {
orientation = LinearLayout.VERTICAL
gravity = Gravity.CENTER
setPadding(48, 48, 48, 48)
layoutParams = android.widget.FrameLayout.LayoutParams(
ViewGroup.LayoutParams.MATCH_PARENT,
ViewGroup.LayoutParams.MATCH_PARENT
)
}
val message = TextView(this).apply {
text = "SmaliAtlas başlatılamadı.\nWebView could not start. Tap below to retry."
textSize = 16f
setTextColor(Color.parseColor(FG))
gravity = Gravity.CENTER
}
val retry = Button(this).apply {
text = "Yeniden dene / Retry"
setOnClickListener { recreate() }
}
val buttonParams = LinearLayout.LayoutParams(
ViewGroup.LayoutParams.WRAP_CONTENT,
ViewGroup.LayoutParams.WRAP_CONTENT
).apply { topMargin = 32 }
box.addView(message)
box.addView(retry, buttonParams)
return box
}
private fun hideStatusBar() {
try {
if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
window.setDecorFitsSystemWindows(false)
window.insetsController?.let {
it.hide(WindowInsets.Type.statusBars())
it.systemBarsBehavior = WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
}
} else {
@Suppress("DEPRECATION")
window.decorView.systemUiVisibility = (
View.SYSTEM_UI_FLAG_FULLSCREEN or
View.SYSTEM_UI_FLAG_LAYOUT_STABLE or
View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
)
}
} catch (t: Throwable) {
Log.w(TAG, "Could not hide the status bar", t)
}
}
override fun onResume() {
super.onResume()
hideStatusBar()
}
override fun onWindowFocusChanged(hasFocus: Boolean) {
super.onWindowFocusChanged(hasFocus)
if (hasFocus) hideStatusBar()
}
inner class Bridge {
@JavascriptInterface
fun platform(): String = "android"
@JavascriptInterface
fun openFile() {
runOnUiThread {
filePathCallback?.onReceiveValue(null)
filePathCallback = null
startPicker()
}
}
@JavascriptInterface
fun readChunk(offset: Long, length: Int): String = fileReader.readChunk(offset, length)
@JavascriptInterface
fun closeFile() {
fileReader.close()
}
@JavascriptInterface
fun pickDeviceModel(): Boolean = startGgufPicker()
@JavascriptInterface
fun loadDeviceModel(uri: String): Boolean = deviceAi.load(uri)
@JavascriptInterface
fun getDeviceModelState(): String = deviceAi.stateJson()
@JavascriptInterface
fun startDeviceChat(messagesJson: String, maxTokens: Int, temperature: Double, topP: Double): String =
deviceAi.start(messagesJson, maxTokens, temperature, topP)
@JavascriptInterface
fun pollDeviceChat(id: String): String = deviceAi.poll(id)
@JavascriptInterface
fun cancelDeviceChat(id: String): Boolean = deviceAi.cancel(id)
@JavascriptInterface
fun unloadDeviceModel(): Boolean = deviceAi.unload()
@JavascriptInterface
fun deleteDeviceModelCopy(): Boolean = deviceAi.deleteCopy()
@JavascriptInterface
fun openExternal(url: String) {
if (!isAllowedExternalUrl(url)) {
Log.w(TAG, "Blocked external URL")
return
}
val uri = Uri.parse(url)
runOnUiThread {
try {
startActivity(Intent(Intent.ACTION_VIEW, uri))
} catch (e: Exception) {
Log.e(TAG, "Could not open the browser", e)
}
}
}
@JavascriptInterface
fun startUpdateDownload(url: String, sha256: String, size: Int): String =
updateManager.start(url, sha256, size)
@JavascriptInterface
fun getUpdateState(): String = updateManager.stateJson()
@JavascriptInterface
fun installUpdate(): String = updateManager.install()
@JavascriptInterface
fun uninstallAndInstall(): String = updateManager.uninstallAndInstall()
@JavascriptInterface
fun getIconStyle(): String = iconSwitcher.current()
@JavascriptInterface
fun setIconStyle(style: String): Boolean = iconSwitcher.apply(style)
@JavascriptInterface
fun exportText(fileName: String, text: String): Boolean = startTextExport(fileName, text)
@JavascriptInterface
fun loadAnnotations(): String = readAnnotations()
@JavascriptInterface
fun saveAnnotations(json: String): Boolean = writeAnnotations(json)
@JavascriptInterface
fun loadSettings(): String = readSettings()
@JavascriptInterface
fun saveSettings(json: String): Boolean = writeSettings(json)
@JavascriptInterface
fun touchFeedback(sound: Boolean, haptic: Boolean) {
if (haptic && systemSwitch(Settings.System.HAPTIC_FEEDBACK_ENABLED)) {
val view = webView
if (view != null) runOnUiThread { view.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY) }
}
if (sound && systemSwitch(Settings.System.SOUND_EFFECTS_ENABLED) && touchSoundReady) {
try {
touchSoundPool?.play(touchSoundId, 0.45f, 0.45f, 1, 0, 1f)
} catch (t: Throwable) {
Log.w(TAG, "Could not play the touch sound", t)
}
}
}
}
private fun systemSwitch(name: String): Boolean = try {
Settings.System.getInt(contentResolver, name, 1) == 1
} catch (e: Exception) {
Log.w(TAG, "Could not read the system sound setting", e)
true
}
private fun initTouchSound() {
try {
val pool = SoundPool.Builder()
.setMaxStreams(2)
.setAudioAttributes(
AudioAttributes.Builder()
.setUsage(AudioAttributes.USAGE_ASSISTANCE_SONIFICATION)
.setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
.build()
)
.build()
pool.setOnLoadCompleteListener { _, _, status -> touchSoundReady = status == 0 }
touchSoundPool = pool
touchSoundId = pool.load(this, R.raw.touch_drop, 1)
} catch (t: Throwable) {
Log.w(TAG, "Could not load the touch sound", t)
}
}
private fun isAllowedExternalUrl(url: String): Boolean {
val uri = Uri.parse(url)
if (uri.scheme != "https") return false
if (uri.userInfo != null || uri.port != -1 || uri.query != null || uri.fragment != null) return false
val path = uri.path ?: return false
return when (uri.host) {
"github.com" -> ALLOWED_GITHUB_PATH.matches(path)
"www.virustotal.com" -> ALLOWED_VIRUSTOTAL_PATH.matches(path)
else -> false
}
}
private fun startTextExport(fileName: String, text: String): Boolean {
if (text.isEmpty() || text.length > MAX_EXPORT_CHARS) return false
var safeName = fileName.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80).ifEmpty { "export" }
if (listOf(".txt", ".md", ".json", ".html").none { safeName.lowercase().endsWith(it) }) {
safeName = "$safeName.txt"
}
val lowerName = safeName.lowercase()
val mime = when {
lowerName.endsWith(".md") -> "text/markdown"
lowerName.endsWith(".json") -> "application/json"
lowerName.endsWith(".html") -> "text/html"
else -> "text/plain"
}
pendingExport = text
val launched = AtomicReference(false)
val done = CountDownLatch(1)
runOnUiThread {
try {
val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
addCategory(Intent.CATEGORY_OPENABLE)
type = mime
putExtra(Intent.EXTRA_TITLE, safeName)
}
@Suppress("DEPRECATION")
startActivityForResult(intent, REQ_EXPORT_TEXT)
launched.set(true)
} catch (e: Exception) {
Log.e(TAG, "Could not open the export dialog", e)
} finally {
done.countDown()
}
}
try {
done.await(2, TimeUnit.SECONDS)
} catch (_: InterruptedException) {
Thread.currentThread().interrupt()
}
if (!launched.get()) pendingExport = null
return launched.get()
}
private fun finishTextExport(resultCode: Int, uri: Uri?) {
val text = pendingExport
pendingExport = null
if (resultCode != RESULT_OK || uri == null || text == null) return
Thread {
try {
val out = contentResolver.openOutputStream(uri)
if (out == null) {
Log.w(TAG, "Could not open the export destination")
} else {
out.use { stream -> stream.write(text.toByteArray(Charsets.UTF_8)) }
}
} catch (e: Exception) {
Log.e(TAG, "Could not write the exported text", e)
}
}.start()
}
private fun settingsFile(): File = File(filesDir, "settings.json")
private fun readSettings(): String {
return try {
val file = settingsFile()
if (file.isFile && file.length() <= MAX_SETTINGS_BYTES) file.readText(Charsets.UTF_8) else ""
} catch (e: Exception) {
Log.e(TAG, "Could not read settings", e)
""
}
}
private fun writeSettings(json: String): Boolean {
return try {
if (json.toByteArray(Charsets.UTF_8).size > MAX_SETTINGS_BYTES) {
false
} else {
val target = settingsFile()
val tmp = File(filesDir, "settings.json.tmp")
val backup = File(filesDir, "settings.json.bak")
tmp.writeText(json, Charsets.UTF_8)
if (tmp.renameTo(target)) {
true
} else {
if (target.exists() && !target.renameTo(backup)) {
tmp.delete()
false
} else {
val swapped = tmp.renameTo(target)
if (swapped) backup.delete() else if (backup.exists()) backup.renameTo(target)
swapped
}
}
}
} catch (e: Exception) {
Log.e(TAG, "Could not save settings", e)
false
}
}
private fun annotationsFile(): File = File(filesDir, "annotations.json")
private fun readAnnotations(): String {
return try {
val file = annotationsFile()
if (file.isFile && file.length() <= MAX_ANNOTATIONS_BYTES) file.readText(Charsets.UTF_8) else ""
} catch (e: Exception) {
Log.e(TAG, "Could not read annotations", e)
""
}
}
private fun writeAnnotations(json: String): Boolean {
return try {
if (json.toByteArray(Charsets.UTF_8).size > MAX_ANNOTATIONS_BYTES) {
false
} else {
val target = annotationsFile()
val tmp = File(filesDir, "annotations.json.tmp")
val backup = File(filesDir, "annotations.json.bak")
tmp.writeText(json, Charsets.UTF_8)
if (tmp.renameTo(target)) {
true
} else {
// Some file systems cannot rename over an existing file; keep the old file as a
// backup until the swap succeeds, and restore it if the second rename fails.
if (target.exists() && !target.renameTo(backup)) {
tmp.delete()
false
} else {
val swapped = tmp.renameTo(target)
if (swapped) backup.delete() else if (backup.exists()) backup.renameTo(target)
swapped
}
}
}
} catch (e: Exception) {
Log.e(TAG, "Could not save annotations", e)
false
}
}
private fun startGgufPicker(): Boolean {
return try {
val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
addCategory(Intent.CATEGORY_OPENABLE)
type = "*/*"
addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
}
@Suppress("DEPRECATION")
startActivityForResult(intent, REQ_PICK_GGUF)
true
} catch (e: Exception) {
Log.e(TAG, "Could not open the GGUF picker", e)
false
}
}
private fun handleGgufResult(resultCode: Int, uri: Uri?) {
if (resultCode != RESULT_OK || uri == null) return
Thread {
try {
var name = ""
var size = -1L
contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
if (cursor.moveToFirst()) {
val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
if (nameIndex >= 0 && !cursor.isNull(nameIndex)) name = cursor.getString(nameIndex) ?: ""
if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) size = cursor.getLong(sizeIndex)
}
}
if (name.isEmpty()) name = uri.lastPathSegment?.substringAfterLast('/') ?: "model.gguf"
if (!name.lowercase().endsWith(".gguf") || size == 0L) {
postGgufPickError("not_gguf")
return@Thread
}
try {
contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
} catch (e: SecurityException) {
Log.w(TAG, "GGUF URI permission is not persistable", e)
}
if (size < 0) {
try {
contentResolver.openFileDescriptor(uri, "r")?.use { pfd -> size = pfd.statSize }
} catch (e: Exception) {
Log.w(TAG, "Could not stat the picked GGUF file", e)
}
}
val safeName = name.take(200)
val js = "window.SmaliAtlas && window.SmaliAtlas.onGgufPicked && " +
"window.SmaliAtlas.onGgufPicked(" + JSONObject.quote(uri.toString()) + "," + JSONObject.quote(safeName) + "," + maxOf(0L, size) + ")"
runOnUiThread { webView?.evaluateJavascript(js, null) }
} catch (e: Exception) {
Log.e(TAG, "Could not read the picked GGUF file", e)
postGgufPickError("pick_failed")
}
}.start()
}
private fun postGgufPickError(code: String) {
val js = "window.SmaliAtlas && window.SmaliAtlas.onGgufPickError && window.SmaliAtlas.onGgufPickError(" + JSONObject.quote(code) + ")"
runOnUiThread { webView?.evaluateJavascript(js, null) }
}
private fun startPicker(multiple: Boolean = false): Boolean {
return try {
val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
addCategory(Intent.CATEGORY_OPENABLE)
type = "*/*"
if (multiple) putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
}
@Suppress("DEPRECATION")
startActivityForResult(intent, REQ_PICK_FILE)
true
} catch (e: Exception) {
Log.e(TAG, "Could not open the file picker", e)
false
}
}
@Deprecated("Deprecated in Java")
override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
super.onActivityResult(requestCode, resultCode, data)
if (requestCode == REQ_EXPORT_TEXT) {
finishTextExport(resultCode, data?.data)
return
}
if (requestCode == UpdateManager.REQ_SAVE_APK) {
updateManager.onSaveApkResult(resultCode == RESULT_OK, data?.data)
return
}
if (requestCode == REQ_PICK_GGUF) {
handleGgufResult(resultCode, data?.data)
return
}
if (requestCode != REQ_PICK_FILE) return
val callback = filePathCallback
filePathCallback = null
if (callback != null) {
// <input type="file"> path: return every selected URI when multi-select is enabled.
val uris = ArrayList<Uri>()
val clip = data?.clipData
if (resultCode == RESULT_OK && clip != null) {
for (i in 0 until clip.itemCount) clip.getItemAt(i)?.uri?.let { uris.add(it) }
}
val single = if (resultCode == RESULT_OK) data?.data else null
if (single != null && uris.isEmpty()) uris.add(single)
callback.onReceiveValue(if (uris.isEmpty()) null else uris.toTypedArray())
return
}
val uri = if (resultCode == RESULT_OK) data?.data else null
if (uri != null) deliverFile(uri)
}
private fun deliverFile(uri: Uri) {
Thread {
try {
val opened = fileReader.open(uri)
val js = "window.SmaliAtlas && window.SmaliAtlas.onFilePicked && " +
"window.SmaliAtlas.onFilePicked(" + JSONObject.quote(opened.name) + "," + opened.size + ")"
runOnUiThread {
webView?.evaluateJavascript(js, null)
?: Log.w(TAG, "No WebView to deliver the picked file")
}
} catch (e: Exception) {
Log.e(TAG, "Could not open the picked file", e)
postError(e.message ?: "Could not read the file")
}
}.start()
}
private fun postError(message: String) {
val msg = JSONObject.quote(message)
runOnUiThread {
webView?.evaluateJavascript(
"window.SmaliAtlas && window.SmaliAtlas.onError && window.SmaliAtlas.onError($msg)",
null
)
}
}
@Deprecated("Deprecated in Java")
override fun onBackPressed() {
val view = webView
if (view != null && view.canGoBack()) {
view.goBack()
} else {
@Suppress("DEPRECATION")
super.onBackPressed()
}
}
override fun onDestroy() {
fileReader.close()
runCatching { deviceAi.close() }
touchSoundPool?.release()
touchSoundPool = null
touchSoundReady = false
webView?.let {
it.removeJavascriptInterface("AndroidBridge")
it.destroy()
}
webView = null
super.onDestroy()
}
}
