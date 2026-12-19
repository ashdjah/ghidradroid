package com.ghidradroid.app
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.util.Base64
import android.util.Log
import android.view.Gravity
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
class MainActivity : Activity() {
private var webView: WebView? = null
private var filePathCallback: ValueCallback<Array<Uri>>? = null
companion object {
private const val TAG = "GhidraDroid"
private const val REQ_PICK_FILE = 1001
private const val BG = "#0b0e12"
private const val FG = "#e6edf3"
private const val START_URL = "https://appassets.androidplatform.net/assets/www/index.html"
private const val WEBVIEW_ATTEMPTS = 4
private const val WEBVIEW_RETRY_DELAY_MS = 150L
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
if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
// On Android 15+ (targetSdk 35) edge-to-edge is enforced; keep content
// clear of the navigation bar and the keyboard.
root.setOnApplyWindowInsetsListener { v, insets ->
val bars = insets.getInsets(
WindowInsets.Type.systemBars() or WindowInsets.Type.ime()
)
v.setPadding(bars.left, 0, bars.right, bars.bottom)
insets
}
}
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
created?.loadUrl(START_URL)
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
if (startPicker()) return true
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
text = "GhidraDroid başlatılamadı.\nWebView could not start. Tap below to retry."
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
}
private fun startPicker(): Boolean {
return try {
val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
addCategory(Intent.CATEGORY_OPENABLE)
type = "*/*"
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
if (requestCode != REQ_PICK_FILE) return
val uri = if (resultCode == RESULT_OK) data?.data else null
val callback = filePathCallback
filePathCallback = null
if (uri == null) {
callback?.onReceiveValue(null)
return
}
if (callback != null) {
// <input type="file"> fallback path
callback.onReceiveValue(arrayOf(uri))
} else {
deliverFile(uri)
}
}
private fun deliverFile(uri: Uri) {
Thread {
try {
val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
?: throw IllegalStateException("Empty stream")
val name = displayName(uri)
val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
val js = "window.GhidraDroid && window.GhidraDroid.onFile(" +
JSONObject.quote(name) + "," + JSONObject.quote(b64) + ")"
runOnUiThread {
webView?.evaluateJavascript(js, null)
?: Log.w(TAG, "No WebView to deliver the picked file")
}
} catch (e: Exception) {
Log.e(TAG, "Could not read the picked file", e)
postError(e.message ?: "Could not read the file")
}
}.start()
}
private fun postError(message: String) {
val msg = JSONObject.quote(message)
runOnUiThread {
webView?.evaluateJavascript(
"window.GhidraDroid && window.GhidraDroid.onError && window.GhidraDroid.onError($msg)",
null
)
}
}
private fun displayName(uri: Uri): String {
var name = "file.bin"
try {
contentResolver.query(
uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null
)?.use { c ->
if (c.moveToFirst()) {
val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
if (idx >= 0) name = c.getString(idx) ?: name
}
}
} catch (_: Exception) {
// keep the fallback name
}
return name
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
webView?.let {
it.removeJavascriptInterface("AndroidBridge")
it.destroy()
}
webView = null
super.onDestroy()
}
}
