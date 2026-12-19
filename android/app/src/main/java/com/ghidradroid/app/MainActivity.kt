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
import androidx.webkit.WebViewAssetLoader
import org.json.JSONObject

/**
 * Single-activity host for the GhidraDroid web workbench.
 * The UI lives in assets/www and runs offline; this shell adds a WebView,
 * the system file picker and a small JS bridge.
 */
class MainActivity : Activity() {

    private lateinit var webView: WebView
    private var filePathCallback: ValueCallback<Array<Uri>>? = null

    companion object {
        private const val TAG = "GhidraDroid"
        private const val REQ_PICK_FILE = 1001
        private const val BG = "#0b0e12"
        private const val START_URL = "https://appassets.androidplatform.net/assets/www/index.html"
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.statusBarColor = Color.TRANSPARENT
        window.navigationBarColor = Color.parseColor(BG)
        hideStatusBar()

        val assetLoader = WebViewAssetLoader.Builder()
            .setDomain("appassets.androidplatform.net")
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        webView = WebView(this).apply {
            setBackgroundColor(Color.parseColor(BG))
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            settings.apply {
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
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                // On Android 15+ (targetSdk 35) edge-to-edge is enforced; keep content
                // clear of the navigation bar and the keyboard.
                setOnApplyWindowInsetsListener { v, insets ->
                    val bars = insets.getInsets(
                        WindowInsets.Type.systemBars() or WindowInsets.Type.ime()
                    )
                    v.setPadding(bars.left, 0, bars.right, bars.bottom)
                    insets
                }
            }
            addJavascriptInterface(Bridge(), "AndroidBridge")
            webViewClient = object : WebViewClient() {
                override fun shouldInterceptRequest(
                    view: WebView,
                    request: WebResourceRequest
                ): WebResourceResponse? = assetLoader.shouldInterceptRequest(request.url)

                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    val url = request.url
                    return url.scheme != "https" || url.host != "appassets.androidplatform.net"
                }
            }
            webChromeClient = object : WebChromeClient() {
                override fun onShowFileChooser(
                    view: WebView,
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

        setContentView(webView)
        webView.loadUrl(START_URL)
    }

    /** Hide the status bar (notification bar); the navigation bar stays visible. */
    private fun hideStatusBar() {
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

        /** Called from JS as window.AndroidBridge.openFile(). */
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
                runOnUiThread { webView.evaluateJavascript(js, null) }
            } catch (e: Exception) {
                Log.e(TAG, "Could not read the picked file", e)
                postError(e.message ?: "Could not read the file")
            }
        }.start()
    }

    private fun postError(message: String) {
        val msg = JSONObject.quote(message)
        runOnUiThread {
            webView.evaluateJavascript(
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
        if (::webView.isInitialized && webView.canGoBack()) {
            webView.goBack()
        } else {
            super.onBackPressed()
        }
    }

    override fun onDestroy() {
        if (::webView.isInitialized) {
            webView.removeJavascriptInterface("AndroidBridge")
            webView.destroy()
        }
        super.onDestroy()
    }
}
