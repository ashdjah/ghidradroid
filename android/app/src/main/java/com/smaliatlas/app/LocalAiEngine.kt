package com.smaliatlas.app

import android.content.ContentResolver
import android.net.Uri
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.FileNotFoundException
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Runs single-file GGUF models fully on the device through the native llama.cpp bridge.
 *
 * The selected Storage Access Framework URI is opened only while the model loads; the
 * model stays in memory until it is replaced, unloaded or the activity is destroyed.
 * Loading, generation and unloading run on one background thread; polling methods are
 * called from the WebView JavaScript bridge thread.
 */
class LocalAiEngine(private val resolver: ContentResolver) {
    interface TokenSink {
        fun onToken(delta: ByteArray)
    }

    private external fun nativeLoad(path: String, contextSize: Int, threads: Int): String
    private external fun nativeGenerate(
        roles: Array<ByteArray>,
        contents: Array<ByteArray>,
        maxTokens: Int,
        temperature: Float,
        topP: Float,
        seed: Int,
        sink: TokenSink,
    )
    private external fun nativeCancel()
    private external fun nativeUnload()

    private class Generation(val id: String) {
        val text = StringBuilder()

        @Volatile
        var status: String = "running"

        @Volatile
        var code: String? = null

        @Volatile
        var detail: String? = null
    }

    private val nativeAvailable: Boolean
    private val executor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "SmaliAtlas-GGUF").apply { isDaemon = true }
    }
    private val lock = Any()

    @Volatile
    private var loadState = "unloaded"

    @Volatile
    private var loadedUri: String? = null

    @Volatile
    private var loadingUri: String? = null

    @Volatile
    private var loadErrorCode: String? = null

    @Volatile
    private var loadErrorDetail: String? = null

    @Volatile
    private var modelInfoJson: String? = null

    @Volatile
    private var requestedUri: String? = null

    private val loadToken = AtomicInteger(0)

    @Volatile
    private var generation: Generation? = null

    init {
        var loaded = false
        try {
            System.loadLibrary("smali_llama")
            loaded = true
        } catch (t: Throwable) {
            Log.w(TAG, "GGUF native library is not available", t)
        }
        nativeAvailable = loaded
    }

    /** Starts loading [uri] in the background; returns false only for invalid input or a missing library. */
    fun load(uri: String): Boolean {
        if (!nativeAvailable) return false
        val clean = uri.trim()
        if (!clean.startsWith("content://") || clean.length > MAX_URI_CHARS) return false
        synchronized(lock) {
            if (loadState == "ready" && loadedUri == clean && generation?.status != "running") return true
            if (loadState == "loading" && loadingUri == clean) return true
            requestedUri = clean
            loadingUri = clean
            loadedUri = null
            modelInfoJson = null
            loadErrorCode = null
            loadErrorDetail = null
            loadState = "loading"
            val token = loadToken.incrementAndGet()
            val active = generation
            if (active != null && active.status == "running") {
                active.status = "cancelled"
                nativeCancel()
            }
            executor.execute { loadInternal(clean, token) }
            return true
        }
    }

    private fun loadInternal(uri: String, token: Int) {
        try {
            val descriptor = resolver.openFileDescriptor(Uri.parse(uri), "r")
                ?: throw IllegalStateException("open_failed")
            val info: String
            descriptor.use { pfd ->
                if (pfd.statSize == 0L) throw IllegalStateException("empty_file")
                val threads = (Runtime.getRuntime().availableProcessors() - 2).coerceIn(2, 4)
                info = nativeLoad("/proc/self/fd/${pfd.fd}", DEFAULT_CONTEXT_SIZE, threads)
            }
            synchronized(lock) {
                if (token != loadToken.get() || requestedUri != uri) {
                    // A newer pick or an unload superseded this load; free the model right away.
                    nativeUnload()
                    return
                }
                modelInfoJson = info
                loadedUri = uri
                loadingUri = null
                loadState = "ready"
            }
        } catch (t: Throwable) {
            Log.e(TAG, "GGUF model load failed", t)
            synchronized(lock) {
                if (token != loadToken.get() || requestedUri != uri) return
                loadingUri = null
                loadState = "error"
                loadErrorCode = classifyLoadError(t)
                loadErrorDetail = (t.message ?: t.javaClass.simpleName).take(MAX_ERROR_DETAIL_CHARS)
            }
        }
    }

    private fun classifyLoadError(t: Throwable): String {
        if (t is SecurityException || t is FileNotFoundException) return "access"
        if (t is OutOfMemoryError) return "memory"
        val message = (t.message ?: "").lowercase()
        if (message.contains("memory") || message.contains("alloc")) return "memory"
        if (message.contains("open_failed") || message.contains("empty_file")) return "access"
        if (message.contains("gguf") || message.contains("load") || message.contains("model") || message.contains("tensor")) return "invalid"
        return "failed"
    }

    /** JSON state polled by the web UI: unloaded | loading | ready | error | unsupported. */
    fun stateJson(): String {
        return try {
            val json = JSONObject()
            if (!nativeAvailable) {
                json.put("state", "unsupported")
                return json.toString()
            }
            when (loadState) {
                "ready" -> {
                    json.put("state", "ready")
                    modelInfoJson?.let { raw -> json.put("model", JSONObject(raw)) }
                }
                "loading" -> json.put("state", "loading")
                "error" -> {
                    json.put("state", "error")
                    json.put("code", loadErrorCode ?: "failed")
                    json.put("detail", loadErrorDetail ?: "")
                }
                else -> json.put("state", "unloaded")
            }
            json.toString()
        } catch (t: Throwable) {
            Log.e(TAG, "Could not serialize GGUF state", t)
            "{\"state\":\"error\",\"code\":\"failed\"}"
        }
    }

    /** Cancels any running request and frees the loaded model. Safe to call repeatedly. */
    fun unload(): Boolean {
        if (!nativeAvailable) return false
        synchronized(lock) {
            requestedUri = null
            loadingUri = null
            loadedUri = null
            modelInfoJson = null
            loadErrorCode = null
            loadErrorDetail = null
            loadState = "unloaded"
            loadToken.incrementAndGet()
            val active = generation
            if (active != null && active.status == "running") {
                active.status = "cancelled"
                nativeCancel()
            }
            executor.execute {
                try {
                    nativeUnload()
                } catch (t: Throwable) {
                    Log.w(TAG, "GGUF unload failed", t)
                }
            }
            return true
        }
    }

    /** Starts one chat generation and returns {"ok":true,"id":"..."} or a coded error. */
    fun start(messagesJson: String, maxTokens: Int, temperature: Double, topP: Double): String {
        if (!nativeAvailable) return errorJson("unsupported")
        val parsed = parseMessages(messagesJson) ?: return errorJson("invalid")
        synchronized(lock) {
            if (loadState == "loading") return errorJson("loading")
            if (loadState != "ready") return errorJson("not_ready")
            val active = generation
            if (active != null && active.status == "running") return errorJson("busy")
            val id = UUID.randomUUID().toString()
            val next = Generation(id)
            generation = next
            val roles = parsed.first
            val contents = parsed.second
            val maxNew = maxTokens.coerceIn(1, MAX_OUTPUT_TOKENS)
            val temp = temperature.coerceIn(0.0, 2.0).toFloat()
            val p = topP.coerceIn(0.05, 1.0).toFloat()
            val seed = (System.nanoTime() xor id.hashCode().toLong()).toInt()
            executor.execute {
                val shouldRun = synchronized(lock) { generation === next && next.status == "running" }
                if (!shouldRun) return@execute
                try {
                    nativeGenerate(roles, contents, maxNew, temp, p, seed, object : TokenSink {
                        override fun onToken(delta: ByteArray) {
                            val chunk = String(delta, Charsets.UTF_8)
                            synchronized(lock) {
                                if (generation === next && next.status == "running") next.text.append(chunk)
                            }
                        }
                    })
                    synchronized(lock) {
                        if (generation === next && next.status == "running") next.status = "done"
                    }
                } catch (t: Throwable) {
                    Log.e(TAG, "GGUF generation failed", t)
                    synchronized(lock) {
                        if (generation === next && next.status == "running") {
                            next.status = "error"
                            val message = t.message ?: ""
                            next.code = when {
                                message.startsWith("context:") -> "context"
                                message.contains("memory", ignoreCase = true) || t is OutOfMemoryError -> "memory"
                                message == "Model not loaded" -> "not_ready"
                                else -> "runtime"
                            }
                            next.detail = message.take(MAX_ERROR_DETAIL_CHARS)
                        }
                    }
                }
            }
            return JSONObject().put("ok", true).put("id", id).toString()
        }
    }

    /** JSON poll result: running | done | error | cancelled | unknown, plus text so far. */
    fun poll(id: String): String {
        val current = generation
        if (current == null || current.id != id) {
            return JSONObject().put("status", "unknown").toString()
        }
        synchronized(lock) {
            val json = JSONObject()
            json.put("text", current.text.toString())
            when (current.status) {
                "running" -> json.put("status", "running")
                "done" -> json.put("status", "done")
                "cancelled" -> json.put("status", "cancelled")
                else -> {
                    json.put("status", "error")
                    json.put("code", current.code ?: "runtime")
                    json.put("detail", current.detail ?: "")
                }
            }
            return json.toString()
        }
    }

    fun cancel(id: String): Boolean {
        if (!nativeAvailable) return false
        val matched = synchronized(lock) {
            val active = generation
            if (active == null || active.id != id || active.status != "running") {
                false
            } else {
                active.status = "cancelled"
                true
            }
        }
        if (matched) nativeCancel()
        return matched
    }

    fun close() {
        unload()
        executor.shutdown()
    }

    private fun errorJson(code: String): String = JSONObject().put("ok", false).put("code", code).toString()

    private fun parseMessages(json: String): Pair<Array<ByteArray>, Array<ByteArray>>? {
        if (json.length == 0 || json.length > MAX_MESSAGES_JSON_CHARS) return null
        return try {
            val array = JSONArray(json)
            val count = array.length()
            if (count !in 1..MAX_MESSAGES) return null
            val roles = Array(count) { ByteArray(0) }
            val contents = Array(count) { ByteArray(0) }
            var total = 0
            for (i in 0 until count) {
                val item = array.optJSONObject(i) ?: return null
                val role = item.optString("role", "")
                val content = item.optString("content", "")
                if (role != "system" && role != "user" && role != "assistant") return null
                if (content.isEmpty() || content.length > MAX_MESSAGE_CHARS) return null
                total += content.length
                if (total > MAX_TOTAL_CHARS) return null
                roles[i] = role.toByteArray(Charsets.UTF_8)
                contents[i] = content.toByteArray(Charsets.UTF_8)
            }
            Pair(roles, contents)
        } catch (t: Throwable) {
            null
        }
    }

    companion object {
        private const val TAG = "SmaliAtlas"
        private const val DEFAULT_CONTEXT_SIZE = 4096
        private const val MAX_URI_CHARS = 2048
        private const val MAX_MESSAGES = 24
        private const val MAX_MESSAGE_CHARS = 16_000
        private const val MAX_TOTAL_CHARS = 64_000
        private const val MAX_MESSAGES_JSON_CHARS = 200_000
        private const val MAX_OUTPUT_TOKENS = 2048
        private const val MAX_ERROR_DETAIL_CHARS = 300
    }
}
