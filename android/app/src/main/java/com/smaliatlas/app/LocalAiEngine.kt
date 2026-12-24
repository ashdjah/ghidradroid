package com.smaliatlas.app

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.os.StatFs
import android.os.SystemClock
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Runs single-file GGUF models fully on the device through the native llama.cpp bridge.
 *
 * The selected Storage Access Framework document is streamed into the app's private
 * storage (`filesDir/models/model.gguf`) and the native engine loads that real file with
 * mmap. Keeping one app-private copy avoids reopening the picked document descriptor path
 * through scoped storage, reuses the copy across app restarts and never keeps more than one
 * model. Loading, generation and unloading run on one background thread; polling methods
 * are called from the WebView JavaScript bridge thread.
 */
class LocalAiEngine(context: Context) {
    private val appContext: Context = context.applicationContext ?: context
    private val resolver: ContentResolver = appContext.contentResolver
    private val modelsDir: File = File(appContext.filesDir, MODEL_DIR_NAME)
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

    private class Generation(val id: String, val maxTokens: Int) {
        val text = StringBuilder()

        @Volatile
        var produced: Int = 0

        @Volatile
        var firstTokenAtMs: Long = 0L

        @Volatile
        var status: String = "running"

        @Volatile
        var code: String? = null

        @Volatile
        var detail: String? = null
    }

    private class LoadCancelled : RuntimeException("cancelled")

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
    private var loadCopied: Long = 0L

    @Volatile
    private var loadTotal: Long = 0L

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
            loadCopied = 0L
            loadTotal = 0L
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
            val modelFile = File(modelsDir, MODEL_FILE_NAME)
            val metaFile = File(modelsDir, META_FILE_NAME)
            val tmpFile = File(modelsDir, MODEL_TMP_NAME)
            // Free any previously loaded model before copying a new one so both models
            // are never held in memory at the same time.
            try {
                nativeUnload()
            } catch (t: Throwable) {
                Log.w(TAG, "GGUF unload before load failed", t)
            }
            val source = Uri.parse(uri)
            val descriptor = resolver.openFileDescriptor(source, "r")
                ?: throw IllegalStateException("open_failed")
            descriptor.use { pfd ->
                val sourceSize = pfd.statSize
                if (sourceSize == 0L) throw IllegalStateException("empty_file")
                loadTotal = sourceSize
                loadCopied = 0L
                if (!isCopyCurrent(modelFile, metaFile, uri, sourceSize)) {
                    deleteFiles(modelFile, metaFile, tmpFile)
                    copyModel(pfd, uri, sourceSize, modelFile, tmpFile, metaFile, token)
                } else {
                    loadCopied = sourceSize
                }
            }
            if (token != loadToken.get()) throw LoadCancelled()
            val threads = (Runtime.getRuntime().availableProcessors() - 2).coerceIn(2, 4)
            val info = nativeLoad(modelFile.absolutePath, DEFAULT_CONTEXT_SIZE, threads)
            synchronized(lock) {
                if (token != loadToken.get() || requestedUri != uri) {
                    // A newer pick or an unload superseded this load; free the model right away.
                    nativeUnload()
                    return
                }
                modelInfoJson = info
                loadedUri = uri
                loadingUri = null
                loadCopied = 0L
                loadTotal = 0L
                loadState = "ready"
            }
        } catch (t: Throwable) {
            if (t is LoadCancelled) {
                Log.i(TAG, "GGUF model load superseded")
                return
            }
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

    private fun isCopyCurrent(modelFile: File, metaFile: File, uri: String, sourceSize: Long): Boolean {
        if (!modelFile.isFile || modelFile.length() <= 0L) return false
        if (sourceSize > 0L && modelFile.length() != sourceSize) return false
        val recorded = try {
            if (metaFile.isFile && metaFile.length() <= MAX_URI_CHARS + 8) metaFile.readText(Charsets.UTF_8) else ""
        } catch (t: Throwable) {
            ""
        }
        return recorded == uri
    }

    /** Streams the picked document into the app-private model file with chunked I/O. */
    private fun copyModel(
        pfd: ParcelFileDescriptor,
        uri: String,
        sourceSize: Long,
        modelFile: File,
        tmpFile: File,
        metaFile: File,
        token: Int,
    ) {
        if (!modelsDir.exists() && !modelsDir.mkdirs()) {
            throw IOException("storage: cannot create the app model directory")
        }
        if (sourceSize > 0L) {
            val available = try {
                StatFs(modelsDir.absolutePath).availableBytes
            } catch (t: Throwable) {
                Long.MAX_VALUE
            }
            if (available < sourceSize + MIN_FREE_BYTES) {
                throw IOException("storage: not enough free space to copy the GGUF model")
            }
        }
        tmpFile.delete()
        var copied = 0L
        val header = ByteArray(4)
        var headerRead = 0
        try {
            ParcelFileDescriptor.AutoCloseInputStream(pfd).use { input ->
                FileOutputStream(tmpFile).use { output ->
                    val buffer = ByteArray(COPY_BUFFER_BYTES)
                    while (true) {
                        if (token != loadToken.get()) throw LoadCancelled()
                        val read = input.read(buffer)
                        if (read < 0) break
                        if (read == 0) continue
                        if (headerRead < header.size) {
                            val take = minOf(read, header.size - headerRead)
                            System.arraycopy(buffer, 0, header, headerRead, take)
                            headerRead += take
                        }
                        output.write(buffer, 0, read)
                        copied += read
                        if (token == loadToken.get()) loadCopied = copied
                    }
                    output.flush()
                    try {
                        output.fd.sync()
                    } catch (t: Throwable) {
                        Log.w(TAG, "Could not sync the GGUF copy", t)
                    }
                }
            }
            if (copied <= 0L) throw IOException("empty_file")
            if (sourceSize > 0L && copied < sourceSize) {
                throw IOException("copy: incomplete copy ($copied of $sourceSize bytes)")
            }
            if (sourceSize > 0L && copied > sourceSize) {
                Log.w(TAG, "GGUF source size differs: stat=$sourceSize copied=$copied")
            }
            if (headerRead < 4 || header[0] != 'G'.code.toByte() || header[1] != 'G'.code.toByte() ||
                header[2] != 'U'.code.toByte() || header[3] != 'F'.code.toByte()) {
                throw IOException("invalid_gguf: missing GGUF header")
            }
            if (!tmpFile.renameTo(modelFile)) {
                modelFile.delete()
                if (!tmpFile.renameTo(modelFile)) throw IOException("storage: cannot save the model copy")
            }
            metaFile.writeText(uri, Charsets.UTF_8)
            Log.i(TAG, "Copied GGUF model into app storage ($copied bytes)")
        } catch (t: Throwable) {
            if (!tmpFile.delete()) Log.w(TAG, "Could not delete the incomplete GGUF copy")
            if (t is LoadCancelled) throw t
            val message = (t.message ?: "").lowercase()
            if (t is IOException && !message.startsWith("storage:") && !message.startsWith("invalid_gguf") &&
                !message.startsWith("empty_file") &&
                (message.contains("no space") || message.contains("enospc") || message.contains("disk full"))) {
                throw IOException("storage: not enough free space to copy the GGUF model", t)
            }
            if (t is IOException && !message.startsWith("storage:") && !message.startsWith("invalid_gguf") &&
                !message.startsWith("empty_file")) {
                throw IOException("copy: could not copy the GGUF model (${t.message ?: "I/O error"})", t)
            }
            throw t
        }
    }

    private fun deleteFiles(modelFile: File, metaFile: File, tmpFile: File) {
        runCatching { if (modelFile.exists() && !modelFile.delete()) Log.w(TAG, "Could not delete the old GGUF copy") }
        runCatching { if (metaFile.exists() && !metaFile.delete()) Log.w(TAG, "Could not delete the GGUF copy metadata") }
        runCatching { if (tmpFile.exists() && !tmpFile.delete()) Log.w(TAG, "Could not delete the temporary GGUF copy") }
    }

    private fun classifyLoadError(t: Throwable): String {
        if (t is SecurityException || t is FileNotFoundException) return "access"
        if (t is OutOfMemoryError) return "memory"
        val message = (t.message ?: "").lowercase()
        if (message.startsWith("storage:") || message.contains("no space left") || message.contains("enospc")) return "storage"
        if (message.startsWith("copy:")) return "copy"
        if (message.contains("memory") || message.contains("alloc")) return "memory"
        if (message.contains("open_failed") || message.contains("empty_file")) return "access"
        if (message.contains("invalid_gguf")) return "invalid"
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
                "loading" -> {
                    json.put("state", "loading")
                    if (loadTotal > 0L) {
                        json.put("copied", loadCopied)
                        json.put("total", loadTotal)
                    }
                }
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
            loadCopied = 0L
            loadTotal = 0L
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

    /** Frees the loaded model and deletes the app-private model copy and its metadata. */
    fun deleteCopy(): Boolean {
        if (!nativeAvailable) return false
        synchronized(lock) {
            requestedUri = null
            loadingUri = null
            loadedUri = null
            modelInfoJson = null
            loadCopied = 0L
            loadTotal = 0L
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
                deleteFiles(File(modelsDir, MODEL_FILE_NAME), File(modelsDir, META_FILE_NAME), File(modelsDir, MODEL_TMP_NAME))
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
            val roles = parsed.first
            val contents = parsed.second
            val maxNew = maxTokens.coerceIn(1, MAX_OUTPUT_TOKENS)
            val next = Generation(id, maxNew)
            generation = next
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
                                if (generation === next && next.status == "running") {
                                    next.text.append(chunk)
                                    next.produced += 1
                                    if (next.firstTokenAtMs == 0L) next.firstTokenAtMs = SystemClock.elapsedRealtime()
                                }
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
            json.put("produced", current.produced)
            json.put("maxTokens", current.maxTokens)
            if (current.firstTokenAtMs > 0L) {
                json.put("genElapsedMs", (SystemClock.elapsedRealtime() - current.firstTokenAtMs).coerceAtLeast(0L))
            }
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
        private const val MODEL_DIR_NAME = "models"
        private const val MODEL_FILE_NAME = "model.gguf"
        private const val MODEL_TMP_NAME = "model.gguf.tmp"
        private const val META_FILE_NAME = "model.source"
        private const val COPY_BUFFER_BYTES = 1024 * 1024
        private const val MIN_FREE_BYTES = 16L * 1024 * 1024
    }
}
