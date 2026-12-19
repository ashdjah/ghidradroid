package com.ghidradroid.app

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.util.Base64
import android.util.Log
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.util.Arrays
import kotlin.math.min

/**
 * Reads a user-picked document on demand so very large APKs never cross the
 * WebView bridge as one Base64 string. Every read is a bounded positional read.
 */
internal class ChunkedFileReader(private val resolver: ContentResolver) {
    private val lock = Any()
    private var pfd: ParcelFileDescriptor? = null
    private var channel: FileChannel? = null
    private var length: Long = -1

    class Opened(val name: String, val size: Long)

    fun open(uri: Uri): Opened {
        synchronized(lock) { closeLocked() }
        val newPfd = resolver.openFileDescriptor(uri, "r")
            ?: throw IllegalStateException("Empty stream")
        try {
            val name = displayName(uri)
            val size = querySize(uri) ?: newPfd.statSize
            if (size < 0) throw IllegalStateException("Unknown file size")
            val ch = FileInputStream(newPfd.fileDescriptor).channel
            synchronized(lock) {
                pfd = newPfd
                channel = ch
                length = size
            }
            return Opened(name, size)
        } catch (t: Throwable) {
            try {
                newPfd.close()
            } catch (_: Exception) {
                // already failing
            }
            throw t
        }
    }

    /** Returns Base64 of the bytes read, "" at EOF, or "!message" on error. */
    fun readChunk(offset: Long, reqLength: Int): String {
        if (offset < 0 || reqLength <= 0) return ""
        val want = min(reqLength, MAX_CHUNK)
        try {
            synchronized(lock) {
                val ch = channel ?: return ""
                if (length in 0 until offset) return ""
                val buf = ByteBuffer.allocate(want)
                ch.position(offset)
                var zeros = 0
                while (buf.hasRemaining()) {
                    val n = ch.read(buf)
                    if (n < 0) break
                    if (n == 0) {
                        if (++zeros >= 3) break
                    } else {
                        zeros = 0
                    }
                }
                if (buf.position() == 0) return ""
                val out = Arrays.copyOf(buf.array(), buf.position())
                return Base64.encodeToString(out, Base64.NO_WRAP)
            }
        } catch (t: Throwable) {
            Log.e(TAG, "Chunk read failed at $offset", t)
            val msg = (t.message ?: t.javaClass.simpleName).replace('\n', ' ').replace('\r', ' ')
            return "!" + msg
        }
    }

    fun close() {
        synchronized(lock) { closeLocked() }
    }

    private fun closeLocked() {
        try {
            channel?.close()
        } catch (_: Exception) {
            // ignore close failure
        }
        try {
            pfd?.close()
        } catch (_: Exception) {
            // ignore close failure
        }
        channel = null
        pfd = null
        length = -1
    }

    private fun querySize(uri: Uri): Long? {
        try {
            resolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndex(OpenableColumns.SIZE)
                    if (idx >= 0 && !c.isNull(idx)) return c.getLong(idx)
                }
            }
        } catch (_: Exception) {
            // provider did not expose SIZE; fall back to statSize
        }
        return null
    }

    private fun displayName(uri: Uri): String {
        var name = "file.bin"
        try {
            resolver.query(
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

    companion object {
        private const val TAG = "GhidraDroid"
        const val MAX_CHUNK = 512 * 1024
    }
}
