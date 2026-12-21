package com.ghidradroid.app

import android.app.Activity
import android.content.ClipData
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.util.Log
import androidx.core.content.FileProvider
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Downloads the release APK from the allowlisted GitHub release URL and checks:
 *  - SHA-256 of the downloaded file against the digest from the GitHub releases API,
 *  - signer certificate(s) against the pinned update certificate,
 *  - package name and that the APK version is newer than the installed app.
 *
 * The result is reported to the UI as information only; installation always
 * goes through the system installer with user confirmation.
 */
internal class UpdateManager(private val activity: Activity) {
    private data class State(
        val status: String = "idle",
        val bytes: Long = 0,
        val total: Long = 0,
        val sha256Ok: Boolean? = null,
        val signatureOk: Boolean? = null,
        val packageOk: Boolean? = null,
        val versionOk: Boolean? = null,
        val actualSha256: String? = null,
        val expectedSha256: String? = null,
        val versionName: String? = null,
        val error: String? = null
    )

    private data class VerifyResult(
        val signatureOk: Boolean,
        val packageOk: Boolean,
        val versionOk: Boolean,
        val versionName: String?
    )

    private val lock = Any()
    private var state = State()

    /** Starts a download after validating the URL, digest format and size. */
    fun start(url: String, sha256Hex: String, size: Int): String {
        if (!ALLOWED_DOWNLOAD_URL.matches(url)) return failState("Geçersiz güncelleme bağlantısı")
        val expected = sha256Hex.lowercase()
        if (!SHA256_HEX.matches(expected)) return failState("Geçersiz güncelleme özeti")
        if (size <= 0 || size > MAX_APK_BYTES) return failState("Geçersiz güncelleme boyutu")
        val canInstall = canRequestInstall()
        return synchronized(lock) {
            if (state.status == "downloading" || state.status == "verifying") {
                stateJsonLocked(canInstall)
            } else {
                state = State(status = "downloading", total = size.toLong(), expectedSha256 = expected)
                val thread = Thread({ download(url, expected, size.toLong()) }, "ghidradroid-update")
                thread.isDaemon = true
                thread.start()
                stateJsonLocked(canInstall)
            }
        }
    }

    /** Current download and verification state as JSON for the WebView. */
    fun stateJson(): String {
        val canInstall = canRequestInstall()
        return synchronized(lock) { stateJsonLocked(canInstall) }
    }

    /**
     * Hands the downloaded APK to the system installer. Without install permission
     * the system settings screen for this app opens instead.
     */
    fun install(): String {
        val target = synchronized(lock) {
            if (state.status != "done") {
                return JSONObject().put("status", "error").put("error", "İndirilmiş APK yok").toString()
            }
            val file = File(updatesDir(), APK_NAME)
            if (!file.isFile) {
                return JSONObject().put("status", "error").put("error", "APK bulunamadı").toString()
            }
            file
        }
        if (!canRequestInstall()) {
            activity.runOnUiThread {
                try {
                    activity.startActivity(
                        Intent(
                            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:${activity.packageName}")
                        )
                    )
                } catch (e: Exception) {
                    Log.e(TAG, "Could not open install permission settings", e)
                }
            }
            return JSONObject().put("status", "permission").toString()
        }
        val launchError = AtomicReference<String?>(null)
        val done = CountDownLatch(1)
        activity.runOnUiThread {
            try {
                val uri = FileProvider.getUriForFile(activity, "${activity.packageName}.updates", target)
                val intent = Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(uri, "application/vnd.android.package-archive")
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    clipData = ClipData.newRawUri("APK", uri)
                }
                activity.startActivity(intent)
            } catch (e: Exception) {
                Log.e(TAG, "Could not open the system installer", e)
                val message = e.message ?: "Kurulum açılamadı"
                launchError.set(message)
                synchronized(lock) {
                    state = state.copy(error = message)
                }
            } finally {
                done.countDown()
            }
        }
        done.await(2, TimeUnit.SECONDS)
        val error = launchError.get()
        return if (error != null) {
            JSONObject().put("status", "error").put("error", error).toString()
        } else {
            JSONObject().put("status", "started").toString()
        }
    }

    private fun failState(message: String): String {
        val canInstall = canRequestInstall()
        return synchronized(lock) {
            state = State(status = "error", error = message)
            stateJsonLocked(canInstall)
        }
    }

    private fun download(url: String, expectedSha256: String, expectedSize: Long) {
        val dir = updatesDir()
        val target = File(dir, APK_NAME)
        val partial = File(dir, "$APK_NAME.part")
        var connection: HttpURLConnection? = null
        try {
            dir.mkdirs()
            partial.delete()
            target.delete()
            connection = openConnection(url)
            val code = connection.responseCode
            if (code != HttpURLConnection.HTTP_OK) throw IllegalStateException("HTTP $code")
            val declared = connection.contentLengthLong
            if (declared > MAX_APK_BYTES) throw IllegalStateException("Dosya çok büyük")
            val digest = MessageDigest.getInstance("SHA-256")
            var total = 0L
            FileOutputStream(partial).use { out ->
                connection.inputStream.use { input ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > MAX_APK_BYTES) throw IllegalStateException("Dosya çok büyük")
                        out.write(buf, 0, n)
                        digest.update(buf, 0, n)
                        updateProgress(total)
                    }
                }
            }
            if (!partial.renameTo(target)) throw IllegalStateException("Dosya kaydedilemedi")
            val actualSha = toHex(digest.digest())
            val shaOk = actualSha.equals(expectedSha256, ignoreCase = true)
            synchronized(lock) {
                state = state.copy(
                    status = "verifying",
                    bytes = total,
                    actualSha256 = actualSha,
                    sha256Ok = shaOk
                )
            }
            val verify = verifyApk(target)
            synchronized(lock) {
                state = state.copy(
                    status = "done",
                    signatureOk = verify.signatureOk,
                    packageOk = verify.packageOk,
                    versionOk = verify.versionOk,
                    versionName = verify.versionName,
                    error = null
                )
            }
            if (total != expectedSize) {
                Log.w(TAG, "Update size differs from the release asset (expected $expectedSize, got $total)")
            }
        } catch (t: Throwable) {
            Log.e(TAG, "Update download failed", t)
            partial.delete()
            val message = when (t) {
                is java.net.UnknownHostException, is java.net.ConnectException -> "Ağ bağlantısı yok"
                else -> t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName
            }
            synchronized(lock) {
                state = state.copy(status = "error", error = message)
            }
        } finally {
            connection?.disconnect()
        }
    }

    private fun openConnection(initial: String): HttpURLConnection {
        var current = URL(initial)
        for (hop in 1..MAX_REDIRECTS) {
            val conn = current.openConnection() as HttpURLConnection
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 15000
            conn.readTimeout = 30000
            conn.requestMethod = "GET"
            conn.setRequestProperty("Accept", "application/octet-stream")
            conn.setRequestProperty("Accept-Encoding", "identity")
            conn.setRequestProperty("User-Agent", "GhidraDroid")
            val code = conn.responseCode
            if (code in 300..399) {
                val location = conn.getHeaderField("Location")
                conn.disconnect()
                if (location.isNullOrBlank()) throw IllegalStateException("Yönlendirme adresi yok")
                val next = URL(current, location)
                if (!isAllowedRedirect(next)) throw IllegalStateException("Güvenli olmayan yönlendirme engellendi")
                current = next
                continue
            }
            return conn
        }
        throw IllegalStateException("Çok fazla yönlendirme")
    }

    private fun updateProgress(bytes: Long) {
        synchronized(lock) {
            if (state.status == "downloading") state = state.copy(bytes = bytes)
        }
    }

    private fun verifyApk(file: File): VerifyResult {
        val pm = activity.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_SIGNATURES
        }
        val info = pm.getPackageArchiveInfo(file.absolutePath, flags)
            ?: return VerifyResult(false, false, false, null)
        val digests = signerDigests(info)
        val signatureOk = digests.isNotEmpty() && digests.all { it == PINNED_CERT_SHA256 }
        val packageOk = info.packageName == activity.packageName
        val installed = installedPackageInfo()
        val versionOk = installed != null && versionCodeOf(info) > versionCodeOf(installed)
        return VerifyResult(signatureOk, packageOk, versionOk, info.versionName)
    }

    @Suppress("DEPRECATION")
    private fun signerDigests(info: PackageInfo): List<String> {
        val signatures: Array<Signature> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.signingInfo?.apkContentsSigners ?: emptyArray()
        } else {
            info.signatures ?: emptyArray()
        }
        return signatures.map { toHex(MessageDigest.getInstance("SHA-256").digest(it.toByteArray())) }
    }

    @Suppress("DEPRECATION")
    private fun versionCodeOf(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else info.versionCode.toLong()

    @Suppress("DEPRECATION")
    private fun installedPackageInfo(): PackageInfo? =
        try {
            activity.packageManager.getPackageInfo(activity.packageName, 0)
        } catch (_: Exception) {
            null
        }

    private fun canRequestInstall(): Boolean =
        try {
            activity.packageManager.canRequestPackageInstalls()
        } catch (_: Exception) {
            false
        }

    private fun updatesDir(): File = File(activity.cacheDir, "updates")

    private fun stateJsonLocked(canInstall: Boolean): String {
        val s = state
        return JSONObject()
            .put("status", s.status)
            .put("bytes", s.bytes)
            .put("total", s.total)
            .put("sha256Ok", s.sha256Ok ?: JSONObject.NULL)
            .put("signatureOk", s.signatureOk ?: JSONObject.NULL)
            .put("packageOk", s.packageOk ?: JSONObject.NULL)
            .put("versionOk", s.versionOk ?: JSONObject.NULL)
            .put("actualSha256", s.actualSha256 ?: JSONObject.NULL)
            .put("expectedSha256", s.expectedSha256 ?: JSONObject.NULL)
            .put("versionName", s.versionName ?: JSONObject.NULL)
            .put("error", s.error ?: JSONObject.NULL)
            .put("canInstall", canInstall)
            .toString()
    }

    companion object {
        private const val TAG = "GhidraDroid"
        private const val APK_NAME = "GhidraDroid-debug.apk"
        private const val MAX_APK_BYTES = 64L * 1024 * 1024
        private const val MAX_REDIRECTS = 5
        private const val PINNED_CERT_SHA256 =
            "dcc2a148ce69faec15dd5b44b2e6ece54d77b56b251884bb903d9dad9fc10a24"
        private val ALLOWED_DOWNLOAD_URL = Regex(
            "^https://github\\.com/ashdjah/ghidradroid/releases/download/" +
                "[0-9A-Za-z][0-9A-Za-z._-]{0,79}/GhidraDroid-debug\\.apk$"
        )
        private val SHA256_HEX = Regex("^[0-9a-f]{64}$")

        private fun toHex(bytes: ByteArray): String {
            val hex = "0123456789abcdef"
            val sb = StringBuilder(bytes.size * 2)
            for (b in bytes) {
                val v = b.toInt() and 0xff
                sb.append(hex[v ushr 4]).append(hex[v and 0x0f])
            }
            return sb.toString()
        }

        private fun isAllowedRedirect(url: URL): Boolean {
            if (!url.protocol.equals("https", ignoreCase = true)) return false
            if (url.userInfo != null) return false
            val host = url.host.lowercase()
            return host == "github.com" || host.endsWith(".githubusercontent.com")
        }
    }
}
