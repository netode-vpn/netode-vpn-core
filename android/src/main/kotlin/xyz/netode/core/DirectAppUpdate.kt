package xyz.netode.core

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONObject
import java.io.File
import java.io.OutputStream
import java.security.MessageDigest
import java.util.zip.ZipFile

@Suppress("DEPRECATION")
object DirectAppUpdate {
    private const val MARKER = "xyz.netode.direct_updates"
    private const val MAX_APK_SIZE = 512L * 1024 * 1024
    private val supportedABIs = setOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
    private val sha256Pattern = Regex("[0-9a-f]{64}")

    fun enabled(context: Context): Boolean = context.packageManager
        .getApplicationInfo(context.packageName, PackageManager.GET_META_DATA).metaData?.getBoolean(MARKER) == true

    fun target(context: Context): JSONObject {
        check(enabled(context)) { "UPDATE_DISABLED" }
        val installed = context.packageManager.getPackageInfo(context.packageName, signingFlags())
        val abi = Build.SUPPORTED_ABIS.firstOrNull { it in supportedABIs } ?: error("UPDATE_INCOMPATIBLE")
        return JSONObject().put("package_id", context.packageName).put("channel", "direct").put("abi", abi)
            .put("version_code", versionCode(installed)).put("sdk", Build.VERSION.SDK_INT)
            .put("signer_sha256", signers(installed).last())
    }

    internal fun updateDir(context: Context): File = context.cacheDir.resolve("netode-update")

    internal fun pending(context: Context, sha256: String? = null): File {
        val clean = sha256?.lowercase()?.takeIf { sha256Pattern.matches(it) }
        val name = if (clean != null) "pending-$clean.apk" else "pending.apk"
        return updateDir(context).resolve(name)
    }

    fun pendingFile(context: Context, artifact: JSONObject): File {
        val sha256 = artifact.optString("sha256", "").lowercase()
        check(sha256Pattern.matches(sha256)) { "UPDATE_APK_INVALID" }
        return pending(context, sha256)
    }

    fun hasPendingPackage(context: Context, artifact: JSONObject): Boolean {
        val size = artifact.optLong("size", 0L)
        val sha256 = artifact.optString("sha256", "").lowercase()
        if (size <= 0L || !sha256Pattern.matches(sha256)) return false
        val apk = pending(context, sha256)
        return apk.isFile && apk.length() == size
    }

    fun clearPendingPackage(context: Context, keepSha256: String? = null) {
        val keepName = keepSha256?.lowercase()?.takeIf { sha256Pattern.matches(it) }?.let { "pending-$it.apk" }
        runCatching {
            val dir = updateDir(context)
            if (!dir.isDirectory) return@runCatching
            dir.listFiles()?.forEach { entry ->
                if (entry.isFile && entry.name != keepName &&
                    (entry.name.startsWith("pending") && entry.name.endsWith(".apk"))
                ) {
                    runCatching { entry.delete() }
                }
            }
        }
    }

    /**
     * Full cryptographic and metadata verification of the downloaded APK before opening
     * Android's native installer via FileProvider. Checks exact size, SHA-256 digest over
     * the entire file, package ID, versionCode, minSdk, signing lineage, and native ABI libs.
     */
    fun verifyPackageAndDigest(context: Context, artifact: JSONObject): File {
        val size = artifact.optLong("size", -1L)
        val expectedSha = artifact.optString("sha256", "").lowercase()
        check(size in 1..MAX_APK_SIZE && sha256Pattern.matches(expectedSha)) { "UPDATE_APK_INVALID" }
        val apk = pending(context, expectedSha)
        check(apk.isFile && apk.length() == size) { "UPDATE_APK_INVALID" }

        val digest = MessageDigest.getInstance("SHA-256")
        apk.inputStream().buffered().use { input ->
            val buffer = ByteArray(64 * 1024)
            var remaining = size
            while (remaining > 0) {
                val count = input.read(buffer, 0, minOf(remaining, buffer.size.toLong()).toInt())
                check(count > 0) { "UPDATE_APK_INVALID" }
                digest.update(buffer, 0, count)
                remaining -= count
            }
            check(input.read() == -1 && hex(digest.digest()) == expectedSha) { "UPDATE_APK_INVALID" }
        }

        verifyPackage(context, artifact)
        return apk
    }

    fun verifyPackage(context: Context, artifact: JSONObject) {
        val target = target(context)
        val apk = pendingFile(context, artifact)
        check(apk.isFile && apk.length() == artifact.getLong("size")) { "UPDATE_APK_INVALID" }
        val archive = context.packageManager.getPackageArchiveInfo(apk.absolutePath, signingFlags())
            ?: error("UPDATE_APK_INVALID")
        val abi = artifact.getString("abi")
        check(archive.packageName == context.packageName && archive.packageName == artifact.getString("package_id") &&
            artifact.getString("channel") == "direct" && artifact.getString("platform") == "android" &&
            abi == target.getString("abi") && archive.versionName == artifact.getString("version") &&
            versionCode(archive) == artifact.getLong("version_code") && versionCode(archive) > target.getLong("version_code") &&
            archive.applicationInfo?.minSdkVersion == artifact.getInt("min_sdk") &&
            artifact.getInt("min_sdk") <= Build.VERSION.SDK_INT) { "UPDATE_APK_INVALID" }
        val expected = artifact.getJSONArray("signing_lineage").let { array -> List(array.length()) { array.getString(it) } }
        val actual = signers(archive)
        val installed = target.getString("signer_sha256")
        check(if (Build.VERSION.SDK_INT >= 28) actual == expected && installed in actual
            else actual.single() == expected.last() && installed == actual.single()) { "UPDATE_APK_INVALID" }
        ZipFile(apk).use { zip ->
            check(zip.entries().asSequence().any {
                !it.isDirectory && it.name.startsWith("lib/$abi/") &&
                    it.name.removePrefix("lib/$abi/").let { name -> '/' !in name && name.endsWith(".so") }
            }) { "UPDATE_APK_INVALID" }
        }
    }

    /** Verify the bytes written to the installer, even if the cache file changes after archive inspection. */
    fun copyVerified(context: Context, artifact: JSONObject, output: OutputStream, cancelled: () -> Boolean) {
        val size = artifact.getLong("size")
        check(size in 1..MAX_APK_SIZE) { "UPDATE_APK_INVALID" }
        val digest = MessageDigest.getInstance("SHA-256")
        pendingFile(context, artifact).inputStream().buffered().use { input ->
            val buffer = ByteArray(64 * 1024)
            var remaining = size
            while (remaining > 0) {
                if (cancelled()) throw kotlinx.coroutines.CancellationException()
                val count = input.read(buffer, 0, minOf(remaining, buffer.size.toLong()).toInt())
                check(count > 0) { "UPDATE_APK_INVALID" }
                output.write(buffer, 0, count)
                digest.update(buffer, 0, count)
                remaining -= count
            }
            check(input.read() == -1 && hex(digest.digest()) == artifact.getString("sha256")) { "UPDATE_APK_INVALID" }
        }
    }

    private fun signingFlags(): Int = if (Build.VERSION.SDK_INT >= 28)
        PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SIGNATURES else PackageManager.GET_SIGNATURES

    internal fun versionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()

    fun installedVersionCode(context: Context): Long {
        val installed = context.packageManager.getPackageInfo(context.packageName, 0)
        return versionCode(installed)
    }

    private fun signers(info: PackageInfo): List<String> {
        val certs = if (Build.VERSION.SDK_INT >= 28) {
            val signing = info.signingInfo ?: error("UPDATE_APK_INVALID")
            check(!signing.hasMultipleSigners() && signing.apkContentsSigners.size == 1) { "UPDATE_APK_INVALID" }
            val history = signing.signingCertificateHistory ?: error("UPDATE_APK_INVALID")
            check(history.lastOrNull() == signing.apkContentsSigners.single()) { "UPDATE_APK_INVALID" }
            history
        } else listOfNotNull(info.signatures?.singleOrNull()).also {
            check(it.size == 1) { "UPDATE_APK_INVALID" }
        }.toTypedArray()
        return certs.map { hex(MessageDigest.getInstance("SHA-256").digest(it.toByteArray())) }
    }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 255) }
}
