package xyz.netode.core

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.MessageDigest

internal object ReleaseTrust {
    fun readAsset(source: InputStream, limit: Int): ByteArray = source.use { input ->
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            check(count <= limit - output.size()) { "TRUST_UNCONFIGURED" }
            output.write(buffer, 0, count)
        }
        check(output.size() != 0) { "TRUST_UNCONFIGURED" }
        output.toByteArray()
    }

    fun checkRoot(root: ByteArray, approvedSHA256: String) {
        val actual = MessageDigest.getInstance("SHA-256").digest(root).joinToString("") { "%02x".format(it) }
        check(actual == approvedSHA256) { "TRUST_UNCONFIGURED" }
    }

    fun startupState(saved: ByteArray, seed: () -> ByteArray): ByteArray =
        if (saved.isNotEmpty()) saved else seed()
}
