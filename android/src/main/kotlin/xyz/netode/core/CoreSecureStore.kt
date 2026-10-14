package xyz.netode.core

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.datastore.core.CorruptionException
import androidx.datastore.core.DataStoreFactory
import androidx.datastore.core.Serializer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import xyz.netode.netapi.Netapi
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Values never expose a mutable array held by DataStore. */
internal class StateBytes(raw: ByteArray) {
    private val value = raw.copyOf()
    fun bytes() = value.copyOf()
    override fun equals(other: Any?) = other is StateBytes && value.contentEquals(other.value)
    override fun hashCode() = value.contentHashCode()
}

/** Instantiate once in :vpn. Never replace corruption with an empty checkpoint. */
internal class CoreSecureStore(context: Context, internal val file: File,
    private val alias: String = "netode-core-state-v1",
    domainLabel: String = "netode-core-state",
    private val tag: (ByteArray) -> ByteArray = { Netapi.cacheScopeTag(it) }) {
    companion object { private const val MAX = 2 * 1024 * 1024 }
    private val job = SupervisorJob()
    private val domain = "${context.packageName}|$domainLabel|v1".toByteArray(Charsets.UTF_8)
    private val serializer = object : Serializer<StateBytes> {
        override val defaultValue = StateBytes(byteArrayOf())
        override suspend fun readFrom(input: InputStream): StateBytes {
            val raw = readBounded(input, MAX + 64)
            try {
                require(raw.size >= 64 && raw.copyOfRange(0, 4).contentEquals(byteArrayOf(78, 68, 83, 49)))
                val key = key(create = false) ?: throw CorruptionException("CACHE_KEY_UNAVAILABLE")
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, raw.copyOfRange(36, 48)))
                cipher.updateAAD(domain); cipher.updateAAD(raw.copyOfRange(0, 36))
                val plain = cipher.doFinal(raw.copyOfRange(48, raw.size))
                try {
                    require(plain.size <= MAX && MessageDigest.isEqual(raw.copyOfRange(4, 36), tag(plain)))
                    return StateBytes(plain)
                } finally { plain.fill(0) }
            } catch (failure: CorruptionException) { throw failure }
            catch (_: Exception) { throw CorruptionException("CACHE_AUTHENTICATION_FAILED") }
        }
        override suspend fun writeTo(t: StateBytes, output: OutputStream) {
            val plain = t.bytes()
            try {
                require(plain.size in 1..MAX)
                val scope = tag(plain); require(scope.size == 32)
                val header = byteArrayOf(78, 68, 83, 49) + scope
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, key(create = true))
                require(cipher.iv.size == 12)
                cipher.updateAAD(domain); cipher.updateAAD(header)
                output.write(header); output.write(cipher.iv); output.write(cipher.doFinal(plain))
            } finally { plain.fill(0) }
        }
    }
    private val store = DataStoreFactory.create(serializer = serializer,
        scope = CoroutineScope(job + Dispatchers.IO), produceFile = { file })
    suspend fun read(): ByteArray = store.data.first().bytes()
    suspend fun update(transform: suspend (ByteArray) -> ByteArray): ByteArray = store.updateData { previous ->
        val raw = previous.bytes()
        try {
            val next = transform(raw)
            try { StateBytes(next) } finally { next.fill(0) }
        } finally { raw.fill(0) }
    }.bytes()
    suspend fun close() { job.cancelAndJoin() }
    private fun key(create: Boolean): SecretKey? {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        if (!create) return null
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).setUserAuthenticationRequired(false).build())
        }.generateKey()
    }
    private fun readBounded(input: InputStream, limit: Int): ByteArray {
        val output = java.io.ByteArrayOutputStream(); val buffer = ByteArray(4096)
        while (output.size() <= limit) {
            val count = input.read(buffer); if (count < 0) break
            output.write(buffer, 0, count)
        }
        if (output.size() > limit) throw CorruptionException("CACHE_SIZE_INVALID")
        return output.toByteArray()
    }
}
