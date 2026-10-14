package xyz.netode.core

import android.content.Context
import androidx.datastore.core.CorruptionException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import java.security.KeyStore
import java.util.UUID

/** Isolated debug storage test. Never resets the actual profile/high-water marks. */
object CoreStoreChecks {
    fun run(context: Context): Int = runBlocking {
        check(BuildConfig.DEBUG)
        val id = UUID.randomUUID().toString()
        val alias = "netode-store-test-$id"
        val directory = context.noBackupFilesDir.resolve("store-test-$id").apply { mkdirs() }
        val file = directory.resolve("state.bin")
        var cache: CoreSecureStore? = CoreSecureStore(context, file, alias)
        var passed = 0
        fun value(n: Int) = JSONObject().put("v", 1).put("clock", JSONObject().put("unix", n))
            .put("roots", org.json.JSONArray().put(JSONObject().put("raw", JSONObject().put("sentinel", "private-test-sentinel"))
                .put("at", 1))).toString().toByteArray()
        try {
            check(cache!!.read().isEmpty()); passed++
            cache!!.update { value(1) }.fill(0)
            check(cache!!.read().contentEquals(value(1))); passed++
            val original = file.readBytes()
            check(!String(original, Charsets.ISO_8859_1).contains("private-test-sentinel")); passed++
            try { cache!!.update { error("TEST_ABORT") }; error("ABORT_COMMITTED") }
            catch (failure: IllegalStateException) { check(failure.message == "TEST_ABORT") }
            check(cache!!.read().contentEquals(value(1))); passed++
            val entered = CompletableDeferred<Unit>()
            val operation = launch { cache!!.update { entered.complete(Unit); awaitCancellation() } }
            withTimeout(5000) { entered.await() }; operation.cancelAndJoin()
            check(cache!!.read().contentEquals(value(1))); passed++
            (1..20).map { async { cache!!.update { old -> value(JSONObject(String(old)).getJSONObject("clock").getInt("unix") + 1) }.fill(0) } }.awaitAll()
            check(cache!!.read().contentEquals(value(21))); passed++
            val valid = file.readBytes()
            check(!valid.copyOfRange(36, 48).contentEquals(original.copyOfRange(36, 48))); passed++
            cache!!.close(); cache = CoreSecureStore(context, file, alias)
            check(cache!!.read().contentEquals(value(21))); passed++
            for (position in listOf(valid.lastIndex, 4)) {
                cache!!.close(); cache = null
                val bad = valid.copyOf(); bad[position] = (bad[position].toInt() xor 1).toByte(); file.writeBytes(bad)
                cache = CoreSecureStore(context, file, alias)
                try { cache!!.read(); error("CORRUPTION_ACCEPTED") } catch (_: CorruptionException) { passed++ }
            }
            cache!!.close(); cache = null; file.writeBytes(valid)
            KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry(alias) }
            cache = CoreSecureStore(context, file, alias)
            try { cache!!.read(); error("LOST_KEY_ACCEPTED") } catch (_: CorruptionException) { passed++ }
            check(file.readBytes().contentEquals(valid)); passed++
            passed
        } finally {
            cache?.close()
            KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry(alias) }
            directory.listFiles()?.forEach { check(it.isFile); check(it.delete()) }
            check(directory.delete())
        }
    }
}
