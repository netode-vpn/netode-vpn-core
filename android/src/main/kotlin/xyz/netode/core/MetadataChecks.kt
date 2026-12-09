package xyz.netode.core

import android.content.Context
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import xyz.netode.netapi.Netapi
import java.security.KeyStore
import java.util.UUID

/** Public seed + isolated encrypted file only; never changes the live clock/cache/session. */
internal object MetadataChecks {
    fun run(context: Context): Int=runBlocking {
        check(BuildConfig.DEBUG)
        val seed=context.assets.open("netode/metadata-seed.json").use {it.readBytes()}
        val root=CoreRuntime.debugPinnedRoot()
        val scope="""{"account_scope":"lab-account","device_key_thumbprint":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","profile_variant":"singbox-v1"}""".toByteArray()
        val alias="netode-metadata-check-"+UUID.randomUUID().toString()
        val file=context.noBackupFilesDir.resolve("core/$alias.bin")
        val store=CoreSecureStore(context,file,alias,"isolated-metadata-check")
        var passed=0
        val sample=JSONObject().put("wall",System.currentTimeMillis()/1000+2*86400).put("elapsed",1000).put("boot",1).toString().toByteArray()
        try {
            val historical=Netapi.seedMetadata(seed,root,sample)
            try {
                check(Netapi.coreTime(historical,root,sample)==JSONObject(String(sample)).getLong("wall"));passed++
                check(Netapi.storedProfileScope(historical,root)?.isEmpty()!=false);passed++
                val statusRequest=JSONObject().put("v",2).put("id","seed-status").put("op","metadata_status").put("params",JSONObject()).toString().toByteArray()
                val status=Netapi.coreTransaction(historical,statusRequest,root,scope,sample)
                try {
                    val data=JSONObject(String(status)).getJSONObject("response").getJSONObject("data")
                    check(data.getBoolean("refresh_due") && data.getLong("expires_at")<JSONObject(String(sample)).getLong("wall"));passed++
                } finally {status.fill(0)}
                store.update { check(it.isEmpty());historical.copyOf() }.fill(0)
                check(file.readBytes().take(4)==listOf<Byte>(78,68,83,49));passed++
                val before=store.read()
                val altered=JSONObject(String(seed)).also {
                    val signature=it.getJSONObject("bootstrap").getJSONArray("signatures").getJSONObject(0)
                    val raw=signature.getString("sig");signature.put("sig",(if(raw[0]=='A') "B" else "A")+raw.drop(1))
                }
                val request=JSONObject().put("v",2).put("id","bad-seed").put("op","install_metadata").put("params",JSONObject().put("bundle",altered)).toString().toByteArray()
                var rejected=false
                try {
                    store.update { prior ->
                        val result=Netapi.coreTransaction(prior,request,root,scope,sample)
                        try {JSONObject(String(result)).getJSONObject("state").toString().toByteArray()} finally {result.fill(0)}
                    }.fill(0)
                } catch (_: Exception) {rejected=true}
                check(rejected);passed++
                val after=store.read()
                try {check(before.contentEquals(after));passed++} finally {before.fill(0);after.fill(0)}
            } finally {historical.fill(0)}
            return@runBlocking passed
        } finally {
            store.close();file.delete();file.resolveSibling(file.name+".tmp").delete()
            KeyStore.getInstance("AndroidKeyStore").apply {load(null);if(containsAlias(alias)) deleteEntry(alias)}
            seed.fill(0);root.fill(0);scope.fill(0);sample.fill(0)
        }
    }
}
