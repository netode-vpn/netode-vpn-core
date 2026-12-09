package xyz.netode.core

import android.content.Context
import android.util.Base64
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.security.KeyStore
import java.util.UUID

/** Isolated native codec + Keystore/cache checks. No real account, URL or VPN calls. */
internal object SubscriptionChecks {
    fun run(context: Context): Int=runBlocking {
        check(BuildConfig.DEBUG)
        val alias="netode-subscription-check-${UUID.randomUUID()}"
        val directory=context.noBackupFilesDir.resolve(alias).apply {check(mkdirs())}
        val file=directory.resolve("state.bin");val now=2000000000L
        var mode="OK";var passed=0;var installed=0;var cancelAfterWire=false;var cancelled=false
        val wire=object: SessionWire {
            override fun cancel() {}
            override fun execute(request: JSONObject,identity: DeviceIdentity): JSONObject {
                val operation=request.getString("operation")
                if(operation=="logout") return JSONObject().put("code","OK")
                val body=if(operation in setOf("password_login","account_login")) {
                    val header=DeviceIdentity.encode("""{"typ":"at+jwt","alg":"EdDSA","kid":"mobile-session-v1"}""".toByteArray())
                    val payload=JSONObject().put("iss","urn:netode:mobile-api").put("aud","netode-mobile-profile")
                        .put("sub","1").put("sid",DeviceIdentity.encode(ByteArray(32){10})).put("iat",now).put("exp",now+300)
                        .put("scope",if(operation=="account_login") "account:read" else "profile:read").put("cnf",JSONObject().put("jkt",identity.thumb))
                    JSONObject().put("access_token",header+"."+DeviceIdentity.encode(payload.toString().toByteArray())+"."+DeviceIdentity.encode(ByteArray(64)))
                        .put("refresh_token",DeviceIdentity.encode(ByteArray(32){20})).put("token_type","DPoP").put("expires_in",300)
                } else if(operation=="subscriptions") {
                    JSONObject().put("v",1).put("account_scope","1").put("device_key_thumbprint",identity.thumb)
                        .put("observed_at",now).put("selected_subscription_id",JSONObject.NULL)
                        .put("subscriptions",org.json.JSONArray()).put("truncated",false)
                } else {
                    check(operation=="subscription")
                    if(mode=="FETCH_UNAVAILABLE") return JSONObject().put("code",mode)
                    JSONObject().put("v",1).put("account_scope",if(mode=="foreign") "2" else "1")
                        .put("device_key_thumbprint",identity.thumb).put("observed_at",if(mode=="rollback") now-1 else now)
                        .put("subscription",JSONObject().put("id","7").put("product","vpn").put("status","active").put("access_reason","active")
                            .put("starts_at",now-100).put("paid_until",now+10000).put("traffic_used_bytes",400)
                            .put("traffic_limit_bytes",1000).put("devices_limit",2).put("is_permanent",false))
                }
                if(cancelAfterWire) cancelled=true
                return JSONObject().put("code","OK").put("body",Base64.encodeToString(body.toString().toByteArray(),Base64.NO_WRAP))
            }
        }
        fun create()=SessionManager(context,file,alias,wire,{now},{_,_->installed++;"OK"})
        var manager: SessionManager?=null
        try {
            manager=create();check(manager.passwordLogin("fixture@example.org","fixture-password","",{false})=="SESSION_UPDATED")
            val proof=manager.identity.proof("GET","https://api.netode.test/api/m/v1/subscription","fixture-access","fixture-nonce")
            val claims=JSONObject(String(Base64.decode(proof.split('.')[1],Base64.URL_SAFE or Base64.NO_WRAP),Charsets.UTF_8))
            check(claims.getString("htu")=="https://api.netode.test/api/m/v1/subscription"&&claims.getString("htm")=="GET"&&claims.getString("nonce")=="fixture-nonce")
            for(target in listOf("https://api.netode.test/admin","https://api.netode.test/api/m/v1/subscription?other=1")) {
                var denied=false;try {manager.identity.proof("GET",target,"fixture-access","fixture-nonce")} catch(_: Exception) {denied=true};check(denied)
            }
            var denied=false;try {manager.identity.proof("POST","https://api.netode.test/api/m/v1/subscription","fixture-access","fixture-nonce")} catch(_: Exception) {denied=true};check(denied);passed++
            check(manager.subscription({false})=="OK");passed++
            check(manager.subscriptionStatus().getJSONObject("snapshot").getJSONObject("subscription").getLong("traffic_used_bytes")==400L);passed++
            mode="FETCH_UNAVAILABLE";check(manager.subscription({false})==mode)
            check(manager.subscriptionStatus().getBoolean("stale")&&manager.status().getBoolean("authenticated"));passed++
            manager.close();manager=null
            val identity=DeviceIdentity(context,"$alias-device",false,{now})
            val isolatedCache=SubscriptionCache(context,directory.resolve("state.bin.subscription"),alias,identity.thumb)
            try {check(isolatedCache.summary("1","different-session",now).isNull("snapshot"));passed++}
            finally {isolatedCache.close()}
            manager=create()
            check(manager.subscriptionStatus().getJSONObject("snapshot").getString("account_scope")=="1"&&manager.subscriptionStatus().getBoolean("stale"));passed++
            for(value in listOf("foreign","rollback")) {
                mode=value;var rejected=false
                try {manager.subscription({false})} catch(_: Exception) {rejected=true}
                check(rejected&&manager.subscriptionStatus().getJSONObject("snapshot").getLong("observed_at")==now);passed++
            }
            mode="OK";cancelAfterWire=true
            var rejected=false;try {manager.subscription({cancelled})} catch(_: Exception) {rejected=true}
            check(rejected&&manager.subscriptionStatus().getBoolean("stale"));passed++
            val encrypted=directory.resolve("state.bin.subscription").readBytes()
            check(!String(encrypted,Charsets.ISO_8859_1).contains("traffic_used_bytes"));encrypted.fill(0);passed++
            cancelAfterWire=false;cancelled=false
            check(manager.logout({false})=="SESSION_LOGGED_OUT"&&manager.subscriptionStatus().isNull("snapshot"));passed++
            check(installed==0);passed++
            val inventoryProof=manager.identity.proof("GET","https://api.netode.test/api/m/v1/subscriptions","fixture-access","fixture-nonce")
            check(JSONObject(String(Base64.decode(inventoryProof.split('.')[1],Base64.URL_SAFE or Base64.NO_WRAP),Charsets.UTF_8)).getString("htu").endsWith("/subscriptions"))
            denied=false;try {manager.identity.proof("POST","https://api.netode.test/api/m/v1/subscriptions","fixture-access","fixture-nonce")} catch(_: Exception) {denied=true};check(denied);passed++
            check(manager.passwordLogin("fixture@example.org","fixture-password","",{false},accountMode=true)=="SESSION_ACCOUNT_UPDATED")
            check(manager.status().getBoolean("account_only")&&manager.profile({false})=="SESSION_NO_ACTIVE_SUBSCRIPTION"&&installed==0);passed++
            check(manager.subscription({false},inventory=true)=="OK"&&manager.subscriptionStatus(inventory=true).getJSONObject("snapshot").getJSONArray("subscriptions").length()==0);passed++
            manager.close();manager=null;manager=create()
            check(manager.status().getBoolean("account_only")&&manager.subscriptionStatus(inventory=true).getJSONObject("snapshot").isNull("selected_subscription_id"));passed++
            check(manager.logout({false})=="SESSION_LOGGED_OUT"&&manager.subscriptionStatus(inventory=true).isNull("snapshot"));passed++
        } finally {
            manager?.close()
            KeyStore.getInstance("AndroidKeyStore").apply {load(null);deleteEntry("$alias-device");deleteEntry("$alias-state")}
            directory.listFiles()?.forEach {check(it.isFile);check(it.delete())};check(directory.delete())
        }
        passed
    }
}
