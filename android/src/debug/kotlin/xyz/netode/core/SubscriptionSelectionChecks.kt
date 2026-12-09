package xyz.netode.core

import android.content.Context
import android.util.Base64
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.security.KeyStore
import java.security.MessageDigest
import java.util.UUID

/** Local fixtures: token syntax, encrypted journal, and interrupted final commit. No network/VPN. */
internal object SubscriptionSelectionChecks {
    fun run(context: Context): Int=runBlocking {
        check(BuildConfig.DEBUG)
        val alias="netode-selection-check-${UUID.randomUUID()}"
        val dir=context.noBackupFilesDir.resolve(alias).apply {check(mkdirs())};val file=dir.resolve("session.bin")
        var now=2000000000L;var selected="";var allowed=false;var deny=false;var profileFails=true;var interrupt=false
        var selections=0;var refreshes=0;var installs=0;var passed=0;var discardSelection=false
        fun profileStore()=CoreSecureStore(context,dir.resolve("profile.bin"),"$alias-profile","selection-profile-fixture",
            tag={MessageDigest.getInstance("SHA-256").digest("local-selection-fixture".toByteArray())})
        var savedProfile=profileStore()
        fun receipt(): JSONObject?=runBlocking {
            val raw=savedProfile.read()
            try {if(raw.isEmpty()) null else JSONObject(String(raw,Charsets.UTF_8)).getJSONObject("selection")}
            finally {raw.fill(0)}
        }
        val wire=object: SessionWire {
            override fun cancel() {}
            override fun execute(request: JSONObject,identity: DeviceIdentity): JSONObject {
                val op=request.getString("operation")
                if(op=="logout") return JSONObject().put("code","OK")
                if(op=="select") {selections++;if(deny) return JSONObject().put("code","ACCESS_DENIED");selected=request.getString("subscription_id")}
                if(op=="select"&&discardSelection) return JSONObject().put("code","FETCH_UNAVAILABLE")
                if(op=="profile") {
                    check(request.getString("_profile_variant")=="singbox-sub-$selected-v1")
                    return if(profileFails) JSONObject().put("code","FETCH_UNAVAILABLE") else JSONObject().put("code","OK").put("body",Base64.encodeToString("{}".toByteArray(),Base64.NO_WRAP))
                }
                if(op=="refresh") refreshes++
                check(op in setOf("password_login","select","refresh"))
                val h=DeviceIdentity.encode("""{"typ":"at+jwt","alg":"EdDSA","kid":"mobile-session-v1"}""".toByteArray())
                val c=JSONObject().put("iss","urn:netode:mobile-api").put("aud","netode-mobile-profile").put("sub","1")
                    .put("sid",DeviceIdentity.encode(ByteArray(32){9})).put("iat",now).put("exp",now+300)
                    .put("scope",if(selected.isEmpty()) "profile:read" else "profile:subscription:$selected").put("cnf",JSONObject().put("jkt",identity.thumb))
                val body=JSONObject().put("access_token",h+"."+DeviceIdentity.encode(c.toString().toByteArray())+"."+DeviceIdentity.encode(ByteArray(64)))
                    .put("refresh_token",DeviceIdentity.encode(ByteArray(32){11})).put("token_type","DPoP").put("expires_in",300)
                return JSONObject().put("code","OK").put("body",Base64.encodeToString(body.toString().toByteArray(),Base64.NO_WRAP))
            }
        }
        fun create()=SessionManager(context,file,alias,wire,{now},{_,_->error("Legacy installation must not run")},
            installSelected={body,scope,binding ->
                check(JSONObject(String(scope,Charsets.UTF_8)).getString("profile_variant")=="singbox-sub-2-v1")
                installs++
                runBlocking {savedProfile.update {JSONObject().put("fixture_profile",JSONObject(String(body,Charsets.UTF_8)))
                    .put("selection",binding).toString().toByteArray()}.fill(0)}
                if(interrupt) error("Simulated interruption after durable profile commit")
                "OK"
            },selectedReceipt={receipt()},canSelect={allowed})
        var manager: SessionManager?=null
        try {
            manager=create();check(manager.passwordLogin("fixture@example.org","fixture-password","",{false})=="SESSION_UPDATED")
            val proof=manager.identity.proof("POST","https://api.netode.test/api/m/v1/auth/select","fixture-access","fixture-nonce")
            val claims=JSONObject(String(Base64.decode(proof.split('.')[1],Base64.URL_SAFE or Base64.NO_WRAP),Charsets.UTF_8))
            check(claims.getString("htm")=="POST"&&claims.getString("htu")=="https://api.netode.test/api/m/v1/auth/select")
            for((method,target) in listOf("GET" to "https://api.netode.test/api/m/v1/auth/select","POST" to "https://api.netode.test/api/m/v1/auth/select?other=1")) {
                var blocked=false;try {manager.identity.proof(method,target,"fixture-access","fixture-nonce")} catch(_: Exception) {blocked=true};check(blocked)
            };passed++
            var rejected=false;try {manager.selectSubscription("2",{false})} catch(_: Exception) {rejected=true}
            check(rejected&&selections==0&&installs==0&&manager.status().isNull("pending_operation"));passed++
            allowed=true;deny=true
            check(manager.selectSubscription("2",{false})=="ACCESS_DENIED"&&manager.status().isNull("pending_operation")&&installs==0);passed++
            deny=false
            check(manager.selectSubscription("2",{false})=="FETCH_UNAVAILABLE"&&manager.status().getString("pending_operation")=="select"&&installs==0);passed++
            val before=selections;manager.close();manager=null;now+=301;manager=create()
            check(manager.status().getString("pending_operation")=="select");passed++
            profileFails=false;interrupt=true
            rejected=false;try {manager.retry({false})} catch(_: Exception) {rejected=true}
            check(rejected&&receipt()!=null&&installs==1&&refreshes==1&&selections==before);passed++
            // Recreate before status(): completion must come from the separate
            // durable profile receipt, never a remembered successful response.
            manager.close();manager=null;savedProfile.close()
            val encrypted=dir.resolve("profile.bin").readBytes()
            check(!String(encrypted,Charsets.ISO_8859_1).contains("subscription_id"));encrypted.fill(0);passed++
            savedProfile=profileStore();interrupt=false;manager=create()
            val state=manager.status();check(state.getBoolean("authenticated")&&state.isNull("pending_operation"));passed++
            check(manager.retry({false})=="SESSION_SUBSCRIPTION_SELECTED"&&installs==1&&selections==before&&refreshes==1);passed++
            discardSelection=true
            check(manager.selectSubscription("3",{false})=="FETCH_UNAVAILABLE")
            check(manager.logout({false})=="SESSION_LOGGED_OUT"&&!manager.status().getBoolean("authenticated")&&manager.status().isNull("pending_operation")&&installs==1);passed++
        } finally {
            manager?.close()
            savedProfile.close()
            KeyStore.getInstance("AndroidKeyStore").apply {load(null);deleteEntry("$alias-device");deleteEntry("$alias-state");deleteEntry("$alias-profile")}
            dir.listFiles()?.forEach {check(it.isFile);check(it.delete())};check(dir.delete())
        }
        passed
    }
}
