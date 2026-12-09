package xyz.netode.core

import android.content.Context
import android.util.Base64
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.security.KeyStore
import java.util.UUID

/** Isolated production-protocol journal checks, without real accounts or network. */
internal object BackendSessionChecks {
    fun run(context: Context): Int=runBlocking {
        check(BuildConfig.DEBUG)
        val alias="netode-backend-test-${UUID.randomUUID()}"
        val dir=context.noBackupFilesDir.resolve(alias).apply {mkdirs()};val file=dir.resolve("state.bin")
        val now=System.currentTimeMillis()/1000;var drop=true;var count=0;var passed=0;var wrongRealm=false
        val responses=HashMap<String,JSONObject>();val password="12345678"
        var vpnStopped = false
        var logoutCalls = 0
        var clearedProfiles = 0
        fun secret(n: Int)=DeviceIdentity.encode(ByteArray(32){n.toByte()})
        val wire=object: SessionWire {
            override fun cancel() { }
            override fun execute(request: JSONObject,identity: DeviceIdentity): JSONObject {
                check(request.getString("_realm")=="production" && !request.has("_staging"))
                val op=request.getString("operation")
                if(op=="profile") return JSONObject().put("code","OK").put("body",Base64.encodeToString("{}".toByteArray(),Base64.NO_WRAP))
                if (op == "logout") {
                    check(vpnStopped && clearedProfiles == 0)
                    vpnStopped = false
                    logoutCalls++
                    return JSONObject().put("code", if (logoutCalls == 1) "FETCH_UNAVAILABLE" else "OK")
                }
                if(op=="password_login") check(request.getString("password")==password && request.getString("subscription_id").isEmpty())
                val id=request.getString("idempotency_key")
                val response=responses[id] ?: run {
                    count++
                    val header=JSONObject().put("typ","at+jwt").put("alg","EdDSA").put("kid",if(wrongRealm) "mobile-staging-session-1" else "mobile-session-v1")
                    val payload=JSONObject().put("iss",if(wrongRealm) "urn:netode:mobile-api-staging" else "urn:netode:mobile-api").put("aud",if(wrongRealm) "netode-mobile-staging-profile" else "netode-mobile-profile")
                        .put("sub","1").put("sid",secret(10)).put("iat",now).put("exp",now+300).put("scope","profile:read").put("cnf",JSONObject().put("jkt",identity.thumb))
                    val access=DeviceIdentity.encode(header.toString().toByteArray())+"."+DeviceIdentity.encode(payload.toString().toByteArray())+"."+DeviceIdentity.encode(ByteArray(64))
                    val body=JSONObject().put("access_token",access).put("refresh_token",secret(20+count)).put("token_type","DPoP").put("expires_in",300)
                    JSONObject().put("code","OK").put("body",Base64.encodeToString(body.toString().toByteArray(),Base64.NO_WRAP)).also {responses[id]=it}
                }
                if(drop) {drop=false;return JSONObject().put("code","FETCH_UNAVAILABLE")}
                return JSONObject(response.toString())
            }
        }
        var installed=0
        fun create()=SessionManager(context,file,alias,wire,{now},{_,scope->
            val expected=JSONObject(String(scope,Charsets.UTF_8))
            check(expected.getString("account_scope")=="1" && expected.getString("profile_variant")=="singbox-v1")
            installed++;"OK"
        }, clearSessionProfile = { clearedProfiles++ }, stopVpnBeforeLogout = { vpnStopped = true })
        var manager: SessionManager?=null
        try {
            manager=create();val thumb=manager!!.identity.thumb
            check(manager!!.passwordLogin("account@example.org",password,"",{false})=="FETCH_UNAVAILABLE");passed++
            check(manager!!.status().getString("pending_operation")=="password_login");passed++
            check(!String(file.readBytes(),Charsets.ISO_8859_1).contains(password));passed++
            manager!!.close();manager=create();check(manager!!.identity.thumb==thumb);passed++
            check(manager!!.retry({false})=="SESSION_UPDATED" && count==1);passed++
            manager!!.close();manager=create()
            check(manager!!.refresh({false})=="SESSION_UPDATED" && count==2);passed++
            check(manager!!.profile({false})=="OK" && installed==1);passed++
            check(manager!!.logout({false}) == "FETCH_UNAVAILABLE" && logoutCalls == 1 && clearedProfiles == 0)
            check(manager!!.status().getString("pending_operation") == "logout");passed++
            manager!!.close();manager=create()
            check(manager!!.retry({false}) == "SESSION_LOGGED_OUT" && logoutCalls == 2 && clearedProfiles == 2)
            check(!manager!!.status().getBoolean("authenticated"));passed++
            wrongRealm=true
            var rejected=false
            try {manager!!.passwordLogin("account@example.org",password,"",{false})} catch(_: Exception) {rejected=true}
            check(rejected && !manager!!.status().getBoolean("authenticated"));passed++
            check(manager!!.abortLogin({false})=="SESSION_LOGIN_ABORTED" && manager!!.status().isNull("pending_operation"));passed++
            passed
        } finally {
            manager?.close()
            KeyStore.getInstance("AndroidKeyStore").apply {load(null);deleteEntry("$alias-device");deleteEntry("$alias-state")}
            dir.listFiles()?.forEach {check(it.isFile && it.delete())};check(dir.delete())
        }
    }
}
