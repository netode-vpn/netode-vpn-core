package xyz.netode.core

import android.content.Context
import android.util.Base64
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.security.KeyStore
import java.util.UUID

/** Synthetic fixture; does not touch the real session, cache, CA or network. */
internal object StagingSessionChecks {
    fun run(context: Context): Int=runBlocking {
        check(BuildConfig.DEBUG)
        val alias="netode-stage-test-${UUID.randomUUID()}"
        val dir=context.noBackupFilesDir.resolve(alias).apply {mkdirs()};val file=dir.resolve("state.bin")
        val now=System.currentTimeMillis()/1000;var drop=true;var count=0;var passed=0
        val responses=HashMap<String,JSONObject>();val password="synthetic-private-stage-password"
        fun secret(n: Int)=DeviceIdentity.encode(ByteArray(32){n.toByte()})
        val wire=object: SessionWire {
            override fun cancel() { }
            override fun execute(request: JSONObject,identity: DeviceIdentity): JSONObject {
                check(request.getBoolean("_staging"));val op=request.getString("operation")
                val path=if(op=="staging_login") "session" else op
                identity.proof("POST","https://staging-api.netode.test/api/m/v1/auth/$path",request.getString("access"),"synthetic-nonce")
                if(op=="logout") return JSONObject().put("code","OK").put("body",Base64.encodeToString("{\"v\":1,\"status\":\"logged_out\"}".toByteArray(),Base64.NO_WRAP))
                if(op=="staging_login") check(request.getString("password")==password)
                val id=request.getString("idempotency_key")
                val response=responses[id] ?: run {
                    count++
                    val header=JSONObject().put("typ","at+jwt").put("alg","EdDSA").put("kid","mobile-staging-session-1")
                    val payload=JSONObject().put("iss","urn:netode:mobile-api-staging").put("aud","netode-mobile-staging-profile")
                        .put("sub","1").put("sid",secret(10)).put("iat",now).put("exp",now+300).put("scope","profile:read").put("cnf",JSONObject().put("jkt",identity.thumb))
                    val access=DeviceIdentity.encode(header.toString().toByteArray())+"."+DeviceIdentity.encode(payload.toString().toByteArray())+"."+DeviceIdentity.encode(ByteArray(64))
                    val body=JSONObject().put("access_token",access).put("refresh_token",secret(20+count)).put("token_type","DPoP").put("expires_in",300)
                    JSONObject().put("code","OK").put("body",Base64.encodeToString(body.toString().toByteArray(),Base64.NO_WRAP)).also {responses[id]=it}
                }
                if(drop) {drop=false;return JSONObject().put("code","FETCH_UNAVAILABLE")}
                return JSONObject(response.toString())
            }
        }
        fun create()=SessionManager(context,file,alias,wire,{now},{_,_->"OK"})
        var manager: SessionManager?=null
        try {
            manager=create();val thumb=manager!!.identity.thumb
            check(manager!!.stagingLogin("android@netode.invalid",password,"1",{false})=="FETCH_UNAVAILABLE");passed++
            check(manager!!.status().getString("pending_operation")=="staging_login");passed++
            check(!String(file.readBytes(),Charsets.ISO_8859_1).contains(password));passed++
            manager!!.close();manager=create();check(manager!!.identity.thumb==thumb);passed++
            check(manager!!.retry({false})=="SESSION_UPDATED" && count==1);passed++
            check(manager!!.refresh({false})=="SESSION_UPDATED" && count==2);passed++
            check(manager!!.logout({false})=="SESSION_LOGGED_OUT" && !manager!!.status().getBoolean("authenticated"));passed++
            drop=true;check(manager!!.stagingLogin("android@netode.invalid",password,"1",{false})=="FETCH_UNAVAILABLE")
            check(manager!!.abortLogin({false})=="SESSION_LOGIN_ABORTED" && manager!!.status().isNull("pending_operation"));passed++
            passed
        } finally {
            manager?.close()
            KeyStore.getInstance("AndroidKeyStore").apply {load(null);deleteEntry("$alias-device");deleteEntry("$alias-state")}
            dir.listFiles()?.forEach {check(it.isFile && it.delete())};check(dir.delete())
        }
    }
}
