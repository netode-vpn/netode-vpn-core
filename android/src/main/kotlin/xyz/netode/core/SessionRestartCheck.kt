package xyz.netode.core

import android.content.Context
import android.util.Base64
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.security.KeyStore
import java.security.MessageDigest

/** Durable test fixture across real :vpn death. Only dummy account/tokens. */
internal object SessionRestartCheck {
    fun run(context: Context,id: String,prepare: Boolean): JSONObject=runBlocking {
        check(BuildConfig.DEBUG && id.matches(Regex("[a-f0-9]{32}")))
        val dir=context.noBackupFilesDir.resolve("session-restart-$id")
        val meta=dir.resolve("checkpoint.json")
        val alias="netode-session-restart-$id"
        if(prepare) { check(!dir.exists());check(dir.mkdirs()) }
        val clock=if(prepare) System.currentTimeMillis()/1000 else JSONObject(meta.readText()).getLong("issued")
        var discard=prepare
        fun dummyToken(request: JSONObject,identity: DeviceIdentity): JSONObject {
            val method="POST";val target="https://api.example/api/m/v1/"+if(request.getString("operation")=="lab_login") "auth/session" else "auth/refresh"
            val proof=identity.proof(method,target,"","public-vector-nonce")
            check(proof.split('.').size==3)
            val key=request.getString("idempotency_key")
            val refresh=DeviceIdentity.encode(MessageDigest.getInstance("SHA-256").digest(("DUMMY-RESTART-FIXTURE:"+key).toByteArray()))
            val header="""{"typ":"at+jwt","alg":"EdDSA","kid":"mobile-lab-session-1"}"""
            val claims=JSONObject().put("iss","urn:netode:mobile-api-lab").put("aud","netode-mobile-lab-profile")
                .put("sub","lab-account").put("sid",DeviceIdentity.encode(ByteArray(32){33})).put("iat",clock).put("exp",clock+900)
                .put("scope","profile:read").put("cnf",JSONObject().put("jkt",identity.thumb))
            val access=DeviceIdentity.encode(header.toByteArray())+"."+DeviceIdentity.encode(claims.toString().toByteArray())+"."+DeviceIdentity.encode(ByteArray(64))
            val body=JSONObject().put("access_token",access).put("refresh_token",refresh).put("token_type","DPoP").put("expires_in",900)
            if(discard && request.getString("operation")=="refresh") { discard=false;return JSONObject().put("code","FETCH_UNAVAILABLE") }
            return JSONObject().put("code","OK").put("body",Base64.encodeToString(body.toString().toByteArray(),Base64.NO_WRAP))
        }
        val wire=object: SessionWire {
            override fun execute(request: JSONObject,identity: DeviceIdentity)=dummyToken(request,identity)
            override fun cancel() { }
        }
        val manager=SessionManager(context,dir.resolve("state.bin"),alias,wire,{System.currentTimeMillis()/1000},{_,_->"OK"})
        try {
            if(prepare) {
                check(manager.login(DeviceIdentity.encode(ByteArray(32){7}),"paid",{false})=="SESSION_UPDATED")
                check(manager.refresh({false})=="FETCH_UNAVAILABLE")
                meta.writeText(JSONObject().put("issued",clock).put("digest",manager.debugJournalDigest()).put("thumb",manager.identity.thumb).toString(),Charsets.UTF_8)
                JSONObject().put("prepared",true)
            } else {
                val expected=JSONObject(meta.readText())
                check(manager.identity.thumb==expected.getString("thumb") && manager.debugJournalDigest()==expected.getString("digest"))
                check(manager.status().getString("pending_operation")=="refresh")
                check(manager.retry({false})=="SESSION_UPDATED")
                check(manager.status().isNull("pending_operation") && manager.status().getBoolean("authenticated"))
                JSONObject().put("journal_survived",true).put("device_key_survived",true).put("pending_refresh_resumed",true)
            }
        } finally {
            manager.close()
            if(!prepare) {
                KeyStore.getInstance("AndroidKeyStore").apply { load(null);deleteEntry("$alias-device");deleteEntry("$alias-state") }
                dir.listFiles()?.forEach { check(it.isFile);check(it.delete()) };check(dir.delete())
            }
        }
    }
}
