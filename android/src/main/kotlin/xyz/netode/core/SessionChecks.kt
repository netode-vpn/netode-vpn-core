package xyz.netode.core

import android.content.Context
import android.util.Base64
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.security.KeyStore
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/** Isolated journals/keys; never reads or changes the real session/profile. */
object SessionChecks {
    fun run(context: Context): Int=runBlocking {
        check(BuildConfig.DEBUG)
        val id=UUID.randomUUID().toString();val alias="netode-session-test-$id"
        val dir=context.noBackupFilesDir.resolve("session-test-$id").apply { mkdirs() };val file=dir.resolve("state.bin")
        var unix=System.currentTimeMillis()/1000
        val cancel=AtomicBoolean(false);val commit=AtomicBoolean(true)
        val results=HashMap<String,JSONObject>();val proofs=HashSet<String>();var calls=0;var drop=false;var cancelReply=false
        var refreshes=0
        fun secret(n: Int)=DeviceIdentity.encode(ByteArray(32) { n.toByte() })
        val wire=object: SessionWire {
            override fun execute(request: JSONObject,identity: DeviceIdentity): JSONObject {
                val operation=request.getString("operation")
                val method=if(operation=="profile") "GET" else "POST"
                val target="https://api.example/api/m/v1/"+when(operation) { "lab_login"->"auth/session";"refresh"->"auth/refresh";else->"profile" }
                val proof=identity.proof(method,target,request.getString("access"),"laboratory-public-nonce")
                val claims=JSONObject(String(Base64.decode(proof.split('.')[1],Base64.URL_SAFE or Base64.NO_WRAP)))
                check(proofs.add(claims.getString("jti")));calls++
                val key=request.getString("idempotency_key")
                val existing=results[key]
                val response=if(existing!=null) JSONObject(existing.toString()) else {
                    if(operation=="refresh") refreshes++
                    val header=JSONObject().put("typ","at+jwt").put("alg","EdDSA").put("kid","mobile-lab-session-1")
                    val payload=JSONObject().put("iss","urn:netode:mobile-api-lab").put("aud","netode-mobile-lab-profile")
                        .put("sub","lab-account").put("sid",secret(11)).put("iat",unix).put("exp",unix+900).put("scope","profile:read")
                        .put("cnf",JSONObject().put("jkt",identity.thumb))
                    val token=DeviceIdentity.encode(header.toString().toByteArray())+"."+DeviceIdentity.encode(payload.toString().toByteArray())+"."+DeviceIdentity.encode(ByteArray(64))
                    val body=JSONObject().put("access_token",token).put("refresh_token",secret(20+refreshes)).put("token_type","DPoP").put("expires_in",900)
                    JSONObject().put("code","OK").put("body",Base64.encodeToString(body.toString().toByteArray(),Base64.NO_WRAP)).also { results[key]=JSONObject(it.toString()) }
                }
                if(drop) { drop=false;return JSONObject().put("code","FETCH_UNAVAILABLE") }
                if(cancelReply) { cancelReply=false;cancel.set(true) }
                return response
            }
            override fun cancel() { }
        }
        fun create()=SessionManager(context,file,alias,wire,{unix},{_,_->"OK"},{commit.get()})
        var manager: SessionManager?=null;var passed=0
        try {
            manager=create();val thumb=manager!!.identity.thumb
            check(!manager!!.status().getBoolean("authenticated"));passed++
            check(manager!!.login(secret(9),"paid",{false})=="SESSION_UPDATED");passed++
            check(manager!!.status().getBoolean("authenticated") && !manager!!.status().toString().contains(secret(20)));passed++
            check(!String(file.readBytes(),Charsets.ISO_8859_1).contains(secret(20)));passed++
            drop=true;check(manager!!.refresh({false})=="FETCH_UNAVAILABLE");check(manager!!.status().getString("pending_operation")=="refresh");passed++
            manager!!.close();manager=null;manager=create();check(manager!!.identity.thumb==thumb);passed++
            unix+=75 // Original token iat may exceed the fresh-proof time window.
            check(manager!!.retry({false})=="SESSION_UPDATED" && refreshes==1);passed++
            unix+=840
            val before=refreshes
            (1..8).map { async { manager!!.refresh({false},force=false) } }.awaitAll()
            check(refreshes==before+1);passed++
            cancelReply=true
            try { manager!!.refresh({cancel.get()});error("CANCEL_COMMITTED") } catch(e: IllegalStateException) { check(e.message=="SESSION_CANCELLED") }
            check(manager!!.status().getString("pending_operation")=="refresh");passed++
            cancel.set(false);check(manager!!.retry({false})=="SESSION_UPDATED");passed++
            commit.set(false)
            try { manager!!.refresh({false});error("COMMIT_GATE_BYPASSED") } catch(e: IllegalStateException) { check(e.message=="SESSION_CANCELLED") }
            check(manager!!.status().getString("pending_operation")=="refresh");passed++
            commit.set(true);check(manager!!.retry({false})=="SESSION_UPDATED");passed++
            val proof=manager!!.identity.proof("GET","https://api.example/api/m/v1/profile","public-vector-access","public-vector-nonce")
            val vector=JSONObject().put("proof",proof).put("thumb",thumb).put("now",unix)
            val vectorFile=context.filesDir.resolve("lab/session-device-vector.json");vectorFile.parentFile!!.mkdirs();vectorFile.writeText(vector.toString(),Charsets.UTF_8)
            check(manager!!.identity.security in setOf("SOFTWARE","HARDWARE","TEE","STRONGBOX"));passed++
            manager!!.close();manager=null
            val original=file.readBytes();val bad=original.copyOf();bad[bad.lastIndex]=(bad.last().toInt() xor 1).toByte();file.writeBytes(bad)
            manager=create();try { manager!!.status();error("SESSION_CORRUPTION_ACCEPTED") } catch(_: androidx.datastore.core.CorruptionException) { passed++ }
            manager!!.close();manager=null;file.writeBytes(original)
            KeyStore.getInstance("AndroidKeyStore").apply { load(null);deleteEntry("$alias-device") }
            try { manager=create();error("DEVICE_KEY_RECREATED") } catch(e: IllegalStateException) { check(e.message=="SESSION_DEVICE_KEY_UNAVAILABLE");passed++ }
            check(file.readBytes().contentEquals(original));passed++
            check(calls>refreshes && proofs.size==calls)
            passed
        } finally {
            manager?.close()
            KeyStore.getInstance("AndroidKeyStore").apply { load(null);deleteEntry("$alias-device");deleteEntry("$alias-state") }
            dir.listFiles()?.forEach { check(it.isFile);check(it.delete()) };check(dir.delete())
        }
    }
}
