package xyz.netode.core

import android.content.Context
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.security.MessageDigest

/** Private QA only. Fails sockets or discards a real successful response. */
internal object SessionSocketGate {
    private fun hash(value: String)=MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
        .joinToString("") {"%02x".format(it)}
    @Synchronized fun beforeSocket(context: Context, operation: String, operationKey: String, thumb: String) {
        if (!SessionFaultScope.packageAllowed(context.packageName)) return
        val directory=context.noBackupFilesDir.resolve("core")
        if (!SessionFaultScope.enabled(context.packageName,directory.resolve("session-socket-observation.enabled").isFile)) return
        val policy=directory.resolve("session-socket-fault.json")
        val selected=if(policy.exists()) {
            check(policy.length() in 1..256)
            val value=JSONObject(policy.readText(Charsets.UTF_8))
            check(value.length()==2 && value.getInt("v")==1)
            value.getString("operation").also {check(it in setOf("password_login","account_login","profile","subscription","subscriptions","password_login_response")||
                SessionFaultScope.checkout(context.packageName)&&it in setOf("refresh","refresh_response","checkout_link_response","checkout_resume_response","checkout_link","checkout_status","checkout_resume","billing_plans","billing_quote"))}
        } else null
        val blocked=selected==operation
        val store=AtomicFile(directory.resolve("session-socket-observation.json"))
        val rows=if(store.baseFile.exists()) {
            val raw=store.readFully()
            check(raw.size<=16384)
            JSONObject(String(raw,Charsets.UTF_8)).getJSONArray("requests")
        } else JSONArray()
        val keyHash=hash(operationKey)
        val thumbHash=hash(thumb)
        val entry=(0 until rows.length()).map {rows.getJSONObject(it)}.firstOrNull {
            it.getString("operation")==operation && it.getString("key_sha256")==keyHash && it.getString("thumb_sha256")==thumbHash
        } ?: JSONObject().put("operation",operation).put("key_sha256",keyHash).put("thumb_sha256",thumbHash)
            .put("blocked_sockets",0).put("allowed_sockets",0).also {check(rows.length()<16);rows.put(it)}
        val counter=if(blocked) "blocked_sockets" else "allowed_sockets"
        entry.put(counter,entry.getInt(counter)+1)
        val raw=JSONObject().put("v",1).put("requests",rows).toString().toByteArray(Charsets.UTF_8)
        val output=store.startWrite()
        try {output.write(raw);store.finishWrite(output)}
        catch(failure: Exception) {store.failWrite(output);throw failure}
        if(blocked) throw IOException("LAB_SESSION_SOCKET_BLOCKED")
    }

    @Synchronized fun afterResponse(context: Context, operation: String, operationKey: String, thumb: String, result: JSONObject): JSONObject {
        val checkout=SessionFaultScope.checkout(context.packageName)&&operation in setOf("checkout_link","checkout_resume")
        val refresh=SessionFaultScope.checkout(context.packageName)&&operation=="refresh"
        val quote=SessionFaultScope.checkout(context.packageName)&&operation=="billing_quote"
        val expiryClock=SessionFaultScope.checkout(context.packageName)&&operation=="checkout_status"&&
            context.noBackupFilesDir.resolve("core/session-expiry-clock.enabled").isFile
        if(!SessionFaultScope.packageAllowed(context.packageName) ||
            operation !in setOf("password_login","account_login")&&!checkout&&!refresh&&!quote&&!expiryClock || result.getString("code")!="OK"&&!quote) return result
        val directory=context.noBackupFilesDir.resolve("core")
        if (!SessionFaultScope.enabled(context.packageName,directory.resolve("session-socket-observation.enabled").isFile)) return result
        val policy=directory.resolve("session-socket-fault.json")
        val discard=if(quote||expiryClock) false else if(policy.exists()) {
            check(policy.length() in 1..256)
            val value=JSONObject(policy.readText(Charsets.UTF_8));check(value.length()==2&&value.getInt("v")==1)
            value.getString("operation")==when {checkout->operation+"_response";refresh->"refresh_response";else->"password_login_response"}
        } else false
        val store=AtomicFile(directory.resolve("session-response-observation.json"))
        val rows=if(store.baseFile.exists()) {
            val raw=store.readFully();check(raw.size<=16384)
            JSONObject(String(raw,Charsets.UTF_8)).getJSONArray("responses")
        } else JSONArray()
        check(rows.length()<8)
        if(expiryClock) {
            val body=android.util.Base64.decode(result.getString("body"),android.util.Base64.NO_WRAP)
            val entry=try {
                val value=JSONObject(String(body,Charsets.UTF_8))
                val elapsed=android.os.SystemClock.elapsedRealtime();val wall=System.currentTimeMillis()
                val core=CoreRuntime.currentTime();val after=android.os.SystemClock.elapsedRealtime()
                JSONObject().put("operation","checkout_status").put("code","OK").put("discarded",false)
                    .put("checkout_sha256",hash(value.getString("checkout_id"))).put("observed_at",value.getLong("observed_at"))
                    .put("core_time_at_response",core).put("elapsed_at_response_ms",elapsed)
                    .put("elapsed_after_clock_read_ms",after).put("wall_at_response_ms",wall)
            } finally {body.fill(0)}
            rows.put(entry)
            val output=store.startWrite()
            try {output.write(JSONObject().put("v",1).put("responses",rows).toString().toByteArray(Charsets.UTF_8));store.finishWrite(output)}
            catch(failure: Exception) {store.failWrite(output);throw failure}
            return result
        }
        if(quote) {
            val entry=JSONObject().put("operation","billing_quote").put("code",result.getString("code"))
                .put("validation_code",result.optString("validation_code")).put("discarded",false)
                .put("core_time_at_response",runCatching {CoreRuntime.currentTime()}.getOrNull()?:JSONObject.NULL)
                .put("wall_time_at_response",System.currentTimeMillis()/1000)
            if(result.getString("code")=="OK") {
                val body=android.util.Base64.decode(result.getString("body"),android.util.Base64.NO_WRAP)
                try {
                    val value=JSONObject(String(body,Charsets.UTF_8))
                    entry.put("observed_at",value.getLong("observed_at")).put("expires_at",value.getLong("expires_at"))
                } finally {body.fill(0)}
            }
            rows.put(entry)
            val output=store.startWrite()
            try {output.write(JSONObject().put("v",1).put("responses",rows).toString().toByteArray(Charsets.UTF_8));store.finishWrite(output)}
            catch(failure: Exception) {store.failWrite(output);throw failure}
            return result
        }
        val raw=android.util.Base64.decode(result.getString("body"),android.util.Base64.NO_WRAP)
        try {
            val tokens=JSONObject(String(raw,Charsets.UTF_8))
            if(checkout) {
                rows.put(JSONObject().put("operation",operation).put("key_sha256",hash(operationKey)).put("thumb_sha256",hash(thumb))
                    .put("checkout_sha256",hash(tokens.getString("checkout_id"))).put("discarded",discard).put("elapsed_ms",android.os.SystemClock.elapsedRealtime()))
            } else {
            try {
                val claimsRaw=android.util.Base64.decode(tokens.getString("access_token").split('.')[1],android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP)
                val sessionHash=try {hash(JSONObject(String(claimsRaw,Charsets.UTF_8)).getString("sid"))} finally {claimsRaw.fill(0)}
                rows.put(JSONObject().put("key_sha256",hash(operationKey)).put("thumb_sha256",hash(thumb))
                    .put("session_sha256",sessionHash).put("refresh_sha256",hash(tokens.getString("refresh_token")))
                    .put("body_sha256",MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") {"%02x".format(it)})
                    .put("discarded",discard).put("elapsed_ms",android.os.SystemClock.elapsedRealtime()).apply {if(refresh)put("operation","refresh")})
            } finally {tokens.remove("access_token");tokens.remove("refresh_token")}
            }
        } finally {raw.fill(0)}
        val output=store.startWrite()
        try {output.write(JSONObject().put("v",1).put("responses",rows).toString().toByteArray(Charsets.UTF_8));store.finishWrite(output)}
        catch(failure: Exception) {store.failWrite(output);throw failure}
        if(!discard) return result
        result.remove("body")
        return JSONObject().put("code","FETCH_UNAVAILABLE")
    }
}
