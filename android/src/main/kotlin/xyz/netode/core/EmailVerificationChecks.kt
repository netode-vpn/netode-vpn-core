package xyz.netode.core

import android.content.Context
import android.util.Base64
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.security.KeyStore
import java.util.UUID

/** Offline checks with independent encrypted files/keys and a synthetic transport. */
internal object EmailVerificationChecks {
    fun run(context: Context): Int=runBlocking {
        check(BuildConfig.DEBUG&&context.packageName=="xyz.netode.app.dev.checkoute2e")
        val alias="netode-email-test-${UUID.randomUUID()}"
        val dir=context.noBackupFilesDir.resolve(alias).apply {check(mkdirs())};val file=dir.resolve("state.bin")
        var unix=System.currentTimeMillis()/1000;var verified=false;var dropRegistration=true;var dropMail=true
        var cancelReply=false;var cancelled=false;var badReceipt=false;var rollback=false;var allowCommit=true
        var registrations=0;var sends=0;var refreshes=0;var passed=0
        var limited=false;var statusCalls=0
        val receipts=HashMap<String,JSONObject>();val registrationResults=HashMap<String,JSONObject>()
        fun secret(n: Int)=DeviceIdentity.encode(ByteArray(32){n.toByte()})
        fun encoded(value: JSONObject)=JSONObject().put("code","OK").put("body",Base64.encodeToString(value.toString().toByteArray(),Base64.NO_WRAP))
        fun tokens(identity: DeviceIdentity): JSONObject {
            val header=JSONObject().put("typ","at+jwt").put("alg","EdDSA").put("kid","mobile-session-v1")
            val payload=JSONObject().put("iss","urn:netode:mobile-api").put("aud","netode-mobile-profile")
                .put("sub","1").put("sid",secret(10)).put("iat",unix).put("exp",unix+300)
                .put("scope","account:read").put("cnf",JSONObject().put("jkt",identity.thumb))
            val token=DeviceIdentity.encode(header.toString().toByteArray())+"."+DeviceIdentity.encode(payload.toString().toByteArray())+"."+DeviceIdentity.encode(ByteArray(64))
            return encoded(JSONObject().put("access_token",token).put("refresh_token",secret(20+refreshes)).put("token_type","DPoP").put("expires_in",300))
        }
        val wire=object: SessionWire {
            override fun cancel() {}
            override fun execute(request: JSONObject,identity: DeviceIdentity): JSONObject {
                check(request.getString("_realm")=="production")
                return when(request.getString("operation")) {
                    "register" -> {
                        check(request.getString("email")=="test@example.org"&&request.getString("password")=="synthetic-password")
                        val key=request.getString("idempotency_key")
                        val response=registrationResults[key]?:tokens(identity).also {registrations++;registrationResults[key]=it}
                        if(dropRegistration) {dropRegistration=false;JSONObject().put("code","FETCH_UNAVAILABLE")} else JSONObject(response.toString())
                    }
                    "refresh" -> {refreshes++;tokens(identity)}
                    "logout" -> JSONObject().put("code","OK")
                    "account_info" -> {
                        statusCalls++
                        if(limited)JSONObject().put("code","RATE_LIMITED").put("retry_after_seconds",60)
                        else encoded(JSONObject().put("v",1).put("account_scope","1").put("device_key_thumbprint",identity.thumb)
                        .put("observed_at",if(rollback)unix-1 else unix).put("email","test@example.org")
                        .put("email_verified",verified).put("mail_state","accepted").put("trial_offer_available",false))
                    }
                    "email_resend" -> {
                        val key=request.getString("idempotency_key")
                        val receipt=receipts[key]?:JSONObject().put("v",1).put("account_scope","1").put("device_key_thumbprint",identity.thumb)
                            .put("operation_key",key).put("mail_state","accepted").put("email_verified",false).also {sends++;receipts[key]=it}
                        if(dropMail) {dropMail=false;JSONObject().put("code","FETCH_UNAVAILABLE")}
                        else {
                            val value=JSONObject(receipt.toString())
                            if(badReceipt)value.put("operation_key",secret(55))
                            if(cancelReply) {cancelReply=false;cancelled=true}
                            encoded(value)
                        }
                    }
                    else -> error("Unexpected operation")
                }
            }
        }
        var owned: SessionManager?=null
        fun create()=SessionManager(context,file,alias,wire,{unix},{_,_->error("Email flow tried to install a profile")},{allowCommit}).also {owned=it}
        try {
            var manager=create();val thumb=manager.identity.thumb
            check(manager.register("test@example.org","synthetic-password","",{false})=="FETCH_UNAVAILABLE");passed++
            check(manager.status().getString("pending_operation")=="register"&&registrations==1);passed++
            manager.close();manager=create();check(manager.identity.thumb==thumb);passed++
            check(manager.retry({false})=="SESSION_ACCOUNT_UPDATED"&&registrations==1);passed++
            check(manager.accountInfo(false,{false})=="OK"&&!manager.accountStatus().getJSONObject("snapshot").getBoolean("email_verified"));passed++
            limited=true;check(manager.accountInfo(false,{false})=="RATE_LIMITED");limited=false;passed++
            val callsBefore=statusCalls
            check(manager.accountInfo(false,{false})=="RATE_LIMITED"&&manager.accountInfo(true,{false})=="RATE_LIMITED"&&statusCalls==callsBefore&&sends==0);passed++
            unix+=61
            check(manager.accountInfo(true,{false})=="FETCH_UNAVAILABLE"&&sends==1);passed++
            check(manager.status().isNull("pending_operation")&&manager.accountStatus().getBoolean("pending"));passed++
            val encrypted=dir.resolve("state.bin.email").readBytes().toString(Charsets.ISO_8859_1)
            check(!encrypted.contains("test@example.org")&&receipts.keys.none {encrypted.contains(it)});passed++
            manager.close();manager=create()
            unix+=245;check(manager.accountInfo(true,{false})=="SESSION_REFRESH_REQUIRED"&&manager.accountStatus().getBoolean("pending"));passed++
            check(manager.refresh({false})=="SESSION_ACCOUNT_UPDATED"&&refreshes==1);passed++
            check(manager.accountInfo(true,{false})=="OK"&&sends==1&&!manager.accountStatus().getBoolean("pending"));passed++
            check(manager.accountInfo(true,{false})=="RATE_LIMITED"&&sends==1);passed++
            unix+=61;cancelReply=true
            try {manager.accountInfo(true,{cancelled});error("Cancellation accepted a receipt")} catch(e: IllegalStateException) {check(e.message=="SESSION_CANCELLED")}
            check(sends==2&&manager.accountStatus().getBoolean("pending"));passed++
            manager.close();manager=create();cancelled=false;badReceipt=true
            check(runCatching {manager.accountInfo(true,{false})}.isFailure&&manager.accountStatus().getBoolean("pending")&&sends==2);passed++
            badReceipt=false;allowCommit=false
            check(runCatching {manager.accountInfo(true,{false})}.isFailure&&manager.accountStatus().getBoolean("pending")&&sends==2);passed++
            allowCommit=true;check(manager.accountInfo(true,{false})=="OK"&&sends==2);passed++
            check(manager.accountInfo(false,{false})=="OK");rollback=true
            check(runCatching {manager.accountInfo(false,{false})}.isFailure);passed++
            rollback=false;verified=true
            check(manager.accountInfo(false,{false})=="OK"&&manager.accountStatus().getJSONObject("snapshot").getBoolean("email_verified"));passed++
            check(manager.logout({false})=="SESSION_LOGGED_OUT"&&manager.accountStatus().isNull("snapshot"));passed++
            passed
        } catch(e: Exception) {
            val output=context.cacheDir.resolve("ui-review/email-native-failure.json")
            output.parentFile!!.mkdirs()
            output.writeText(JSONObject().put("completed_checks",passed).put("failure_class",e.javaClass.simpleName).toString(),Charsets.UTF_8)
            throw e
        } finally {
            owned?.close()
            KeyStore.getInstance("AndroidKeyStore").apply {load(null)
                for(suffix in listOf("-device","-state","-email-state","-checkout-state"))deleteEntry(alias+suffix)
            }
            dir.listFiles()?.forEach {check(it.isFile&&it.delete())};check(dir.delete())
        }
    }
}
