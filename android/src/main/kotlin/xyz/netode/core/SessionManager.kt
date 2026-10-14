package xyz.netode.core

import android.content.Context
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import xyz.netode.netapi.Netapi
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom

/** Private transport result and credentials never go to UI/job-status IPC. */
internal interface SessionWire {
    fun execute(request: JSONObject, identity: DeviceIdentity): JSONObject
    fun cancel()
}

/** One actor per :vpn. The encrypted journal precedes EVERY mutating request. */
internal class SessionManager(context: Context, val file: File, alias: String,
    private val wire: SessionWire, private val now: () -> Long,
    private val install: (ByteArray, ByteArray) -> String,
    private val commit: () -> Boolean = { true }) {
    private val lock=Mutex()
    val identity=DeviceIdentity(context,"$alias-device",create=!file.exists(),now=now)
    private val store=CoreSecureStore(context,file,"$alias-state","netode-mobile-session",
        tag={ MessageDigest.getInstance("SHA-256").digest(identity.thumb.toByteArray()) })
    private fun empty()=JSONObject().put("v",1).put("thumb",identity.thumb).put("tokens",JSONObject.NULL)
        .put("pending",JSONObject.NULL).put("reauth",false).put("cooldown",0)
    private suspend fun read(): JSONObject {
        val raw=store.read()
        try {
            if (raw.isEmpty()) return empty()
            val result=JSONObject(String(raw,Charsets.UTF_8))
            check(result.length()==6 && result.getInt("v")==1 && result.getString("thumb")==identity.thumb) { "SESSION_STATE_INVALID" }
            return result
        } finally { raw.fill(0) }
    }
    private suspend fun save(value: JSONObject) { store.update { value.toString().toByteArray() }.fill(0) }
    fun status(): JSONObject=runBlocking { lock.withLock {
        val s=read();JSONObject().put("authenticated",!s.isNull("tokens") && !s.getBoolean("reauth"))
            .put("reauth_required",s.getBoolean("reauth")).put("pending_operation",if(s.isNull("pending")) JSONObject.NULL else s.getJSONObject("pending").getString("kind"))
            .put("key_security",identity.security)
    } }
    fun login(grant: String, subscription: String, cancelled: ()->Boolean): String=runBlocking { lock.withLock {
        val s=read();check(s.isNull("tokens")) { "SESSION_ALREADY_EXISTS" };check(s.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        check(!cancelled()) { "SESSION_CANCELLED" }
        s.put("pending",JSONObject().put("kind","lab_login").put("key",secret()).put("grant",grant).put("subscription_id",subscription))
        save(s);perform(s,cancelled)
    } }
    fun stagingLogin(email: String,password: String,subscription: String,cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        check(BuildConfig.DEBUG);val s=read();check(s.isNull("tokens")) {"SESSION_ALREADY_EXISTS"};check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"}
        check(!cancelled()) {"SESSION_CANCELLED"}
        s.put("pending",JSONObject().put("kind","staging_login").put("key",secret()).put("grant","").put("subscription_id",subscription).put("email",email).put("password",password))
        save(s);perform(s,cancelled)
    }}
    fun passwordLogin(email: String,password: String,subscription: String,cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        check(BuildConfig.DEBUG);val s=read();check(s.isNull("tokens")) {"SESSION_ALREADY_EXISTS"};check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"}
        check(!cancelled()) {"SESSION_CANCELLED"}
        s.put("pending",JSONObject().put("kind","password_login").put("key",secret()).put("grant","").put("subscription_id",subscription).put("email",email).put("password",password))
        save(s);perform(s,cancelled)
    }}
    fun logout(cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        val s=read();check(!s.isNull("tokens")) {"SESSION_REQUIRED"};check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"}
        check(!cancelled()) {"SESSION_CANCELLED"}
        s.put("pending",JSONObject().put("kind","logout").put("key",secret()).put("grant","").put("subscription_id",""));save(s);perform(s,cancelled)
    }}
    fun abortLogin(cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        val s=read();check(s.isNull("tokens")) {"SESSION_ALREADY_EXISTS"}
        check(!s.isNull("pending") && s.getJSONObject("pending").getString("kind") in setOf("staging_login","lab_login","password_login")) {"SESSION_NO_PENDING_OPERATION"}
        check(!cancelled() && commit()) {"SESSION_CANCELLED"}
        // Explicitly forget an abandoned login's encrypted credentials without
        // changing device identity, paid cache, roots or sequence checkpoints.
        s.put("pending",JSONObject.NULL).put("reauth",true).put("cooldown",0);save(s);"SESSION_LOGIN_ABORTED"
    }}
    fun refresh(cancelled: ()->Boolean, force: Boolean=true): String=runBlocking { lock.withLock {
        val s=read();check(!s.isNull("tokens") && !s.getBoolean("reauth")) { "SESSION_REQUIRED" }
        if (!s.isNull("pending")) { check(s.getJSONObject("pending").getString("kind")=="refresh") { "SESSION_OPERATION_PENDING" };return@withLock perform(s,cancelled) }
        if (!force && s.getJSONObject("tokens").getLong("expires")>now()+60) return@withLock "SESSION_UNCHANGED"
        check(!cancelled()) { "SESSION_CANCELLED" }
        s.put("pending",JSONObject().put("kind","refresh").put("key",secret()).put("grant","").put("subscription_id",""))
        save(s);perform(s,cancelled)
    } }
    fun retry(cancelled: ()->Boolean): String=runBlocking { lock.withLock {
        val s=read();check(!s.isNull("pending")) { "SESSION_NO_PENDING_OPERATION" };perform(s,cancelled)
    } }
    private suspend fun perform(s: JSONObject,cancelled: ()->Boolean): String {
        check(s.getLong("cooldown")<=now()) { "RATE_LIMITED" }
        check(!cancelled()) { "SESSION_CANCELLED" }
        val p=s.getJSONObject("pending");val t=if(s.isNull("tokens")) null else s.getJSONObject("tokens")
        val kind=p.getString("kind")
        val realm=when(kind) {"staging_login"->"staging";"password_login"->"production";else->t?.optString("realm","lab") ?: "lab"}
        check(realm in setOf("lab","staging","production")) {"SESSION_STATE_INVALID"}
        val request=JSONObject().put("operation",kind).put("access",if(kind=="logout") t!!.getString("access") else "")
            .put("refresh",if(p.getString("kind")=="refresh") t!!.getString("refresh") else "")
            .put("grant",p.getString("grant")).put("subscription_id",p.getString("subscription_id")).put("idempotency_key",if(kind=="logout") "" else p.getString("key"))
        if(kind in setOf("staging_login","password_login")) request.put("email",p.getString("email")).put("password",p.getString("password"))
        if(realm=="staging") request.put("_staging",true)
        if(realm=="production") request.put("_realm",realm)
        val result=wire.execute(request,identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code=result.getString("code")
        if(code=="RATE_LIMITED") { s.put("cooldown",now()+result.optInt("retry_after_seconds",60).coerceIn(1,86400));save(s);return code }
        if(code=="SESSION_REAUTH_REQUIRED") { check(commit()) { "SESSION_CANCELLED" };s.put("tokens",JSONObject.NULL).put("pending",JSONObject.NULL).put("reauth",true);save(s);return code }
        if(kind in setOf("staging_login","password_login") && code=="AUTH_REQUIRED") {check(commit()) {"SESSION_CANCELLED"};s.put("pending",JSONObject.NULL);save(s);return code}
        if(code!="OK") return code // Keep old refresh AND its operation key for retry.
        if(kind=="logout") {check(commit()) {"SESSION_CANCELLED"};s.put("tokens",JSONObject.NULL).put("pending",JSONObject.NULL).put("reauth",true);save(s);return "SESSION_LOGGED_OUT"}
        val body=android.util.Base64.decode(result.getString("body"),android.util.Base64.NO_WRAP);result.remove("body")
        try {
            val raw=when(realm) {"staging"->Netapi.validateStagingMobileTokens(body,identity.thumb,now());"production"->Netapi.validateProductionMobileTokens(body,identity.thumb,now());else->Netapi.validateMobileTokens(body,identity.thumb,now())}
            val tokens=try { JSONObject(String(raw,Charsets.UTF_8)) } finally { raw.fill(0) }
            if(realm!="lab") tokens.put("realm",realm)
            if(t!=null) check(tokens.getString("session")==t.getString("session") && tokens.getString("account")==t.getString("account")) { "SESSION_RESPONSE_REJECTED" }
            // Commit is deliberately completed even if UI cancels during disk IO.
            // The old pending journal survives any failed/uncertain DataStore write.
            check(commit()) { "SESSION_CANCELLED" }
            s.put("tokens",tokens).put("pending",JSONObject.NULL).put("reauth",false).put("cooldown",0);save(s)
            return "SESSION_UPDATED"
        } finally { body.fill(0) }
    }
    fun profile(cancelled: ()->Boolean): String {
        return runBlocking { lock.withLock {
            val s=read();check(!s.isNull("tokens") && !s.getBoolean("reauth")) { "SESSION_REQUIRED" }
            check(s.isNull("pending")) { "SESSION_OPERATION_PENDING" };val t=s.getJSONObject("tokens")
            if(t.getLong("expires")<=now()+60) return@withLock "SESSION_REFRESH_REQUIRED"
            check(s.getLong("cooldown")<=now()) { "RATE_LIMITED" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            val request=JSONObject().put("operation","profile").put("access",t.getString("access")).put("refresh","").put("grant","").put("subscription_id","").put("idempotency_key","")
            if(t.optString("realm")=="staging") request.put("_staging",true)
            if(t.optString("realm")=="production") request.put("_realm","production")
            check(t.optString("realm","lab") in setOf("lab","staging","production")) {"SESSION_STATE_INVALID"}
            val result=wire.execute(request,identity);check(!cancelled()) { "SESSION_CANCELLED" }
            if(result.getString("code")=="RATE_LIMITED") { s.put("cooldown",now()+result.optInt("retry_after_seconds",60).coerceIn(1,86400));save(s) }
            if(result.getString("code")!="OK") return@withLock result.getString("code")
            val body=android.util.Base64.decode(result.getString("body"),android.util.Base64.NO_WRAP);result.remove("body")
            val scope=JSONObject().put("account_scope",t.getString("account")).put("device_key_thumbprint",identity.thumb).put("profile_variant","singbox-v1").toString().toByteArray()
            try { check(commit()) { "SESSION_CANCELLED" };install(body,scope) } finally { body.fill(0);scope.fill(0) }
        } }
    }
    fun cancel()=wire.cancel()
    internal fun debugJournalDigest(): String=runBlocking { lock.withLock {
        check(BuildConfig.DEBUG);val raw=store.read()
        try { DeviceIdentity.encode(MessageDigest.getInstance("SHA-256").digest(raw)) } finally { raw.fill(0) }
    } }
    suspend fun close() { wire.cancel();store.close() }
    companion object {
        private fun secret()=DeviceIdentity.encode(ByteArray(32).also { SecureRandom().nextBytes(it) })
    }
}
