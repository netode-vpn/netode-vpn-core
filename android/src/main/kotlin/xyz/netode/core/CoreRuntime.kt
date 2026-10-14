package xyz.netode.core

import android.content.Context
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import androidx.datastore.core.CorruptionException
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import xyz.netode.netapi.Netapi
import java.io.IOException

/** Process lifetime owner. Both services live in :vpn; UI never opens DataStore. */
internal object CoreRuntime {
    private val lock = Mutex()
    private var store: CoreSecureStore? = null
    private var application: Context? = null
    private val debugRoot = """{"v":1,"type":"root","version":1,"expires_at":2051222400,"threshold":2,"keys":[{"id":"lab-root-a","public_key":"XiEsCYDks5_AlyETSqAhCTdO39JgwNPQPLUByNZUV6k"},{"id":"lab-root-b","public_key":"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4"},{"id":"lab-root-c","public_key":"6yzxO_euOl9hQWih-wknLTl3HsS4UjcngV5GbK-O4WM"}]}"""
    private val debugScope = """{"account_scope":"lab-account","device_key_thumbprint":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","profile_variant":"singbox-v1"}"""

    fun initialize(context: Context) = runBlocking { lock.withLock {
        if (application == null) {
            check(Process.myUid() == context.applicationInfo.uid)
            application = context.applicationContext
            store = CoreSecureStore(context.applicationContext, context.noBackupFilesDir.resolve("core/state.bin"))
        }
    } }
    fun configured() = BuildConfig.DEBUG
    fun newFetch(request: ByteArray, platform: xyz.netode.netapi.FetchPlatform): xyz.netode.netapi.FetchSession = runBlocking { lock.withLock {
        check(configured()) { "TRUST_UNCONFIGURED" }
        val raw = store!!.read()
        try { Netapi.newFetchSession(raw, request, debugRoot.toByteArray(), scope(raw), clock(), platform) }
        finally { raw.fill(0) }
    } }
    private fun clock(): ByteArray {
        val context = application ?: error("RUNTIME_UNAVAILABLE")
        val boot = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
        check(boot >= 0)
        return JSONObject().put("wall", System.currentTimeMillis() / 1000)
            .put("elapsed", SystemClock.elapsedRealtime()).put("boot", boot).toString().toByteArray()
    }
    private fun scope(raw: ByteArray): ByteArray = Netapi.storedProfileScope(raw,debugRoot.toByteArray())
        ?.takeIf { it.isNotEmpty() } ?: debugScope.toByteArray()
    fun currentTime(): Long = runBlocking { lock.withLock {
        val raw=store!!.read()
        try { Netapi.coreTime(raw,debugRoot.toByteArray(),clock()) } finally { raw.fill(0) }
    } }
    fun newMobile(request: ByteArray, thumb: String, expected: ByteArray, platform: xyz.netode.netapi.MobilePlatform, realm: String="lab"): xyz.netode.netapi.MobileSession = runBlocking { lock.withLock {
        check(configured()) { "TRUST_UNCONFIGURED" };val raw=store!!.read()
        try { when(realm) {
            "staging"->Netapi.newStagingMobileSession(raw,request,debugRoot.toByteArray(),scope(raw),expected,clock(),thumb,platform)
            "production"->Netapi.newProductionMobileSession(raw,request,debugRoot.toByteArray(),scope(raw),expected,clock(),thumb,platform)
            "lab"->Netapi.newMobileSession(raw,request,debugRoot.toByteArray(),scope(raw),expected,clock(),thumb,platform)
            else->error("SESSION_STATE_INVALID")
        } } finally { raw.fill(0) }
    } }
    fun installSessionProfile(body: ByteArray, expected: ByteArray): String=runBlocking { lock.withLock {
        val request=JSONObject().put("v",2).put("id","session-profile").put("op","install_profile")
            .put("params",JSONObject().put("envelope",JSONObject(String(body,Charsets.UTF_8)))).toString().toByteArray()
        var code=""
        store!!.update { old ->
            val before=scope(old)
            val prior=JSONObject(String(before,Charsets.UTF_8));val next=JSONObject(String(expected,Charsets.UTF_8))
            val changed=listOf("account_scope","device_key_thumbprint","profile_variant").any { prior.getString(it)!=next.getString(it) }
            if(changed && CoreStatus.phase !in setOf("STOPPED","FAILED")) error("SESSION_PROFILE_SWITCH_REQUIRES_STOP")
            val result=transition(old,request,expected)
            code=result.getJSONObject("response").getString("code")
            result.getJSONObject("state").toString().toByteArray()
        }.fill(0)
        code
    } }
    private fun transition(old: ByteArray, request: ByteArray, expected: ByteArray=scope(old)): JSONObject {
        check(configured()) { "TRUST_UNCONFIGURED" }
        val raw = Netapi.coreTransaction(old, request, debugRoot.toByteArray(), expected, clock())
        try { return JSONObject(String(raw, Charsets.UTF_8)) } finally { raw.fill(0) }
    }
    fun transaction(request: ByteArray, cancelled: () -> Boolean = { false }): JSONObject = runBlocking { lock.withLock {
        var result: JSONObject? = null
        val state = store!!.update { old ->
            check(!cancelled()) { "START_CANCELLED" }
            val next = transition(old, request)
            check(!cancelled()) { "START_CANCELLED" }
            next.also { result = it }.getJSONObject("state").toString().toByteArray()
        }
        state.fill(0)
        result!!
    } }
    fun prepareStart(endpoint: String, cancelled: () -> Boolean = { false }): Pair<String, String> {
        val request = JSONObject().put("v", 2).put("id", "service-start").put("op", "start")
            .put("params", JSONObject().put("endpoint_id", endpoint)).toString().toByteArray()
        val result = transaction(request, cancelled)
        return result.getString("config") to result.getString("node")
    }
    fun profileStatus(): JSONObject = transaction(JSONObject().put("v", 2).put("id", "service-profile")
        .put("op", "profile_status").put("params", JSONObject()).toString().toByteArray())
        .getJSONObject("response").getJSONObject("data")
    fun recoveryEndpoint(alwaysOn: Boolean): String {
        val status = profileStatus()
        check(alwaysOn || status.getBoolean("recovery_desired")) { "RECOVERY_DISABLED" }
        val ids = status.getJSONArray("endpoint_ids")
        val selected = if (status.isNull("recovery_endpoint")) null else status.getString("recovery_endpoint")
        if (selected != null) {
            check((0 until ids.length()).any { ids.getString(it) == selected }) { "NO_SAVED_PROFILE" }
            return selected
        }
        check(alwaysOn && ids.length() > 0) { "NO_SAVED_PROFILE" }
        return ids.getString(0)
    }
    fun disableRecovery() {
        if (!configured()) return
        transaction(JSONObject().put("v", 2).put("id", "service-stop").put("op", "stop")
            .put("params", JSONObject()).toString().toByteArray())
    }
    fun failureCode(failure: Exception): String {
        if (failure is CorruptionException) return "CACHE_UNAVAILABLE"
        if (failure is IOException) return "STORAGE_UNAVAILABLE"
        val code = failure.message.orEmpty()
        return if (code in setOf("TRUST_UNCONFIGURED", "CLOCK_REQUIRES_SYNC", "NO_SAVED_PROFILE",
            "ROLLBACK_REJECTED", "PROFILE_TIME_INVALID", "TRUST_REJECTED", "SIGNATURE_REJECTED",
            "SCOPE_REJECTED", "CACHE_INVALID", "INVALID_REQUEST", "RECOVERY_DISABLED",
            "FETCH_POLICY_REJECTED", "FETCH_TRUST_UNAVAILABLE", "FETCH_JOB_EXISTS", "FETCH_JOB_MISSING", "FETCH_BUSY", "RATE_LIMITED",
            "SESSION_DEVICE_KEY_UNAVAILABLE", "SESSION_KEY_INVALID", "SESSION_STATE_INVALID", "SESSION_CANCELLED", "SESSION_REQUIRED",
            "SESSION_ALREADY_EXISTS", "SESSION_OPERATION_PENDING", "SESSION_NO_PENDING_OPERATION", "SESSION_RESPONSE_REJECTED",
            "SESSION_PROFILE_SWITCH_REQUIRES_STOP", "SESSION_JOB_EXISTS", "SESSION_JOB_MISSING", "SESSION_BUSY", "SESSION_COMMIT_IN_PROGRESS")) code else "CORE_UNAVAILABLE"
    }
}
