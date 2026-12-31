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
    private var stateCache: ByteArray? = null
    private var application: Context? = null
    @Volatile private var releaseRoot: ByteArray? = null
    private val debugRoot = """{"v":1,"type":"root","version":1,"expires_at":2051222400,"threshold":2,"keys":[{"id":"lab-root-a","public_key":"XiEsCYDks5_AlyETSqAhCTdO39JgwNPQPLUByNZUV6k"},{"id":"lab-root-b","public_key":"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4"},{"id":"lab-root-c","public_key":"6yzxO_euOl9hQWih-wknLTl3HsS4UjcngV5GbK-O4WM"}]}"""
    private val debugScope = """{"account_scope":"lab-account","device_key_thumbprint":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","profile_variant":"singbox-v1"}"""

    private fun replaceStateCache(next: ByteArray) {
        stateCache?.fill(0)
        stateCache = next.copyOf()
    }

    private suspend fun readStateBytes(): ByteArray {
        val cached = stateCache
        if (cached != null) return cached.copyOf()
        val loaded = store!!.read()
        replaceStateCache(loaded)
        return loaded
    }

    private suspend fun updateStateBytes(transform: (ByteArray) -> ByteArray): ByteArray {
        val saved = store!!.update(transform)
        replaceStateCache(saved)
        return saved
    }

    fun initialize(context: Context) = runBlocking { lock.withLock {
        if (application == null) {
            check(Process.myUid() == context.applicationInfo.uid)
            application = context.applicationContext
            store = CoreSecureStore(context.applicationContext, context.noBackupFilesDir.resolve("core/state.bin"))
            stateCache?.fill(0)
            stateCache = null
            if (BuildConfig.DEBUG) {
                val raw = updateStateBytes { prior ->
                    if (prior.isNotEmpty()) prior else {
                        // Immutable DEBUG asset, never a path/seed supplied over IPC or network.
                        val seed=context.assets.open("netode/metadata-seed.json").use {it.readBytes()}
                        try { Netapi.seedMetadata(seed,debugRoot.toByteArray(),clock()) } finally {seed.fill(0)}
                    }
                }
                try { reconcileExpiry(raw) } finally { raw.fill(0) }
            } else if (BuildConfig.RELEASE_ROOT_SHA256.isNotEmpty()) {
                try {
                    loadReleaseTrust(context)
                } catch (cancelled: kotlinx.coroutines.CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    android.util.Log.w("NetodeCore", "RELEASE_TRUST_UNAVAILABLE")
                }
            }
        }
    } }
    private suspend fun loadReleaseTrust(context: Context) {
        val root = ReleaseTrust.readAsset(context.assets.open("netode/root.json"), 8192)
        ReleaseTrust.checkRoot(root, BuildConfig.RELEASE_ROOT_SHA256)
        val saved = updateStateBytes { previous ->
            ReleaseTrust.startupState(previous) {
                val seed = ReleaseTrust.readAsset(context.assets.open("netode/metadata-seed.json"), 256 * 1024)
                try { Netapi.seedMetadata(seed, root, clock()) } finally { seed.fill(0) }
            }
        }
        saved.fill(0)
        releaseRoot = root
    }

    fun productionTrustConfigured() = releaseRoot != null
    fun configured() = BuildConfig.DEBUG || BuildConfig.RELEASE_MOBILE_ENABLED && productionTrustConfigured()
    fun metadataConfigured() = configured() || productionTrustConfigured()
    private fun pinnedRoot(): ByteArray =
        if (BuildConfig.DEBUG) debugRoot.toByteArray() else checkNotNull(releaseRoot) { "TRUST_UNCONFIGURED" }

    fun isNetodeSubscription(source: String): Boolean = runBlocking { lock.withLock {
        if (!configured()) return@withLock false
        val raw = readStateBytes()
        try { Netapi.isNetodeSubscription(raw, pinnedRoot(), clock(), source) }
        finally { raw.fill(0) }
    } }
    internal fun debugPinnedRoot(): ByteArray {check(BuildConfig.DEBUG);return debugRoot.toByteArray()}
    fun newMetadata(platform: xyz.netode.netapi.FetchPlatform): xyz.netode.netapi.MetadataSession = runBlocking { lock.withLock {
        check(metadataConfigured()) { "TRUST_UNCONFIGURED" }
        val raw = readStateBytes()
        try {
            when {
                BuildConfig.DEBUG -> Netapi.newMetadataSession(raw, pinnedRoot(), scope(raw), clock(), platform)
                BuildConfig.RECOVERY_RELEASE -> Netapi.newRecoveryReleaseMetadataSession(raw, pinnedRoot(), scope(raw), clock(), platform)
                else -> Netapi.newReleaseMetadataSession(raw, pinnedRoot(), scope(raw), clock(), platform)
            }
        }
        finally { raw.fill(0) }
    } }
    fun metadataStatus(): JSONObject = query(JSONObject().put("v", 2).put("id", "metadata-status")
        .put("op", "metadata_status").put("params", JSONObject()).toString().toByteArray())
        .getJSONObject("response").getJSONObject("data")
    @Suppress("DEPRECATION")
    fun criticalUpdateStatus(): JSONObject = runBlocking { lock.withLock {
        if (!configured()) return@withLock JSONObject().put("configured", false)
        val context = application ?: error("RUNTIME_UNAVAILABLE")
        val installed = context.packageManager.getPackageInfo(context.packageName, 0)
        val target = JSONObject().put("package_id", context.packageName)
            .put("version_code", DirectAppUpdate.versionCode(installed))
        val request = JSONObject().put("v", 2).put("id", "update-policy-status")
            .put("op", "app_update_policy_status").put("params", target).toString().toByteArray()
        val raw = readStateBytes()
        try { transition(raw, request).getJSONObject("response").getJSONObject("data") }
        finally { raw.fill(0) }
    } }

    fun checkoutCreationBlocked(): Boolean =
        criticalUpdateStatus().optJSONObject("restriction")?.optString("feature") == "checkout_create"
    fun newFetch(request: ByteArray, platform: xyz.netode.netapi.FetchPlatform): xyz.netode.netapi.FetchSession = runBlocking { lock.withLock {
        check(configured()) { "TRUST_UNCONFIGURED" }
        val raw = readStateBytes()
        try { Netapi.newFetchSession(raw, request, pinnedRoot(), scope(raw), clock(), platform) }
        finally { raw.fill(0) }
    } }
    private fun clock(): ByteArray {
        val context = application ?: error("RUNTIME_UNAVAILABLE")
        val boot = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
        check(boot >= 0)
        return JSONObject().put("wall", System.currentTimeMillis() / 1000)
            .put("elapsed", SystemClock.elapsedRealtime()).put("boot", boot).toString().toByteArray()
    }
    private fun scope(raw: ByteArray): ByteArray = Netapi.storedProfileScope(raw,pinnedRoot())
        ?.takeIf { it.isNotEmpty() } ?: if (BuildConfig.DEBUG) debugScope.toByteArray()
        else """{"account_scope":"","device_key_thumbprint":"","profile_variant":""}""".toByteArray()
    fun currentTime(): Long = runBlocking { lock.withLock {
        val raw=readStateBytes()
        try { Netapi.coreTime(raw,pinnedRoot(),clock()) } finally { raw.fill(0) }
    } }
    fun newMobile(request: ByteArray, thumb: String, expected: ByteArray, platform: xyz.netode.netapi.MobilePlatform, realm: String="lab"): xyz.netode.netapi.MobileSession = runBlocking { lock.withLock {
        check(configured() && (BuildConfig.DEBUG || realm == "production")) { "TRUST_UNCONFIGURED" }
        val raw=readStateBytes()
        try { when(realm) {
            "staging"->Netapi.newStagingMobileSession(raw,request,pinnedRoot(),scope(raw),expected,clock(),thumb,platform)
            "production"->Netapi.newProductionMobileSession(raw,request,pinnedRoot(),scope(raw),expected,clock(),thumb,platform)
            "lab"->Netapi.newMobileSession(raw,request,pinnedRoot(),scope(raw),expected,clock(),thumb,platform)
            else->error("SESSION_STATE_INVALID")
        } } finally { raw.fill(0) }
    } }
    fun installSessionProfile(body: ByteArray, expected: ByteArray, selection: JSONObject?=null): String=runBlocking { lock.withLock {
        val params=JSONObject().put("envelope",JSONObject(String(body,Charsets.UTF_8)))
        if(selection!=null) params.put("selection",selection)
        val request=JSONObject().put("v",2).put("id","session-profile").put("op",if(selection==null) "install_profile" else "install_selected_profile")
            .put("params",params).toString().toByteArray()
        var code=""
        val saved = updateStateBytes { old ->
            val before=scope(old)
            val prior=JSONObject(String(before,Charsets.UTF_8));val next=JSONObject(String(expected,Charsets.UTF_8))
            val changed=listOf("account_scope","device_key_thumbprint","profile_variant").any { prior.getString(it)!=next.getString(it) }
            if((changed||selection!=null) && CoreStatus.phase !in setOf("STOPPED","FAILED")) error("SESSION_PROFILE_SWITCH_REQUIRES_STOP")
            val result=transition(old,request,expected)
            code=result.getJSONObject("response").getString("code")
            result.getJSONObject("state").toString().toByteArray()
        }
        try { reconcileExpiry(saved) } finally { saved.fill(0) }
        code
    } }
    fun sessionSelectionReceipt(): JSONObject? {
        val data=query(JSONObject().put("v",2).put("id","selection-receipt").put("op","session_selection_status")
            .put("params",JSONObject()).toString().toByteArray()).getJSONObject("response").getJSONObject("data")
        return if(data.isNull("selection")) null else data.getJSONObject("selection")
    }
    fun clearSessionProfile(guest: Boolean) {
        val cleared = runBlocking { lock.withLock {
            var changed = false
            val saved = updateStateBytes { raw ->
                val current = JSONObject(String(scope(raw), Charsets.UTF_8))
                if (current.getString("profile_variant").startsWith("singbox-guest-") != guest) raw.copyOf()
                else {
                    val request = """{"v":2,"id":"clear-guest-profile","op":"clear_profile","params":{}}""".toByteArray()
                    val next = transition(raw, request)
                    changed = true
                    next.getJSONObject("state").toString().toByteArray()
                }
            }
            try { if (changed) reconcileExpiry(saved) } finally { saved.fill(0) }
            changed
        } }
        if (cleared && (CoreStatus.savedProfileActive || CoreStatus.savedStartPending)) CoreStatus.activeService?.let { service ->
            service.startService(android.content.Intent(service, NetodeVpnService::class.java).setAction(NetodeVpnService.STOP))
        }
    }
    private fun transition(old: ByteArray, request: ByteArray, expected: ByteArray=scope(old)): JSONObject {
        if (!configured()) {
            val operation = JSONObject(String(request, Charsets.UTF_8)).getString("op")
            check(productionTrustConfigured() && operation in setOf("metadata_status", "install_metadata")) {
                "TRUST_UNCONFIGURED"
            }
        }
        val raw = Netapi.coreTransaction(old, request, pinnedRoot(), expected, clock())
        try { return JSONObject(String(raw, Charsets.UTF_8)) } finally { raw.fill(0) }
    }
    /** Read-only query over cached state without KeyStore re-encryption or disk fsync. */
    fun query(request: ByteArray): JSONObject = runBlocking { lock.withLock {
        val raw = readStateBytes()
        try { transition(raw, request) } finally { raw.fill(0) }
    } }
    fun transaction(request: ByteArray, cancelled: () -> Boolean = { false },
        validate: (JSONObject) -> Unit = {}): JSONObject = runBlocking { lock.withLock {
        var result: JSONObject? = null
        val state = updateStateBytes { old ->
            check(!cancelled()) { "START_CANCELLED" }
            val next = transition(old, request)
            validate(next)
            check(!cancelled()) { "START_CANCELLED" }
            next.also { result = it }.getJSONObject("state").toString().toByteArray()
        }
        try {
            val op = JSONObject(String(request, Charsets.UTF_8)).getString("op")
            if (op in setOf("install_profile", "install_selected_profile", "clear_profile",
                    "install_trust", "rotate_root", "install_metadata")) reconcileExpiry(state)
        } finally { state.fill(0) }
        result!!
    } }
    private fun startRequest(endpoint: String): ByteArray =
        JSONObject().put("v", 2).put("id", "service-start").put("op", "start")
            .put("params", JSONObject().put("endpoint_id", endpoint)).toString().toByteArray()

    fun previewStart(endpoint: String): String = runBlocking { lock.withLock {
        val raw = readStateBytes()
        try { transition(raw, startRequest(endpoint)).getString("config") } finally { raw.fill(0) }
    } }

    fun selectedRoutingPreset(): ByteArray = runBlocking { lock.withLock {
        val raw = readStateBytes()
        try { Netapi.selectedRoutingPreset(raw, pinnedRoot(), clock()) ?: byteArrayOf() }
        finally { raw.fill(0) }
    } }

    fun prepareStart(endpoint: String, expectedConfig: String? = null,
        cancelled: () -> Boolean = { false }): Pair<String, String> {
        val result = transaction(startRequest(endpoint), cancelled) {
            check(expectedConfig == null || it.getString("config") == expectedConfig) { "SERVER_PROFILE_CHANGED" }
        }
        return result.getString("config") to result.getString("node")
    }

    fun composeProfileNeutralConfig(
        endpoint: String,
        mtu: Int,
        allowLan: Boolean,
        strictMode: Boolean,
        customRulesJson: ByteArray,
        ruDirect: Boolean,
        lanProxyEnabled: Boolean = false,
        lanProxyPort: Int = CoreNetworkSettings.DEFAULT_LAN_PROXY_PORT,
        cancelled: () -> Boolean = { false },
    ): ByteArray = runBlocking {
        lock.withLock {
            check(configured()) { "TRUST_UNCONFIGURED" }
            check(!cancelled()) { "START_CANCELLED" }
            // Record recovery intent atomically in encrypted state (matching singbox prepareStart).
            var updatedState: ByteArray? = null
            updateStateBytes { old ->
                check(!cancelled()) { "START_CANCELLED" }
                val next = transition(old, startRequest(endpoint))
                val stateBytes = next.getJSONObject("state").toString().toByteArray(Charsets.UTF_8)
                updatedState = stateBytes.copyOf()
                stateBytes
            }.fill(0)
            val raw = checkNotNull(updatedState)
            try {
                check(!cancelled()) { "START_CANCELLED" }
                Netapi.composeProfileNeutralConfigV2(
                    raw,
                    pinnedRoot(),
                    scope(raw),
                    clock(),
                    endpoint,
                    mtu,
                    allowLan,
                    strictMode,
                    customRulesJson,
                    ruDirect,
                    lanProxyEnabled,
                    lanProxyPort,
                )
            } finally {
                raw.fill(0)
            }
        }
    }
    fun profileStatus(): JSONObject = query(JSONObject().put("v", 2).put("id", "service-profile")
        .put("op", "profile_status").put("params", JSONObject()).toString().toByteArray())
        .getJSONObject("response").getJSONObject("data")

    private val expiryRequest = """{"v":2,"id":"subscription-expiry","op":"profile_expiry_status","params":{}}""".toByteArray()

    private fun readDeadline(raw: ByteArray): SubscriptionDeadline? {
        val data = try {
            transition(raw, expiryRequest).getJSONObject("response").getJSONObject("data")
        } catch (failure: Exception) {
            if (failureCode(failure) in setOf("NO_SAVED_PROFILE", "TRUST_REJECTED", "SIGNATURE_REJECTED",
                    "SCOPE_REJECTED", "PROFILE_TIME_INVALID")) return null
            throw failure
        }
        return SubscriptionDeadline(data.getString("scope_key"), data.getLong("entitlement_until"),
            data.getLong("observed_at"), data.getBoolean("guest"))
    }

    private fun reconcileExpiry(raw: ByteArray) {
        try {
            CoreSubscriptionExpiry.reconcile(checkNotNull(application), readDeadline(raw))
        } catch (_: Exception) {
            android.util.Log.w("NetodeCore", "EXPIRY_REMINDERS_UNAVAILABLE")
        }
    }

    fun expiryStatus(): JSONObject = runBlocking { lock.withLock {
        val raw = readStateBytes()
        try {
            val deadline = readDeadline(raw)
            if (deadline != null && deadline.now >= deadline.until) runCatching {
                CoreSubscriptionExpiry.deliverDue(checkNotNull(application), deadline)
            }
            JSONObject().put("expired", deadline != null && deadline.now >= deadline.until)
                .put("guest", deadline?.guest == true)
        } finally { raw.fill(0) }
    } }

    fun deliverExpiry(extras: android.os.PersistableBundle, cancelled: () -> Boolean): Boolean = runBlocking { lock.withLock {
        if (cancelled()) return@withLock false
        val raw = readStateBytes()
        try { CoreSubscriptionExpiry.deliver(checkNotNull(application), readDeadline(raw), extras, cancelled) }
        finally { raw.fill(0) }
    } }
    fun newServerProbe(ids: ByteArray,connect: Boolean,preferFirst: Boolean,current: String,platform: xyz.netode.netapi.ProbePlatform): xyz.netode.netapi.ProbeSession=runBlocking {lock.withLock {
        val raw=readStateBytes()
        try {Netapi.newProbeSession(raw,pinnedRoot(),scope(raw),clock(),ids,connect,preferFirst,current,platform)} finally {raw.fill(0);ids.fill(0)}
    }}
    fun recoveryEndpoint(alwaysOn: Boolean): String {
        val status = profileStatus()
        if (alwaysOn) return CoreServers.cachedEndpoint(status)
        check(status.getBoolean("recovery_desired")) { "RECOVERY_DISABLED" }
        val ids = status.getJSONArray("endpoint_ids")
        val selected = if (status.isNull("recovery_endpoint")) null else status.getString("recovery_endpoint")
        if (selected != null) {
            check((0 until ids.length()).any { ids.getString(it) == selected }) { "NO_SAVED_PROFILE" }
            return selected
        }
        error("NO_SAVED_PROFILE")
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
            "FETCH_POLICY_REJECTED", "FETCH_TRUST_UNAVAILABLE", "FETCH_JOB_EXISTS", "FETCH_JOB_MISSING", "FETCH_BUSY", "FETCH_DEADLINE", "FETCH_UNAVAILABLE", "RATE_LIMITED",
            "UPDATE_DISABLED", "UPDATE_INCOMPATIBLE", "UPDATE_APK_INVALID", "UPDATE_STORAGE_FAILED", "UPDATE_CHANGED",
            "SESSION_DEVICE_KEY_UNAVAILABLE", "SESSION_KEY_INVALID", "SESSION_STATE_INVALID", "SESSION_CANCELLED", "SESSION_REQUIRED",
            "SESSION_ALREADY_EXISTS", "SESSION_OPERATION_PENDING", "SESSION_NO_PENDING_OPERATION", "SESSION_RESPONSE_REJECTED",
            "LOGOUT_VPN_STOP_TIMEOUT",
            "SESSION_PROFILE_SWITCH_REQUIRES_STOP", "SESSION_JOB_EXISTS", "SESSION_JOB_MISSING", "SESSION_BUSY", "SESSION_COMMIT_IN_PROGRESS",
            "SERVER_CHECK_BUSY","SERVER_NETWORK_CHANGED","FETCH_NETWORK_UNAVAILABLE","APP_ROUTING_STORAGE_UNAVAILABLE","APP_ROUTING_OWN_OR_SYSTEM_UID",
            "APP_ROUTING_CONFLICT","APP_ROUTING_BUSY","APP_ROUTING_APP_UNAVAILABLE","APP_ROUTING_CONFIRM_DIRECT",
            "APP_ROUTING_CONFIRM_LOCKDOWN","APP_ROUTING_REQUIRES_LOCKDOWN","APP_ROUTING_REQUIRES_STOP",
            "DESTINATION_RULE_INVALID", "DESTINATION_RULE_CONFLICT", "DESTINATION_RULE_STRICT",
            "DESTINATION_RULE_STALE", "DESTINATION_RULE_LIMIT", "DESTINATION_RULE_STORAGE",
            "NETWORK_SETTINGS_STALE", "NETWORK_SETTINGS_STORAGE",
            "SUBSCRIPTION_FORMAT_UNSUPPORTED","SUBSCRIPTION_DOWNLOAD_FAILED","SUBSCRIPTION_TIMEOUT","SUBSCRIPTION_HTTP_ERROR","CLASSIC_IMPORT_BUSY",
            "NO_CLASSIC_SUBSCRIPTION","CLASSIC_SUBSCRIPTION_CHANGED","CLASSIC_PROFILE_LIMIT","NETODE_GUEST_LINK","GUEST_UPGRADE_REQUIRED",
            "TRIAL_OFFER_CHANGED","VPN_NOT_CONNECTED","EMERGENCY_CODE_INVALID","EMERGENCY_CODE_EXPIRED","EMERGENCY_CODE_SIGNATURE_FAILED",
            "TELEMETRY_DISABLED","PROTOCOL_UNSUPPORTED",
            "SUPPORT_TICKET_NOT_FOUND","SUPPORT_ATTACHMENT_NOT_FOUND","SUPPORT_ATTACHMENT_EXPIRED",
            "SUPPORT_TICKET_CLOSED","SUPPORT_ATTACHMENT_INVALID","SUPPORT_ATTACHMENT_TOO_LARGE",
            "SUPPORT_ATTACHMENT_UNSUPPORTED","SUPPORT_UNAVAILABLE")) code else "CORE_UNAVAILABLE"
    }
}
