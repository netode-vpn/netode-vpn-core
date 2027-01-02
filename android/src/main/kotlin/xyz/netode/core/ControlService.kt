package xyz.netode.core

import android.app.Service
import android.content.Intent
import android.net.ConnectivityManager
import android.os.Binder
import android.os.IBinder
import android.os.Process
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import xyz.netode.netapi.Netapi
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

internal object CoreStatus {
    private val mutablePhase = MutableStateFlow("STOPPED")
    val phases = mutablePhase.asStateFlow()
    var phase: String
        get() = mutablePhase.value
        set(value) { mutablePhase.value = value }
    @Volatile var error: String? = null
    @Volatile var vpnPermissionRevoked = false
    @Volatile var nodeAddress: String? = null
    @Volatile var diagnostics = ConcurrentHashMap<String, AtomicInteger>()
    @Volatile var networkDiagnostics: NetworkDiagnostics? = null
    @Volatile var errorDetails = ConcurrentHashMap<EngineErrorDetails.Code, AtomicInteger>()
    @Volatile var debugFetchBinding: String = "NONE"
    @Volatile var activeService: NetodeVpnService? = null
    @Volatile var savedProfileActive = false
    @Volatile var classicProfileActive = false
    @Volatile var savedStartPending = false
    @Volatile var endpointID: String? = null
    @Volatile var activeClassicTarget: ClassicRecoveryTarget? = null

    // Frozen v1.0 live status fields (CORE_API_V2.md §1)
    @Volatile var uplinkBps: Long = 0L
    @Volatile var downlinkBps: Long = 0L
    @Volatile var connectedSince: Long = 0L
    @Volatile var pauseUntil: Long = 0L
    @Volatile var connectStage: String = ""
    @Volatile var captivePortalDetected: Boolean = false
    @Volatile var captivePortalUrl: String = ""
    @Volatile var activeProfileKind: String = "none"
    @Volatile var activeProfileId: String = ""
    @Volatile var activeProfileTitle: String = ""
    @Volatile var activeServerName: String = ""
    @Volatile var activeServerCountry: String = ""
    @Volatile var activeProtocol: String = ""
    @Volatile var activeLanProxyEnabled: Boolean = false
    @Volatile var activeLanProxyPort: Int = 0
    @Volatile var liveRttMs: Long = -1L
}

class ControlService : Service() {
    override fun onCreate() {
        super.onCreate()
        CoreRuntime.initialize(this)
        CoreSession.restore(this)
        CoreMaintenance.schedule(this)
        CoreServers.initialize(this)
        CoreClassicImport.initialize(this)
    }

    private val binder = object : ICoreControl.Stub() {
        override fun call(request: ByteArray?): ByteArray {
            if (Binder.getCallingUid() != Process.myUid()) throw SecurityException("Caller UID rejected")
            if (request == null || request.size !in 1..384 * 1024) return response("INVALID_REQUEST")
            return try {
                val input = JSONObject(String(request, Charsets.UTF_8))
                if (input.optInt("v") == 2) return callV2(request)
                if (request.size > 4096) return response("INVALID_REQUEST")
                if (input.length() != 2 || input.getInt("v") != 1) return response("INVALID_REQUEST")
                when (input.getString("op")) {
                    "status" -> JSONObject()
                        .put("v", 1).put("phase", CoreStatus.phase)
                        .put("engine_version", Netapi.version())
                        .put("error", CoreStatus.error ?: JSONObject.NULL)
                        .put("node_address", CoreStatus.nodeAddress ?: JSONObject.NULL)
                        .put("protection", CoreStatus.activeService?.protectionStatus() ?: JSONObject.NULL)
                        .toString().toByteArray(Charsets.UTF_8)
                    "stop" -> {
                        CoreServers.cancelAll()
                        CoreActiveRtt.reset()
                        stopService(Intent(this@ControlService, VpnRecoveryService::class.java))
                        CoreStatus.activeService?.cancelRecovery()
                        try { CoreRuntime.disableRecovery() }
                        catch (_: Exception) { CoreStatus.error = "RECOVERY_STOP_STATE_UNAVAILABLE" }
                        runCatching { CoreClassicImport.clearRecoveryDesired() }
                        if (CoreStatus.activeService != null) {
                            startService(Intent(this@ControlService, NetodeVpnService::class.java).setAction(NetodeVpnService.STOP))
                        } else synchronized(CoreStatus) {
                            if (CoreStatus.activeService == null && CoreStatus.phase in setOf("FAILED", "PAUSED")) {
                                CoreStatus.error = null
                                CoreStatus.nodeAddress = null
                                CoreStatus.pauseUntil = 0L
                                CoreStatus.connectStage = ""
                                CoreStatus.uplinkBps = 0L
                                CoreStatus.downlinkBps = 0L
                                CoreStatus.connectedSince = 0L
                                CoreStatus.phase = "STOPPED"
                            }
                        }
                        response("ACCEPTED")
                    }
                    "self_test" -> {
                        if (!BuildConfig.DEBUG) return response("UNSUPPORTED_OPERATION")
                        response(TunnelEngineFactory.runSelfTest())
                    }
                    "lab_snapshot_check" -> {
                        if (!BuildConfig.DEBUG) return response("UNSUPPORTED_OPERATION")
                        Netapi.checkSocketSnapshot()
                        response("SNAPSHOT_CHECK_PASSED")
                    }
                    "lab_snapshot" -> {
                        if (!BuildConfig.DEBUG) return response("UNSUPPORTED_OPERATION")
                        val network = CoreStatus.networkDiagnostics?.snapshot()
                        JSONObject(Netapi.socketSnapshot()).put("phase", CoreStatus.phase)
                            .put("error", CoreStatus.error ?: JSONObject.NULL)
                            .put("pid", Process.myPid()).put("uid", Process.myUid())
                            .put("tun_instance", CoreStatus.activeService?.tunInstance ?: JSONObject.NULL)
                            .put("error_counts", JSONObject(CoreStatus.diagnostics.mapValues { it.value.get() }))
                            .put("error_details", JSONObject(CoreStatus.errorDetails.mapKeys { it.key.name }.mapValues { it.value.get() }))
                            .put("metadata_attempt_codes", JSONArray(CoreMetadata.debugAttemptCodes))
                            .put("metadata_attempt_details", JSONArray(CoreMetadata.debugAttemptDetails))
                            .put("server_probe_attempt_details", JSONArray(CoreServers.debugAttemptDetails))
                            .put("fetch_binding", CoreStatus.debugFetchBinding)
                            .put("socket_bind_counts", JSONObject(network?.bindCounts.orEmpty().mapKeys { it.key.name }))
                            .put("network_events", JSONArray(network?.events.orEmpty().map { event ->
                                JSONObject().put("kind", event.kind.name).put("elapsed_ms", event.elapsedMs)
                                    .put("network", event.network ?: JSONObject.NULL).put("value", event.value)
                            }))
                            .put("network_events_dropped", network?.dropped ?: 0L)
                            .toString().toByteArray(Charsets.UTF_8)
                    }
                    else -> if (BuildConfig.DEBUG && input.getString("op") == "lab_reset_network")
                        response(CoreStatus.activeService?.debugResetNetwork() ?: "RESET_NOT_CONNECTED")
                    else response("UNSUPPORTED_OPERATION")
                }
            } catch (_: Exception) { response("INVALID_REQUEST") }
        }
    }

    override fun onBind(intent: Intent?): IBinder = binder
    override fun onDestroy() {
        CoreServers.cancelAll()
        CoreClassicProbe.cancelAll()
        CoreActiveRtt.cancel()
        CoreFetch.cancelAll()
        CoreSession.cancelAll()
        super.onDestroy()
    }

    private fun parseValidatedRequest(raw: ByteArray): JSONObject {
        val nativeResult = runCatching {
            val canonical = Netapi.validateCoreRequest(raw)
            try { JSONObject(String(canonical, Charsets.UTF_8)) } finally { canonical.fill(0) }
        }
        if (nativeResult.isSuccess) return nativeResult.getOrThrow()
        val local = LocalCoreRequestValidator.validate(raw)
        if (local != null) return local
        throw nativeResult.exceptionOrNull() ?: IllegalArgumentException("INVALID_REQUEST")
    }

    private fun callV2(raw: ByteArray): ByteArray {
        var id = "invalid"
        return try {
            val request = parseValidatedRequest(raw)
            id = request.getString("id")
            val reply = JSONObject().put("v", 2).put("id", id).put("code", "OK")
            val operation = request.getString("op")
            if (operation == "app_update_status" || operation == "install_update_manifest") {
                check(DirectAppUpdate.enabled(this)) { "UPDATE_DISABLED" }
            }
            when (operation) {
                "app_policy_status" -> reply.put("data", CoreRuntime.criticalUpdateStatus())
                "capabilities" -> reply.put(
                    "data",
                    JSONObject()
                        .put("trust_configured", CoreRuntime.configured())
                        .put("app_routing", true)
                        .put("production_trust", CoreRuntime.productionTrustConfigured())
                        .put("profile_schema", 2)
                        .put("outbound_only", CoreRuntime.configured())
                        .put("always_on", CoreRuntime.configured() || CoreClassicImport.hasAnyProfile())
                        .put("mobile_sessions", CoreRuntime.configured())
                        .put("backend_protocol", CoreRuntime.configured())
                        .put("engine_name", NativeEngineInfo.engineName())
                        .put("engine_capabilities", NativeEngineInfo.engineCapabilitiesJson())
                        .put(
                            "commands",
                            JSONArray(
                                listOf(
                                    "account_status", "session_account_info", "session_email_resend", "session_register",
                                    "checkout_state", "checkout_open", "session_checkout_create", "session_checkout_resume",
                                    "session_checkout_status", "billing_status", "session_billing_plans", "session_billing_quote",
                                    "session_select_subscription", "subscriptions_status", "session_subscriptions", "session_account_login",
                                    "subscription_status", "session_subscription", "app_routing_status", "app_routing_apps",
                                    "set_app_routing", "ack_app_routing_notice", "server_status", "set_server_preferences",
                                    "network_settings_status", "set_network_mtu", "set_network_lan", "set_network_lan_proxy", "set_russian_sites_direct", "set_kill_switch_soft", "apply_network_settings",
                                    "server_check", "cancel_server_check", "status", "start", "stop", "pause", "resume",
                                    "select_netode_profile", "probe_active_rtt",
                                    "classic_status", "classic_select_active", "classic_preferences", "classic_link_take",
                                    "classic_batch_check", "classic_batch_status", "cancel_classic_batch_check",
                                    "classic_import", "classic_refresh", "classic_rename", "classic_remove", "classic_connect",
                                    "expert_settings_status", "set_expert_settings", "set_protocol_pin",
                                    "apply_emergency_code",
                                    "telemetry_status", "set_telemetry_opt_in", "submit_reachability_summary",
                                    "session_transactions", "transactions_status",
                                    "session_balance_pay", "session_balance_topup_link", "session_billing_upgrade",
                                    "session_referral", "referral_status",
                                    "session_account_settings", "session_reset_subscription_link", "session_consultant_chat",
                                    "session_support_v2_list", "session_support_v2_thread",
                                    "session_support_v2_create", "session_support_v2_reply",
                                    "session_support_v2_upload_attachment", "session_support_v2_download_attachment",
                                    "install_trust", "rotate_root", "install_profile", "profile_status", "clear_profile",
                                    "install_bootstrap", "bootstrap_status", "metadata_status", "metadata_refresh",
                                    "metadata_self_test", "maintenance_status", "maintenance_debug_run", "fetch", "fetch_status",
                                    "cancel_fetch", "session_status", "session_login", "session_staging_login", "session_staging_ca",
                                    "session_password_login", "session_backend_ca", "session_logout", "session_abort_login",
                                    "session_refresh", "session_retry", "session_profile", "session_job_status", "cancel_session",
                                ),
                            ),
                        ),
                )
                "status" -> {
                    val service = CoreStatus.activeService
                    val activeNetworkSettings = service?.activeNetworkSettings()
                    val networkAvailable = if (service?.tun != null) service.physicalNetwork() != null
                    else getSystemService(ConnectivityManager::class.java).activeNetwork != null
                    val connected = CoreStatus.phase == "CONNECTED"
                    val paused = CoreStatus.phase == "PAUSED"
                    reply.put(
                        "data",
                        (service?.protectionStatus() ?: JSONObject()
                            .put("always_on_enabled", false)
                            .put("lockdown_enabled", false)
                            .put("system_protection_known", false))
                            .put("phase", CoreStatus.phase)
                            .put("error", CoreStatus.error ?: JSONObject.NULL)
                            .put("vpn_permission_revoked", CoreStatus.vpnPermissionRevoked)
                            .put("network_available", networkAvailable)
                            .put("active_destination_revision", CoreDestinationRules.activeRevision() ?: JSONObject.NULL)
                            .put("active_network_revision", activeNetworkSettings?.first ?: JSONObject.NULL)
                            .put("active_mtu", activeNetworkSettings?.second ?: JSONObject.NULL)
                            .put("saved_profile_active", CoreStatus.savedProfileActive)
                            .put("endpoint_id", CoreStatus.endpointID ?: JSONObject.NULL)
                            // Frozen v1.0 status extensions (CORE_API_V2.md §1)
                            .put("uplink_bps", if (connected) CoreStatus.uplinkBps else 0L)
                            .put("downlink_bps", if (connected) CoreStatus.downlinkBps else 0L)
                            .put("connected_since", if (connected) CoreStatus.connectedSince else 0L)
                            .put("pause_until", if (paused) CoreStatus.pauseUntil else 0L)
                            .put("connect_stage", CoreStatus.connectStage)
                            .put("captive_portal_detected", CoreStatus.captivePortalDetected)
                            .put("captive_portal_url", CoreStatus.captivePortalUrl)
                            .put("active_profile_kind", CoreStatus.activeProfileKind)
                            .put("active_profile_id", CoreStatus.activeProfileId)
                            .put("active_profile_title", CoreStatus.activeProfileTitle)
                            .put("active_server_name", CoreStatus.activeServerName)
                            .put("active_server_country", CoreStatus.activeServerCountry)
                            .put("active_protocol", CoreStatus.activeProtocol)
                            .put("active_lan_proxy_enabled", connected && CoreStatus.activeLanProxyEnabled)
                            .put("active_lan_proxy_port", if (connected && CoreStatus.activeLanProxyEnabled) CoreStatus.activeLanProxyPort else 0)
                            .put("live_rtt_ms", if (connected) CoreStatus.liveRttMs else -1L)
                            .put("engine_name", NativeEngineInfo.engineName())
                            .put("engine_capabilities", NativeEngineInfo.engineCapabilitiesJson()),
                    )
                }
                "pause" -> {
                    val minutes = request.getJSONObject("params").getInt("minutes")
                    require(minutes in VpnPauseStateMachine.ALLOWED_MINUTES) { "INVALID_REQUEST" }
                    val service = CoreStatus.activeService
                    check(service != null && CoreStatus.phase in setOf("CONNECTED", "PAUSED")) { "VPN_NOT_CONNECTED" }
                    val result = service.pauseTunnelFromIpc(minutes)
                    reply.put(
                        "data",
                        JSONObject()
                            .put("pause_until", result.pauseUntilEpochSec)
                            .put("lockdown_warning", result.lockdownWarning),
                    )
                }
                "resume" -> {
                    if (android.net.VpnService.prepare(this) != null) {
                        reply.put("code", "CONSENT_REQUIRED")
                    } else {
                        val service = CoreStatus.activeService
                        if (service != null && CoreStatus.phase == "PAUSED") {
                            startForegroundService(
                                Intent(this, NetodeVpnService::class.java).setAction(NetodeVpnService.RESUME_VPN),
                            )
                            reply.put("code", "ACCEPTED")
                        } else if (CoreStatus.phase in setOf("STOPPED", "FAILED")) {
                            startForegroundService(
                                Intent(this, NetodeVpnService::class.java).setAction(NetodeVpnService.START_QUICK),
                            )
                            reply.put("code", "ACCEPTED")
                        } else {
                            reply.put("code", "ACCEPTED")
                        }
                    }
                }
                "stop" -> {
                    binder.call("{\"v\":1,\"op\":\"stop\"}".toByteArray())
                    reply.put("code", "ACCEPTED")
                }
                "select_netode_profile" -> reply.put("data", CoreClassicImport.clearActive())
                "probe_active_rtt" -> reply.put("data", CoreActiveRtt.trigger(this))
                "classic_status" -> reply.put("data", CoreClassicImport.summary())
                "classic_select_active" -> reply.put(
                    "data",
                    CoreClassicImport.selectActive(request.getJSONObject("params").getString("profile_id")),
                )
                "classic_preferences" -> reply.put(
                    "data",
                    CoreClassicImport.setPreferences(request.getJSONObject("params")),
                )
                "classic_link_take" -> reply.put(
                    "data",
                    CoreClassicImport.takeLink(request.getJSONObject("params").getString("profile_id")),
                )
                "classic_server_check" -> reply.put("code", "ACCEPTED").put("data", CoreClassicProbe.start(this, request))
                "classic_server_status" -> reply.put("data", CoreClassicProbe.status(request.getJSONObject("params").getString("job_id")))
                "cancel_classic_server_check" -> reply.put("code", CoreClassicProbe.cancel(request.getJSONObject("params").getString("job_id")))
                "classic_batch_check" -> {
                    val (batchCode, batchData) = CoreClassicProbe.startBatch(this, request)
                    reply.put("code", batchCode).put("data", batchData)
                }
                "classic_batch_status" -> reply.put("data", CoreClassicProbe.batchStatus(request.getJSONObject("params").getString("job_id")))
                "cancel_classic_batch_check" -> reply.put("code", CoreClassicProbe.cancelBatch(request.getJSONObject("params").getString("job_id")))
                "submit_reachability_summary" -> reply.put("data", CoreTelemetry.submitSummary(this))
                "transactions_status" -> reply.put("data", CoreSession.transactionsSummary())
                "referral_status" -> reply.put("data", CoreSession.referralSummary())
                "session_transactions", "session_referral",
                "session_balance_pay", "session_balance_topup_link", "session_billing_upgrade",
                "session_account_settings", "session_reset_subscription_link", "session_consultant_chat" ->
                    reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "classic_import" -> {
                    val params = request.getJSONObject("params")
                    reply.put("data", CoreClassicImport.import(this, params.getString("source"), params.getBoolean("allow_http")))
                }
                "classic_refresh" -> reply.put("data", CoreClassicImport.refresh(this, request.getJSONObject("params").getString("profile_id")))
                "classic_rename" -> request.getJSONObject("params").let {
                    reply.put("data", CoreClassicImport.rename(it.getString("profile_id"), it.getString("title")))
                }
                "classic_remove" -> reply.put("data", CoreClassicImport.remove(request.getJSONObject("params").getString("profile_id")))
                "classic_promotion_status" -> reply.put(
                    "data",
                    JSONObject().put(
                        "available",
                        CoreClassicImport.recognizedSource(request.getJSONObject("params").getString("profile_id")) != null,
                    ),
                )
                "classic_fallback" -> {
                    val source = CoreSession.guestFallbackSource()
                    reply.put("data", CoreClassicImport.import(this, source, false, netodeFallback = true))
                }
                "classic_connect" -> {
                    if (android.net.VpnService.prepare(this) != null) reply.put("code", "CONSENT_REQUIRED")
                    else {
                        val params = request.getJSONObject("params")
                        val revision = params.getString("revision")
                        val index = params.getInt("index")
                        check(CoreClassicImport.available(revision, index)) {
                            "CLASSIC_SUBSCRIPTION_CHANGED"
                        }
                        startForegroundService(
                            Intent(this, NetodeVpnService::class.java)
                                .setAction(NetodeVpnService.START_CLASSIC)
                                .putExtra("revision", revision)
                                .putExtra("index", index),
                        )
                        reply.put("code", "ACCEPTED")
                    }
                }
                "fetch" -> reply.put("code", "ACCEPTED").put("data", CoreFetch.start(this, request))
                "fetch_status" -> reply.put("data", CoreFetch.status(request.getJSONObject("params").getString("job_id")))
                "cancel_fetch" -> reply.put("code", CoreFetch.cancel(request.getJSONObject("params").getString("job_id")))
                "session_status" -> reply.put("data", CoreSession.summary())
                "session_google_challenge" -> reply.put("data", CoreSession.googleChallenge(this))
                "session_google_link_challenge" -> reply.put("data", CoreSession.googleChallenge(this, linking = true))
                "session_account_close_google_challenge" -> reply.put("data", CoreSession.googleChallenge(this, closing = true))
                "session_guest_session", "session_guest_from_classic", "session_guest_upgrade",
                "session_guest_profile", "session_guest_subscription", "session_guest_discard", "session_guest_cancel" ->
                    reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "guest_subscription_status" -> reply.put("data", CoreSession.guestSubscriptionSummary)
                "session_trial_offer", "session_trial_activate" ->
                    reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "session_google", "session_google_link" -> reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "session_email_password" -> reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "session_password_change" -> reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "session_tg_start", "session_tg_link_start", "session_tg_link_code" -> reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "session_pair_claim" -> reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "subscription_status" -> reply.put("data", CoreSession.subscriptionSummary())
                "subscriptions_status" -> reply.put("data", CoreSession.subscriptionSummary(inventory = true))
                "billing_status" -> reply.put("data", CoreSession.billingSummary())
                "checkout_state" -> reply.put("data", CoreSession.checkoutSummary())
                "profile_expiry_status" -> reply.put("data", CoreRuntime.expiryStatus())
                "checkout_open" -> reply.put("data", CoreSession.checkoutOpen())
                "session_checkout_create", "session_checkout_resume", "session_checkout_status" -> reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "session_billing_plans", "session_billing_quote" -> reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "session_staging_ca" -> reply.put("code", CoreSession.installStagingCa(this, request.getJSONObject("params").getString("certificate")))
                "session_backend_ca" -> reply.put("code", CoreSession.installBackendCa(this, request.getJSONObject("params").getString("certificate")))
                "session_self_test" -> { check(BuildConfig.DEBUG); reply.put("data", JSONObject().put("passed", SessionChecks.run(this))) }
                "session_staging_self_test" -> { check(BuildConfig.DEBUG); reply.put("data", JSONObject().put("passed", StagingSessionChecks.run(this))) }
                "session_backend_self_test" -> {
                    check(BuildConfig.DEBUG)
                    reply.put(
                        "data",
                        JSONObject().put("passed", BackendSessionChecks.run(this))
                            .put("subscription_passed", subscriptionDiagnosticChecks(this))
                            .put("selection_passed", subscriptionSelectionDiagnosticChecks(this)),
                    )
                }
                "metadata_self_test" -> { check(BuildConfig.DEBUG); reply.put("data", JSONObject().put("passed", MetadataChecks.run(this))) }
                "maintenance_status" -> reply.put("data", CoreMaintenance.summary(this))
                "app_routing_status" -> reply.put("data", CoreAppRouting.summary(this))
                "app_routing_apps" -> reply.put("data", CoreAppRouting.apps(this))
                "ack_app_routing_notice" -> reply.put("data", CoreAppRouting.acknowledge(this))
                "set_app_routing" -> reply.put("data", CoreAppRouting.set(this, request.getJSONObject("params")))
                "destination_rules_status" -> reply.put("data", CoreDestinationRules.status(this))
                "preview_destination_rule" -> reply.put("data", CoreDestinationRules.preview(this, request.getJSONObject("params")))
                "add_destination_rule" -> reply.put("data", CoreDestinationRules.add(this, request.getJSONObject("params")))
                "remove_destination_rule" -> reply.put("data", CoreDestinationRules.remove(this, request.getJSONObject("params")))
                "apply_destination_rules" -> reply.put("data", CoreDestinationRules.apply(this, request.getJSONObject("params")))
                "network_settings_status" -> reply.put("data", CoreNetworkSettings.snapshot(this).json())
                "set_network_mtu" -> reply.put("data", CoreNetworkSettings.setMtu(this, request.getJSONObject("params")))
                "set_network_lan" -> reply.put("data", CoreNetworkSettings.setLan(this, request.getJSONObject("params")))
                "set_network_lan_proxy" -> reply.put("data", CoreNetworkSettings.setLanProxy(this, request.getJSONObject("params")))
                "set_russian_sites_direct" -> reply.put("data", CoreNetworkSettings.setRussianSitesDirect(this, request.getJSONObject("params")))
                "set_kill_switch_soft" -> reply.put("data", CoreNetworkSettings.setKillSwitchSoft(this, request.getJSONObject("params")))
                "apply_network_settings" -> reply.put("data", CoreNetworkSettings.apply(this, request.getJSONObject("params")))
                "server_status" -> reply.put("data", CoreServers.summary(this))
                "server_check" -> reply.put("code", "ACCEPTED").put("data", CoreServers.start(this, request))
                "cancel_server_check" -> reply.put("code", CoreServers.cancel(request.getJSONObject("params").getString("job_id")))
                "maintenance_debug_run" -> { check(BuildConfig.DEBUG); CoreMaintenance.debugSchedule(this); reply.put("code", "ACCEPTED") }
                "session_restart_prepare", "session_restart_verify" -> reply.put(
                    "data",
                    SessionRestartCheck.run(
                        this,
                        request.getJSONObject("params").getString("checkpoint"),
                        request.getString("op") == "session_restart_prepare",
                    ),
                )
                "session_job_status" -> reply.put("data", CoreSession.status(request.getJSONObject("params").getString("job_id")))
                "subscription_link_take" -> reply.put("data", CoreSession.takeSubscriptionLink(request.getJSONObject("params").getString("job_id")))
                "session_subscription_link" -> reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "session_support_list", "session_support_open",
                "session_support_v2_list", "session_support_v2_thread",
                "session_support_v2_create", "session_support_v2_reply",
                "session_support_v2_upload_attachment", "session_support_v2_download_attachment" ->
                    reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "session_account_close", "session_account_close_tg_start", "session_account_close_tg_poll" ->
                    reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "cancel_session" -> reply.put("code", CoreSession.cancel(request.getJSONObject("params").getString("job_id")))
                "account_status" -> reply.put("data", CoreSession.accountSummary())
                "email_verification_self_test" -> reply.put("data", JSONObject().put("passed", EmailVerificationChecks.run(this)))
                "session_account_info", "session_email_resend" -> reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "devices_status" -> reply.put("data", CoreSession.devicesSummary())
                "session_devices", "session_device_revoke" -> reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "metadata_refresh", "session_login", "session_staging_login", "session_password_login",
                "session_account_login", "session_telegram_code", "session_register", "session_select_subscription",
                "session_logout", "session_abort_login", "session_refresh", "session_retry", "session_profile",
                "session_subscription", "session_subscriptions" -> reply.put("code", "ACCEPTED").put("data", CoreSession.start(this, request))
                "start" -> {
                    if (android.net.VpnService.prepare(this) != null) reply.put("code", "CONSENT_REQUIRED")
                    else {
                        if (!CoreRuntime.configured()) error("TRUST_UNCONFIGURED")
                        startForegroundService(
                            Intent(this, NetodeVpnService::class.java)
                                .setAction(NetodeVpnService.START_SAVED)
                                .putExtra(NetodeVpnService.ENDPOINT, request.getJSONObject("params").getString("endpoint_id")),
                        )
                        reply.put("code", "ACCEPTED")
                    }
                }
                else -> {
                    val op = request.getString("op")
                    if (op in READ_ONLY_STATE_OPS) {
                        return CoreRuntime.query(raw).getJSONObject("response").toString().toByteArray()
                    }
                    if (op == "clear_profile") CoreFetch.cancelAll()
                    val action = { CoreRuntime.transaction(raw).getJSONObject("response") }
                    val result = when (op) {
                        "install_trust", "rotate_root", "install_bootstrap", "install_metadata" -> CoreSession.trustMutation(action)
                        "clear_profile" -> { CoreServers.cancelAll(); CoreSession.clearProfile(action) }
                        "set_server_preferences" -> { CoreServers.cancelAll(); action() }
                        else -> action()
                    }
                    if (result.getString("code") == "OK" && op in setOf("install_trust", "rotate_root", "install_bootstrap", "install_metadata")) CoreFetch.cancelAll()
                    if (result.getString("code") == "OK" && op in setOf("install_trust", "rotate_root", "install_metadata")) CoreServers.cancelAll()
                    if (CoreStatus.savedProfileActive || CoreStatus.savedStartPending) {
                        var stop = op == "clear_profile"
                        if (op in setOf("install_trust", "install_metadata")) {
                            try {
                                CoreRuntime.query(
                                    JSONObject().put("v", 2).put("id", "check-revocation")
                                        .put("op", "profile_status").put("params", JSONObject()).toString().toByteArray(),
                                )
                            } catch (_: Exception) { stop = true }
                        }
                        if (stop) binder.call("{\"v\":1,\"op\":\"stop\"}".toByteArray())
                    }
                    return result.toString().toByteArray()
                }
            }
            reply.toString().toByteArray()
        } catch (failure: Exception) {
            JSONObject().put("v", 2).put("id", id).put("code", CoreRuntime.failureCode(failure)).toString().toByteArray()
        }
    }

    private fun response(code: String): ByteArray =
        JSONObject().put("v", 1).put("code", code).toString().toByteArray(Charsets.UTF_8)

    companion object {
        private val READ_ONLY_STATE_OPS = setOf(
            "profile_status",
            "metadata_status",
            "bootstrap_status",
            "profile_expiry_status",
            "session_selection_status",
            "app_update_status",
            "app_update_policy_status",
            "routing_preset_policy",
            "routing_preset_status",
            "expert_settings_status",
            "telemetry_status",
        )
    }
}
