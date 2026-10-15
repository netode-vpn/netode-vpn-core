package xyz.netode.core

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.Process
import org.json.JSONObject
import xyz.netode.netapi.Netapi
import xyz.netode.libbox.Libbox
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

internal object CoreStatus {
    @Volatile var phase: String = "STOPPED"
    @Volatile var error: String? = null
    @Volatile var nodeAddress: String? = null
    @Volatile var diagnostics = ConcurrentHashMap<String, AtomicInteger>()
    @Volatile var activeService: NetodeVpnService? = null
    @Volatile var savedProfileActive = false
    @Volatile var savedStartPending = false
}

class ControlService : Service() {
    override fun onCreate() { super.onCreate(); CoreRuntime.initialize(this);CoreSession.restore(this) }
    private val binder = object : ICoreControl.Stub() {
        override fun call(request: ByteArray?): ByteArray {
            if (Binder.getCallingUid() != Process.myUid()) throw SecurityException("Caller UID rejected")
            if (request == null || request.size !in 1..384*1024) return response("INVALID_REQUEST")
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
                        stopService(Intent(this@ControlService, VpnRecoveryService::class.java))
                        CoreStatus.activeService?.cancelRecovery()
                        try { CoreRuntime.disableRecovery() }
                        catch (_: Exception) { CoreStatus.error = "RECOVERY_STOP_STATE_UNAVAILABLE" }
                        if (CoreStatus.activeService != null) {
                            startService(Intent(this@ControlService, NetodeVpnService::class.java).setAction(NetodeVpnService.STOP))
                        } else synchronized(CoreStatus) {
                            if (CoreStatus.activeService == null && CoreStatus.phase == "FAILED") {
                                CoreStatus.error = null; CoreStatus.nodeAddress = null; CoreStatus.phase = "STOPPED"
                            }
                        }
                        response("ACCEPTED")
                    }
                    "self_test" -> {
                        if (!BuildConfig.DEBUG) return response("UNSUPPORTED_OPERATION")
                        check(Netapi.version() == "1.13.13")
                        val fixture = """{"server":"192.0.2.1","port":443,"uuid":"00112233-4455-6677-8899-aabbccddeeff","server_name":"example.com","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"abcd"}"""
                        Libbox.checkConfig(Netapi.composeLabProfile(fixture.toByteArray()))
                        var rejected = false
                        try { Netapi.composeLabProfile("{\"inbounds\":[]}".toByteArray()) }
                        catch (_: Exception) { rejected = true }
                        check(rejected)
                        response("SELF_TEST_PASSED")
                    }
                    "lab_snapshot_check" -> {
                        if (!BuildConfig.DEBUG) return response("UNSUPPORTED_OPERATION")
                        Netapi.checkSocketSnapshot()
                        response("SNAPSHOT_CHECK_PASSED")
                    }
                    "lab_snapshot" -> {
                        if (!BuildConfig.DEBUG) return response("UNSUPPORTED_OPERATION")
                        JSONObject(Netapi.socketSnapshot()).put("phase", CoreStatus.phase)
                            .put("error", CoreStatus.error ?: JSONObject.NULL)
                            .put("pid", Process.myPid()).put("uid", Process.myUid())
                            .put("error_counts", JSONObject(CoreStatus.diagnostics.mapValues { it.value.get() }))
                            .toString().toByteArray(Charsets.UTF_8)
                    }
                    else -> response("UNSUPPORTED_OPERATION")
                }
            } catch (_: Exception) { response("INVALID_REQUEST") }
        }
    }

    override fun onBind(intent: Intent?): IBinder = binder
    override fun onDestroy() { CoreFetch.cancelAll(); CoreSession.cancelAll(); super.onDestroy() }

    private fun callV2(raw: ByteArray): ByteArray {
        var id = "invalid"
        return try {
            val canonical = Netapi.validateCoreRequest(raw)
            val request = JSONObject(String(canonical, Charsets.UTF_8)); canonical.fill(0)
            id = request.getString("id")
            val reply = JSONObject().put("v", 2).put("id", id).put("code", "OK")
            when (request.getString("op")) {
                "capabilities" -> reply.put("data", JSONObject().put("trust_configured", CoreRuntime.configured())
                    .put("production_trust", false).put("profile_schema", 1)
                    .put("outbound_only", CoreRuntime.configured()).put("always_on", CoreRuntime.configured())
                    .put("mobile_sessions",BuildConfig.DEBUG)
                    .put("backend_protocol",BuildConfig.DEBUG)
                    .put("commands", org.json.JSONArray(listOf("status", "start", "stop", "install_trust", "rotate_root", "install_profile", "profile_status", "clear_profile", "install_bootstrap", "bootstrap_status", "fetch", "fetch_status", "cancel_fetch", "session_status", "session_login", "session_staging_login", "session_staging_ca", "session_password_login", "session_backend_ca", "session_logout", "session_abort_login", "session_refresh", "session_retry", "session_profile", "session_job_status", "cancel_session"))))
                "status" -> reply.put("data", (CoreStatus.activeService?.protectionStatus() ?: JSONObject()
                    .put("always_on_enabled", false).put("lockdown_enabled", false).put("system_protection_known", false))
                    .put("phase", CoreStatus.phase).put("error", CoreStatus.error ?: JSONObject.NULL))
                "stop" -> { binder.call("{\"v\":1,\"op\":\"stop\"}".toByteArray()); reply.put("code", "ACCEPTED") }
                "fetch" -> reply.put("code", "ACCEPTED").put("data", CoreFetch.start(this, request))
                "fetch_status" -> reply.put("data", CoreFetch.status(request.getJSONObject("params").getString("job_id")))
                "cancel_fetch" -> reply.put("code", CoreFetch.cancel(request.getJSONObject("params").getString("job_id")))
                "session_status" -> reply.put("data",CoreSession.summary())
                "session_staging_ca" -> reply.put("code",CoreSession.installStagingCa(this,request.getJSONObject("params").getString("certificate")))
                "session_backend_ca" -> reply.put("code",CoreSession.installBackendCa(this,request.getJSONObject("params").getString("certificate")))
                "session_self_test" -> { check(BuildConfig.DEBUG);reply.put("data",JSONObject().put("passed",SessionChecks.run(this))) }
                "session_staging_self_test" -> { check(BuildConfig.DEBUG);reply.put("data",JSONObject().put("passed",StagingSessionChecks.run(this))) }
                "session_backend_self_test" -> { check(BuildConfig.DEBUG);reply.put("data",JSONObject().put("passed",BackendSessionChecks.run(this))) }
                "session_restart_prepare", "session_restart_verify" -> reply.put("data",SessionRestartCheck.run(this,
                    request.getJSONObject("params").getString("checkpoint"),request.getString("op")=="session_restart_prepare"))
                "session_job_status" -> reply.put("data",CoreSession.status(request.getJSONObject("params").getString("job_id")))
                "cancel_session" -> reply.put("code",CoreSession.cancel(request.getJSONObject("params").getString("job_id")))
                "session_login", "session_staging_login", "session_password_login", "session_logout", "session_abort_login", "session_refresh", "session_retry", "session_profile" -> reply.put("code","ACCEPTED").put("data",CoreSession.start(this,request))
                "start" -> {
                    if (android.net.VpnService.prepare(this) != null) reply.put("code", "CONSENT_REQUIRED")
                    else {
                        if (!CoreRuntime.configured()) error("TRUST_UNCONFIGURED")
                        startForegroundService(Intent(this, NetodeVpnService::class.java).setAction(NetodeVpnService.START_SAVED)
                            .putExtra(NetodeVpnService.ENDPOINT, request.getJSONObject("params").getString("endpoint_id")))
                        reply.put("code", "ACCEPTED")
                    }
                }
                else -> {
                    if (request.getString("op") == "clear_profile") CoreFetch.cancelAll()
                    val op=request.getString("op")
                    val action={CoreRuntime.transaction(raw).getJSONObject("response")}
                    val result=when(op) {
                        "install_trust", "rotate_root", "install_bootstrap" -> CoreSession.trustMutation(action)
                        "clear_profile" -> CoreSession.clearProfile(action)
                        else -> action()
                    }
                    if (result.getString("code") == "OK" && request.getString("op") in setOf("install_trust", "rotate_root", "install_bootstrap")) CoreFetch.cancelAll()
                    if (CoreStatus.savedProfileActive || CoreStatus.savedStartPending) {
                        val op = request.getString("op")
                        var stop = op == "clear_profile"
                        if (op == "install_trust") {
                            try {
                                CoreRuntime.transaction(JSONObject().put("v", 2).put("id", "check-revocation")
                                    .put("op", "profile_status").put("params", JSONObject()).toString().toByteArray())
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
}
