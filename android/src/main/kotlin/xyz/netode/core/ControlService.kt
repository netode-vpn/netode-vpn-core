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
}

class ControlService : Service() {
    private val binder = object : ICoreControl.Stub() {
        override fun call(request: ByteArray?): ByteArray {
            if (Binder.getCallingUid() != Process.myUid()) throw SecurityException("Caller UID rejected")
            if (request == null || request.size !in 1..4096) return response("INVALID_REQUEST")
            return try {
                val input = JSONObject(String(request, Charsets.UTF_8))
                if (input.length() != 2 || input.getInt("v") != 1) return response("INVALID_REQUEST")
                when (input.getString("op")) {
                    "status" -> JSONObject()
                        .put("v", 1).put("phase", CoreStatus.phase)
                        .put("engine_version", Netapi.version())
                        .put("error", CoreStatus.error ?: JSONObject.NULL)
                        .put("node_address", CoreStatus.nodeAddress ?: JSONObject.NULL)
                        .toString().toByteArray(Charsets.UTF_8)
                    "stop" -> {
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

    private fun response(code: String): ByteArray =
        JSONObject().put("v", 1).put("code", code).toString().toByteArray(Charsets.UTF_8)
}
