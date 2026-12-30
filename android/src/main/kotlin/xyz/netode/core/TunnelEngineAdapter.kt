package xyz.netode.core

import android.net.Network
import org.json.JSONArray
import org.json.JSONObject
import xyz.netode.netapi.Netapi
import java.security.SecureRandom

internal data class TunnelStartRequest(
    val service: NetodeVpnService,
    val ticket: Long,
    val isCancelled: () -> Boolean,
    val profileBytes: ByteArray,
    val nodeDns: Boolean,
    val diagnostics: Boolean,
    val endpointId: String?,
    val classicTarget: ClassicRecoveryTarget?,
    val explicitClassic: Triple<String?, String?, Int>?,
    val switchFrom: String?,
    val appRouting: CoreAppRouting.Snapshot,
    val destinationRules: CoreDestinationRules.Snapshot,
    val networkSettings: CoreNetworkSettings.Snapshot,
    val cloudRulesPreset: ByteArray,
    val previousPhysical: Network?,
    val onStageChanged: (String) -> Unit,
    val onValidatedForRecovery: () -> Unit,
    val onRequestStop: () -> Unit,
)

internal data class TunnelStartResult(
    val nodeAddress: String?,
    val canonicalProtocol: String,
    val activeServerFallbackName: String,
    val resolvedClassicTarget: ClassicRecoveryTarget?,
    val stageBeforeFailure: String = "START_ENGINE",
    val lanProxyActive: Boolean = false,
    val lanProxyPort: Int = 0,
)

internal data class EngineStatsSample(
    val uplinkBps: Long,
    val downlinkBps: Long,
    val activeProtocol: String,
    val engineName: String,
)

internal class TunnelStageException(val stage: String, cause: Throwable) : Exception(cause.message ?: stage, cause)

/**
 * Engine-agnostic Android VPN tunnel adapter.
 * Concrete flavor implementations live in `src/singbox/` and `src/xray/`.
 */
internal interface TunnelEngineAdapter {
    fun start(request: TunnelStartRequest): TunnelStartResult
    fun close(keepTun: Boolean = false)
    fun physicalNetwork(): Network?
    fun isRunning(): Boolean
    fun resetNetwork()
    fun stats(): EngineStatsSample?
}

/** Generates randomized RFC 6598 (100.64.0.0/10) /30 TUN interface IPv4 addresses. */
internal object TunAddressGenerator {
    private val random = SecureRandom()

    fun randomRfc6598HostIp(): String {
        val second = 64 + random.nextInt(64) // 64..127 -> 100.64.0.0/10
        val third = 1 + random.nextInt(254)  // 1..254
        val block = random.nextInt(63)       // 0..62
        val host = block * 4 + 1             // .1, .5, .9, ... (first usable host in /30)
        return "100.$second.$third.$host"
    }

    fun isValidRfc6598Slash30Host(ip: String): Boolean {
        val parts = ip.split('.')
        if (parts.size != 4) return false
        val nums = parts.map { it.toIntOrNull() ?: return false }
        return nums[0] == 100 && nums[1] in 64..127 && nums[2] in 0..255 && nums[3] in 1..254 && (nums[3] % 4 == 1)
    }
}

internal object NativeEngineInfo {
    fun engineName(): String =
        runCatching { Netapi.engineName() }.getOrNull()?.takeIf { it.isNotEmpty() } ?: BuildConfig.ENGINE_NAME

    fun engineCapabilitiesJson(): JSONArray {
        val raw = runCatching { Netapi.engineCapabilities() }.getOrNull()
        if (raw != null && raw.isNotEmpty()) {
            val parsed = runCatching { JSONObject(String(raw, Charsets.UTF_8)).optJSONArray("protocols") }.getOrNull()
            if (parsed != null && parsed.length() > 0) return parsed
        }
        return EngineCapabilities.capabilitiesJson(engineName())
    }

    fun parseEngineStats(raw: ByteArray?): EngineStatsSample? {
        if (raw == null || raw.isEmpty()) return null
        val json = runCatching { JSONObject(String(raw, Charsets.UTF_8)) }.getOrNull() ?: return null
        return EngineStatsSample(
            uplinkBps = json.optLong("uplink_bps", 0L).coerceAtLeast(0L),
            downlinkBps = json.optLong("downlink_bps", 0L).coerceAtLeast(0L),
            activeProtocol = json.optString("active_protocol", ""),
            engineName = json.optString("engine_name", engineName()),
        )
    }
}
