package xyz.netode.core

import org.json.JSONArray
import org.json.JSONObject

internal data class ClassicRecoveryTarget(
    val profileId: String,
    val revision: String,
    val index: Int,
    val title: String,
    val serverName: String,
    val serverCountry: String,
    val protocol: String,
)

internal sealed class RecoveryChoice {
    data object Netode : RecoveryChoice()
    data class Classic(val target: ClassicRecoveryTarget) : RecoveryChoice()
    data object None : RecoveryChoice()
}

/** Pure policy deciding whether START_STICKY / Always-on / QuickTile restores Netode or Classic. */
internal object ClassicRecoveryPolicy {
    fun chooseRecoveryTarget(
        netodeConfigured: Boolean,
        netodeHasProfile: Boolean,
        netodeRecoveryDesired: Boolean,
        activeProfileKind: String,
        classicTarget: ClassicRecoveryTarget?,
        classicRecoveryDesired: Boolean,
        allowSystemFallback: Boolean,
    ): RecoveryChoice {
        val netodeEligible = netodeConfigured && netodeHasProfile &&
            (netodeRecoveryDesired || allowSystemFallback)
        val classicEligible = classicTarget != null &&
            (classicRecoveryDesired || allowSystemFallback)

        if (activeProfileKind == "classic" && classicEligible) {
            return RecoveryChoice.Classic(classicTarget!!)
        }
        if (netodeRecoveryDesired && netodeConfigured && netodeHasProfile) {
            return RecoveryChoice.Netode
        }
        if (classicRecoveryDesired && classicTarget != null) {
            return RecoveryChoice.Classic(classicTarget)
        }
        if (allowSystemFallback) {
            if (activeProfileKind == "classic" && classicTarget != null) {
                return RecoveryChoice.Classic(classicTarget)
            }
            if (netodeEligible) return RecoveryChoice.Netode
            if (classicEligible) return RecoveryChoice.Classic(classicTarget!!)
        }
        return RecoveryChoice.None
    }
}

internal object ProtocolMetadataParser {
    fun canonicalProtocolFromConfig(configJson: String): String {
        val parsed = runCatching { JSONObject(configJson) }.getOrNull() ?: return ""
        val outbounds = parsed.optJSONArray("outbounds") ?: return ""
        val primary = (0 until outbounds.length())
            .mapNotNull { outbounds.optJSONObject(it) }
            .firstOrNull { outbound ->
                val type = outbound.optString("type")
                type !in setOf("direct", "block", "dns", "selector", "urltest")
            } ?: return ""
        return canonicalProtocolFromOutbound(primary)
    }

    fun canonicalProtocolFromOutbound(outbound: JSONObject): String {
        val type = outbound.optString("type").lowercase()
        val tls = outbound.optJSONObject("tls")
        val reality = tls?.optJSONObject("reality")?.optBoolean("enabled") == true
        val transport = outbound.optJSONObject("transport")?.optString("type")?.lowercase().orEmpty()
        return when (type) {
            "vless" -> when {
                reality && transport in setOf("xhttp", "splithttp") -> "vless-reality-xhttp"
                reality && (transport.isEmpty() || transport == "tcp") -> "vless-reality-tcp"
                else -> "vless"
            }
            "vmess" -> "vmess"
            "trojan" -> "trojan"
            "shadowsocks" -> "shadowsocks"
            "shadowtls" -> "shadowtls-v3"
            "hysteria2" -> if (outbound.optJSONObject("obfs")?.optString("type") == "salamander") {
                "hysteria2-salamander"
            } else {
                "hysteria2"
            }
            "wireguard" -> "wireguard"
            "anytls" -> "anytls"
            else -> ""
        }
    }
}

internal object EngineCapabilities {
    val SINGBOX_PROTOCOLS = listOf(
        "vless-reality-tcp",
        "vless-reality-xhttp",
        "shadowtls-v3",
        "hysteria2-salamander",
        "vless",
        "vmess",
        "trojan",
        "shadowsocks",
        "wireguard",
        "anytls",
    )

    val XRAY_PROTOCOLS = listOf(
        "vless-reality-tcp",
        "vless-reality-xhttp",
        "hysteria2-salamander",
        "vless",
        "vmess",
        "trojan",
        "shadowsocks",
        "wireguard",
    )

    fun capabilitiesFor(engineName: String): List<String> =
        if (engineName == "xray") XRAY_PROTOCOLS else SINGBOX_PROTOCOLS

    fun capabilitiesJson(engineName: String): JSONArray = JSONArray(capabilitiesFor(engineName))
}
