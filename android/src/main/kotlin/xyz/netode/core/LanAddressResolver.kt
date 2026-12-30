package xyz.netode.core

import java.net.Inet4Address
import java.net.NetworkInterface

enum class LanInterfaceKind(val priority: Int) {
    HOTSPOT(0),
    USB_TETHER(1),
    WIFI(2),
    ETHERNET(3),
    LAN(4),
}

data class LanAddressInfo(
    val interfaceName: String,
    val ipv4: String,
    val kind: LanInterfaceKind,
)

/**
 * Enumerates active private IPv4 interfaces suitable for sharing the local VPN proxy
 * across Wi-Fi LAN, Android Wi-Fi Hotspot (ap/swlan/softap), USB tethering, and Ethernet.
 */
object LanAddressResolver {
    private val ignoredPrefixes = listOf(
        "lo", "tun", "tap", "ppp", "rmnet", "ccmni", "v4-rmnet", "dummy", "p2p", "ip6tnl", "sit",
    )

    fun resolve(): List<LanAddressInfo> {
        val result = mutableListOf<LanAddressInfo>()
        val interfaces = runCatching { NetworkInterface.getNetworkInterfaces() }.getOrNull() ?: return emptyList()
        while (interfaces.hasMoreElements()) {
            val iface = interfaces.nextElement()
            val usable = runCatching { iface.isUp && !iface.isLoopback && !iface.isVirtual }.getOrDefault(false)
            if (!usable) continue
            val name = iface.name.orEmpty()
            val addresses = runCatching { iface.inetAddresses }.getOrNull() ?: continue
            while (addresses.hasMoreElements()) {
                val addr = addresses.nextElement()
                if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                    val host = addr.hostAddress.orEmpty()
                    classify(name, host)?.let(result::add)
                }
            }
        }
        return result
            .distinctBy { it.ipv4 }
            .sortedWith(compareBy<LanAddressInfo> { it.kind.priority }.thenBy { it.interfaceName }.thenBy { it.ipv4 })
    }

    fun classify(interfaceName: String, ipv4: String): LanAddressInfo? {
        val name = interfaceName.trim().lowercase()
        if (name.isEmpty() || ignoredPrefixes.any { name.startsWith(it) }) return null
        if (!isRfc1918Ipv4(ipv4)) return null
        val kind = when {
            name.startsWith("ap") || name.startsWith("swlan") || name.startsWith("softap") ||
                name == "wlan1" || name == "wlan2" -> LanInterfaceKind.HOTSPOT
            name.startsWith("rndis") || name.startsWith("usb") || name.startsWith("ncm") -> LanInterfaceKind.USB_TETHER
            name.startsWith("wlan") || name.startsWith("wifi") -> LanInterfaceKind.WIFI
            name.startsWith("eth") || name.startsWith("en") -> LanInterfaceKind.ETHERNET
            else -> LanInterfaceKind.LAN
        }
        return LanAddressInfo(interfaceName = interfaceName.trim(), ipv4 = ipv4.trim(), kind = kind)
    }

    fun isRfc1918Ipv4(ipv4: String): Boolean {
        val parts = ipv4.trim().split('.')
        if (parts.size != 4) return false
        val octets = parts.map { it.toIntOrNull() ?: return false }
        if (octets.any { it !in 0..255 }) return false
        return when {
            octets[0] == 10 -> true
            octets[0] == 172 && octets[1] in 16..31 -> true
            octets[0] == 192 && octets[1] == 168 -> true
            else -> false
        }
    }

    fun httpPortForEngine(primaryPort: Int, engineName: String): Int {
        if (!engineName.equals("xray", ignoreCase = true)) return primaryPort
        return if (primaryPort >= CoreNetworkSettings.MAX_LAN_PROXY_PORT) primaryPort - 1 else primaryPort + 1
    }
}
