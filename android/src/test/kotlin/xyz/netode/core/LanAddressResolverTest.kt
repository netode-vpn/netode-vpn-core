package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LanAddressResolverTest {
    @Test fun classifiesPrivateInterfacesAndFiltersNonLanOrPublicAddresses() {
        assertEquals(
            LanAddressInfo("ap0", "192.168.43.1", LanInterfaceKind.HOTSPOT),
            LanAddressResolver.classify("ap0", "192.168.43.1"),
        )
        assertEquals(
            LanAddressInfo("swlan0", "192.168.137.1", LanInterfaceKind.HOTSPOT),
            LanAddressResolver.classify("swlan0", "192.168.137.1"),
        )
        assertEquals(
            LanAddressInfo("wlan0", "192.168.1.42", LanInterfaceKind.WIFI),
            LanAddressResolver.classify("wlan0", "192.168.1.42"),
        )
        assertEquals(
            LanAddressInfo("rndis0", "192.168.42.129", LanInterfaceKind.USB_TETHER),
            LanAddressResolver.classify("rndis0", "192.168.42.129"),
        )
        assertEquals(
            LanAddressInfo("eth0", "10.0.0.15", LanInterfaceKind.ETHERNET),
            LanAddressResolver.classify("eth0", "10.0.0.15"),
        )
        assertEquals(
            LanAddressInfo("br0", "172.20.10.1", LanInterfaceKind.LAN),
            LanAddressResolver.classify("br0", "172.20.10.1"),
        )

        // Filtered interfaces (TUN, mobile data, loopback, p2p)
        assertNull(LanAddressResolver.classify("tun0", "10.0.0.2"))
        assertNull(LanAddressResolver.classify("rmnet_data0", "10.123.45.67"))
        assertNull(LanAddressResolver.classify("ccmni0", "10.1.2.3"))
        assertNull(LanAddressResolver.classify("lo", "127.0.0.1"))
        assertNull(LanAddressResolver.classify("dummy0", "192.168.1.2"))

        // Non-RFC1918 addresses (CGNAT, public, FakeIP, link-local)
        assertNull(LanAddressResolver.classify("wlan0", "100.64.1.1"))
        assertNull(LanAddressResolver.classify("wlan0", "198.18.0.1"))
        assertNull(LanAddressResolver.classify("wlan0", "169.254.1.2"))
        assertNull(LanAddressResolver.classify("wlan0", "8.8.8.8"))
        assertNull(LanAddressResolver.classify("wlan0", "172.32.0.1"))
    }

    @Test fun rfc1918PredicateValidatesBoundsStrictly() {
        assertTrue(LanAddressResolver.isRfc1918Ipv4("10.0.0.1"))
        assertTrue(LanAddressResolver.isRfc1918Ipv4("172.16.0.1"))
        assertTrue(LanAddressResolver.isRfc1918Ipv4("172.31.255.254"))
        assertTrue(LanAddressResolver.isRfc1918Ipv4("192.168.0.1"))
        assertFalse(LanAddressResolver.isRfc1918Ipv4("172.15.255.254"))
        assertFalse(LanAddressResolver.isRfc1918Ipv4("172.32.0.1"))
        assertFalse(LanAddressResolver.isRfc1918Ipv4("192.169.0.1"))
        assertFalse(LanAddressResolver.isRfc1918Ipv4("not-an-ip"))
    }

    @Test fun httpPortMatchesEngineCapabilities() {
        assertEquals(10808, LanAddressResolver.httpPortForEngine(10808, "singbox"))
        assertEquals(10809, LanAddressResolver.httpPortForEngine(10808, "xray"))
        assertEquals(65534, LanAddressResolver.httpPortForEngine(65535, "xray"))
    }
}
