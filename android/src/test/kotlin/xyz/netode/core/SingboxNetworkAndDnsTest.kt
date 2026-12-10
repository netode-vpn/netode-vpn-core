package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SingboxNetworkAndDnsTest {
    @Test
    fun tunPeerDnsComputesPrivatePeerAndAvoidsPublicDotAndFakeIp() {
        val cfg1 = """{"inbounds":[{"type":"tun","address":["100.65.1.1/30","fd00:6e65:746f::1/126"]}]}"""
        assertEquals("100.65.1.2", tunPeerDns(cfg1))

        val cfg2 = """{"inbounds":[{"type":"tun","address":["100.83.138.193/30"]}]}"""
        assertEquals("100.83.138.194", tunPeerDns(cfg2))

        val cfg3 = """{"inbounds":[{"type":"tun","address":["100.96.0.2/30"]}]}"""
        assertEquals("100.96.0.1", tunPeerDns(cfg3))

        val fakeIpCfg = """{"inbounds":[{"type":"tun","address":["198.18.0.1/30"]}]}"""
        val fallback = tunPeerDns(fakeIpCfg)
        assertEquals(DEFAULT_TUN_DNS, fallback)
        assertFalse(fallback.startsWith("198.18."))
        assertFalse(fallback == "1.1.1.1")

        assertEquals(DEFAULT_TUN_DNS, tunPeerDns("not-json"))
    }

    @Test
    fun physicalNetworkScorePrefersValidatedWifiOverCaptivePortalCellular() {
        val validatedWifi = physicalNetworkScore(
            validated = true,
            captivePortal = false,
            ethernet = false,
            wifi = true,
            preferred = false,
        )
        val captiveCellularPreferred = physicalNetworkScore(
            validated = false,
            captivePortal = true,
            ethernet = false,
            wifi = false,
            preferred = true,
        )
        assertTrue(
            "Validated Wi-Fi ($validatedWifi) must beat captive-portal SIM ($captiveCellularPreferred)",
            validatedWifi > captiveCellularPreferred,
        )

        val validatedCellular = physicalNetworkScore(
            validated = true,
            captivePortal = false,
            ethernet = false,
            wifi = false,
            preferred = false,
        )
        val captiveWifi = physicalNetworkScore(
            validated = false,
            captivePortal = true,
            ethernet = false,
            wifi = true,
            preferred = true,
        )
        assertTrue(
            "Validated LTE ($validatedCellular) must beat captive-portal Wi-Fi ($captiveWifi)",
            validatedCellular > captiveWifi,
        )
        assertTrue("Validated Wi-Fi must beat validated LTE", validatedWifi > validatedCellular)
    }
}
