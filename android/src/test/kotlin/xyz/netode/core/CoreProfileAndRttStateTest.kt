package xyz.netode.core

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test

class CoreProfileAndRttStateTest {
    @Before
    fun resetBefore() {
        clearStatus()
    }

    @After
    fun resetAfter() {
        clearStatus()
    }

    private fun clearStatus() {
        CoreStatus.phase = "STOPPED"
        CoreStatus.activeProfileKind = "none"
        CoreStatus.activeProfileId = ""
        CoreStatus.activeProfileTitle = ""
        CoreStatus.activeServerName = ""
        CoreStatus.activeServerCountry = ""
        CoreStatus.activeProtocol = ""
        CoreStatus.liveRttMs = -1L
    }

    @Test fun applyNetodeProfileStatusSwitchesToAccountAndClearsStaleMetadataWhenDisconnected() {
        CoreStatus.phase = "STOPPED"
        CoreStatus.activeProfileKind = "classic"
        CoreStatus.activeProfileId = "classic-1"
        CoreStatus.activeProfileTitle = "Third-party"
        CoreStatus.activeServerName = "NL Classic"
        CoreStatus.activeServerCountry = "NL"
        CoreStatus.activeProtocol = "vless"
        CoreStatus.liveRttMs = 77L

        CoreClassicImport.applyNetodeProfileStatus(
            guest = false,
            authenticated = true,
            configured = true,
            subId = "17",
        )

        assertEquals("account", CoreStatus.activeProfileKind)
        assertEquals("17", CoreStatus.activeProfileId)
        assertEquals("Netode", CoreStatus.activeProfileTitle)
        assertEquals("", CoreStatus.activeServerName)
        assertEquals("", CoreStatus.activeServerCountry)
        assertEquals("", CoreStatus.activeProtocol)
        assertEquals(-1L, CoreStatus.liveRttMs)
    }

    @Test fun applyNetodeProfileStatusHandlesGuestAndNoneFallback() {
        CoreStatus.phase = "STOPPED"
        CoreClassicImport.applyNetodeProfileStatus(guest = true, authenticated = false, configured = false, subId = "")
        assertEquals("netode_link", CoreStatus.activeProfileKind)
        assertEquals("Netode", CoreStatus.activeProfileTitle)

        CoreClassicImport.applyNetodeProfileStatus(guest = false, authenticated = false, configured = false, subId = "")
        assertEquals("none", CoreStatus.activeProfileKind)
        assertEquals("", CoreStatus.activeProfileId)
        assertEquals("", CoreStatus.activeProfileTitle)
    }

    @Test fun applyNetodeProfileStatusKeepsLiveTunnelMetadataWhileConnected() {
        CoreStatus.phase = "CONNECTED"
        CoreStatus.activeProfileKind = "classic"
        CoreStatus.activeServerName = "DE Active"
        CoreStatus.activeServerCountry = "DE"
        CoreStatus.activeProtocol = "vless-reality-tcp"
        CoreStatus.liveRttMs = 41L

        CoreClassicImport.applyNetodeProfileStatus(guest = false, authenticated = true, configured = true, subId = "17")

        assertEquals("account", CoreStatus.activeProfileKind)
        assertEquals("DE Active", CoreStatus.activeServerName)
        assertEquals("DE", CoreStatus.activeServerCountry)
        assertEquals("vless-reality-tcp", CoreStatus.activeProtocol)
        assertEquals(41L, CoreStatus.liveRttMs)
    }

    @Test fun activeRttResetClearsLiveRttMs() {
        CoreStatus.liveRttMs = 55L
        CoreActiveRtt.reset()
        assertEquals(-1L, CoreStatus.liveRttMs)
    }
}
