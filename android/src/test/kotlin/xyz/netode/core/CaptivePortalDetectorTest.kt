package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CaptivePortalDetectorTest {
    @Test fun captivePortalLifecycleTransitions() {
        val sm = CaptivePortalStateMachine()
        assertFalse(sm.current().detected)

        val detected = sm.onCapabilities(100L, hasCaptivePortal = true, isValidated = false, rawUrl = "https://wifi.hotel.example/login")
        assertTrue(detected.newlyDetected)
        assertFalse(detected.cleared)
        assertTrue(detected.snapshot.detected)
        assertEquals("https://wifi.hotel.example/login", detected.snapshot.url)

        val repeated = sm.onCapabilities(100L, hasCaptivePortal = true, isValidated = false, rawUrl = "https://wifi.hotel.example/login")
        assertFalse(repeated.newlyDetected)
        assertFalse(repeated.cleared)
        assertTrue(repeated.snapshot.detected)

        // Losing an unrelated network keeps captive portal active
        val unrelatedLost = sm.onNetworkLost(200L)
        assertFalse(unrelatedLost.cleared)
        assertTrue(unrelatedLost.snapshot.detected)

        // Validating network clears captive portal
        val cleared = sm.onCapabilities(100L, hasCaptivePortal = false, isValidated = true)
        assertFalse(cleared.newlyDetected)
        assertTrue(cleared.cleared)
        assertFalse(cleared.snapshot.detected)
        assertEquals("", cleared.snapshot.url)
    }

    @Test fun networkLostClearsPortal() {
        val sm = CaptivePortalStateMachine()
        sm.onCapabilities(42L, hasCaptivePortal = true, isValidated = false, rawUrl = "http://192.168.10.1/portal")
        val lost = sm.onNetworkLost(42L)
        assertTrue(lost.cleared)
        assertFalse(lost.snapshot.detected)
    }

    @Test fun validatedPrimaryNetworkSuppressesSecondaryCellularPortal() {
        val sm = CaptivePortalStateMachine()
        // Active Wi-Fi (243) is validated, while idle prepaid SIM (101) reports CAPTIVE_PORTAL
        val wifiOk = sm.onCapabilities(243L, hasCaptivePortal = false, isValidated = true)
        assertFalse(wifiOk.snapshot.detected)

        val simPortal = sm.onCapabilities(101L, hasCaptivePortal = true, isValidated = false, rawUrl = "http://odatos.telcel.com/zbalance/")
        assertFalse(simPortal.newlyDetected)
        assertFalse(simPortal.snapshot.detected)

        // If Wi-Fi drops, the remaining cellular captive portal becomes active
        val wifiDropped = sm.onNetworkLost(243L)
        assertTrue(wifiDropped.newlyDetected)
        assertTrue(wifiDropped.snapshot.detected)
        assertEquals("http://odatos.telcel.com/zbalance/", wifiDropped.snapshot.url)

        // Once Wi-Fi reconnects and validates again, captive portal clears immediately
        val wifiBack = sm.onCapabilities(244L, hasCaptivePortal = false, isValidated = true)
        assertTrue(wifiBack.cleared)
        assertFalse(wifiBack.snapshot.detected)
    }

    @Test fun portalUrlValidationRejectsDangerousSchemesAndControlChars() {
        assertEquals("https://portal.example.org/auth?next=1", CaptivePortalStateMachine.validatePortalUrl("https://portal.example.org/auth?next=1"))
        assertEquals("http://192.168.1.1/login", CaptivePortalStateMachine.validatePortalUrl("  http://192.168.1.1/login  "))
        assertEquals("", CaptivePortalStateMachine.validatePortalUrl("javascript:alert(1)"))
        assertEquals("", CaptivePortalStateMachine.validatePortalUrl("file:///etc/passwd"))
        assertEquals("", CaptivePortalStateMachine.validatePortalUrl("intent://scan/#Intent;end"))
        assertEquals("", CaptivePortalStateMachine.validatePortalUrl("https://evil.test/\nheader"))
        assertEquals("", CaptivePortalStateMachine.validatePortalUrl("https://"))
        assertEquals("", CaptivePortalStateMachine.validatePortalUrl("https://a.test/" + "x".repeat(1100)))
    }
}
