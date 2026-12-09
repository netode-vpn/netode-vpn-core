package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnPauseControllerTest {
    private val netodeTarget = PauseResumeTarget.Netode("nl-01")
    private val classicTarget = PauseResumeTarget.Classic("prof-1", "rev-1", 2)

    @Test fun allowsOnlyFiveFifteenSixtyMinutes() {
        val sm = VpnPauseStateMachine()
        for (invalid in listOf(-5, 0, 1, 10, 30, 120)) {
            assertThrows(IllegalArgumentException::class.java) {
                sm.beginPause(invalid, 1_700_000_000L, false, netodeTarget)
            }
        }
        val r5 = sm.beginPause(5, 1_700_000_000L, false, netodeTarget)
        assertEquals(1_700_000_300L, r5.pauseUntilEpochSec)
        assertFalse(r5.lockdownWarning)

        val r15 = sm.beginPause(15, 1_700_000_000L, true, classicTarget)
        assertEquals(1_700_000_900L, r15.pauseUntilEpochSec)
        assertTrue(r15.lockdownWarning)

        val r60 = sm.beginPause(60, 1_700_000_000L, true, netodeTarget)
        assertEquals(1_700_003_600L, r60.pauseUntilEpochSec)
        assertTrue(r60.lockdownWarning)
    }

    @Test fun staleGenerationTokenCannotResumeNewerPause() {
        val sm = VpnPauseStateMachine()
        val first = sm.beginPause(5, 1_700_000_000L, false, netodeTarget)
        val second = sm.beginPause(15, 1_700_000_010L, false, classicTarget)
        assertTrue(second.token > first.token)

        assertNull(sm.consumeForTimer(first.token))
        assertTrue(sm.snapshot().active)

        val resumed = sm.consumeForTimer(second.token)
        assertEquals(classicTarget, resumed)
        assertFalse(sm.snapshot().active)
        assertNull(sm.consumeForTimer(second.token))
    }

    @Test fun cancelPreventsPendingTimerFromResuming() {
        val sm = VpnPauseStateMachine()
        val pause = sm.beginPause(5, 1_700_000_000L, false, netodeTarget)
        sm.cancel()
        assertFalse(sm.snapshot().active)
        assertEquals(0L, sm.snapshot().pauseUntilEpochSec)
        assertNull(sm.consumeForTimer(pause.token))
        assertNull(sm.consumeManualResume())
    }

    @Test fun captivePortalOriginResumesOnlyForCaptivePortalPause() {
        val sm = VpnPauseStateMachine()
        sm.beginPause(5, 1_700_000_000L, false, netodeTarget, fromCaptivePortal = false)
        assertNull(sm.consumeIfCaptivePortalOrigin())
        assertTrue(sm.snapshot().active)

        sm.beginPause(5, 1_700_000_000L, false, classicTarget, fromCaptivePortal = true)
        val target = sm.consumeIfCaptivePortalOrigin()
        assertNotNull(target)
        assertEquals(classicTarget, target)
        assertFalse(sm.snapshot().active)
    }

    @Test fun remainingMinutesRoundsUpProperly() {
        val sm = VpnPauseStateMachine()
        sm.beginPause(5, 1_000L, false, netodeTarget)
        assertEquals(5, sm.remainingMinutesRoundedUp(1_000L))
        assertEquals(5, sm.remainingMinutesRoundedUp(1_001L))
        assertEquals(4, sm.remainingMinutesRoundedUp(1_060L))
        assertEquals(1, sm.remainingMinutesRoundedUp(1_299L))
        assertEquals(0, sm.remainingMinutesRoundedUp(1_300L))
    }
}
