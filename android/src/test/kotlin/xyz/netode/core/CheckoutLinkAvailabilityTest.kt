package xyz.netode.core

import org.junit.Assert.*
import org.junit.Test

class CheckoutLinkAvailabilityTest {
    @Test fun failureDisablesTheSameUnexpiredHandoff() {
        assertTrue(CheckoutLinkAvailability.allows("awaiting_payment", 1000, 1120, 1010))
        for (phase in listOf("failed", "expired")) {
            assertFalse(CheckoutLinkAvailability.allows(phase, 1000, 1120, 1010))
            assertFalse(CheckoutLinkAvailability.allows(phase, 1000, 1120, 1119))
        }
    }

    @Test fun pendingOrdersKeepTheOriginalClockBoundary() {
        for (phase in listOf(null, "awaiting_confirmation", "awaiting_payment", "reconcile")) {
            assertTrue(CheckoutLinkAvailability.allows(phase, 1000, 1120, 1000))
            assertFalse(CheckoutLinkAvailability.allows(phase, 1000, 1120, 999))
            assertFalse(CheckoutLinkAvailability.allows(phase, 1000, 1120, 1120))
        }
    }
}
