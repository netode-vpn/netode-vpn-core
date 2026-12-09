package xyz.netode.core

import org.junit.Assert.*
import org.junit.Test

class SessionFaultScopeTest {
    @Test fun workingAppAndLookalikePackagesCannotOptIn() {
        for(name in listOf("xyz.netode.app", "xyz.netode.app.dev", "xyz.netode.app.dev.checkoute2e.test",
            "xyz.netode.app.dev.checkoute2e.extra", "other.xyz.netode.app.dev.checkoute2e")) {
            assertFalse(SessionFaultScope.packageAllowed(name))
            assertFalse(SessionFaultScope.enabled(name, false))
            assertFalse(SessionFaultScope.enabled(name, true))
            assertFalse(SessionFaultScope.checkout(name))
        }
    }

    @Test fun e2eIsInactiveWithoutItsExplicitPrivateMarker() {
        val name="xyz.netode.app.dev.checkoute2e"
        assertTrue(SessionFaultScope.packageAllowed(name))
        assertFalse(SessionFaultScope.enabled(name, false))
        assertTrue(SessionFaultScope.enabled(name, true))
        assertTrue(SessionFaultScope.checkout(name))
    }

    @Test fun existingColdStartAndCheckoutFlowScopeIsPreserved() {
        for(name in listOf("xyz.netode.app.dev.coldstart", "xyz.netode.app.dev.checkoutflow")) {
            assertTrue(SessionFaultScope.packageAllowed(name))
            assertTrue(SessionFaultScope.enabled(name, false))
        }
        assertFalse(SessionFaultScope.checkout("xyz.netode.app.dev.coldstart"))
        assertTrue(SessionFaultScope.checkout("xyz.netode.app.dev.checkoutflow"))
    }
}
