package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Test

class ConnectionNotificationStateTest {
    @Test fun connectedOnlyMeansTheTunnelIsRunning() {
        assertEquals(ConnectionNotificationState.RUNNING,ConnectionNotificationState.fromCorePhase("CONNECTED"))
    }
    @Test fun failureNeverLooksConnected() {
        assertEquals(ConnectionNotificationState.FAILED,ConnectionNotificationState.fromCorePhase("FAILED"))
    }
    @Test fun startupAndStopRemainDistinct() {
        assertEquals(ConnectionNotificationState.STARTING,ConnectionNotificationState.fromCorePhase("STARTING"))
        assertEquals(ConnectionNotificationState.STOPPING,ConnectionNotificationState.fromCorePhase("STOPPING"))
        assertEquals(ConnectionNotificationState.PAUSED,ConnectionNotificationState.fromCorePhase("PAUSED"))
    }
    @Test fun unknownInputDoesNotBecomeAConnectedClaim() {
        assertEquals(ConnectionNotificationState.CHECKING,ConnectionNotificationState.fromCorePhase("STOPPED"))
        assertEquals(ConnectionNotificationState.CHECKING,ConnectionNotificationState.fromCorePhase("server-address-or-error"))
    }
}
