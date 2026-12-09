package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Test

class EngineErrorDetailsTest {
    @Test fun tlsLayerDoesNotHideUnderlyingTimeout() {
        assertEquals(setOf(EngineErrorDetails.Code.TIMEOUT),
            EngineErrorDetails.classify("TLS handshake: i/o timeout; context deadline exceeded"))
    }
    @Test fun certificateAndRemoteAlertAreSeparateEvidence() {
        assertEquals(setOf(EngineErrorDetails.Code.CERTIFICATE,EngineErrorDetails.Code.TLS_ALERT_HANDSHAKE),
            EngineErrorDetails.classify("remote error: TLS: handshake failure; certificate verification"))
    }
    @Test fun unknownMessageCannotBecomeAnExportedLabel() {
        assertEquals(setOf(EngineErrorDetails.Code.UNCLASSIFIED),
            EngineErrorDetails.classify("destination=private.example key=private-test-value"))
    }
    @Test fun reasonWordsInsideDestinationDoNotMatch() {
        assertEquals(setOf(EngineErrorDetails.Code.UNCLASSIFIED),
            EngineErrorDetails.classify("jeofferson.example"))
    }
}
