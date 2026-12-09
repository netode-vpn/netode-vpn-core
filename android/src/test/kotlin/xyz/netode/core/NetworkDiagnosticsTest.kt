package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch

class NetworkDiagnosticsTest {
    @Test fun overflowKeepsRecentEvidenceAndCountsDiscardedEvents() {
        val trace=NetworkDiagnostics(2)
        trace.record(NetworkDiagnostics.Kind.AVAILABLE,1,100)
        trace.record(NetworkDiagnostics.Kind.BLOCKED,2,100)
        trace.record(NetworkDiagnostics.Kind.UNBLOCKED,3,100)
        val snapshot=trace.snapshot()
        assertEquals(1L,snapshot.dropped)
        assertEquals(listOf(NetworkDiagnostics.Kind.BLOCKED,NetworkDiagnostics.Kind.UNBLOCKED),snapshot.events.map {it.kind})
    }

    @Test fun capturedSnapshotDoesNotChangeWhenWriterContinues() {
        val trace=NetworkDiagnostics(1)
        trace.record(NetworkDiagnostics.Kind.SELECT,1,100)
        val captured=trace.snapshot()
        trace.record(NetworkDiagnostics.Kind.LOST,2,100)
        trace.recordBind(NetworkDiagnostics.BindResult.OK)
        assertEquals(NetworkDiagnostics.Kind.SELECT,captured.events.single().kind)
        assertEquals(0L,captured.dropped)
        assertEquals(0L,captured.bindCounts[NetworkDiagnostics.BindResult.OK])
    }

    @Test fun concurrentCallbacksAndReadersKeepBoundedConsistentEvidence() {
        val trace=NetworkDiagnostics(16)
        val start=CountDownLatch(1)
        val writers=(1..4).map {writer ->Thread {
            start.await()
            repeat(1000) {
                trace.record(NetworkDiagnostics.Kind.CAPABILITIES,it.toLong(),writer.toLong())
                trace.recordBind(NetworkDiagnostics.BindResult.OK)
            }
        }.apply {start()}}
        start.countDown()
        while(writers.any {it.isAlive}) {assertTrue(trace.snapshot().events.size<=16);Thread.yield()}
        writers.forEach {it.join()}
        val snapshot=trace.snapshot()
        assertEquals(16,snapshot.events.size)
        assertEquals(3984L,snapshot.dropped)
        assertEquals(4000L,snapshot.bindCounts[NetworkDiagnostics.BindResult.OK])
    }
}
