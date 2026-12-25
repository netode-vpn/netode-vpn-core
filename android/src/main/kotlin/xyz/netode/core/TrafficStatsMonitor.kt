package xyz.netode.core

import android.net.TrafficStats
import android.os.Handler
import android.os.Process
import android.os.SystemClock

/** Pure throughput calculator converting monotonic byte counters to bits per second. */
internal class ThroughputCalculator {
    private var lastTxBytes: Long = -1L
    private var lastRxBytes: Long = -1L
    private var lastElapsedMs: Long = -1L

    fun sample(txBytes: Long, rxBytes: Long, elapsedMs: Long): Pair<Long, Long> {
        if (txBytes < 0L || rxBytes < 0L || elapsedMs < 0L) {
            reset()
            return 0L to 0L
        }
        val prevTx = lastTxBytes
        val prevRx = lastRxBytes
        val prevElapsed = lastElapsedMs
        lastTxBytes = txBytes
        lastRxBytes = rxBytes
        lastElapsedMs = elapsedMs
        if (prevElapsed < 0L || prevTx < 0L || prevRx < 0L || elapsedMs <= prevElapsed) {
            return 0L to 0L
        }
        val dtMs = elapsedMs - prevElapsed
        val deltaTx = (txBytes - prevTx).coerceAtLeast(0L)
        val deltaRx = (rxBytes - prevRx).coerceAtLeast(0L)
        val uplinkBps = ((deltaTx * 8_000L) / dtMs).coerceAtLeast(0L)
        val downlinkBps = ((deltaRx * 8_000L) / dtMs).coerceAtLeast(0L)
        return uplinkBps to downlinkBps
    }

    fun reset() {
        lastTxBytes = -1L
        lastRxBytes = -1L
        lastElapsedMs = -1L
    }
}

/** Polls UID traffic counters every second while TUN is connected, with short rolling smoothing. */
internal class TrafficStatsMonitor(
    private val handler: Handler,
    private val onThroughput: (uplinkBps: Long, downlinkBps: Long) -> Unit,
) {
    private val calculator = ThroughputCalculator()
    private val uid = Process.myUid()
    private val windowUp = ArrayDeque<Long>(3)
    private val windowDown = ArrayDeque<Long>(3)
    private var active = false

    private val tick = object : Runnable {
        override fun run() {
            if (!active) return
            val tx = readTxBytes()
            val rx = readRxBytes()
            val (up, down) = calculator.sample(tx, rx, SystemClock.elapsedRealtime())
            if (windowUp.size >= 3) windowUp.removeFirst()
            if (windowDown.size >= 3) windowDown.removeFirst()
            windowUp.addLast(up)
            windowDown.addLast(down)
            val smoothUp = if (windowUp.isEmpty()) 0L else windowUp.sum() / windowUp.size
            val smoothDown = if (windowDown.isEmpty()) 0L else windowDown.sum() / windowDown.size
            onThroughput(smoothUp, smoothDown)
            if (active) handler.postDelayed(this, 1_000L)
        }
    }

    private fun readTxBytes(): Long {
        val uidTx = TrafficStats.getUidTxBytes(uid)
        return if (uidTx != TrafficStats.UNSUPPORTED.toLong()) uidTx else TrafficStats.getTotalTxBytes()
    }

    private fun readRxBytes(): Long {
        val uidRx = TrafficStats.getUidRxBytes(uid)
        return if (uidRx != TrafficStats.UNSUPPORTED.toLong()) uidRx else TrafficStats.getTotalRxBytes()
    }

    fun start() {
        stop()
        active = true
        calculator.sample(readTxBytes(), readRxBytes(), SystemClock.elapsedRealtime())
        handler.postDelayed(tick, 1_000L)
    }

    fun stop() {
        active = false
        handler.removeCallbacks(tick)
        windowUp.clear()
        windowDown.clear()
        calculator.reset()
        onThroughput(0L, 0L)
    }
}
