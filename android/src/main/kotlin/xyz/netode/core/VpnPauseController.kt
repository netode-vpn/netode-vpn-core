package xyz.netode.core

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

internal sealed class PauseResumeTarget {
    data class Netode(val endpointId: String) : PauseResumeTarget()
    data class Classic(val profileId: String, val revision: String, val index: Int) : PauseResumeTarget()
}

internal data class PauseStateSnapshot(
    val active: Boolean,
    val pauseUntilEpochSec: Long,
    val lockdownWarning: Boolean,
    val token: Long,
    val captivePortalOrigin: Boolean,
    val target: PauseResumeTarget?,
)

internal data class PauseStartResult(
    val pauseUntilEpochSec: Long,
    val lockdownWarning: Boolean,
    val token: Long,
)

/** Race-free generation-token state machine for timed VPN pauses (5 / 15 / 60 min). */
internal class VpnPauseStateMachine {
    companion object {
        val ALLOWED_MINUTES = setOf(5, 15, 60)
    }

    private val lock = Any()
    private var generation: Long = 0L
    private var active: Boolean = false
    private var pauseUntilEpochSec: Long = 0L
    private var lockdownWarning: Boolean = false
    private var captivePortalOrigin: Boolean = false
    private var target: PauseResumeTarget? = null

    fun beginPause(
        minutes: Int,
        nowEpochSec: Long,
        lockdownEnabled: Boolean,
        resumeTarget: PauseResumeTarget,
        fromCaptivePortal: Boolean = false,
    ): PauseStartResult = synchronized(lock) {
        require(minutes in ALLOWED_MINUTES) { "INVALID_REQUEST" }
        require(nowEpochSec > 0L) { "INVALID_REQUEST" }
        val token = ++generation
        val until = nowEpochSec + minutes * 60L
        active = true
        pauseUntilEpochSec = until
        lockdownWarning = lockdownEnabled
        captivePortalOrigin = fromCaptivePortal
        target = resumeTarget
        PauseStartResult(until, lockdownEnabled, token)
    }

    fun snapshot(): PauseStateSnapshot = synchronized(lock) {
        PauseStateSnapshot(active, pauseUntilEpochSec, lockdownWarning, generation, captivePortalOrigin, target)
    }

    fun remainingMinutesRoundedUp(nowEpochSec: Long): Int = synchronized(lock) {
        if (!active || pauseUntilEpochSec <= nowEpochSec) 0
        else (((pauseUntilEpochSec - nowEpochSec) + 59L) / 60L).toInt().coerceAtLeast(1)
    }

    fun consumeForTimer(expectedToken: Long): PauseResumeTarget? = synchronized(lock) {
        if (!active || expectedToken != generation) return@synchronized null
        consumeLocked()
    }

    fun consumeManualResume(): PauseResumeTarget? = synchronized(lock) {
        if (!active) return@synchronized null
        consumeLocked()
    }

    fun consumeIfCaptivePortalOrigin(): PauseResumeTarget? = synchronized(lock) {
        if (!active || !captivePortalOrigin) return@synchronized null
        consumeLocked()
    }

    fun cancel(): Long = synchronized(lock) {
        active = false
        pauseUntilEpochSec = 0L
        lockdownWarning = false
        captivePortalOrigin = false
        target = null
        ++generation
    }

    private fun consumeLocked(): PauseResumeTarget? {
        val saved = target
        active = false
        pauseUntilEpochSec = 0L
        lockdownWarning = false
        captivePortalOrigin = false
        target = null
        generation++
        return saved
    }
}

/** Wakes NetodeVpnService in :vpn when a timed pause expires during Doze. */
class VpnPauseAlarmReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != NetodeVpnService.ACTION_PAUSE_TIMER_FIRED) return
        val token = intent.getLongExtra(NetodeVpnService.EXTRA_PAUSE_TOKEN, -1L)
        if (token <= 0L) return
        val resumeIntent = Intent(context, NetodeVpnService::class.java)
            .setAction(NetodeVpnService.RESUME_VPN)
            .putExtra(NetodeVpnService.EXTRA_PAUSE_TOKEN, token)
        try {
            context.startForegroundService(resumeIntent)
        } catch (_: RuntimeException) {
            try { context.startService(resumeIntent) } catch (_: RuntimeException) { }
        }
    }
}
