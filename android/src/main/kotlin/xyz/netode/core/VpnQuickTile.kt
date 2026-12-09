package xyz.netode.core

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** SystemUI binds this service in the VPN process. The tile never owns a tunnel. */
class VpnQuickTile : TileService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var observing: Job? = null

    override fun onStartListening() {
        super.onStartListening()
        observing?.cancel()
        observing = scope.launch {
            CoreStatus.phases.collect { phase ->
                val tile = qsTile ?: return@collect
                tile.state = when (phase) {
                    "CONNECTED" -> Tile.STATE_ACTIVE
                    "STARTING", "STOPPING" -> Tile.STATE_UNAVAILABLE
                    else -> Tile.STATE_INACTIVE
                }
                tile.updateTile()
            }
        }
    }

    override fun onStopListening() {
        observing?.cancel()
        observing = null
        super.onStopListening()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) unlockAndRun { toggle() } else toggle()
    }

    private fun toggle() {
        try {
            when (CoreStatus.phase) {
                "CONNECTED" -> {
                    val service = CoreStatus.activeService ?: return
                    if (service.systemOwnsConnection()) {
                        open(Intent(Settings.ACTION_VPN_SETTINGS))
                    } else {
                        service.stopTunnel()
                    }
                }
                "STOPPED", "FAILED" -> {
                    if (VpnService.prepare(this) != null) openApp()
                    else startForegroundService(
                        Intent(this, NetodeVpnService::class.java).setAction(NetodeVpnService.START_QUICK)
                    )
                }
            }
        } catch (_: RuntimeException) {
            openApp()
        }
    }

    private fun openApp() {
        packageManager.getLaunchIntentForPackage(packageName)?.let(::open)
    }

    @Suppress("DEPRECATION") // Android 13 and earlier require the Intent overload.
    private fun open(intent: Intent) {
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(
                PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE)
            )
        } else {
            startActivityAndCollapse(intent)
        }
    }
}
