package xyz.netode.core

import android.app.Service
import android.content.ComponentName
import android.content.Intent
import android.content.ServiceConnection
import android.net.VpnService
import android.os.IBinder

/** No keys, cache, sockets or timers. The VPN process remains the sole state owner.
 * A separate foreground process prevents the UID becoming idle between death
 * and the framework's rebind. A rebind requests a strictly saved-intent restore.
 */
class VpnRecoveryService : Service() {
    private var bound = false
    private var closing = false
    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            if (closing) return
            try {
                startForegroundService(Intent(this@VpnRecoveryService, NetodeVpnService::class.java)
                    .setAction(NetodeVpnService.RESTORE_SAVED))
            } catch (_: RuntimeException) {
                // Do not retain an apparently protected foreground service if
                // the framework no longer permits starting the actual VPN.
                stopSelf()
            }
        }
        override fun onServiceDisconnected(name: ComponentName?) {
            // BIND_AUTO_CREATE rebinds; no polling or parallel start loop.
        }
        override fun onBindingDied(name: ComponentName?) {
            if (closing) return
            unbind()
            bindOwner()
        }
        override fun onNullBinding(name: ComponentName?) { stopSelf() }
    }

    override fun onCreate() {
        super.onCreate()
        VpnNotification.show(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!bound) bindOwner()
        return START_STICKY
    }

    private fun bindOwner() {
        if (closing) return
        // Same UID may bind its own permission-protected VpnService. Binding
        // ControlService would keep callers' session/fetch work alive on unbind.
        bound = bindService(Intent(this, NetodeVpnService::class.java)
            .setAction(VpnService.SERVICE_INTERFACE), connection, BIND_AUTO_CREATE)
        if (!bound) stopSelf()
    }

    private fun unbind() {
        if (bound) {
            bound = false
            unbindService(connection)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        closing = true
        unbind()
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }
}
