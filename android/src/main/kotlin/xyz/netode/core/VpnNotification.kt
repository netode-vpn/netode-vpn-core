package xyz.netode.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build

/** Same ID for both services; only the VPN process publishes a tunnel state. */
internal object VpnNotification {
    private fun build(service: Service,state: ConnectionNotificationState): Notification {
        val manager = service.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CONNECTION_NOTIFICATION_CHANNEL, service.getString(R.string.vpn_notification_channel), NotificationManager.IMPORTANCE_LOW))
        val notification = Notification.Builder(service, CONNECTION_NOTIFICATION_CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(service.getString(R.string.vpn_notification_title))
            .setContentText(service.getString(when(state) {
                ConnectionNotificationState.STARTING -> R.string.vpn_notification_starting
                ConnectionNotificationState.RUNNING -> R.string.vpn_notification_running
                ConnectionNotificationState.STOPPING -> R.string.vpn_notification_stopping
                ConnectionNotificationState.RETRYING -> R.string.vpn_notification_retrying
                ConnectionNotificationState.FAILED -> R.string.vpn_notification_failed
                ConnectionNotificationState.CHECKING -> R.string.vpn_notification_checking
            }))
            .setOnlyAlertOnce(true).setVisibility(Notification.VISIBILITY_PRIVATE).setOngoing(true)
        service.packageManager.getLaunchIntentForPackage(service.packageName)?.let {intent ->
            intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            notification.setContentIntent(PendingIntent.getActivity(service,0,intent,PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
        }
        return notification.build()
    }
    fun show(service: Service,state: ConnectionNotificationState=ConnectionNotificationState.CHECKING) {
        val notification=build(service,state)
        // POST_NOTIFICATIONS denial must not prevent the required foreground service.
        if (Build.VERSION.SDK_INT >= 34) service.startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else service.startForeground(1, notification)
    }
    fun update(service: Service,state: ConnectionNotificationState) {
        android.os.Handler(service.mainLooper).post {
            // Worker results must not republish a stale notification after stop/destroy.
            if(CoreStatus.activeService!==service)return@post
            val current=if(state==ConnectionNotificationState.RETRYING&&CoreStatus.phase=="FAILED")state
                else ConnectionNotificationState.fromCorePhase(CoreStatus.phase)
            try {service.getSystemService(NotificationManager::class.java).notify(1,build(service,current))}
            catch (_: RuntimeException) {
                // A best-effort display update must not tear down a working tunnel.
                android.util.Log.w("NetodeVpn","NOTIFICATION_UPDATE_UNAVAILABLE")
            }
        }
    }
}
