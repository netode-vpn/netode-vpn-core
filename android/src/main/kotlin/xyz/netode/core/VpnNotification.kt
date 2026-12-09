package xyz.netode.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build

/** Same ID for both services; only the VPN process publishes a tunnel state. */
internal object VpnNotification {
    private fun build(service: Service, state: ConnectionNotificationState, pauseMinutesLeft: Int = 0): Notification {
        val manager = service.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(
                CONNECTION_NOTIFICATION_CHANNEL,
                service.getString(R.string.vpn_notification_channel),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
        val contentText = when (state) {
            ConnectionNotificationState.STARTING -> service.getString(R.string.vpn_notification_starting)
            ConnectionNotificationState.RUNNING -> service.getString(R.string.vpn_notification_running)
            ConnectionNotificationState.PAUSED -> if (pauseMinutesLeft > 0) {
                service.getString(R.string.vpn_notification_paused_minutes, pauseMinutesLeft)
            } else {
                service.getString(R.string.vpn_notification_paused)
            }
            ConnectionNotificationState.STOPPING -> service.getString(R.string.vpn_notification_stopping)
            ConnectionNotificationState.RETRYING -> service.getString(R.string.vpn_notification_retrying)
            ConnectionNotificationState.FAILED -> service.getString(R.string.vpn_notification_failed)
            ConnectionNotificationState.CHECKING -> service.getString(R.string.vpn_notification_checking)
        }
        val notification = Notification.Builder(service, CONNECTION_NOTIFICATION_CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(service.getString(R.string.vpn_notification_title))
            .setContentText(contentText)
            .setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setOngoing(true)

        if (state == ConnectionNotificationState.RUNNING) {
            val pauseIntent = Intent(service, NetodeVpnService::class.java)
                .setAction(NetodeVpnService.PAUSE_VPN)
                .putExtra(NetodeVpnService.EXTRA_PAUSE_MINUTES, 5)
            val pausePending = PendingIntent.getForegroundService(
                service,
                101,
                pauseIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            notification.addAction(
                Notification.Action.Builder(
                    null,
                    service.getString(R.string.vpn_notification_action_pause),
                    pausePending,
                ).build(),
            )
        } else if (state == ConnectionNotificationState.PAUSED) {
            val resumeIntent = Intent(service, NetodeVpnService::class.java)
                .setAction(NetodeVpnService.RESUME_VPN)
            val resumePending = PendingIntent.getForegroundService(
                service,
                102,
                resumeIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            notification.addAction(
                Notification.Action.Builder(
                    null,
                    service.getString(R.string.vpn_notification_action_resume),
                    resumePending,
                ).build(),
            )
        }

        service.packageManager.getLaunchIntentForPackage(service.packageName)?.let { intent ->
            intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            notification.setContentIntent(
                PendingIntent.getActivity(
                    service,
                    0,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                ),
            )
        }
        return notification.build()
    }

    fun show(service: Service, state: ConnectionNotificationState = ConnectionNotificationState.CHECKING, pauseMinutesLeft: Int = 0) {
        val notification = build(service, state, pauseMinutesLeft)
        // POST_NOTIFICATIONS denial must not prevent the required foreground service.
        if (Build.VERSION.SDK_INT >= 34) service.startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else service.startForeground(1, notification)
    }

    fun update(service: Service, state: ConnectionNotificationState, pauseMinutesLeft: Int = 0) {
        android.os.Handler(service.mainLooper).post {
            // Worker results must not republish a stale notification after stop/destroy.
            if (CoreStatus.activeService !== service) return@post
            val current = if (state == ConnectionNotificationState.RETRYING && CoreStatus.phase == "FAILED") state
            else ConnectionNotificationState.fromCorePhase(CoreStatus.phase)
            val remaining = if (current == ConnectionNotificationState.PAUSED) {
                if (pauseMinutesLeft > 0) pauseMinutesLeft
                else {
                    val nowSec = System.currentTimeMillis() / 1000L
                    val until = CoreStatus.pauseUntil
                    if (until > nowSec) (((until - nowSec) + 59L) / 60L).toInt().coerceAtLeast(1) else 1
                }
            } else 0
            try {
                service.getSystemService(NotificationManager::class.java).notify(1, build(service, current, remaining))
            } catch (_: RuntimeException) {
                // A best-effort display update must not tear down a working tunnel.
                android.util.Log.w("NetodeVpn", "NOTIFICATION_UPDATE_UNAVAILABLE")
            }
        }
    }
}
