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
    private const val BRAND_CYAN_COLOR = 0xFF00F2FF.toInt()
    private const val REQUEST_LAUNCH = 0
    private const val REQUEST_PAUSE = 101
    private const val REQUEST_RESUME = 102
    private const val REQUEST_DISCONNECT = 103

    private fun ensureChannel(service: Service) {
        val manager = service.getSystemService(NotificationManager::class.java)
        runCatching {
            if (manager.getNotificationChannel(LEGACY_CONNECTION_NOTIFICATION_CHANNEL) != null) {
                manager.deleteNotificationChannel(LEGACY_CONNECTION_NOTIFICATION_CHANNEL)
            }
        }
        val channel = NotificationChannel(
            CONNECTION_NOTIFICATION_CHANNEL,
            service.getString(R.string.vpn_notification_channel),
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            setSound(null, null)
            enableVibration(false)
            enableLights(false)
            setShowBadge(true)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }
        manager.createNotificationChannel(channel)
    }

    private fun strings(service: Service) = VpnNotificationStrings(
        brandTitle = service.getString(R.string.vpn_notification_title),
        titleConnected = service.getString(R.string.vpn_notification_title_connected),
        titleConnectedLan = service.getString(R.string.vpn_notification_title_connected_lan),
        titleStarting = service.getString(R.string.vpn_notification_title_starting),
        titlePaused = service.getString(R.string.vpn_notification_title_paused),
        titleStopping = service.getString(R.string.vpn_notification_title_stopping),
        titleRetrying = service.getString(R.string.vpn_notification_title_retrying),
        titleFailed = service.getString(R.string.vpn_notification_title_failed),
        bodyConnectedFallback = service.getString(R.string.vpn_notification_running),
        bodyStarting = service.getString(R.string.vpn_notification_starting),
        bodyPaused = service.getString(R.string.vpn_notification_paused),
        bodyPausedMinutes = { mins -> service.getString(R.string.vpn_notification_paused_minutes, mins) },
        bodyStopping = service.getString(R.string.vpn_notification_stopping),
        bodyRetrying = service.getString(R.string.vpn_notification_retrying),
        bodyFailed = service.getString(R.string.vpn_notification_failed),
        bodyChecking = service.getString(R.string.vpn_notification_checking),
        publicProtectedBody = service.getString(R.string.vpn_notification_public_running),
    )

    private fun build(service: Service, state: ConnectionNotificationState, pauseMinutesLeft: Int = 0): Notification {
        ensureChannel(service)
        val snapshot = VpnNotificationSnapshot(
            state = state,
            pauseMinutesLeft = pauseMinutesLeft,
            activeProfileKind = CoreStatus.activeProfileKind,
            activeProfileTitle = CoreStatus.activeProfileTitle,
            activeServerName = CoreStatus.activeServerName,
            activeProtocol = CoreStatus.activeProtocol,
            lanProxyActive = CoreStatus.activeLanProxyEnabled,
            connectedSinceEpochSec = CoreStatus.connectedSince,
        )
        val model = formatVpnNotification(snapshot, strings(service))

        val publicNotification = Notification.Builder(service, CONNECTION_NOTIFICATION_CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_netode_shield)
            .setColor(BRAND_CYAN_COLOR)
            .setContentTitle(model.publicTitle)
            .setContentText(model.publicBody)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .build()

        val notification = Notification.Builder(service, CONNECTION_NOTIFICATION_CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_netode_shield)
            .setColor(BRAND_CYAN_COLOR)
            .setContentTitle(model.title)
            .setContentText(model.body)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(publicNotification)
            .setOngoing(true)
            .setShowWhen(model.showChronometer)
            .setUsesChronometer(model.showChronometer)
            .setBadgeIconType(if (model.showBadge) Notification.BADGE_ICON_SMALL else Notification.BADGE_ICON_NONE)
            .setNumber(if (model.showBadge) 1 else 0)

        if (model.showChronometer && model.whenMillis > 0L) {
            notification.setWhen(model.whenMillis)
        }

        for (action in model.actions) {
            when (action) {
                VpnNotificationActionKind.PAUSE_5M -> {
                    val pauseIntent = Intent(service, NetodeVpnService::class.java)
                        .setAction(NetodeVpnService.PAUSE_VPN)
                        .putExtra(NetodeVpnService.EXTRA_PAUSE_MINUTES, 5)
                    val pausePending = PendingIntent.getForegroundService(
                        service,
                        REQUEST_PAUSE,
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
                }
                VpnNotificationActionKind.RESUME -> {
                    val resumeIntent = Intent(service, NetodeVpnService::class.java)
                        .setAction(NetodeVpnService.RESUME_VPN)
                    val resumePending = PendingIntent.getForegroundService(
                        service,
                        REQUEST_RESUME,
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
                VpnNotificationActionKind.DISCONNECT -> {
                    // Use getService (not getForegroundService) because STOP tears down the service without calling startForeground().
                    val stopIntent = Intent(service, NetodeVpnService::class.java)
                        .setAction(NetodeVpnService.STOP)
                    val stopPending = PendingIntent.getService(
                        service,
                        REQUEST_DISCONNECT,
                        stopIntent,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                    )
                    notification.addAction(
                        Notification.Action.Builder(
                            null,
                            service.getString(R.string.vpn_notification_action_disconnect),
                            stopPending,
                        ).build(),
                    )
                }
            }
        }

        service.packageManager.getLaunchIntentForPackage(service.packageName)?.let { intent ->
            intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            notification.setContentIntent(
                PendingIntent.getActivity(
                    service,
                    REQUEST_LAUNCH,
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
