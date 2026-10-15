package xyz.netode.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.pm.ServiceInfo
import android.os.Build

/** Both foreground services share the same visible connection notification. */
internal object VpnNotification {
    fun show(service: Service) {
        val manager = service.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel("connection", "Подключение", NotificationManager.IMPORTANCE_LOW))
        val notification = Notification.Builder(service, "connection")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Сетевое подключение")
            .setContentText("Техническая проверка")
            .setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 34) service.startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else service.startForeground(1, notification)
    }
}
