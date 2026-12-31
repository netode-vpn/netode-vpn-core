package xyz.netode.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import org.json.JSONArray
import java.security.MessageDigest

internal class SupportReplyNotifications(private val context: Context) {
    private val preferences = context.getSharedPreferences("support_reply_notifications", Context.MODE_PRIVATE)

    fun sync(account: String, tickets: JSONArray) {
        val key = fingerprint(account)
        val replies = (0 until tickets.length()).mapNotNull { index ->
            val ticket = tickets.getJSONObject(index)
            val reply = ticket.getString("reply")
            reply.takeIf(String::isNotBlank)?.let { fingerprint(ticket.getString("id") + ":" + it) }
        }
        val seen = preferences.getString(key, null)?.split(',')?.filter(String::isNotEmpty)
        val update = supportReplyUpdate(seen, replies)
        if (seen == update.seen) return
        if (update.hasNewReply) post()
        preferences.edit().putString(key, update.seen.joinToString(",")).apply()
    }

    fun syncV2(account: String, tickets: JSONArray) {
        val key = fingerprint("v2:$account")
        val replies = (0 until tickets.length()).mapNotNull { index ->
            val ticket = tickets.getJSONObject(index)
            val lastAdminId = ticket.optString("last_admin_message_id", "0")
            if (lastAdminId.isNotBlank() && lastAdminId != "0") {
                fingerprint(ticket.getString("id") + ":" + lastAdminId)
            } else {
                null
            }
        }
        val seen = preferences.getString(key, null)?.split(',')?.filter(String::isNotEmpty)
        val update = supportReplyUpdate(seen, replies)
        if (seen == update.seen) return
        if (update.hasNewReply) post()
        preferences.edit().putString(key, update.seen.joinToString(",")).apply()
    }

    fun clearNotification() {
        context.getSystemService(NotificationManager::class.java).cancel(CHANNEL, NOTIFICATION_ID)
    }

    private fun fingerprint(value: String): String =
        DeviceIdentity.encode(MessageDigest.getInstance("SHA-256").digest(value.toByteArray()))

    private fun post() {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL,
            context.getString(R.string.support_reply_channel), NotificationManager.IMPORTANCE_DEFAULT))
        if (!manager.areNotificationsEnabled() ||
            manager.getNotificationChannel(CHANNEL)?.importance == NotificationManager.IMPORTANCE_NONE) return

        val notification = Notification.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setContentTitle(context.getString(R.string.support_reply_channel))
            .setContentText(context.getString(R.string.support_reply_notification))
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
        context.packageManager.getLaunchIntentForPackage(context.packageName)?.let { launch ->
            notification.setContentIntent(PendingIntent.getActivity(context, NOTIFICATION_ID, launch,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
        }
        manager.notify(CHANNEL, NOTIFICATION_ID, notification.build())
    }

    private companion object {
        const val CHANNEL = "support_replies"
        const val NOTIFICATION_ID = 1515
    }
}

internal data class SupportReplyUpdate(val seen: List<String>, val hasNewReply: Boolean)

internal fun supportReplyUpdate(seen: List<String>?, replies: List<String>): SupportReplyUpdate {
    val prior = seen.orEmpty().toSet()
    // Keep visible replies even when all other receipts have rotated out of the bounded history.
    val current = replies.toSet()
    val next = (prior - current + current).toList().takeLast(128)
    return SupportReplyUpdate(next, seen != null && current.any { it !in prior })
}
