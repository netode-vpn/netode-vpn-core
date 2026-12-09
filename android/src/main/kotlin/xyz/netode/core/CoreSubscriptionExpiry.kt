package xyz.netode.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.os.PersistableBundle
import android.util.AtomicFile
import org.json.JSONObject

internal data class SubscriptionDeadline(val key: String, val until: Long, val now: Long, val guest: Boolean) {
    val cycle: String get() = "$key:$until"
}

internal enum class ExpiryReminder(val jobID: Int, private val lead: Long) {
    THREE_DAYS(16405, 3 * 86400),
    ONE_DAY(16406, 86400),
    EXPIRED(16407, 0);

    fun at(until: Long): Long = until - lead

    companion object {
        fun due(deadline: SubscriptionDeadline): ExpiryReminder? =
            entries.lastOrNull { it.at(deadline.until) <= deadline.now }
    }
}

/** Callers hold the core cache lock while validating the deadline and updating reminders. */
internal object CoreSubscriptionExpiry {
    private const val CHANNEL = "subscription_expiry"
    private const val NOTIFICATION_ID = 2
    private const val MAX_RECEIPTS = 16

    private fun file(context: Context) = AtomicFile(context.noBackupFilesDir.resolve("core/expiry-reminders.json"))

    private fun read(context: Context): JSONObject = try {
        val bytes = file(context).readFully()
        check(bytes.size <= 4096)
        JSONObject(String(bytes, Charsets.UTF_8))
    } catch (_: java.io.FileNotFoundException) {
        JSONObject()
    }

    private fun write(context: Context, value: JSONObject) {
        val file = file(context)
        file.baseFile.parentFile!!.mkdirs()
        val stream = file.startWrite()
        try {
            stream.write(value.toString().toByteArray(Charsets.UTF_8))
            file.finishWrite(stream)
        } catch (failure: Exception) {
            file.failWrite(stream)
            throw failure
        }
    }

    fun reconcile(context: Context, deadline: SubscriptionDeadline?) {
        val scheduler = context.getSystemService(JobScheduler::class.java)
        val state = read(context)
        val cycle = deadline?.cycle
        if (state.optString("visible") != cycle.orEmpty()) {
            context.getSystemService(NotificationManager::class.java).cancel(NOTIFICATION_ID)
            state.remove("visible")
            write(context, state)
        }
        val processed = cycle?.let { lastProcessed(state, it) } ?: -1
        val due = deadline?.let { ExpiryReminder.due(it) }
        val boot = boot(context)
        for (reminder in ExpiryReminder.entries) {
            val pending = scheduler.getPendingJob(reminder.jobID)
            if (deadline == null || reminder.ordinal <= processed || (due != null && reminder < due)) {
                if (pending != null) scheduler.cancel(reminder.jobID)
                continue
            }
            if (pending != null && pending.extras.getString("cycle") == cycle && pending.extras.getInt("boot", -1) == boot) continue
            val delay = ((reminder.at(deadline.until) - deadline.now) * 1000L).coerceAtLeast(0)
            val job = JobInfo.Builder(reminder.jobID, ComponentName(context, CoreMaintenanceService::class.java))
                .setPersisted(true)
                .setMinimumLatency(delay)
                .setOverrideDeadline(delay)
                .setExtras(PersistableBundle().apply {
                    putString("cycle", cycle)
                    putInt("boot", boot)
                }).build()
            check(scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS)
        }
    }

    private fun boot(context: Context): Int =
        android.provider.Settings.Global.getInt(context.contentResolver, android.provider.Settings.Global.BOOT_COUNT, -1)

    private fun lastProcessed(state: JSONObject, cycle: String): Int =
        state.optJSONObject("receipts")?.optJSONObject(cycle)?.optInt("stage", -1) ?: -1

    fun deliver(context: Context, deadline: SubscriptionDeadline?, extras: PersistableBundle, cancelled: () -> Boolean): Boolean {
        if (deadline == null || deadline.cycle != extras.getString("cycle")) return false
        return deliverDue(context, deadline, cancelled)
    }

    fun deliverDue(context: Context, deadline: SubscriptionDeadline, cancelled: () -> Boolean = { false }): Boolean {
        val reminder = ExpiryReminder.due(deadline) ?: return true
        val state = read(context)
        if (lastProcessed(state, deadline.cycle) >= reminder.ordinal || cancelled()) return false

        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL,
            context.getString(R.string.expiry_notification_channel), NotificationManager.IMPORTANCE_DEFAULT))
        if (manager.areNotificationsEnabled() && manager.getNotificationChannel(CHANNEL).importance != NotificationManager.IMPORTANCE_NONE) {
            manager.notify(NOTIFICATION_ID, notification(context, reminder, deadline.guest))
            state.put("visible", deadline.cycle)
        }
        val receipts = state.optJSONObject("receipts") ?: JSONObject().also { state.put("receipts", it) }
        receipts.put(deadline.cycle, JSONObject().put("stage", reminder.ordinal).put("at", deadline.now))
        if (receipts.length() > MAX_RECEIPTS) {
            val oldest = receipts.keys().asSequence().filter { it != deadline.cycle }
                .minByOrNull { receipts.getJSONObject(it).getLong("at") }
            if (oldest != null) receipts.remove(oldest)
        }
        write(context, state)
        return false
    }

    private fun notification(context: Context, reminder: ExpiryReminder, guest: Boolean): Notification {
        val text = when {
            guest && reminder == ExpiryReminder.EXPIRED -> R.string.expiry_notification_guest_expired
            guest -> R.string.expiry_notification_guest_soon
            reminder == ExpiryReminder.EXPIRED -> R.string.expiry_notification_expired
            reminder == ExpiryReminder.ONE_DAY -> R.string.expiry_notification_one_day
            else -> R.string.expiry_notification_three_days
        }
        val builder = Notification.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_notify_more)
            .setContentTitle(context.getString(R.string.expiry_notification_title))
            .setContentText(context.getString(text))
            .setStyle(Notification.BigTextStyle().bigText(context.getString(text)))
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
        context.packageManager.getLaunchIntentForPackage(context.packageName)?.let {
            builder.setContentIntent(PendingIntent.getActivity(context, NOTIFICATION_ID, it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
        }
        return builder.build()
    }
}
