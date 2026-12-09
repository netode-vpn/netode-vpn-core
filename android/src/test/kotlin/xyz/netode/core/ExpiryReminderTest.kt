package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Test

class ExpiryReminderTest {
    @Test fun dueRemindersUseTheNewestReachedMilestone() {
        val deadline = SubscriptionDeadline("scope", 500_000, 0, false)
        val day = 86400L
        for ((offset, reminder) in listOf(
            -3 * day - 1 to null,
            -3 * day to ExpiryReminder.THREE_DAYS,
            -day - 1 to ExpiryReminder.THREE_DAYS,
            -day to ExpiryReminder.ONE_DAY,
            -1L to ExpiryReminder.ONE_DAY,
            0L to ExpiryReminder.EXPIRED,
            day to ExpiryReminder.EXPIRED,
        )) {
            assertEquals(reminder, ExpiryReminder.due(deadline.copy(now = deadline.until + offset)))
        }
    }
}
