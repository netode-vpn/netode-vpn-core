package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SupportReplyNotificationsTest {
    @Test
    fun firstSyncRecordsExistingRepliesSilently() {
        val first = supportReplyUpdate(null, listOf("41", "42"))
        assertFalse(first.hasNewReply)
        assertEquals(listOf("41", "42"), first.seen)
    }

    @Test
    fun firstReplyAfterAnEmptySyncNotifiesOnce() {
        val first = supportReplyUpdate(null, emptyList())
        val reply = supportReplyUpdate(first.seen, listOf("41"))
        assertTrue(reply.hasNewReply)
        assertFalse(supportReplyUpdate(reply.seen, listOf("41")).hasNewReply)
    }

    @Test
    fun emptySnapshotDoesNotForgetAnEarlierReply() {
        val afterEmpty = supportReplyUpdate(listOf("41"), emptyList())
        assertFalse(supportReplyUpdate(afterEmpty.seen, listOf("41")).hasNewReply)
    }

    @Test
    fun olderVisibleReplySurvivesHistoryLimit() {
        val history = (1..128).map(Int::toString)
        val update = supportReplyUpdate(history, listOf("129", "1"))
        assertEquals(128, update.seen.size)
        assertTrue(update.hasNewReply)
        assertFalse(supportReplyUpdate(update.seen, listOf("129", "1")).hasNewReply)
    }
}
