package xyz.netode.core

import org.junit.Assert.*
import org.junit.Test

class BillingSnapshotPublicationTest {
    @Test fun slightlyFutureQuoteAppearsWithoutAnotherNetworkRequestOrPublication() {
        val publication=BillingSnapshotPublication(mapOf("quote" to BillingSnapshotPublication.Entry(1001,1121,"same quote")))
        assertTrue(publication.visible(1000).isEmpty())
        assertEquals(mapOf("quote" to "same quote"),publication.visible(1001))
        assertEquals(mapOf("quote" to "same quote"),publication.visible(1120))
        assertTrue(publication.visible(1121).isEmpty())
    }

    @Test fun missingClockHidesButDoesNotDestroyValidatedData() {
        val publication=BillingSnapshotPublication(mapOf("quote" to BillingSnapshotPublication.Entry(1000,1120,"quote")))
        assertTrue(publication.visible(null).isEmpty())
        assertEquals(mapOf("quote" to "quote"),publication.visible(1000))
    }

    @Test fun catalogAndQuoteHaveIndependentWindowsAndRetainError() {
        val publication=BillingSnapshotPublication(mapOf(
            "catalog" to BillingSnapshotPublication.Entry(900,1200,"catalog"),
            "quote" to BillingSnapshotPublication.Entry(1001,1121,"quote")),"transport failure")
        assertEquals(mapOf("catalog" to "catalog"),publication.visible(1000))
        assertEquals(setOf("catalog","quote"),publication.visible(1001).keys)
        assertEquals(mapOf("catalog" to "catalog"),publication.visible(1121))
        assertTrue(publication.visible(1200).isEmpty())
        assertEquals("transport failure",publication.error)
    }

    @Test fun publicationCopiesTheSourceMapAndEmptyReplacementClearsPreviousData() {
        val input=mutableMapOf("quote" to BillingSnapshotPublication.Entry(1000,1120,"quote"))
        val publication=BillingSnapshotPublication(input)
        input.clear()
        assertEquals(mapOf("quote" to "quote"),publication.visible(1000))
        assertTrue(BillingSnapshotPublication<String>().visible(1000).isEmpty())
    }
}
