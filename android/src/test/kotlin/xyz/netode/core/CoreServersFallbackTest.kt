package xyz.netode.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

class CoreServersFallbackTest {
    @Test
    fun prioritizesWorkingEndpointThenRecoveryThenProfileOrderCappedAtThree() {
        val members = listOf("direct-1", "cascade-1", "shadowtls-1", "hy2-1", "direct-1")
        val previous = mapOf(
            "direct-1" to JSONObject().put("endpoint_id", "direct-1").put("code", "UNAVAILABLE").put("milliseconds", 0L),
            "shadowtls-1" to JSONObject().put("endpoint_id", "shadowtls-1").put("code", "OK").put("milliseconds", 68L),
            "cascade-1" to JSONObject().put("endpoint_id", "cascade-1").put("code", "OK").put("milliseconds", 44L),
        )
        val ordered = CoreServers.prioritizedHostEndpoints(
            members = members,
            previousByEndpoint = previous,
            recoveryEndpoint = "hy2-1",
            maxPerHost = 3,
        )
        assertEquals(listOf("cascade-1", "shadowtls-1", "hy2-1"), ordered)
    }

    @Test
    fun fallsBackToRecoveryThenProfileOrderWhenNoHistory() {
        val ordered = CoreServers.prioritizedHostEndpoints(
            members = listOf("direct-1", "cascade-1", "shadowtls-1", "hy2-1"),
            previousByEndpoint = emptyMap(),
            recoveryEndpoint = "shadowtls-1",
            maxPerHost = 3,
        )
        assertEquals(listOf("shadowtls-1", "direct-1", "cascade-1"), ordered)
    }
}
