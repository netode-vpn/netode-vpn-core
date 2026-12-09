package xyz.netode.core

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Stage3IntegrationTest {
    @Test fun tunAddressGeneratorProducesValidRandomizedRfc6598Slash30Addresses() {
        val seen = mutableSetOf<String>()
        repeat(64) {
            val ip = TunAddressGenerator.randomRfc6598HostIp()
            assertTrue("Expected valid RFC 6598 /30 host IP, got $ip", TunAddressGenerator.isValidRfc6598Slash30Host(ip))
            seen += ip
        }
        assertTrue("Expected randomized TUN addresses across runs", seen.size > 10)
        assertFalse(TunAddressGenerator.isValidRfc6598Slash30Host("192.168.1.1"))
        assertFalse(TunAddressGenerator.isValidRfc6598Slash30Host("100.64.1.0"))
        assertFalse(TunAddressGenerator.isValidRfc6598Slash30Host("100.64.1.2"))
        assertFalse(TunAddressGenerator.isValidRfc6598Slash30Host("100.128.1.1"))
    }

    @Test fun classicSummaryEnrichesFlatContractFields() {
        val raw = JSONObject()
            .put("profile_id", "p-1")
            .put("remote", true)
            .put("names", JSONArray(listOf("NL 1", "DE 2")))
            .put("skipped", 3)
            .put("usage", JSONObject().put("upload", 1024L).put("download", 2048L).put("total", 10_000L).put("expire", 1_900_000_000L))
        val enriched = CoreClassicImport.enrichFlatSummaryFields(raw)
        assertEquals(1_900_000_000L, enriched.getLong("expire_at"))
        assertEquals(1024L, enriched.getLong("upload_bytes"))
        assertEquals(2048L, enriched.getLong("download_bytes"))
        assertEquals(10_000L, enriched.getLong("total_bytes"))
        assertEquals(2, enriched.getInt("server_count"))
        assertEquals(3, enriched.getInt("skipped_count"))
        assertEquals("url", enriched.getString("source_kind"))
        assertFalse(enriched.getBoolean("truncated"))
    }

    @Test fun telemetryPayloadFiltersNonNetodeProtocolsAndSanitizesFields() {
        val payload = TelemetryPayloadBuilder.buildPayload(
            appVersion = "1.0.0",
            engineName = "xray",
            networkType = "cellular",
            carrierCode = "25001",
            countryHint = "ru",
            events = linkedMapOf(
                TelemetryEventKey("vless-reality-tcp", "success", "50_150", 1) to 3,
                // Classic-only protocol MUST NEVER be included in Netode telemetry
                TelemetryEventKey("wireguard", "success", "lt50", 1) to 5,
            ),
        )
        assertNotNull(payload)
        assertEquals("xray", payload!!.getString("engine"))
        assertEquals("cellular", payload.getString("network_type"))
        assertEquals("25001", payload.getString("carrier_code"))
        assertEquals("RU", payload.getString("country_hint"))
        val events = payload.getJSONArray("events")
        assertEquals(1, events.length())
        assertEquals("vless-reality-tcp", events.getJSONObject(0).getString("protocol"))
        assertEquals(3, events.getJSONObject(0).getInt("count"))

        assertEquals("lt50", TelemetryPayloadBuilder.latencyBucket(49L))
        assertEquals("50_150", TelemetryPayloadBuilder.latencyBucket(120L))
        assertEquals("150_500", TelemetryPayloadBuilder.latencyBucket(400L))
        assertEquals("gt500", TelemetryPayloadBuilder.latencyBucket(900L))
        assertEquals("none", TelemetryPayloadBuilder.latencyBucket(null))

        assertEquals("", TelemetryPayloadBuilder.sanitizeCarrierCode("abc12"))
        assertEquals("", TelemetryPayloadBuilder.sanitizeCountryHint("RUS"))
    }

    @Test fun engineStatsParserHandlesValidAndMalformedPayloads() {
        val sample = NativeEngineInfo.parseEngineStats(
            """{"uplink_bps":12000,"downlink_bps":96000,"active_protocol":"vless-reality-xhttp","engine_name":"xray"}""".toByteArray(),
        )
        assertNotNull(sample)
        assertEquals(12_000L, sample!!.uplinkBps)
        assertEquals(96_000L, sample.downlinkBps)
        assertEquals("vless-reality-xhttp", sample.activeProtocol)
        assertEquals("xray", sample.engineName)
        assertNull(NativeEngineInfo.parseEngineStats(byteArrayOf()))
        assertNull(NativeEngineInfo.parseEngineStats("not-json".toByteArray()))
    }
}
