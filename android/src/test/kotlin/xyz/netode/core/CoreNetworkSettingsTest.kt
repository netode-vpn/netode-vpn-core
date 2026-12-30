package xyz.netode.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class CoreNetworkSettingsTest {
    @Test fun emptyPayloadProducesSafeDefaults() {
        val snap = CoreNetworkSettings.decodeSnapshot(byteArrayOf())
        assertEquals(0L, snap.revision)
        assertEquals(0, snap.mtu)
        assertFalse(snap.allowLan)
        assertTrue(snap.russianSitesDirect)
        assertTrue(snap.killSwitchSoft)
        assertFalse(snap.lanProxyEnabled)
        assertEquals(CoreNetworkSettings.DEFAULT_LAN_PROXY_PORT, snap.lanProxyPort)
    }

    @Test fun migratesLegacyV1V2V3SchemasCleanly() {
        val v1 = """{"v":1,"revision":2,"mtu":1380}""".toByteArray()
        val s1 = CoreNetworkSettings.decodeSnapshot(v1)
        assertEquals(2L, s1.revision)
        assertEquals(1380, s1.mtu)
        assertFalse(s1.allowLan)
        assertTrue(s1.russianSitesDirect)
        assertTrue(s1.killSwitchSoft)
        assertFalse(s1.lanProxyEnabled)
        assertEquals(10808, s1.lanProxyPort)

        val v2 = """{"v":2,"revision":4,"mtu":0,"allow_lan":true}""".toByteArray()
        val s2 = CoreNetworkSettings.decodeSnapshot(v2)
        assertEquals(4L, s2.revision)
        assertTrue(s2.allowLan)
        assertFalse(s2.lanProxyEnabled)
        assertEquals(10808, s2.lanProxyPort)

        val v3 = """{"v":3,"revision":7,"mtu":1400,"allow_lan":false,"russian_sites_direct":false,"kill_switch_soft":false}""".toByteArray()
        val s3 = CoreNetworkSettings.decodeSnapshot(v3)
        assertEquals(7L, s3.revision)
        assertFalse(s3.russianSitesDirect)
        assertFalse(s3.killSwitchSoft)
        assertFalse(s3.lanProxyEnabled)
        assertEquals(10808, s3.lanProxyPort)
    }

    @Test fun encodesAndDecodesV4WithLanProxy() {
        val original = CoreNetworkSettings.Snapshot(
            revision = 9,
            mtu = 1420,
            allowLan = true,
            russianSitesDirect = true,
            killSwitchSoft = false,
            lanProxyEnabled = true,
            lanProxyPort = 12334,
        )
        val encoded = CoreNetworkSettings.encodeSnapshot(original)
        val decoded = CoreNetworkSettings.decodeSnapshot(encoded)
        assertEquals(original, decoded)
        assertEquals(4, JSONObject(String(encoded)).getInt("v"))
    }

    @Test fun rejectsOutOfRangeLanProxyPortInStorage() {
        for (badPort in listOf(0, 80, 1023, 65536)) {
            val payload = """{"v":4,"revision":1,"mtu":0,"allow_lan":false,"russian_sites_direct":true,"kill_switch_soft":true,"lan_proxy_enabled":true,"lan_proxy_port":$badPort}"""
            try {
                CoreNetworkSettings.decodeSnapshot(payload.toByteArray())
                fail("Expected port $badPort to be rejected")
            } catch (_: IllegalStateException) {
                // expected
            }
        }
    }

    @Test fun localRequestValidatorChecksSetNetworkLanProxyStrictly() {
        val valid = """{"v":2,"id":"lan1","op":"set_network_lan_proxy","params":{"expected_revision":3,"enabled":true,"port":10808}}"""
        assertTrue(LocalCoreRequestValidator.validate(valid.toByteArray()) != null)

        val badPort = """{"v":2,"id":"lan2","op":"set_network_lan_proxy","params":{"expected_revision":3,"enabled":true,"port":443}}"""
        assertTrue(LocalCoreRequestValidator.validate(badPort.toByteArray()) == null)

        val extraField = """{"v":2,"id":"lan3","op":"set_network_lan_proxy","params":{"expected_revision":3,"enabled":true,"port":10808,"extra":1}}"""
        assertTrue(LocalCoreRequestValidator.validate(extraField.toByteArray()) == null)
    }
}
