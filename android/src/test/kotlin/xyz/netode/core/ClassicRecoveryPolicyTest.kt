package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ClassicRecoveryPolicyTest {
    private val sampleClassic = ClassicRecoveryTarget(
        profileId = "classic-1",
        revision = "rev-abc",
        index = 3,
        title = "My Provider",
        serverName = "DE Frankfurt",
        serverCountry = "DE",
        protocol = "vless-reality-tcp",
    )

    @Test fun standaloneClassicRestoresOnStickyAndAlwaysOnWithoutNetode() {
        val sticky = ClassicRecoveryPolicy.chooseRecoveryTarget(
            netodeConfigured = false,
            netodeHasProfile = false,
            netodeRecoveryDesired = false,
            activeProfileKind = "classic",
            classicTarget = sampleClassic,
            classicRecoveryDesired = true,
            allowSystemFallback = false,
        )
        assertEquals(RecoveryChoice.Classic(sampleClassic), sticky)

        val alwaysOn = ClassicRecoveryPolicy.chooseRecoveryTarget(
            netodeConfigured = false,
            netodeHasProfile = false,
            netodeRecoveryDesired = false,
            activeProfileKind = "none",
            classicTarget = sampleClassic,
            classicRecoveryDesired = false,
            allowSystemFallback = true,
        )
        assertEquals(RecoveryChoice.Classic(sampleClassic), alwaysOn)
    }

    @Test fun activeClassicWinsOverIdleNetodeProfile() {
        val choice = ClassicRecoveryPolicy.chooseRecoveryTarget(
            netodeConfigured = true,
            netodeHasProfile = true,
            netodeRecoveryDesired = false,
            activeProfileKind = "classic",
            classicTarget = sampleClassic,
            classicRecoveryDesired = true,
            allowSystemFallback = true,
        )
        assertEquals(RecoveryChoice.Classic(sampleClassic), choice)
    }

    @Test fun netodeDesiredRestoresNetode() {
        val choice = ClassicRecoveryPolicy.chooseRecoveryTarget(
            netodeConfigured = true,
            netodeHasProfile = true,
            netodeRecoveryDesired = true,
            activeProfileKind = "account",
            classicTarget = sampleClassic,
            classicRecoveryDesired = false,
            allowSystemFallback = false,
        )
        assertEquals(RecoveryChoice.Netode, choice)
    }

    @Test fun returnsNoneWhenRecoveryDisabledAndNoFallback() {
        val choice = ClassicRecoveryPolicy.chooseRecoveryTarget(
            netodeConfigured = true,
            netodeHasProfile = true,
            netodeRecoveryDesired = false,
            activeProfileKind = "classic",
            classicTarget = sampleClassic,
            classicRecoveryDesired = false,
            allowSystemFallback = false,
        )
        assertEquals(RecoveryChoice.None, choice)
    }

    @Test fun throughputCalculatorComputesBitsPerSecondSafely() {
        val calc = ThroughputCalculator()
        assertEquals(0L to 0L, calc.sample(1000L, 2000L, 1000L))
        // +1250 bytes tx and +2500 bytes rx in 1000ms => 10_000 bps up, 20_000 bps down
        assertEquals(10_000L to 20_000L, calc.sample(2250L, 4500L, 2000L))
        // Counter drop / reset does not underflow negative
        assertEquals(0L to 0L, calc.sample(100L, 200L, 3000L))
        // Same timestamp returns 0
        assertEquals(0L to 0L, calc.sample(500L, 500L, 3000L))
    }

    @Test fun canonicalProtocolParserMatchesOutbounds() {
        val vlessTcp = """{"outbounds":[{"type":"vless","tls":{"reality":{"enabled":true}}}]}"""
        assertEquals("vless-reality-tcp", ProtocolMetadataParser.canonicalProtocolFromConfig(vlessTcp))

        val vlessXhttp = """{"outbounds":[{"type":"vless","tls":{"reality":{"enabled":true}},"transport":{"type":"xhttp"}}]}"""
        assertEquals("vless-reality-xhttp", ProtocolMetadataParser.canonicalProtocolFromConfig(vlessXhttp))

        val hy2 = """{"outbounds":[{"type":"hysteria2","obfs":{"type":"salamander"}}]}"""
        assertEquals("hysteria2-salamander", ProtocolMetadataParser.canonicalProtocolFromConfig(hy2))

        val shadowTls = """{"outbounds":[{"type":"shadowtls"}]}"""
        assertEquals("shadowtls-v3", ProtocolMetadataParser.canonicalProtocolFromConfig(shadowTls))

        assertTrue("shadowtls-v3" in EngineCapabilities.capabilitiesFor("singbox"))
        assertTrue("shadowtls-v3" !in EngineCapabilities.capabilitiesFor("xray"))
    }

    @Test fun localRequestValidatorEnforcesStrictCoreApiV2Contract() {
        assertNotNull(LocalCoreRequestValidator.validate("""{"v":2,"id":"req_1","op":"pause","params":{"minutes":5}}""".toByteArray()))
        assertNotNull(LocalCoreRequestValidator.validate("""{"v":2,"id":"req-2","op":"resume","params":{}}""".toByteArray()))
        assertNotNull(LocalCoreRequestValidator.validate("""{"v":2,"id":"req3","op":"classic_select_active","params":{"profile_id":"p1"}}""".toByteArray()))
        assertNotNull(LocalCoreRequestValidator.validate("""{"v":2,"id":"req4","op":"set_russian_sites_direct","params":{"enabled":false}}""".toByteArray()))
        assertNotNull(LocalCoreRequestValidator.validate("""{"v":2,"id":"req5","op":"set_kill_switch_soft","params":{"enabled":false}}""".toByteArray()))
        assertNull(LocalCoreRequestValidator.validate("""{"v":2,"id":"req6","op":"set_kill_switch_soft","params":{"enabled":"no"}}""".toByteArray()))
        assertNull(LocalCoreRequestValidator.validate("""{"v":2,"id":"req1","op":"pause","params":{"minutes":7}}""".toByteArray()))
        assertNull(LocalCoreRequestValidator.validate("""{"v":2,"id":"req1","op":"resume","params":{"extra":1}}""".toByteArray()))
        assertNull(LocalCoreRequestValidator.validate("""{"v":2,"id":"bad id!","op":"resume","params":{}}""".toByteArray()))
    }
}
