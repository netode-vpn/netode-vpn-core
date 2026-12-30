package xyz.netode.core

import java.net.URI
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceProofTargetTest {
    @Test
    fun accountAndSignInRoutesRequireTheirExactHttpMethods() {
        val edge = "https://f2-test.netode.xyz"
        for ((method, path) in listOf(
            "POST" to "/api/m/v1/auth/register",
            "POST" to "/api/m/v1/auth/email-resend",
            "POST" to "/api/m/v1/auth/tg/start",
            "POST" to "/api/m/v1/auth/tg/poll",
            "POST" to "/api/m/v1/account/link/telegram/start",
            "POST" to "/api/m/v1/account/link/telegram/poll",
            "POST" to "/api/m/v1/account/link/google",
            "POST" to "/api/m/v1/account/email-password",
            "POST" to "/api/m/v1/account/password",
            "POST" to "/api/m/v1/account/close",
            "POST" to "/api/m/v1/account/close/telegram/start",
            "POST" to "/api/m/v1/account/close/telegram/poll",
            "GET" to "/api/m/v1/account/devices",
            "GET" to "/api/m/v1/subscription/link",
            "POST" to "/api/m/v1/account/devices/revoke",
            "POST" to "/api/m/v1/auth/pair/claim",
            "POST" to "/api/m/v1/auth/pair/poll",
            "POST" to "/api/m/v1/guest/session",
            "POST" to "/api/m/v1/guest/upgrade",
            "GET" to "/api/m/v1/account",
        )) {
            assertTrue(isDeviceProofTarget(method, URI(edge + path)))
            assertFalse(isDeviceProofTarget(if (method == "POST") "GET" else "POST", URI(edge + path)))
            assertFalse(isDeviceProofTarget(method, URI(edge + path + "?extra=1")))
        }
        assertFalse(isDeviceProofTarget("POST", URI(edge + "/api/m/v1/auth/%72egister")))
        assertFalse(isDeviceProofTarget("POST", URI(edge + "/api/m/v1/auth/tg/%73tart")))
        assertFalse(isDeviceProofTarget("POST", URI(edge + "/api/m/v1/account/link/telegram/%73tart")))
        assertFalse(isDeviceProofTarget("POST", URI(edge + "/api/m/v1/account/link/%67oogle")))
        assertFalse(isDeviceProofTarget("POST", URI(edge + "/api/m/v1/account/%65mail-password")))
        assertFalse(isDeviceProofTarget("POST", URI(edge + "/api/m/v1/account/%70assword")))
        assertFalse(isDeviceProofTarget("POST", URI(edge + "/api/m/v1/auth/pair/%63laim")))
        assertFalse(isDeviceProofTarget("POST", URI(edge + "/api/m/v1/guest/%75pgrade")))
        assertFalse(isDeviceProofTarget("GET", URI(edge + "/api/m/v1/subscription/%6cink")))
        assertFalse(isDeviceProofTarget("POST", URI(edge + "/api/m/v1/auth/other")))
        val support = "$edge/api/m/v1/support/tickets"
        for (method in listOf("GET", "POST")) {
            assertTrue(isDeviceProofTarget(method, URI(support)))
            assertFalse(isDeviceProofTarget(method, URI("$support?extra=1")))
        }
        assertFalse(isDeviceProofTarget("PUT", URI(support)))
        assertFalse(isDeviceProofTarget("GET", URI("$edge/api/m/v1/support/%74ickets")))
    }

    @Test
    fun v1CabinetBillingAndConsultantRoutesMatchGoContract() {
        val edge = "https://backup-api.netode.xyz"
        val expected = listOf(
            "GET" to "/api/m/v1/account/transactions",
            "GET" to "/api/m/v1/account/referral",
            "GET" to "/api/m/v1/account/referrals",
            "PATCH" to "/api/m/v1/account/settings",
            "POST" to "/api/m/v1/billing/balance/pay",
            "POST" to "/api/m/v1/billing/balance/topup-link",
            "POST" to "/api/m/v1/billing/upgrade",
            "POST" to "/api/m/v1/account/subscriptions/32/reset-link",
            "POST" to "/api/m/v1/support/consultant/chat",
        )
        for ((method, path) in expected) {
            assertTrue("Expected DPoP target allowed: $method $path", isDeviceProofTarget(method, URI(edge + path)))
            for (wrongMethod in listOf("GET", "POST", "PATCH", "PUT", "DELETE").filter { it != method }) {
                assertFalse("Wrong method $wrongMethod accepted for $path", isDeviceProofTarget(wrongMethod, URI(edge + path)))
            }
            assertFalse("Query string accepted for $path", isDeviceProofTarget(method, URI("$edge$path?x=1")))
        }
        // Negative cases for reset-link ID and percent-encoding
        assertFalse(isDeviceProofTarget("POST", URI("$edge/api/m/v1/account/subscriptions/0/reset-link")))
        assertFalse(isDeviceProofTarget("POST", URI("$edge/api/m/v1/account/subscriptions/abc/reset-link")))
        assertFalse(isDeviceProofTarget("POST", URI("$edge/api/m/v1/account/subscriptions/12345678901/reset-link")))
        assertFalse(isDeviceProofTarget("POST", URI("$edge/api/m/v1/account/subscriptions/12%2f34/reset-link")))
        assertFalse(isDeviceProofTarget("GET", URI("$edge/api/m/v1/account/%74ransactions")))
        assertFalse(isDeviceProofTarget("PATCH", URI("$edge/api/m/v1/account/%73ettings")))
        // Anonymous telemetry endpoint must NEVER be signed with DPoP
        assertFalse(isDeviceProofTarget("POST", URI("$edge/api/m/v1/telemetry/reachability")))

        // Contract sync check against Go netcore/common/fetch/v1_endpoints.go
        val candidates = listOf(
            java.io.File("../common/fetch/v1_endpoints.go"),
            java.io.File("netcore/common/fetch/v1_endpoints.go"),
            java.io.File("common/fetch/v1_endpoints.go"),
        )
        val goFile = candidates.firstOrNull { it.isFile }
            ?: error("Could not locate v1_endpoints.go from ${java.io.File(".").absolutePath}")
        val goSource = goFile.readText()
        val pathRegex = Regex("""(\w+Path)\s*=\s*"(/api/m/v1/[^"]+)"""")
        val goPaths = pathRegex.findAll(goSource)
            .filter { it.groupValues[1] != "ReachabilityTelemetryPath" }
            .map { it.groupValues[2] }
            .toList()
        assertTrue("Expected at least 8 DPoP paths in v1_endpoints.go", goPaths.size >= 8)
        for (goPath in goPaths) {
            val allowedByAnyMethod = listOf("GET", "POST", "PATCH").any { m ->
                isDeviceProofTarget(m, URI(edge + goPath))
            }
            assertTrue("Go endpoint $goPath is missing from DeviceIdentity.isDeviceProofTarget()", allowedByAnyMethod)
        }
    }
}
