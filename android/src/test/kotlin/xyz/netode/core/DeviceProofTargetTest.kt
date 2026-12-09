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
}
