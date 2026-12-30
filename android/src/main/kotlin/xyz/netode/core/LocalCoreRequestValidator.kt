package xyz.netode.core

import org.json.JSONArray
import org.json.JSONObject

/**
 * Strict CoreApi v2 envelope validator for v1.0 platform IPC commands
 * (`pause`, `resume`, `classic_select_active`, `classic_preferences`, `classic_link_take`).
 * Used when the prebuilt native AAR has not yet added these opcodes to Go's ParseRequest.
 */
internal object LocalCoreRequestValidator {
    private val idPattern = Regex("[A-Za-z0-9_-]{1,64}")
    private val platformOps = setOf(
        "pause",
        "resume",
        "classic_select_active",
        "classic_preferences",
        "classic_link_take",
        "set_russian_sites_direct",
        "set_kill_switch_soft",
        "set_network_lan_proxy",
    )

    fun isPlatformOp(op: String): Boolean = op in platformOps

    fun validate(raw: ByteArray): JSONObject? {
        if (raw.isEmpty() || raw.size > 384 * 1024) return null
        val obj = runCatching { JSONObject(String(raw, Charsets.UTF_8)) }.getOrNull() ?: return null
        if (obj.length() != 4) return null
        if (!obj.has("v") || !obj.has("id") || !obj.has("op") || !obj.has("params")) return null
        if (obj.opt("v") != 2) return null
        val id = obj.opt("id") as? String ?: return null
        if (!idPattern.matches(id)) return null
        val op = obj.opt("op") as? String ?: return null
        if (op !in platformOps) return null
        val params = obj.opt("params") as? JSONObject ?: return null

        val validParams = when (op) {
            "resume" -> params.length() == 0
            "pause" -> {
                val minutes = params.opt("minutes")
                params.length() == 1 && minutes is Int && minutes in VpnPauseStateMachine.ALLOWED_MINUTES
            }
            "classic_select_active", "classic_link_take" -> {
                val profileId = params.opt("profile_id") as? String
                params.length() == 1 && profileId != null && profileId.length in 1..128
            }
            "classic_preferences" -> validateClassicPreferences(params)
            "set_russian_sites_direct", "set_kill_switch_soft" -> {
                params.length() == 1 && params.opt("enabled") is Boolean
            }
            "set_network_lan_proxy" -> {
                val rev = params.opt("expected_revision")
                val enabled = params.opt("enabled")
                val port = params.opt("port")
                params.length() == 3 &&
                    rev is Number && rev.toLong() in 0..9_007_199_254_740_991L &&
                    enabled is Boolean &&
                    port is Int && port in CoreNetworkSettings.MIN_LAN_PROXY_PORT..CoreNetworkSettings.MAX_LAN_PROXY_PORT
            }
            else -> false
        }
        return if (validParams) obj else null
    }

    private fun validateClassicPreferences(params: JSONObject): Boolean {
        if (params.length() != 6) return false
        val profileId = params.opt("profile_id") as? String ?: return false
        val mode = params.opt("mode") as? String ?: return false
        val selectedIndex = params.opt("selected_index") as? Int ?: return false
        val country = params.opt("country") as? String ?: return false
        val favorites = params.opt("favorites") as? JSONArray ?: return false
        val favoritesOnly = params.opt("favorites_only") as? Boolean ?: return false
        if (profileId.length !in 1..128) return false
        if (mode !in setOf("auto", "fixed", "last")) return false
        if (selectedIndex !in -1..255) return false
        if (country.length > 8) return false
        if (favorites.length() > 256) return false
        for (i in 0 until favorites.length()) {
            val item = favorites.opt(i)
            if (item !is Int || item !in 0..255) return false
        }
        @Suppress("UNUSED_EXPRESSION")
        favoritesOnly
        return true
    }
}
