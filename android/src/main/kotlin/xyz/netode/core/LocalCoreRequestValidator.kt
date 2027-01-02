package xyz.netode.core

import org.json.JSONArray
import org.json.JSONObject

/**
 * Strict CoreApi v2 envelope validator for v1.0+ platform IPC commands
 * (`pause`, `resume`, `select_netode_profile`, `probe_active_rtt`,
 * `classic_select_active`, `classic_preferences`, `classic_link_take`,
 * `session_support_v2_*`, network toggles).
 * Acts as a Kotlin fallback if the native AAR has not yet added an opcode to Go's ParseRequest.
 */
internal object LocalCoreRequestValidator {
    private val idPattern = Regex("[A-Za-z0-9_-]{1,64}")
    private val ticketIdPattern = Regex("^[1-9][0-9]{0,9}$")
    private val attachmentIdPattern = Regex("^[0-9a-f]{32}$")
    private val uploadNamePattern = Regex("^[a-zA-Z0-9._-]{1,80}$")
    private val uuidV4LowerPattern = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
    private val allowedSupportMediaTypes = setOf("image/jpeg", "image/png", "image/webp")

    private val platformOps = setOf(
        "pause",
        "resume",
        "select_netode_profile",
        "probe_active_rtt",
        "classic_select_active",
        "classic_preferences",
        "classic_link_take",
        "set_russian_sites_direct",
        "set_kill_switch_soft",
        "set_network_lan_proxy",
        "session_support_v2_list",
        "session_support_v2_thread",
        "session_support_v2_create",
        "session_support_v2_reply",
        "session_support_v2_upload_attachment",
        "session_support_v2_download_attachment",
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
            "resume", "select_netode_profile", "probe_active_rtt", "session_support_v2_list" ->
                params.length() == 0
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
            "session_support_v2_thread" -> {
                val ticketId = params.opt("ticket_id") as? String
                params.length() == 1 && ticketId != null && ticketIdPattern.matches(ticketId)
            }
            "session_support_v2_create" -> validateSupportV2Create(params)
            "session_support_v2_reply" -> validateSupportV2Reply(params)
            "session_support_v2_upload_attachment" -> {
                val uploadName = params.opt("upload_name") as? String
                val contentType = params.opt("content_type") as? String
                params.length() == 2 &&
                    uploadName != null && uploadNamePattern.matches(uploadName) && !uploadName.contains("..") &&
                    contentType != null && contentType in allowedSupportMediaTypes
            }
            "session_support_v2_download_attachment" -> {
                val attachmentId = params.opt("attachment_id") as? String
                params.length() == 1 && attachmentId != null && attachmentIdPattern.matches(attachmentId)
            }
            else -> false
        }
        return if (validParams) obj else null
    }

    private fun validSupportText(value: String, maxBytes: Int, multiline: Boolean): Boolean {
        if (value.toByteArray(Charsets.UTF_8).size > maxBytes) return false
        for (c in value) {
            val code = c.code
            if ((code < 32 || code in 127..159) && !(multiline && (c == '\n' || c == '\t'))) {
                return false
            }
        }
        return true
    }

    private fun validSupportAttachmentIds(arr: JSONArray): Boolean {
        if (arr.length() > 3) return false
        val seen = HashSet<String>(arr.length())
        for (i in 0 until arr.length()) {
            val id = arr.opt(i) as? String ?: return false
            if (!attachmentIdPattern.matches(id) || !seen.add(id)) return false
        }
        return true
    }

    private fun validateSupportV2Create(params: JSONObject): Boolean {
        if (params.length() != 4) return false
        val subject = params.opt("subject") as? String ?: return false
        val message = params.opt("message") as? String ?: return false
        val attachmentIds = params.opt("attachment_ids") as? JSONArray ?: return false
        val key = params.opt("idempotency_key") as? String ?: return false
        if (!uuidV4LowerPattern.matches(key) || !validSupportAttachmentIds(attachmentIds)) return false
        if (subject.trim().isEmpty() || !validSupportText(subject, 200, false)) return false
        if (!validSupportText(message, 3000, true)) return false
        return message.trim().isNotEmpty() || attachmentIds.length() > 0
    }

    private fun validateSupportV2Reply(params: JSONObject): Boolean {
        if (params.length() != 4) return false
        val ticketId = params.opt("ticket_id") as? String ?: return false
        val message = params.opt("message") as? String ?: return false
        val attachmentIds = params.opt("attachment_ids") as? JSONArray ?: return false
        val key = params.opt("idempotency_key") as? String ?: return false
        if (!ticketIdPattern.matches(ticketId) || !uuidV4LowerPattern.matches(key) || !validSupportAttachmentIds(attachmentIds)) return false
        if (!validSupportText(message, 3000, true)) return false
        return message.trim().isNotEmpty() || attachmentIds.length() > 0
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
