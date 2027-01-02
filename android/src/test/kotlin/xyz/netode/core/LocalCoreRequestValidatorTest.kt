package xyz.netode.core

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalCoreRequestValidatorTest {
    private val validUuid = "11111111-2222-4333-8444-555555555555"
    private val att1 = "0123456789abcdef0123456789abcdef"
    private val att2 = "fedcba9876543210fedcba9876543210"

    private fun envelope(op: String, params: JSONObject = JSONObject()): ByteArray =
        JSONObject()
            .put("v", 2)
            .put("id", "req-1")
            .put("op", op)
            .put("params", params)
            .toString()
            .toByteArray(Charsets.UTF_8)

    @Test fun acceptsNewProfileAndLiveRttOps() {
        assertTrue(LocalCoreRequestValidator.isPlatformOp("select_netode_profile"))
        assertTrue(LocalCoreRequestValidator.isPlatformOp("probe_active_rtt"))
        assertNotNull(LocalCoreRequestValidator.validate(envelope("select_netode_profile")))
        assertNotNull(LocalCoreRequestValidator.validate(envelope("probe_active_rtt")))
        assertNull(LocalCoreRequestValidator.validate(envelope("select_netode_profile", JSONObject().put("x", 1))))
        assertNull(LocalCoreRequestValidator.validate(envelope("probe_active_rtt", JSONObject().put("x", 1))))
    }

    @Test fun validatesAllSixSupportV2CommandsStrictly() {
        assertNotNull(LocalCoreRequestValidator.validate(envelope("session_support_v2_list")))
        assertNull(LocalCoreRequestValidator.validate(envelope("session_support_v2_list", JSONObject().put("extra", true))))

        assertNotNull(
            LocalCoreRequestValidator.validate(
                envelope("session_support_v2_thread", JSONObject().put("ticket_id", "42")),
            ),
        )
        assertNull(
            LocalCoreRequestValidator.validate(
                envelope("session_support_v2_thread", JSONObject().put("ticket_id", "0")),
            ),
        )

        assertNotNull(
            LocalCoreRequestValidator.validate(
                envelope(
                    "session_support_v2_create",
                    JSONObject()
                        .put("subject", "Cannot connect")
                        .put("message", "Details")
                        .put("attachment_ids", JSONArray())
                        .put("idempotency_key", validUuid),
                ),
            ),
        )
        assertNotNull(
            LocalCoreRequestValidator.validate(
                envelope(
                    "session_support_v2_create",
                    JSONObject()
                        .put("subject", "Screenshot")
                        .put("message", "")
                        .put("attachment_ids", JSONArray(listOf(att1, att2)))
                        .put("idempotency_key", validUuid),
                ),
            ),
        )
        assertNull(
            LocalCoreRequestValidator.validate(
                envelope(
                    "session_support_v2_create",
                    JSONObject()
                        .put("subject", "Empty body")
                        .put("message", "   ")
                        .put("attachment_ids", JSONArray())
                        .put("idempotency_key", validUuid),
                ),
            ),
        )
        assertNull(
            LocalCoreRequestValidator.validate(
                envelope(
                    "session_support_v2_create",
                    JSONObject()
                        .put("subject", "Duplicate att")
                        .put("message", "hi")
                        .put("attachment_ids", JSONArray(listOf(att1, att1)))
                        .put("idempotency_key", validUuid),
                ),
            ),
        )

        assertNotNull(
            LocalCoreRequestValidator.validate(
                envelope(
                    "session_support_v2_reply",
                    JSONObject()
                        .put("ticket_id", "42")
                        .put("message", "Reply")
                        .put("attachment_ids", JSONArray(listOf(att1)))
                        .put("idempotency_key", validUuid),
                ),
            ),
        )
        assertNull(
            LocalCoreRequestValidator.validate(
                envelope(
                    "session_support_v2_reply",
                    JSONObject()
                        .put("ticket_id", "42")
                        .put("message", "")
                        .put("attachment_ids", JSONArray())
                        .put("idempotency_key", validUuid),
                ),
            ),
        )

        assertNotNull(
            LocalCoreRequestValidator.validate(
                envelope(
                    "session_support_v2_upload_attachment",
                    JSONObject()
                        .put("upload_name", "screen_1.png")
                        .put("content_type", "image/png"),
                ),
            ),
        )
        assertNull(
            LocalCoreRequestValidator.validate(
                envelope(
                    "session_support_v2_upload_attachment",
                    JSONObject()
                        .put("upload_name", "../escape.png")
                        .put("content_type", "image/png"),
                ),
            ),
        )
        assertNull(
            LocalCoreRequestValidator.validate(
                envelope(
                    "session_support_v2_upload_attachment",
                    JSONObject()
                        .put("upload_name", "shot.gif")
                        .put("content_type", "image/gif"),
                ),
            ),
        )

        assertNotNull(
            LocalCoreRequestValidator.validate(
                envelope(
                    "session_support_v2_download_attachment",
                    JSONObject().put("attachment_id", att1),
                ),
            ),
        )
        assertNull(
            LocalCoreRequestValidator.validate(
                envelope(
                    "session_support_v2_download_attachment",
                    JSONObject().put("attachment_id", "bad-id"),
                ),
            ),
        )
    }
}
