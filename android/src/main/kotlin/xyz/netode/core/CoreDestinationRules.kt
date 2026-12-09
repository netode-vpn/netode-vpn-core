package xyz.netode.core

import android.content.Context
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import xyz.netode.netapi.Netapi

/** Device-local destination rules, read as a snapshot when a new TUN is built. */
internal object CoreDestinationRules {
    private const val LIMIT = 256
    private const val MAX_REVISION = 9_007_199_254_740_991L
    private val lock = Any()
    private var storage: CoreSecureStore? = null

    data class Snapshot(val revision: Long, val rules: String)

    private data class Saved(val revision: Long, val rules: List<JSONObject>) {
        fun json(): JSONObject = JSONObject().put("revision", revision).put("rules", JSONArray(rules))
    }

    private fun store(context: Context): CoreSecureStore = storage ?: CoreSecureStore(
        context.applicationContext, context.noBackupFilesDir.resolve("core/destination-rules.bin"),
        "netode-destination-rules-v1", "destination-rules", tag = { ByteArray(32) },
    ).also { storage = it }

    private fun decode(raw: ByteArray): Saved {
        if (raw.isEmpty()) return Saved(0, emptyList())
        return try {
            val data = JSONObject(String(raw, Charsets.UTF_8))
            val version = data.getInt("v")
            val revision = data.getLong("revision")
            val rows = data.getJSONArray("rules")
            check(data.length() == 3 && version == 1 && revision in 0..MAX_REVISION && rows.length() <= LIMIT)
            Saved(revision, List(rows.length()) { i ->
                rows.getJSONObject(i).also { rule ->
                    check(rule.length() == 3 && rule.getString("kind") in setOf("domain", "suffix", "ip") &&
                        rule.getString("action") in setOf("vpn", "direct") && rule.getString("value").length in 1..253)
                }
            })
        } catch (_: Exception) {
            error("DESTINATION_RULE_STORAGE")
        }
    }

    private fun read(context: Context): Saved {
        val raw = runBlocking { store(context).read() }
        return try { decode(raw) } finally { raw.fill(0) }
    }

    private fun expected(context: Context, params: JSONObject): Saved = read(context).also {
        check(it.revision == params.getLong("expected_revision")) { "DESTINATION_RULE_STALE" }
    }

    private fun previewRule(rule: JSONObject, saved: Saved, strict: Boolean): JSONObject {
        val input = JSONObject().put("candidate", rule).put("existing", JSONArray(saved.rules))
            .toString().toByteArray(Charsets.UTF_8)
        val response = try {
            Netapi.previewDestinationRule(input, strict)
        } catch (_: Exception) {
            error("DESTINATION_RULE_INVALID")
        } finally { input.fill(0) }
        return try { JSONObject(String(response, Charsets.UTF_8)) } finally { response.fill(0) }
    }

    private fun write(context: Context, before: Saved, rules: List<JSONObject>): JSONObject {
        check(before.revision < MAX_REVISION) { "DESTINATION_RULE_LIMIT" }
        val next = Saved(before.revision + 1, rules)
        runBlocking {
            store(context).update { previous ->
                check(decode(previous).revision == before.revision) { "DESTINATION_RULE_STALE" }
                next.json().put("v", 1).toString().toByteArray(Charsets.UTF_8)
            }
        }.fill(0)
        return next.json()
    }

    fun status(context: Context): JSONObject = synchronized(lock) { read(context).json() }

    fun connectionSnapshot(context: Context): Pair<CoreAppRouting.Snapshot, Snapshot> = synchronized(lock) {
        val saved = read(context)
        CoreAppRouting.snapshot(context) to Snapshot(saved.revision, JSONArray(saved.rules).toString())
    }

    fun activeRevision(): Long? =
        CoreStatus.activeService?.destinationRulesSnapshot?.revision?.takeIf { CoreStatus.phase == "CONNECTED" }

    fun apply(context: Context, params: JSONObject): JSONObject = synchronized(lock) {
        val saved = expected(context, params)
        val service = CoreStatus.activeService
        val active = activeRevision()
        check(service != null && active != null && (CoreStatus.savedProfileActive || CoreStatus.classicProfileActive)) { "APP_ROUTING_REQUIRES_STOP" }
        if (saved.revision != active) {
            check(service.protectionStatus().optBoolean("lockdown_enabled")) { "APP_ROUTING_REQUIRES_LOCKDOWN" }
            check(!CoreServers.summary(context).getBoolean("busy")) { "APP_ROUTING_BUSY" }
            service.reloadAppRouting(CoreAppRouting.snapshot(context).policy.revision, saved.revision)
        }
        saved.json()
    }

    fun preview(context: Context, params: JSONObject): JSONObject = synchronized(lock) {
        val saved = expected(context, params)
        CoreAppRouting.withStrictMode(context) { strict ->
            previewRule(params.getJSONObject("rule"), saved, strict)
        }
    }

    fun add(context: Context, params: JSONObject): JSONObject = synchronized(lock) {
        val saved = expected(context, params)
        check(saved.rules.size < LIMIT) { "DESTINATION_RULE_LIMIT" }
        CoreAppRouting.withStrictMode(context) { strict ->
            val preview = previewRule(params.getJSONObject("rule"), saved, strict)
            check(!preview.getBoolean("strict_blocked")) { "DESTINATION_RULE_STRICT" }
            check(preview.getJSONArray("conflicts").length() == 0) { "DESTINATION_RULE_CONFLICT" }
            write(context, saved, saved.rules + preview.getJSONObject("rule"))
        }
    }

    fun remove(context: Context, params: JSONObject): JSONObject = synchronized(lock) {
        val saved = expected(context, params)
        val index = params.getInt("index")
        check(index in saved.rules.indices) { "DESTINATION_RULE_STALE" }
        write(context, saved, saved.rules.filterIndexed { i, _ -> i != index })
    }
}
