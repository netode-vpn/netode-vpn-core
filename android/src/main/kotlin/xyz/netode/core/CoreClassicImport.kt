package xyz.netode.core

import android.content.Context
import android.content.ComponentName
import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.util.Base64
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import xyz.netode.netapi.Netapi
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/** The source and configuration stay in the VPN process and its encrypted store. */
internal object CoreClassicImport {
    private lateinit var store: CoreSecureStore
    private val busy = AtomicBoolean()
    const val REFRESH_JOB = 16404
    private const val MAX_PROFILES = 16

    @Synchronized fun initialize(context: Context) {
        if (::store.isInitialized) return
        store = CoreSecureStore(context, context.noBackupFilesDir.resolve("core/classic-subscription.bin"),
            alias = "netode-classic-subscription-v1", domainLabel = "netode-classic-subscription",
            tag = { MessageDigest.getInstance("SHA-256").digest("netode-classic-subscription-v1".toByteArray()) })
    }

    private fun read(): JSONObject = runBlocking {
        val raw = store.read()
        try {
            if (raw.isEmpty()) JSONObject()
            else JSONObject(String(raw, Charsets.UTF_8)).getJSONObject("profiles")
        }
        finally { raw.fill(0) }
    }

    fun summary(): JSONObject {
        val records = read()
        val profiles = JSONArray()
        for (id in records.keys().asSequence()) profiles.put(records.getJSONObject(id).getJSONObject("summary"))
        return JSONObject().put("profiles", profiles)
    }

    fun import(context: Context, source: String, allowHttp: Boolean, netodeFallback: Boolean = false): JSONObject = write {
        val records = read()
        val clean = source.trim()
        val existing = records.keys().asSequence().firstOrNull { id ->
            val saved = records.getJSONObject(id)
            saved.getJSONObject("summary").optBoolean("remote") && saved.getString("source") == clean
        }
        check(existing != null || records.length() < MAX_PROFILES) { "CLASSIC_PROFILE_LIMIT" }
        load(context, records, existing ?: UUID.randomUUID().toString(), clean, allowHttp, netodeFallback)
    }

    fun refresh(context: Context, id: String): JSONObject = write {
        refreshSaved(context, read(), id)
    }

    fun rename(id: String, title: String): JSONObject = write {
        val records = read()
        val saved = records.optJSONObject(id) ?: error("NO_CLASSIC_SUBSCRIPTION")
        saved.put("title_override", title)
        val summary = saved.getJSONObject("summary").put("title", title)
        save(records)
        summary
    }

    fun remove(id: String) = write {
        val records = read()
        check(records.remove(id) != null) { "NO_CLASSIC_SUBSCRIPTION" }
        save(records)
        JSONObject()
    }

    fun recognizedSource(id: String): String? {
        val saved = read().optJSONObject(id) ?: return null
        val source = saved.getString("source")
        return source.takeIf {
            it.isNotEmpty() && runCatching { CoreRuntime.isNetodeSubscription(it) }.getOrDefault(false)
        }
    }

    private fun save(records: JSONObject) {
        runBlocking { store.update { JSONObject().put("profiles", records).toString().toByteArray(Charsets.UTF_8) }.fill(0) }
    }

    private fun refreshSaved(context: Context, records: JSONObject, id: String, stopped: () -> Boolean = { false }): JSONObject {
        val saved = records.optJSONObject(id) ?: error("NO_CLASSIC_SUBSCRIPTION")
        val info = saved.getJSONObject("summary")
        check(info.optBoolean("remote")) { "NO_CLASSIC_SUBSCRIPTION" }
        return try {
            load(context, records, id, saved.getString("source"), saved.getBoolean("allow_http"), saved.optBoolean("netode_fallback"), stopped)
        } catch (failure: Exception) {
            if (!stopped()) {
                info.put("update_failed", true).put("attempt_at", System.currentTimeMillis() / 1000L)
                save(records)
            }
            throw failure
        }
    }

    fun refreshDue(context: Context, stopped: () -> Boolean) {
        if (!busy.compareAndSet(false, true)) return
        try {
            val records = read()
            val now = System.currentTimeMillis() / 1000L
            for (id in records.keys().asSequence().toList()) {
                if (stopped()) return
                val summary = records.getJSONObject(id).getJSONObject("summary")
                val interval = summary.optLong("interval_hours")
                if (summary.optBoolean("remote") && interval > 0 && now >= summary.optLong("attempt_at") + interval * 3600L)
                    runCatching { refreshSaved(context, records, id, stopped) }
            }
        } finally { busy.set(false) }
    }

    private fun schedule(context: Context) {
        val scheduler = context.getSystemService(JobScheduler::class.java)
        if (scheduler.getPendingJob(REFRESH_JOB) == null)
            scheduler.schedule(JobInfo.Builder(REFRESH_JOB, ComponentName(context, CoreMaintenanceService::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPersisted(true).setPeriodic(3600000L).build())
    }

    private fun write(block: () -> JSONObject): JSONObject {
        check(busy.compareAndSet(false, true)) { "CLASSIC_IMPORT_BUSY" }
        try { return block() }
        finally { busy.set(false) }
    }

    private fun load(context: Context, records: JSONObject, id: String, source: String, allowHttp: Boolean,
        netodeFallback: Boolean, stopped: () -> Boolean = { false }): JSONObject {
        check(source.isNotEmpty()) { "INVALID_REQUEST" }
        val remote = source.startsWith("https://", true) || source.startsWith("http://", true)
        if (remote && !netodeFallback && runCatching { CoreRuntime.isNetodeSubscription(source) }.getOrDefault(false)) {
            error("NETODE_GUEST_LINK")
        }
        val headers: JSONObject
        val payload: ByteArray
        if (remote) {
            val downloaded = Netapi.downloadClassicSubscription(source, allowHttp, FetchNetwork(context))
            headers = try { JSONObject(String(downloaded, Charsets.UTF_8)) } finally { downloaded.fill(0) }
            payload = Base64.decode(headers.getString("body"), Base64.NO_WRAP)
            headers.remove("body")
        } else {
            headers = JSONObject()
            payload = source.toByteArray(Charsets.UTF_8)
        }
        try {
            val rawSummary = Netapi.classicSubscriptionSummary(payload)
            val summary = try { JSONObject(String(rawSummary, Charsets.UTF_8)) } finally { rawSummary.fill(0) }
            val body = summary.getString("body")
            summary.remove("body")
            val now = System.currentTimeMillis() / 1000L
            summary.put("revision", UUID.randomUUID().toString()).put("remote", remote)
                .put("profile_id", id).put("updated_at", now).put("attempt_at", now)
            val intervalHours = headers.optString("interval").toLongOrNull()
            if (intervalHours != null) summary.put("interval_hours", intervalHours.coerceIn(1, 720))
            val titleOverride = records.optJSONObject(id)?.optString("title_override").orEmpty()
            val title = titleOverride.ifEmpty { headers.optString("title").trim() }
            if (title.length in 1..80 && title.none { it.isISOControl() || Character.getType(it) == Character.FORMAT.toInt() })
                summary.put("title", title)
            val usage = JSONObject()
            for (entry in headers.optString("usage").split(';')) {
                val parts = entry.split('=', limit = 2)
                if (parts.size != 2) continue
                val key = parts[0].trim()
                val value = parts[1].trim().toLongOrNull()
                if (key in setOf("upload", "download", "total", "expire") && value != null && value >= 0) usage.put(key, value)
            }
            if (usage.length() > 0) summary.put("usage", usage)
            check(!stopped()) { "SESSION_CANCELLED" }
            val record = JSONObject().put("source", if (remote) source else "").put("allow_http", allowHttp)
                .put("netode_fallback", netodeFallback).put("title_override", titleOverride).put("body", body).put("summary", summary)
            records.put(id, record)
            save(records)
            if (intervalHours != null && remote) schedule(context)
            return summary
        } finally { payload.fill(0) }
    }

    private fun atRevision(revision: String): JSONObject? {
        val records = read()
        return records.keys().asSequence().map(records::getJSONObject)
            .firstOrNull { it.getJSONObject("summary").getString("revision") == revision }
    }

    fun available(revision: String, index: Int): Boolean =
        index in 0 until (atRevision(revision)?.getJSONObject("summary")?.getJSONArray("names")?.length() ?: 0)

    private fun <T> withBody(revision: String, action: (ByteArray) -> T): T {
        val saved = atRevision(revision) ?: error("CLASSIC_SUBSCRIPTION_CHANGED")
        val raw = Base64.decode(saved.getString("body"), Base64.NO_WRAP)
        try { return action(raw) }
        finally { raw.fill(0) }
    }

    fun config(revision: String, index: Int): String =
        withBody(revision) { Netapi.composeClassicSubscription(it, index.toLong()) }

    fun newProbe(revision: String, index: Int, platform: xyz.netode.netapi.FetchPlatform) =
        withBody(revision) { Netapi.newClassicProbeSession(it, index.toLong(), platform) }
}
