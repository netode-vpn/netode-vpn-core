package xyz.netode.core

import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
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
    private const val MAX_SERVERS = 256

    private data class StoreData(
        val profiles: JSONObject,
        var activeProfileId: String,
        var activeServerIndex: Int,
        var recoveryDesired: Boolean,
    )

    @Synchronized fun initialize(context: Context) {
        if (::store.isInitialized) return
        store = CoreSecureStore(context, context.noBackupFilesDir.resolve("core/classic-subscription.bin"),
            alias = "netode-classic-subscription-v1", domainLabel = "netode-classic-subscription",
            tag = { MessageDigest.getInstance("SHA-256").digest("netode-classic-subscription-v1".toByteArray()) })
        runCatching {
            val data = readData()
            val explicitActiveId = data.activeProfileId.takeIf { it.isNotEmpty() && data.profiles.has(it) }.orEmpty()
            val activeId = explicitActiveId.ifEmpty {
                if (runCatching { CoreRuntime.configured() }.getOrDefault(false)) {
                    ""
                } else {
                    data.profiles.keys().asSequence().firstOrNull().orEmpty()
                }
            }
            if (activeId.isNotEmpty() && CoreStatus.activeProfileKind == "none") {
                val title = data.profiles.optJSONObject(activeId)?.optJSONObject("summary")?.optString("title", "").orEmpty()
                CoreStatus.activeProfileKind = "classic"
                CoreStatus.activeProfileId = activeId
                CoreStatus.activeProfileTitle = title
            }
        }
    }

    private fun readData(): StoreData = runBlocking {
        if (!::store.isInitialized) return@runBlocking StoreData(JSONObject(), "", 0, false)
        val raw = store.read()
        try {
            if (raw.isEmpty()) StoreData(JSONObject(), "", 0, false)
            else {
                val root = JSONObject(String(raw, Charsets.UTF_8))
                val profiles = root.optJSONObject("profiles") ?: JSONObject()
                val keys = profiles.keys()
                while (keys.hasNext()) {
                    val summary = profiles.optJSONObject(keys.next())?.optJSONObject("summary") ?: continue
                    val rawTitle = summary.optString("title", "")
                    if (rawTitle.startsWith("base64:", ignoreCase = true)) {
                        val decoded = decodeProfileTitle(rawTitle)
                        if (decoded.isNotEmpty()) summary.put("title", decoded) else summary.remove("title")
                    }
                }
                StoreData(
                    profiles = profiles,
                    activeProfileId = root.optString("active_profile_id", ""),
                    activeServerIndex = root.optInt("active_server_index", 0),
                    recoveryDesired = root.optBoolean("recovery_desired", false),
                )
            }
        } finally { raw.fill(0) }
    }

    private fun saveData(data: StoreData) {
        if (!::store.isInitialized) return
        runBlocking {
            val payload = JSONObject()
                .put("profiles", data.profiles)
                .put("active_profile_id", data.activeProfileId)
                .put("active_server_index", data.activeServerIndex)
                .put("recovery_desired", data.recoveryDesired)
                .toString().toByteArray(Charsets.UTF_8)
            try {
                store.update { payload.copyOf() }.fill(0)
            } finally {
                payload.fill(0)
            }
        }
    }

    private fun defaultPreferences(): JSONObject = JSONObject()
        .put("mode", "auto")
        .put("selected_index", 0)
        .put("country", "")
        .put("favorites", JSONArray())
        .put("favorites_only", false)

    fun summary(): JSONObject {
        val data = readData()
        val profiles = JSONArray()
        for (id in data.profiles.keys().asSequence()) {
            val record = data.profiles.getJSONObject(id)
            val summary = JSONObject(record.getJSONObject("summary").toString())
            if (!summary.has("preferences")) {
                summary.put("preferences", record.optJSONObject("preferences") ?: defaultPreferences())
            }
            enrichFlatSummaryFields(summary)
            profiles.put(summary)
        }
        return JSONObject()
            .put("active_profile_id", data.activeProfileId)
            .put("profiles", profiles)
    }

    internal fun enrichFlatSummaryFields(summary: JSONObject): JSONObject {
        val usage = summary.optJSONObject("usage")
        if (!summary.has("expire_at")) {
            val exp = usage?.optLong("expire", -1L)?.takeIf { it > 0L }
            summary.put("expire_at", exp ?: JSONObject.NULL)
        }
        if (!summary.has("upload_bytes")) {
            val up = if (usage != null && usage.has("upload")) usage.optLong("upload") else null
            summary.put("upload_bytes", up ?: JSONObject.NULL)
        }
        if (!summary.has("download_bytes")) {
            val down = if (usage != null && usage.has("download")) usage.optLong("download") else null
            summary.put("download_bytes", down ?: JSONObject.NULL)
        }
        if (!summary.has("total_bytes")) {
            val total = usage?.optLong("total", -1L)?.takeIf { it > 0L }
            summary.put("total_bytes", total ?: JSONObject.NULL)
        }
        val namesCount = summary.optJSONArray("names")?.length() ?: summary.optJSONArray("servers")?.length() ?: 0
        if (!summary.has("server_count")) summary.put("server_count", namesCount)
        if (!summary.has("skipped_count")) summary.put("skipped_count", summary.optInt("skipped", 0))
        if (!summary.has("skipped_reasons")) summary.put("skipped_reasons", JSONObject())
        if (!summary.has("truncated")) summary.put("truncated", false)
        if (!summary.has("source_kind")) {
            summary.put("source_kind", if (summary.optBoolean("remote")) "url" else "uri")
        }
        return summary
    }

    fun hasAnyProfile(): Boolean = readData().profiles.length() > 0

    fun activeProfileId(): String = readData().activeProfileId

    fun isRecoveryDesired(): Boolean = readData().recoveryDesired

    fun selectActive(profileId: String): JSONObject = write {
        val data = readData()
        val record = data.profiles.optJSONObject(profileId) ?: error("NO_CLASSIC_SUBSCRIPTION")
        data.activeProfileId = profileId
        val names = record.getJSONObject("summary").optJSONArray("names")
        val maxIdx = ((names?.length() ?: 1) - 1).coerceAtLeast(0)
        val prefIndex = record.optJSONObject("preferences")?.optInt("selected_index", 0) ?: 0
        data.activeServerIndex = prefIndex.coerceIn(0, maxIdx)
        saveData(data)
        CoreStatus.activeProfileKind = "classic"
        CoreStatus.activeProfileId = profileId
        CoreStatus.activeProfileTitle = record.getJSONObject("summary").optString("title", "")
        if (CoreStatus.phase != "CONNECTED") {
            CoreStatus.activeServerName = ""
            CoreStatus.activeServerCountry = ""
            CoreStatus.activeProtocol = ""
            CoreStatus.liveRttMs = -1L
        }
        JSONObject().put("active_profile_id", profileId)
    }

    fun clearActive(): JSONObject = write {
        val data = readData()
        var dirty = false
        if (data.activeProfileId.isNotEmpty()) {
            data.activeProfileId = ""
            dirty = true
        }
        if (data.recoveryDesired && (CoreStatus.phase != "CONNECTED" || !CoreStatus.classicProfileActive)) {
            data.recoveryDesired = false
            dirty = true
        }
        if (dirty) saveData(data)
        applyNetodeProfileStatus()
        JSONObject()
            .put("active_profile_kind", CoreStatus.activeProfileKind)
            .put("active_profile_id", CoreStatus.activeProfileId)
            .put("active_profile_title", CoreStatus.activeProfileTitle)
    }

    internal fun applyNetodeProfileStatus(
        guest: Boolean? = null,
        authenticated: Boolean? = null,
        configured: Boolean? = null,
        subId: String? = null,
    ) {
        val session = if (guest == null || authenticated == null) runCatching { CoreSession.summary() }.getOrNull() else null
        val isGuest = guest ?: (session?.optBoolean("guest_active") == true)
        val isAuth = authenticated ?: (session?.optBoolean("authenticated") == true)
        val isConfigured = configured ?: runCatching { CoreRuntime.configured() }.getOrDefault(false)
        val resolvedSubId = subId ?: runCatching {
            CoreSession.subscriptionSummary(inventory = true)
                .optJSONObject("snapshot")
                ?.optString("selected_subscription_id")
                .orEmpty()
                .takeUnless { it == "null" }
                .orEmpty()
        }.getOrDefault("")
        when {
            isGuest -> {
                CoreStatus.activeProfileKind = "netode_link"
                CoreStatus.activeProfileId = resolvedSubId
                CoreStatus.activeProfileTitle = "Netode"
            }
            isConfigured || isAuth -> {
                CoreStatus.activeProfileKind = "account"
                CoreStatus.activeProfileId = resolvedSubId
                CoreStatus.activeProfileTitle = "Netode"
            }
            else -> {
                CoreStatus.activeProfileKind = "none"
                CoreStatus.activeProfileId = ""
                CoreStatus.activeProfileTitle = ""
            }
        }
        if (CoreStatus.phase != "CONNECTED") {
            CoreStatus.activeServerName = ""
            CoreStatus.activeServerCountry = ""
            CoreStatus.activeProtocol = ""
            CoreStatus.liveRttMs = -1L
        }
    }

    fun setPreferences(params: JSONObject): JSONObject = write {
        val data = readData()
        val profileId = params.getString("profile_id")
        val record = data.profiles.optJSONObject(profileId) ?: error("NO_CLASSIC_SUBSCRIPTION")
        val prefs = JSONObject()
            .put("mode", params.getString("mode"))
            .put("selected_index", params.getInt("selected_index"))
            .put("country", params.getString("country"))
            .put("favorites", params.getJSONArray("favorites"))
            .put("favorites_only", params.getBoolean("favorites_only"))
        record.put("preferences", prefs)
        record.getJSONObject("summary").put("preferences", prefs)
        if (data.activeProfileId == profileId && params.getInt("selected_index") >= 0) {
            data.activeServerIndex = params.getInt("selected_index")
        }
        saveData(data)
        prefs
    }

    fun takeLink(profileId: String): JSONObject {
        val data = readData()
        val record = data.profiles.optJSONObject(profileId) ?: error("NO_CLASSIC_SUBSCRIPTION")
        val source = record.optString("source", "")
        return JSONObject().put("source", source)
    }

    fun setRecoveryDesired(profileId: String, index: Int, desired: Boolean) {
        if (!::store.isInitialized) return
        val data = readData()
        if (profileId.isNotEmpty() && data.profiles.has(profileId)) {
            data.activeProfileId = profileId
            data.activeServerIndex = index.coerceAtLeast(0)
            data.recoveryDesired = desired
            saveData(data)
        }
    }

    fun clearRecoveryDesired() {
        if (!::store.isInitialized) return
        val data = readData()
        if (data.recoveryDesired) {
            data.recoveryDesired = false
            saveData(data)
        }
    }

    fun import(context: Context, source: String, allowHttp: Boolean, netodeFallback: Boolean = false): JSONObject = write {
        val data = readData()
        val clean = source.trim()
        val existing = data.profiles.keys().asSequence().firstOrNull { id ->
            val saved = data.profiles.getJSONObject(id)
            saved.getJSONObject("summary").optBoolean("remote") && saved.getString("source") == clean
        }
        check(existing != null || data.profiles.length() < MAX_PROFILES) { "CLASSIC_PROFILE_LIMIT" }
        val targetId = existing ?: UUID.randomUUID().toString()
        val result = load(context, data, targetId, clean, allowHttp, netodeFallback)
        if (data.activeProfileId.isEmpty() || !data.profiles.has(data.activeProfileId)) {
            data.activeProfileId = targetId
            data.activeServerIndex = 0
            saveData(data)
        }
        if (data.activeProfileId == targetId) {
            CoreStatus.activeProfileKind = "classic"
            CoreStatus.activeProfileId = targetId
            CoreStatus.activeProfileTitle = result.optString("title", "")
        }
        result
    }

    fun refresh(context: Context, id: String): JSONObject = write {
        refreshSaved(context, readData(), id)
    }

    fun rename(id: String, title: String): JSONObject = write {
        val data = readData()
        val saved = data.profiles.optJSONObject(id) ?: error("NO_CLASSIC_SUBSCRIPTION")
        saved.put("title_override", title)
        val summary = saved.getJSONObject("summary").put("title", title)
        saveData(data)
        if (CoreStatus.activeProfileKind == "classic" && CoreStatus.activeProfileId == id) {
            CoreStatus.activeProfileTitle = title
        }
        summary
    }

    fun remove(id: String) = write {
        val data = readData()
        check(data.profiles.remove(id) != null) { "NO_CLASSIC_SUBSCRIPTION" }
        val wasActive = data.activeProfileId == id
        if (wasActive) {
            data.activeProfileId = data.profiles.keys().asSequence().firstOrNull().orEmpty()
            data.activeServerIndex = 0
            data.recoveryDesired = false
        }
        saveData(data)
        if (CoreStatus.activeProfileKind == "classic" && (CoreStatus.activeProfileId == id || wasActive)) {
            val nextId = data.activeProfileId
            if (nextId.isNotEmpty() && data.profiles.has(nextId)) {
                CoreStatus.activeProfileId = nextId
                CoreStatus.activeProfileTitle = data.profiles.optJSONObject(nextId)
                    ?.optJSONObject("summary")?.optString("title", "").orEmpty()
                if (CoreStatus.phase != "CONNECTED") {
                    CoreStatus.activeServerName = ""
                    CoreStatus.activeServerCountry = ""
                    CoreStatus.activeProtocol = ""
                    CoreStatus.liveRttMs = -1L
                }
            } else {
                applyNetodeProfileStatus()
            }
        }
        JSONObject()
    }

    fun recognizedSource(id: String): String? {
        val saved = readData().profiles.optJSONObject(id) ?: return null
        val source = saved.getString("source")
        return source.takeIf {
            it.isNotEmpty() && runCatching { CoreRuntime.isNetodeSubscription(it) }.getOrDefault(false)
        }
    }

    private fun refreshSaved(context: Context, data: StoreData, id: String, stopped: () -> Boolean = { false }): JSONObject {
        val saved = data.profiles.optJSONObject(id) ?: error("NO_CLASSIC_SUBSCRIPTION")
        val info = saved.getJSONObject("summary")
        check(info.optBoolean("remote")) { "NO_CLASSIC_SUBSCRIPTION" }
        return try {
            load(context, data, id, saved.getString("source"), saved.getBoolean("allow_http"), saved.optBoolean("netode_fallback"), stopped)
        } catch (failure: Exception) {
            if (!stopped()) {
                info.put("update_failed", true).put("attempt_at", System.currentTimeMillis() / 1000L)
                saveData(data)
            }
            throw failure
        }
    }

    fun refreshDue(context: Context, stopped: () -> Boolean) {
        if (!busy.compareAndSet(false, true)) return
        try {
            val data = readData()
            val now = System.currentTimeMillis() / 1000L
            for (id in data.profiles.keys().asSequence().toList()) {
                if (stopped()) return
                val summary = data.profiles.getJSONObject(id).getJSONObject("summary")
                val interval = summary.optLong("interval_hours")
                if (summary.optBoolean("remote") && interval > 0 && now >= summary.optLong("attempt_at") + interval * 3600L)
                    runCatching { refreshSaved(context, data, id, stopped) }
            }
        } finally { busy.set(false) }
    }

    private fun schedule(context: Context) {
        val scheduler = context.getSystemService(JobScheduler::class.java)
        if (scheduler.getPendingJob(REFRESH_JOB) == null)
            scheduler.schedule(JobInfo.Builder(REFRESH_JOB, ComponentName(context, CoreMaintenanceService::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPersisted(true).setPeriodic(3600000L).build())
    }

    private fun decodeProfileTitle(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        val candidate = if (trimmed.startsWith("base64:", ignoreCase = true)) {
            val encoded = trimmed.substring(7).trim()
            if (encoded.isEmpty() || encoded.length > 512) return ""
            val bytes = runCatching { Base64.decode(encoded, Base64.DEFAULT) }
                .recoverCatching { Base64.decode(encoded, Base64.URL_SAFE) }
                .getOrNull() ?: return ""
            String(bytes, Charsets.UTF_8).trim()
        } else trimmed
        if (candidate.length !in 1..80) return ""
        if (candidate.any { it.isISOControl() || Character.getType(it) == Character.FORMAT.toInt() }) return ""
        return candidate
    }

    private fun write(block: () -> JSONObject): JSONObject {
        check(busy.compareAndSet(false, true)) { "CLASSIC_IMPORT_BUSY" }
        try { return block() }
        finally { busy.set(false) }
    }

    private fun load(context: Context, data: StoreData, id: String, source: String, allowHttp: Boolean,
        netodeFallback: Boolean, stopped: () -> Boolean = { false }): JSONObject {
        check(source.isNotEmpty()) { "INVALID_REQUEST" }
        val remote = source.startsWith("https://", true) || source.startsWith("http://", true)
        if (remote && !netodeFallback && runCatching { CoreRuntime.isNetodeSubscription(source) }.getOrDefault(false)) {
            error("NETODE_GUEST_LINK")
        }
        val headers: JSONObject
        val payload: ByteArray
        if (remote) {
            val viaTunnel = CoreStatus.phase == "CONNECTED"
            val downloaded = Netapi.downloadClassicSubscriptionRouted(source, allowHttp, viaTunnel, FetchNetwork(context))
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
            val existingRecord = data.profiles.optJSONObject(id)
            val titleOverride = existingRecord?.optString("title_override").orEmpty()
            val title = titleOverride.ifEmpty { decodeProfileTitle(headers.optString("title")) }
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
            val prefs = existingRecord?.optJSONObject("preferences") ?: defaultPreferences()
            summary.put("preferences", prefs)
            enrichFlatSummaryFields(summary)
            check(!stopped()) { "SESSION_CANCELLED" }
            val record = JSONObject().put("source", if (remote) source else "").put("allow_http", allowHttp)
                .put("netode_fallback", netodeFallback).put("title_override", titleOverride).put("body", body)
                .put("preferences", prefs).put("summary", summary)
            data.profiles.put(id, record)
            saveData(data)
            if (intervalHours != null && remote) schedule(context)
            return summary
        } finally { payload.fill(0) }
    }

    private fun atRevision(data: StoreData, revision: String): Pair<String, JSONObject>? {
        for (id in data.profiles.keys().asSequence()) {
            val record = data.profiles.getJSONObject(id)
            if (record.getJSONObject("summary").optString("revision") == revision) {
                return id to record
            }
        }
        return null
    }

    private fun extractTarget(profileId: String, record: JSONObject, index: Int): ClassicRecoveryTarget? {
        val summary = record.optJSONObject("summary") ?: return null
        val names = summary.optJSONArray("names")
        val servers = summary.optJSONArray("servers")
        val count = minOf(names?.length() ?: servers?.length() ?: 0, MAX_SERVERS)
        if (count <= 0 || index !in 0 until count) return null
        val serverObj = servers?.optJSONObject(index)
        val serverName = serverObj?.optString("name")?.takeIf { it.isNotEmpty() }
            ?: names?.optString(index).orEmpty()
        val serverCountry = serverObj?.optString("flag_cc")?.takeIf { it.isNotEmpty() }
            ?: serverObj?.optString("country").orEmpty()
        val protocol = serverObj?.optString("protocol").orEmpty()
        val title = summary.optString("title", "").ifEmpty { serverName }
        return ClassicRecoveryTarget(
            profileId = profileId,
            revision = summary.getString("revision"),
            index = index,
            title = title,
            serverName = serverName,
            serverCountry = serverCountry,
            protocol = protocol,
        )
    }

    fun targetFor(revision: String, index: Int): ClassicRecoveryTarget? {
        val data = readData()
        val (id, record) = atRevision(data, revision) ?: return null
        return extractTarget(id, record, index)
    }

    fun recoveryTarget(allowFallback: Boolean): ClassicRecoveryTarget? {
        val data = readData()
        val chosenId = when {
            data.activeProfileId.isNotEmpty() && data.profiles.has(data.activeProfileId) -> data.activeProfileId
            allowFallback -> data.profiles.keys().asSequence().firstOrNull()
            else -> null
        } ?: return null
        val record = data.profiles.optJSONObject(chosenId) ?: return null
        val summary = record.optJSONObject("summary") ?: return null
        val count = minOf(summary.optJSONArray("names")?.length() ?: summary.optJSONArray("servers")?.length() ?: 0, MAX_SERVERS)
        if (count <= 0) return null
        val idx = when {
            data.activeServerIndex in 0 until count -> data.activeServerIndex
            allowFallback -> 0
            else -> return null
        }
        return extractTarget(chosenId, record, idx)
    }

    fun available(revision: String, index: Int): Boolean {
        val data = readData()
        val (_, record) = atRevision(data, revision) ?: return false
        val summary = record.getJSONObject("summary")
        val count = minOf(summary.optJSONArray("names")?.length() ?: summary.optJSONArray("servers")?.length() ?: 0, MAX_SERVERS)
        return index in 0 until count
    }

    private fun <T> withBody(revision: String, action: (ByteArray) -> T): T {
        val data = readData()
        val (_, saved) = atRevision(data, revision) ?: error("CLASSIC_SUBSCRIPTION_CHANGED")
        val raw = Base64.decode(saved.getString("body"), Base64.NO_WRAP)
        try { return action(raw) }
        finally { raw.fill(0) }
    }

    fun config(revision: String, index: Int): String {
        check(index in 0 until MAX_SERVERS) { "CLASSIC_SUBSCRIPTION_CHANGED" }
        return withBody(revision) { Netapi.composeClassicSubscription(it, index.toLong()) }
    }

    fun configForProfile(profileId: String, index: Int): Pair<String, ClassicRecoveryTarget> {
        check(index in 0 until MAX_SERVERS) { "CLASSIC_SUBSCRIPTION_CHANGED" }
        val data = readData()
        val record = data.profiles.optJSONObject(profileId) ?: error("NO_CLASSIC_SUBSCRIPTION")
        val target = extractTarget(profileId, record, index) ?: error("CLASSIC_SUBSCRIPTION_CHANGED")
        val raw = Base64.decode(record.getString("body"), Base64.NO_WRAP)
        val composed = try {
            Netapi.composeClassicSubscription(raw, index.toLong())
        } finally {
            raw.fill(0)
        }
        return composed to target
    }

    fun composeNeutralConfig(
        profileId: String?,
        revision: String?,
        index: Int,
        mtu: Int,
        allowLan: Boolean,
        strictMode: Boolean,
        customRulesJson: ByteArray,
        ruDirect: Boolean,
        lanProxyEnabled: Boolean = false,
        lanProxyPort: Int = CoreNetworkSettings.DEFAULT_LAN_PROXY_PORT,
    ): Pair<ByteArray, ClassicRecoveryTarget> {
        check(index in 0 until MAX_SERVERS) { "CLASSIC_SUBSCRIPTION_CHANGED" }
        val data = readData()
        val (resolvedId, record) = when {
            !profileId.isNullOrEmpty() && data.profiles.has(profileId) -> profileId to data.profiles.getJSONObject(profileId)
            !revision.isNullOrEmpty() -> atRevision(data, revision) ?: error("CLASSIC_SUBSCRIPTION_CHANGED")
            else -> error("NO_CLASSIC_SUBSCRIPTION")
        }
        val target = extractTarget(resolvedId, record, index) ?: error("CLASSIC_SUBSCRIPTION_CHANGED")
        val raw = Base64.decode(record.getString("body"), Base64.NO_WRAP)
        val neutral = try {
            Netapi.composeClassicNeutralConfigV2(raw, index, mtu, allowLan, strictMode, customRulesJson, ruDirect, lanProxyEnabled, lanProxyPort)
        } finally {
            raw.fill(0)
        }
        return neutral to target
    }

    fun newProbe(revision: String, index: Int, platform: xyz.netode.netapi.FetchPlatform) =
        withBody(revision) { Netapi.newClassicProbeSession(it, index.toLong(), platform) }

    fun newBatchProbe(
        profileId: String,
        revision: String,
        indices: List<Int>,
        networkSig: String,
        platform: xyz.netode.netapi.FetchPlatform,
    ): xyz.netode.netapi.ClassicBatchProbeSession {
        val data = readData()
        val record = data.profiles.optJSONObject(profileId) ?: error("NO_CLASSIC_SUBSCRIPTION")
        check(record.getJSONObject("summary").optString("revision") == revision) { "CLASSIC_SUBSCRIPTION_CHANGED" }
        val raw = Base64.decode(record.getString("body"), Base64.NO_WRAP)
        val indicesRaw = JSONArray(indices).toString().toByteArray(Charsets.UTF_8)
        return try {
            Netapi.newClassicBatchProbeSession(raw, indicesRaw, networkSig, platform)
        } finally {
            raw.fill(0)
        }
    }

    fun recordBatchResults(profileId: String, revision: String, results: JSONArray) {
        if (!::store.isInitialized) return
        val data = readData()
        val record = data.profiles.optJSONObject(profileId) ?: return
        val summary = record.optJSONObject("summary") ?: return
        if (summary.optString("revision") != revision) return
        val servers = summary.optJSONArray("servers") ?: return
        val nowSec = System.currentTimeMillis() / 1000L
        val byIndex = HashMap<Int, JSONObject>(results.length())
        for (i in 0 until results.length()) {
            val item = results.optJSONObject(i) ?: continue
            byIndex[item.optInt("index", -1)] = item
        }
        for (i in 0 until servers.length()) {
            val srv = servers.optJSONObject(i) ?: continue
            val item = byIndex[srv.optInt("index", i)] ?: continue
            srv.put("quality", item.optString("quality", "none"))
            if (item.isNull("rtt_ms")) srv.put("last_rtt_ms", JSONObject.NULL)
            else srv.put("last_rtt_ms", item.optInt("rtt_ms"))
            srv.put("last_checked_at", nowSec)
        }
        saveData(data)
    }
}
