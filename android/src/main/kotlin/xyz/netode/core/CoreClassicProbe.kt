package xyz.netode.core

import android.content.Context
import android.provider.Settings
import org.json.JSONArray
import org.json.JSONObject
import xyz.netode.netapi.ClassicBatchProbeSession
import xyz.netode.netapi.ClassicProbeSession
import xyz.netode.netapi.FetchPlatform
import xyz.netode.netapi.Netapi
import java.security.MessageDigest
import java.util.concurrent.Executors

/** Single-server and sequential batch (<=10) URL-test probes for classic profiles. */
internal object CoreClassicProbe {
    private class Job(val id: String) {
        var session: ClassicProbeSession? = null
        var running = true
        var code = ""
    }

    private class BatchJob(
        val id: String,
        val profileId: String,
        val revision: String,
        val totalCount: Int,
    ) {
        var session: ClassicBatchProbeSession? = null
        var state: String = "running" // "running" | "done" | "cancelled" | "failed"
        var checkedCount: Int = 0
        var retryAfterSec: Int = 0
        var results: JSONArray = JSONArray()
    }

    private val lock = Any()
    private val worker = Executors.newSingleThreadExecutor()
    private var current: Job? = null
    private var currentBatch: BatchJob? = null

    fun start(context: Context, request: JSONObject): JSONObject {
        val params = request.getJSONObject("params")
        val revision = params.getString("revision")
        val index = params.getInt("index")
        val job = Job(request.getString("id"))
        synchronized(lock) {
            check(current?.running != true) { "SERVER_CHECK_BUSY" }
            current = job
        }
        worker.execute { run(context.applicationContext, job, revision, index) }
        return JSONObject().put("job_id", job.id)
    }

    private fun run(context: Context, job: Job, revision: String, index: Int) {
        var session: ClassicProbeSession? = null
        try {
            if (synchronized(lock) { job.code == "PROBE_CANCELLED" }) return
            val network = FetchNetwork(context)
            val selected = runCatching { network.selectedNetwork() }.getOrElse { error("FETCH_NETWORK_UNAVAILABLE") }
            val platform = object : FetchPlatform by network {
                override fun protectNode(fd: Int) {
                    check(network.selectedNetwork() == selected) { "SERVER_NETWORK_CHANGED" }
                    network.protectNode(fd)
                }
            }
            check(CoreClassicImport.available(revision, index)) { "CLASSIC_SUBSCRIPTION_CHANGED" }
            session = CoreClassicImport.newProbe(revision, index, platform)
            synchronized(lock) {
                if (job.code == "PROBE_CANCELLED") return
                job.session = session
            }
            val code = session.run()
            check(runCatching { network.selectedNetwork() }.getOrNull() == selected) { "SERVER_NETWORK_CHANGED" }
            check(CoreClassicImport.available(revision, index)) { "CLASSIC_SUBSCRIPTION_CHANGED" }
            synchronized(lock) { if (job.code.isEmpty()) job.code = code }
        } catch (failure: Exception) {
            synchronized(lock) { if (job.code.isEmpty()) job.code = CoreRuntime.failureCode(failure) }
        } finally {
            session?.cancel()
            synchronized(lock) {
                job.session = null
                job.running = false
            }
        }
    }

    fun status(id: String): JSONObject = synchronized(lock) {
        val job = current?.takeIf { it.id == id } ?: error("FETCH_JOB_MISSING")
        JSONObject().put("job_id", id).put("state", if (job.running) "RUNNING" else "COMPLETED")
            .put("result", JSONObject().put("code", job.code))
    }

    fun cancel(id: String): String = synchronized(lock) {
        val job = current?.takeIf { it.id == id } ?: error("FETCH_JOB_MISSING")
        if (!job.running || job.code.isNotEmpty()) return@synchronized "FETCH_ALREADY_FINISHED"
        job.code = "PROBE_CANCELLED"
        job.session?.cancel()
        "ACCEPTED"
    }

    private fun networkSignature(context: Context, networkHandle: Long): String {
        val boot = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)
        return MessageDigest.getInstance("SHA-256")
            .digest("$boot:$networkHandle".toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    }

    /** Returns Pair(code, data): either ("ACCEPTED", {"job_id": ...}) or ("RATE_LIMITED", {"retry_after_sec": ...}). */
    fun startBatch(context: Context, request: JSONObject): Pair<String, JSONObject> {
        val params = request.getJSONObject("params")
        val profileId = params.getString("profile_id")
        val revision = params.getString("revision")
        val rawIndices = params.getJSONArray("indices")
        val indices = List(rawIndices.length()) { rawIndices.getInt(it) }
        require(indices.size in 1..10 && indices.distinct().size == indices.size) { "INVALID_REQUEST" }
        val network = FetchNetwork(context.applicationContext)
        val selected = runCatching { network.selectedNetwork() }.getOrElse { error("FETCH_NETWORK_UNAVAILABLE") }
        val netSig = networkSignature(context.applicationContext, selected.networkHandle)
        val cooldown = Netapi.classicBatchCooldownSeconds(netSig)
        if (cooldown > 0) {
            return "RATE_LIMITED" to JSONObject().put("retry_after_sec", cooldown)
        }
        val job = BatchJob(request.getString("id"), profileId, revision, indices.size)
        synchronized(lock) {
            check(currentBatch?.state != "running") { "SERVER_CHECK_BUSY" }
            currentBatch = job
        }
        worker.execute { runBatch(context.applicationContext, job, indices, netSig) }
        return "ACCEPTED" to JSONObject().put("job_id", job.id)
    }

    private fun runBatch(context: Context, job: BatchJob, indices: List<Int>, netSig: String) {
        var session: ClassicBatchProbeSession? = null
        try {
            if (synchronized(lock) { job.state == "cancelled" }) return
            val network = FetchNetwork(context)
            val selected = runCatching { network.selectedNetwork() }.getOrElse { error("FETCH_NETWORK_UNAVAILABLE") }
            val platform = object : FetchPlatform by network {
                override fun protectNode(fd: Int) {
                    check(network.selectedNetwork() == selected) { "SERVER_NETWORK_CHANGED" }
                    network.protectNode(fd)
                }
            }
            session = CoreClassicImport.newBatchProbe(job.profileId, job.revision, indices, netSig, platform)
            synchronized(lock) {
                if (job.state == "cancelled") return
                job.session = session
            }
            val raw = session.run()
            val parsed = try { JSONObject(String(raw, Charsets.UTF_8)) } finally { raw.fill(0) }
            val results = parsed.optJSONArray("results") ?: JSONArray()
            if (results.length() > 0) {
                runCatching { CoreClassicImport.recordBatchResults(job.profileId, job.revision, results) }
            }
            synchronized(lock) {
                if (job.state == "running") {
                    job.state = parsed.optString("state", "done")
                    job.checkedCount = parsed.optInt("checked_count", results.length())
                    job.retryAfterSec = parsed.optInt("retry_after_sec", 0)
                    job.results = results
                }
            }
        } catch (failure: Exception) {
            synchronized(lock) {
                if (job.state == "running") {
                    job.state = "failed"
                    if (failure.message == "RATE_LIMITED") {
                        job.retryAfterSec = Netapi.classicBatchCooldownSeconds(netSig).coerceAtLeast(1)
                    }
                }
            }
        } finally {
            session?.cancel()
            synchronized(lock) {
                job.session = null
                if (job.state == "running") job.state = "done"
            }
        }
    }

    fun batchStatus(id: String): JSONObject = synchronized(lock) {
        val job = currentBatch?.takeIf { it.id == id } ?: error("FETCH_JOB_MISSING")
        val liveChecked = if (job.state == "running") {
            runCatching { job.session?.checkedCount() }.getOrNull() ?: job.checkedCount
        } else {
            job.checkedCount
        }
        JSONObject()
            .put("job_id", id)
            .put("state", job.state)
            .put("checked_count", liveChecked)
            .put("total_count", job.totalCount)
            .put("retry_after_sec", job.retryAfterSec)
            .put("results", JSONArray(job.results.toString()))
    }

    fun cancelBatch(id: String): String = synchronized(lock) {
        val job = currentBatch?.takeIf { it.id == id } ?: error("FETCH_JOB_MISSING")
        if (job.state != "running") return@synchronized "FETCH_ALREADY_FINISHED"
        job.state = "cancelled"
        job.session?.cancel()
        "ACCEPTED"
    }

    fun cancelAll() = synchronized(lock) {
        current?.let { cancel(it.id) }
        currentBatch?.let { cancelBatch(it.id) }
        Unit
    }
}
