package xyz.netode.core

import android.content.Context
import android.os.SystemClock
import android.util.Base64
import org.json.JSONObject
import xyz.netode.netapi.FetchSession
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.RejectedExecutionException

/** Bounded jobs, one UID, read-only wire operations. Caller retains its service binding. */
internal object CoreFetch {
    private class Job(val session: FetchSession, val operation: String) {
        var state = "RUNNING"
        var finishedAt = 0L
        var result = JSONObject()
    }
    private val jobs = LinkedHashMap<String, Job>()
    private val cooldown = HashMap<String, Long>()
    private val workers = ThreadPoolExecutor(2, 2, 0L, TimeUnit.MILLISECONDS,
        ArrayBlockingQueue<Runnable>(2), ThreadPoolExecutor.AbortPolicy())
    private fun prune() {
        val now = SystemClock.elapsedRealtime()
        jobs.entries.removeAll { it.value.finishedAt > 0 && now - it.value.finishedAt > 300_000L }
        while (jobs.size >= 16) {
            val oldest = jobs.entries.firstOrNull { it.value.finishedAt > 0 } ?: break
            jobs.remove(oldest.key)
        }
    }
    fun start(context: Context, request: JSONObject): JSONObject = synchronized(jobs) {
        check(CoreRuntime.configured()) { "TRUST_UNCONFIGURED" }
        val id = request.getString("id")
        prune()
        check(!jobs.containsKey(id)) { "FETCH_JOB_EXISTS" }
        check(jobs.values.count { it.state == "RUNNING" || it.state == "COMMITTING" } < 2) { "FETCH_BUSY" }
        val operation = request.getJSONObject("params").getString("operation")
        check((cooldown[operation] ?: 0L) <= SystemClock.elapsedRealtime()) { "RATE_LIMITED" }
        check(BuildConfig.DEBUG || operation != "lab_trace") { "FETCH_POLICY_REJECTED" }
        val job = Job(CoreRuntime.newFetch(request.toString().toByteArray(), FetchNetwork(context.applicationContext)), operation)
        jobs[id] = job
        try { workers.execute { run(job) } }
        catch (_: RejectedExecutionException) { jobs.remove(id); job.session.cancel(); error("FETCH_BUSY") }
        JSONObject().put("job_id", id).put("state", job.state)
    }
    fun status(id: String): JSONObject = synchronized(jobs) {
        val job = jobs[id] ?: error("FETCH_JOB_MISSING")
        JSONObject().put("job_id", id).put("state", job.state).put("result", JSONObject(job.result.toString()))
    }
    fun cancel(id: String): String = synchronized(jobs) {
        val job = jobs[id] ?: error("FETCH_JOB_MISSING")
        if (job.state == "COMMITTING") return@synchronized "FETCH_COMMIT_IN_PROGRESS"
        if (job.state != "RUNNING") return@synchronized "FETCH_ALREADY_FINISHED"
        job.state = "CANCELLED"; job.finishedAt = SystemClock.elapsedRealtime()
        job.result = JSONObject().put("code", "FETCH_CANCELLED")
        job.session.cancel()
        "ACCEPTED"
    }
    fun cancelAll() = synchronized(jobs) {
        for (job in jobs.values) if (job.state == "RUNNING") {
            job.state = "CANCELLED"; job.finishedAt = SystemClock.elapsedRealtime()
            job.result = JSONObject().put("code", "FETCH_CANCELLED")
            job.session.cancel()
        }
    }
    private fun run(job: Job) {
        var body: ByteArray? = null
        try {
            val raw = job.session.run()
            val result = try { JSONObject(String(raw, Charsets.UTF_8)) } finally { raw.fill(0) }
            if (result.has("body")) body = Base64.decode(result.getString("body"), Base64.NO_WRAP)
            result.remove("body")
            if (result.getString("code") == "OK" && job.operation == "profile") {
                val commit = synchronized(jobs) {
                    if (job.state != "RUNNING") false else { job.state = "COMMITTING"; true }
                }
                if (!commit) return
                val response = CoreRuntime.transaction(JSONObject().put("v", 2).put("id", "fetch-install")
                    .put("op", "install_profile").put("params", JSONObject()
                        .put("envelope", JSONObject(String(body!!, Charsets.UTF_8)))).toString().toByteArray())
                result.put("profile_result", response.getJSONObject("response").getString("code"))
            }
            synchronized(jobs) {
                if (job.state == "RUNNING" || job.state == "COMMITTING") {
                    if (result.getString("code") == "RATE_LIMITED") cooldown[job.operation] =
                        SystemClock.elapsedRealtime() + result.optInt("retry_after_seconds", 60).coerceIn(0, 86400) * 1000L
                    job.result = result
                    job.state = if (result.getString("code") == "OK") "COMPLETED" else "FAILED"
                    job.finishedAt = SystemClock.elapsedRealtime()
                }
            }
        } catch (failure: Exception) {
            synchronized(jobs) {
                if (job.state == "RUNNING" || job.state == "COMMITTING") {
                    job.state = "FAILED"; job.finishedAt = SystemClock.elapsedRealtime()
                    job.result = JSONObject().put("code", CoreRuntime.failureCode(failure))
                }
            }
        } finally { body?.fill(0); job.session.cancel() }
    }
}
