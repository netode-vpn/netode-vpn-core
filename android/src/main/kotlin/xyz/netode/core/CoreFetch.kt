package xyz.netode.core

import android.content.Context
import android.os.SystemClock
import android.util.Base64
import org.json.JSONObject
import xyz.netode.netapi.FetchSession
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.RejectedExecutionException

/** Bounded jobs, one UID, typed wire operations. Caller retains its service binding. */
internal object CoreFetch {
    private val updateOperations = setOf("app_update_manifest", "app_update_apk")
    private val publicOperations = setOf("api_health", "registration_caps", "diagnostic_report", "anonymous_support", "app_update_policy", "reachability_telemetry") + updateOperations
    private class Job(var session: FetchSession?, val operation: String, val updateSha256: String? = null) {
        var metadata: xyz.netode.netapi.MetadataSession?=null
        var state = "RUNNING"
        var finishedAt = 0L
        var result = JSONObject()
        @Volatile var downloadFile: File? = null
        @Volatile var committedBytes = 0L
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
        val params = request.getJSONObject("params")
        val operation = params.getString("operation")
        if (operation in updateOperations) check(DirectAppUpdate.enabled(context)) { "UPDATE_DISABLED" }
        if (operation == "app_update_apk") {
            check(jobs.values.none { it.operation == operation && it.finishedAt == 0L }) { "FETCH_BUSY" }
            val expected = DirectAppUpdate.target(context)
            val requested = params.getJSONObject("target")
            check(expected.keys().asSequence().all { expected.get(it).toString() == requested.opt(it)?.toString() }) {
                "UPDATE_INCOMPATIBLE"
            }
        }
        val publicRequest = operation in publicOperations
        val remainingCooldownMs = (cooldown[operation] ?: 0L) - SystemClock.elapsedRealtime()
        if (remainingCooldownMs > 0L) {
            if (operation == "app_update_manifest") {
                val retrySec = ((remainingCooldownMs + 999L) / 1000L).coerceAtLeast(1L).toInt()
                val job = Job(null, operation).apply {
                    state = "FAILED"
                    finishedAt = SystemClock.elapsedRealtime()
                    result = JSONObject().put("code", "RATE_LIMITED").put("retry_after_seconds", retrySec)
                }
                jobs[id] = job
                return JSONObject().put("job_id", id).put("state", job.state)
            }
            error("RATE_LIMITED")
        }
        check(BuildConfig.DEBUG || operation != "lab_trace") { "FETCH_POLICY_REJECTED" }
        val typed=if(publicRequest)request.toString().toByteArray() else null
        val updateSha256 = if (operation == "app_update_apk") params.optString("sha256", "").lowercase().takeIf { it.length == 64 } else null
        val job = Job(if(publicRequest)null else CoreRuntime.newFetch(request.toString().toByteArray(), FetchNetwork(context.applicationContext)), operation, updateSha256)
        jobs[id] = job
        if(operation in setOf("api_health", "registration_caps", "app_update_manifest", "app_update_policy"))cooldown[operation]=SystemClock.elapsedRealtime()+5000L
        if(publicRequest)android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
            synchronized(jobs) {
                if(job.state=="RUNNING") {
                    job.state="FAILED";job.finishedAt=SystemClock.elapsedRealtime()
                    job.result=JSONObject().put("code","FETCH_DEADLINE")
                    job.session?.cancel();job.metadata?.cancel()
                }
            }
        }, if (operation == "app_update_apk") 500_000L else 20_000L)
        try { workers.execute { run(context.applicationContext,job,typed) } }
        catch (_: RejectedExecutionException) { jobs.remove(id); job.session?.cancel();typed?.fill(0); error("FETCH_BUSY") }
        JSONObject().put("job_id", id).put("state", job.state)
    }
    fun status(id: String): JSONObject = synchronized(jobs) {
        val job = jobs[id] ?: error("FETCH_JOB_MISSING")
        val reply = JSONObject().put("job_id", id).put("state", job.state).put("result", JSONObject(job.result.toString()))
        if (job.operation == "app_update_apk") {
            val downloaded = if (job.committedBytes > 0L) job.committedBytes
            else job.downloadFile?.takeIf { it.isFile }?.length() ?: 0L
            reply.put("downloaded_bytes", downloaded)
        }
        reply
    }
    fun cancel(id: String): String = synchronized(jobs) {
        val job = jobs[id] ?: error("FETCH_JOB_MISSING")
        if (job.state == "COMMITTING") return@synchronized "FETCH_COMMIT_IN_PROGRESS"
        if (job.state != "RUNNING") return@synchronized "FETCH_ALREADY_FINISHED"
        job.state = "CANCELLED"; job.finishedAt = SystemClock.elapsedRealtime()
        job.result = JSONObject().put("code", "FETCH_CANCELLED")
        job.session?.cancel();job.metadata?.cancel()
        "ACCEPTED"
    }
    fun cancelAll() = synchronized(jobs) {
        // A metadata download has no old API request plan to invalidate. Its
        // signed commit is revalidated; the subsequent health request uses the new plan.
        for (job in jobs.values) if (job.state == "RUNNING" && job.session!=null) {
            job.state = "CANCELLED"; job.finishedAt = SystemClock.elapsedRealtime()
            job.result = JSONObject().put("code", "FETCH_CANCELLED")
            job.session?.cancel()
        }
    }
    private fun run(context: Context,job: Job,typed: ByteArray?) {
        var body: ByteArray? = null
        var partial: File? = null
        try {
            if(job.operation in publicOperations) {
                if(synchronized(jobs) {job.state!="RUNNING"})return
                val metadata=CoreRuntime.metadataStatus()
                if(metadata.getLong("expires_at")<=CoreRuntime.currentTime()+60) {
                    try {CoreMetadata.reset()} catch (_: IllegalStateException) {error("FETCH_BUSY")}
                    val stopped={synchronized(jobs) {job.state!="RUNNING"}}
                    val code=CoreMetadata.refreshOwned(context,stopped,commit={request ->
                        CoreSession.commitPublicMetadata(stopped) {CoreRuntime.transaction(request,stopped)}
                    }) {session ->
                        synchronized(jobs) {
                            job.metadata=session
                            if(job.state!="RUNNING")session?.cancel()
                        }
                    }
                    if(code !in setOf("OK","UNCHANGED")) {
                        synchronized(jobs) {if(job.state=="RUNNING") {job.state="FAILED";job.finishedAt=SystemClock.elapsedRealtime();job.result=JSONObject().put("code",code)}}
                        return
                    }
                }
                if(synchronized(jobs) {job.state!="RUNNING"})return
                val session=CoreRuntime.newFetch(typed!!,FetchNetwork(context))
                synchronized(jobs) {
                    if(job.state!="RUNNING") {session.cancel();return}
                    job.session=session
                }
            }
            val session = checkNotNull(job.session)
            val result = if (job.operation == "app_update_apk") {
                val destination = DirectAppUpdate.pending(context, job.updateSha256)
                val directory = checkNotNull(destination.parentFile)
                check(directory.isDirectory || directory.mkdirs()) { "UPDATE_STORAGE_FAILED" }
                val file = File.createTempFile("download-", ".part", directory)
                partial = file
                job.downloadFile = file
                val code = session.runAPK(file.absolutePath)
                if (code == "OK") synchronized(jobs) {
                    if (job.state != "RUNNING") return
                    job.state = "COMMITTING"
                    Files.move(file.toPath(), destination.toPath(), StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING)
                    DirectAppUpdate.clearPendingPackage(context, keepSha256 = job.updateSha256)
                    job.committedBytes = destination.length()
                    job.downloadFile = null
                    partial = null
                }
                JSONObject().put("code", code)
            } else {
                val raw = session.run()
                try { JSONObject(String(raw, Charsets.UTF_8)) } finally { raw.fill(0) }
            }
            if (result.has("body")) body = Base64.decode(result.getString("body"), Base64.NO_WRAP)
            result.remove("body")
            if(result.getString("code")=="OK"&&job.operation=="registration_caps")
                result.put("registration_enabled",JSONObject(String(body!!,Charsets.UTF_8)).getBoolean("registration_enabled"))
            if (result.getString("code") == "OK" && job.operation in setOf("profile", "app_update_manifest", "app_update_policy")) {
                val commit = synchronized(jobs) {
                    if (job.state != "RUNNING") false else { job.state = "COMMITTING"; true }
                }
                if (!commit) return
                val (install, resultKey) = when (job.operation) {
                    "profile" -> "install_profile" to "profile_result"
                    "app_update_manifest" -> "install_update_manifest" to "update_manifest_result"
                    else -> "install_update_policy" to "update_policy_result"
                }
                val response = CoreRuntime.transaction(JSONObject().put("v", 2).put("id", "fetch-install")
                    .put("op", install).put("params", JSONObject()
                        .put("envelope", JSONObject(String(body!!, Charsets.UTF_8)))).toString().toByteArray())
                result.put(resultKey, response.getJSONObject("response").getString("code"))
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
        } finally { job.downloadFile = null;partial?.delete();body?.fill(0);typed?.fill(0);job.session?.cancel();job.metadata?.cancel() }
    }
}
