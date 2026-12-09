package xyz.netode.core

import android.content.Context
import org.json.JSONObject
import xyz.netode.netapi.ClassicProbeSession
import xyz.netode.netapi.FetchPlatform
import java.util.concurrent.Executors

/** One in-memory check of the selected revision. Credentials stay in the VPN process. */
internal object CoreClassicProbe {
    private class Job(val id: String) {
        var session: ClassicProbeSession? = null
        var running = true
        var code = ""
    }

    private val lock = Any()
    private val worker = Executors.newSingleThreadExecutor()
    private var current: Job? = null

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

    fun cancelAll() = synchronized(lock) { current?.let { cancel(it.id) }; Unit }
}
