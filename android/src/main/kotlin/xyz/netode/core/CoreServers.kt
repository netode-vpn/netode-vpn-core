package xyz.netode.core

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import android.provider.Settings
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import xyz.netode.netapi.ProbePlatform
import xyz.netode.netapi.ProbeSession
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.Executors

/** One bounded, cancellable user-requested probe; never schedules background scans. */
internal object CoreServers {
    private class Job(val id: String,val network: String,val profile: JSONObject,val connect: Boolean,
        val temporaryAuto: Boolean,val manual: Boolean = false) {
        var state="RUNNING"
        var code="CHECKING"
        var chosen: String?=null
        var fallback=false
        var probe: ProbeSession?=null
        var checkResults = emptyList<String>()
    }
    private const val MANUAL_COOLDOWN_SEC = 20L
    private val monitor=Any()
    private val worker=Executors.newSingleThreadExecutor()
    private var current: Job?=null
    private var historyStore: CoreSecureStore?=null
    @Volatile private var history=JSONObject()
    private val manualCheckedAt = HashMap<String, Long>()
    private var loading=false
    @Volatile internal var debugAttemptDetails: String = "[]"
    fun initialize(context: Context)=synchronized(monitor) {
        if (loading) return@synchronized
        loading=true
        historyStore=CoreSecureStore(context,context.noBackupFilesDir.resolve("core/server-history.bin"),
            "netode-server-history-v1","server-history",tag={ByteArray(32)})
        worker.execute {runCatching {
            val raw=runBlocking {historyStore!!.read()}
            try {if(raw.isNotEmpty()) history=JSONObject(String(raw,Charsets.UTF_8))} finally {raw.fill(0)}
        }}
    }
    private fun network(context: Context): String {
        // History and cooldown must describe the same network the probe binds to.
        val selected=runCatching {FetchNetwork(context).selectedNetwork()}
            .getOrElse {error("FETCH_NETWORK_UNAVAILABLE")}
        val boot=Settings.Global.getInt(context.contentResolver,Settings.Global.BOOT_COUNT,-1)
        check(boot>=0)
        return MessageDigest.getInstance("SHA-256").digest("$boot:${selected.networkHandle}".toByteArray()).joinToString("") {"%02x".format(it)}
    }
    fun summary(context: Context): JSONObject {
        val token=runCatching {network(context)}.getOrNull()
        val scope=runCatching {CoreRuntime.profileStatus().getJSONObject("selection").getString("scope_key")}.getOrNull()
        return synchronized(monitor) {
            val job=current
            val rows=JSONArray()
            val all=history.optJSONArray("records")?:JSONArray()
            for(i in 0 until all.length()) {val row=all.getJSONObject(i);if(row.optString("network")==token&&row.optString("scope")==scope) {
                rows.put(JSONObject().put("endpoint_id",row.getString("endpoint_id")).put("code",row.getString("code"))
                    .put("milliseconds",row.optLong("milliseconds")).put("checked_at",row.getLong("checked_at")))
            }}
            val matchingJob = job?.takeIf { it.network == token && it.profile.getJSONObject("selection").getString("scope_key") == scope }
            val manualRetryAfter = if (token != null && scope != null) {
                val now = runCatching { CoreRuntime.currentTime() }.getOrElse { System.currentTimeMillis() / 1000L }
                val last = manualCheckedAt["$scope|$token"] ?: 0L
                val elapsed = now - last
                if (elapsed in 0 until MANUAL_COOLDOWN_SEC) (MANUAL_COOLDOWN_SEC - elapsed).toInt() else 0
            } else 0
            JSONObject().put("busy",job?.state in setOf("RUNNING","COMMITTING"))
                .put("job_id",job?.id?:JSONObject.NULL).put("code",matchingJob?.code?:"NOT_CHECKED")
                .put("check_results", JSONArray(matchingJob?.checkResults.orEmpty()))
                .put("manual_retry_after_sec", manualRetryAfter)
                .put("chosen_endpoint",job?.chosen?:JSONObject.NULL).put("fallback",job?.fallback==true&&job.profile.getJSONObject("selection").getString("scope_key")==scope).put("results",rows)
        }
    }
    fun start(context: Context,request: JSONObject): JSONObject {
        initialize(context)
        val profile=CoreRuntime.profileStatus()
        val params = request.getJSONObject("params")
        val connect = params.getBoolean("connect")
        val manual = params.optBoolean("manual", false)
        val temporaryAuto = if (params.has("temporary_auto")) {
            (params.get("temporary_auto") as? Boolean) ?: error("INVALID_REQUEST")
        } else false
        val fixed = profile.getJSONObject("selection").getString("mode") == "fixed"
        check(!temporaryAuto || (connect && fixed)) { "INVALID_REQUEST" }
        val token = runCatching { network(context) }.getOrElse {
            if (connect && fixed && !temporaryAuto) "offline" else throw it
        }
        val job = Job(request.getString("id"), token, profile, connect, temporaryAuto, manual)
        synchronized(monitor) {
            check(current?.state !in setOf("RUNNING","COMMITTING")) {"SERVER_CHECK_BUSY"}
            check(CoreStatus.phase in setOf("STOPPED","FAILED","CONNECTED","PAUSED")) {"SERVER_CHECK_BUSY"}
            current=job
            if(BuildConfig.DEBUG) debugAttemptDetails="[]"
        }
        worker.execute {run(context.applicationContext,job)}
        return JSONObject().put("job_id",job.id)
    }
    fun cancel(id: String): String=synchronized(monitor) {
        val job=current?.takeIf {it.id==id}?:return@synchronized "SERVER_JOB_MISSING"
        if(job.state!="RUNNING") return@synchronized "SERVER_ALREADY_FINISHED"
        job.state="CANCELLED";job.code="SERVER_CHECK_CANCELLED";job.probe?.cancel();"ACCEPTED"
    }
    fun cancelAll()=synchronized(monitor) {current?.takeIf {it.state=="RUNNING"}?.let {cancel(it.id)};if(current?.state!="COMMITTING") current=null;Unit}
    private fun cancelled(job: Job)=synchronized(monitor) {current!==job||job.state!="RUNNING"}
    private fun records(job: Job): List<JSONObject> {
        val source=history.optJSONArray("records")?:JSONArray()
        val scope=job.profile.getJSONObject("selection").getString("scope_key")
        return (0 until source.length()).map {source.getJSONObject(it)}.filter {it.optString("scope")==scope&&it.optString("network")==job.network}
    }
    /** Endpoint selection for a system or tile start without an interactive probe. */
    fun cachedEndpoint(profile: JSONObject): String {
        val prefs = profile.getJSONObject("selection")
        val hosts = profile.getJSONArray("hosts")
        val all = (0 until hosts.length()).map(hosts::getJSONObject)
        val mode = prefs.getString("mode")
        val pinned = prefs.getString("host_id")
        val last = profile.optString("recovery_endpoint", "")
        val favorites = prefs.getJSONArray("favorites").let { ids -> (0 until ids.length()).map(ids::getString).toSet() }
        val country = prefs.getString("country")
        val eligible = all.filter { host ->
            val id = host.getString("id")
            if (mode == "fixed") id == pinned
            else (country.isEmpty() || host.getString("country") == country) &&
                (!prefs.getBoolean("favorites_only") || id in favorites)
        }
        if (mode == "last") {
            eligible.firstOrNull { it.getString("id") == pinned }?.let {
                return it.getJSONArray("endpoint_ids").getString(0)
            }
        }
        for (host in eligible) {
            val endpoints = host.getJSONArray("endpoint_ids")
            if ((0 until endpoints.length()).any { endpoints.getString(it) == last }) return last
        }
        val host = eligible.firstOrNull { it.getString("id") in favorites } ?: eligible.firstOrNull()
        return checkNotNull(host) { "SERVER_SELECTION_EMPTY" }.getJSONArray("endpoint_ids").getString(0)
    }
    private fun persist(next: JSONObject) {
        runBlocking {historyStore!!.update {next.toString().toByteArray()}}.fill(0);history=next
    }
    private fun connect(context: Context,job: Job,endpoint: String,fallback: Boolean)=synchronized(monitor) {
        if(cancelled(job)) return@synchronized
        check(CoreStatus.phase in setOf("STOPPED","FAILED","CONNECTED","PAUSED")) {"SERVER_CHECK_BUSY"}
        val lockdown = CoreStatus.activeService?.protectionStatus()?.optBoolean("lockdown_enabled") == true
        check(android.net.VpnService.prepare(context)==null) {"CONSENT_REQUIRED"}
        job.chosen=endpoint;job.fallback=fallback;job.state="COMMITTING"
        if(CoreStatus.phase!="CONNECTED"||CoreStatus.endpointID!=endpoint) {
            val intent = Intent(context, NetodeVpnService::class.java).setAction(NetodeVpnService.START_SAVED)
                .putExtra(NetodeVpnService.ENDPOINT, endpoint)
            // Preserve strict in-place TUN handover when Android Lockdown is enabled;
            // without Lockdown, perform a clean restart onto the newly selected server.
            if (CoreStatus.phase == "CONNECTED" && CoreStatus.savedProfileActive && lockdown) {
                intent.putExtra(NetodeVpnService.SWITCH_FROM, CoreStatus.endpointID)
            }
            context.startForegroundService(intent)
        }
        job.code="CONNECTING";job.state="COMPLETED"
    }
    private fun run(context: Context,job: Job) {
        try {
            if(cancelled(job)) return
            val directPrefs=job.profile.getJSONObject("selection")
            val lockdown = CoreStatus.activeService?.protectionStatus()?.optBoolean("lockdown_enabled") == true
            var verifyFixedSwitch = false
            if(job.connect&&!job.temporaryAuto&&directPrefs.getString("mode")=="fixed") {
                val currentProfile=CoreRuntime.profileStatus()
                check(currentProfile.getJSONObject("selection").toString()==directPrefs.toString()) {"SERVER_PROFILE_CHANGED"}
                val hosts=currentProfile.getJSONArray("hosts")
                val host=(0 until hosts.length()).map {hosts.getJSONObject(it)}.firstOrNull {it.getString("id")==directPrefs.getString("host_id")}
                check(host!=null) {"SERVER_SELECTION_EMPTY"}
                val endpoint = host.getJSONArray("endpoint_ids").getString(0)
                verifyFixedSwitch = CoreStatus.phase == "CONNECTED" && CoreStatus.endpointID != endpoint && lockdown
                if (!verifyFixedSwitch) {
                    // Cached fixed startup (and user-initiated server switching without Lockdown)
                    // stays independent of probe HTTP and history storage.
                    connect(context, job, endpoint, false)
                    return
                }
            }
            // A failed encrypted-store load must not reset the probe cooldown.
            val prior=runBlocking {historyStore!!.read()}
            try {history=if(prior.isEmpty()) JSONObject() else JSONObject(String(prior,Charsets.UTF_8))} finally {prior.fill(0)}
            val prefs=job.profile.getJSONObject("selection")
            val hosts=job.profile.getJSONArray("hosts")
            val all=(0 until hosts.length()).map {hosts.getJSONObject(it)}
            val mode = if (job.temporaryAuto) "auto" else prefs.getString("mode")
            val pinned=prefs.getString("host_id")
            val favorites=prefs.getJSONArray("favorites").let {a ->(0 until a.length()).map {a.getString(it)}.toSet()}
            val country=prefs.getString("country")
            val now=CoreRuntime.currentTime()
            val old=records(job).associateBy {it.getString("endpoint_id")}
            val eligible=all.filter {host ->
                val id = host.getString("id")
                if(job.connect&&mode=="fixed") id==pinned else
                    (!job.temporaryAuto || id != pinned) &&
                        (country.isEmpty() || host.getString("country") == country) &&
                        (!prefs.getBoolean("favorites_only") || id in favorites)
            }.sortedWith(compareBy<JSONObject> {if(mode=="last"&&it.getString("id")==pinned) 0 else 1}
                .thenBy {if(job.profile.optString("recovery_endpoint") in (0 until it.getJSONArray("endpoint_ids").length()).map {i ->it.getJSONArray("endpoint_ids").getString(i)}) 0 else 1}
                .thenBy {if(it.getString("id") in favorites) 0 else 1}
                .thenBy {old[it.getJSONArray("endpoint_ids").getString(0)]?.takeIf {r ->r.optString("code")=="OK"}?.optLong("milliseconds")?:Long.MAX_VALUE})
            val candidates=eligible.take(if(job.connect) 3 else 10)
            check(candidates.isNotEmpty()) {"SERVER_SELECTION_EMPTY"}
            val ids=candidates.map {it.getJSONArray("endpoint_ids").getString(0)}
            val scopeKey=prefs.getString("scope_key")
            val manualKey="$scopeKey|${job.network}"
            val isManualCheck = !job.connect && job.manual
            if (isManualCheck) {
                val blocked = synchronized(monitor) {
                    val last = manualCheckedAt[manualKey] ?: 0L
                    now - last in 0 until MANUAL_COOLDOWN_SEC
                }
                if (blocked) {
                    synchronized(monitor) {
                        if (current === job && job.state == "RUNNING") {
                            job.code = "RATE_LIMITED"
                            job.state = "COMPLETED"
                        }
                    }
                    return
                }
                synchronized(monitor) { manualCheckedAt[manualKey] = now }
            }
            val results = if (verifyFixedSwitch || isManualCheck) mutableMapOf<String, JSONObject>()
                else ids.mapNotNull { old[it]?.takeIf { r -> now - r.getLong("checked_at") in 0..299 } }
                    .associateBy { it.getString("endpoint_id") }.toMutableMap()
            val attempts=history.optJSONArray("attempts")?:JSONArray()
            val priorAttempts=(0 until attempts.length()).map {attempts.getJSONObject(it)}
            val freshAttempt=priorAttempts.filter {it.optString("scope")==scopeKey&&it.optString("network")==job.network&&now-it.getLong("at") in 0..299}.map {it.getString("endpoint_id")}.toSet()
            val lastAlreadyWorks=job.connect&&mode=="last"&&results[ids.first()]?.optString("code")=="OK"
            val missing = when {
                // Before replacing a working tunnel, or on an explicit user tap on "Check", probe live.
                verifyFixedSwitch || isManualCheck -> ids
                lastAlreadyWorks -> emptyList()
                else -> ids.filter { it !in results && it !in freshAttempt }
            }
            if(missing.isNotEmpty()) {
                // Save the attempt budget before opening sockets: a killed process cannot reset it.
                val nextAttempts=JSONArray()
                for(row in priorAttempts.takeLast((96-missing.size).coerceAtLeast(0))) nextAttempts.put(row)
                for(id in missing) nextAttempts.put(JSONObject().put("scope",scopeKey).put("network",job.network).put("endpoint_id",id).put("at",now))
                persist(JSONObject(history.toString()).put("attempts",nextAttempts))
                val owner=CoreStatus.activeService
                val currentTun=owner?.tun
                val currentEndpoint=if(CoreStatus.savedProfileActive&&currentTun!=null) CoreStatus.endpointID.orEmpty() else ""
                val base=FetchNetwork(context)
                val platform=object: ProbePlatform {
                    override fun protectNode(fd: Int)=base.protectNode(fd)
                    override fun certificates()=base.certificates()
                    override fun bindCurrent(fd: Int) {
                        val cm=context.getSystemService(ConnectivityManager::class.java)
                        val active=cm.activeNetwork
                        if(CoreStatus.activeService!==owner||currentTun==null||owner?.tun!==currentTun||CoreStatus.endpointID!=currentEndpoint||
                            cm.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)!=true) throw IOException("PROBE_NETWORK_CHANGED")
                        ParcelFileDescriptor.fromFd(fd).use {active!!.bindSocket(it.fileDescriptor)}
                        if(CoreStatus.activeService!==owner||owner?.tun!==currentTun||CoreStatus.endpointID!=currentEndpoint||
                            cm.activeNetwork!=active||android.net.VpnService.prepare(context)!=null) throw IOException("PROBE_NETWORK_CHANGED")
                    }
                }
                val probe=CoreRuntime.newServerProbe(JSONArray(missing).toString().toByteArray(),job.connect,mode=="last"&&missing.first()==ids.first(),currentEndpoint,platform)
                synchronized(monitor) {job.probe=probe;if(cancelled(job)) probe.cancel()}
                try {
                    if(BuildConfig.DEBUG&&!job.connect&&currentEndpoint.isNotEmpty()&&
                        context.filesDir.resolve("lab/counters.enabled").isFile) probe.enableCurrentComparison()
                    val raw=probe.run()
                    val response=try {
                        if(currentEndpoint.isNotEmpty()) check(CoreStatus.activeService===owner&&owner?.tun===currentTun&&
                            CoreStatus.endpointID==currentEndpoint) {"SERVER_NETWORK_CHANGED"}
                        JSONObject(String(raw,Charsets.UTF_8))
                    } finally {raw.fill(0)}
                    check(response.getString("code")=="OK") {response.getString("code")}
                    val data=response.getJSONArray("results")
                    val diagnostics=JSONArray()
                    for(i in 0 until data.length()) {
                        val item=data.getJSONObject(i)
                        if(BuildConfig.DEBUG&&i<10) diagnostics.put(JSONObject()
                            .put("endpoint_id",item.getString("endpoint_id"))
                            .put("attempts",FetchAttemptDiagnostics.summarize(item.optJSONArray("attempts"),2))
                            .put("fresh_node_comparison",JSONObject()
                                .put("code",item.optString("comparison_code").takeIf {it in setOf("OK","UNAVAILABLE","RATE_LIMITED")}?:"NOT_RUN")
                                .put("attempts",FetchAttemptDiagnostics.summarize(item.optJSONArray("comparison_attempts"),1))))
                        // Transfer diagnostics are transient; keep the encrypted history schema unchanged.
                        item.remove("attempts")
                        item.remove("comparison_code");item.remove("comparison_attempts")
                        results[item.getString("endpoint_id")]=item.put("checked_at",CoreRuntime.currentTime())
                    }
                    if(BuildConfig.DEBUG) synchronized(monitor) {
                        if(!cancelled(job)) debugAttemptDetails=diagnostics.toString()
                    }
                } finally {probe.cancel();synchronized(monitor) {job.probe=null}}
            }
            if(cancelled(job)) return
            check(network(context)==job.network) {"SERVER_NETWORK_CHANGED"}
            val fresh=CoreRuntime.profileStatus()
            check(fresh.getLong("fresh_at")==job.profile.getLong("fresh_at")&&fresh.getJSONObject("selection").toString()==prefs.toString()) {"SERVER_PROFILE_CHANGED"}
            val scope=prefs.getString("scope_key")
            val keep=JSONArray();val original=history.optJSONArray("records")?:JSONArray()
            for(i in 0 until original.length()) {val row=original.getJSONObject(i)
                if(row.optString("network")!=job.network||row.optString("scope")!=scope||row.getString("endpoint_id") !in results) keep.put(row)
            }
            for(row in results.values) keep.put(JSONObject(row.toString()).put("network",job.network).put("scope",scope))
            val bounded=JSONArray();for(i in (keep.length()-96).coerceAtLeast(0) until keep.length()) bounded.put(keep.get(i))
            val next=JSONObject(history.toString()).put("records",bounded)
            persist(next)
            val successful=ids.mapNotNull {results[it]?.takeIf {r ->r.getString("code")=="OK"}}
            val lastEndpoint=all.firstOrNull {it.getString("id")==pinned}?.getJSONArray("endpoint_ids")?.getString(0)
            val fastest=successful.minByOrNull {it.getLong("milliseconds")}
            val previous=successful.firstOrNull {it.getString("endpoint_id")==job.profile.optString("recovery_endpoint")}
            val stable=previous?.takeIf {fastest!=null&&it.getLong("milliseconds")<=fastest.getLong("milliseconds")+75}?:fastest
            val chosen=if(mode=="last") successful.firstOrNull {it.getString("endpoint_id")==lastEndpoint}?:stable else stable
            synchronized(monitor) {
                if(cancelled(job)) return
                if(!job.connect) {
                    job.checkResults = results.values.map { it.getString("code") }
                    job.code = if ("RATE_LIMITED" in job.checkResults) "RATE_LIMITED" else "CHECKED"
                    job.state = "COMPLETED"
                    return
                }
                check(results.values.none {it.optString("code")=="RATE_LIMITED"}) {"RATE_LIMITED"}
                check(chosen!=null) {if(missing.isEmpty()&&results.isEmpty()) "SERVER_RATE_LIMITED" else "SERVER_UNAVAILABLE"}
                val endpoint=chosen.getString("endpoint_id")
                connect(context,job,endpoint,mode=="last"&&lastEndpoint!=null&&lastEndpoint!=endpoint)
            }
        } catch(failure: Exception) {synchronized(monitor) {
            if(current===job&&job.state!="CANCELLED") {job.code=failure.message?.takeIf {it in setOf("SERVER_SELECTION_EMPTY","SERVER_UNAVAILABLE","SERVER_NETWORK_CHANGED","SERVER_PROFILE_CHANGED","SWITCH_REQUIRES_LOCKDOWN","CONSENT_REQUIRED","SERVER_RATE_LIMITED","RATE_LIMITED","FETCH_NETWORK_UNAVAILABLE","PROFILE_TIME_INVALID")}?:"SERVER_CHECK_FAILED";job.state="FAILED"}
        }}
    }
}
