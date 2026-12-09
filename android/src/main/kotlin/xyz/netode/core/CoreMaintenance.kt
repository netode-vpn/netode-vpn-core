package xyz.netode.core

import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.os.SystemClock
import android.os.PersistableBundle
import android.util.AtomicFile
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.random.Random

/** Scheduling receipts contain times/codes only, never tokens, account IDs or passwords. */
internal object CoreMaintenance {
    const val PERIODIC = 16401
    const val OPPORTUNISTIC = 16402
    const val DEBUG_CHECK = 16403
    private val running = AtomicBoolean(false)
    private val receiptLock = Any()
    private data class Owned(val owner: Any,val id: String)
    private val ownedJob = AtomicReference<Owned?>(null)
    private val allowed = setOf("OK","UNCHANGED","SESSION_UPDATED","SESSION_ACCOUNT_UPDATED","SESSION_UNCHANGED","GUEST_SESSION_READY")
    private fun file(context: Context) = AtomicFile(context.noBackupFilesDir.resolve("core/maintenance.json"))
    private fun read(context: Context): JSONObject = try {
        val raw=file(context).readFully()
        try { check(raw.size<=2048); JSONObject(String(raw,Charsets.UTF_8)) } finally {raw.fill(0)}
    } catch (_: java.io.FileNotFoundException) { JSONObject() }
    private fun write(context: Context,value: JSONObject) {
        val store=file(context);store.baseFile.parentFile!!.mkdirs()
        val stream=store.startWrite()
        try {stream.write(value.toString().toByteArray());store.finishWrite(stream)}
        catch (failure: Exception) {store.failWrite(stream);throw failure}
    }
    fun metadataRateLimit(context: Context,seconds: Int)=synchronized(receiptLock) {
        val value=read(context)
        value.put("metadata_retry_at",CoreRuntime.currentTime()+seconds.coerceIn(1,86400))
        write(context,value)
    }
    fun metadataAllowed(context: Context): Boolean=synchronized(receiptLock) {
        CoreRuntime.currentTime()>=read(context).optLong("metadata_retry_at")
    }
    fun schedule(context: Context) {
        if (!CoreRuntime.metadataConfigured()) return
        val scheduler=context.getSystemService(JobScheduler::class.java)
        val component=ComponentName(context,CoreMaintenanceService::class.java)
        if (scheduler.getPendingJob(PERIODIC)==null) scheduler.schedule(JobInfo.Builder(PERIODIC,component)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPersisted(true)
            .setPeriodic(3*3600000L,3600000L).setBackoffCriteria(300000L,JobInfo.BACKOFF_POLICY_EXPONENTIAL).build())
        if (scheduler.getPendingJob(OPPORTUNISTIC)==null) scheduler.schedule(JobInfo.Builder(OPPORTUNISTIC,component)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setMinimumLatency(1000L)
            .setBackoffCriteria(300000L,JobInfo.BACKOFF_POLICY_EXPONENTIAL).build())
    }
    fun debugSchedule(context: Context) {
        check(BuildConfig.DEBUG)
        val scheduler=context.getSystemService(JobScheduler::class.java)
        check(scheduler.getPendingJob(DEBUG_CHECK)==null) {"SESSION_BUSY"}
        check(scheduler.schedule(JobInfo.Builder(DEBUG_CHECK,ComponentName(context,CoreMaintenanceService::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setExtras(PersistableBundle().apply {putBoolean("force_due",true)})
            .setBackoffCriteria(300000L,JobInfo.BACKOFF_POLICY_EXPONENTIAL).build())==JobScheduler.RESULT_SUCCESS)
    }
    fun summary(context: Context): JSONObject=synchronized(receiptLock) {
        val value=read(context)
        JSONObject().put("busy",running.get()).put("last_attempt",value.optLong("last_attempt"))
            .put("last_code",value.optString("last_code","NOT_RUN"))
            .put("next_attempt",value.optLong("next_attempt")).put("metadata_retry_at",value.optLong("metadata_retry_at"))
    }
    fun cancelOwned(owner: Any) { ownedJob.get()?.takeIf {it.owner===owner}?.let {runCatching {CoreSession.cancel(it.id)}} }
    private fun operation(context: Context,op: String,owner: Any,stopped: () -> Boolean): String {
        check(!stopped()) { "SESSION_CANCELLED" }
        val id=UUID.randomUUID().toString()
        CoreSession.start(context,JSONObject().put("v",2).put("id",id).put("op",op).put("params",JSONObject()))
        val owned=Owned(owner,id);ownedJob.set(owned)
        try {
            val deadline=SystemClock.elapsedRealtime()+35000
            while (!stopped() && SystemClock.elapsedRealtime()<deadline) {
                val job=CoreSession.status(id)
                if (job.getString("state") !in setOf("RUNNING","COMMITTING") && !CoreSession.summary().optBoolean("busy"))
                    return job.getString("code")
                Thread.sleep(100)
            }
            CoreSession.cancel(id)
            return "SESSION_CANCELLED"
        } finally {ownedJob.compareAndSet(owned,null)}
    }
    /** True asks JobScheduler for bounded exponential retry, never a polling loop. */
    fun run(context: Context,owner: Any,forceDue: Boolean=false,stopped: () -> Boolean): Boolean {
        if (!CoreRuntime.metadataConfigured() || !running.compareAndSet(false,true)) return false
        var code="CORE_UNAVAILABLE"
        var record=false
        var metadataFailure: String?=null
        try {
            if (stopped()) return true
            CoreRuntime.initialize(context)
            val now=CoreRuntime.currentTime()
            if (!forceDue && synchronized(receiptLock) {now<read(context).optLong("next_attempt")}) return false
            record=true
            CoreSession.restore(context)
            val deadline=SystemClock.elapsedRealtime()+5000
            while (CoreSession.summary().optBoolean("busy") && !stopped() && SystemClock.elapsedRealtime()<deadline) Thread.sleep(100)
            if (CoreSession.summary().optBoolean("busy")) {code="SESSION_BUSY";return true}
            val metadata=CoreRuntime.metadataStatus()
            if (forceDue || metadata.getBoolean("refresh_due")) {
                if (!metadataAllowed(context)) {code="RATE_LIMITED";return true}
                code=operation(context,"metadata_refresh",owner,stopped)
                if (code !in allowed) metadataFailure=code
                if (code !in allowed && metadata.getLong("expires_at")<=now) return true
            } else code="UNCHANGED"
            if (!CoreRuntime.configured()) return code !in allowed
            val session=CoreSession.summary()
            val pending=session.optString("pending_operation")
            if (pending in setOf("refresh","guest_refresh")) {
                code=operation(context,"session_retry",owner,stopped)
                if (code !in allowed) return true
            } else if (pending !in setOf("","null")) return code !in allowed
            val current=CoreSession.summary()
            if (current.optBoolean("guest_active")) {
                val due=forceDue || runCatching { CoreRuntime.profileStatus().getBoolean("refresh_due") }.getOrDefault(true)
                if (due) code=operation(context,"session_guest_profile",owner,stopped)
            } else if (current.optBoolean("authenticated") && !current.optBoolean("reauth_required") && !current.optBoolean("account_only")) {
                val due=forceDue || try {CoreRuntime.profileStatus().getBoolean("refresh_due")} catch (_: Exception) {true}
                if (due) {
                    code=operation(context,"session_profile",owner,stopped)
                    if (code in setOf("SESSION_REFRESH_REQUIRED","AUTH_REQUIRED")) {
                        code=operation(context,"session_refresh",owner,stopped)
                        if (code in allowed) code=operation(context,"session_profile",owner,stopped)
                    }
                }
            }
            if (code in allowed && metadataFailure!=null) code=metadataFailure
            return code !in allowed
        } catch (_: InterruptedException) {Thread.currentThread().interrupt();code="SESSION_CANCELLED";return true}
        catch (failure: Exception) {code=CoreRuntime.failureCode(failure);return true}
        finally {
            try {
                if (record) synchronized(receiptLock) {
                    val value=read(context)
                    val now=CoreRuntime.currentTime()
                    // Coalesce service recreation/UI opening; network failures back off up to 6h.
                    val failed=code !in allowed
                    val failures=if (failed) (value.optInt("failures")+1).coerceIn(1,7) else 0
                    val delay=if (failed) (300L shl (failures-1)).coerceAtMost(21600) else 300L
                    value.put("last_attempt",now).put("next_attempt",now+delay+Random.nextLong(0,delay/5+1))
                        .put("failures",failures).put("last_code",code)
                    write(context,value)
                }
            } catch (_: Exception) { }
            ownedJob.set(null);running.set(false)
        }
    }
}
