package xyz.netode.core

import android.content.Context
import android.os.SystemClock
import android.util.Base64
import org.json.JSONObject
import xyz.netode.netapi.MobilePlatform
import xyz.netode.netapi.MobileSession
import java.util.concurrent.Executors

/** One bounded session job at a time. Caller retains ControlService binding. */
internal object CoreSession {
    private class Job(val operation: String) {
        var state="RUNNING"
        var code="ACCEPTED"
        var finished=0L
    }
    private val jobs=LinkedHashMap<String,Job>()
    private val worker=Executors.newSingleThreadExecutor()
    private var manager: SessionManager?=null
    private var current: Job?=null
    @Volatile private var summary=JSONObject().put("initialized",false)
    private class Wire(private val context: Context): SessionWire {
        private val monitor=Any()
        private var active: MobileSession?=null
        private var cancelled=false
        fun reset()=synchronized(monitor) { check(active==null);cancelled=false }
        override fun execute(request: JSONObject, identity: DeviceIdentity): JSONObject {
            val account=if(request.getString("operation")=="profile") {
                val payload=request.getString("access").split('.')[1]
                JSONObject(String(Base64.decode(payload,Base64.URL_SAFE or Base64.NO_WRAP),Charsets.UTF_8)).getString("sub")
            } else "lab-account"
            val scope=JSONObject().put("account_scope",account).put("device_key_thumbprint",identity.thumb).put("profile_variant","singbox-v1").toString().toByteArray()
            val network=FetchNetwork(context)
            val platform=object: MobilePlatform {
                override fun protectNode(fd: Int) = network.protectNode(fd)
                override fun certificates() = network.certificates()
                override fun proof(method: String,target: String,access: String,nonce: String) = identity.proof(method,target,access,nonce)
            }
            val raw=request.toString().toByteArray()
            val session=try { CoreRuntime.newMobile(raw,identity.thumb,scope,platform) } finally { raw.fill(0);scope.fill(0) }
            synchronized(monitor) { if(cancelled) session.cancel();active=session }
            try {
                val result=session.run()
                return try { JSONObject(String(result,Charsets.UTF_8)) } finally { result.fill(0) }
            } finally { session.cancel();synchronized(monitor) { if(active===session) active=null } }
        }
        override fun cancel()=synchronized(monitor) { cancelled=true;active?.cancel();Unit }
    }
    @Volatile private var wire: Wire?=null
    private fun initialize(context: Context): SessionManager {
        manager?.let { return it }
        val w=Wire(context.applicationContext);wire=w
        return SessionManager(context.applicationContext,context.noBackupFilesDir.resolve("core/session.bin"),"netode-mobile-session-v1",w,
            now={CoreRuntime.currentTime()},install={body,scope -> CoreRuntime.installSessionProfile(body,scope)},
            commit={synchronized(jobs) { if(jobForCommit()==null) false else { current!!.state="COMMITTING";true } }})
            .also { manager=it }
    }
    fun restore(context: Context)=synchronized(jobs) {
        if(!BuildConfig.DEBUG || manager!=null || current!=null || !context.noBackupFilesDir.resolve("core/session.bin").exists()) return@synchronized
        val job=Job("restore");current=job
        worker.execute {
            try { summary=initialize(context).status().put("initialized",true) }
            catch(_ : Exception) { summary=JSONObject().put("initialized",true).put("code","SESSION_STORAGE_UNAVAILABLE") }
            finally { synchronized(jobs) { current=null } }
        }
    }
    fun start(context: Context,request: JSONObject): JSONObject=synchronized(jobs) {
        check(BuildConfig.DEBUG && CoreRuntime.configured()) { "TRUST_UNCONFIGURED" }
        check(current==null) { "SESSION_BUSY" }
        jobs.entries.removeAll { it.value.finished>0 && SystemClock.elapsedRealtime()-it.value.finished>300000 }
        while(jobs.size>=16) jobs.remove(jobs.entries.first().key)
        val id=request.getString("id");check(!jobs.containsKey(id)) { "SESSION_JOB_EXISTS" }
        val job=Job(request.getString("op"));jobs[id]=job;current=job
        worker.execute {
            try {
                val m=initialize(context);wire!!.reset()
                val cancelled={synchronized(jobs) { job.state=="CANCELLED" }}
                val result=when(job.operation) {
                    "session_login" -> m.login(request.getJSONObject("params").getString("grant"),request.getJSONObject("params").getString("subscription_id"),cancelled)
                    "session_refresh" -> m.refresh(cancelled)
                    "session_retry" -> m.retry(cancelled)
                    "session_profile" -> m.profile(cancelled)
                    else -> error("INVALID_REQUEST")
                }
                synchronized(jobs) { if(job.state!="CANCELLED") { job.code=result;job.state=if(result in setOf("SESSION_UPDATED","SESSION_UNCHANGED","OK","UNCHANGED")) "COMPLETED" else "FAILED" } }
            } catch(failure: Exception) {
                synchronized(jobs) { if(job.state!="CANCELLED") { job.state="FAILED";job.code=CoreRuntime.failureCode(failure) } }
            } finally {
                try { summary=manager?.status()?.put("initialized",true) ?: JSONObject().put("initialized",false) } catch(_ : Exception) { summary=JSONObject().put("initialized",true).put("code","SESSION_STORAGE_UNAVAILABLE") }
                synchronized(jobs) { job.finished=SystemClock.elapsedRealtime();current=null }
            }
        }
        JSONObject().put("job_id",id).put("state",job.state)
    }
    private fun jobForCommit(): Job? = current?.takeIf { it.state=="RUNNING" || it.state=="COMMITTING" }
    fun status(id: String): JSONObject=synchronized(jobs) {
        val j=jobs[id] ?: error("SESSION_JOB_MISSING")
        JSONObject().put("job_id",id).put("state",j.state).put("code",j.code)
    }
    fun summary(): JSONObject=synchronized(jobs) { JSONObject(summary.toString()).put("busy",current!=null) }
    fun cancel(id: String): String=synchronized(jobs) {
        val j=jobs[id] ?: error("SESSION_JOB_MISSING")
        if(j.state=="COMMITTING") return@synchronized "SESSION_COMMIT_IN_PROGRESS"
        if(j.state!="RUNNING") return@synchronized "SESSION_ALREADY_FINISHED"
        j.state="CANCELLED";j.code="SESSION_CANCELLED";wire?.cancel();"ACCEPTED"
    }
    fun cancelAll()=synchronized(jobs) { val id=jobs.entries.firstOrNull { it.value===current }?.key;if(id!=null) cancel(id);Unit }
    fun trustMutation(block: ()->JSONObject): JSONObject=synchronized(jobs) {
        val result=block()
        if(result.getString("code")=="OK") cancelAll()
        result
    }
    fun clearProfile(block: ()->JSONObject): JSONObject=synchronized(jobs) {
        check(current?.state!="COMMITTING") { "SESSION_COMMIT_IN_PROGRESS" }
        cancelAll();block()
    }
}
