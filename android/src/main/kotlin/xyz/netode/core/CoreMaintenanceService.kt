package xyz.netode.core

import android.app.job.JobParameters
import android.app.job.JobService
import android.os.Handler
import android.os.Looper
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Runs in :vpn, so the process still has a single DataStore/session owner. */
class CoreMaintenanceService : JobService() {
    private data class Run(val params: JobParameters,val cancelled: AtomicBoolean=AtomicBoolean(false))
    private val main=Handler(Looper.getMainLooper())
    private val worker=Executors.newSingleThreadExecutor()
    private val runs=mutableMapOf<Int,Run>()
    private val ready=CountDownLatch(1)
    private var bound=false
    private val connection=object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?,service: IBinder?) {ready.countDown()}
        override fun onServiceDisconnected(name: ComponentName?) {runs.values.forEach {it.cancelled.set(true);CoreMaintenance.cancelOwned(it)}}
    }
    override fun onCreate() {
        super.onCreate()
        bound=bindService(Intent(this,ControlService::class.java),connection,Context.BIND_AUTO_CREATE)
    }
    override fun onStartJob(params: JobParameters): Boolean {
        val classic = params.jobId == CoreClassicImport.REFRESH_JOB
        val expiry = ExpiryReminder.entries.any { it.jobID == params.jobId }
        if (!classic && !BuildConfig.DEBUG && (expiry || BuildConfig.RELEASE_ROOT_SHA256.isEmpty())) return false
        val run=Run(params);runs[params.jobId]=run
        worker.execute {
            val retry=if (!bound || !ready.await(10,TimeUnit.SECONDS)) true
                else if (expiry) {
                    runCatching { CoreRuntime.deliverExpiry(params.extras) { run.cancelled.get() } }.getOrDefault(true)
                }
                else if (classic) {
                    runCatching { CoreClassicImport.refreshDue(applicationContext) { run.cancelled.get() } }
                    false
                }
                else CoreMaintenance.run(applicationContext,run,
                    BuildConfig.DEBUG && params.jobId==CoreMaintenance.DEBUG_CHECK && params.extras.getBoolean("force_due")) {run.cancelled.get()}
            main.post {
                if (runs[params.jobId]===run) {
                    runs.remove(params.jobId)
                    jobFinished(params,retry)
                }
            }
        }
        return true
    }
    override fun onStopJob(params: JobParameters): Boolean {
        runs.remove(params.jobId)?.let {it.cancelled.set(true);CoreMaintenance.cancelOwned(it)}
        return true
    }
    override fun onDestroy() {
        runs.values.forEach {it.cancelled.set(true);CoreMaintenance.cancelOwned(it)};runs.clear()
        worker.shutdown()
        if (bound) {unbindService(connection);bound=false}
        super.onDestroy()
    }
}
