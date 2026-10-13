package xyz.netode.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import org.json.JSONObject
import xyz.netode.libbox.CommandServer
import xyz.netode.libbox.CommandServerHandler
import xyz.netode.libbox.Libbox
import xyz.netode.libbox.OverrideOptions
import xyz.netode.libbox.SetupOptions
import xyz.netode.libbox.SystemProxyStatus
import xyz.netode.netapi.Netapi
import java.io.IOException
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicLong

class NetodeVpnService : VpnService() {
    companion object {
        const val START_LAB = "xyz.netode.core.START_LAB"
        const val STOP = "xyz.netode.core.STOP"
        const val PROFILE = "lab_profile"
        private const val CHANNEL = "connection"
        private const val NOTIFICATION_ID = 1
    }

    private val worker = Executors.newSingleThreadExecutor()
    private val generation = AtomicLong()
    private var engine: CommandServer? = null
    private var platform: AndroidPlatform? = null
    internal var tun: ParcelFileDescriptor? = null

    internal fun onWorker(block: () -> Unit) {
        try { worker.execute(block) } catch (_: RejectedExecutionException) { }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == START_LAB && BuildConfig.DEBUG) {
            val profile = intent.getByteArrayExtra(PROFILE)
            if (profile == null || profile.size !in 1..4096 || prepare(this) != null) {
                CoreStatus.error = "NO_PROFILE_OR_CONSENT"
                stopSelf(startId)
                return START_NOT_STICKY
            }
            showNotification()
            val ticket = generation.incrementAndGet()
            CoreStatus.phase = "STARTING"
            worker.execute { startEngine(profile, ticket) }
        } else {
            generation.incrementAndGet()
            CoreStatus.phase = "STOPPING"
            worker.execute {
                closeEngine()
                CoreStatus.phase = "STOPPED"
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
            }
        }
        return START_NOT_STICKY
    }

    private fun startEngine(profile: ByteArray, ticket: Long) {
        if (generation.get() != ticket) { profile.fill(0); return }
        try {
            closeEngine()
            val config = Netapi.composeLabProfile(profile)
            val base = filesDir.resolve("core").apply { mkdirs() }
            val working = base.resolve("work").apply { mkdirs() }
            val setup = SetupOptions().apply {
                basePath = base.absolutePath
                workingPath = working.absolutePath
                tempPath = cacheDir.absolutePath
                commandServerListenPort = 0
                debug = false
                logMaxLines = 0
            }
            Libbox.setup(setup)
            Libbox.checkConfig(config)
            val p = AndroidPlatform(this)
            platform = p
            val handler = object : CommandServerHandler {
                override fun serviceStop() { requestStop() }
                override fun serviceReload() { throw IOException("Reload unavailable in lab") }
                override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
                override fun setSystemProxyEnabled(enabled: Boolean) { throw IOException("System proxy is forbidden") }
                override fun writeDebugMessage(message: String?) { }
            }
            engine = Libbox.newCommandServer(handler, p)
            // CommandServer.start() opens a gRPC listener. Never call it.
            engine!!.startOrReloadService(config, OverrideOptions())
            if (generation.get() != ticket) {
                closeEngine()
                return
            }
            CoreStatus.error = null
            CoreStatus.nodeAddress = JSONObject(config).getJSONArray("outbounds").getJSONObject(0).getString("server")
            CoreStatus.phase = "CONNECTED"
        } catch (_: Exception) {
            closeEngine()
            if (generation.get() == ticket) {
                CoreStatus.phase = "FAILED"
                CoreStatus.error = "ENGINE_START_FAILED"
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        } finally {
            profile.fill(0)
        }
    }

    private fun closeEngine() {
        val closing = engine
        engine = null
        try { closing?.closeService() } catch (_: Exception) { }
        try { closing?.close() } catch (_: Exception) { }
        platform?.close()
        platform = null
        try { tun?.close() } catch (_: IOException) { }
        tun = null
        CoreStatus.nodeAddress = null
    }

    private fun showNotification() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, "Подключение", NotificationManager.IMPORTANCE_LOW))
        val notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Сетевое подключение")
            .setContentText("Техническая проверка")
            .setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(NOTIFICATION_ID, notification)
    }

    private fun requestStop() { startService(Intent(this, NetodeVpnService::class.java).setAction(STOP)) }

    override fun onRevoke() {
        requestStop()
        super.onRevoke()
    }

    override fun onDestroy() {
        generation.incrementAndGet()
        worker.execute { closeEngine(); CoreStatus.phase = "STOPPED" }
        worker.shutdown()
        super.onDestroy()
    }
}
