package xyz.netode.core

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Handler
import android.os.Looper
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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

class NetodeVpnService : VpnService() {
    companion object {
        const val START_LAB = "xyz.netode.core.START_LAB"
        const val START_SAVED = "xyz.netode.core.START_SAVED"
        internal const val RESTORE_SAVED = "xyz.netode.core.RESTORE_SAVED"
        const val ENDPOINT = "endpoint_id"
        const val STOP = "xyz.netode.core.STOP"
        const val PROFILE = "lab_profile"
        const val TEST_DNS = "lab_node_dns"
        const val TEST_DIAGNOSTICS = "lab_diagnostics"
        // Serialize destruction of an old service and startup of its replacement.
        private val engineWorker = Executors.newSingleThreadExecutor()
    }

    private val worker = engineWorker
    private val generation = AtomicLong()
    private val main = Handler(Looper.getMainLooper())
    private var engine: CommandServer? = null
    private var platform: AndroidPlatform? = null
    @Volatile internal var tun: ParcelFileDescriptor? = null
    internal var dnsServer = "1.1.1.1"
    private var retryAttempt = 0
    @Volatile private var recoveryAllowed = false

    override fun onCreate() {
        super.onCreate()
        CoreRuntime.initialize(this)
        synchronized(CoreStatus) { CoreStatus.activeService = this }
    }

    internal fun onWorker(block: () -> Unit) {
        try { worker.execute(block) } catch (_: RejectedExecutionException) { }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val guardedRestore = intent?.action == RESTORE_SAVED
        if (guardedRestore && (CoreStatus.phase == "STOPPING" ||
                (CoreStatus.phase == "FAILED" && !recoveryAllowed))) {
            stopRecoveryService()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        // An initial guardian bind or rebind must not reload a live/retrying engine.
        if (guardedRestore && recoveryAllowed) return START_STICKY
        val restoring = guardedRestore || intent == null || intent.action == SERVICE_INTERFACE || intent.action == null
        val saved = intent?.action == START_SAVED || restoring
        if ((intent?.action == START_LAB && BuildConfig.DEBUG) || saved) {
            val endpoint = if (intent?.action == START_SAVED) intent.getStringExtra(ENDPOINT) else null
            val profile = if (saved) byteArrayOf() else intent?.getByteArrayExtra(PROFILE)
            if (profile == null || (!saved && profile.size !in 1..4096) ||
                (intent?.action == START_SAVED && (endpoint.isNullOrEmpty() || endpoint.length > 64)) || prepare(this) != null ||
                (saved && !CoreRuntime.configured())) {
                CoreStatus.error = "NO_PROFILE_OR_CONSENT"
                stopRecoveryService()
                stopSelf(startId)
                return START_NOT_STICKY
            }
            VpnNotification.show(this)
            main.removeCallbacksAndMessages(null)
            retryAttempt = 0
            recoveryAllowed = saved
            if (!saved) stopRecoveryService()
            filesDir.resolve("lab/engine-error.json").delete()
            val ticket = generation.incrementAndGet()
            CoreStatus.error = null
            CoreStatus.phase = "STARTING"
            CoreStatus.savedStartPending = saved
            val nodeDns = !saved && intent?.getBooleanExtra(TEST_DNS, false) == true
            val diagnostics = !saved && intent?.getBooleanExtra(TEST_DIAGNOSTICS, false) == true
            val systemStart = intent != null && (intent.action == SERVICE_INTERFACE || intent.action == null)
            worker.execute { startEngine(profile, ticket, nodeDns, diagnostics, endpoint, restoring, systemStart, guardedRestore) }
            return if (saved) START_STICKY else START_NOT_STICKY
        } else if (intent?.action == STOP) {
            val ticket = generation.incrementAndGet()
            recoveryAllowed = false
            stopRecoveryService()
            main.removeCallbacksAndMessages(null)
            CoreStatus.phase = "STOPPING"
            CoreStatus.savedStartPending = false
            worker.execute {
                try { CoreRuntime.disableRecovery() } catch (_: Exception) { CoreStatus.error = "RECOVERY_STOP_STATE_UNAVAILABLE" }
                closeEngine()
                if (generation.get() == ticket) CoreStatus.phase = "STOPPED"
                main.post {
                    if (generation.get() == ticket) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelfResult(startId)
                    }
                }
            }
        }
        return START_NOT_STICKY
    }

    private fun startEngine(profile: ByteArray, ticket: Long, nodeDns: Boolean, diagnostics: Boolean,
        savedEndpoint: String? = null, restoring: Boolean = false, systemStart: Boolean = false,
        requireRecoveryIntent: Boolean = false) {
        if (generation.get() != ticket) { profile.fill(0); return }
        var stage = "COMPOSE"
        var endpoint = savedEndpoint
        try {
            closeEngine()
            if (restoring) endpoint = CoreRuntime.recoveryEndpoint(!requireRecoveryIntent &&
                (systemStart || (Build.VERSION.SDK_INT >= 29 && isAlwaysOn)))
            if (endpoint == null) CoreRuntime.disableRecovery()
            var config = if (endpoint != null) CoreRuntime.prepareStart(endpoint!!) { generation.get() != ticket }.first else Netapi.composeLabProfile(profile)
            if (generation.get() != ticket) { closeEngine(); return }
            val counters = ConcurrentHashMap<String, AtomicInteger>()
            CoreStatus.diagnostics = counters
            if (BuildConfig.DEBUG && diagnostics) {
                config = JSONObject(config).put("log", JSONObject().put("level", "error")).toString()
            }
            dnsServer = if (nodeDns) JSONObject(config).getJSONArray("outbounds").getJSONObject(0).getString("server") else "1.1.1.1"
            val base = filesDir.resolve("core").apply { mkdirs() }
            val working = base.resolve("work").apply { mkdirs() }
            val setup = SetupOptions().apply {
                basePath = base.absolutePath
                workingPath = working.absolutePath
                tempPath = cacheDir.absolutePath
                commandServerListenPort = 0
                debug = BuildConfig.DEBUG && diagnostics
                logMaxLines = 0
            }
            stage = "SETUP"
            Libbox.setup(setup)
            stage = "VALIDATE"
            Libbox.checkConfig(config)
            // Protect the UID while waiting for a physical network as well.
            // Trust/cache/config validation must precede arming the guardian.
            if (endpoint != null) main.post { if (generation.get() == ticket && recoveryAllowed) {
                armRecoveryService()
            } }
            val p = AndroidPlatform(this)
            platform = p
            stage = "PREPARE_NETWORK"
            p.prepareNetwork { generation.get() != ticket }
            if (generation.get() != ticket) { closeEngine(); return }
            val handler = object : CommandServerHandler {
                override fun serviceStop() { requestStop() }
                override fun serviceReload() { throw IOException("Reload unavailable in lab") }
                override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
                override fun setSystemProxyEnabled(enabled: Boolean) { throw IOException("System proxy is forbidden") }
                override fun writeDebugMessage(message: String?) {
                    if (!BuildConfig.DEBUG || !diagnostics) return
                    val text = message.orEmpty().lowercase()
                    val code = when {
                        "protect" in text -> "SOCKET_PROTECTION"
                        "network interface" in text || "updated interface" in text -> "INTERFACE"
                        "network is unreachable" in text || "network unreachable" in text || "no route" in text -> "NO_ROUTE"
                        "reality" in text -> "REALITY"
                        "tls" in text || "handshake" in text -> "TLS"
                        "timeout" in text || "timed out" in text -> "TIMEOUT"
                        "refused" in text -> "REFUSED"
                        "context canceled" in text -> "CANCELLED"
                        "closed" in text -> "CLOSED"
                        "permission" in text -> "PERMISSION"
                        else -> "OTHER"
                    }
                    counters.computeIfAbsent(code) { AtomicInteger() }.incrementAndGet()
                }
            }
            stage = "CREATE_ENGINE"
            engine = Libbox.newCommandServer(handler, p)
            // CommandServer.start() opens a gRPC listener. Never call it.
            stage = "START_ENGINE"
            engine!!.startOrReloadService(config, OverrideOptions())
            if (generation.get() != ticket) {
                closeEngine()
                return
            }
            CoreStatus.error = null
            CoreStatus.nodeAddress = JSONObject(config).getJSONArray("outbounds").getJSONObject(0).getString("server")
            CoreStatus.savedProfileActive = endpoint != null
            CoreStatus.savedStartPending = false
            CoreStatus.phase = "CONNECTED"
            main.post { if (generation.get() == ticket && endpoint != null) {
                retryAttempt = 0
                armRecoveryService()
                monitorCache(ticket)
            } }
        } catch (failure: Exception) {
            recordStartFailure(stage, failure, profile)
            closeEngine()
            if (generation.get() == ticket) {
                CoreStatus.savedStartPending = false
                CoreStatus.phase = "FAILED"
                CoreStatus.error = if ((savedEndpoint != null || restoring) && stage == "COMPOSE")
                    "SAVED_START_FAILED_${CoreRuntime.failureCode(failure)}" else "ENGINE_START_FAILED_$stage"
                main.post { if (generation.get() == ticket) {
                    if (recoveryAllowed && endpoint != null && RecoveryPolicy.retryable(stage)) {
                        val delay = RecoveryPolicy.delayMillis(retryAttempt)
                        retryAttempt = (retryAttempt + 1).coerceAtMost(4)
                        main.postDelayed({ if (generation.get() == ticket && recoveryAllowed) {
                            CoreStatus.phase = "STARTING"; CoreStatus.savedStartPending = true
                            onWorker { startEngine(byteArrayOf(), ticket, false, false, endpoint) }
                        } }, delay)
                    } else {
                        recoveryAllowed = false
                        stopRecoveryService()
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    }
                } }
            }
        } finally {
            profile.fill(0)
        }
    }

    private fun monitorCache(ticket: Long) {
        main.postDelayed({ if (generation.get() == ticket && recoveryAllowed) {
            onWorker {
                try { CoreRuntime.profileStatus() }
                catch (failure: Exception) {
                    main.post { if (generation.get() == ticket) {
                        CoreStatus.error = "SAVED_PROFILE_INVALID_${CoreRuntime.failureCode(failure)}"
                        requestStop()
                    } }
                    return@onWorker
                }
                main.post { if (generation.get() == ticket && recoveryAllowed) monitorCache(ticket) }
            }
        } }, 30_000L)
    }

    internal fun protectionStatus(): JSONObject = JSONObject()
        .put("always_on_enabled", Build.VERSION.SDK_INT >= 29 && isAlwaysOn)
        .put("lockdown_enabled", Build.VERSION.SDK_INT >= 29 && isLockdownEnabled)
        .put("system_protection_known", Build.VERSION.SDK_INT >= 29)

    internal fun cancelRecovery() {
        generation.incrementAndGet()
        recoveryAllowed = false
        stopRecoveryService()
        main.removeCallbacksAndMessages(null)
    }

    private fun recordStartFailure(stage: String, failure: Exception, profile: ByteArray) {
        if (!BuildConfig.DEBUG) return
        try {
            if (profile.isEmpty()) {
                val target = filesDir.resolve("lab/engine-error.json")
                target.parentFile!!.mkdirs()
                target.writeText(JSONObject().put("stage", stage)
                    .put("exception", failure.javaClass.simpleName).toString(), Charsets.UTF_8)
                return
            }
            var message = failure.message.orEmpty()
            val input = JSONObject(String(profile, Charsets.UTF_8))
            val values = input.keys().asSequence().mapNotNull { input.opt(it) as? String }
                .filter { it.isNotEmpty() }.sortedByDescending { it.length }.toList()
            for (value in values) {
                val escaped = JSONObject.quote(value).removeSurrounding("\"")
                message = message.replace(escaped, "[redacted]", ignoreCase = true)
                    .replace(value, "[redacted]", ignoreCase = true)
            }
            val target = filesDir.resolve("lab/engine-error.json")
            target.parentFile!!.mkdirs()
            target.writeText(JSONObject().put("stage", stage)
                .put("exception", failure.javaClass.simpleName)
                .put("message", message.take(2048)).toString(), Charsets.UTF_8)
        } catch (_: Exception) { }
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
        synchronized(CoreStatus) {
            if (CoreStatus.activeService == null || CoreStatus.activeService === this) {
                CoreStatus.nodeAddress = null; CoreStatus.savedProfileActive = false
            }
        }
    }

    private fun stopRecoveryService() { stopService(Intent(this, VpnRecoveryService::class.java)) }

    private fun armRecoveryService() {
        try { startForegroundService(Intent(this, VpnRecoveryService::class.java)) }
        catch (_: RuntimeException) { CoreStatus.error = "RECOVERY_GUARD_UNAVAILABLE" }
    }

    private fun requestStop() { startService(Intent(this, NetodeVpnService::class.java).setAction(STOP)) }

    override fun onRevoke() {
        CoreFetch.cancelAll()
        CoreSession.cancelAll()
        cancelRecovery()
        onWorker { try { CoreRuntime.disableRecovery() } catch (_: Exception) {
            CoreStatus.error = "RECOVERY_STOP_STATE_UNAVAILABLE"
        } }
        if (BuildConfig.DEBUG) {
            try {
                val target = filesDir.resolve("lab/revoke-event.json")
                target.parentFile!!.mkdirs()
                target.writeText("{\"event\":\"SYSTEM_ON_REVOKE\"}", Charsets.UTF_8)
            } catch (_: Exception) { }
        }
        requestStop()
        super.onRevoke()
    }

    override fun onDestroy() {
        generation.incrementAndGet()
        recoveryAllowed = false
        main.removeCallbacksAndMessages(null)
        synchronized(CoreStatus) {
            if (CoreStatus.activeService === this) {
                CoreStatus.activeService = null; CoreStatus.savedStartPending = false
            }
        }
        worker.execute {
            closeEngine()
            synchronized(CoreStatus) {
                if (CoreStatus.activeService == null && CoreStatus.phase != "FAILED") CoreStatus.phase = "STOPPED"
            }
        }
        super.onDestroy()
    }
}
