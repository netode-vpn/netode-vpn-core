package xyz.netode.core

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import org.json.JSONObject
import xyz.netode.libbox.CommandServer
import xyz.netode.libbox.CommandServerHandler
import xyz.netode.libbox.Libbox
import xyz.netode.libbox.OverrideOptions
import xyz.netode.libbox.SetupOptions
import xyz.netode.libbox.SystemProxyStatus
import xyz.netode.netapi.Netapi
import java.io.IOException
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

internal data class TunConfiguration(val mtu: Int, val addresses: List<Pair<String, Int>>, val dns: String)

class NetodeVpnService : VpnService() {
    companion object {
        const val START_LAB = "xyz.netode.core.START_LAB"
        const val START_SAVED = "xyz.netode.core.START_SAVED"
        internal const val START_QUICK = "xyz.netode.core.START_QUICK"
        internal const val SWITCH_FROM = "switch_from"
        internal const val START_CLASSIC = "xyz.netode.core.START_CLASSIC"
        private const val APPLY_ROUTING = "xyz.netode.core.APPLY_ROUTING"
        internal const val RESTORE_SAVED = "xyz.netode.core.RESTORE_SAVED"
        internal const val PAUSE_VPN = "xyz.netode.core.PAUSE_VPN"
        internal const val RESUME_VPN = "xyz.netode.core.RESUME_VPN"
        internal const val ACTION_CAPTIVE_PORTAL_PAUSE = "xyz.netode.core.CAPTIVE_PORTAL_PAUSE"
        internal const val ACTION_PAUSE_TIMER_FIRED = "xyz.netode.core.PAUSE_TIMER_FIRED"
        internal const val EXTRA_PAUSE_MINUTES = "pause_minutes"
        internal const val EXTRA_PAUSE_TOKEN = "pause_token"
        const val ENDPOINT = "endpoint_id"
        const val STOP = "xyz.netode.core.STOP"
        const val PROFILE = "lab_profile"
        const val TEST_DNS = "lab_node_dns"
        const val TEST_DIAGNOSTICS = "lab_diagnostics"
        private const val PAUSE_ALARM_REQUEST_CODE = 301
        // Serialize destruction of an old service and startup of its replacement.
        private val engineWorker = Executors.newSingleThreadExecutor()
    }

    private val worker = engineWorker
    private val generation = AtomicLong()
    private val main = Handler(Looper.getMainLooper())
    private val pauseState = VpnPauseStateMachine()
    private lateinit var trafficMonitor: TrafficStatsMonitor
    private lateinit var captivePortalDetector: CaptivePortalDetector
    private var engine: CommandServer? = null
    @Volatile private var platform: AndroidPlatform? = null
    @Volatile internal var tun: ParcelFileDescriptor? = null
        private set
    @Volatile private var tunConfiguration: TunConfiguration? = null
    @Volatile internal var tunInstance: String? = null
        private set
    internal var dnsServer = "1.1.1.1"
    private var retryAttempt = 0
    @Volatile private var recoveryAllowed = false
    @Volatile internal var appRoutingSnapshot: CoreAppRouting.Snapshot? = null
    @Volatile internal var destinationRulesSnapshot: CoreDestinationRules.Snapshot? = null
        private set
    private var cloudRulesSnapshot: ByteArray = byteArrayOf()
    @Volatile private var networkSettingsSnapshot: CoreNetworkSettings.Snapshot? = null

    private val pauseTicker = object : Runnable {
        override fun run() {
            val snap = pauseState.snapshot()
            if (!snap.active) return
            val nowSec = System.currentTimeMillis() / 1000L
            if (nowSec >= snap.pauseUntilEpochSec) {
                resumeTunnel(expectedToken = snap.token)
                return
            }
            val remaining = pauseState.remainingMinutesRoundedUp(nowSec)
            VpnNotification.update(this@NetodeVpnService, ConnectionNotificationState.PAUSED, remaining)
            main.postDelayed(this, 30_000L)
        }
    }

    private data class ConnectionSettings(
        val apps: CoreAppRouting.Snapshot,
        val destinations: CoreDestinationRules.Snapshot,
        val network: CoreNetworkSettings.Snapshot,
    )

    private fun connectionSettings(): ConnectionSettings {
        val (apps, destinations) = CoreDestinationRules.connectionSnapshot(this)
        return ConnectionSettings(apps, destinations, CoreNetworkSettings.snapshot(this))
    }

    internal fun activeNetworkSettings(): Pair<Long, Int>? {
        val revision = networkSettingsSnapshot?.revision ?: return null
        val mtu = tunConfiguration?.mtu ?: return null
        return (revision to mtu).takeIf { CoreStatus.phase == "CONNECTED" }
    }

    override fun onCreate() {
        super.onCreate()
        CoreRuntime.initialize(this)
        CoreClassicImport.initialize(this)
        CoreMaintenance.schedule(this)
        trafficMonitor = TrafficStatsMonitor(main) { up, down ->
            if (CoreStatus.phase == "CONNECTED") {
                CoreStatus.uplinkBps = up
                CoreStatus.downlinkBps = down
            } else {
                CoreStatus.uplinkBps = 0L
                CoreStatus.downlinkBps = 0L
            }
        }
        captivePortalDetector = CaptivePortalDetector(this) { transition ->
            if (transition.newlyDetected && CoreStatus.phase in setOf("CONNECTED", "STARTING")) {
                captivePortalDetector.showNotification()
            } else if (transition.cleared) {
                val target = pauseState.consumeIfCaptivePortalOrigin()
                if (target != null) {
                    main.post { resumeTarget(target) }
                }
            }
        }
        captivePortalDetector.start()
        synchronized(CoreStatus) { CoreStatus.activeService = this }
    }

    internal fun onWorker(block: () -> Unit) {
        try { worker.execute(block) } catch (_: RejectedExecutionException) { }
    }

    internal fun installTun(descriptor: ParcelFileDescriptor, config: TunConfiguration) {
        tunConfiguration = config
        if (BuildConfig.DEBUG) tunInstance = UUID.randomUUID().toString()
        tun = descriptor
    }

    internal fun reuseTun(config: TunConfiguration): Int {
        val descriptor = tun
        check(protectionStatus().optBoolean("lockdown_enabled") && prepare(this) == null) {
            "VPN protection changed before attaching the retained TUN"
        }
        check(descriptor != null && descriptor.fileDescriptor.valid() && tunConfiguration == config) {
            "Retained TUN is unavailable or incompatible"
        }
        return descriptor.fd
    }

    internal fun pauseTunnelFromIpc(minutes: Int, fromCaptivePortal: Boolean = false): PauseStartResult {
        val target = currentPauseTarget() ?: error("VPN_NOT_CONNECTED")
        val nowSec = System.currentTimeMillis() / 1000L
        val lockdown = protectionStatus().optBoolean("lockdown_enabled")
        val result = pauseState.beginPause(minutes, nowSec, lockdown, target, fromCaptivePortal)
        main.post { applyPauseUiAndTeardown(result) }
        return result
    }

    private fun currentPauseTarget(): PauseResumeTarget? {
        pauseState.snapshot().target?.let { return it }
        CoreStatus.activeClassicTarget?.takeIf { CoreStatus.classicProfileActive }?.let {
            return PauseResumeTarget.Classic(it.profileId, it.revision, it.index)
        }
        CoreStatus.endpointID?.takeIf { CoreStatus.savedProfileActive }?.let {
            return PauseResumeTarget.Netode(it)
        }
        return null
    }

    private fun applyPauseUiAndTeardown(result: PauseStartResult) {
        val ticket = generation.incrementAndGet()
        recoveryAllowed = false
        stopRecoveryService()
        main.removeCallbacksAndMessages(null)
        trafficMonitor.stop()
        CoreStatus.savedStartPending = false
        CoreStatus.pauseUntil = result.pauseUntilEpochSec
        CoreStatus.connectStage = ""
        CoreStatus.uplinkBps = 0L
        CoreStatus.downlinkBps = 0L
        CoreStatus.connectedSince = 0L
        CoreStatus.phase = "PAUSED"
        val remaining = pauseState.remainingMinutesRoundedUp(System.currentTimeMillis() / 1000L)
        VpnNotification.show(this, ConnectionNotificationState.PAUSED, remaining)
        schedulePauseAlarm(result.pauseUntilEpochSec, result.token)
        main.postDelayed(pauseTicker, 30_000L)
        worker.execute {
            closeEngine()
            if (generation.get() == ticket && pauseState.snapshot().active) {
                CoreStatus.phase = "PAUSED"
            }
        }
    }

    private fun schedulePauseAlarm(untilEpochSec: Long, token: Long) {
        val alarmManager = getSystemService(AlarmManager::class.java) ?: return
        val pending = pauseAlarmPendingIntent(token)
        val delayMs = ((untilEpochSec * 1000L) - System.currentTimeMillis()).coerceAtLeast(1_000L)
        val triggerAtElapsed = SystemClock.elapsedRealtime() + delayMs
        try {
            if (Build.VERSION.SDK_INT >= 31 && !alarmManager.canScheduleExactAlarms()) {
                alarmManager.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAtElapsed, pending)
            } else {
                alarmManager.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAtElapsed, pending)
            }
        } catch (_: SecurityException) {
            runCatching {
                alarmManager.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAtElapsed, pending)
            }
        }
    }

    private fun cancelPauseAlarm() {
        val alarmManager = getSystemService(AlarmManager::class.java) ?: return
        val intent = Intent(this, VpnPauseAlarmReceiver::class.java).setAction(ACTION_PAUSE_TIMER_FIRED)
        val pending = PendingIntent.getBroadcast(
            this,
            PAUSE_ALARM_REQUEST_CODE,
            intent,
            PendingIntent.FLAG_NO_CREATE or PendingIntent.FLAG_IMMUTABLE,
        ) ?: return
        alarmManager.cancel(pending)
        pending.cancel()
    }

    private fun pauseAlarmPendingIntent(token: Long): PendingIntent {
        val intent = Intent(this, VpnPauseAlarmReceiver::class.java)
            .setAction(ACTION_PAUSE_TIMER_FIRED)
            .putExtra(EXTRA_PAUSE_TOKEN, token)
        return PendingIntent.getBroadcast(
            this,
            PAUSE_ALARM_REQUEST_CODE,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun resumeTunnel(expectedToken: Long? = null) {
        val target = if (expectedToken != null) {
            pauseState.consumeForTimer(expectedToken) ?: return
        } else {
            pauseState.consumeManualResume()
        }
        cancelPauseAlarm()
        main.removeCallbacks(pauseTicker)
        CoreStatus.pauseUntil = 0L
        if (target != null) {
            resumeTarget(target)
        } else if (CoreStatus.phase == "PAUSED") {
            startForegroundService(Intent(this, NetodeVpnService::class.java).setAction(START_QUICK))
        }
    }

    private fun resumeTarget(target: PauseResumeTarget) {
        cancelPauseAlarm()
        main.removeCallbacks(pauseTicker)
        CoreStatus.pauseUntil = 0L
        if (CoreSession.logoutInProgress) {
            CoreStatus.phase = "STOPPED"
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        if (prepare(this) != null) {
            CoreStatus.error = "CONSENT_REQUIRED"
            CoreStatus.phase = "STOPPED"
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        when (target) {
            is PauseResumeTarget.Netode -> {
                startForegroundService(
                    Intent(this, NetodeVpnService::class.java)
                        .setAction(START_SAVED)
                        .putExtra(ENDPOINT, target.endpointId),
                )
            }
            is PauseResumeTarget.Classic -> {
                startForegroundService(
                    Intent(this, NetodeVpnService::class.java)
                        .setAction(START_CLASSIC)
                        .putExtra("profile_id", target.profileId)
                        .putExtra("revision", target.revision)
                        .putExtra("index", target.index),
                )
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == PAUSE_VPN) {
            val minutes = intent.getIntExtra(EXTRA_PAUSE_MINUTES, 5)
            if (minutes in VpnPauseStateMachine.ALLOWED_MINUTES && CoreStatus.phase in setOf("CONNECTED", "PAUSED")) {
                runCatching { pauseTunnelFromIpc(minutes, fromCaptivePortal = false) }
            }
            return START_STICKY
        }
        if (intent?.action == ACTION_CAPTIVE_PORTAL_PAUSE) {
            captivePortalDetector.dismissNotification()
            if (CoreStatus.phase in setOf("CONNECTED", "PAUSED")) {
                runCatching { pauseTunnelFromIpc(5, fromCaptivePortal = true) }
            }
            captivePortalDetector.openSystemCaptivePortal()
            return START_STICKY
        }
        if (intent?.action == RESUME_VPN) {
            val token = intent.getLongExtra(EXTRA_PAUSE_TOKEN, -1L).takeIf { it > 0L }
            resumeTunnel(expectedToken = token)
            return START_STICKY
        }
        val quickStart = intent?.action == START_QUICK
        if (quickStart && CoreStatus.phase !in setOf("STOPPED", "FAILED", "PAUSED")) return START_STICKY
        val applyingRouting = intent?.action == APPLY_ROUTING
        val pendingRouting = if (applyingRouting) {
            if (CoreStatus.activeService !== this || CoreStatus.phase != "CONNECTED" ||
                (!CoreStatus.savedProfileActive && !CoreStatus.classicProfileActive) ||
                generation.get() != intent!!.getLongExtra("routing_ticket", -1) ||
                !protectionStatus().optBoolean("lockdown_enabled")
            ) return START_STICKY
            val snapshot = runCatching { connectionSettings() }.getOrNull() ?: return START_STICKY
            val expectedDestination = intent.getLongExtra("destination_revision", -1)
            val expectedNetwork = intent.getLongExtra("network_revision", -1)
            if (snapshot.apps.policy.revision != intent.getLongExtra("routing_revision", -1) ||
                (expectedDestination != -1L && snapshot.destinations.revision != expectedDestination) ||
                (expectedNetwork != -1L && snapshot.network.revision != expectedNetwork)
            ) return START_STICKY
            snapshot
        } else null
        val guardedRestore = intent?.action == RESTORE_SAVED
        if (guardedRestore && (CoreStatus.phase == "STOPPING" || CoreStatus.phase == "PAUSED" ||
                (CoreStatus.phase == "FAILED" && !recoveryAllowed))
        ) {
            stopRecoveryService()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        // An initial guardian bind or rebind must not reload a live/retrying engine.
        if (guardedRestore && recoveryAllowed) {
            VpnNotification.update(this, ConnectionNotificationState.fromCorePhase(CoreStatus.phase))
            return START_STICKY
        }
        val restoring = quickStart || guardedRestore || intent == null || intent.action == SERVICE_INTERFACE || intent.action == null
        val saved = intent?.action == START_SAVED || (applyingRouting && CoreStatus.savedProfileActive) || restoring
        val classic = intent?.action == START_CLASSIC || (applyingRouting && CoreStatus.classicProfileActive)
        if ((intent?.action == START_LAB && BuildConfig.DEBUG) || saved || classic) {
            if (CoreSession.logoutInProgress) {
                // A queued start must not replace the tunnel that logout is closing.
                if (CoreStatus.phase in setOf("STOPPED", "FAILED")) stopSelfResult(startId)
                return START_NOT_STICKY
            }
            val endpoint = if (applyingRouting && CoreStatus.savedProfileActive) CoreStatus.endpointID
            else if (intent?.action == START_SAVED) intent.getStringExtra(ENDPOINT) else null
            val switchFrom = intent?.takeIf { it.action == START_SAVED }?.getStringExtra(SWITCH_FROM)
            if (switchFrom != null && (CoreStatus.activeService !== this || CoreStatus.phase != "CONNECTED" ||
                    !CoreStatus.savedProfileActive || CoreStatus.endpointID != switchFrom || endpoint == switchFrom ||
                    !protectionStatus().optBoolean("lockdown_enabled"))
            ) return START_STICKY
            val profile = if (saved || classic) byteArrayOf() else intent?.getByteArrayExtra(PROFILE)
            val canRestoreAny = CoreRuntime.configured() || CoreClassicImport.hasAnyProfile()
            if (profile == null || (!saved && !classic && profile.size !in 1..4096) ||
                (intent?.action == START_SAVED && (endpoint.isNullOrEmpty() || endpoint.length > 64 || !CoreRuntime.configured())) ||
                prepare(this) != null ||
                (restoring && !canRestoreAny)
            ) {
                CoreStatus.error = "NO_PROFILE_OR_CONSENT"
                stopRecoveryService()
                stopSelf(startId)
                return START_NOT_STICKY
            }
            pauseState.cancel()
            cancelPauseAlarm()
            CoreStatus.pauseUntil = 0L
            VpnNotification.show(this, ConnectionNotificationState.STARTING)
            main.removeCallbacksAndMessages(null)
            retryAttempt = 0
            val sticky = saved || classic
            recoveryAllowed = sticky
            if (!sticky) stopRecoveryService()
            filesDir.resolve("lab/engine-error.json").delete()
            val ticket = generation.incrementAndGet()
            CoreStatus.error = null
            CoreStatus.vpnPermissionRevoked = false
            CoreStatus.connectStage = "RESOLVING"
            CoreStatus.phase = "STARTING"
            CoreStatus.savedStartPending = sticky
            val nodeDns = !saved && !classic && intent?.getBooleanExtra(TEST_DNS, false) == true
            val diagnostics = BuildConfig.DEBUG && ((!saved && !classic && intent?.getBooleanExtra(TEST_DIAGNOSTICS, false) == true) ||
                (sticky && filesDir.resolve("lab/counters.enabled").isFile))
            val selectSavedEndpoint = quickStart || (intent != null && (intent.action == SERVICE_INTERFACE || intent.action == null))
            val classicProfileId = if (classic) {
                if (applyingRouting) CoreStatus.activeClassicTarget?.profileId else intent?.getStringExtra("profile_id")
            } else null
            val revision = if (classic) {
                if (applyingRouting) CoreStatus.activeClassicTarget?.revision else intent?.getStringExtra("revision")
            } else null
            val index = if (classic) {
                if (applyingRouting) CoreStatus.activeClassicTarget?.index ?: -1 else intent?.getIntExtra("index", -1) ?: -1
            } else -1
            worker.execute {
                startEngine(
                    profile = profile,
                    ticket = ticket,
                    nodeDns = nodeDns,
                    diagnostics = diagnostics,
                    savedEndpoint = endpoint,
                    restoring = restoring,
                    selectSavedEndpoint = selectSavedEndpoint,
                    requireRecoveryIntent = guardedRestore,
                    requireLockdown = applyingRouting,
                    explicitClassic = if (classic) Triple(classicProfileId, revision, index) else null,
                    switchFrom = switchFrom,
                    pendingRouting = pendingRouting,
                )
            }
            return if (sticky) START_STICKY else START_NOT_STICKY
        } else if (intent?.action == STOP) {
            stopTunnel(startId)
        }
        return START_NOT_STICKY
    }

    @androidx.annotation.MainThread
    internal fun stopTunnel(startId: Int? = null) {
        CoreServers.cancelAll()
        pauseState.cancel()
        cancelPauseAlarm()
        val ticket = generation.incrementAndGet()
        recoveryAllowed = false
        stopRecoveryService()
        main.removeCallbacksAndMessages(null)
        trafficMonitor.stop()
        CoreStatus.pauseUntil = 0L
        CoreStatus.connectStage = ""
        CoreStatus.uplinkBps = 0L
        CoreStatus.downlinkBps = 0L
        CoreStatus.connectedSince = 0L
        CoreStatus.phase = "STOPPING"
        VpnNotification.update(this, ConnectionNotificationState.STOPPING)
        CoreStatus.savedStartPending = false
        worker.execute {
            try { CoreRuntime.disableRecovery() } catch (_: Exception) { CoreStatus.error = "RECOVERY_STOP_STATE_UNAVAILABLE" }
            runCatching { CoreClassicImport.clearRecoveryDesired() }
            closeEngine()
            if (generation.get() == ticket) CoreStatus.phase = "STOPPED"
            main.post {
                if (generation.get() == ticket) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    if (startId == null) stopSelf() else stopSelfResult(startId)
                }
            }
        }
    }

    private fun resolveRestoredTarget(
        selectSavedEndpoint: Boolean,
        requireRecoveryIntent: Boolean,
    ): Pair<String?, ClassicRecoveryTarget?> {
        val allowSystemFallback = !requireRecoveryIntent &&
            (selectSavedEndpoint || (Build.VERSION.SDK_INT >= 29 && isAlwaysOn))
        val netodeConfigured = CoreRuntime.configured()
        val netodeStatus = if (netodeConfigured) runCatching { CoreRuntime.profileStatus() }.getOrNull() else null
        val netodeHasProfile = netodeStatus != null && netodeStatus.optJSONArray("endpoint_ids")?.let { it.length() > 0 } == true
        val netodeRecoveryDesired = netodeStatus?.optBoolean("recovery_desired") == true
        val classicTarget = runCatching { CoreClassicImport.recoveryTarget(allowFallback = allowSystemFallback) }.getOrNull()
        val classicRecoveryDesired = runCatching { CoreClassicImport.isRecoveryDesired() }.getOrDefault(false)

        return when (
            val choice = ClassicRecoveryPolicy.chooseRecoveryTarget(
                netodeConfigured = netodeConfigured,
                netodeHasProfile = netodeHasProfile,
                netodeRecoveryDesired = netodeRecoveryDesired,
                activeProfileKind = CoreStatus.activeProfileKind,
                classicTarget = classicTarget,
                classicRecoveryDesired = classicRecoveryDesired,
                allowSystemFallback = allowSystemFallback,
            )
        ) {
            RecoveryChoice.Netode -> CoreRuntime.recoveryEndpoint(allowSystemFallback) to null
            is RecoveryChoice.Classic -> null to choice.target
            RecoveryChoice.None -> error(if (allowSystemFallback) "NO_SAVED_PROFILE" else "RECOVERY_DISABLED")
        }
    }

    private fun startEngine(
        profile: ByteArray,
        ticket: Long,
        nodeDns: Boolean,
        diagnostics: Boolean,
        savedEndpoint: String? = null,
        restoring: Boolean = false,
        selectSavedEndpoint: Boolean = false,
        requireRecoveryIntent: Boolean = false,
        requireLockdown: Boolean = false,
        explicitClassic: Triple<String?, String?, Int>? = null,
        switchFrom: String? = null,
        pendingRouting: ConnectionSettings? = null,
    ) {
        if (generation.get() != ticket) { profile.fill(0); return }
        if (requireLockdown && !protectionStatus().optBoolean("lockdown_enabled")) {
            if (generation.get() == ticket && CoreStatus.activeService === this) {
                CoreStatus.error = "APP_ROUTING_REQUIRES_LOCKDOWN"
                CoreStatus.savedStartPending = false
                CoreStatus.phase = "CONNECTED"
                CoreStatus.connectStage = "CONNECTED"
                VpnNotification.update(this, ConnectionNotificationState.RUNNING)
                main.post {
                    if (generation.get() == ticket && recoveryAllowed) {
                        armRecoveryService()
                        if (CoreStatus.savedProfileActive) monitorCache(ticket)
                    }
                }
            }
            profile.fill(0)
            return
        }
        var stage = "COMPOSE"
        var endpoint = savedEndpoint
        var classicTarget: ClassicRecoveryTarget? = null
        var oldEngineRetired = false
        var pendingPlatform: AndroidPlatform? = null
        val previousPhysical = platform?.selectedNetwork()
        try {
            if (switchFrom == null) {
                closeEngine()
                stage = "APP_ROUTING"
                val settings = pendingRouting ?: connectionSettings()
                appRoutingSnapshot = settings.apps
                destinationRulesSnapshot = settings.destinations
                networkSettingsSnapshot = settings.network
            } else {
                check(
                    CoreStatus.activeService === this && CoreStatus.endpointID == switchFrom &&
                        CoreStatus.savedProfileActive && tun != null && engine != null,
                ) { "SERVER_NETWORK_CHANGED" }
                check(protectionStatus().optBoolean("lockdown_enabled") && prepare(this) == null) {
                    "SWITCH_REQUIRES_LOCKDOWN"
                }
            }
            stage = "COMPOSE"
            CoreStatus.connectStage = "RESOLVING"
            if (restoring) {
                val (restoredEndpoint, restoredClassic) = resolveRestoredTarget(selectSavedEndpoint, requireRecoveryIntent)
                endpoint = restoredEndpoint
                classicTarget = restoredClassic
            }

            var importedConfig: String? = null
            if (explicitClassic != null) {
                val (profileId, revision, index) = explicitClassic
                if (!profileId.isNullOrEmpty() && index >= 0) {
                    val (cfg, target) = CoreClassicImport.configForProfile(profileId, index)
                    importedConfig = cfg
                    classicTarget = target
                } else {
                    val rev = checkNotNull(revision) { "CLASSIC_SUBSCRIPTION_CHANGED" }
                    importedConfig = CoreClassicImport.config(rev, index)
                    classicTarget = CoreClassicImport.targetFor(rev, index)
                }
                classicTarget?.let { CoreClassicImport.setRecoveryDesired(it.profileId, it.index, true) }
            } else if (classicTarget != null) {
                val (cfg, validatedTarget) = CoreClassicImport.configForProfile(classicTarget!!.profileId, classicTarget!!.index)
                importedConfig = cfg
                classicTarget = validatedTarget
                CoreClassicImport.setRecoveryDesired(validatedTarget.profileId, validatedTarget.index, true)
            }

            if (endpoint == null) {
                runCatching { CoreRuntime.disableRecovery() }
            } else {
                runCatching { CoreClassicImport.clearRecoveryDesired() }
            }

            val preview = switchFrom?.let { CoreRuntime.previewStart(checkNotNull(endpoint)) }
            val baseConfig = preview ?: importedConfig ?: if (endpoint != null)
                CoreRuntime.prepareStart(endpoint!!) { generation.get() != ticket }.first
            else Netapi.composeLabProfile(profile)
            if (generation.get() != ticket) {
                if (switchFrom == null) closeEngine()
                return
            }
            val canonicalProtocol = classicTarget?.protocol?.takeIf { it.isNotEmpty() }
                ?: ProtocolMetadataParser.canonicalProtocolFromConfig(baseConfig)
            CoreStatus.connectStage = when (canonicalProtocol) {
                "vless-reality-xhttp" -> "CHECKING_VLESS_XHTTP"
                "shadowtls-v3" -> "TRYING_SHADOWTLS"
                "hysteria2-salamander", "hysteria2" -> "TRYING_HYSTERIA2"
                "vless-reality-tcp", "vless" -> "CHECKING_VLESS"
                else -> "ESTABLISHING_TUN"
            }

            stage = "DESTINATION_ROUTING"
            val mode = checkNotNull(appRoutingSnapshot).policy.mode
            if (switchFrom == null && endpoint != null && mode == "except") {
                cloudRulesSnapshot = CoreRuntime.selectedRoutingPreset()
            }
            val networkSettings = checkNotNull(networkSettingsSnapshot)
            fun configureNetwork(lan: String = ""): String {
                val rules = checkNotNull(destinationRulesSnapshot).rules.toByteArray(Charsets.UTF_8)
                val routed = try {
                    if (endpoint != null || importedConfig != null || lan.isNotEmpty()) {
                        Netapi.applyTunnelNetwork(baseConfig, rules, mode == "strict", cloudRulesSnapshot, lan)
                    } else {
                        Netapi.applyDestinationRulesWithPreset(baseConfig, rules, mode == "strict", cloudRulesSnapshot)
                    }
                } finally { rules.fill(0) }
                if (networkSettings.mtu == 0 && !(BuildConfig.DEBUG && diagnostics)) return routed
                val parsed = JSONObject(routed)
                if (networkSettings.mtu != 0) {
                    val inbound = parsed.getJSONArray("inbounds").getJSONObject(0)
                    check(inbound.getString("type") == "tun")
                    inbound.put("mtu", networkSettings.mtu)
                }
                if (BuildConfig.DEBUG && diagnostics) parsed.put("log", JSONObject().put("level", "error"))
                return parsed.toString()
            }
            var config = configureNetwork()
            val counters = ConcurrentHashMap<String, AtomicInteger>()
            val errorDetails = ConcurrentHashMap<EngineErrorDetails.Code, AtomicInteger>()
            val networkDiagnostics = if (BuildConfig.DEBUG && diagnostics) NetworkDiagnostics() else null
            if (switchFrom == null) {
                CoreStatus.diagnostics = counters
                CoreStatus.errorDetails = errorDetails
                CoreStatus.networkDiagnostics = networkDiagnostics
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
            if (switchFrom == null) Libbox.setup(setup)
            stage = "VALIDATE"
            Libbox.checkConfig(config)
            if (endpoint != null || classicTarget != null) {
                main.post {
                    if (generation.get() == ticket && recoveryAllowed) {
                        armRecoveryService()
                    }
                }
            }
            val p = AndroidPlatform(this, networkDiagnostics, reuseTun = switchFrom != null)
            if (switchFrom == null) platform = p else pendingPlatform = p
            stage = "PREPARE_NETWORK"
            val allowLan = networkSettings.allowLan && mode != "strict"
            p.prepareNetwork(previousPhysical, preferDefault = allowLan) { generation.get() != ticket }
            if (generation.get() != ticket) {
                if (switchFrom == null) closeEngine()
                return
            }
            if (allowLan) {
                val lan = p.lanPrefixes()
                if (lan.isNotEmpty()) {
                    stage = "VALIDATE"
                    config = configureNetwork(lan)
                    Libbox.checkConfig(config)
                }
            }
            if (switchFrom != null) {
                stage = "SWITCH_VALIDATE"
                check(CoreRuntime.previewStart(checkNotNull(endpoint)) == preview) { "SERVER_PROFILE_CHANGED" }
                if (generation.get() != ticket) return
                check(protectionStatus().optBoolean("lockdown_enabled") && prepare(this) == null) {
                    "SWITCH_REQUIRES_LOCKDOWN"
                }
                oldEngineRetired = true
                closeEngine(keepTun = true)
                platform = p
                pendingPlatform = null
                CoreStatus.diagnostics = counters
                CoreStatus.errorDetails = errorDetails
                CoreStatus.networkDiagnostics = networkDiagnostics
            }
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
                    for (detail in EngineErrorDetails.classify(text)) {
                        errorDetails.computeIfAbsent(detail) { AtomicInteger() }.incrementAndGet()
                    }
                }
            }
            stage = "CREATE_ENGINE"
            CoreStatus.connectStage = "ESTABLISHING_TUN"
            engine = Libbox.newCommandServer(handler, p)
            // CommandServer.start() opens a gRPC listener. Never call it.
            stage = "START_ENGINE"
            engine!!.startOrReloadService(config, OverrideOptions())
            if (switchFrom != null && generation.get() == ticket) {
                stage = "SWITCH_COMMIT"
                CoreRuntime.prepareStart(checkNotNull(endpoint), expectedConfig = checkNotNull(preview)) {
                    generation.get() != ticket
                }
            }
            if (generation.get() != ticket) {
                closeEngine()
                return
            }
            val resolvedProtocol = canonicalProtocol.ifEmpty {
                ProtocolMetadataParser.canonicalProtocolFromConfig(config)
            }
            publishConnectedMetadata(endpoint, classicTarget, resolvedProtocol, config)
            CoreStatus.error = null
            CoreStatus.nodeAddress = JSONObject(config).getJSONArray("outbounds").getJSONObject(0).optString("server").takeIf { it.isNotEmpty() }
            CoreStatus.savedProfileActive = endpoint != null
            CoreStatus.classicProfileActive = classicTarget != null
            CoreStatus.endpointID = endpoint
            CoreStatus.activeClassicTarget = classicTarget
            CoreStatus.savedStartPending = false
            CoreStatus.connectedSince = System.currentTimeMillis() / 1000L
            CoreStatus.pauseUntil = 0L
            CoreStatus.connectStage = "CONNECTED"
            CoreStatus.phase = "CONNECTED"
            VpnNotification.update(this, ConnectionNotificationState.RUNNING)
            main.post {
                if (generation.get() == ticket) {
                    retryAttempt = 0
                    trafficMonitor.start()
                    if (endpoint != null || classicTarget != null) {
                        armRecoveryService()
                    }
                    if (endpoint != null) {
                        monitorCache(ticket)
                    }
                }
            }
        } catch (failure: Exception) {
            recordStartFailure(stage, failure, profile)
            if (switchFrom != null && !oldEngineRetired && engine != null && tun != null) {
                if (generation.get() == ticket && CoreStatus.activeService === this &&
                    CoreStatus.endpointID == switchFrom
                ) {
                    CoreStatus.error = "SERVER_SWITCH_FAILED_$stage"
                    CoreStatus.savedStartPending = false
                    CoreStatus.phase = "CONNECTED"
                    CoreStatus.connectStage = "CONNECTED"
                    VpnNotification.update(this, ConnectionNotificationState.RUNNING)
                    main.post { if (generation.get() == ticket && recoveryAllowed) monitorCache(ticket) }
                }
                return
            }
            closeEngine()
            if (generation.get() == ticket) {
                CoreStatus.savedStartPending = false
                CoreStatus.connectStage = ""
                CoreStatus.connectedSince = 0L
                CoreStatus.uplinkBps = 0L
                CoreStatus.downlinkBps = 0L
                CoreStatus.phase = "FAILED"
                CoreStatus.error = if ((savedEndpoint != null || restoring) && stage == "COMPOSE")
                    "SAVED_START_FAILED_${CoreRuntime.failureCode(failure)}" else "ENGINE_START_FAILED_$stage"
                val retryEndpoint = switchFrom ?: endpoint
                val retryClassic = classicTarget
                val canRetry = recoveryAllowed && (retryEndpoint != null || retryClassic != null) && RecoveryPolicy.retryable(stage)
                VpnNotification.update(
                    this,
                    if (canRetry) ConnectionNotificationState.RETRYING else ConnectionNotificationState.FAILED,
                )
                main.post {
                    if (generation.get() == ticket) {
                        if (canRetry) {
                            val delay = RecoveryPolicy.delayMillis(retryAttempt)
                            retryAttempt = (retryAttempt + 1).coerceAtMost(4)
                            main.postDelayed(
                                {
                                    if (generation.get() == ticket && recoveryAllowed) {
                                        CoreStatus.phase = "STARTING"
                                        CoreStatus.connectStage = "RESOLVING"
                                        CoreStatus.savedStartPending = true
                                        VpnNotification.update(this, ConnectionNotificationState.STARTING)
                                        onWorker {
                                            if (retryClassic != null) {
                                                startEngine(
                                                    byteArrayOf(),
                                                    ticket,
                                                    false,
                                                    false,
                                                    explicitClassic = Triple(retryClassic.profileId, retryClassic.revision, retryClassic.index),
                                                )
                                            } else {
                                                startEngine(byteArrayOf(), ticket, false, false, retryEndpoint)
                                            }
                                        }
                                    }
                                },
                                delay,
                            )
                        } else {
                            recoveryAllowed = false
                            stopRecoveryService()
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                        }
                    }
                }
            }
        } finally {
            pendingPlatform?.close()
            profile.fill(0)
        }
    }

    private fun publishConnectedMetadata(
        endpoint: String?,
        classicTarget: ClassicRecoveryTarget?,
        protocol: String,
        configJson: String,
    ) {
        if (classicTarget != null) {
            CoreStatus.activeProfileKind = "classic"
            CoreStatus.activeProfileId = classicTarget.profileId
            CoreStatus.activeProfileTitle = classicTarget.title
            CoreStatus.activeServerName = classicTarget.serverName
            CoreStatus.activeServerCountry = classicTarget.serverCountry
            CoreStatus.activeProtocol = protocol
            return
        }
        if (endpoint != null) {
            val session = runCatching { CoreSession.summary() }.getOrNull()
            val guest = session?.optBoolean("guest_active") == true
            val inventory = runCatching { CoreSession.subscriptionSummary(inventory = true) }.getOrNull()
            val subId = inventory?.optJSONObject("snapshot")?.optString("selected_subscription_id").orEmpty()
                .takeUnless { it == "null" }.orEmpty()
            var serverName: String = endpoint
            var serverCountry = ""
            runCatching {
                val hosts = CoreRuntime.profileStatus().optJSONArray("hosts")
                if (hosts != null) {
                    for (i in 0 until hosts.length()) {
                        val host = hosts.getJSONObject(i)
                        val ids = host.optJSONArray("endpoint_ids") ?: continue
                        val matches = (0 until ids.length()).any { ids.optString(it) == endpoint }
                        if (matches) {
                            serverName = host.optString("name", "").ifEmpty { endpoint }
                            serverCountry = host.optString("country", "")
                            break
                        }
                    }
                }
            }
            CoreStatus.activeProfileKind = if (guest) "netode_link" else "account"
            CoreStatus.activeProfileId = subId.ifEmpty { endpoint }
            CoreStatus.activeProfileTitle = "Netode"
            CoreStatus.activeServerName = serverName
            CoreStatus.activeServerCountry = serverCountry
            CoreStatus.activeProtocol = protocol
            return
        }
        CoreStatus.activeProfileKind = "none"
        CoreStatus.activeProfileId = ""
        CoreStatus.activeProfileTitle = ""
        CoreStatus.activeServerName = runCatching {
            JSONObject(configJson).getJSONArray("outbounds").getJSONObject(0).optString("tag", "")
        }.getOrDefault("")
        CoreStatus.activeServerCountry = ""
        CoreStatus.activeProtocol = protocol
    }

    private fun monitorCache(ticket: Long) {
        main.postDelayed(
            {
                if (generation.get() == ticket && recoveryAllowed && CoreStatus.savedProfileActive) {
                    onWorker {
                        try {
                            val profile = CoreRuntime.profileStatus().getJSONArray("endpoint_ids")
                            check((0 until profile.length()).any { profile.getString(it) == CoreStatus.endpointID }) { "NO_SAVED_PROFILE" }
                        } catch (failure: Exception) {
                            main.post {
                                if (generation.get() == ticket) {
                                    CoreStatus.error = "SAVED_PROFILE_INVALID_${CoreRuntime.failureCode(failure)}"
                                    requestStop()
                                }
                            }
                            return@onWorker
                        }
                        main.post { if (generation.get() == ticket && recoveryAllowed) monitorCache(ticket) }
                    }
                }
            },
            30_000L,
        )
    }

    internal fun systemOwnsConnection(): Boolean = Build.VERSION.SDK_INT >= 29 && (isAlwaysOn || isLockdownEnabled)

    internal fun protectionStatus(): JSONObject = JSONObject()
        .put("always_on_enabled", Build.VERSION.SDK_INT >= 29 && isAlwaysOn)
        .put("lockdown_enabled", Build.VERSION.SDK_INT >= 29 && isLockdownEnabled)
        .put("system_protection_known", Build.VERSION.SDK_INT >= 29)

    internal fun physicalNetwork(): android.net.Network? = platform?.selectedNetwork()

    internal fun cancelRecovery() {
        pauseState.cancel()
        cancelPauseAlarm()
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
                target.writeText(
                    JSONObject().put("stage", stage)
                        .put("exception", failure.javaClass.simpleName).toString(),
                    Charsets.UTF_8,
                )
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
            target.writeText(
                JSONObject().put("stage", stage)
                    .put("exception", failure.javaClass.simpleName)
                    .put("message", message.take(2048)).toString(),
                Charsets.UTF_8,
            )
        } catch (_: Exception) { }
    }

    private fun closeEngine(keepTun: Boolean = false) {
        val closing = engine
        engine = null
        try {
            if (keepTun) {
                try { closing?.closeService() } finally { closing?.close() }
            } else {
                try { closing?.closeService() } catch (_: Exception) { }
                try { closing?.close() } catch (_: Exception) { }
            }
        } finally {
            try { platform?.close() } finally {
                platform = null
                if (!keepTun) {
                    try { tun?.close() } catch (_: IOException) { }
                    tun = null
                    tunConfiguration = null
                    tunInstance = null
                    appRoutingSnapshot = null
                    destinationRulesSnapshot = null
                    networkSettingsSnapshot = null
                    cloudRulesSnapshot.fill(0)
                    cloudRulesSnapshot = byteArrayOf()
                }
            }
        }
        synchronized(CoreStatus) {
            if (CoreStatus.activeService == null || CoreStatus.activeService === this) {
                CoreStatus.endpointID = null
                CoreStatus.nodeAddress = null
                CoreStatus.savedProfileActive = false
                CoreStatus.classicProfileActive = false
                CoreStatus.activeClassicTarget = null
                CoreStatus.uplinkBps = 0L
                CoreStatus.downlinkBps = 0L
                CoreStatus.connectedSince = 0L
            }
        }
    }

    private fun stopRecoveryService() { stopService(Intent(this, VpnRecoveryService::class.java)) }

    internal fun reloadAppRouting(revision: Long, destinationRevision: Long = -1, networkRevision: Long = -1) {
        val ticket = generation.get()
        startForegroundService(
            Intent(this, NetodeVpnService::class.java).setAction(APPLY_ROUTING)
                .putExtra("routing_revision", revision)
                .putExtra("routing_ticket", ticket)
                .putExtra("destination_revision", destinationRevision)
                .putExtra("network_revision", networkRevision),
        )
    }

    internal fun debugResetNetwork(): String {
        if (!BuildConfig.DEBUG) return "UNSUPPORTED_OPERATION"
        if (CoreStatus.activeService !== this || CoreStatus.phase != "CONNECTED") return "RESET_NOT_CONNECTED"
        val ticket = generation.get()
        val task = FutureTask {
            if (!BuildConfig.DEBUG) return@FutureTask "UNSUPPORTED_OPERATION"
            when {
                generation.get() != ticket || CoreStatus.activeService !== this || CoreStatus.phase != "CONNECTED" -> "RESET_STALE_ENGINE"
                !filesDir.resolve("lab/counters.enabled").isFile || CoreStatus.networkDiagnostics == null -> "RESET_DIAGNOSTICS_REQUIRED"
                !protectionStatus().optBoolean("lockdown_enabled") -> "RESET_LOCKDOWN_REQUIRED"
                engine == null -> "RESET_NOT_CONNECTED"
                else -> { engine!!.resetNetwork(); "NETWORK_RESET_COMPLETED" }
            }
        }
        worker.execute(task)
        return try {
            task.get(5, TimeUnit.SECONDS)
        } catch (_: TimeoutException) {
            task.cancel(false)
            "RESET_TIMEOUT_INDETERMINATE"
        } catch (_: InterruptedException) {
            task.cancel(false)
            Thread.currentThread().interrupt()
            "RESET_INTERRUPTED_INDETERMINATE"
        } catch (_: Exception) {
            "RESET_FAILED"
        }
    }

    private fun armRecoveryService() {
        try { startForegroundService(Intent(this, VpnRecoveryService::class.java)) }
        catch (_: RuntimeException) { CoreStatus.error = "RECOVERY_GUARD_UNAVAILABLE" }
    }

    private fun requestStop() { startService(Intent(this, NetodeVpnService::class.java).setAction(STOP)) }

    override fun onRevoke() {
        CoreFetch.cancelAll()
        CoreSession.cancelAll()
        cancelRecovery()
        CoreStatus.vpnPermissionRevoked = true
        onWorker {
            try { CoreRuntime.disableRecovery() } catch (_: Exception) {
                CoreStatus.error = "RECOVERY_STOP_STATE_UNAVAILABLE"
            }
            runCatching { CoreClassicImport.clearRecoveryDesired() }
        }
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
        pauseState.cancel()
        cancelPauseAlarm()
        generation.incrementAndGet()
        recoveryAllowed = false
        main.removeCallbacksAndMessages(null)
        if (::trafficMonitor.isInitialized) trafficMonitor.stop()
        if (::captivePortalDetector.isInitialized) captivePortalDetector.stop()
        synchronized(CoreStatus) {
            if (CoreStatus.activeService === this) {
                CoreStatus.activeService = null
                CoreStatus.savedStartPending = false
                CoreStatus.pauseUntil = 0L
                CoreStatus.connectStage = ""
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
