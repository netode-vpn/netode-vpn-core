package xyz.netode.core

import android.net.Network
import org.json.JSONObject
import xyz.netode.libbox.CommandServer
import xyz.netode.libbox.CommandServerHandler
import xyz.netode.libbox.Libbox
import xyz.netode.libbox.OverrideOptions
import xyz.netode.libbox.SetupOptions
import xyz.netode.libbox.SystemProxyStatus
import xyz.netode.netapi.Netapi
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

internal object TunnelEngineFactory {
    fun create(): TunnelEngineAdapter = SingboxTunnelEngineAdapter()

    fun runSelfTest(): String {
        check(Netapi.engineName() == "singbox")
        check(Netapi.version().isNotEmpty())
        val fixture = """{"server":"192.0.2.1","port":443,"uuid":"00112233-4455-6677-8899-aabbccddeeff","server_name":"example.com","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"abcd"}"""
        Libbox.checkConfig(Netapi.composeLabProfile(fixture.toByteArray()))
        var rejected = false
        try { Netapi.composeLabProfile("{\"inbounds\":[]}".toByteArray()) }
        catch (_: Exception) { rejected = true }
        check(rejected)
        return "SELF_TEST_PASSED"
    }
}

/** GPLv3 sing-box engine adapter compiled ONLY in the `singbox` flavor. */
internal class SingboxTunnelEngineAdapter : TunnelEngineAdapter {
    @Volatile private var engine: CommandServer? = null
    @Volatile private var platform: AndroidPlatform? = null

    override fun physicalNetwork(): Network? = platform?.selectedNetwork()

    override fun isRunning(): Boolean = engine != null

    override fun resetNetwork() {
        engine?.resetNetwork()
    }

    override fun stats(): EngineStatsSample? = null

    override fun start(request: TunnelStartRequest): TunnelStartResult {
        var stage = "COMPOSE"
        var oldEngineRetired = false
        var pendingPlatform: AndroidPlatform? = null
        val service = request.service
        var classicTarget = request.classicTarget
        val endpoint = request.endpointId
        val switchFrom = request.switchFrom
        try {
            request.onStageChanged("RESOLVING")
            var importedConfig: String? = null
            if (request.explicitClassic != null) {
                val (profileId, revision, index) = request.explicitClassic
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
                val (cfg, validatedTarget) = CoreClassicImport.configForProfile(classicTarget.profileId, classicTarget.index)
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
            val baseConfig = preview ?: importedConfig ?: if (endpoint != null) {
                CoreRuntime.prepareStart(endpoint, cancelled = request.isCancelled).first
            } else {
                Netapi.composeLabProfile(request.profileBytes)
            }
            if (request.isCancelled()) {
                if (switchFrom == null) close()
                throw TunnelStageException("CANCELLED", IOException("START_CANCELLED"))
            }

            val canonicalProtocol = classicTarget?.protocol?.takeIf { it.isNotEmpty() }
                ?: ProtocolMetadataParser.canonicalProtocolFromConfig(baseConfig)
            request.onStageChanged(
                when (canonicalProtocol) {
                    "vless-reality-xhttp" -> "CHECKING_VLESS_XHTTP"
                    "shadowtls-v3" -> "TRYING_SHADOWTLS"
                    "hysteria2-salamander", "hysteria2" -> "TRYING_HYSTERIA2"
                    "vless-reality-tcp", "vless" -> "CHECKING_VLESS"
                    else -> "ESTABLISHING_TUN"
                },
            )

            stage = "DESTINATION_ROUTING"
            val mode = request.appRouting.policy.mode
            val networkSettings = request.networkSettings
            val lanProxyEnabled = networkSettings.lanProxyEnabled
            val lanProxyPort = networkSettings.lanProxyPort
            fun configureNetwork(lan: String = ""): String {
                val rules = request.destinationRules.rules.toByteArray(Charsets.UTF_8)
                val russianDirect = mode != "strict" && networkSettings.russianSitesDirect
                val cloudPreset = if (russianDirect) request.cloudRulesPreset else null
                val routed = try {
                    if (endpoint != null || importedConfig != null || lan.isNotEmpty() || lanProxyEnabled) {
                        Netapi.applyTunnelNetworkV3(
                            baseConfig,
                            rules,
                            mode == "strict",
                            cloudPreset,
                            lan,
                            russianDirect,
                            lanProxyEnabled,
                            lanProxyPort,
                        )
                    } else {
                        Netapi.applyDestinationRulesWithPreset(baseConfig, rules, mode == "strict", cloudPreset)
                    }
                } finally { rules.fill(0) }
                if (networkSettings.mtu == 0 && !(BuildConfig.DEBUG && request.diagnostics)) return routed
                val parsed = JSONObject(routed)
                if (networkSettings.mtu != 0) {
                    val inbound = parsed.getJSONArray("inbounds").getJSONObject(0)
                    check(inbound.getString("type") == "tun")
                    inbound.put("mtu", networkSettings.mtu)
                }
                if (BuildConfig.DEBUG && request.diagnostics) parsed.put("log", JSONObject().put("level", "error"))
                return parsed.toString()
            }

            var config = configureNetwork()
            val counters = ConcurrentHashMap<String, AtomicInteger>()
            val errorDetails = ConcurrentHashMap<EngineErrorDetails.Code, AtomicInteger>()
            val networkDiagnostics = if (BuildConfig.DEBUG && request.diagnostics) NetworkDiagnostics() else null
            if (switchFrom == null) {
                CoreStatus.diagnostics = counters
                CoreStatus.errorDetails = errorDetails
                CoreStatus.networkDiagnostics = networkDiagnostics
            }
            service.dnsServer = if (request.nodeDns) {
                JSONObject(config).getJSONArray("outbounds").getJSONObject(0).getString("server")
            } else {
                tunPeerDns(config)
            }

            val base = service.filesDir.resolve("core").apply { mkdirs() }
            val working = base.resolve("work").apply { mkdirs() }
            val setup = SetupOptions().apply {
                basePath = base.absolutePath
                workingPath = working.absolutePath
                tempPath = service.cacheDir.absolutePath
                commandServerListenPort = 0
                debug = BuildConfig.DEBUG && request.diagnostics
                logMaxLines = 0
            }
            stage = "SETUP"
            if (switchFrom == null) Libbox.setup(setup)
            stage = "VALIDATE"
            Libbox.checkConfig(config)
            if (endpoint != null || classicTarget != null) {
                request.onValidatedForRecovery()
            }

            val p = AndroidPlatform(service, networkDiagnostics, reuseTun = switchFrom != null)
            if (switchFrom == null) platform = p else pendingPlatform = p
            stage = "PREPARE_NETWORK"
            val allowLan = networkSettings.allowLan && mode != "strict"
            p.prepareNetwork(request.previousPhysical, preferDefault = allowLan, cancelled = request.isCancelled)
            if (request.isCancelled()) {
                if (switchFrom == null) close()
                throw TunnelStageException("CANCELLED", IOException("START_CANCELLED"))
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
                if (request.isCancelled()) throw TunnelStageException("CANCELLED", IOException("START_CANCELLED"))
                check(service.protectionStatus().optBoolean("lockdown_enabled") && android.net.VpnService.prepare(service) == null) {
                    "SWITCH_REQUIRES_LOCKDOWN"
                }
                oldEngineRetired = true
                close(keepTun = true)
                platform = p
                pendingPlatform = null
                CoreStatus.diagnostics = counters
                CoreStatus.errorDetails = errorDetails
                CoreStatus.networkDiagnostics = networkDiagnostics
            }

            val handler = object : CommandServerHandler {
                override fun serviceStop() { request.onRequestStop() }
                override fun serviceReload() { throw IOException("Reload unavailable in lab") }
                override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
                override fun setSystemProxyEnabled(enabled: Boolean) { throw IOException("System proxy is forbidden") }
                override fun writeDebugMessage(message: String?) {
                    if (!BuildConfig.DEBUG || !request.diagnostics) return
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
            request.onStageChanged("ESTABLISHING_TUN")
            engine = Libbox.newCommandServer(handler, p)
            // CommandServer.start() opens a gRPC listener. Never call it.
            stage = "START_ENGINE"
            engine!!.startOrReloadService(config, OverrideOptions())
            if (switchFrom != null && !request.isCancelled()) {
                stage = "SWITCH_COMMIT"
                CoreRuntime.prepareStart(checkNotNull(endpoint), expectedConfig = checkNotNull(preview), cancelled = request.isCancelled)
            }
            if (request.isCancelled()) {
                close()
                throw TunnelStageException("CANCELLED", IOException("START_CANCELLED"))
            }

            val resolvedProtocol = canonicalProtocol.ifEmpty {
                ProtocolMetadataParser.canonicalProtocolFromConfig(config)
            }
            val parsedOutbound = JSONObject(config).getJSONArray("outbounds").getJSONObject(0)
            return TunnelStartResult(
                nodeAddress = parsedOutbound.optString("server").takeIf { it.isNotEmpty() },
                canonicalProtocol = resolvedProtocol,
                activeServerFallbackName = parsedOutbound.optString("tag", ""),
                resolvedClassicTarget = classicTarget,
                lanProxyActive = lanProxyEnabled,
                lanProxyPort = if (lanProxyEnabled) lanProxyPort else 0,
            )
        } catch (failure: TunnelStageException) {
            throw failure
        } catch (failure: Exception) {
            if (switchFrom != null && !oldEngineRetired && engine != null && service.tun != null) {
                throw TunnelStageException("SWITCH_RETAINED_$stage", failure)
            }
            throw TunnelStageException(stage, failure)
        } finally {
            pendingPlatform?.close()
        }
    }

    override fun close(keepTun: Boolean) {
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
            }
        }
    }
}
