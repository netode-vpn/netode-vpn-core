package xyz.netode.core

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import org.json.JSONObject
import xyz.netode.netapi.Netapi
import xyz.netode.netapi.TunnelPlatform
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.security.KeyStore
import java.util.Base64
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

internal object TunnelEngineFactory {
    fun create(): TunnelEngineAdapter = XrayTunnelEngineAdapter()

    fun runSelfTest(): String {
        check(Netapi.engineName() == "xray")
        val caps = NativeEngineInfo.engineCapabilitiesJson()
        val hasVless = (0 until caps.length()).any { caps.optString(it) == "vless-reality-tcp" }
        check(hasVless)
        val validNeutral = """{"profile_kind":"classic","profile_id":"self-test","outbound":{"tag":"proxy","protocol":"vless-reality-tcp","server":"192.0.2.1","port":443,"vless":{"uuid":"00112233-4455-6677-8899-aabbccddeeff","flow":"xtls-rprx-vision"},"tls":{"enabled":true,"server_name":"example.com","fingerprint":"chrome","reality":{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"abcd"}}},"dns":{"fakeip_enabled":true,"fakeip_ipv4_range":"198.18.0.0/15","direct_resolver":"local","tunnel_resolver":"https://dns.google/dns-query"},"routing":{"reject_ipv6":true},"mtu":1280,"allow_lan":false,"strict_mode":true,"tun_address":"100.88.14.1/30"}"""
        Netapi.checkNeutralConfig(validNeutral.toByteArray(Charsets.UTF_8))
        var rejected = false
        try { Netapi.checkNeutralConfig("{\"mtu\":0}".toByteArray(Charsets.UTF_8)) }
        catch (_: Exception) { rejected = true }
        check(rejected)
        return "SELF_TEST_PASSED"
    }
}

/**
 * MPL-2.0 Xray-core tunnel adapter compiled ONLY in the `xray` flavor.
 * Uses only `xyz.netode.netapi.*` + Android `VpnService`.
 */
internal class XrayTunnelEngineAdapter : TunnelEngineAdapter {
    private val lock = Any()
    @Volatile private var running = false
    @Volatile private var selectedNetwork: Network? = null
    @Volatile private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var connectivityManager: ConnectivityManager? = null
    @Volatile private var networkThread: HandlerThread? = null

    override fun physicalNetwork(): Network? = selectedNetwork

    override fun isRunning(): Boolean = running

    override fun resetNetwork() {
        // Xray dials fresh protected sockets on the currently tracked physical network.
    }

    override fun stats(): EngineStatsSample? {
        if (!running) return null
        val raw = runCatching { Netapi.engineTunnelStats() }.getOrNull() ?: return null
        return NativeEngineInfo.parseEngineStats(raw)
    }

    override fun start(request: TunnelStartRequest): TunnelStartResult {
        var stage = "COMPOSE"
        val service = request.service
        var classicTarget = request.classicTarget
        val endpoint = request.endpointId
        try {
            request.onStageChanged("RESOLVING")
            val mode = request.appRouting.policy.mode
            val strictMode = mode == "strict"
            val allowLan = request.networkSettings.allowLan && !strictMode
            val lanProxyEnabled = request.networkSettings.lanProxyEnabled
            val lanProxyPort = request.networkSettings.lanProxyPort
            val requestedMtu = request.networkSettings.mtu.takeIf { it in 1280..1500 } ?: 1280
            val customRulesBytes = request.destinationRules.rules.toByteArray(Charsets.UTF_8)
            val ruDirect = !strictMode && request.networkSettings.russianSitesDirect

            val neutralBytes: ByteArray = try {
                when {
                    request.explicitClassic != null -> {
                        val (profileId, revision, index) = request.explicitClassic
                        val (neutral, target) = CoreClassicImport.composeNeutralConfig(
                            profileId = profileId,
                            revision = revision,
                            index = index,
                            mtu = requestedMtu,
                            allowLan = allowLan,
                            strictMode = strictMode,
                            customRulesJson = customRulesBytes,
                            ruDirect = ruDirect,
                            lanProxyEnabled = lanProxyEnabled,
                            lanProxyPort = lanProxyPort,
                        )
                        classicTarget = target
                        CoreClassicImport.setRecoveryDesired(target.profileId, target.index, true)
                        neutral
                    }
                    classicTarget != null -> {
                        val (neutral, target) = CoreClassicImport.composeNeutralConfig(
                            profileId = classicTarget.profileId,
                            revision = classicTarget.revision,
                            index = classicTarget.index,
                            mtu = requestedMtu,
                            allowLan = allowLan,
                            strictMode = strictMode,
                            customRulesJson = customRulesBytes,
                            ruDirect = ruDirect,
                            lanProxyEnabled = lanProxyEnabled,
                            lanProxyPort = lanProxyPort,
                        )
                        classicTarget = target
                        CoreClassicImport.setRecoveryDesired(target.profileId, target.index, true)
                        neutral
                    }
                    endpoint != null -> {
                        runCatching { CoreClassicImport.clearRecoveryDesired() }
                        CoreRuntime.composeProfileNeutralConfig(
                            endpoint = endpoint,
                            mtu = requestedMtu,
                            allowLan = allowLan,
                            strictMode = strictMode,
                            customRulesJson = customRulesBytes,
                            ruDirect = ruDirect,
                            lanProxyEnabled = lanProxyEnabled,
                            lanProxyPort = lanProxyPort,
                            cancelled = request.isCancelled,
                        )
                    }
                    else -> error("NO_SAVED_PROFILE")
                }
            } finally {
                customRulesBytes.fill(0)
            }

            if (endpoint == null) {
                runCatching { CoreRuntime.disableRecovery() }
            }

            if (request.isCancelled()) {
                neutralBytes.fill(0)
                throw TunnelStageException("CANCELLED", IOException("START_CANCELLED"))
            }

            val parsedNeutral = JSONObject(String(neutralBytes, Charsets.UTF_8))
            val outboundObj = parsedNeutral.optJSONObject("outbound")
            val canonicalProtocol = outboundObj?.optString("protocol").orEmpty()
                .ifEmpty { classicTarget?.protocol.orEmpty() }
            val nodeServer = outboundObj?.optString("server").orEmpty().takeIf { it.isNotEmpty() }
            val fallbackTag = outboundObj?.optString("tag").orEmpty()
            val mtu = parsedNeutral.optInt("mtu", requestedMtu).coerceIn(1280, 1500)
            val tunHostIp = parsedNeutral.optString("tun_address", "")
                .substringBefore('/')
                .takeIf { TunAddressGenerator.isValidRfc6598Slash30Host(it) }
                ?: TunAddressGenerator.randomRfc6598HostIp()
            val tunAddressCidr = "$tunHostIp/30"

            stage = "VALIDATE"
            Netapi.checkNeutralConfig(neutralBytes)
            if (endpoint != null || classicTarget != null) {
                request.onValidatedForRecovery()
            }

            stage = "PREPARE_NETWORK"
            val physical = preparePhysicalNetwork(service, request.previousPhysical, request.isCancelled)
            if (request.isCancelled()) {
                neutralBytes.fill(0)
                throw TunnelStageException("CANCELLED", IOException("START_CANCELLED"))
            }

            stage = "CREATE_ENGINE"
            request.onStageChanged("ESTABLISHING_TUN")
            val builder = service.Builder()
                .setSession("Netode VPN")
                .setMtu(mtu)
                .setBlocking(false)
                .setUnderlyingNetworks(arrayOf(physical))
            if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
            builder.addAddress(tunHostIp, 30)
            builder.addAddress("fd00:6e65:746f::1", 126)
            builder.addRoute("0.0.0.0", 0)
            builder.addRoute("::", 0)
            // FakeIP DNS inside 198.18.0.0/15 — never raw external UDP/TCP 53.
            builder.addDnsServer("198.18.0.2")
            CoreAppRouting.apply(builder, service, request.appRouting)
            val descriptor = builder.establish() ?: throw IOException("VPN consent unavailable")
            service.installTun(
                descriptor,
                TunConfiguration(mtu, listOf(tunHostIp to 30, "fd00:6e65:746f::1" to 126), "198.18.0.2"),
            )

            val systemCAs = loadSystemCertificatesPem()
            val platformBridge = object : TunnelPlatform {
                override fun protectFD(fd: Int) {
                    if (!service.protect(fd)) throw IOException("Socket protection failed")
                    val net = selectedNetwork ?: return
                    ParcelFileDescriptor.fromFd(fd).use { dup ->
                        net.bindSocket(dup.fileDescriptor)
                    }
                }

                override fun bindCurrentFD(fd: Int) {
                    if (!service.protect(fd)) throw IOException("Socket protection failed")
                    val net = selectedNetwork ?: return
                    ParcelFileDescriptor.fromFd(fd).use { dup ->
                        net.bindSocket(dup.fileDescriptor)
                    }
                }

                override fun resolveHost(host: String): String {
                    val net = selectedNetwork ?: throw IOException("Physical network unavailable")
                    val addrs = net.getAllByName(host)
                    val v4 = addrs.filterIsInstance<Inet4Address>()
                        .filter { addr ->
                            val b = addr.address
                            // Never return FakeIP (198.18.0.0/15) back into outbound dialer.
                            !((b[0].toInt() and 0xFF) == 198 && (b[1].toInt() and 0xFE) == 18)
                        }
                        .mapNotNull { it.hostAddress }
                    val v6 = addrs.filterIsInstance<Inet6Address>()
                        .mapNotNull { it.hostAddress?.substringBefore('%') }
                    val resolved = if (v4.isNotEmpty()) v4 + v6 else v6
                    if (resolved.isEmpty()) throw IOException("No routable non-FakeIP address for $host")
                    return resolved.joinToString(",")
                }

                override fun systemCertificatesPEM(): String = systemCAs

                override fun onStageChanged(stageName: String) {
                    if (stageName.isNotEmpty()) request.onStageChanged(stageName)
                }
            }

            stage = "START_ENGINE"
            try {
                Netapi.startEngineTunnel(descriptor.fd, mtu, tunAddressCidr, neutralBytes, platformBridge)
            } finally {
                neutralBytes.fill(0)
            }
            running = true

            if (request.isCancelled()) {
                close()
                throw TunnelStageException("CANCELLED", IOException("START_CANCELLED"))
            }

            return TunnelStartResult(
                nodeAddress = nodeServer,
                canonicalProtocol = canonicalProtocol,
                activeServerFallbackName = fallbackTag,
                resolvedClassicTarget = classicTarget,
                lanProxyActive = lanProxyEnabled,
                lanProxyPort = if (lanProxyEnabled) lanProxyPort else 0,
            )
        } catch (failure: TunnelStageException) {
            close()
            throw failure
        } catch (failure: Exception) {
            close()
            throw TunnelStageException(stage, failure)
        }
    }

    @Suppress("DEPRECATION")
    private fun pickBestPhysicalNetwork(
        cm: ConnectivityManager,
        previousPhysical: Network?,
    ): Network? {
        fun isPhysical(c: NetworkCapabilities?): Boolean =
            c != null && !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)

        fun isValidated(c: NetworkCapabilities?): Boolean =
            isPhysical(c) && c!!.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)

        fun isWifiOrEth(c: NetworkCapabilities?): Boolean =
            c != null && (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))

        val preferred = listOfNotNull(cm.activeNetwork, previousPhysical)
        preferred.firstOrNull { isValidated(cm.getNetworkCapabilities(it)) }?.let { return it }

        val all = cm.allNetworks.toList()
        all.firstOrNull { val c = cm.getNetworkCapabilities(it); isValidated(c) && isWifiOrEth(c) }?.let { return it }
        all.firstOrNull { isValidated(cm.getNetworkCapabilities(it)) }?.let { return it }
        preferred.firstOrNull { isPhysical(cm.getNetworkCapabilities(it)) }?.let { return it }
        all.firstOrNull { val c = cm.getNetworkCapabilities(it); isPhysical(c) && isWifiOrEth(c) }?.let { return it }
        return all.firstOrNull { isPhysical(cm.getNetworkCapabilities(it)) }
    }

    @Suppress("DEPRECATION")
    private fun preparePhysicalNetwork(
        service: NetodeVpnService,
        previousPhysical: Network?,
        isCancelled: () -> Boolean,
    ): Network {
        val cm = service.getSystemService(ConnectivityManager::class.java)
        connectivityManager = cm
        val ready = CountDownLatch(1)
        val thread = HandlerThread("netode-xray-net").apply { start() }
        networkThread = thread
        val handler = Handler(thread.looper)

        fun refreshSelected(candidate: Network? = null) {
            val best = pickBestPhysicalNetwork(cm, previousPhysical) ?: candidate
            if (best != null && best != selectedNetwork) {
                selectedNetwork = best
                service.setUnderlyingNetworks(arrayOf(best))
            }
            if (selectedNetwork != null) ready.countDown()
        }

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val caps = cm.getNetworkCapabilities(network) ?: return
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                ) {
                    refreshSelected(network)
                }
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                ) {
                    refreshSelected(network)
                }
            }

            override fun onLost(network: Network) {
                if (selectedNetwork == network) {
                    val replacement = pickBestPhysicalNetwork(cm, null)?.takeIf { it != network }
                    selectedNetwork = replacement
                    service.setUnderlyingNetworks(replacement?.let { arrayOf(it) } ?: emptyArray())
                }
            }
        }
        synchronized(lock) {
            networkCallback = callback
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        if (Build.VERSION.SDK_INT >= 31) cm.registerBestMatchingNetworkCallback(req, callback, handler)
        else cm.requestNetwork(req, callback, handler)

        val existing = pickBestPhysicalNetwork(cm, previousPhysical)
        if (existing != null) {
            selectedNetwork = existing
            ready.countDown()
        }

        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8)
        while (System.nanoTime() < deadline) {
            if (isCancelled()) throw IOException("Network preparation cancelled")
            selectedNetwork?.let { return it }
            ready.await(100, TimeUnit.MILLISECONDS)
        }
        throw IOException("Physical network unavailable")
    }

    private fun loadSystemCertificatesPem(): String = runCatching {
        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val encoder = Base64.getMimeEncoder(64, byteArrayOf(10))
        buildString {
            for (alias in Collections.list(store.aliases())) {
                val cert = store.getCertificate(alias) ?: continue
                append("-----BEGIN CERTIFICATE-----\n")
                append(encoder.encodeToString(cert.encoded))
                append("\n-----END CERTIFICATE-----\n")
            }
        }
    }.getOrDefault("")

    override fun close(keepTun: Boolean) {
        running = false
        try { Netapi.stopEngineTunnel() } catch (_: Exception) { }
        synchronized(lock) {
            val cb = networkCallback
            networkCallback = null
            val cm = connectivityManager
            connectivityManager = null
            if (cb != null && cm != null) {
                try { cm.unregisterNetworkCallback(cb) } catch (_: IllegalArgumentException) { }
            }
            selectedNetwork = null
            networkThread?.quitSafely()
            networkThread = null
        }
    }
}
