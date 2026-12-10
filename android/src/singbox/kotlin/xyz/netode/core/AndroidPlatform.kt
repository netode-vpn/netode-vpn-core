package xyz.netode.core

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.RouteInfo
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import xyz.netode.libbox.ConnectionOwner
import xyz.netode.libbox.InterfaceUpdateListener
import xyz.netode.libbox.Libbox
import xyz.netode.libbox.LocalDNSTransport
import xyz.netode.libbox.NetworkInterfaceIterator
import xyz.netode.libbox.Notification
import xyz.netode.libbox.PlatformInterface
import xyz.netode.libbox.StringIterator
import xyz.netode.libbox.TunOptions
import xyz.netode.libbox.WIFIState
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.security.KeyStore
import java.util.Base64
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

internal class AndroidPlatform(private val service: NetodeVpnService,
    private val diagnostics: NetworkDiagnostics?, private val reuseTun: Boolean = false) : PlatformInterface {
    private val connectivity = service.getSystemService(ConnectivityManager::class.java)
    private val lock = Any()
    private var callback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var monitorGeneration = 0L
    private val networkThread = HandlerThread("netode-network").apply { start() }
    private val networkHandler = Handler(networkThread.looper)
    private val ready = CountDownLatch(1)
    private val properties = mutableMapOf<Network, LinkProperties>()
    private val capabilities = mutableMapOf<Network, NetworkCapabilities>()
    private var preferred: Network? = null
    @Volatile private var selected: PhysicalNetwork? = null
    @Volatile private var listener: InterfaceUpdateListener? = null
    @Volatile private var closed = false
    private val interfacePublisher=InterfacePublisher()

    private data class PhysicalNetwork(val network: Network, val properties: LinkProperties,
        val capabilities: NetworkCapabilities, val index: Int)

    internal fun selectedNetwork(): Network? = selected?.network

    private fun PhysicalNetwork.isLanTransport(): Boolean =
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)

    private fun RouteInfo.isOnLink(interfaceName: String?): Boolean =
        interfaceName != null && getInterface() == interfaceName && gateway?.isAnyLocalAddress != false

    private fun privatePrefixBits(address: InetAddress): Int? {
        if (address !is Inet4Address) return null
        val first = address.address[0].toInt() and 255
        val second = address.address[1].toInt() and 255
        return when {
            first == 10 -> 8
            first == 172 && second in 16..31 -> 12
            first == 192 && second == 168 -> 16
            else -> null
        }
    }

    internal fun lanPrefixes(): String {
        val physical = selected?.takeIf { it.isLanTransport() } ?: return ""
        val link = physical.properties
        return link.routes.mapNotNull { route ->
            val prefix = route.destination
            val privateBits = privatePrefixBits(prefix.address) ?: return@mapNotNull null
            prefix.toString().takeIf {
                prefix.prefixLength >= privateBits && route.isOnLink(link.interfaceName) &&
                    link.linkAddresses.any { prefix.contains(it.address) }
            }
        }.distinct().sorted().joinToString(",")
    }

    private fun trace(kind: NetworkDiagnostics.Kind,network: Network?,value: Int=0) {
        if(BuildConfig.DEBUG) diagnostics?.record(kind,SystemClock.elapsedRealtime(),network?.networkHandle,value)
    }

    fun prepareNetwork(previousPhysical: Network? = null, preferDefault: Boolean = false, cancelled: () -> Boolean) {
        val monitor = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                trace(NetworkDiagnostics.Kind.AVAILABLE,network)
                synchronized(lock) {
                    if (closed) return
                    val curCaps = preferred?.let { capabilities[it] }
                    val curValidated = curCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true &&
                        !curCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
                    if (!curValidated) preferred = network
                    refreshSelection()
                }
            }
            override fun onCapabilitiesChanged(network: Network, value: NetworkCapabilities) {
                // value bits: INTERNET=1, VALIDATED=2. No synchronous callback queries.
                trace(NetworkDiagnostics.Kind.CAPABILITIES,network,
                    (if(value.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) 1 else 0) or
                    (if(value.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 2 else 0))
                synchronized(lock) { if (!closed) { capabilities[network] = NetworkCapabilities(value); refreshSelection() } }
            }
            override fun onLinkPropertiesChanged(network: Network, value: LinkProperties) {
                trace(NetworkDiagnostics.Kind.LINK,network)
                synchronized(lock) { if (!closed) { properties[network] = value; refreshSelection() } }
            }
            override fun onLost(network: Network) {
                trace(NetworkDiagnostics.Kind.LOST,network)
                synchronized(lock) {
                    if (closed) return
                    capabilities.remove(network); properties.remove(network)
                    if (preferred == network) preferred = null
                    refreshSelection()
                }
            }
            override fun onBlockedStatusChanged(network: Network,blocked: Boolean) {
                // Observe only until an actual failure can be correlated with these events.
                trace(if(blocked) NetworkDiagnostics.Kind.BLOCKED else NetworkDiagnostics.Kind.UNBLOCKED,network)
            }
        }
        synchronized(lock) {
            check(callback == null && !closed)
            val request = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
            if (Build.VERSION.SDK_INT >= 31) connectivity.registerBestMatchingNetworkCallback(request, monitor, networkHandler)
            else connectivity.registerNetworkCallback(request, monitor, networkHandler)
            callback = monitor
            val defaultNetwork = if (preferDefault) connectivity.activeNetwork else null
            for (network in connectivity.allNetworks) {
                val caps = connectivity.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val props = connectivity.getLinkProperties(network) ?: continue
                capabilities[network] = NetworkCapabilities(caps); properties[network] = props
                if (preferred == null) preferred = network
            }
            if (preferDefault) {
                preferred = listOfNotNull(defaultNetwork, previousPhysical).firstOrNull { it in capabilities }
                    ?: capabilities.entries.firstOrNull { (_, caps) ->
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                    }?.key ?: preferred
            }
            refreshSelection()
        }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8)
        while (System.nanoTime() < deadline) {
            if (closed || cancelled()) throw IOException("Network preparation cancelled")
            if (selected != null) return
            if (ready.count == 0L) Thread.sleep(100) else ready.await(100, TimeUnit.MILLISECONDS)
        }
        throw IOException("Physical network unavailable")
    }

    private fun refreshSelection() {
        fun candidate(network: Network): PhysicalNetwork? {
            val caps = capabilities[network] ?: return null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return null
            val props = properties[network] ?: return null
            val name = props.interfaceName ?: return null
            val index = Os.if_nametoindex(name)
            if (index == 0 || props.linkAddresses.isEmpty()) return null
            return PhysicalNetwork(network, props, caps, index)
        }
        val best = capabilities.keys.mapNotNull(::candidate).maxByOrNull { item ->
            physicalNetworkScore(
                validated = item.capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                captivePortal = item.capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL),
                ethernet = item.capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
                wifi = item.capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                preferred = item.network == preferred,
            )
        }
        selected = best
        if (best != null) preferred = best.network
        trace(NetworkDiagnostics.Kind.SELECT,selected?.network)
        if (selected != null) ready.countDown()
        val activeListener = listener ?: return
        val ticket = monitorGeneration
        service.onWorker {
            if (!closed && ticket == monitorGeneration && listener === activeListener) publish(activeListener)
        }
    }

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true
    override fun autoDetectInterfaceControl(fd: Int) {
        val network = selected?.network ?: run {
            diagnostics?.recordBind(NetworkDiagnostics.BindResult.NO_NETWORK)
            throw IOException("Physical network unavailable")
        }
        bindProtectedSocket(fd, network)
    }

    override fun bindLANSocket(fd: Int, address: ByteArray) {
        val destination = InetAddress.getByAddress(address)
        val privateBits = privatePrefixBits(destination) ?: throw IOException("LAN address is not private IPv4")
        val physical = selected?.takeIf { it.isLanTransport() } ?: throw IOException("LAN link unavailable")
        // Query the same Network we bind to. A stale route must never authorize a socket on a new link.
        val link = connectivity.getLinkProperties(physical.network) ?: throw IOException("LAN link unavailable")
        val route = link.routes.filter { it.destination.contains(destination) }
            .maxByOrNull { it.destination.prefixLength }
        if (route == null || route.destination.prefixLength < privateBits || !route.isOnLink(link.interfaceName) ||
            link.linkAddresses.none { route.destination.contains(it.address) } || selected?.network != physical.network) {
            throw IOException("LAN destination is not on the selected link")
        }
        bindProtectedSocket(fd, physical.network, localOnly = true)
    }

    private fun bindProtectedSocket(fd: Int, network: Network, localOnly: Boolean = false) {
        if (!service.protect(fd)) {
            diagnostics?.recordBind(NetworkDiagnostics.BindResult.PROTECT_FAILED)
            throw IOException("Socket protection failed")
        }
        // Duplicate only for the Java API; both fds reference the same socket.
        // Closing the duplicate leaves the engine-owned original intact.
        try {
            ParcelFileDescriptor.fromFd(fd).use {
                network.bindSocket(it.fileDescriptor)
                // Keep established LAN sockets on-link even if a gateway route changes.
                if (localOnly) Os.setsockoptInt(it.fileDescriptor, OsConstants.IPPROTO_IP, OsConstants.IP_TTL, 1)
            }
        } catch(failure: Exception) {
            diagnostics?.recordBind(NetworkDiagnostics.BindResult.BIND_FAILED)
            throw failure
        }
        diagnostics?.recordBind(NetworkDiagnostics.BindResult.OK)
    }

    override fun openTun(options: TunOptions): Int {
        if (options.isHTTPProxyEnabled()) throw IOException("HTTP proxy is forbidden")
        val addresses = buildList {
            val iterator = options.inet4Address
            while (iterator.hasNext()) {
                val address = iterator.next()
                add(address.address() to address.prefix())
            }
            val ipv6 = options.inet6Address
            if (!ipv6.hasNext()) add("fd00:6e65:746f::1" to 126)
            while (ipv6.hasNext()) {
                val address = ipv6.next()
                add(address.address() to address.prefix())
            }
        }
        val config = TunConfiguration(options.getMTU(), addresses, service.dnsServer)
        if (reuseTun) return service.reuseTun(config)
        check(service.tun == null) { "TUN already exists" }
        val builder = service.Builder().setSession("Netode VPN")
            .setMtu(config.mtu).setBlocking(false)
            .setUnderlyingNetworks(selected?.let { arrayOf(it.network) } ?: emptyArray())
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
        for ((address, prefix) in config.addresses) builder.addAddress(address, prefix)
        // Capture both families even if the current profile rejects IPv6.
        builder.addRoute("0.0.0.0", 0)
        builder.addRoute("::", 0)
        builder.addDnsServer(config.dns)
        CoreAppRouting.apply(builder,service,checkNotNull(service.appRoutingSnapshot))
        val descriptor = builder.establish() ?: throw IOException("VPN consent unavailable")
        service.installTun(descriptor, config)
        // libbox duplicates this fd; Kotlin owns the original and closes it
        // after engine shutdown. No server IP is excluded from the TUN routes.
        return descriptor.fd
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        check(!closed && this.listener == null)
        this.listener = listener
        publish(listener)
    }

    private fun publish(listener: InterfaceUpdateListener) {
        if(closed||this.listener!==listener) return
        val physical = selected
        service.setUnderlyingNetworks(physical?.let { arrayOf(it.network) } ?: emptyArray())
        interfacePublisher.publish(physical?.network?.networkHandle,physical?.properties?.interfaceName.orEmpty(),
            physical?.index?:-1,physical?.let {!it.capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)}?:false,false
        ) {name,index,expensive,constrained ->
            trace(if(index<0) NetworkDiagnostics.Kind.NATIVE_MISSING else NetworkDiagnostics.Kind.NATIVE_PRESENT,physical?.network,index)
            listener.updateDefaultInterface(name,index,expensive,constrained)
        }
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) { close() }

    fun close() {
        synchronized(lock) {
            if (closed) return
            trace(NetworkDiagnostics.Kind.CLOSE,selected?.network)
            closed = true
            monitorGeneration++
            listener = null; selected = null
            callback?.let { try { connectivity.unregisterNetworkCallback(it) } catch (_: IllegalArgumentException) { } }
            callback = null
            properties.clear(); capabilities.clear()
            ready.countDown()
            networkThread.quitSafely()
        }
    }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val interfaces = listOfNotNull(selected).map { physical ->
            xyz.netode.libbox.NetworkInterface().apply {
                name = physical.properties.interfaceName
                index = physical.index
                mtu = physical.properties.mtu.takeIf { it > 0 } ?: 1500
                // libbox accepts Linux IFF_* bits, not Go net.Flags values.
                flags = OsConstants.IFF_UP or OsConstants.IFF_RUNNING
                type = when {
                    physical.capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    physical.capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    physical.capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                addresses = Strings(physical.properties.linkAddresses.map {
                    "${it.address.hostAddress!!.substringBefore('%')}/${it.prefixLength}"
                })
                dnsServer = Strings(physical.properties.dnsServers.mapNotNull { it.hostAddress })
            }
        }.iterator()
        return object : NetworkInterfaceIterator {
            override fun hasNext(): Boolean = interfaces.hasNext()
            override fun next(): xyz.netode.libbox.NetworkInterface = interfaces.next()
        }
    }

    override fun useProcFS(): Boolean = false
    override fun findConnectionOwner(protocol: Int, source: String?, sourcePort: Int, destination: String?, destinationPort: Int): ConnectionOwner {
        throw IOException("Process discovery unavailable in lab")
    }
    override fun localDNSTransport(): LocalDNSTransport? = null
    override fun underNetworkExtension(): Boolean = false
    override fun includeAllNetworks(): Boolean = false
    override fun readWIFIState(): WIFIState = Libbox.newWIFIState("", "")
    override fun clearDNSCache() { }
    override fun sendNotification(notification: Notification?) { throw IOException("Engine notifications unavailable in lab") }

    override fun systemCertificates(): StringIterator {
        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        return Strings(Collections.list(store.aliases()).map { alias ->
            val data = Base64.getMimeEncoder(64, byteArrayOf(10)).encodeToString(store.getCertificate(alias).encoded)
            "-----BEGIN CERTIFICATE-----\n$data\n-----END CERTIFICATE-----"
        })
    }

    private class Strings(private val values: List<String>) : StringIterator {
        private val iterator = values.iterator()
        override fun hasNext(): Boolean = iterator.hasNext()
        override fun next(): String = iterator.next()
        override fun len(): Int = values.size
    }
}
