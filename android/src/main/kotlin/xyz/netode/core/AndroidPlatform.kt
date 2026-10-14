package xyz.netode.core

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Handler
import android.os.HandlerThread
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
import java.security.KeyStore
import java.util.Base64
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

internal class AndroidPlatform(private val service: NetodeVpnService) : PlatformInterface {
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

    private data class PhysicalNetwork(val network: Network, val properties: LinkProperties,
        val capabilities: NetworkCapabilities, val index: Int)

    fun prepareNetwork(cancelled: () -> Boolean) {
        val monitor = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                synchronized(lock) { if (!closed) preferred = network }
            }
            override fun onCapabilitiesChanged(network: Network, value: NetworkCapabilities) {
                synchronized(lock) { if (!closed) { capabilities[network] = NetworkCapabilities(value); refreshSelection() } }
            }
            override fun onLinkPropertiesChanged(network: Network, value: LinkProperties) {
                synchronized(lock) { if (!closed) { properties[network] = value; refreshSelection() } }
            }
            override fun onLost(network: Network) {
                synchronized(lock) {
                    if (closed) return
                    capabilities.remove(network); properties.remove(network)
                    if (preferred == network) preferred = null
                    refreshSelection()
                }
            }
        }
        synchronized(lock) {
            check(callback == null && !closed)
            val request = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
            if (Build.VERSION.SDK_INT >= 31) connectivity.registerBestMatchingNetworkCallback(request, monitor, networkHandler)
            else connectivity.requestNetwork(request, monitor, networkHandler)
            callback = monitor
            for (network in connectivity.allNetworks) {
                val caps = connectivity.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val props = connectivity.getLinkProperties(network) ?: continue
                capabilities[network] = NetworkCapabilities(caps); properties[network] = props
                if (preferred == null) preferred = network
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
        selected = preferred?.let { candidate(it) } ?: capabilities.keys.firstNotNullOfOrNull { candidate(it) }
        if (selected != null) ready.countDown()
        val activeListener = listener ?: return
        val ticket = monitorGeneration
        service.onWorker {
            if (!closed && ticket == monitorGeneration && listener === activeListener) publish(activeListener)
        }
    }

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true
    override fun autoDetectInterfaceControl(fd: Int) {
        val network = selected?.network ?: throw IOException("Physical network unavailable")
        if (!service.protect(fd)) throw IOException("Socket protection failed")
        // Duplicate only for the Java API; both fds reference the same socket.
        // Closing the duplicate leaves the engine-owned original intact.
        ParcelFileDescriptor.fromFd(fd).use { network.bindSocket(it.fileDescriptor) }
    }

    override fun openTun(options: TunOptions): Int {
        if (options.isHTTPProxyEnabled()) throw IOException("HTTP proxy is forbidden")
        if (service.tun != null) throw IOException("TUN already exists")
        val builder = service.Builder().setSession("Netode Dev")
            .setMtu(options.getMTU()).setBlocking(false)
            .setUnderlyingNetworks(selected?.let { arrayOf(it.network) } ?: emptyArray())
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
        val addresses = options.inet4Address
        while (addresses.hasNext()) {
            val address = addresses.next()
            builder.addAddress(address.address(), address.prefix())
        }
        // Capture both families; the laboratory engine rejects IPv6 explicitly.
        builder.addAddress("fd00:6e65:746f::1", 126)
        builder.addRoute("0.0.0.0", 0)
        builder.addRoute("::", 0)
        builder.addDnsServer(service.dnsServer)
        val descriptor = builder.establish() ?: throw IOException("VPN consent unavailable")
        service.tun = descriptor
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
        val physical = selected
        service.setUnderlyingNetworks(physical?.let { arrayOf(it.network) } ?: emptyArray())
        if (physical == null) listener.updateDefaultInterface("", -1, false, false)
        else listener.updateDefaultInterface(physical.properties.interfaceName, physical.index,
            !physical.capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED), false)
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) { close() }

    fun close() {
        synchronized(lock) {
            if (closed) return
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
