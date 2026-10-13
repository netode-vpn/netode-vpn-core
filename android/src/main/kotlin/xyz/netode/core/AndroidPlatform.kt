package xyz.netode.core

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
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
import java.net.NetworkInterface
import java.security.KeyStore
import java.util.Base64
import java.util.Collections

internal class AndroidPlatform(private val service: NetodeVpnService) : PlatformInterface {
    private val connectivity = service.getSystemService(ConnectivityManager::class.java)
    private val lock = Any()
    private var callback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var monitorGeneration = 0L

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true
    override fun autoDetectInterfaceControl(fd: Int) {
        if (!service.protect(fd)) throw IOException("Socket protection failed")
    }

    override fun openTun(options: TunOptions): Int {
        if (options.isHTTPProxyEnabled()) throw IOException("HTTP proxy is forbidden")
        if (service.tun != null) throw IOException("TUN already exists")
        val builder = service.Builder().setSession("Netode Dev")
            .setMtu(options.getMTU()).setBlocking(false)
        val addresses = options.inet4Address
        while (addresses.hasNext()) {
            val address = addresses.next()
            builder.addAddress(address.address(), address.prefix())
        }
        // Capture both families; the laboratory engine rejects IPv6 explicitly.
        builder.addAddress("fd00:6e65:746f::1", 126)
        builder.addRoute("0.0.0.0", 0)
        builder.addRoute("::", 0)
        builder.addDnsServer("1.1.1.1")
        val descriptor = builder.establish() ?: throw IOException("VPN consent unavailable")
        service.tun = descriptor
        // libbox duplicates this fd; Kotlin owns the original and closes it
        // after engine shutdown. No server IP is excluded from the TUN routes.
        return descriptor.fd
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        synchronized(lock) {
            check(callback == null)
            val ticket = ++monitorGeneration
            val monitor = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) { service.onWorker { if (ticket == monitorGeneration) update(network, listener) } }
                override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) { service.onWorker { if (ticket == monitorGeneration) update(network, listener) } }
                override fun onLost(network: Network) {
                    service.onWorker {
                        if (ticket != monitorGeneration) return@onWorker
                        val replacement = connectivity.allNetworks.firstOrNull {
                            it != network && connectivity.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
                        }
                        if (replacement != null) update(replacement, listener)
                        else listener.updateDefaultInterface("", -1, false, false)
                    }
                }
            }
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
            connectivity.registerNetworkCallback(request, monitor)
            callback = monitor
            connectivity.allNetworks.firstOrNull {
                connectivity.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
            }?.let { update(it, listener) }
        }
    }

    private fun update(network: Network, listener: InterfaceUpdateListener) {
        val properties = connectivity.getLinkProperties(network) ?: return
        val name = properties.interfaceName ?: return
        val index = NetworkInterface.getByName(name)?.index ?: return
        val capabilities = connectivity.getNetworkCapabilities(network) ?: return
        listener.updateDefaultInterface(name, index, !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED), false)
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) { close() }

    fun close() {
        synchronized(lock) {
            monitorGeneration++
            callback?.let { try { connectivity.unregisterNetworkCallback(it) } catch (_: IllegalArgumentException) { } }
            callback = null
        }
    }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val interfaces = Collections.list(NetworkInterface.getNetworkInterfaces()).map { iface ->
            xyz.netode.libbox.NetworkInterface().apply {
                name = iface.name
                index = iface.index
                mtu = iface.mtu
                flags = (if (iface.isUp) 1 else 0) or (if (iface.isLoopback) 4 else 0) or
                    (if (iface.isPointToPoint) 8 else 0) or (if (iface.supportsMulticast()) 16 else 0)
                type = Libbox.InterfaceTypeOther
                addresses = Strings(iface.interfaceAddresses.map {
                    "${it.address.hostAddress!!.substringBefore('%')}/${it.networkPrefixLength}"
                })
                dnsServer = Strings(emptyList())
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
