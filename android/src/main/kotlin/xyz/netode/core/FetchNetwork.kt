package xyz.netode.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Base64
import xyz.netode.netapi.FetchPlatform
import java.io.IOException
import java.security.KeyStore

/** Binds authorized node/API sockets. Without our TUN it respects another VPN. */
internal class FetchNetwork(private val context: Context) : FetchPlatform {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    override fun protectNode(fd: Int) {
        val owner = CoreStatus.activeService
        val ownTun = owner?.tun != null
        val active = connectivity.activeNetwork
        val otherVpn = !ownTun && connectivity.getNetworkCapabilities(active)
            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        if (ownTun && owner?.protect(fd) != true) throw IOException("FETCH_SOCKET_PROTECTION_FAILED")
        val network = if (otherVpn) active else {
            connectivity.allNetworks.firstOrNull {
                val caps = connectivity.getNetworkCapabilities(it)
                caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            }
        } ?: throw IOException("FETCH_NO_NETWORK")
        ParcelFileDescriptor.fromFd(fd).use { network.bindSocket(it.fileDescriptor) }
        if (ownTun && (CoreStatus.activeService !== owner || owner?.tun == null || VpnService.prepare(context) != null)) {
            throw IOException("FETCH_NETWORK_CHANGED")
        }
    }
    override fun certificates(): String {
        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val pem = StringBuilder()
        val aliases = store.aliases()
        while (aliases.hasMoreElements()) {
            val cert = store.getCertificate(aliases.nextElement()) ?: continue
            pem.append("-----BEGIN CERTIFICATE-----\n")
                .append(Base64.encodeToString(cert.encoded, Base64.NO_WRAP))
                .append("\n-----END CERTIFICATE-----\n")
            check(pem.length <= 1024 * 1024)
        }
        return pem.toString()
    }
}
