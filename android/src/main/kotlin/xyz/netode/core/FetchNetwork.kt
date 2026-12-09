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
    internal fun selectedNetwork(): android.net.Network {
        val owner = CoreStatus.activeService
        return selectNetwork(owner,owner?.tun!=null)
    }
    private fun selectNetwork(owner: NetodeVpnService?,ownTun: Boolean): android.net.Network {
        val active = connectivity.activeNetwork
        val activeIsVpn = connectivity.getNetworkCapabilities(active)
            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val physical = connectivity.allNetworks.mapNotNull {network ->
            val caps=connectivity.getNetworkCapabilities(network)
            if(caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)==true&&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) network to caps else null
        }
        return FetchNetworkSelection.choose(active,activeIsVpn,ownTun,owner?.physicalNetwork(),
            physical.map {it.first},physical.filter {it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)}.map {it.first}.toSet())
            ?: throw IOException("FETCH_NO_NETWORK")
    }
    override fun protectNode(fd: Int) {
        val owner = CoreStatus.activeService
        val tun = owner?.tun
        val ownTun = tun != null
        if (ownTun && owner?.protect(fd) != true) throw IOException("FETCH_SOCKET_PROTECTION_FAILED")
        val network=selectNetwork(owner,ownTun)
        if(BuildConfig.DEBUG) CoreStatus.debugFetchBinding="BINDING"
        try {ParcelFileDescriptor.fromFd(fd).use { network.bindSocket(it.fileDescriptor) }}
        catch(failure: Exception) {
            if(BuildConfig.DEBUG) CoreStatus.debugFetchBinding="BIND_FAILED"
            throw failure
        }
        if(BuildConfig.DEBUG) CoreStatus.debugFetchBinding=when {
            !ownTun&&connectivity.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true -> "FOREIGN_VPN_OK"
            connectivity.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)==true -> "WIFI_OK"
            connectivity.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)==true -> "CELLULAR_OK"
            else -> "OTHER_OK"
        }
        if (ownTun && (CoreStatus.activeService !== owner || owner?.tun !== tun || VpnService.prepare(context) != null)) {
            throw IOException("FETCH_NETWORK_CHANGED")
        }
    }
    override fun certificates(): String {
        if (BuildConfig.DEBUG && context.packageName == "xyz.netode.app.qa.f16" && DirectAppUpdate.enabled(context)) {
            // The isolated updater fixture runs over USB with its own pinned local API.
            return context.assets.open("netode/f16-qa-ca.pem").bufferedReader(Charsets.US_ASCII).use { it.readText() }
        }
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
