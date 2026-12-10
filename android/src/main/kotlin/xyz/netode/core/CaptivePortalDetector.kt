package xyz.netode.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.provider.Settings
import java.net.URI

internal data class CaptivePortalSnapshot(
    val detected: Boolean = false,
    val url: String = "",
    val networkHandle: Long? = null,
)

internal data class CaptivePortalTransition(
    val snapshot: CaptivePortalSnapshot,
    val newlyDetected: Boolean,
    val cleared: Boolean,
)

/** Pure state machine tracking captive portal transitions without Android framework dependencies. */
internal class CaptivePortalStateMachine {
    private val lock = Any()
    private val portalNetworks = linkedMapOf<Long, String>()
    private val validatedNetworks = linkedSetOf<Long>()
    private var current = CaptivePortalSnapshot()

    fun current(): CaptivePortalSnapshot = synchronized(lock) { current }

    fun onCapabilities(
        networkHandle: Long,
        hasCaptivePortal: Boolean,
        isValidated: Boolean,
        rawUrl: String? = null,
    ): CaptivePortalTransition = synchronized(lock) {
        val wasDetected = current.detected
        if (isValidated) {
            validatedNetworks.add(networkHandle)
            portalNetworks.remove(networkHandle)
        } else {
            validatedNetworks.remove(networkHandle)
            if (hasCaptivePortal) {
                portalNetworks[networkHandle] = validatePortalUrl(rawUrl)
            } else {
                portalNetworks.remove(networkHandle)
            }
        }
        rebuildLocked(wasDetected)
    }

    fun onLinkProperties(networkHandle: Long, rawUrl: String?): CaptivePortalTransition = synchronized(lock) {
        val wasDetected = current.detected
        if (networkHandle in portalNetworks) {
            portalNetworks[networkHandle] = validatePortalUrl(rawUrl)
        }
        rebuildLocked(wasDetected)
    }

    fun onNetworkLost(networkHandle: Long): CaptivePortalTransition = synchronized(lock) {
        val wasDetected = current.detected
        portalNetworks.remove(networkHandle)
        validatedNetworks.remove(networkHandle)
        rebuildLocked(wasDetected)
    }

    fun reset(): CaptivePortalTransition = synchronized(lock) {
        val wasDetected = current.detected
        portalNetworks.clear()
        validatedNetworks.clear()
        current = CaptivePortalSnapshot()
        CaptivePortalTransition(current, newlyDetected = false, cleared = wasDetected)
    }

    private fun rebuildLocked(wasDetected: Boolean): CaptivePortalTransition {
        val first = if (validatedNetworks.isEmpty()) portalNetworks.entries.firstOrNull() else null
        current = if (first != null) {
            CaptivePortalSnapshot(detected = true, url = first.value, networkHandle = first.key)
        } else {
            CaptivePortalSnapshot(detected = false, url = "", networkHandle = null)
        }
        return CaptivePortalTransition(
            snapshot = current,
            newlyDetected = !wasDetected && current.detected,
            cleared = wasDetected && !current.detected,
        )
    }

    companion object {
        /** Validates http(s):// portal URLs for display/manual opening; never auto-opened. */
        fun validatePortalUrl(raw: String?): String {
            val trimmed = raw?.trim().orEmpty()
            if (trimmed.isEmpty() || trimmed.length > 1024) return ""
            if (trimmed.any { it.isISOControl() || it.isWhitespace() }) return ""
            val uri = runCatching { URI(trimmed) }.getOrNull() ?: return ""
            val scheme = uri.scheme?.lowercase() ?: return ""
            if (scheme !in setOf("http", "https")) return ""
            val host = uri.host?.trim().orEmpty()
            if (host.isEmpty()) return ""
            return trimmed
        }
    }
}

/** Observes physical networks for NET_CAPABILITY_CAPTIVE_PORTAL and posts actionable notification. */
internal class CaptivePortalDetector(
    private val context: Context,
    private val onStateChanged: (CaptivePortalTransition) -> Unit,
) {
    companion object {
        const val CHANNEL_ID = "captive_portal"
        private const val NOTIFICATION_ID = 2
    }

    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val state = CaptivePortalStateMachine()
    private val lock = Any()
    private var registered = false
    @Volatile private var portalNetwork: Network? = null

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            val hasPortal = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
            val validated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            val url = extractPortalUrl(connectivity.getLinkProperties(network))
            if (hasPortal && !validated) portalNetwork = network
            else if (portalNetwork == network) portalNetwork = null
            publish(state.onCapabilities(network.networkHandle, hasPortal, validated, url))
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            val url = extractPortalUrl(linkProperties)
            publish(state.onLinkProperties(network.networkHandle, url))
        }

        override fun onLost(network: Network) {
            if (portalNetwork == network) portalNetwork = null
            publish(state.onNetworkLost(network.networkHandle))
        }
    }

    private fun extractPortalUrl(linkProperties: LinkProperties?): String? {
        if (linkProperties == null || Build.VERSION.SDK_INT < 30) return null
        return runCatching {
            val data = linkProperties.javaClass.getMethod("getCaptivePortalData").invoke(linkProperties) ?: return@runCatching null
            data.javaClass.getMethod("getUserPortalUrl").invoke(data)?.toString()
        }.getOrNull()
    }

    private fun publish(transition: CaptivePortalTransition) {
        CoreStatus.captivePortalDetected = transition.snapshot.detected
        CoreStatus.captivePortalUrl = transition.snapshot.url
        if (transition.cleared) dismissNotification()
        onStateChanged(transition)
    }

    fun start() = synchronized(lock) {
        if (registered) return@synchronized
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            connectivity.registerNetworkCallback(request, callback)
            registered = true
        } catch (_: RuntimeException) {
            registered = false
        }
    }

    fun stop() = synchronized(lock) {
        if (registered) {
            try { connectivity.unregisterNetworkCallback(callback) } catch (_: IllegalArgumentException) { }
            registered = false
        }
        portalNetwork = null
        val transition = state.reset()
        CoreStatus.captivePortalDetected = false
        CoreStatus.captivePortalUrl = ""
        dismissNotification()
        if (transition.cleared) onStateChanged(transition)
    }

    fun showNotification() {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.captive_portal_channel),
                NotificationManager.IMPORTANCE_DEFAULT,
            ),
        )
        val pauseIntent = Intent(context, NetodeVpnService::class.java)
            .setAction(NetodeVpnService.ACTION_CAPTIVE_PORTAL_PAUSE)
        val pausePending = PendingIntent.getForegroundService(
            context,
            201,
            pauseIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = Notification.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(context.getString(R.string.captive_portal_title))
            .setContentText(context.getString(R.string.captive_portal_body))
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .addAction(
                Notification.Action.Builder(
                    null,
                    context.getString(R.string.captive_portal_action_pause),
                    pausePending,
                ).build(),
            )
            .build()
        try {
            manager.notify(NOTIFICATION_ID, notification)
        } catch (_: RuntimeException) {
            android.util.Log.w("NetodeVpn", "CAPTIVE_PORTAL_NOTIFICATION_UNAVAILABLE")
        }
    }

    fun dismissNotification() {
        try {
            context.getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
        } catch (_: RuntimeException) { }
    }

    /** Opens Android's system captive portal sign-in app or Wi-Fi settings; never opens arbitrary URLs. */
    fun openSystemCaptivePortal() {
        val network = portalNetwork ?: connectivity.allNetworks.firstOrNull { candidate ->
            val caps = connectivity.getNetworkCapabilities(candidate)
            caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        }
        if (network != null) {
            // Re-trigger Android's built-in captive portal check once VPN is paused.
            runCatching { connectivity.reportNetworkConnectivity(network, false) }
        }
        try {
            context.startActivity(
                Intent(Settings.ACTION_WIFI_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        } catch (_: RuntimeException) { }
    }
}
