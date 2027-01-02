package xyz.netode.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import org.json.JSONObject
import xyz.netode.netapi.ActiveRttSession
import xyz.netode.netapi.Netapi
import xyz.netode.netapi.ProbePlatform
import java.io.IOException
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Single-flight foreground-triggered RTT probe strictly bound to the active VPN TUN. */
internal object CoreActiveRtt {
    private const val MIN_INTERVAL_MS = 10_000L
    private val inFlight = AtomicBoolean(false)
    private val lock = Any()
    private val worker = Executors.newSingleThreadExecutor()
    @Volatile private var lastProbeElapsedMs: Long = 0L
    @Volatile private var currentSession: ActiveRttSession? = null

    fun trigger(context: Context): JSONObject {
        if (CoreStatus.phase != "CONNECTED") {
            return JSONObject()
                .put("started", false)
                .put("live_rtt_ms", -1L)
        }
        val now = SystemClock.elapsedRealtime()
        if (lastProbeElapsedMs > 0L && now - lastProbeElapsedMs < MIN_INTERVAL_MS) {
            return JSONObject()
                .put("started", false)
                .put("live_rtt_ms", CoreStatus.liveRttMs)
        }
        if (!inFlight.compareAndSet(false, true)) {
            return JSONObject()
                .put("started", false)
                .put("live_rtt_ms", CoreStatus.liveRttMs)
        }
        val appContext = context.applicationContext
        worker.execute { runProbe(appContext) }
        return JSONObject()
            .put("started", true)
            .put("live_rtt_ms", CoreStatus.liveRttMs)
    }

    fun cancel() {
        synchronized(lock) {
            currentSession?.cancel()
            currentSession = null
        }
    }

    fun reset() {
        cancel()
        lastProbeElapsedMs = 0L
        CoreStatus.liveRttMs = -1L
    }

    private fun runProbe(context: Context) {
        var session: ActiveRttSession? = null
        try {
            val owner = CoreStatus.activeService ?: return
            val currentTun = owner.tun ?: return
            if (CoreStatus.phase != "CONNECTED") return
            val currentEndpoint = CoreStatus.endpointID
            val currentClassic = CoreStatus.activeClassicTarget
            val currentConnectedSince = CoreStatus.connectedSince

            val base = FetchNetwork(context)
            val cachedCertificates = base.certificates()
            if (CoreStatus.phase != "CONNECTED" || CoreStatus.activeService !== owner || owner.tun !== currentTun) return

            val platform = object : ProbePlatform {
                override fun protectNode(fd: Int) = base.protectNode(fd)
                override fun certificates() = cachedCertificates
                override fun bindCurrent(fd: Int) {
                    val cm = context.getSystemService(ConnectivityManager::class.java)
                    val active = cm.activeNetwork
                    if (CoreStatus.phase != "CONNECTED" ||
                        CoreStatus.activeService !== owner ||
                        owner.tun !== currentTun ||
                        CoreStatus.endpointID != currentEndpoint ||
                        CoreStatus.activeClassicTarget != currentClassic ||
                        CoreStatus.connectedSince != currentConnectedSince ||
                        cm.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true
                    ) throw IOException("PROBE_NETWORK_CHANGED")
                    ParcelFileDescriptor.fromFd(fd).use { active!!.bindSocket(it.fileDescriptor) }
                    if (CoreStatus.phase != "CONNECTED" ||
                        CoreStatus.activeService !== owner ||
                        owner.tun !== currentTun ||
                        CoreStatus.endpointID != currentEndpoint ||
                        CoreStatus.activeClassicTarget != currentClassic ||
                        CoreStatus.connectedSince != currentConnectedSince ||
                        cm.activeNetwork != active ||
                        VpnService.prepare(context) != null
                    ) throw IOException("PROBE_NETWORK_CHANGED")
                }
            }

            session = Netapi.newActiveRttSession(platform)
            synchronized(lock) { currentSession = session }
            val measured = session.run()
            lastProbeElapsedMs = SystemClock.elapsedRealtime()
            if (measured > 0L &&
                CoreStatus.phase == "CONNECTED" &&
                CoreStatus.activeService === owner &&
                owner.tun === currentTun &&
                CoreStatus.endpointID == currentEndpoint &&
                CoreStatus.activeClassicTarget == currentClassic &&
                CoreStatus.connectedSince == currentConnectedSince
            ) {
                CoreStatus.liveRttMs = measured
            }
        } catch (_: Exception) {
            lastProbeElapsedMs = SystemClock.elapsedRealtime()
        } finally {
            session?.cancel()
            synchronized(lock) {
                if (currentSession === session) currentSession = null
            }
            inFlight.set(false)
        }
    }
}
