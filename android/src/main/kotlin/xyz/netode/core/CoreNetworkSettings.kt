package xyz.netode.core

import android.content.Context
import kotlinx.coroutines.runBlocking
import org.json.JSONObject

internal object CoreNetworkSettings {
    const val DEFAULT_LAN_PROXY_PORT = 10808
    const val MIN_LAN_PROXY_PORT = 1024
    const val MAX_LAN_PROXY_PORT = 65535

    data class Snapshot(
        val revision: Long = 0,
        val mtu: Int = 0,
        val allowLan: Boolean = false,
        val russianSitesDirect: Boolean = true,
        val killSwitchSoft: Boolean = true,
        val lanProxyEnabled: Boolean = false,
        val lanProxyPort: Int = DEFAULT_LAN_PROXY_PORT,
    ) {
        fun json(): JSONObject = JSONObject()
            .put("revision", revision)
            .put("mtu", mtu)
            .put("allow_lan", allowLan)
            .put("russian_sites_direct", russianSitesDirect)
            .put("kill_switch_soft", killSwitchSoft)
            .put("lan_proxy_enabled", lanProxyEnabled)
            .put("lan_proxy_port", lanProxyPort)
    }

    private const val MAX_REVISION = 9_007_199_254_740_991L
    private val lock = Any()
    private var storage: CoreSecureStore? = null

    private fun store(context: Context): CoreSecureStore = storage ?: CoreSecureStore(
        context.applicationContext, context.noBackupFilesDir.resolve("core/network-settings.bin"),
        "netode-network-settings-v1", "network-settings", tag = { ByteArray(32) },
    ).also { storage = it }

    internal fun encodeSnapshot(snapshot: Snapshot): ByteArray =
        snapshot.json().put("v", 4).toString().toByteArray(Charsets.UTF_8)

    internal fun decodeSnapshot(raw: ByteArray): Snapshot {
        if (raw.isEmpty()) return Snapshot()
        val json = JSONObject(String(raw, Charsets.UTF_8))
        val version = json.getInt("v")
        check(
            (version == 1 && json.length() == 3) ||
                (version == 2 && json.length() == 4) ||
                (version == 3 && json.length() == 6) ||
                (version == 4 && json.length() == 8),
        ) {
            "NETWORK_SETTINGS_STORAGE"
        }
        val result = Snapshot(
            revision = json.getLong("revision"),
            mtu = json.getInt("mtu"),
            allowLan = version >= 2 && json.getBoolean("allow_lan"),
            russianSitesDirect = if (version >= 3) json.getBoolean("russian_sites_direct") else true,
            killSwitchSoft = if (version >= 3) json.getBoolean("kill_switch_soft") else true,
            lanProxyEnabled = version >= 4 && json.getBoolean("lan_proxy_enabled"),
            lanProxyPort = if (version >= 4) json.getInt("lan_proxy_port") else DEFAULT_LAN_PROXY_PORT,
        )
        check(
            result.revision in 0..MAX_REVISION &&
                (result.mtu == 0 || result.mtu in 1280..1500) &&
                result.lanProxyPort in MIN_LAN_PROXY_PORT..MAX_LAN_PROXY_PORT,
        ) { "NETWORK_SETTINGS_STORAGE" }
        return result
    }

    private fun read(context: Context): Snapshot {
        val raw = runBlocking { store(context).read() }
        return try { decodeSnapshot(raw) } finally { raw.fill(0) }
    }

    fun snapshot(context: Context): Snapshot = synchronized(lock) { read(context) }

    private fun expected(context: Context, params: JSONObject): Snapshot = read(context).also {
        if (params.has("expected_revision")) {
            check(it.revision == params.getLong("expected_revision")) { "NETWORK_SETTINGS_STALE" }
        }
    }

    fun setMtu(context: Context, params: JSONObject): JSONObject =
        update(context, params) { it.copy(mtu = params.getInt("mtu")) }

    fun setLan(context: Context, params: JSONObject): JSONObject =
        update(context, params) { it.copy(allowLan = params.getBoolean("allow_lan")) }

    fun setLanProxy(context: Context, params: JSONObject): JSONObject {
        val enabled = params.getBoolean("enabled")
        val port = params.getInt("port")
        check(port in MIN_LAN_PROXY_PORT..MAX_LAN_PROXY_PORT) { "INVALID_REQUEST" }
        return update(context, params) { it.copy(lanProxyEnabled = enabled, lanProxyPort = port) }
    }

    fun setRussianSitesDirect(context: Context, params: JSONObject): JSONObject =
        update(context, params) { it.copy(russianSitesDirect = params.getBoolean("enabled")) }

    fun setKillSwitchSoft(context: Context, params: JSONObject): JSONObject =
        update(context, params) { it.copy(killSwitchSoft = params.getBoolean("enabled")) }

    private fun update(context: Context, params: JSONObject, change: (Snapshot) -> Snapshot): JSONObject = synchronized(lock) {
        val before = expected(context, params)
        val edited = change(before)
        if (before == edited) return@synchronized before.json()
        check(before.revision < MAX_REVISION) { "NETWORK_SETTINGS_STORAGE" }
        val next = edited.copy(revision = before.revision + 1)
        runBlocking {
            store(context).update { raw ->
                check(decodeSnapshot(raw).revision == before.revision) { "NETWORK_SETTINGS_STALE" }
                encodeSnapshot(next)
            }
        }.fill(0)
        next.json()
    }

    fun apply(context: Context, params: JSONObject): JSONObject = synchronized(lock) {
        val saved = expected(context, params)
        val service = CoreStatus.activeService
        val active = service?.activeNetworkSettings()?.first
        check(service != null && active != null && (CoreStatus.savedProfileActive || CoreStatus.classicProfileActive)) { "APP_ROUTING_REQUIRES_STOP" }
        if (saved.revision != active) {
            check(service.protectionStatus().optBoolean("lockdown_enabled")) { "APP_ROUTING_REQUIRES_LOCKDOWN" }
            check(!CoreServers.summary(context).getBoolean("busy")) { "APP_ROUTING_BUSY" }
            service.reloadAppRouting(CoreAppRouting.snapshot(context).policy.revision, networkRevision = saved.revision)
        }
        saved.json()
    }
}
