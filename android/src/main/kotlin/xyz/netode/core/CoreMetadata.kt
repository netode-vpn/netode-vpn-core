package xyz.netode.core

import android.content.Context
import android.content.Intent
import android.util.Base64
import org.json.JSONObject
import xyz.netode.netapi.MetadataSession

/** Uses public transport only. Session credentials never enter this operation. */
internal object CoreMetadata {
    private val monitor = Any()
    private var active: MetadataSession? = null
    private var preparing=false
    private var cancelled = false
    @Volatile internal var debugAttemptCodes: List<String> = emptyList()
    @Volatile internal var debugAttemptDetails: String = "[]"
    fun reset() = synchronized(monitor) { check(active == null&&!preparing) {"FETCH_BUSY"}; cancelled = false }
    fun cancel() = synchronized(monitor) { cancelled = true; active?.cancel(); Unit }
    fun refresh(context: Context, stopped: () -> Boolean): String = refreshOwned(context,stopped,sessionOwner={})
    fun refreshOwned(context: Context, stopped: () -> Boolean,commit: ((ByteArray) -> JSONObject)?=null,sessionOwner: (MetadataSession?) -> Unit): String {
        if (!CoreMaintenance.metadataAllowed(context)) return "RATE_LIMITED"
        synchronized(monitor) {check(active==null&&!preparing) {"FETCH_BUSY"};preparing=true}
        val session = try {CoreRuntime.newMetadata(FetchNetwork(context))}
            catch(error: Exception) {synchronized(monitor) {preparing=false};throw error}
        try {
        sessionOwner(session)
        if(BuildConfig.DEBUG) {debugAttemptCodes=emptyList();debugAttemptDetails="[]"}
        val wasStopped = stopped()
        synchronized(monitor) { if (cancelled || wasStopped) session.cancel(); active = session;preparing=false }
            val raw = session.run()
            try {
                val response = JSONObject(String(raw, Charsets.UTF_8))
                val code = response.getString("code")
                if(BuildConfig.DEBUG) {
                    val allowed=setOf("OK","FETCH_POLICY_REJECTED","FETCH_CANCELLED","FETCH_DEADLINE",
                        "FETCH_TRANSPORT_FAILED","FETCH_HTTP_FAILED","AUTH_REQUIRED","ACCESS_DENIED",
                        "RATE_LIMITED","REDIRECT_REJECTED","FETCH_SIZE_REJECTED","FETCH_RESPONSE_REJECTED")
                    val attempts=response.optJSONArray("attempts")
                    debugAttemptDetails=FetchAttemptDiagnostics.summarize(attempts,12).toString()
                    debugAttemptCodes=(0 until minOf(attempts?.length()?:0,12)).map {index ->
                        attempts!!.getJSONObject(index).optString("code").takeIf {it in allowed}?:"OTHER"
                    }
                }
                if (code == "RATE_LIMITED") CoreMaintenance.metadataRateLimit(context, response.optInt("retry_after_seconds",60))
                if (code != "OK") return code
                if(stopped())return "FETCH_CANCELLED"
                val body = Base64.decode(response.getString("body"), Base64.NO_WRAP)
                try {
                    val request = JSONObject().put("v", 2).put("id", "metadata-commit").put("op", "install_metadata")
                        .put("params", JSONObject().put("bundle", JSONObject(String(body, Charsets.UTF_8)))).toString().toByteArray()
                    val result = try { commit?.invoke(request) ?: CoreSession.commitMetadata { CoreRuntime.transaction(request) } } finally { request.fill(0) }
                    if (result.getString("code") == "OK") {
                        CoreServers.cancelAll()
                        CoreFetch.cancelAll()
                        // A newly accepted revocation must also affect an already running paid tunnel.
                        if (CoreStatus.savedProfileActive || CoreStatus.savedStartPending) {
                            val usable = try { CoreRuntime.profileStatus(); true } catch (_: Exception) { false }
                            if (!usable) {
                                context.stopService(Intent(context, VpnRecoveryService::class.java))
                                CoreStatus.activeService?.cancelRecovery()
                                CoreRuntime.disableRecovery()
                                if (CoreStatus.activeService != null)
                                    context.startService(Intent(context, NetodeVpnService::class.java).setAction(NetodeVpnService.STOP))
                            }
                        }
                    }
                    return result.getString("code")
                } finally { body.fill(0) }
            } finally { raw.fill(0) }
        } finally { session.cancel(); synchronized(monitor) { if (active === session) active = null;preparing=false };sessionOwner(null) }
    }
}
