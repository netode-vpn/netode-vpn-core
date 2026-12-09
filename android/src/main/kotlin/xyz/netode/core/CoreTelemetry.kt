package xyz.netode.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

internal data class TelemetryEventKey(
    val protocol: String,
    val outcome: String,
    val latencyBucketMs: String,
    val cascadeStep: Int,
)

/**
 * Pure anonymized reachability telemetry aggregator matching docs/MOBILE_API_V1_CONTRACT.md §3.9 (D23).
 * Records ONLY Netode protocol reachability events — NEVER IP addresses, account IDs, device IDs, or classic profiles.
 */
internal object TelemetryPayloadBuilder {
    private val allowedProtocols = setOf(
        "vless-reality-tcp",
        "vless-reality-xhttp",
        "shadowtls-v3",
        "hysteria2-salamander",
    )
    private val allowedOutcomes = setOf("success", "timeout", "reset", "tls_error", "probe_failed")

    fun latencyBucket(latencyMs: Long?): String = when {
        latencyMs == null || latencyMs < 0L -> "none"
        latencyMs < 50L -> "lt50"
        latencyMs <= 150L -> "50_150"
        latencyMs <= 500L -> "150_500"
        else -> "gt500"
    }

    fun sanitizeCarrierCode(raw: String?): String {
        val digits = raw?.trim().orEmpty()
        return if (digits.length in 5..6 && digits.all { it in '0'..'9' }) digits else ""
    }

    fun sanitizeCountryHint(raw: String?): String {
        val upper = raw?.trim()?.uppercase(Locale.US).orEmpty()
        return if (upper.length == 2 && upper.all { it in 'A'..'Z' }) upper else ""
    }

    fun buildPayload(
        appVersion: String,
        engineName: String,
        networkType: String,
        carrierCode: String,
        countryHint: String,
        events: Map<TelemetryEventKey, Int>,
    ): JSONObject? {
        val safeEngine = if (engineName == "xray") "xray" else "singbox"
        val safeNet = if (networkType in setOf("wifi", "cellular", "other")) networkType else "other"
        val safeVersion = appVersion.filterNot(Char::isISOControl).take(32).ifEmpty { "1.0.0" }
        val rows = JSONArray()
        for ((key, count) in events.entries.take(20)) {
            if (key.protocol !in allowedProtocols || key.outcome !in allowedOutcomes) continue
            rows.put(
                JSONObject()
                    .put("protocol", key.protocol)
                    .put("outcome", key.outcome)
                    .put("latency_bucket_ms", key.latencyBucketMs)
                    .put("cascade_step", key.cascadeStep.coerceIn(1, 10))
                    .put("count", count.coerceIn(1, 1000)),
            )
        }
        if (rows.length() == 0) return null
        return JSONObject()
            .put("app_version", safeVersion)
            .put("engine", safeEngine)
            .put("network_type", safeNet)
            .put("carrier_code", sanitizeCarrierCode(carrierCode))
            .put("country_hint", sanitizeCountryHint(countryHint))
            .put("events", rows)
    }
}

/** Sends voluntary anonymized Netode reachability telemetry via anonymous FetchSession (ZERO Authorization/DPoP headers). */
internal object CoreTelemetry {
    private val lock = Any()
    private val pending = LinkedHashMap<TelemetryEventKey, Int>()

    fun recordNetodeOutcome(protocol: String, outcome: String, latencyMs: Long? = null, cascadeStep: Int = 1) {
        val key = TelemetryEventKey(
            protocol = protocol,
            outcome = outcome,
            latencyBucketMs = TelemetryPayloadBuilder.latencyBucket(latencyMs),
            cascadeStep = cascadeStep.coerceIn(1, 10),
        )
        synchronized(lock) {
            if (pending.size >= 20 && key !in pending) return
            pending[key] = ((pending[key] ?: 0) + 1).coerceAtMost(1000)
        }
    }

    fun submitSummary(context: Context): JSONObject {
        val statusRes = CoreRuntime.transaction(
            JSONObject().put("v", 2).put("id", "telemetry-check").put("op", "telemetry_status")
                .put("params", JSONObject()).toString().toByteArray(Charsets.UTF_8),
        ).getJSONObject("response").getJSONObject("data")
        check(statusRes.optBoolean("opt_in")) { "TELEMETRY_DISABLED" }

        val snapshot = synchronized(lock) {
            val copy = LinkedHashMap(pending)
            if (copy.isEmpty() && CoreStatus.savedProfileActive && CoreStatus.activeProtocol.isNotEmpty()) {
                val fallbackKey = TelemetryEventKey(CoreStatus.activeProtocol, "success", "none", 1)
                copy[fallbackKey] = 1
            }
            copy
        }

        val appVersion = runCatching {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName
        }.getOrNull().orEmpty().ifEmpty { "1.0.0" }
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val caps = cm?.getNetworkCapabilities(CoreStatus.activeService?.physicalNetwork() ?: cm.activeNetwork)
        val networkType = when {
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "wifi"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "cellular"
            else -> "other"
        }
        val tm = context.getSystemService(TelephonyManager::class.java)
        val carrierCode = if (networkType == "cellular") tm?.networkOperator.orEmpty() else ""
        val countryHint = tm?.networkCountryIso.orEmpty()

        val payload = TelemetryPayloadBuilder.buildPayload(
            appVersion = appVersion,
            engineName = NativeEngineInfo.engineName(),
            networkType = networkType,
            carrierCode = carrierCode,
            countryHint = countryHint,
            events = snapshot,
        )

        if (payload != null && CoreRuntime.configured()) {
            val fetchReq = JSONObject()
                .put("v", 2)
                .put("id", "telemetry-submit")
                .put("op", "fetch")
                .put(
                    "params",
                    JSONObject()
                        .put("operation", "reachability_telemetry")
                        .put("bearer", "")
                        .put("telemetry", payload),
                )
                .toString().toByteArray(Charsets.UTF_8)
            val session = CoreRuntime.newFetch(fetchReq, FetchNetwork(context.applicationContext))
            try {
                val raw = session.run()
                val res = try { JSONObject(String(raw, Charsets.UTF_8)) } finally { raw.fill(0) }
                check(res.optString("code") == "OK") { res.optString("code", "FETCH_UNAVAILABLE") }
            } finally {
                session.cancel()
                fetchReq.fill(0)
            }
            synchronized(lock) { pending.clear() }
        }

        val stamped = CoreRuntime.transaction(
            JSONObject().put("v", 2).put("id", "telemetry-stamp").put("op", "submit_reachability_summary")
                .put("params", JSONObject()).toString().toByteArray(Charsets.UTF_8),
        ).getJSONObject("response")
        return stamped.getJSONObject("data")
    }
}
