package xyz.netode.core

import org.json.JSONArray
import org.json.JSONObject

/** Reduces private native replies to bounded labels for the own-UID debug snapshot. */
internal object FetchAttemptDiagnostics {
    fun summarize(attempts: JSONArray?, limit: Int): JSONArray {
        val result=JSONArray()
        if(!BuildConfig.DEBUG) return result
        val codes=setOf("OK","FETCH_POLICY_REJECTED","FETCH_CANCELLED","FETCH_DEADLINE",
            "FETCH_TRANSPORT_FAILED","FETCH_HTTP_FAILED","AUTH_REQUIRED","ACCESS_DENIED",
            "RATE_LIMITED","REDIRECT_REJECTED","FETCH_SIZE_REJECTED","FETCH_RESPONSE_REJECTED")
        val stages=setOf("DIAL","TLS","HEADERS","BODY","HTTP_STATUS","RESPONSE_POLICY",
            "COMPLETE","SIGNED_RESPONSE","PROBE_CONTENT")
        val failures=setOf("NONE","CANCELLED","TIMEOUT","POLICY","RESET","REFUSED","NO_ROUTE",
            "PERMISSION","CLOSED","TRUNCATED","EOF","CERTIFICATE","TLS_RECORD","TLS_ALERT","HTTP_IN_TLS","OTHER")
        for(index in 0 until minOf(attempts?.length()?:0,limit.coerceIn(0,12))) {
            val item=attempts?.optJSONObject(index)?:continue
            val detail=item.optJSONObject("diagnostic")
            result.put(JSONObject()
                .put("code",item.optString("code").takeIf {it in codes}?:"OTHER")
                .put("stage",detail?.optString("stage")?.takeIf {it in stages}?:"UNKNOWN")
                .put("failure",detail?.optString("failure")?.takeIf {it in failures}?:"UNKNOWN")
                .put("http_status",(detail?.optInt("http_status")?:0).coerceIn(0,599))
                .put("bytes_received",(detail?.optInt("bytes_received")?:0).coerceIn(0,384*1024+1)))
        }
        return result
    }
}
