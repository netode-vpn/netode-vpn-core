package xyz.netode.core

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import xyz.netode.netapi.Netapi

/** Account-bound encrypted display state and a resend intent independent of token refresh. */
internal class EmailVerificationStore(context: Context,private val file: File,alias: String,private val thumb: String) {
    private val store=CoreSecureStore(context,file,"$alias-state","$alias-email",
        tag={MessageDigest.getInstance("SHA-256").digest(thumb.toByteArray())})
    private fun empty(account: String)=JSONObject().put("v",1).put("account",account).put("thumb",thumb)
        .put("snapshot",JSONObject.NULL).put("received_at",0).put("last_attempt",0).put("error","")
        .put("pending",JSONObject.NULL).put("receipt",JSONObject.NULL).put("receipt_at",0).put("cooldown",0)
    suspend fun read(account: String): JSONObject {
        val raw=store.read()
        try {
            if(raw.isEmpty())return empty(account)
            val value=JSONObject(String(raw,Charsets.UTF_8))
            check(value.length()==11&&value.getInt("v")==1&&value.getString("thumb")==thumb) {"EMAIL_STORAGE_UNAVAILABLE"}
            if(value.getString("account")!=account)return empty(account)
            value.optJSONObject("pending")?.let {check(it.length()==1&&it.getString("key").matches(Regex("[A-Za-z0-9_-]{43}"))) {"EMAIL_STORAGE_UNAVAILABLE"}}
            value.optJSONObject("snapshot")?.let {snapshot ->
                val encoded=snapshot.toString().toByteArray(Charsets.UTF_8)
                try {Netapi.validateAccountSnapshot(encoded,account,thumb,snapshot.getLong("observed_at")).fill(0)} finally {encoded.fill(0)}
            }
            value.optJSONObject("receipt")?.let {receipt ->
                val encoded=receipt.toString().toByteArray(Charsets.UTF_8)
                try {Netapi.validateEmailReceipt(encoded,account,thumb,receipt.getString("operation_key")).fill(0)} finally {encoded.fill(0)}
            }
            return value
        } finally {raw.fill(0)}
    }
    suspend fun save(value: JSONObject) {store.update {value.toString().toByteArray(Charsets.UTF_8)}.fill(0)}
    suspend fun summary(account: String,now: Long): JSONObject {
        val value=read(account);val snapshot=value.optJSONObject("snapshot")
        return JSONObject().put("snapshot",snapshot?:JSONObject.NULL)
            .put("received_at",value.getLong("received_at")).put("last_attempt",value.getLong("last_attempt"))
            .put("error",value.getString("error"))
            .put("pending",!value.isNull("pending"))
            .put("mail_state",if(value.getLong("receipt_at")>(snapshot?.optLong("observed_at")?:0))
                value.optJSONObject("receipt")?.optString("mail_state")?:"none" else snapshot?.optString("mail_state")?:"none")
            .put("retry_after_seconds",(value.getLong("cooldown")-now).coerceIn(0L,86400L))
            .put("retry_at",value.getLong("cooldown"))
            .put("stale",snapshot!=null&&(value.getString("error").isNotEmpty()||now<snapshot.getLong("observed_at")||now-snapshot.getLong("observed_at")>=300))
            .put("refresh_due",now<value.getLong("last_attempt")||now-value.getLong("last_attempt")>=300)
    }
    suspend fun clear() {if(file.exists())save(empty(""))}
    suspend fun close()=store.close()
}
