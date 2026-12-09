package xyz.netode.core

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import xyz.netode.netapi.Netapi

/** Display-only cache, serialized by SessionManager; never modifies paid VPN state. */
internal class SubscriptionCache(context: Context, file: File, alias: String, private val thumb: String, private val inventory: Boolean=false) {
    private val store=CoreSecureStore(context,file,"$alias-state",if(inventory) "$alias-inventory" else "$alias-subscription",
        tag={MessageDigest.getInstance("SHA-256").digest(thumb.toByteArray())})
    private fun empty(account: String, session: String)=JSONObject().put("v",1).put("account_scope",account).put("session",session).put("thumb",thumb)
        .put("snapshot",JSONObject.NULL).put("received_at",0).put("last_attempt",0).put("error","")
    private suspend fun read(account: String, session: String): JSONObject {
        val raw=store.read()
        try {
            if(raw.isEmpty()) return empty(account,session)
            val value=JSONObject(String(raw,Charsets.UTF_8))
            check(value.length()==8&&value.getInt("v")==1&&value.getString("thumb")==thumb)
            return if(value.getString("account_scope")==account&&value.getString("session")==session) value else empty(account,session)
        } finally {raw.fill(0)}
    }
    private suspend fun save(value: JSONObject) {store.update {value.toString().toByteArray(Charsets.UTF_8)}.fill(0)}
    private fun validate(raw: ByteArray, account: String, now: Long): ByteArray =
        if(inventory) Netapi.validateSubscriptionInventory(raw,account,thumb,now) else Netapi.validateSubscriptionSnapshot(raw,account,thumb,now)
    suspend fun result(account: String, session: String, now: Long, code: String, body: ByteArray?=null) {
        val value=read(account,session)
        if(body!=null) {
            val validated=validate(body,account,now)
            try {
                val snapshot=JSONObject(String(validated,Charsets.UTF_8))
                val previous=value.optJSONObject("snapshot")
                check(previous==null||snapshot.getLong("observed_at")>=previous.getLong("observed_at")) {"SUBSCRIPTION_ROLLBACK_REJECTED"}
                value.put("snapshot",snapshot).put("received_at",now)
            } finally {validated.fill(0)}
        }
        value.put("last_attempt",now).put("error",if(code=="OK") "" else code)
        save(value)
    }
    suspend fun summary(account: String, session: String, now: Long): JSONObject {
        val value=read(account,session);val snapshot=value.optJSONObject("snapshot")
        if(snapshot!=null) {
            val raw=snapshot.toString().toByteArray(Charsets.UTF_8)
            try {validate(raw,account,snapshot.getLong("observed_at")).fill(0)} finally {raw.fill(0)}
        }
        val due=now<value.getLong("received_at")||now-value.getLong("received_at")>=300
        return JSONObject().put("snapshot",snapshot?:JSONObject.NULL).put("received_at",value.getLong("received_at"))
            .put("last_attempt",value.getLong("last_attempt")).put("error",value.getString("error"))
            .put("stale",snapshot!=null&&(due||value.getString("error").isNotEmpty()))
            .put("refresh_due",now<value.getLong("last_attempt")||now-value.getLong("last_attempt")>=300)
    }
    suspend fun clear() {store.update {empty("","").toString().toByteArray(Charsets.UTF_8)}.fill(0)}
    suspend fun close() {store.close()}
}
