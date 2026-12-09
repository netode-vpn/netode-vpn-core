package xyz.netode.core

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/** Separate encrypted intent: never changes login tokens or a paid profile. */
internal class CheckoutJournal(context: Context,file: File,alias: String,thumb: String) {
    private companion object { const val MAX_ACCOUNTS = 32 }
    private val store=CoreSecureStore(context,file,"$alias-state","$alias-checkout",
        tag={MessageDigest.getInstance("SHA-256").digest(thumb.toByteArray())})
    private fun empty(account: String)=JSONObject().put("v",1).put("account",account).put("session","")
        .put("pending",JSONObject.NULL).put("link",JSONObject.NULL).put("status",JSONObject.NULL).put("error","")
    private fun validate(value: JSONObject, account: String) {
        check(account.length in 1..128 && value.length()==7 && value.getInt("v")==1 && value.getString("account")==account) {"CHECKOUT_STORAGE_UNAVAILABLE"}
        value.getString("session");value.getString("error")
        for (field in listOf("pending","link","status")) check(value.has(field)&&(value.isNull(field)||value.get(field) is JSONObject)) {"CHECKOUT_STORAGE_UNAVAILABLE"}
    }
    private fun accounts(raw: ByteArray): JSONObject {
        if(raw.isEmpty()) return JSONObject()
        val value=JSONObject(String(raw,Charsets.UTF_8))
        if(value.getInt("v")==1) {
            val account=value.getString("account");validate(value,account)
            return JSONObject().put(account,value)
        }
        check(value.getInt("v")==2&&value.length()==2) {"CHECKOUT_STORAGE_UNAVAILABLE"}
        val entries=value.getJSONObject("accounts")
        check(entries.length()<=MAX_ACCOUNTS) {"CHECKOUT_STORAGE_UNAVAILABLE"}
        for(account in entries.keys()) validate(entries.getJSONObject(account),account)
        return entries
    }
    suspend fun read(account: String): JSONObject {
        val raw=store.read()
        try {
            return accounts(raw).optJSONObject(account)?:empty(account)
        } finally {raw.fill(0)}
    }
    suspend fun save(value: JSONObject) {
        val copy=JSONObject(value.toString());val account=copy.getString("account");validate(copy,account)
        store.update {raw ->
            val entries=accounts(raw)
            check(entries.has(account)||entries.length()<MAX_ACCOUNTS) {"CHECKOUT_STORAGE_UNAVAILABLE"}
            entries.put(account,copy)
            JSONObject().put("v",2).put("accounts",entries).toString().toByteArray(Charsets.UTF_8)
        }.fill(0)
    }
    suspend fun forget(account: String) {
        store.update { raw ->
            val entries = accounts(raw)
            entries.remove(account)
            JSONObject().put("v", 2).put("accounts", entries).toString().toByteArray(Charsets.UTF_8)
        }.fill(0)
    }
    suspend fun close()=store.close()
}
