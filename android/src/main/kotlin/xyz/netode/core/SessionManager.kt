package xyz.netode.core

import android.content.Context
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import xyz.netode.netapi.Netapi
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom

/** Private transport result and credentials never go to UI/job-status IPC. */
internal interface SessionWire {
    fun execute(request: JSONObject, identity: DeviceIdentity): JSONObject
    fun cancel()
}

/** One actor per :vpn. The encrypted journal precedes EVERY mutating request. */
internal class SessionManager(context: Context, val file: File, alias: String,
    private val wire: SessionWire, private val now: () -> Long,
    private val install: (ByteArray, ByteArray) -> String,
    private val commit: () -> Boolean = { true },
    private val installSelected: ((ByteArray,ByteArray,JSONObject)->String)? = null,
    private val selectedReceipt: ()->JSONObject? = { null },
    private val canSelect: ()->Boolean = { false },
    private val clearSessionProfile: (Boolean) -> Unit = {},
    private val checkoutCreationBlocked: () -> Boolean = { false },
    private val stopVpnBeforeLogout: suspend (() -> Boolean) -> Unit = {}) {
    private val lock=Mutex()
    private var deviceSnapshot: Pair<String, JSONObject>? = null
    private var transactionsSnapshot: Pair<String, JSONObject>? = null
    private var referralSnapshot: Pair<String, JSONObject>? = null
    private var recoveredSelection=false
    private var billingBinding=""
    private var billingPreview=JSONObject()
    private var trialBinding=""
    private var trialPreview=JSONObject()
    private data class ClosureApproval(
        val session: String, val request: String, val verifier: String, val expires: Long,
        val approved: Boolean = false,
    )
    private var closureApproval: ClosureApproval? = null
    val identity=DeviceIdentity(context,"$alias-device",create=!file.exists(),now=now)
    private val subscriptionCache=SubscriptionCache(context,File(file.parentFile,file.name+".subscription"),alias,identity.thumb)
    private val guestCache=SubscriptionCache(context,File(file.parentFile,file.name+".guest-subscription"),"$alias-guest",identity.thumb)
    private val inventoryCache=SubscriptionCache(context,File(file.parentFile,file.name+".subscriptions"),alias,identity.thumb,inventory=true)
    private val checkoutJournal=CheckoutJournal(context,File(file.parentFile,file.name+".checkout"),"$alias-checkout",identity.thumb)
    private val emailStore=EmailVerificationStore(context,File(file.parentFile,file.name+".email"),"$alias-email",identity.thumb)
    private val appContext = context.applicationContext
    private val supportReplyNotifications = SupportReplyNotifications(appContext)
    private val store=CoreSecureStore(context,file,"$alias-state","netode-mobile-session",
        tag={ MessageDigest.getInstance("SHA-256").digest(identity.thumb.toByteArray()) })
    private fun empty()=JSONObject().put("v",1).put("thumb",identity.thumb).put("tokens",JSONObject.NULL)
        .put("pending",JSONObject.NULL).put("reauth",false).put("cooldown",0)
    private suspend fun read(): JSONObject {
        val raw=store.read()
        try {
            if (raw.isEmpty()) return empty()
            val result=JSONObject(String(raw,Charsets.UTF_8))
            val fields = setOf("v","thumb","tokens","pending","reauth","cooldown")
            val stored = result.keys().asSequence().toSet()
            check(stored.containsAll(fields) && (fields+"guest"+"trial"+"telegram_link_result"+"google_link_session"+"closure_cleanup").containsAll(stored) &&
                result.getInt("v")==1 && result.getString("thumb")==identity.thumb) { "SESSION_STATE_INVALID" }
            if(!result.isNull("pending")) {
                val pending=result.getJSONObject("pending")
                if(pending.getString("kind")=="select"&&!pending.isNull("candidate")) {
                    val receipt=selectedReceipt()
                    val candidate=pending.getJSONObject("candidate")
                    if(receipt!=null&&receipt.optString("operation_tag")==selectionTag(pending)&&
                        receipt.optString("session")==candidate.getString("session")&&
                        receipt.optString("subscription_id")==pending.getString("subscription_id")) {
                        // Profile + receipt already committed in the core's atomic
                        // store. Finish an interrupted session save without HTTP.
                        result.put("tokens",candidate).put("pending",JSONObject.NULL).put("reauth",false).put("cooldown",0)
                        save(result)
                        recoveredSelection=true
                    }
                }
            }
            return result
        } finally { raw.fill(0) }
    }
    private suspend fun save(value: JSONObject) { store.update { value.toString().toByteArray() }.fill(0) }
    fun status(): JSONObject=runBlocking { lock.withLock {
        val s=read()
        val prompt=s.optJSONObject("pending")?.optJSONObject("telegram_prompt")
        val pairPrompt=s.optJSONObject("pending")?.optJSONObject("pair_prompt")
        val account=s.optJSONObject("tokens")
        val telegramLinkResult = s.optJSONObject("telegram_link_result")?.takeIf {
            account != null && !s.getBoolean("reauth") && it.optString("session") == account.optString("session")
        }?.optString("status")?.takeIf { it == "linked" || it == "conflict" }
        val trial=if(account!=null && s.isNull("guest") && !s.getBoolean("reauth")) {
            val session=account.getString("session")
            val pending=s.optJSONObject("trial")?.takeIf { it.optString("session")==session }
            if(pending!=null) JSONObject().put("state","pending").put("offer",pending.getJSONObject("offer"))
            else if(trialBinding==session && trialPreview.has("state")) trialPreview else null
        } else null
        JSONObject().put("authenticated",!s.isNull("tokens") && !s.getBoolean("reauth"))
            .put("guest_active", !s.isNull("guest"))
            .put("guest_fallback_available", s.optJSONObject("pending")?.optBoolean("fallback_available") == true)
            .put("trial",trial ?: JSONObject.NULL)
            .put("telegram_link_result", telegramLinkResult ?: JSONObject.NULL)
            .put("google_linked", account != null && !s.getBoolean("reauth") &&
                (s.optString("google_link_session").takeIf(String::isNotEmpty) == account.optString("session") ||
                    account.optBoolean("google_login_session")))
            .put("reauth_required",s.getBoolean("reauth")).put("pending_operation",if(s.isNull("pending")) JSONObject.NULL else s.getJSONObject("pending").getString("kind"))
            .put("key_security",identity.security)
            .put("retry_after_seconds",(s.getLong("cooldown")-now()).coerceIn(0L,86400L))
            .put("retry_at",s.getLong("cooldown"))
            .put("account_only",!s.isNull("tokens")&&s.getJSONObject("tokens").optBoolean("account_only",false))
            .put("telegram_code_session",s.optJSONObject("tokens")?.optBoolean("telegram_code_session")==true)
            .put("telegram_approval_session", account?.optBoolean("telegram_approval_session") == true)
            .put("telegram_prompt",prompt ?: JSONObject.NULL)
            .put("pair_code",pairPrompt?.getString("display_code") ?: JSONObject.NULL)
    } }

    fun resumeAccountClosure(): Boolean = runBlocking { lock.withLock {
        val account = read().optString("closure_cleanup")
        account.isEmpty() || finishAccountClosure(account)
    } }
    fun login(grant: String, subscription: String, cancelled: ()->Boolean): String=runBlocking { lock.withLock {
        val s=read();check(s.isNull("tokens")) { "SESSION_ALREADY_EXISTS" };check(s.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        check(!cancelled()) { "SESSION_CANCELLED" }
        s.put("pending",JSONObject().put("kind","lab_login").put("key",secret()).put("grant",grant).put("subscription_id",subscription))
        save(s);perform(s,cancelled)
    } }
    fun stagingLogin(email: String,password: String,subscription: String,cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        check(BuildConfig.DEBUG);val s=read();check(s.isNull("tokens")) {"SESSION_ALREADY_EXISTS"};check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"}
        check(!cancelled()) {"SESSION_CANCELLED"}
        s.put("pending",JSONObject().put("kind","staging_login").put("key",secret()).put("grant","").put("subscription_id",subscription).put("email",email).put("password",password))
        save(s);perform(s,cancelled)
    }}
    fun passwordLogin(email: String,password: String,subscription: String,cancelled: ()->Boolean,accountMode: Boolean=false): String=runBlocking {lock.withLock {
        check(CoreRuntime.configured()) {"TRUST_UNCONFIGURED"}
        val s=read();check(s.isNull("tokens")) {"SESSION_ALREADY_EXISTS"};check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"}
        check(!cancelled()) {"SESSION_CANCELLED"}
        check(!accountMode||subscription.isEmpty()) {"INVALID_REQUEST"}
        s.put("pending",JSONObject().put("kind",if(accountMode) "account_login" else "password_login").put("key",secret()).put("grant","").put("subscription_id",subscription).put("email",email).put("password",password))
        save(s);perform(s,cancelled)
    }}
    fun telegramCodeLogin(code: String, deviceName: String, cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        check(BuildConfig.DEBUG)
        val s=read()
        check(s.isNull("tokens")) {"SESSION_ALREADY_EXISTS"}
        check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"}
        check(!cancelled()) {"SESSION_CANCELLED"}
        check(Regex("[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}(-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}){2}").matches(code)) {"INVALID_REQUEST"}
        s.put("pending",JSONObject().put("kind","telegram_code").put("key",secret())
            .put("grant","").put("subscription_id","").put("telegram_code",code).put("device_name",deviceName))
        save(s);perform(s,cancelled)
    }}
    fun googleChallenge(linking: Boolean = false, closing: Boolean = false): JSONObject = runBlocking { lock.withLock {
        val state = read()
        check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        val session = if (linking || closing) productionAccountTokens(state).getString("session") else {
            check(state.isNull("tokens")) { "SESSION_OPERATION_PENDING" }
            null
        }
        check(state.getLong("cooldown") <= now()) { "RATE_LIMITED" }
        val key = secret()
        val context = when {
            closing -> "netode-mobile-google-close-v1\n${identity.thumb}\n$session\n$key"
            linking -> "netode-mobile-google-link-v1\n${identity.thumb}\n$session\n$key"
            else -> "netode-mobile-google-v1\n${identity.thumb}\n$key"
        }
        val nonce = DeviceIdentity.encode(MessageDigest.getInstance("SHA-256").digest(context.toByteArray(Charsets.US_ASCII)))
        JSONObject().put("operation_key", key).put("nonce", nonce)
    } }
    private fun productionAccountTokens(state: JSONObject): JSONObject {
        val tokens = state.optJSONObject("tokens")
        check(!state.getBoolean("reauth") && state.isNull("guest") &&
            tokens?.optString("realm") == "production") { "SESSION_REQUIRED" }
        return checkNotNull(tokens)
    }

    fun googleLogin(token: String, key: String, cancelled: () -> Boolean, linking: Boolean = false): String = runBlocking { lock.withLock {
        val state = read()
        if (!linking) check(state.isNull("tokens")) { "SESSION_ALREADY_EXISTS" }
        check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        check(!cancelled()) { "SESSION_CANCELLED" }
        if (linking && productionAccountTokens(state).getLong("expires") <= now() + 30) {
            return@withLock "SESSION_REFRESH_REQUIRED"
        }
        state.put("pending", JSONObject().put("kind", if (linking) "google_link" else "google").put("key", key)
            .put("grant", "").put("subscription_id", "").put("id_token", token))
        save(state)
        perform(state, cancelled)
    } }
    fun telegramStart(deviceName: String, cancelled: () -> Boolean, linking: Boolean = false): String = runBlocking { lock.withLock {
        val state = read()
        if (linking) {
            check(!state.getBoolean("reauth") && state.isNull("guest") &&
                state.optJSONObject("tokens")?.optString("realm") == "production") { "SESSION_REQUIRED" }
        } else {
            check(state.isNull("tokens")) { "SESSION_ALREADY_EXISTS" }
        }
        check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        if (linking && state.getJSONObject("tokens").getLong("expires") <= now() + 60) {
            return@withLock "SESSION_REFRESH_REQUIRED"
        }
        check(!cancelled()) { "SESSION_CANCELLED" }
        if (linking) state.remove("telegram_link_result")
        state.put("pending", JSONObject().put("kind", "telegram_approval").put("key", secret())
            .put("verifier", secret()).put("device_name", deviceName).put("linking", linking))
        save(state)
        perform(state, cancelled)
    } }
    fun telegramLinkCode(code: String, cancelled: () -> Boolean): String = runBlocking { lock.withLock {
        val state = read()
        val tokens = state.optJSONObject("tokens")
        check(!state.getBoolean("reauth") && state.isNull("guest") &&
            tokens?.optString("realm") == "production") { "SESSION_REQUIRED" }
        check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        check(Regex("[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}(-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}){2}").matches(code)) { "INVALID_REQUEST" }
        if (checkNotNull(tokens).getLong("expires") <= now() + 60) {
            return@withLock "SESSION_REFRESH_REQUIRED"
        }
        check(!cancelled()) { "SESSION_CANCELLED" }
        state.remove("telegram_link_result")
        state.put("pending", JSONObject().put("kind", "telegram_code_link").put("key", secret()).put("code", code))
        save(state)
        perform(state, cancelled)
    } }

    fun pairClaim(credential: String, mode: String, deviceName: String, cancelled: () -> Boolean): String =
        runBlocking { lock.withLock {
            val state = read()
            check(state.isNull("tokens")) { "SESSION_ALREADY_EXISTS" }
            check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            state.put("pending", JSONObject().put("kind", "pair").put("claim_key", secret())
                .put("credential", credential).put("mode", mode).put("device_name", deviceName))
            save(state)
            perform(state, cancelled)
        } }
    fun logout(cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        val s=read();check(!s.isNull("tokens")) {"SESSION_REQUIRED"}
        check(s.isNull("pending")||s.getJSONObject("pending").getString("kind")=="select") {"SESSION_OPERATION_PENDING"}
        check(!cancelled()) {"SESSION_CANCELLED"}
        s.put("pending",JSONObject().put("kind","logout").put("key",secret()).put("grant","").put("subscription_id",""));save(s);perform(s,cancelled)
    }}
    fun register(email: String,password: String,referral: String,cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        val s=read();check(s.isNull("tokens")) {"SESSION_ALREADY_EXISTS"};check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"}
        check(!cancelled()) {"SESSION_CANCELLED"}
        s.put("pending",JSONObject().put("kind","register").put("key",secret()).put("grant","").put("subscription_id","")
            .put("email",email).put("password",password).put("referral_code",referral))
        save(s);perform(s,cancelled)
    }}
    fun abortLogin(cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        val s=read()
        val pending = s.optJSONObject("pending")
        val kind = pending?.optString("kind")
        val linking = kind in setOf("google_link", "email_password", "password_change") || kind == "telegram_approval" && pending.optBoolean("linking")
        check(linking || s.isNull("tokens")) {"SESSION_ALREADY_EXISTS"}
        check(kind in setOf("staging_login","lab_login","password_login","account_login","register","telegram_code","google","google_link","email_password","password_change","telegram_approval","pair")) {"SESSION_NO_PENDING_OPERATION"}
        check(!cancelled() && commit()) {"SESSION_CANCELLED"}
        if (linking) {
            s.put("pending", JSONObject.NULL)
            save(s)
            return@withLock when (kind) {
                "google_link" -> "SESSION_GOOGLE_LINK_DISMISSED"
                "email_password" -> "SESSION_EMAIL_PASSWORD_DISMISSED"
                "password_change" -> "SESSION_PASSWORD_CHANGE_DISMISSED"
                else -> "SESSION_TELEGRAM_LINK_CANCELLED"
            }
        }
        // Explicitly forget an abandoned login's encrypted credentials without
        // changing device identity, paid cache, roots or sequence checkpoints.
        s.put("pending",JSONObject.NULL).put("reauth",true).put("cooldown",0);save(s);"SESSION_LOGIN_ABORTED"
    }}
    fun guestSession(source: String, cancelled: () -> Boolean): String = runBlocking { lock.withLock {
        val state = read()
        check(canSelect()) { "SESSION_PROFILE_SWITCH_REQUIRES_STOP" }
        check(state.isNull("tokens")) { "SESSION_ALREADY_EXISTS" }
        val pending = state.optJSONObject("pending")
        if (pending != null) {
            check(pending.getString("kind") == "guest_session" && pending.getString("source") == source) { "SESSION_OPERATION_PENDING" }
        } else {
            check(state.isNull("guest")) { "SESSION_ALREADY_EXISTS" }
            state.put("pending", JSONObject().put("kind", "guest_session").put("key", secret()).put("source", source))
            save(state)
        }
        performGuest(state, cancelled)
    } }

    fun upgradeGuest(cancelled: () -> Boolean): String = runBlocking { lock.withLock {
        check(canSelect()) { "SESSION_PROFILE_SWITCH_REQUIRES_STOP" }
        val state = read()
        check(!state.isNull("guest") && !state.isNull("tokens") && !state.getBoolean("reauth")) { "SESSION_REQUIRED" }
        val pending = state.optJSONObject("pending")
        if (pending != null) check(pending.getString("kind") == "guest_upgrade") { "SESSION_OPERATION_PENDING" }
        else {
            state.put("pending", JSONObject().put("kind", "guest_upgrade").put("key", secret()))
            save(state)
        }
        performGuest(state, cancelled)
    } }

    fun discardGuest(cancelled: () -> Boolean): String = runBlocking { lock.withLock {
        check(canSelect()) { "SESSION_PROFILE_SWITCH_REQUIRES_STOP" }
        val state = read()
        val pending = state.optJSONObject("pending")
        if (pending != null) check(pending.getString("kind") == "guest_discard") { "SESSION_OPERATION_PENDING" }
        else {
            check(!state.isNull("guest")) { "SESSION_REQUIRED" }
            state.put("pending", JSONObject().put("kind", "guest_discard").put("key", ""))
            save(state)
        }
        performGuest(state, cancelled)
    } }

    fun cancelGuestImport(cancelled: () -> Boolean): String = runBlocking { lock.withLock {
        val state = read()
        check(state.optJSONObject("pending")?.optString("kind") == "guest_session") { "SESSION_NO_PENDING_OPERATION" }
        check(!cancelled() && commit()) { "SESSION_CANCELLED" }
        state.put("pending", JSONObject.NULL).put("cooldown", 0)
        save(state)
        "SESSION_LOGIN_ABORTED"
    } }

    fun guestFallbackSource(): String = runBlocking { lock.withLock {
        val pending = read().optJSONObject("pending") ?: error("SESSION_NO_PENDING_OPERATION")
        check(pending.optString("kind") == "guest_session" && pending.optBoolean("fallback_available")) { "INVALID_REQUEST" }
        pending.getString("source")
    } }

    private suspend fun performGuest(state: JSONObject, cancelled: () -> Boolean): String {
        check(!cancelled()) { "SESSION_CANCELLED" }
        check(state.getLong("cooldown") <= now()) { "RATE_LIMITED" }
        val pending = state.getJSONObject("pending")
        val kind = pending.getString("kind")
        val guest = state.optJSONObject("guest")
        val account = state.optJSONObject("tokens")
        val operation = when (kind) {
            "guest_refresh" -> "refresh"
            "guest_discard" -> "logout"
            else -> kind
        }
        val access = when (kind) {
            "guest_upgrade" -> checkNotNull(account).getString("access")
            "guest_discard" -> checkNotNull(guest).getString("access")
            else -> ""
        }
        val refresh = when (kind) {
            "guest_upgrade" -> checkNotNull(account).getString("refresh")
            "guest_refresh" -> checkNotNull(guest).getString("refresh")
            else -> ""
        }
        val request = JSONObject().put("operation", operation).put("access", access).put("refresh", refresh)
            .put("grant", "").put("subscription_id", "").put("idempotency_key", pending.getString("key")).put("_realm", "production")
        when (kind) {
            "guest_session" -> request.put("guest_source", pending.getString("source"))
            "guest_upgrade" -> request.put("guest_refresh_token", checkNotNull(guest).getString("refresh"))
            "guest_refresh" -> request.put("_profile_variant", tokenScope(checkNotNull(guest)).getString("profile_variant"))
        }
        val result = wire.execute(request, identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code = result.getString("code")
        if (kind == "guest_session" && code in setOf("FETCH_UNAVAILABLE", "FETCH_HTTP_FAILED")) {
            pending.put("fallback_available", true)
            save(state)
        }
        if (code == "RATE_LIMITED") {
            state.put("cooldown", now() + result.optInt("retry_after_seconds", 60).coerceIn(1, 86400))
            save(state)
            return code
        }
        if (code in setOf("GUEST_LINK_INVALID", "GUEST_DEVICE_LIMIT", "GUEST_OWNER_MISMATCH", "ACCESS_DENIED", "FETCH_POLICY_REJECTED", "SESSION_REAUTH_REQUIRED")) {
            check(commit()) { "SESSION_CANCELLED" }
            if (code == "SESSION_REAUTH_REQUIRED" && kind in setOf("guest_refresh", "guest_discard")) {
                clearSessionProfile(true)
                guestCache.clear()
                state.remove("guest")
            }
            state.put("pending", JSONObject.NULL)
            save(state)
            return code
        }
        if (code != "OK") return code
        if (kind == "guest_discard") {
            check(commit()) { "SESSION_CANCELLED" }
            clearSessionProfile(true)
            guestCache.clear()
            state.remove("guest")
            state.put("pending", JSONObject.NULL)
            save(state)
            return "GUEST_DISCARDED"
        }
        val body = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
        result.remove("body")
        val tokens = try {
            val raw = if (kind == "guest_upgrade") Netapi.validateProductionMobileTokens(body, identity.thumb, now())
                else Netapi.validateGuestMobileTokens(body, identity.thumb, now())
            try { JSONObject(String(raw, Charsets.UTF_8)).put("realm", "production") } finally { raw.fill(0) }
        } finally { body.fill(0) }
        check(tokens.optString("subscription_id").isNotEmpty() && !tokens.optBoolean("account_only")) { "SESSION_RESPONSE_REJECTED" }
        if (guest != null) {
            check(tokens.optString("subscription_id") == guest.optString("subscription_id") &&
                tokens.getString("account") == guest.getString("account")) { "SESSION_RESPONSE_REJECTED" }
        }
        if (kind == "guest_upgrade") {
            check(tokens.getString("session") == checkNotNull(account).getString("session")) { "SESSION_RESPONSE_REJECTED" }
            for (flag in listOf("registered_here", "telegram_code_session")) if (account.optBoolean(flag)) tokens.put(flag, true)
        }
        if (kind == "guest_refresh") check(tokens.getString("session") == checkNotNull(guest).getString("session")) { "SESSION_RESPONSE_REJECTED" }
        check(commit()) { "SESSION_CANCELLED" }
        if (kind == "guest_upgrade") {
            guestCache.clear()
            state.put("tokens", tokens)
            state.remove("guest")
        } else state.put("guest", tokens)
        state.put("pending", JSONObject.NULL).put("cooldown", 0)
        save(state)
        return if (kind == "guest_upgrade") "GUEST_UPGRADED" else "GUEST_SESSION_READY"
    }

    fun guestResource(cancelled: () -> Boolean, profile: Boolean): String = runBlocking { lock.withLock {
        val state = read()
        val guest = state.optJSONObject("guest") ?: error("SESSION_REQUIRED")
        val pending = state.optJSONObject("pending")
        if (pending != null || guest.getLong("expires") <= now() + 60) {
            if (pending != null) check(pending.getString("kind") == "guest_refresh") { "SESSION_OPERATION_PENDING" }
            else {
                state.put("pending", JSONObject().put("kind", "guest_refresh").put("key", secret()))
                save(state)
            }
            val reply = performGuest(state, cancelled)
            if (reply != "GUEST_SESSION_READY") return@withLock reply
        }
        val current = state.getJSONObject("guest")
        val reply = if (profile) downloadProfile(state, current, cancelled) else downloadSubscription(current, cancelled, false, guestCache)
        if (reply in setOf("SESSION_REAUTH_REQUIRED", "ACCESS_DENIED")) {
            check(commit()) { "SESSION_CANCELLED" }
            clearSessionProfile(true)
            guestCache.clear()
            state.remove("guest")
            save(state)
        }
        reply
    } }
    fun refresh(cancelled: ()->Boolean, force: Boolean=true): String=runBlocking { lock.withLock {
        val s=read();check(!s.isNull("tokens") && !s.getBoolean("reauth")) { "SESSION_REQUIRED" }
        if (!s.isNull("pending")) { check(s.getJSONObject("pending").getString("kind")=="refresh") { "SESSION_OPERATION_PENDING" };return@withLock perform(s,cancelled) }
        if (!force && s.getJSONObject("tokens").getLong("expires")>now()+60) return@withLock "SESSION_UNCHANGED"
        check(!cancelled()) { "SESSION_CANCELLED" }
        s.put("pending",JSONObject().put("kind","refresh").put("key",secret()).put("grant","").put("subscription_id",""))
        save(s);perform(s,cancelled)
    } }
    fun retry(cancelled: ()->Boolean): String=runBlocking { lock.withLock {
        val s=read()
        if(s.isNull("pending")&&recoveredSelection) {recoveredSelection=false;return@withLock "SESSION_SUBSCRIPTION_SELECTED"}
        check(!s.isNull("pending")) { "SESSION_NO_PENDING_OPERATION" };perform(s,cancelled)
    } }
    fun selectSubscription(subscription: String,cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        check(subscription.matches(Regex("[1-9][0-9]{0,9}"))) {"INVALID_REQUEST"}
        check(installSelected!=null&&canSelect()) {"SESSION_PROFILE_SWITCH_REQUIRES_STOP"}
        val s=read();check(!s.isNull("tokens")&&!s.getBoolean("reauth")) {"SESSION_REQUIRED"}
        check(s.isNull("guest")) { "GUEST_UPGRADE_REQUIRED" }
        check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"}
        check(s.getJSONObject("tokens").optString("realm")=="production") {"UNSUPPORTED_OPERATION"}
        check(!cancelled()) {"SESSION_CANCELLED"}
        beginSelection(s, subscription, cancelled)
    }}
    private suspend fun beginSelection(state: JSONObject, subscription: String, cancelled: () -> Boolean): String {
        recoveredSelection = false
        state.put("pending", JSONObject().put("kind", "select").put("key", secret())
            .put("subscription_id", subscription).put("candidate", JSONObject.NULL).put("refresh_key", JSONObject.NULL))
        save(state)
        return performSelection(state, cancelled)
    }

    fun trial(offer: JSONObject?, cancelled: () -> Boolean): String = runBlocking { lock.withLock {
        val state = read()
        val account = state.optJSONObject("tokens") ?: error("SESSION_REQUIRED")
        check(!state.getBoolean("reauth") && state.isNull("guest")) { "SESSION_REQUIRED" }
        check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        check(account.optString("realm") == "production") { "UNSUPPORTED_OPERATION" }
        check(!cancelled()) { "SESSION_CANCELLED" }
        if (account.getLong("expires") <= now() + 60) return@withLock "SESSION_REFRESH_REQUIRED"
        val session = account.getString("session")
        if (trialBinding != session) {
            trialBinding = session
            trialPreview = JSONObject()
        }
        val request = JSONObject().put("operation", if (offer == null) "trial_offer" else "trial_activate")
            .put("access", account.getString("access")).put("refresh", "").put("grant", "")
            .put("subscription_id", "").put("idempotency_key", "").put("_realm", "production")
        if (offer != null) {
            check(canSelect() && installSelected != null) { "SESSION_PROFILE_SWITCH_REQUIRES_STOP" }
            var pending = state.optJSONObject("trial")?.takeIf { it.optString("session") == session }
            val approved = pending?.optJSONObject("offer") ?: trialPreview.optJSONObject("offer")
            check(approved != null && listOf("days", "devices", "traffic_gb").all { approved.getInt(it) == offer.getInt(it) }) {
                "TRIAL_OFFER_CHANGED"
            }
            if (pending == null) {
                pending = JSONObject().put("session", session).put("key", secret()).put("offer", offer)
                state.put("trial", pending)
                save(state)
            }
            request.put("trial_offer", pending.getJSONObject("offer")).put("idempotency_key", pending.getString("key"))
        }
        var result = wire.execute(JSONObject(request.toString()), identity)
        var polls = 0
        while (offer != null && result.getString("code") == "TRIAL_PENDING" && polls < 3) {
            delay(1800)
            check(!cancelled()) { "SESSION_CANCELLED" }
            result = wire.execute(JSONObject(request.toString()), identity)
            polls++
        }
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code = result.getString("code")
        if (code != "OK") {
            if (code in setOf("TRIAL_OFFER_CHANGED", "TRIAL_ALREADY_USED", "TRIAL_VERIFICATION_REQUIRED",
                    "TRIAL_PROVISIONING_FAILED", "TRIAL_REQUEST_EXPIRED")) {
                check(commit()) { "SESSION_CANCELLED" }
                state.remove("trial")
                save(state)
                val status = when(code) {
                    "TRIAL_ALREADY_USED" -> "used"
                    "TRIAL_VERIFICATION_REQUIRED" -> "verification_required"
                    "TRIAL_PROVISIONING_FAILED" -> "available"
                    else -> "changed"
                }
                trialPreview = JSONObject().put("state", status)
                if (status == "available" && offer != null) trialPreview.put("offer", offer)
            }
            return@withLock code
        }
        val body = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
        result.remove("body")
        val reply = try { JSONObject(String(body, Charsets.UTF_8)) } finally { body.fill(0) }
        check(commit()) { "SESSION_CANCELLED" }
        if (offer == null) {
            trialPreview = JSONObject().put("state", reply.getString("state")).put("offer", reply.get("offer"))
            return@withLock "OK"
        }
        state.remove("trial")
        trialPreview = JSONObject().put("state", "activated")
        beginSelection(state, reply.getString("subscription_id"), cancelled)
    } }
    private fun selectionTag(p: JSONObject)=DeviceIdentity.encode(MessageDigest.getInstance("SHA-256").digest(p.getString("key").toByteArray(Charsets.US_ASCII)))
    private fun tokenScope(t: JSONObject)=JSONObject().put("account_scope",t.getString("account")).put("device_key_thumbprint",identity.thumb)
        .put("profile_variant",when {
            t.optString("subscription_id").isEmpty() -> "singbox-v1"
            t.optBoolean("guest") -> "singbox-guest-${t.getString("subscription_id")}-v1"
            else -> "singbox-sub-${t.getString("subscription_id")}-v1"
        })
    private fun cacheBinding(t: JSONObject)=t.getString("session")+t.optString("subscription_id").takeIf {it.isNotEmpty()}.let {if(it==null) "" else ":$it"}
    private fun selectedTokens(body: ByteArray,old: JSONObject,target: String): JSONObject {
        val raw=Netapi.validateProductionMobileTokens(body,identity.thumb,now())
        val t=try {JSONObject(String(raw,Charsets.UTF_8))} finally {raw.fill(0)}
        check(t.getString("account")==old.getString("account")&&t.getString("session")==old.getString("session")&&
            t.optString("subscription_id")==target&&!t.optBoolean("account_only",false)) {"SESSION_RESPONSE_REJECTED"}
        return t.put("realm","production")
    }
    private suspend fun performSelection(s: JSONObject,cancelled: ()->Boolean): String {
        check(installSelected!=null&&canSelect()) {"SESSION_PROFILE_SWITCH_REQUIRES_STOP"}
        check(s.getLong("cooldown")<=now()) {"RATE_LIMITED"}
        val p=s.getJSONObject("pending");val old=s.getJSONObject("tokens");val target=p.getString("subscription_id")
        fun request(operation: String,t: JSONObject,key: String="")=JSONObject().put("operation",operation)
            .put("access",if(operation=="refresh") "" else t.getString("access")).put("refresh",if(operation=="profile") "" else t.getString("refresh"))
            .put("grant","").put("subscription_id",if(operation=="select") target else "").put("idempotency_key",key).put("_realm","production")
        suspend fun failure(code: String,response: JSONObject,prepared: Boolean): String {
            if(code=="RATE_LIMITED") {s.put("cooldown",now()+response.optInt("retry_after_seconds",60).coerceIn(1,86400));save(s)}
            if(code=="SESSION_REAUTH_REQUIRED") {
                check(commit()) {"SESSION_CANCELLED"};s.put("tokens",JSONObject.NULL).put("pending",JSONObject.NULL).put("reauth",true);save(s)
            } else if(code=="ACCESS_DENIED") {
                check(commit()) {"SESSION_CANCELLED"}
                // A target can expire after preparation. Keep its usable API
                // identity, permit another choice, and leave the VPN cache intact.
                if(prepared) s.put("tokens",p.getJSONObject("candidate"))
                s.put("pending",JSONObject.NULL);save(s)
            }
            return code
        }
        if(p.isNull("candidate")) {
            check(!cancelled()) {"SESSION_CANCELLED"}
            val response=wire.execute(request("select",old,p.getString("key")),identity)
            check(!cancelled()) {"SESSION_CANCELLED"}
            val code=response.getString("code")
            if(code!="OK") return failure(code,response,false)
            val body=android.util.Base64.decode(response.getString("body"),android.util.Base64.NO_WRAP);response.remove("body")
            try {p.put("candidate",selectedTokens(body,old,target));save(s)} finally {body.fill(0)}
        }
        var candidate=p.getJSONObject("candidate")
        if(!p.isNull("refresh_key")||candidate.getLong("expires")<=now()+60) {
            if(p.isNull("refresh_key")) {p.put("refresh_key",secret());save(s)}
            check(!cancelled()) {"SESSION_CANCELLED"}
            val response=wire.execute(request("refresh",candidate,p.getString("refresh_key")),identity)
            check(!cancelled()) {"SESSION_CANCELLED"}
            if(response.getString("code")!="OK") return failure(response.getString("code"),response,true)
            val body=android.util.Base64.decode(response.getString("body"),android.util.Base64.NO_WRAP);response.remove("body")
            try {candidate=selectedTokens(body,old,target);p.put("candidate",candidate).put("refresh_key",JSONObject.NULL);save(s)} finally {body.fill(0)}
        }
        check(!cancelled()) {"SESSION_CANCELLED"}
        val scope=tokenScope(candidate)
        val request=request("profile",candidate).put("_profile_variant",scope.getString("profile_variant"))
        val response=wire.execute(request,identity);check(!cancelled()) {"SESSION_CANCELLED"}
        if(response.getString("code")!="OK") return failure(response.getString("code"),response,true)
        val body=android.util.Base64.decode(response.getString("body"),android.util.Base64.NO_WRAP);response.remove("body")
        val expected=scope.toString().toByteArray()
        try {
            check(canSelect()) {"SESSION_PROFILE_SWITCH_REQUIRES_STOP"}
            check(commit()) {"SESSION_CANCELLED"}
            val receipt=JSONObject().put("operation_tag",selectionTag(p)).put("session",candidate.getString("session")).put("subscription_id",target)
            val code=checkNotNull(installSelected).invoke(body,expected,receipt)
            check(code in setOf("OK","UNCHANGED")) {code}
            s.put("tokens",candidate).put("pending",JSONObject.NULL).put("reauth",false).put("cooldown",0);save(s)
            return "SESSION_SUBSCRIPTION_SELECTED"
        } finally {body.fill(0);expected.fill(0)}
    }
    private suspend fun perform(s: JSONObject,cancelled: ()->Boolean): String {
        if (s.getJSONObject("pending").getString("kind").startsWith("guest_")) return performGuest(s, cancelled)
        if (s.getJSONObject("pending").getString("kind") == "telegram_approval") return performTelegram(s, cancelled)
        if (s.getJSONObject("pending").getString("kind") == "telegram_code_link") return performTelegramCodeLink(s, cancelled)
        if (s.getJSONObject("pending").getString("kind") == "google_link") return performGoogleLink(s, cancelled)
        if (s.getJSONObject("pending").getString("kind") == "email_password") return performEmailPassword(s, cancelled)
        if (s.getJSONObject("pending").getString("kind") == "password_change") return performPasswordChange(s, cancelled)
        if (s.getJSONObject("pending").getString("kind") == "pair") return performPair(s, cancelled)
        if(s.getJSONObject("pending").getString("kind")=="select") return performSelection(s,cancelled)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val p=s.getJSONObject("pending");val t=if(s.isNull("tokens")) null else s.getJSONObject("tokens")
        val kind=p.getString("kind")
        if (kind == "logout") {
            stopVpnBeforeLogout(cancelled)
            check(!cancelled()) { "SESSION_CANCELLED" }
        }
        check(s.getLong("cooldown")<=now()) { "RATE_LIMITED" }
        val realm=when(kind) {"staging_login"->"staging";"password_login","account_login","register","telegram_code","google"->"production";else->t?.optString("realm","lab") ?: "lab"}
        check(realm in setOf("lab","staging","production")) {"SESSION_STATE_INVALID"}
        val request=JSONObject().put("operation",kind).put("access",if(kind=="logout") t!!.getString("access") else "")
            .put("refresh",if(p.getString("kind")=="refresh") t!!.getString("refresh") else "")
            .put("grant",p.getString("grant")).put("subscription_id",p.getString("subscription_id")).put("idempotency_key",if(kind=="logout") "" else p.getString("key"))
        if(kind in setOf("staging_login","password_login","account_login","register")) request.put("email",p.getString("email")).put("password",p.getString("password"))
        if(kind=="register")request.put("referral_code",p.getString("referral_code"))
        if(kind=="telegram_code")request.put("telegram_code",p.getString("telegram_code")).put("device_name",p.getString("device_name"))
        if(kind=="google")request.put("id_token",p.getString("id_token"))
        if(realm=="staging") request.put("_staging",true)
        if(realm=="production") request.put("_realm",realm)
        val result=wire.execute(request,identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code=result.getString("code")
        if(kind=="register"&&code in setOf("REGISTRATION_EMAIL_UNAVAILABLE","REGISTRATION_REAUTHENTICATE")) {
            check(commit()) {"SESSION_CANCELLED"};s.put("pending",JSONObject.NULL);save(s);return code
        }
        if (kind == "google" && code in setOf("GOOGLE_UNAVAILABLE", "GOOGLE_EMAIL_CONFLICT", "AUTH_REQUIRED")) {
            check(commit()) { "SESSION_CANCELLED" }
            s.put("pending", JSONObject.NULL)
            save(s)
            return if (code == "AUTH_REQUIRED") "GOOGLE_CREDENTIAL_REJECTED" else code
        }
        if(code=="RATE_LIMITED") { s.put("cooldown",now()+result.optInt("retry_after_seconds",60).coerceIn(1,86400));save(s);return code }
        if(code=="SESSION_REAUTH_REQUIRED") { check(commit()) { "SESSION_CANCELLED" };s.put("tokens",JSONObject.NULL).put("pending",JSONObject.NULL).put("reauth",true);save(s);return code }
        if(kind in setOf("staging_login","password_login","account_login","telegram_code") && code=="AUTH_REQUIRED") {
            check(commit()) {"SESSION_CANCELLED"};s.put("pending",JSONObject.NULL);save(s)
            return if(kind=="telegram_code") "TELEGRAM_CODE_INVALID" else code
        }
        if(code!="OK") return code // Keep old refresh AND its operation key for retry.
        if(kind=="logout") {
            check(commit()) {"SESSION_CANCELLED"}
            clearSessionProfile(false)
            if(s.isNull("guest")) clearSessionProfile(true)
            s.remove("trial")
            s.put("tokens",JSONObject.NULL).put("pending",JSONObject.NULL).put("reauth",true);save(s)
            deviceSnapshot = null
            transactionsSnapshot = null
            referralSnapshot = null
            billingBinding = ""
            billingPreview = JSONObject()
            runCatching {subscriptionCache.clear()};runCatching {inventoryCache.clear()};runCatching {emailStore.clear()}
            runCatching { supportReplyNotifications.clearNotification() }
            return "SESSION_LOGGED_OUT"
        }
        val body=android.util.Base64.decode(result.getString("body"),android.util.Base64.NO_WRAP);result.remove("body")
        try {
            val raw=when(realm) {"staging"->Netapi.validateStagingMobileTokens(body,identity.thumb,now());"production"->Netapi.validateProductionMobileTokens(body,identity.thumb,now());else->Netapi.validateMobileTokens(body,identity.thumb,now())}
            val tokens=try { JSONObject(String(raw,Charsets.UTF_8)) } finally { raw.fill(0) }
            if(kind=="register")check(tokens.optBoolean("account_only")) {"SESSION_RESPONSE_REJECTED"}
            if(kind=="register"||t?.optBoolean("registered_here")==true)tokens.put("registered_here",true)
            if(kind=="google"||t?.optBoolean("google_login_session")==true)tokens.put("google_login_session",true)
            if(kind=="telegram_code"||t?.optBoolean("telegram_code_session")==true)tokens.put("telegram_code_session",true)
            if(t?.optBoolean("telegram_approval_session")==true)tokens.put("telegram_approval_session",true)
            if(realm!="lab") tokens.put("realm",realm)
            if(t!=null) check(tokens.getString("session")==t.getString("session") && tokens.getString("account")==t.getString("account")) { "SESSION_RESPONSE_REJECTED" }
            if(t!=null&&kind=="refresh") check(tokens.optString("subscription_id")==t.optString("subscription_id")) {"SESSION_RESPONSE_REJECTED"}
            // Commit is deliberately completed even if UI cancels during disk IO.
            // The old pending journal survives any failed/uncertain DataStore write.
            check(commit()) { "SESSION_CANCELLED" }
            s.put("tokens",tokens).put("pending",JSONObject.NULL).put("reauth",false).put("cooldown",0);save(s)
            return if(tokens.optBoolean("account_only",false)) "SESSION_ACCOUNT_UPDATED" else "SESSION_UPDATED"
        } finally { body.fill(0) }
    }

    private suspend fun performTelegram(state: JSONObject, cancelled: () -> Boolean): String {
        check(!cancelled()) { "SESSION_CANCELLED" }
        check(state.getLong("cooldown") <= now()) { "RATE_LIMITED" }
        val pending = state.getJSONObject("pending")
        val prompt = pending.optJSONObject("telegram_prompt")
        val verifier = pending.getString("verifier")
        val linking = pending.optBoolean("linking")
        val prefix = if (linking) "tg_link_" else "tg_"
        val request = JSONObject().put("operation", prefix + if (prompt == null) "start" else "poll")
            .put("access", if (linking) state.getJSONObject("tokens").getString("access") else "")
            .put("refresh", "").put("grant", "").put("subscription_id", "")
            .put("idempotency_key", if (prompt == null) pending.getString("key") else "")
            .put("_realm", "production")
        if (prompt == null) {
            val challenge = DeviceIdentity.encode(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
            request.put("code_challenge", challenge).put("device_name", pending.getString("device_name"))
        } else {
            request.put("request_id", prompt.getString("request_id")).put("code_verifier", verifier)
        }
        val result = wire.execute(request, identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code = result.getString("code")
        if (code == "RATE_LIMITED") {
            state.put("cooldown", now() + result.optInt("retry_after_seconds", 60).coerceIn(1, 86400))
            save(state)
        }
        if (code in setOf("TELEGRAM_AUTH_EXPIRED", "TELEGRAM_AUTH_UNAVAILABLE", "TELEGRAM_LINK_CONFLICT", "SESSION_REAUTH_REQUIRED", "AUTH_REQUIRED")) {
            check(commit()) { "SESSION_CANCELLED" }
            if (linking && code == "TELEGRAM_LINK_CONFLICT") saveTelegramLinkResult(state, "conflict")
            state.put("pending", JSONObject.NULL)
            save(state)
        }
        if (code != "OK") return code

        val raw = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
        result.remove("body")
        val body = try { JSONObject(String(raw, Charsets.UTF_8)) } finally { raw.fill(0) }
        check(commit()) { "SESSION_CANCELLED" }
        if (prompt == null) {
            pending.put("telegram_prompt", JSONObject().put("request_id", body.getString("request_id"))
                .put("bot_url", body.getString("bot_url")).put("display_code", body.getString("display_code")))
            save(state)
            return "SESSION_TELEGRAM_WAITING"
        }
        return when (body.getString("status")) {
            "pending" -> "SESSION_TELEGRAM_WAITING"
            "denied", "expired" -> {
                state.put("pending", JSONObject.NULL)
                save(state)
                if (body.getString("status") == "denied") "TELEGRAM_AUTH_DENIED" else "TELEGRAM_AUTH_EXPIRED"
            }
            "approved" -> {
                check(!linking) { "SESSION_RESPONSE_REJECTED" }
                finishApprovedSession(state, body)
            }
            "linked" -> {
                check(linking) { "SESSION_RESPONSE_REJECTED" }
                saveTelegramLinkResult(state, "linked")
                state.put("pending", JSONObject.NULL)
                save(state)
                "SESSION_TELEGRAM_LINKED"
            }
            else -> error("SESSION_RESPONSE_REJECTED")
        }
    }

    fun emailPassword(email: String, password: String, cancelled: () -> Boolean): String = runBlocking { lock.withLock {
        val state = read()
        val tokens = productionAccountTokens(state)
        check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        check(!cancelled()) { "SESSION_CANCELLED" }
        if (tokens.getLong("expires") <= now() + 30) return@withLock "SESSION_REFRESH_REQUIRED"
        state.put("pending", JSONObject().put("kind", "email_password").put("key", secret())
            .put("email", email).put("password", password))
        save(state)
        performEmailPassword(state, cancelled)
    } }

    private suspend fun performEmailPassword(state: JSONObject, cancelled: () -> Boolean): String {
        check(!cancelled()) { "SESSION_CANCELLED" }
        if (state.getLong("cooldown") > now()) return "RATE_LIMITED"
        val tokens = productionAccountTokens(state)
        val pending = state.getJSONObject("pending")
        val key = pending.getString("key")
        val account = tokens.getString("account")
        val request = JSONObject().put("operation", "email_password").put("_realm", "production")
            .put("access", tokens.getString("access")).put("refresh", "").put("grant", "")
            .put("subscription_id", "").put("idempotency_key", key)
            .put("email", pending.getString("email")).put("password", pending.getString("password"))
        val response = wire.execute(request, identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code = response.getString("code")
        if (code == "RATE_LIMITED") {
            state.put("cooldown", now() + response.optInt("retry_after_seconds", 60).coerceIn(1, 86400))
            save(state)
        }
        if (code !in setOf("OK", "EMAIL_PASSWORD_NOT_ELIGIBLE", "EMAIL_PASSWORD_ALREADY_PENDING",
                "REGISTRATION_EMAIL_UNAVAILABLE", "AUTH_REQUIRED", "SESSION_OPERATION_CONFLICT",
                "SESSION_REAUTH_REQUIRED", "ACCESS_DENIED")) return code
        val confirmed = if (code == "OK") {
            val body = android.util.Base64.decode(response.getString("body"), android.util.Base64.NO_WRAP)
            val raw = try { Netapi.validateEmailReceipt(body, account, identity.thumb, key) } finally { body.fill(0) }
            try { JSONObject(String(raw, Charsets.UTF_8)) } finally { raw.fill(0) }
        } else null
        check(commit()) { "SESSION_CANCELLED" }
        if (confirmed != null) {
            val journal = emailStore.read(account)
            journal.put("receipt", confirmed).put("receipt_at", now()).put("pending", JSONObject.NULL)
                .put("cooldown", now() + 60).put("error", "")
            emailStore.save(journal)
        }
        if (code == "SESSION_REAUTH_REQUIRED") state.put("tokens", JSONObject.NULL).put("reauth", true)
        state.put("pending", JSONObject.NULL)
        save(state)
        return if (code == "OK") "SESSION_EMAIL_PASSWORD_QUEUED" else code
    }

    fun changePassword(current: String, new: String, cancelled: () -> Boolean): String = runBlocking { lock.withLock {
        val state = read()
        val tokens = productionAccountTokens(state)
        check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        check(!cancelled()) { "SESSION_CANCELLED" }
        if (tokens.getLong("expires") <= now() + 30) return@withLock "SESSION_REFRESH_REQUIRED"
        state.put("pending", JSONObject().put("kind", "password_change").put("key", secret())
            .put("current_password", current).put("new_password", new))
        save(state)
        performPasswordChange(state, cancelled)
    } }

    private suspend fun performPasswordChange(state: JSONObject, cancelled: () -> Boolean): String {
        check(!cancelled()) { "SESSION_CANCELLED" }
        if (state.getLong("cooldown") > now()) return "RATE_LIMITED"
        val tokens = productionAccountTokens(state)
        val pending = state.getJSONObject("pending")
        val request = JSONObject().put("operation", "password_change").put("_realm", "production")
            .put("access", tokens.getString("access")).put("refresh", "").put("grant", "")
            .put("subscription_id", "").put("idempotency_key", pending.getString("key"))
            .put("current_password", pending.getString("current_password")).put("new_password", pending.getString("new_password"))
        val response = try { wire.execute(request, identity) } finally {
            request.remove("current_password")
            request.remove("new_password")
        }
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code = response.getString("code")
        if (code == "RATE_LIMITED") {
            state.put("cooldown", now() + response.optInt("retry_after_seconds", 60).coerceIn(1, 86400))
            save(state)
        }
        if (code !in setOf("OK", "PASSWORD_CHANGE_INCORRECT", "PASSWORD_CHANGE_NOT_ELIGIBLE",
                "PASSWORD_CHANGE_UNAVAILABLE", "AUTH_REQUIRED", "SESSION_OPERATION_CONFLICT",
                "SESSION_REAUTH_REQUIRED", "ACCESS_DENIED")) return code
        check(commit()) { "SESSION_CANCELLED" }
        if (code == "SESSION_REAUTH_REQUIRED") state.put("tokens", JSONObject.NULL).put("reauth", true)
        state.put("pending", JSONObject.NULL)
        save(state)
        return if (code == "OK") "SESSION_PASSWORD_CHANGED" else code
    }

    private suspend fun performGoogleLink(state: JSONObject, cancelled: () -> Boolean): String {
        check(!cancelled()) { "SESSION_CANCELLED" }
        check(state.getLong("cooldown") <= now()) { "RATE_LIMITED" }
        val tokens = productionAccountTokens(state)
        val pending = state.getJSONObject("pending")
        val request = JSONObject().put("operation", "google_link").put("_realm", "production")
            .put("access", tokens.getString("access")).put("refresh", "").put("grant", "")
            .put("subscription_id", "").put("idempotency_key", pending.getString("key"))
            .put("id_token", pending.getString("id_token"))
        val response = wire.execute(request, identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code = response.getString("code")
        if (code == "RATE_LIMITED") {
            state.put("cooldown", now() + response.optInt("retry_after_seconds", 60).coerceIn(1, 86400))
            save(state)
        }
        if (code !in setOf("OK", "GOOGLE_LINK_CONFLICT", "GOOGLE_UNAVAILABLE", "AUTH_REQUIRED",
                "SESSION_REAUTH_REQUIRED", "SESSION_OPERATION_CONFLICT", "ACCESS_DENIED")) return code
        if (code == "OK") {
            val raw = android.util.Base64.decode(response.getString("body"), android.util.Base64.NO_WRAP)
            try { check(JSONObject(String(raw, Charsets.UTF_8)).getString("status") == "linked") { "SESSION_RESPONSE_REJECTED" } }
            finally { raw.fill(0) }
        }
        check(commit()) { "SESSION_CANCELLED" }
        if (code == "OK") state.put("google_link_session", tokens.getString("session"))
        if (code == "SESSION_REAUTH_REQUIRED") state.put("tokens", JSONObject.NULL).put("reauth", true)
        state.put("pending", JSONObject.NULL)
        save(state)
        return when (code) {
            "OK" -> "SESSION_GOOGLE_LINKED"
            "AUTH_REQUIRED" -> "GOOGLE_CREDENTIAL_REJECTED"
            else -> code
        }
    }

    private suspend fun performTelegramCodeLink(state: JSONObject, cancelled: () -> Boolean): String {
        check(!cancelled()) { "SESSION_CANCELLED" }
        check(state.getLong("cooldown") <= now()) { "RATE_LIMITED" }
        val pending = state.getJSONObject("pending")
        val token = state.getJSONObject("tokens")
        val key = pending.getString("key")
        val submitting = pending.has("code") && token.getLong("expires") > now() + 10
        val request = JSONObject().put("operation", if (submitting) "tg_link_code" else "tg_link_code_status")
            .put("access", token.getString("access")).put("refresh", "").put("grant", "")
            .put("subscription_id", "").put("idempotency_key", if (submitting) key else "")
            .put("_realm", "production")
        if (submitting) request.put("telegram_code", pending.getString("code"))
        else request.put("request_id", key)
        val response = wire.execute(request, identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code = response.getString("code")
        if (code == "RATE_LIMITED") {
            state.put("cooldown", now() + response.optInt("retry_after_seconds", 60).coerceIn(1, 86400))
            save(state)
        }
        if (code != "OK") {
            if (code in setOf("AUTH_REQUIRED", "SESSION_REAUTH_REQUIRED", "OPERATION_CONFLICT") ||
                submitting && code == "TELEGRAM_AUTH_UNAVAILABLE") {
                check(commit()) { "SESSION_CANCELLED" }
                state.put("pending", JSONObject.NULL)
                save(state)
            }
            return code
        }
        val raw = android.util.Base64.decode(response.getString("body"), android.util.Base64.NO_WRAP)
        val status = try { JSONObject(String(raw, Charsets.UTF_8)).getString("status") } finally { raw.fill(0) }
        check(commit()) { "SESSION_CANCELLED" }
        if (status == "pending") {
            pending.remove("code")
            save(state)
            return "SESSION_TELEGRAM_CODE_LINK_WAITING"
        }
        val result = when (status) {
            "linked" -> "SESSION_TELEGRAM_LINKED"
            "conflict" -> "TELEGRAM_LINK_CONFLICT"
            "invalid_code" -> "TELEGRAM_LINK_CODE_INVALID"
            "expired" -> "TELEGRAM_AUTH_EXPIRED"
            else -> error("SESSION_RESPONSE_REJECTED")
        }
        if (status == "linked" || status == "conflict") saveTelegramLinkResult(state, status)
        state.put("pending", JSONObject.NULL)
        save(state)
        return result
    }

    private fun saveTelegramLinkResult(state: JSONObject, status: String) {
        state.put("telegram_link_result", JSONObject()
            .put("session", state.getJSONObject("tokens").getString("session")).put("status", status))
    }

    private suspend fun performPair(state: JSONObject, cancelled: () -> Boolean): String {
        check(!cancelled()) { "SESSION_CANCELLED" }
        check(state.getLong("cooldown") <= now()) { "RATE_LIMITED" }
        val pending = state.getJSONObject("pending")
        val prompt = pending.optJSONObject("pair_prompt")
        val request = JSONObject().put("operation", if (prompt == null) "pair_claim" else "pair_poll")
            .put("access", "").put("refresh", "").put("grant", "").put("subscription_id", "")
            .put("idempotency_key", "").put("claim_key", pending.getString("claim_key")).put("_realm", "production")
        if (prompt == null) {
            for (field in listOf("credential", "mode", "device_name")) request.put(field, pending.getString(field))
        } else request.put("request_id", prompt.getString("request_id"))
        val result = wire.execute(request, identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code = result.getString("code")
        if (code == "RATE_LIMITED") {
            state.put("cooldown", now() + result.optInt("retry_after_seconds", 60).coerceIn(1, 86400))
            save(state)
        }
        if (code in setOf("PAIRING_INVALID", "PAIRING_UNAVAILABLE", "SESSION_REAUTH_REQUIRED", "AUTH_REQUIRED")) {
            check(commit()) { "SESSION_CANCELLED" }
            state.put("pending", JSONObject.NULL)
            save(state)
        }
        if (code != "OK") return code
        val raw = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
        result.remove("body")
        val body = try { JSONObject(String(raw, Charsets.UTF_8)) } finally { raw.fill(0) }
        check(commit()) { "SESSION_CANCELLED" }
        if (prompt == null) {
            pending.remove("credential")
            pending.put("pair_prompt", JSONObject().put("request_id", body.getString("request_id"))
                .put("display_code", body.getString("display_code")))
            save(state)
            return "SESSION_PAIR_WAITING"
        }
        return when (body.getString("status")) {
            "pending" -> "SESSION_PAIR_WAITING"
            "denied", "expired" -> {
                state.put("pending", JSONObject.NULL)
                save(state)
                if (body.getString("status") == "denied") "PAIRING_DENIED" else "PAIRING_EXPIRED"
            }
            "approved" -> finishApprovedSession(state, body)
            else -> error("SESSION_RESPONSE_REJECTED")
        }
    }

    private suspend fun finishApprovedSession(state: JSONObject, body: JSONObject): String {
        val session = body.getJSONObject("session").toString().toByteArray()
        val tokens = try {
            val validated = Netapi.validateProductionMobileTokens(session, identity.thumb, now())
            try { JSONObject(String(validated, Charsets.UTF_8)) } finally { validated.fill(0) }
        } finally { session.fill(0) }
        tokens.put("realm", "production")
        if (state.getJSONObject("pending").getString("kind") == "telegram_approval") {
            tokens.put("telegram_approval_session", true)
        }
        state.put("pending", JSONObject.NULL).put("tokens", tokens).put("reauth", false).put("cooldown", 0)
        save(state)
        return if (tokens.optBoolean("account_only", false)) "SESSION_ACCOUNT_UPDATED" else "SESSION_UPDATED"
    }
    fun profile(cancelled: ()->Boolean): String {
        return runBlocking { lock.withLock {
            val s=read();check(!s.isNull("tokens") && !s.getBoolean("reauth")) { "SESSION_REQUIRED" }
            if (!s.isNull("guest")) return@withLock "GUEST_UPGRADE_REQUIRED"
            check(s.isNull("pending")) { "SESSION_OPERATION_PENDING" };val t=s.getJSONObject("tokens")
            downloadProfile(s, t, cancelled)
        } }
    }
    private suspend fun downloadProfile(s: JSONObject, t: JSONObject, cancelled: () -> Boolean): String {
            if(t.optBoolean("account_only",false)) return "SESSION_NO_ACTIVE_SUBSCRIPTION"
            if(t.getLong("expires")<=now()+60) return "SESSION_REFRESH_REQUIRED"
            check(s.getLong("cooldown")<=now()) { "RATE_LIMITED" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            val request=JSONObject().put("operation","profile").put("access",t.getString("access")).put("refresh","").put("grant","").put("subscription_id","").put("idempotency_key","")
            request.put("_profile_variant",tokenScope(t).getString("profile_variant"))
            if(t.optString("realm")=="staging") request.put("_staging",true)
            if(t.optString("realm")=="production") request.put("_realm","production")
            check(t.optString("realm","lab") in setOf("lab","staging","production")) {"SESSION_STATE_INVALID"}
            val result=wire.execute(request,identity);check(!cancelled()) { "SESSION_CANCELLED" }
            if(result.getString("code")=="RATE_LIMITED") { s.put("cooldown",now()+result.optInt("retry_after_seconds",60).coerceIn(1,86400));save(s) }
            if(result.getString("code")!="OK") return result.getString("code")
            val body=android.util.Base64.decode(result.getString("body"),android.util.Base64.NO_WRAP);result.remove("body")
            val scope=tokenScope(t).toString().toByteArray()
            return try { check(commit()) { "SESSION_CANCELLED" };install(body,scope) } finally { body.fill(0);scope.fill(0) }
    }
    fun billing(params: JSONObject?,cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        val s=read();check(!s.isNull("tokens")&&!s.getBoolean("reauth")) {"SESSION_REQUIRED"}
        check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"};check(!cancelled()) {"SESSION_CANCELLED"}
        val tokens=s.getJSONObject("tokens")
        // Memory-only calculations are invalidated by refresh, selection and
        // logout. They never touch encrypted credentials or the paid profile.
        val binding=tokens.getString("access")
        if(billingBinding!=binding) {billingPreview=JSONObject();billingBinding=binding}
        billingPreview.remove("quote")
        if(params==null) billingPreview.remove("catalog")
        if(tokens.getLong("expires")<=now()+60) return@withLock "SESSION_REFRESH_REQUIRED"
        check(tokens.optString("realm")=="production") {"UNSUPPORTED_OPERATION"}
        val request=JSONObject().put("operation",if(params==null) "billing_plans" else "billing_quote")
            .put("access",tokens.getString("access")).put("refresh","").put("grant","")
            .put("subscription_id",params?.getString("subscription_id")?:"").put("idempotency_key","").put("_realm","production")
        if(params!=null) for(name in listOf("plan_id","payment_method","catalog_revision")) request.put(name,params.getString(name))
        val result=wire.execute(request,identity);check(!cancelled()) {"SESSION_CANCELLED"}
        val code=result.getString("code")
        val body=if(code=="OK") android.util.Base64.decode(result.getString("body"),android.util.Base64.NO_WRAP) else null
        result.remove("body")
        try {
            check(commit()) {"SESSION_CANCELLED"}
            if(body!=null) billingPreview.put(if(params==null) "catalog" else "quote",JSONObject(String(body,Charsets.UTF_8)))
            billingPreview.put("error",if(code=="OK") "" else code)
        } finally {body?.fill(0)}
        code
    }}
    fun accountInfo(resend: Boolean,cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        val s=read();check(!s.isNull("tokens")&&!s.getBoolean("reauth")) {"SESSION_REQUIRED"}
        check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"};check(!cancelled()) {"SESSION_CANCELLED"}
        if(s.getLong("cooldown")>now())return@withLock "RATE_LIMITED"
        val tokens=s.getJSONObject("tokens");check(tokens.optString("realm")=="production") {"UNSUPPORTED_OPERATION"}
        if(tokens.getLong("expires")<=now()+60)return@withLock "SESSION_REFRESH_REQUIRED"
        val account=tokens.getString("account");val journal=emailStore.read(account)
        if(resend&&journal.getLong("cooldown")>now())return@withLock "RATE_LIMITED"
        if(resend&&journal.isNull("pending")) {
            journal.put("pending",JSONObject().put("key",secret()))
            emailStore.save(journal)
        }
        check(!cancelled()) {"SESSION_CANCELLED"}
        val key=if(resend)journal.getJSONObject("pending").getString("key") else ""
        val request=JSONObject().put("operation",if(resend) "email_resend" else "account_info")
            .put("access",tokens.getString("access")).put("refresh","").put("grant","")
            .put("subscription_id","").put("idempotency_key",key).put("_realm","production")
        val result=wire.execute(request,identity);check(!cancelled()) {"SESSION_CANCELLED"}
        val code=result.getString("code")
        val body=if(code=="OK")android.util.Base64.decode(result.getString("body"),android.util.Base64.NO_WRAP) else null
        result.remove("body")
        try {
            if(body!=null) {
                val validated=if(resend)Netapi.validateEmailReceipt(body,account,identity.thumb,key)
                    else Netapi.validateAccountSnapshot(body,account,identity.thumb,now())
                val value=try {JSONObject(String(validated,Charsets.UTF_8))} finally {validated.fill(0)}
                if(!resend)check(journal.optJSONObject("snapshot")?.getLong("observed_at")?.let {value.getLong("observed_at")>=it}!=false) {"ACCOUNT_RESPONSE_REJECTED"}
                check(commit()) {"SESSION_CANCELLED"}
                if(resend)journal.put("receipt",value).put("receipt_at",now()).put("pending",JSONObject.NULL).put("cooldown",now()+60)
                else journal.put("snapshot",value).put("received_at",now())
            } else {
                check(commit()) {"SESSION_CANCELLED"}
                if(code=="RATE_LIMITED") {
                    val until=now()+result.optInt("retry_after_seconds",60).coerceIn(1,86400)
                    journal.put("cooldown",until)
                    s.put("cooldown",until);save(s)
                }
            }
            journal.put("last_attempt",now()).put("error",if(code=="OK") "" else code)
            emailStore.save(journal)
        } finally {body?.fill(0)}
        code
    }}
    fun accountStatus(): JSONObject=runBlocking {lock.withLock {
        val s=read()
        if(s.isNull("tokens")||s.getBoolean("reauth")||s.getJSONObject("tokens").optString("realm")!="production")
            JSONObject().put("snapshot",JSONObject.NULL).put("refresh_due",false)
        else emailStore.summary(s.getJSONObject("tokens").getString("account"),now())
    }}
    fun billingSnapshotForPublication(): JSONObject=runBlocking {lock.withLock {
        val s=read()
        if(s.isNull("tokens")||s.getBoolean("reauth")||!s.isNull("pending")||s.getJSONObject("tokens").getString("access")!=billingBinding) {
            billingBinding="";billingPreview=JSONObject()
        }
        val value=JSONObject(billingPreview.toString())
        for(name in listOf("catalog","quote")) value.optJSONObject(name)?.let {item ->
            item.remove("account_scope");item.remove("device_key_thumbprint");item.remove("quote_id")
        }
        value
    }}
    fun checkout(kind: String,cancelled: ()->Boolean): String=runBlocking {lock.withLock {
        check(kind in setOf("create","resume","status")) {"INVALID_REQUEST"}
        val s=read();check(!s.isNull("tokens")&&!s.getBoolean("reauth")) {"SESSION_REQUIRED"}
        check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"};check(!cancelled()) {"SESSION_CANCELLED"}
        val tokens=s.getJSONObject("tokens");check(tokens.optString("realm")=="production") {"UNSUPPORTED_OPERATION"}
        if(tokens.getLong("expires")<=now()+60) return@withLock "SESSION_REFRESH_REQUIRED"
        val journal=checkoutJournal.read(tokens.getString("account"))
        val existing=journal.optJSONObject("link")?.optString("checkout_id")?.takeIf {it.isNotEmpty()}
            ?:journal.optJSONObject("status")?.getString("checkout_id")
        if(journal.getString("session").isNotEmpty()&&journal.getString("session")!=tokens.getString("session")) {
            if(!journal.isNull("pending")&&existing==null) {
                // The server may have accepted the old session's create. A new
                // session cannot replay its key or silently forget that intent.
                journal.put("error","SESSION_OPERATION_CONFLICT");checkoutJournal.save(journal)
                return@withLock "SESSION_OPERATION_CONFLICT"
            }
            journal.put("pending",JSONObject.NULL);journal.optJSONObject("link")?.remove("url")
            journal.put("session",tokens.getString("session"));checkoutJournal.save(journal)
        }
        val pendingOperation = journal.optJSONObject("pending")?.getString("operation")
        if (kind != "status" && (pendingOperation == "checkout_link" || pendingOperation == null && kind == "create") &&
            checkoutCreationBlocked()) return@withLock "APP_UPDATE_REQUIRED"
        journal.put("session",tokens.getString("session"))
        val operation=if(kind=="status") "checkout_status" else {
            if(journal.isNull("pending")) {
                if(kind=="resume") {
                    check(existing!=null) {"CHECKOUT_NOT_FOUND"}
                    journal.put("pending",JSONObject().put("operation","checkout_resume").put("key",secret()).put("checkout_id",existing))
                } else {
                      val prior=journal.optJSONObject("status")
                      check(existing==null||prior!=null&&prior.getString("phase") in setOf("active","expired","failed")&&
                          now()>=prior.getLong("observed_at")&&now()-prior.getLong("observed_at")<300) {"CHECKOUT_PENDING"}
                    check(billingBinding==tokens.getString("access")) {"BILLING_QUOTE_CHANGED"}
                    val quote=billingPreview.optJSONObject("quote")?:error("BILLING_QUOTE_CHANGED")
                    check(now()>=quote.getLong("observed_at")&&now()<quote.getLong("expires_at")) {"BILLING_QUOTE_CHANGED"}
                    journal.put("pending",JSONObject().put("operation","checkout_link").put("key",secret()).put("quote_id",quote.getString("quote_id")))
                    journal.put("link",JSONObject.NULL).put("status",JSONObject.NULL)
                }
                checkoutJournal.save(journal)
            }
            journal.getJSONObject("pending").getString("operation")
        }
        val request=JSONObject().put("operation",operation).put("access",tokens.getString("access"))
            .put("refresh","").put("grant","").put("subscription_id","").put("idempotency_key","").put("_realm","production")
        if(operation=="checkout_status") {check(existing!=null) {"CHECKOUT_NOT_FOUND"};request.put("checkout_id",existing)}
        else {
            val pending=journal.getJSONObject("pending");request.put("idempotency_key",pending.getString("key"))
            val field=if(operation=="checkout_link") "quote_id" else "checkout_id";request.put(field,pending.getString(field))
        }
        val response=wire.execute(request,identity);check(!cancelled()) {"SESSION_CANCELLED"}
        val code=response.getString("code")
        if (code == "APP_UPDATE_REQUIRED") return@withLock code
        val body=if(code=="OK") android.util.Base64.decode(response.getString("body"),android.util.Base64.NO_WRAP) else null
        response.remove("body")
        try {
            check(commit()) {"SESSION_CANCELLED"}
            if(body!=null) {
                journal.put(if(operation=="checkout_status") "status" else "link",JSONObject(String(body,Charsets.UTF_8)))
                if(operation!="checkout_status") journal.put("pending",JSONObject.NULL)
            } else if(code in setOf("BILLING_QUOTE_CHANGED","CHECKOUT_LINK_UNAVAILABLE","CHECKOUT_NOT_FOUND","SESSION_OPERATION_CONFLICT","BILLING_METHOD_UNAVAILABLE")) {
                journal.put("pending",JSONObject.NULL)
            }
            journal.put("error",if(code=="OK") "" else code);checkoutJournal.save(journal)
        } finally {body?.fill(0)}
        code
    }}
    fun checkoutStatus(): JSONObject=runBlocking {lock.withLock {
        val s=read()
        val refreshing=s.optJSONObject("pending")?.optString("kind")=="refresh"
        if(s.isNull("tokens")||s.getBoolean("reauth")||!s.isNull("pending")&&!refreshing) return@withLock JSONObject()
        val tokens=s.getJSONObject("tokens");val journal=checkoutJournal.read(tokens.getString("account"))
        val status=journal.optJSONObject("status")?.let {JSONObject(it.toString()).apply {
            remove("account_scope");remove("device_key_thumbprint")
            put("stale",refreshing||now()<getLong("observed_at")||now()-getLong("observed_at")>=300||journal.getString("error").isNotEmpty())
        }}
        val link=journal.optJSONObject("link")
        val url=link?.optString("url")?.takeIf {!refreshing&&journal.getString("session")==tokens.getString("session")&&
            CheckoutLinkAvailability.allows(status?.optString("phase"),link.getLong("created_at"),link.getLong("expires_at"),now())&&it.matches(Regex("https://vpn[.]netode[.]xyz/checkout#token=[A-Za-z0-9_-]{43}"))}
        JSONObject().put("pending",!journal.isNull("pending")).put("status",status?:JSONObject.NULL)
            .put("checkout_id",link?.optString("checkout_id")?:status?.optString("checkout_id")?:JSONObject.NULL)
            .put("link_expires_at",link?.optLong("expires_at")?:0)
            .put("url",url?:JSONObject.NULL).put("error",if(!journal.isNull("pending")&&link==null&&status==null&&
                journal.getString("session").isNotEmpty()&&journal.getString("session")!=tokens.getString("session")) "SESSION_OPERATION_CONFLICT" else journal.getString("error"))
    }}
    fun cancel()=wire.cancel()
    fun subscription(cancelled: ()->Boolean, inventory: Boolean=false): String=runBlocking {lock.withLock {
        val s=read();check(!s.isNull("tokens")&&!s.getBoolean("reauth")) {"SESSION_REQUIRED"}
        check(s.isNull("pending")) {"SESSION_OPERATION_PENDING"};check(!cancelled()) {"SESSION_CANCELLED"}
        downloadSubscription(s.getJSONObject("tokens"), cancelled, inventory, if(inventory) inventoryCache else subscriptionCache)
    }}
    fun subscriptionLink(selected: String, cancelled: () -> Boolean): Pair<String, JSONObject?> = runBlocking { lock.withLock {
        val state = read()
        val tokens = productionAccountTokens(state)
        check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        val tokenSubscription = tokens.optString("subscription_id")
        // Legacy profile:read tokens omit the ID. The server resolves the session's
        // selection, and the transport verifies the returned ID against selected.
        check(!tokens.optBoolean("account_only") &&
            (tokenSubscription.isEmpty() || tokenSubscription == selected)) { "SUBSCRIPTION_SELECTION_CHANGED" }
        check(!cancelled()) { "SESSION_CANCELLED" }
        if (tokens.getLong("expires") <= now() + 60) return@withLock "SESSION_REFRESH_REQUIRED" to null
        val result = wire.execute(JSONObject().put("operation", "subscription_link").put("access", tokens.getString("access"))
            .put("refresh", "").put("grant", "").put("subscription_id", selected).put("idempotency_key", "")
            .put("_realm", "production"), identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code = result.getString("code")
        if (code != "OK") return@withLock code to null
        val body = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
        try {
            val data = JSONObject(String(body, Charsets.UTF_8))
            check(data.getString("subscription_id") == selected)
            "OK" to JSONObject().put("link", data.getString("link")).put("devices_limit", data.getInt("devices_limit"))
        } finally { body.fill(0); result.remove("body") }
    } }
    fun supportTickets(draft: JSONObject?, cancelled: () -> Boolean): Pair<String, org.json.JSONArray?> = runBlocking {
        lock.withLock {
            val state = read()
            val tokens = productionAccountTokens(state)
            check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            if (tokens.getLong("expires") <= now() + 60) return@withLock "SESSION_REFRESH_REQUIRED" to null
            val request = JSONObject().put("operation", if (draft == null) "support_list" else "support_open")
                .put("_realm", "production").put("access", tokens.getString("access"))
                .put("refresh", "").put("grant", "").put("subscription_id", "")
                .put("idempotency_key", draft?.getString("idempotency_key").orEmpty())
            draft?.let { request.put("subject", it.getString("subject")).put("message", it.getString("message")) }
            val result = wire.execute(request, identity)
            check(!cancelled()) { "SESSION_CANCELLED" }
            val code = result.getString("code")
            if (code != "OK") return@withLock code to null
            val body = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val tickets = JSONObject(String(body, Charsets.UTF_8)).getJSONArray("tickets")
                if (!cancelled()) runCatching { supportReplyNotifications.sync(tokens.getString("account"), tickets) }
                "OK" to tickets
            } finally { body.fill(0); result.remove("body") }
        }
    }

    fun supportV2List(cancelled: () -> Boolean): Pair<String, JSONObject?> = runBlocking {
        lock.withLock {
            val state = read()
            val tokens = productionAccountTokens(state)
            check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            if (tokens.getLong("expires") <= now() + 60) return@withLock "SESSION_REFRESH_REQUIRED" to null
            val request = JSONObject().put("operation", "support_v2_list")
                .put("_realm", "production").put("access", tokens.getString("access"))
                .put("refresh", "").put("grant", "").put("subscription_id", "")
                .put("idempotency_key", "")
            val result = wire.execute(request, identity)
            check(!cancelled()) { "SESSION_CANCELLED" }
            val code = result.getString("code")
            if (code != "OK") return@withLock code to null
            val body = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val payload = JSONObject(String(body, Charsets.UTF_8))
                val tickets = payload.getJSONArray("tickets")
                if (!cancelled()) runCatching { supportReplyNotifications.syncV2(tokens.getString("account"), tickets) }
                "OK" to JSONObject().put("tickets", tickets)
            } finally { body.fill(0); result.remove("body") }
        }
    }

    fun supportV2Thread(ticketId: String, cancelled: () -> Boolean): Pair<String, JSONObject?> = runBlocking {
        lock.withLock {
            val state = read()
            val tokens = productionAccountTokens(state)
            check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            if (tokens.getLong("expires") <= now() + 60) return@withLock "SESSION_REFRESH_REQUIRED" to null
            val request = JSONObject().put("operation", "support_v2_thread")
                .put("_realm", "production").put("access", tokens.getString("access"))
                .put("refresh", "").put("grant", "").put("subscription_id", "")
                .put("idempotency_key", "").put("ticket_id", ticketId)
            val result = wire.execute(request, identity)
            check(!cancelled()) { "SESSION_CANCELLED" }
            val code = result.getString("code")
            if (code != "OK") return@withLock code to null
            val body = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val payload = JSONObject(String(body, Charsets.UTF_8))
                "OK" to JSONObject()
                    .put("ticket", payload.getJSONObject("ticket"))
                    .put("messages", payload.getJSONArray("messages"))
            } finally { body.fill(0); result.remove("body") }
        }
    }

    fun supportV2Create(params: JSONObject, cancelled: () -> Boolean): Pair<String, JSONObject?> = runBlocking {
        lock.withLock {
            val state = read()
            val tokens = productionAccountTokens(state)
            check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            if (tokens.getLong("expires") <= now() + 60) return@withLock "SESSION_REFRESH_REQUIRED" to null
            val request = JSONObject().put("operation", "support_v2_create")
                .put("_realm", "production").put("access", tokens.getString("access"))
                .put("refresh", "").put("grant", "").put("subscription_id", "")
                .put("idempotency_key", params.getString("idempotency_key"))
                .put("subject", params.getString("subject"))
                .put("message", params.optString("message", ""))
                .put("attachment_ids", params.optJSONArray("attachment_ids") ?: org.json.JSONArray())
            val result = wire.execute(request, identity)
            check(!cancelled()) { "SESSION_CANCELLED" }
            val code = result.getString("code")
            if (code != "OK") return@withLock code to null
            val body = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val payload = JSONObject(String(body, Charsets.UTF_8))
                "OK" to JSONObject()
                    .put("ticket", payload.getJSONObject("ticket"))
                    .put("messages", payload.getJSONArray("messages"))
            } finally { body.fill(0); result.remove("body") }
        }
    }

    fun supportV2Reply(params: JSONObject, cancelled: () -> Boolean): Pair<String, JSONObject?> = runBlocking {
        lock.withLock {
            val state = read()
            val tokens = productionAccountTokens(state)
            check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            if (tokens.getLong("expires") <= now() + 60) return@withLock "SESSION_REFRESH_REQUIRED" to null
            val request = JSONObject().put("operation", "support_v2_reply")
                .put("_realm", "production").put("access", tokens.getString("access"))
                .put("refresh", "").put("grant", "").put("subscription_id", "")
                .put("idempotency_key", params.getString("idempotency_key"))
                .put("ticket_id", params.getString("ticket_id"))
                .put("message", params.optString("message", ""))
                .put("attachment_ids", params.optJSONArray("attachment_ids") ?: org.json.JSONArray())
            val result = wire.execute(request, identity)
            check(!cancelled()) { "SESSION_CANCELLED" }
            val code = result.getString("code")
            if (code != "OK") return@withLock code to null
            val body = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val payload = JSONObject(String(body, Charsets.UTF_8))
                "OK" to JSONObject()
                    .put("ticket", payload.getJSONObject("ticket"))
                    .put("messages", payload.getJSONArray("messages"))
            } finally { body.fill(0); result.remove("body") }
        }
    }

    fun supportV2UploadAttachment(params: JSONObject, cancelled: () -> Boolean): Pair<String, JSONObject?> = runBlocking {
        val uploadName = params.getString("upload_name")
        check(Regex("^[a-zA-Z0-9._-]{1,80}$").matches(uploadName) && !uploadName.contains("..")) {
            "SUPPORT_ATTACHMENT_INVALID"
        }
        val uploadDir = appContext.cacheDir.resolve("support-upload")
        val targetFile = uploadDir.resolve(uploadName)
        check(targetFile.canonicalFile.parentFile == uploadDir.canonicalFile && targetFile.isFile) {
            "SUPPORT_ATTACHMENT_INVALID"
        }
        val contentType = params.getString("content_type")
        lock.withLock {
            val state = read()
            val tokens = productionAccountTokens(state)
            check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            if (tokens.getLong("expires") <= now() + 60) return@withLock "SESSION_REFRESH_REQUIRED" to null
            val request = JSONObject().put("operation", "support_v2_upload_attachment")
                .put("_realm", "production").put("access", tokens.getString("access"))
                .put("refresh", "").put("grant", "").put("subscription_id", "")
                .put("idempotency_key", "")
                .put("upload_path", targetFile.canonicalPath)
                .put("content_type", contentType)
            val result = wire.execute(request, identity)
            check(!cancelled()) { "SESSION_CANCELLED" }
            val code = result.getString("code")
            if (code != "OK") return@withLock code to null
            val body = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val payload = JSONObject(String(body, Charsets.UTF_8))
                "OK" to payload.getJSONObject("attachment")
            } finally {
                body.fill(0)
                result.remove("body")
            }
        }
    }

    fun supportV2DownloadAttachment(attachmentId: String, cancelled: () -> Boolean): Pair<String, JSONObject?> = runBlocking {
        check(Regex("^[0-9a-f]{32}$").matches(attachmentId)) { "SUPPORT_ATTACHMENT_INVALID" }
        val mediaDir = appContext.cacheDir.resolve("support-media").apply { mkdirs() }
        val cached = mediaDir.resolve("$attachmentId.img")
        if (cached.isFile && cached.length() >= 12L) {
            cached.setLastModified(System.currentTimeMillis())
            return@runBlocking "OK" to JSONObject().put("path", cached.absolutePath)
        }
        lock.withLock {
            val state = read()
            val tokens = productionAccountTokens(state)
            check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            if (tokens.getLong("expires") <= now() + 60) return@withLock "SESSION_REFRESH_REQUIRED" to null
            val request = JSONObject().put("operation", "support_v2_download_attachment")
                .put("_realm", "production").put("access", tokens.getString("access"))
                .put("refresh", "").put("grant", "").put("subscription_id", "")
                .put("idempotency_key", "")
                .put("attachment_id", attachmentId)
            val result = wire.execute(request, identity)
            check(!cancelled()) { "SESSION_CANCELLED" }
            val code = result.getString("code")
            if (code != "OK") return@withLock code to null
            val body = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val tmp = mediaDir.resolve("$attachmentId.tmp")
                tmp.writeBytes(body)
                if (!tmp.renameTo(cached)) {
                    cached.writeBytes(body)
                    tmp.delete()
                }
                pruneSupportMediaCache(mediaDir)
                "OK" to JSONObject().put("path", cached.absolutePath)
            } finally {
                body.fill(0)
                result.remove("body")
            }
        }
    }

    private fun pruneSupportMediaCache(dir: java.io.File) {
        val cutoff = System.currentTimeMillis() - 7L * 24L * 60L * 60L * 1000L
        val files = dir.listFiles()?.filter { it.isFile }?.sortedByDescending { it.lastModified() } ?: return
        var total = 0L
        for (file in files) {
            if (file.lastModified() < cutoff || total > 50L * 1024L * 1024L) {
                file.delete()
            } else {
                total += file.length()
            }
        }
    }

    fun accountClosure(action: String, params: JSONObject, cancelled: () -> Boolean): Pair<String, JSONObject?> =
        runBlocking { lock.withLock {
            val state = read()
            val tokens = productionAccountTokens(state)
            check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            if (tokens.getLong("expires") <= now() + 30) return@withLock "SESSION_REFRESH_REQUIRED" to null
            val session = tokens.getString("session")
            val approval = closureApproval?.takeIf { it.session == session && it.expires > now() }
            val preparing = action == "tg_start" || action == "tg_poll"
            val request = JSONObject().put("operation", "account_close_$action")
                .put("_realm", "production").put("access", tokens.getString("access"))
                .put("refresh", "").put("grant", "").put("subscription_id", "").put("idempotency_key", "")
            when (action) {
                "tg_start" -> {
                    closureApproval = null
                    request.put("idempotency_key", secret()).put("device_name", params.getString("device_name"))
                }
                "tg_poll", "telegram" -> {
                    if (approval == null || approval.request != params.getString("request_id") ||
                        action == "telegram" && !approval.approved) return@withLock "ACCOUNT_CLOSURE_EXPIRED" to null
                    request.put("request_id", approval.request).put("code_verifier", approval.verifier)
                }
                "password" -> request.put("current_password", params.getString("current_password"))
                "google" -> request.put("id_token", params.getString("id_token"))
                    .put("idempotency_key", params.getString("operation_key"))
                else -> error("INVALID_REQUEST")
            }
            val verifier = if (action == "tg_start") secret() else ""
            if (verifier.isNotEmpty()) request.put("code_challenge", DeviceIdentity.encode(
                MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))))
            if (!preparing) {
                val confirmation = params.getString("confirmation")
                check(confirmation == "ЗАКРЫТЬ") { "INVALID_REQUEST" }
                request.put("confirmation", confirmation)
                check(commit()) { "SESSION_CANCELLED" }
            }
            val result = wire.execute(request, identity)
            val code = result.getString("code")
            if (code != "OK") return@withLock code to null
            val body = android.util.Base64.decode(result.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val reply = JSONObject(String(body, Charsets.UTF_8))
                when (action) {
                    "tg_start" -> {
                        check(!cancelled()) { "SESSION_CANCELLED" }
                        closureApproval = ClosureApproval(session, reply.getString("request_id"), verifier,
                            now() + reply.getInt("expires_in"))
                    }
                    "tg_poll" -> {
                        check(!cancelled()) { "SESSION_CANCELLED" }
                        closureApproval = when (reply.getString("status")) {
                            "approved" -> checkNotNull(approval).copy(approved = true)
                            "pending" -> approval
                            else -> null
                        }
                    }
                    else -> {
                        val cleaned = finishAccountClosure(tokens.getString("account"))
                        return@withLock (if (cleaned) "ACCOUNT_CLOSURE_ACCEPTED" else "ACCOUNT_CLOSURE_CLEANUP_FAILED") to null
                    }
                }
                "OK" to reply
            } finally { body.fill(0); result.remove("body") }
        } }

    private suspend fun finishAccountClosure(account: String): Boolean {
        closureApproval = null
        deviceSnapshot = null
        transactionsSnapshot = null
        referralSnapshot = null
        billingBinding = ""
        billingPreview = JSONObject()
        trialBinding = ""
        trialPreview = JSONObject()
        val session = runCatching { save(empty().put("closure_cleanup", account)) }
        val tunnel = runCatching { stopVpnBeforeLogout { false } }
        val profile = runCatching { clearSessionProfile(false) }
        val checkout = runCatching { checkoutJournal.forget(account) }
        val subscription = runCatching { subscriptionCache.clear() }
        val inventory = runCatching { inventoryCache.clear() }
        val email = runCatching { emailStore.clear() }
        val notifications = runCatching { supportReplyNotifications.clearNotification() }
        val removed = listOf(session, tunnel, profile, checkout, subscription, inventory, email, notifications).all { it.isSuccess }
        return removed && runCatching { save(empty()) }.isSuccess
    }
    private suspend fun downloadSubscription(tokens: JSONObject, cancelled: ()->Boolean, inventory: Boolean, cache: SubscriptionCache): String {
        val account=tokens.getString("account")
        if(!inventory&&tokens.optBoolean("account_only",false)) return "SESSION_NO_ACTIVE_SUBSCRIPTION"
        if(tokens.getLong("expires")<=now()+60) return "SESSION_REFRESH_REQUIRED"
        check(tokens.optString("realm")=="production") {"UNSUPPORTED_OPERATION"}
        val request=JSONObject().put("operation",if(inventory) "subscriptions" else "subscription").put("access",tokens.getString("access"))
            .put("refresh","").put("grant","").put("subscription_id","").put("idempotency_key","").put("_realm","production")
        val result=wire.execute(request,identity);check(!cancelled()) {"SESSION_CANCELLED"}
        val code=result.getString("code")
        val body=if(code=="OK") android.util.Base64.decode(result.getString("body"),android.util.Base64.NO_WRAP) else null
        result.remove("body")
        try {
            check(commit()) {"SESSION_CANCELLED"}
            cache.result(account,cacheBinding(tokens),now(),code,body)
        } finally {body?.fill(0)}
        return code
    }
    fun devices(target: String?, cancelled: () -> Boolean): String = runBlocking { lock.withLock {
        val state = read()
        val tokens = productionAccountTokens(state)
        check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        check(!cancelled()) { "SESSION_CANCELLED" }
        if (tokens.getLong("expires") <= now() + 30) return@withLock "SESSION_REFRESH_REQUIRED"
        val request = JSONObject().put("operation", if (target == null) "devices" else "device_revoke")
            .put("_realm", "production").put("access", tokens.getString("access")).put("refresh", "").put("grant", "")
            .put("subscription_id", "").put("idempotency_key", "")
        if (target != null) request.put("device_id", target)
        val response = wire.execute(request, identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code = response.getString("code")
        if (code == "OK") {
            val body = android.util.Base64.decode(response.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val snapshot = JSONObject(String(body, Charsets.UTF_8))
                check(commit()) { "SESSION_CANCELLED" }
                deviceSnapshot = tokens.getString("session") to snapshot
            } finally { body.fill(0) }
        }
        code
    } }

    fun devicesStatus(): JSONObject = runBlocking { lock.withLock {
        val state = read()
        val active = state.optJSONObject("tokens")?.optString("session")
            ?.takeUnless { state.getBoolean("reauth") || !state.isNull("guest") }
        deviceSnapshot?.takeIf { it.first == active }?.second ?: JSONObject()
    } }

    fun transactions(cancelled: () -> Boolean): String = runBlocking { lock.withLock {
        val state = read()
        val tokens = productionAccountTokens(state)
        check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        check(!cancelled()) { "SESSION_CANCELLED" }
        if (tokens.getLong("expires") <= now() + 30) return@withLock "SESSION_REFRESH_REQUIRED"
        val request = JSONObject().put("operation", "transactions")
            .put("_realm", "production").put("access", tokens.getString("access"))
            .put("refresh", "").put("grant", "").put("subscription_id", "").put("idempotency_key", "")
        val response = wire.execute(request, identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val code = response.getString("code")
        if (code == "OK") {
            val body = android.util.Base64.decode(response.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val snapshot = JSONObject(String(body, Charsets.UTF_8))
                check(commit()) { "SESSION_CANCELLED" }
                transactionsSnapshot = tokens.getString("session") to snapshot
            } finally { body.fill(0) }
        }
        code
    } }

    fun transactionsStatus(): JSONObject = runBlocking { lock.withLock {
        val state = read()
        val active = state.optJSONObject("tokens")?.optString("session")
            ?.takeUnless { state.getBoolean("reauth") || !state.isNull("guest") }
        transactionsSnapshot?.takeIf { it.first == active }?.second ?: JSONObject()
    } }

    fun referral(cancelled: () -> Boolean): String = runBlocking { lock.withLock {
        val state = read()
        val tokens = productionAccountTokens(state)
        check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
        check(!cancelled()) { "SESSION_CANCELLED" }
        if (tokens.getLong("expires") <= now() + 30) return@withLock "SESSION_REFRESH_REQUIRED"
        val infoReq = JSONObject().put("operation", "referral_info")
            .put("_realm", "production").put("access", tokens.getString("access"))
            .put("refresh", "").put("grant", "").put("subscription_id", "").put("idempotency_key", "")
        val infoRes = wire.execute(infoReq, identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val infoCode = infoRes.getString("code")
        if (infoCode != "OK") return@withLock infoCode
        val infoBody = android.util.Base64.decode(infoRes.getString("body"), android.util.Base64.NO_WRAP)
        val infoJson = try { JSONObject(String(infoBody, Charsets.UTF_8)) } finally { infoBody.fill(0) }

        val listReq = JSONObject().put("operation", "referral_list")
            .put("_realm", "production").put("access", tokens.getString("access"))
            .put("refresh", "").put("grant", "").put("subscription_id", "").put("idempotency_key", "")
        val listRes = wire.execute(listReq, identity)
        check(!cancelled()) { "SESSION_CANCELLED" }
        val combined = JSONObject().put("info", infoJson)
        if (listRes.getString("code") == "OK") {
            val listBody = android.util.Base64.decode(listRes.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val listJson = JSONObject(String(listBody, Charsets.UTF_8))
                combined.put("referrals", listJson.optJSONArray("referrals") ?: org.json.JSONArray())
                combined.put("truncated", listJson.optBoolean("truncated", false))
            } finally { listBody.fill(0) }
        } else {
            combined.put("referrals", org.json.JSONArray()).put("truncated", false)
        }
        check(commit()) { "SESSION_CANCELLED" }
        referralSnapshot = tokens.getString("session") to combined
        "OK"
    } }

    fun referralStatus(): JSONObject = runBlocking { lock.withLock {
        val state = read()
        val active = state.optJSONObject("tokens")?.optString("session")
            ?.takeUnless { state.getBoolean("reauth") || !state.isNull("guest") }
        referralSnapshot?.takeIf { it.first == active }?.second ?: JSONObject()
    } }

    fun v1SignedPost(operation: String, params: JSONObject, cancelled: () -> Boolean): Pair<String, JSONObject?> =
        runBlocking { lock.withLock {
            val state = read()
            val tokens = productionAccountTokens(state)
            check(state.isNull("pending")) { "SESSION_OPERATION_PENDING" }
            check(!cancelled()) { "SESSION_CANCELLED" }
            if (tokens.getLong("expires") <= now() + 30) return@withLock "SESSION_REFRESH_REQUIRED" to null
            val request = JSONObject().put("operation", operation)
                .put("_realm", "production").put("access", tokens.getString("access"))
                .put("refresh", "").put("grant", "")
                .put("subscription_id", params.optString("subscription_id", ""))
                .put("idempotency_key", params.optString("idempotency_key", ""))
            when (operation) {
                "balance_pay" -> request
                    .put("plan_id", params.getString("plan_id"))
                    .put("catalog_revision", params.getString("catalog_revision"))
                "balance_topup_link" -> request
                    .put("amount_minor", params.getLong("amount_minor"))
                    .put("currency", params.getString("currency"))
                    .put("payment_method", params.getString("payment_method"))
                "billing_upgrade" -> request
                    .put("plan_id", params.getString("plan_id"))
                "account_settings" -> request
                    .put("currency", params.getString("preferred_currency"))
                "reset_subscription_link" -> request
                    .put("confirm", params.getBoolean("confirm"))
                else -> error("INVALID_REQUEST")
            }
            val response = wire.execute(request, identity)
            check(!cancelled()) { "SESSION_CANCELLED" }
            val code = response.getString("code")
            if (code != "OK") return@withLock code to null
            val body = android.util.Base64.decode(response.getString("body"), android.util.Base64.NO_WRAP)
            try {
                val reply = JSONObject(String(body, Charsets.UTF_8))
                if (operation == "account_settings") {
                    val updatedCurrency = reply.optString("preferred_currency")
                    if (updatedCurrency in setOf("EUR", "RUB")) {
                        val sessionId = tokens.getString("session")
                        val existing = transactionsSnapshot?.takeIf { it.first == sessionId }?.second
                        val patched = if (existing != null) JSONObject(existing.toString()) else JSONObject()
                        patched.put("preferred_currency", updatedCurrency)
                        transactionsSnapshot = sessionId to patched
                    }
                }
                "OK" to reply
            } finally { body.fill(0); response.remove("body") }
        } }

    fun consultantChat(params: JSONObject, cancelled: () -> Boolean): Pair<String, JSONObject?> =
        runBlocking { lock.withLock {
            val state = read()
            val tokens = state.optJSONObject("tokens")?.takeIf {
                !state.getBoolean("reauth") && state.isNull("guest") && it.optString("realm") == "production"
            }
            val access = if (tokens != null && tokens.getLong("expires") > now() + 30) {
                tokens.getString("access")
            } else {
                ""
            }
            check(!cancelled()) { "SESSION_CANCELLED" }
            val sessionId = params.optString("session_id", "").ifEmpty {
                "mob_${secret().take(16)}"
            }
            val request = JSONObject().put("operation", "consultant_chat")
                .put("_realm", "production").put("access", access)
                .put("refresh", "").put("grant", "").put("subscription_id", "").put("idempotency_key", "")
                .put("session_id", sessionId)
                .put("message", params.getString("message"))
                .put("lang", params.getString("lang"))
            val response = wire.execute(request, identity)
            check(!cancelled()) { "SESSION_CANCELLED" }
            val code = response.getString("code")
            if (code != "OK") return@withLock code to null
            val body = android.util.Base64.decode(response.getString("body"), android.util.Base64.NO_WRAP)
            try {
                "OK" to JSONObject(String(body, Charsets.UTF_8)).put("session_id", sessionId)
            } finally { body.fill(0); response.remove("body") }
        } }

    fun guestSubscriptionStatus(): JSONObject = runBlocking { lock.withLock {
        val guest = read().optJSONObject("guest") ?: return@withLock JSONObject()
        guestCache.summary(guest.getString("account"), cacheBinding(guest), now())
    } }
    fun subscriptionStatus(inventory: Boolean=false): JSONObject=runBlocking {lock.withLock {
        val s=read()
        if(s.isNull("tokens")||s.getBoolean("reauth")) JSONObject().put("snapshot",JSONObject.NULL).put("refresh_due",false)
        else if(!inventory&&s.getJSONObject("tokens").optBoolean("account_only",false)) JSONObject().put("snapshot",JSONObject.NULL).put("refresh_due",false)
        else (if(inventory) inventoryCache else subscriptionCache).summary(s.getJSONObject("tokens").getString("account"),cacheBinding(s.getJSONObject("tokens")),now())
    }}
    internal fun debugJournalDigest(): String=runBlocking { lock.withLock {
        check(BuildConfig.DEBUG);val raw=store.read()
        try { DeviceIdentity.encode(MessageDigest.getInstance("SHA-256").digest(raw)) } finally { raw.fill(0) }
    } }
    suspend fun close() { wire.cancel();store.close();subscriptionCache.close();guestCache.close();inventoryCache.close();checkoutJournal.close();emailStore.close() }
    companion object {
        private fun secret()=DeviceIdentity.encode(ByteArray(32).also { SecureRandom().nextBytes(it) })
    }
}
