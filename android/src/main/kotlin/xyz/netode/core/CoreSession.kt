package xyz.netode.core

import android.content.Context
import android.os.SystemClock
import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import xyz.netode.netapi.MobilePlatform
import xyz.netode.netapi.MobileSession
import java.util.concurrent.Executors

/** One bounded session job at a time. Caller retains ControlService binding. */
internal object CoreSession {
    private class Job(val operation: String) {
        var state="RUNNING"
        var code="ACCEPTED"
        var finished=0L
        var transport: JSONObject?=null
        var subscriptionLink: JSONObject? = null
        var supportTickets: org.json.JSONArray? = null
        var closureReply: JSONObject? = null
        var v1Reply: JSONObject? = null
    }
    private val jobs=LinkedHashMap<String,Job>()
    private val worker=Executors.newSingleThreadExecutor()
    private var manager: SessionManager?=null
    private var current: Job?=null
    @Volatile var logoutInProgress = false
        private set
    @Volatile private var summary=JSONObject().put("initialized",false)
    @Volatile private var subscriptionSummary=JSONObject().put("snapshot",JSONObject.NULL).put("refresh_due",false)
    @Volatile var guestSubscriptionSummary=JSONObject()
        private set
    @Volatile private var inventorySummary=JSONObject().put("snapshot",JSONObject.NULL).put("refresh_due",false)
    @Volatile private var emailSummary=JSONObject().put("snapshot",JSONObject.NULL).put("refresh_due",false)
    @Volatile private var devicesSummary = JSONObject()
    @Volatile private var transactionsSummary = JSONObject()
    @Volatile private var referralSummary = JSONObject()
    @Volatile private var billingSummary=BillingSnapshotPublication<JSONObject>()
    @Volatile private var checkoutSummary=JSONObject()
    @Volatile private var checkoutUrl: String?=null
    private class Wire(private val context: Context): SessionWire {
        private val monitor=Any()
        private var active: MobileSession?=null
        private var cancelled=false
        fun reset()=synchronized(monitor) { check(active==null);cancelled=false }
        override fun execute(request: JSONObject, identity: DeviceIdentity): JSONObject {
            val coreTimeStarted=CoreRuntime.currentTime()
            val staging=request.optBoolean("_staging",false);request.remove("_staging")
            val realm=request.optString("_realm",if(staging) "staging" else "lab");request.remove("_realm")
            val variant=request.optString("_profile_variant","singbox-v1");request.remove("_profile_variant")
            check(realm in setOf("lab","staging","production") && (!staging || realm=="staging")) {"SESSION_STATE_INVALID"}
            if (realm=="production") {
                val expires=CoreRuntime.metadataStatus().getLong("expires_at")
                if (expires<=CoreRuntime.currentTime()+60) {
                    CoreMetadata.reset()
                    val refreshed=CoreMetadata.refresh(context) { synchronized(monitor) { cancelled } }
                    if (refreshed !in setOf("OK","UNCHANGED")) return JSONObject().put("code",refreshed)
                }
            }
            val operation = request.getString("operation")
            if (realm == "production" && operation == "checkout_link" && CoreRuntime.checkoutCreationBlocked()) {
                return JSONObject().put("code", "APP_UPDATE_REQUIRED")
            }
            if (realm == "production" && operation in setOf("account_info", "devices")) {
                request.put("device_model", android.os.Build.MODEL.filterNot(Char::isISOControl).take(80))
                val version = runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }.getOrNull()
                request.put("app_version", version.orEmpty().filterNot(Char::isISOControl).take(32))
            }
            val account=if(operation.startsWith("account_close_") || operation in setOf("account_info","email_resend","email_password","password_change","devices","device_revoke","checkout_link","checkout_resume","checkout_status","billing_plans","billing_quote","profile","logout","subscription","subscriptions","subscription_link","select","guest_upgrade","trial_offer","trial_activate","google_link","support_list","support_open","transactions","balance_pay","balance_topup_link","billing_upgrade","referral_info","referral_list","account_settings","reset_subscription_link") || (operation == "consultant_chat" && request.optString("access").isNotEmpty())) {
                val payload = Base64.decode(request.getString("access").split('.')[1], Base64.URL_SAFE or Base64.NO_WRAP)
                try { JSONObject(String(payload, Charsets.UTF_8)).getString("sub") } finally { payload.fill(0) }
            } else "lab-account"
            val scope=JSONObject().put("account_scope",account).put("device_key_thumbprint",identity.thumb).put("profile_variant",variant).toString().toByteArray()
            val network=FetchNetwork(context)
            val platform=object: MobilePlatform {
                override fun protectNode(fd: Int) {
                    SessionSocketGate.beforeSocket(context,request.getString("operation"),request.optString("idempotency_key"),identity.thumb)
                    network.protectNode(fd)
                }
                override fun certificates() = when(realm) {
                    "staging"->testCa(context,"staging")
                    "production"->if(BuildConfig.DEBUG && context.noBackupFilesDir.resolve("core/backend-ca.pem").exists()) testCa(context,"backend") else network.certificates()
                    else->network.certificates()
                }
                override fun proof(method: String,target: String,access: String,nonce: String) = identity.proof(method,target,access,nonce)
            }
            val raw=request.toString().toByteArray()
            val session=try { CoreRuntime.newMobile(raw,identity.thumb,scope,platform,realm) } finally { raw.fill(0);scope.fill(0) }
            synchronized(monitor) { if(cancelled) session.cancel();active=session }
            try {
                val result=session.run()
                return try {
                    val parsed=JSONObject(String(result,Charsets.UTF_8))
                    val attempts=org.json.JSONArray();val source=parsed.getJSONArray("attempts")
                    for(i in 0 until source.length()) {val a=source.getJSONObject(i);attempts.put(JSONObject().put("edge_id",a.getString("edge_id")).put("code",a.getString("code")))}
                    synchronized(jobs) {current?.transport=JSONObject().put("code",parsed.getString("code")).put("attempts",attempts).put("edge_id",parsed.optString("edge_id")).put("core_time_started",coreTimeStarted).put("validation_code",parsed.optString("validation_code"))}
                    SessionSocketGate.afterResponse(context,request.getString("operation"),request.optString("idempotency_key"),identity.thumb,parsed)
                } finally { result.fill(0) }
            } finally { session.cancel();synchronized(monitor) { if(active===session) active=null } }
        }
        override fun cancel()=synchronized(monitor) { cancelled=true;active?.cancel();Unit }
    }
    @Volatile private var wire: Wire?=null
    private fun initialize(context: Context): SessionManager {
        manager?.let { return it }
        val w=Wire(context.applicationContext);wire=w
        return SessionManager(context.applicationContext,context.noBackupFilesDir.resolve("core/session.bin"),"netode-mobile-session-v1",w,
            now={CoreRuntime.currentTime()},install={body,scope -> CoreRuntime.installSessionProfile(body,scope)},
            commit={synchronized(jobs) { if(jobForCommit()==null) false else { current!!.state="COMMITTING";true } }},
            installSelected={body,scope,receipt->CoreRuntime.installSessionProfile(body,scope,receipt)},
            selectedReceipt={CoreRuntime.sessionSelectionReceipt()},
            canSelect={CoreStatus.phase in setOf("STOPPED","FAILED")}, clearSessionProfile=CoreRuntime::clearSessionProfile,
            checkoutCreationBlocked=CoreRuntime::checkoutCreationBlocked,
            stopVpnBeforeLogout={ cancelled -> stopVpnForLogout(context.applicationContext, cancelled) })
            .also { manager=it }
    }
    private suspend fun stopVpnForLogout(context: Context, cancelled: () -> Boolean) {
        logoutInProgress = true
        withContext(Dispatchers.Main.immediate) {
            context.stopService(android.content.Intent(context, VpnRecoveryService::class.java))
            CoreStatus.activeService?.stopTunnel()
        }
        val stopped = withTimeoutOrNull(10_000) {
            while (CoreStatus.phase !in setOf("STOPPED", "FAILED") || CoreStatus.savedStartPending ||
                CoreStatus.activeService?.tun != null) {
                check(!cancelled()) { "SESSION_CANCELLED" }
                delay(50)
            }
            true
        }
        check(stopped == true) { "LOGOUT_VPN_STOP_TIMEOUT" }
        CoreRuntime.disableRecovery()
    }
    fun restore(context: Context)=synchronized(jobs) {
        if(!CoreRuntime.configured() || manager!=null || current!=null || !context.noBackupFilesDir.resolve("core/session.bin").exists()) return@synchronized
        val job=Job("restore");current=job
        worker.execute {
            try {
                val session = initialize(context)
                session.resumeAccountClosure()
                summary = session.status().put("initialized", true)
            }
            catch(_ : Exception) { summary=JSONObject().put("initialized",true).put("code","SESSION_STORAGE_UNAVAILABLE") }
            finally {
                try { updateSubscriptionSummary() } finally {
                    logoutInProgress = false
                    synchronized(jobs) { current = null }
                }
            }
        }
    }
    fun googleChallenge(context: Context, linking: Boolean = false, closing: Boolean = false): JSONObject = synchronized(jobs) {
        check(CoreRuntime.configured()) { "TRUST_UNCONFIGURED" }
        check(current == null) { "SESSION_BUSY" }
        initialize(context).googleChallenge(linking, closing)
    }
    fun guestFallbackSource(): String {
        val owner = synchronized(jobs) {
            check(current == null) { "SESSION_BUSY" }
            manager ?: error("SESSION_REQUIRED")
        }
        return owner.guestFallbackSource()
    }
    fun start(context: Context,request: JSONObject): JSONObject=synchronized(jobs) {
        val operation = request.getString("op")
        check(CoreRuntime.configured() || operation == "metadata_refresh" && CoreRuntime.metadataConfigured()) {
            "TRUST_UNCONFIGURED"
        }
        check(current==null) { "SESSION_BUSY" }
        jobs.values.forEach { it.subscriptionLink = null; it.supportTickets = null; it.closureReply = null }
        jobs.entries.removeAll { it.value.finished>0 && SystemClock.elapsedRealtime()-it.value.finished>300000 }
        while(jobs.size>=16) jobs.remove(jobs.entries.first().key)
        val id=request.getString("id");check(!jobs.containsKey(id)) { "SESSION_JOB_EXISTS" }
        val job=Job(operation);jobs[id]=job;current=job
        worker.execute {
            try {
                val cancelled={synchronized(jobs) { job.state=="CANCELLED" }}
                val result=if(job.operation=="metadata_refresh") {
                    CoreMetadata.reset();CoreMetadata.refresh(context,cancelled)
                } else {
                    val m=initialize(context);wire!!.reset()
                    check(m.resumeAccountClosure()) { "SESSION_STORAGE_UNAVAILABLE" }
                    when(job.operation) {
                    "session_login" -> m.login(request.getJSONObject("params").getString("grant"),request.getJSONObject("params").getString("subscription_id"),cancelled)
                    "session_staging_login" -> m.stagingLogin(request.getJSONObject("params").getString("email"),request.getJSONObject("params").getString("password"),request.getJSONObject("params").getString("subscription_id"),cancelled)
                    "session_password_login" -> m.passwordLogin(request.getJSONObject("params").getString("email"),request.getJSONObject("params").getString("password"),request.getJSONObject("params").optString("subscription_id",""),cancelled)
                    "session_account_login" -> m.passwordLogin(request.getJSONObject("params").getString("email"),request.getJSONObject("params").getString("password"),"",cancelled,accountMode=true)
                    "session_telegram_code" -> m.telegramCodeLogin(request.getJSONObject("params").getString("code"),
                        android.os.Build.MODEL.filterNot(Char::isISOControl).trim().take(80).ifEmpty {"Android"},cancelled)
                    "session_tg_link_code" -> request.getJSONObject("params").let { params ->
                        val code = params.getString("code")
                        params.remove("code")
                        m.telegramLinkCode(code, cancelled)
                    }
                    "session_tg_start", "session_tg_link_start" -> m.telegramStart(
                        android.os.Build.MODEL.filterNot(Char::isISOControl).trim().take(80).ifEmpty {"Android"},
                        cancelled, linking = job.operation == "session_tg_link_start")
                    "session_pair_claim" -> request.getJSONObject("params").let { params ->
                        val credential = params.getString("credential")
                        params.remove("credential")
                        m.pairClaim(credential, params.getString("mode"),
                            android.os.Build.MODEL.filterNot(Char::isISOControl).trim().take(80).ifEmpty {"Android"}, cancelled)
                    }
                    "session_google", "session_google_link" -> request.getJSONObject("params").let { params ->
                        val token = params.getString("id_token")
                        params.remove("id_token")
                        m.googleLogin(token, params.getString("operation_key"), cancelled, job.operation == "session_google_link")
                    }
                    "session_email_password" -> request.getJSONObject("params").let { params ->
                        val password = params.getString("password")
                        params.remove("password")
                        m.emailPassword(params.getString("email"), password, cancelled)
                    }
                    "session_password_change" -> request.getJSONObject("params").let { params ->
                        val current = params.getString("current_password")
                        val new = params.getString("new_password")
                        params.remove("current_password")
                        params.remove("new_password")
                        m.changePassword(current, new, cancelled)
                    }
                    "session_register" -> m.register(request.getJSONObject("params").getString("email"),request.getJSONObject("params").getString("password"),request.getJSONObject("params").getString("referral_code"),cancelled)
                    "session_account_info" -> m.accountInfo(false,cancelled)
                    "session_devices" -> m.devices(null, cancelled)
                    "session_device_revoke" -> m.devices(request.getJSONObject("params").getString("device_id"), cancelled)
                    "session_trial_offer" -> m.trial(null,cancelled)
                    "session_trial_activate" -> m.trial(request.getJSONObject("params"),cancelled)
                    "session_email_resend" -> m.accountInfo(true,cancelled)
                    "session_select_subscription" -> m.selectSubscription(request.getJSONObject("params").getString("subscription_id"),cancelled)
                    "session_logout" -> m.logout(cancelled)
                    "session_abort_login" -> m.abortLogin(cancelled)
                    "session_refresh" -> m.refresh(cancelled)
                    "session_retry" -> m.retry(cancelled)
                    "session_profile" -> m.profile(cancelled)
                    "session_guest_session" -> m.guestSession(request.getJSONObject("params").getString("source"),cancelled)
                    "session_guest_from_classic" -> {
                        val source = CoreClassicImport.recognizedSource(request.getJSONObject("params").getString("profile_id"))
                            ?: error("FETCH_POLICY_REJECTED")
                        m.guestSession(source,cancelled)
                    }
                    "session_guest_upgrade" -> m.upgradeGuest(cancelled)
                    "session_guest_profile" -> m.guestResource(cancelled, profile = true)
                    "session_guest_subscription" -> m.guestResource(cancelled, profile = false)
                    "session_guest_discard" -> m.discardGuest(cancelled)
                    "session_guest_cancel" -> m.cancelGuestImport(cancelled)
                    "session_subscription" -> m.subscription(cancelled)
                    "session_subscriptions" -> m.subscription(cancelled,inventory=true)
                    "session_subscription_link" -> {
                        val selected = request.getJSONObject("params").getString("subscription_id")
                        var response = m.subscriptionLink(selected, cancelled)
                        if (response.first == "SESSION_REFRESH_REQUIRED") {
                            val refreshed = m.refresh(cancelled, force = false)
                            response = if (refreshed in setOf("SESSION_UPDATED", "SESSION_ACCOUNT_UPDATED", "SESSION_UNCHANGED"))
                                m.subscriptionLink(selected, cancelled) else refreshed to null
                        }
                        synchronized(jobs) { if (job.state != "CANCELLED") job.subscriptionLink = response.second }
                        response.first
                    }
                    "session_billing_plans" -> m.billing(null,cancelled)
                    "session_account_close", "session_account_close_tg_start", "session_account_close_tg_poll" -> {
                        val params = request.getJSONObject("params")
                        val action = when (job.operation) {
                            "session_account_close_tg_start" -> {
                                params.put("device_name", android.os.Build.MODEL.filterNot(Char::isISOControl).take(80).ifBlank { "Android" })
                                "tg_start"
                            }
                            "session_account_close_tg_poll" -> "tg_poll"
                            else -> params.getString("method").also { check(it in setOf("password", "google", "telegram")) }
                        }
                        try {
                            var response = m.accountClosure(action, params, cancelled)
                            if (response.first == "SESSION_REFRESH_REQUIRED") {
                                val refreshed = m.refresh(cancelled, force = false)
                                response = if (refreshed in setOf("SESSION_UPDATED", "SESSION_ACCOUNT_UPDATED", "SESSION_UNCHANGED"))
                                    m.accountClosure(action, params, cancelled) else refreshed to null
                            }
                            synchronized(jobs) { if (job.state != "CANCELLED") job.closureReply = response.second }
                            response.first
                        } finally {
                            params.remove("current_password")
                            params.remove("id_token")
                        }
                    }
                    "session_support_list", "session_support_open" -> {
                        val draft = request.getJSONObject("params").takeIf { job.operation == "session_support_open" }
                        var response = m.supportTickets(draft, cancelled)
                        if (response.first == "SESSION_REFRESH_REQUIRED" || response.first == "AUTH_REQUIRED") {
                            val refreshed = m.refresh(cancelled, force = response.first == "AUTH_REQUIRED")
                            response = if (refreshed in setOf("SESSION_UPDATED", "SESSION_ACCOUNT_UPDATED", "SESSION_UNCHANGED"))
                                m.supportTickets(draft, cancelled) else refreshed to null
                        }
                        synchronized(jobs) { if (job.state != "CANCELLED") job.supportTickets = response.second }
                        response.first
                    }
                    "session_support_v2_list",
                    "session_support_v2_thread",
                    "session_support_v2_create",
                    "session_support_v2_reply",
                    "session_support_v2_upload_attachment",
                    "session_support_v2_download_attachment" -> {
                        val params = request.getJSONObject("params")
                        fun executeV2(): Pair<String, JSONObject?> = when (job.operation) {
                            "session_support_v2_list" -> m.supportV2List(cancelled)
                            "session_support_v2_thread" -> m.supportV2Thread(params.getString("ticket_id"), cancelled)
                            "session_support_v2_create" -> m.supportV2Create(params, cancelled)
                            "session_support_v2_reply" -> m.supportV2Reply(params, cancelled)
                            "session_support_v2_upload_attachment" -> m.supportV2UploadAttachment(params, cancelled)
                            "session_support_v2_download_attachment" -> m.supportV2DownloadAttachment(params.getString("attachment_id"), cancelled)
                            else -> error("INVALID_REQUEST")
                        }
                        var response = executeV2()
                        if (response.first == "SESSION_REFRESH_REQUIRED" || response.first == "AUTH_REQUIRED") {
                            val refreshed = m.refresh(cancelled, force = response.first == "AUTH_REQUIRED")
                            response = if (refreshed in setOf("SESSION_UPDATED", "SESSION_ACCOUNT_UPDATED", "SESSION_UNCHANGED"))
                                executeV2() else refreshed to null
                        }
                        synchronized(jobs) { if (job.state != "CANCELLED") job.v1Reply = response.second }
                        response.first
                    }
                    "session_billing_quote" -> m.billing(request.getJSONObject("params"),cancelled)
                    "session_checkout_create" -> m.checkout("create",cancelled)
                    "session_checkout_resume" -> m.checkout("resume",cancelled)
                    "session_checkout_status" -> m.checkout("status",cancelled)
                    "session_transactions" -> {
                        var code = m.transactions(cancelled)
                        if (code == "SESSION_REFRESH_REQUIRED" || code == "AUTH_REQUIRED") {
                            val refreshed = m.refresh(cancelled, force = code == "AUTH_REQUIRED")
                            code = if (refreshed in setOf("SESSION_UPDATED", "SESSION_ACCOUNT_UPDATED", "SESSION_UNCHANGED"))
                                m.transactions(cancelled) else refreshed
                        }
                        code
                    }
                    "session_referral" -> {
                        var code = m.referral(cancelled)
                        if (code == "SESSION_REFRESH_REQUIRED" || code == "AUTH_REQUIRED") {
                            val refreshed = m.refresh(cancelled, force = code == "AUTH_REQUIRED")
                            code = if (refreshed in setOf("SESSION_UPDATED", "SESSION_ACCOUNT_UPDATED", "SESSION_UNCHANGED"))
                                m.referral(cancelled) else refreshed
                        }
                        code
                    }
                    "session_balance_pay", "session_balance_topup_link", "session_billing_upgrade",
                    "session_account_settings", "session_reset_subscription_link" -> {
                        val wireOp = job.operation.removePrefix("session_")
                        val params = request.getJSONObject("params")
                        var response = m.v1SignedPost(wireOp, params, cancelled)
                        if (response.first == "SESSION_REFRESH_REQUIRED" || response.first == "AUTH_REQUIRED") {
                            val refreshed = m.refresh(cancelled, force = response.first == "AUTH_REQUIRED")
                            response = if (refreshed in setOf("SESSION_UPDATED", "SESSION_ACCOUNT_UPDATED", "SESSION_UNCHANGED"))
                                m.v1SignedPost(wireOp, params, cancelled) else refreshed to null
                        }
                        if (response.first == "OK" && job.operation == "session_account_settings") {
                            transactionsSummary = runCatching { m.transactionsStatus() }.getOrDefault(transactionsSummary)
                        }
                        synchronized(jobs) { if (job.state != "CANCELLED") job.v1Reply = response.second }
                        response.first
                    }
                    "session_consultant_chat" -> {
                        val response = m.consultantChat(request.getJSONObject("params"), cancelled)
                        synchronized(jobs) { if (job.state != "CANCELLED") job.v1Reply = response.second }
                        response.first
                    }
                    else -> error("INVALID_REQUEST")
                    }
                }
                synchronized(jobs) { if(job.state!="CANCELLED") { job.code=result;job.state=if(result in setOf("SESSION_SUBSCRIPTION_SELECTED","SESSION_UPDATED","SESSION_ACCOUNT_UPDATED","SESSION_UNCHANGED","SESSION_LOGGED_OUT","SESSION_LOGIN_ABORTED","SESSION_TELEGRAM_WAITING","SESSION_TELEGRAM_CODE_LINK_WAITING","SESSION_TELEGRAM_LINKED","SESSION_TELEGRAM_LINK_CANCELLED","SESSION_GOOGLE_LINKED","SESSION_GOOGLE_LINK_DISMISSED","SESSION_EMAIL_PASSWORD_QUEUED","SESSION_EMAIL_PASSWORD_DISMISSED","SESSION_PASSWORD_CHANGED","SESSION_PASSWORD_CHANGE_DISMISSED","SESSION_PAIR_WAITING","GUEST_SESSION_READY","GUEST_UPGRADED","GUEST_DISCARDED","ACCOUNT_CLOSURE_ACCEPTED","ACCOUNT_CLOSURE_CLEANUP_FAILED","OK","UNCHANGED")) "COMPLETED" else "FAILED" } }
            } catch(failure: Exception) {
                synchronized(jobs) { if(job.state!="CANCELLED") { job.state="FAILED";job.code=CoreRuntime.failureCode(failure) } }
            } finally {
                try { summary=manager?.status()?.put("initialized",true) ?: JSONObject().put("initialized",false) } catch(_ : Exception) { summary=JSONObject().put("initialized",true).put("code","SESSION_STORAGE_UNAVAILABLE") }
                try { updateSubscriptionSummary() } finally {
                    logoutInProgress = false
                    synchronized(jobs) { job.finished=SystemClock.elapsedRealtime();current=null }
                }
            }
        }
        JSONObject().put("job_id",id).put("state",job.state)
    }
    private fun jobForCommit(): Job? = current?.takeIf { it.state=="RUNNING" || it.state=="COMMITTING" }
    fun status(id: String): JSONObject=synchronized(jobs) {
        val j=jobs[id] ?: error("SESSION_JOB_MISSING")
        JSONObject().put("job_id",id).put("state",j.state).put("code",j.code).put("transport",j.transport ?: JSONObject.NULL)
            .apply {
                if (j.state == "COMPLETED") j.supportTickets?.let {
                    put("support_tickets", it)
                    j.supportTickets = null
                }
                if (j.state == "COMPLETED") j.closureReply?.let {
                    put("closure_reply", it)
                    j.closureReply = null
                }
                if (j.state == "COMPLETED") j.v1Reply?.let {
                    put("v1_reply", it)
                    j.v1Reply = null
                }
            }
    }
    fun takeSubscriptionLink(id: String): JSONObject = synchronized(jobs) {
        val job = jobs[id] ?: error("SESSION_JOB_MISSING")
        check(job.operation == "session_subscription_link" && job.state == "COMPLETED" &&
            (job.finished == 0L || SystemClock.elapsedRealtime() - job.finished <= 30_000L)) { "SESSION_JOB_MISSING" }
        val link = job.subscriptionLink ?: error("SESSION_JOB_MISSING")
        job.subscriptionLink = null
        link
    }
    fun summary(): JSONObject=synchronized(jobs) {
        val value=JSONObject(summary.toString()).put("busy",current!=null)
        if(value.has("retry_at")) {
            val now=runCatching {CoreRuntime.currentTime()}.getOrNull()
            value.put("retry_after_seconds",if(now==null)86400L else (value.getLong("retry_at")-now).coerceIn(0L,86400L))
            value.remove("retry_at")
        }
        value
    }
    private fun updateSubscriptionSummary() {
        devicesSummary = runCatching { manager?.devicesStatus() ?: JSONObject() }.getOrDefault(JSONObject())
        transactionsSummary = runCatching { manager?.transactionsStatus() ?: JSONObject() }.getOrDefault(JSONObject())
        referralSummary = runCatching { manager?.referralStatus() ?: JSONObject() }.getOrDefault(JSONObject())
        guestSubscriptionSummary = runCatching { manager?.guestSubscriptionStatus() ?: JSONObject() }.getOrDefault(JSONObject())
        emailSummary=runCatching {manager?.accountStatus()?:JSONObject().put("snapshot",JSONObject.NULL).put("refresh_due",false)}
            .getOrElse {JSONObject().put("snapshot",JSONObject.NULL).put("error","EMAIL_STORAGE_UNAVAILABLE").put("refresh_due",false)}
        val checkout=runCatching {manager?.checkoutStatus()?:JSONObject()}.getOrElse {JSONObject().put("error","CHECKOUT_STORAGE_UNAVAILABLE")}
        checkoutUrl=checkout.optString("url").takeUnless {it.isEmpty()||it=="null"};checkout.remove("url")
        checkoutSummary=checkout.put("can_open",checkoutUrl!=null)
        billingSummary=runCatching {
            val billing=manager?.billingSnapshotForPublication()?:JSONObject()
            val entries=listOf("catalog","quote").mapNotNull {name -> billing.optJSONObject(name)?.let {
                name to BillingSnapshotPublication.Entry(it.getLong("observed_at"),it.getLong("expires_at"),it)
            }}.toMap()
            BillingSnapshotPublication(entries,billing.optString("error").takeIf {billing.has("error")})
        }.getOrElse {BillingSnapshotPublication(error="BILLING_UNAVAILABLE")}
        try {subscriptionSummary=manager?.subscriptionStatus()?:JSONObject().put("snapshot",JSONObject.NULL).put("refresh_due",false)}
        catch(_: Exception) {subscriptionSummary=JSONObject().put("snapshot",JSONObject.NULL).put("error","SUBSCRIPTION_STORAGE_UNAVAILABLE").put("refresh_due",false)}
        try {inventorySummary=manager?.subscriptionStatus(inventory=true)?:JSONObject().put("snapshot",JSONObject.NULL).put("refresh_due",false)}
        catch(_: Exception) {inventorySummary=JSONObject().put("snapshot",JSONObject.NULL).put("error","SUBSCRIPTION_STORAGE_UNAVAILABLE").put("refresh_due",false)}
    }
    fun subscriptionSummary(inventory: Boolean=false): JSONObject {
        val value=JSONObject((if(inventory) inventorySummary else subscriptionSummary).toString())
        if(value.has("last_attempt")) {
            val now=runCatching {CoreRuntime.currentTime()}.getOrNull()
            value.put("refresh_due",now!=null&&(now<value.getLong("last_attempt")||now-value.getLong("last_attempt")>=300))
            if(!value.isNull("snapshot")) value.put("stale",value.optBoolean("stale")||now==null||now<value.getLong("received_at")||now-value.getLong("received_at")>=300)
        }
        return value
    }
    fun devicesSummary(): JSONObject = JSONObject(devicesSummary.toString())
    fun transactionsSummary(): JSONObject = JSONObject(transactionsSummary.toString())
    fun referralSummary(): JSONObject = JSONObject(referralSummary.toString())

    fun accountSummary(): JSONObject {
        val value=JSONObject(emailSummary.toString())
        val now=runCatching {CoreRuntime.currentTime()}.getOrNull()
        val snapshot=value.optJSONObject("snapshot")
        if(value.has("retry_at")) {
            value.put("retry_after_seconds",if(now==null)86400L else (value.getLong("retry_at")-now).coerceIn(0L,86400L))
            value.remove("retry_at")
        }
        if(snapshot!=null)value.put("stale",value.optBoolean("stale")||now==null||now<snapshot.getLong("observed_at")||now-snapshot.getLong("observed_at")>=300)
        if(value.has("last_attempt"))value.put("refresh_due",now!=null&&(now<value.getLong("last_attempt")||now-value.getLong("last_attempt")>=300))
        return value
    }
    fun billingSummary(): JSONObject {
        val snapshot=billingSummary
        val value=JSONObject()
        val now=runCatching {CoreRuntime.currentTime()}.getOrNull()
        snapshot.error?.let {value.put("error",it)}
        for((name,item) in snapshot.visible(now))value.put(name,JSONObject(item.toString()))
        return value
    }
    fun checkoutSummary(): JSONObject {
        val value=JSONObject(checkoutSummary.toString())
        val status=value.optJSONObject("status")
        val now=runCatching {CoreRuntime.currentTime()}.getOrNull()
        value.put("can_open",checkoutUrl!=null&&now!=null&&now<value.optLong("link_expires_at"))
        if(status!=null) status.put("stale",status.optBoolean("stale")||now==null||now<status.getLong("observed_at")||now-status.getLong("observed_at")>=300)
        return value
    }
    fun checkoutOpen(): JSONObject=synchronized(jobs) {
        check(current==null&&summary.optBoolean("authenticated")) {"SESSION_BUSY"}
        check(CoreRuntime.currentTime()<checkoutSummary.optLong("link_expires_at")) {"CHECKOUT_LINK_UNAVAILABLE"}
        JSONObject().put("url",checkoutUrl?:error("CHECKOUT_LINK_UNAVAILABLE"))
    }
    private fun testCa(context: Context,kind: String): String {
        check(BuildConfig.DEBUG && kind in setOf("staging","backend"));val file=context.noBackupFilesDir.resolve("core/$kind-ca.pem")
        check(file.length() in 64..8192) {"FETCH_TRUST_UNAVAILABLE"};return file.readText(Charsets.US_ASCII)
    }
    fun installStagingCa(context: Context,value: String): String=installTestCa(context,value,"staging")
    fun installBackendCa(context: Context,value: String): String=installTestCa(context,value,"backend")
    private fun installTestCa(context: Context,value: String,kind: String): String=synchronized(jobs) {
        check(BuildConfig.DEBUG && current==null) {"SESSION_BUSY"}
        val raw=Base64.decode(value,Base64.NO_WRAP);check(raw.size in 64..8192)
        val input=raw.inputStream();val certificate=java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(input) as java.security.cert.X509Certificate
        check(input.readBytes().all {it.toInt() in listOf(9,10,13,32)});certificate.checkValidity();check(certificate.basicConstraints>=0)
        check(kind in setOf("staging","backend"))
        val file=context.noBackupFilesDir.resolve("core/$kind-ca.pem");file.parentFile!!.mkdirs()
        val atomic=android.util.AtomicFile(file);val output=atomic.startWrite()
        try {output.write(raw);atomic.finishWrite(output)} catch(failure: Exception) {atomic.failWrite(output);throw failure} finally {raw.fill(0)}
        "OK"
    }
    fun cancel(id: String): String=synchronized(jobs) {
        val j=jobs[id] ?: error("SESSION_JOB_MISSING")
        j.subscriptionLink = null
        j.supportTickets = null
        if(j.state=="COMMITTING") return@synchronized "SESSION_COMMIT_IN_PROGRESS"
        if(j.state!="RUNNING") return@synchronized "SESSION_ALREADY_FINISHED"
        j.state="CANCELLED";j.code="SESSION_CANCELLED";wire?.cancel();CoreMetadata.cancel();"ACCEPTED"
    }
    fun cancelAll()=synchronized(jobs) { val id=jobs.entries.firstOrNull { it.value===current }?.key;if(id!=null) cancel(id);Unit }
    fun commitMetadata(block: () -> JSONObject): JSONObject = synchronized(jobs) {
        check(jobForCommit()!=null) { "SESSION_CANCELLED" }
        current!!.state="COMMITTING"
        try { block() } finally {
            if (current?.operation !in setOf("metadata_refresh", "session_account_close") && current?.state=="COMMITTING")
                current!!.state="RUNNING"
        }
    }.getJSONObject("response")
    fun commitPublicMetadata(stopped: () -> Boolean,block: () -> JSONObject): JSONObject = synchronized(jobs) {
        // Anonymous reachability must not impersonate or overwrite an auth job.
        check(current==null) {"SESSION_BUSY"}
        check(!stopped()) {"FETCH_CANCELLED"}
        block()
    }.getJSONObject("response")
    fun trustMutation(block: ()->JSONObject): JSONObject=synchronized(jobs) {
        val result=block()
        if(result.getString("code")=="OK") cancelAll()
        result
    }
    fun clearProfile(block: ()->JSONObject): JSONObject=synchronized(jobs) {
        check(current?.state!="COMMITTING") { "SESSION_COMMIT_IN_PROGRESS" }
        cancelAll();block()
    }
}
