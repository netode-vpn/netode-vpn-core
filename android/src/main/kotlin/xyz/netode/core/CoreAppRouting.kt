package xyz.netode.core

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject

/** Device-local policy. Only :vpn owns this encrypted store; no profile/API sees app inventory. */
internal object CoreAppRouting {
    internal data class Policy(val revision: Long, val mode: String, val packages: List<String>, val notice: Boolean)
    internal data class Snapshot(val policy: Policy, val installed: Map<String, Int>)
    private val lock=Any()
    private var store: CoreSecureStore?=null
    // Curated Russian banks, government portals, payment apps, and major local services.
    // Exact package IDs only — never match display names or broad prefixes.
    internal val ruPreset = setOf(
        // Major Russian banks & fintech
        "ru.sberbankmobile",
        "com.sberbank.sbol",
        "ru.sberbank.sberbankid",
        "ru.sberbank.spasibo",
        "com.idamob.tinkoff.android",
        "ru.tinkoff.investing",
        "ru.tinkoff.mb.business",
        "ru.vtb24.mobilebanking.android",
        "ru.alfabank.mobile.android",
        "ru.alfabank.oavdo.amc",
        "ru.gazprombank.android.mobilebank.app",
        "ru.raiffeisennews",
        "ru.sovcomcard.halva.v1",
        "ru.halva.halvacard",
        "ru.pochtabank.dbo",
        "ru.rshb.dbo",
        "logo.com.mbanking",
        "ru.rosbank.android",
        "ru.mts.bank",
        "ru.mtsbank.wallet",
        "ru.ozon.fintech.finance",
        "com.yandex.bank",
        "ru.yoo.money",
        "ru.nspk.mirpay",
        "ru.nspk.sbpay",
        "ru.otpbank.mobile",
        "com.openbank",
        "ru.mkb.mobile",
        "ru.uralsib.mb.android",
        "com.akbars.mobile",
        "ru.bspb",
        "ru.unicredit.android",
        "ru.homecredit.mycredit",
        "ru.tochka.bank",
        // Government & municipal services
        "ru.rostel",
        "ru.gosuslugi.auto",
        "ru.gosuslugi.goskey",
        "ru.gosuslugi.pos",
        "ru.nalog.lkfl",
        "ru.nalog.npd",
        "ru.mos.app",
        "ru.mos.em",
        "ru.russianpost.client",
        // Major RU domestic apps (marketplaces, maps, taxi, telecom)
        "ru.ozon.app.android",
        "com.wildberries.ru",
        "ru.yandex.taxi",
        "ru.yandex.yandexmaps",
        "ru.yandex.yandexnavi",
        "ru.beru.android",
        "ru.foodfox.client",
        "com.avito.android",
        "ru.dublgis.dgismobile",
        "ru.rzd.pass",
        "com.vkontakte.android",
        "ru.kinopoisk",
        "ru.rutube.app",
        "ru.cdek.mobile",
        "ru.megafon.mlk",
        "ru.mts.mymts",
        "ru.beeline.services",
        "ru.tele2.mytele2",
    )
    private val packagePattern=Regex("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)+")

    private fun store(context: Context): CoreSecureStore = store?:CoreSecureStore(context.applicationContext,
        context.noBackupFilesDir.resolve("core/app-routing.bin"),"netode-app-routing-v1","app-routing",tag={ByteArray(32)}).also {store=it}
    private fun encoded(p: Policy)=JSONObject().put("v",1).put("revision",p.revision).put("mode",p.mode)
        .put("packages",JSONArray(p.packages)).put("notice",p.notice).toString().toByteArray()
    private fun decode(raw: ByteArray): Policy {
        val o=JSONObject(String(raw,Charsets.UTF_8))
        check(o.length()==5&&o.getInt("v")==1) {"APP_ROUTING_STORAGE_UNAVAILABLE"}
        val packages=o.getJSONArray("packages").let {a ->List(a.length()) {a.getString(it)}}
        val p=Policy(o.getLong("revision"),o.getString("mode"),packages,o.getBoolean("notice"))
        check(p.revision in 0..9007199254740991L&&p.mode in setOf("strict","except","only")&&packages.size<=256&&
            packages.distinct().size==packages.size&&packages.all {it.length<=200&&packagePattern.matches(it)}&&
            (p.mode!="strict"||packages.isEmpty())&&(p.mode!="only"||packages.isNotEmpty())) {"APP_ROUTING_STORAGE_UNAVAILABLE"}
        return p
    }
    private fun uid(context: Context,name: String): Int? = try {
        context.packageManager.getApplicationInfo(name,0).takeIf {it.enabled}?.uid
    } catch (_: PackageManager.NameNotFoundException) {null}
    private fun defaultPolicy(context: Context): Policy {
        val info=context.packageManager.getPackageInfo(context.packageName,0)
        // An update must never quietly move an existing user's protected traffic to direct.
        val migrated=info.lastUpdateTime!=info.firstInstallTime || runCatching {CoreRuntime.profileStatus()}.isSuccess
        return if(migrated) Policy(0,"strict",emptyList(),true)
        else Policy(0,"except",ruPreset.filter {uid(context,it)?.let {id ->id>=10000&&id!=context.applicationInfo.uid}==true}.sorted(),true)
    }
    private fun read(context: Context): Policy {
        val storage=store(context)
        var raw=runBlocking {storage.read()}
        try {
            if(raw.isEmpty()) {
                val initial=defaultPolicy(context)
                raw.fill(0)
                raw=runBlocking {storage.update {prior ->if(prior.isEmpty()) encoded(initial) else prior.copyOf()}}
            }
            return decode(raw)
        } catch (_: Exception) {error("APP_ROUTING_STORAGE_UNAVAILABLE")}
        finally {raw.fill(0)}
    }
    private fun resolve(context: Context,p: Policy): Map<String,Int> = p.packages.mapNotNull {name ->
        uid(context,name)?.let {id ->
            check(id>=10000&&id!=context.applicationInfo.uid) {"APP_ROUTING_OWN_OR_SYSTEM_UID"}
            name to id
        }
    }.toMap()
    fun snapshot(context: Context): Snapshot=synchronized(lock) {val p=read(context);Snapshot(p,resolve(context,p))}
    fun <T> withStrictMode(context: Context, action: (Boolean) -> T): T =
        synchronized(lock) { action(read(context).mode == "strict") }
    fun apply(builder: VpnService.Builder,context: Context,snapshot: Snapshot) {
        // Resolve immediately before establish: an uninstalled final selection must never
        // become Android's empty allowlist (= every app). Netode's own UID stays included.
        val p=snapshot.policy
        when(p.mode) {
            "only" -> {
                builder.addAllowedApplication(context.packageName)
                for(name in p.packages) if(uid(context,name)?.let {it>=10000&&it!=context.applicationInfo.uid}==true)
                    try {builder.addAllowedApplication(name)} catch (_: PackageManager.NameNotFoundException) { }
            }
            "except" -> for(name in p.packages) {
                val current=uid(context,name)?:continue
                check(current>=10000&&current!=context.applicationInfo.uid) {"APP_ROUTING_OWN_OR_SYSTEM_UID"}
                try {builder.addDisallowedApplication(name)} catch (_: PackageManager.NameNotFoundException) { }
            }
            "strict" -> Unit
            else -> error("APP_ROUTING_STORAGE_UNAVAILABLE")
        }
    }
    fun summary(context: Context): JSONObject=synchronized(lock) {
        val p=read(context);val installed=resolve(context,p)
        val active=CoreStatus.activeService?.appRoutingSnapshot
        JSONObject().put("revision",p.revision).put("mode",p.mode).put("packages",JSONArray(p.packages))
            .put("notice",p.notice).put("installed_selected",installed.size)
            .put("missing_packages",JSONArray(p.packages.filter {it !in installed}))
            .put("active_revision",active?.policy?.revision?:JSONObject.NULL)
            .put("active_mode",active?.policy?.mode?:JSONObject.NULL)
            .put("active_packages",JSONArray(active?.installed?.keys?.sorted()?:emptyList<String>()))
            .put("pending",CoreStatus.phase=="CONNECTED"&&(active?.policy?.revision!=p.revision||active?.installed!=installed))
            .put("shared_uid_selected",installed.values.distinct().size<installed.size||installed.values.any {id ->
                (context.packageManager.getPackagesForUid(id)?.size?:0)>1})
    }
    fun acknowledge(context: Context): JSONObject=synchronized(lock) {
        val p=read(context)
        if(p.notice) runBlocking {store(context).update {encoded(p.copy(notice=false))}}.fill(0)
        summary(context)
    }
    fun set(context: Context,params: JSONObject): JSONObject=synchronized(lock) {
        val before=read(context)
        check(params.getLong("expected_revision")==before.revision) {"APP_ROUTING_CONFLICT"}
        check(CoreStatus.phase in setOf("STOPPED","FAILED","CONNECTED")) {"APP_ROUTING_BUSY"}
        check(!CoreServers.summary(context).getBoolean("busy")) {"APP_ROUTING_BUSY"}
        val names=params.getJSONArray("packages").let {a ->List(a.length()) {a.getString(it)}}.sorted()
        val next=Policy(before.revision+1,params.getString("mode"),names,false)
        // Validate the persisted shape as well as the canonical Go request boundary.
        decode(encoded(next))
        for(name in names) {
            val id=uid(context,name)
            check(id!=null||name in before.packages) {"APP_ROUTING_APP_UNAVAILABLE"}
            if(id!=null) check(id>=10000&&id!=context.applicationInfo.uid) {"APP_ROUTING_OWN_OR_SYSTEM_UID"}
        }
        val changed=before.mode!=next.mode||before.packages!=next.packages
        val connected=CoreStatus.phase=="CONNECTED"
        val service=CoreStatus.activeService
        val active=service?.appRoutingSnapshot
        val pending=connected&&(active?.policy?.revision!=before.revision||active?.installed!=resolve(context,next))
        val now=params.getBoolean("apply_now")&&connected&&(changed||pending)
        val direct=(changed||now)&&(next.mode=="only"||next.mode=="except"&&next.packages.isNotEmpty())
        check(!direct||params.getBoolean("confirm_direct")) {"APP_ROUTING_CONFIRM_DIRECT"}
        val protection=service?.protectionStatus()
        val partial=next.mode=="only"||next.mode=="except"&&next.packages.isNotEmpty()
        check(!partial||protection?.optBoolean("lockdown_enabled")!=true||params.getBoolean("confirm_lockdown")) {"APP_ROUTING_CONFIRM_LOCKDOWN"}
        check(!now||protection?.optBoolean("lockdown_enabled")==true) {"APP_ROUTING_REQUIRES_LOCKDOWN"}
        check(!now||service!=null&&(CoreStatus.savedProfileActive&&CoreStatus.endpointID!=null||CoreStatus.classicProfileActive&&CoreStatus.activeClassicTarget!=null)) {"APP_ROUTING_REQUIRES_STOP"}
        if(changed) {
            CoreServers.cancelAll()
            runBlocking {store(context).update {raw ->
                check(decode(raw).revision==before.revision) {"APP_ROUTING_CONFLICT"}
                encoded(next)
            }}.fill(0)
        } else if(before.notice) runBlocking {store(context).update {encoded(before.copy(notice=false))}}.fill(0)
        if(now) checkNotNull(service).reloadAppRouting(if(changed) next.revision else before.revision)
        summary(context)
    }
    private fun safeLabel(value: CharSequence): String = value.toString().codePoints().toArray().asSequence()
        .filter {Character.getType(it) !in setOf(Character.CONTROL.toInt(),Character.FORMAT.toInt(),Character.LINE_SEPARATOR.toInt(),Character.PARAGRAPH_SEPARATOR.toInt())}
        .take(80).map {String(Character.toChars(it))}.joinToString("").trim()
    fun apps(context: Context): JSONObject=synchronized(lock) {
        val p=read(context);val pm=context.packageManager
        val launchable=pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),0)
            .map {it.activityInfo.packageName}.toSet()
        val all=(p.packages+ruPreset+launchable).distinct()
        val rows=all.mapNotNull {name ->
            val info=try {pm.getApplicationInfo(name,0)} catch (_: PackageManager.NameNotFoundException) {null}
            if(info==null&&name !in p.packages) return@mapNotNull null
            if(info!=null&&(info.uid<10000||info.uid==context.applicationInfo.uid)) return@mapNotNull null
            JSONObject().put("package_name",name).put("label",info?.let {safeLabel(pm.getApplicationLabel(it))}.orEmpty().ifEmpty {name})
                .put("installed",info?.enabled==true).put("preset_ru",name in ruPreset)
                .put("shared_uid",info?.let {(pm.getPackagesForUid(it.uid)?.size?:0)>1}==true)
        }.sortedBy {if(it.getString("package_name") in p.packages) "0"+it.getString("label") else "1"+it.getString("label")}
        JSONObject().put("apps",JSONArray(rows.take(512))).put("truncated",rows.size>512)
    }
}
