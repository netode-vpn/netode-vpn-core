package xyz.netode.core

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import org.json.JSONObject
import java.math.BigInteger
import java.net.URI
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/** Only :vpn owns the signing key. No private-key export or arbitrary-sign IPC. */
internal class DeviceIdentity(context: Context, private val alias: String, create: Boolean,
    private val now: () -> Long) {
    private val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    init {
        if (!keys.containsAlias(alias)) {
            check(create) { "SESSION_DEVICE_KEY_UNAVAILABLE" }
            fun generate(strongBox: Boolean) {
                val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256).setUserAuthenticationRequired(false)
                if (Build.VERSION.SDK_INT >= 28 && strongBox) spec.setIsStrongBoxBacked(true)
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
                    initialize(spec.build()); generateKeyPair()
                }
            }
            if (Build.VERSION.SDK_INT >= 28 && context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
                StrongBoxSupport.generate { generate(it) }
            } else generate(false)
        }
    }
    private val public = keys.getCertificate(alias).publicKey as ECPublicKey
    private val private = keys.getKey(alias, null)
    init { check(public.params.order.bitLength() == 256 && private.encoded == null) { "SESSION_KEY_INVALID" } }
    private fun coordinate(value: BigInteger): String {
        val bytes = value.toByteArray(); val raw = if (bytes.size == 33 && bytes[0] == 0.toByte()) bytes.copyOfRange(1,33) else bytes
        check(raw.size <= 32); return encode(ByteArray(32-raw.size)+raw)
    }
    private val x = coordinate(public.w.affineX)
    private val y = coordinate(public.w.affineY)
    val thumb: String = encode(MessageDigest.getInstance("SHA-256").digest(
        """{"crv":"P-256","kty":"EC","x":"$x","y":"$y"}""".toByteArray()))
    val security: String get() {
        val info = KeyFactory.getInstance("EC", "AndroidKeyStore").getKeySpec(private, KeyInfo::class.java)
        return if (Build.VERSION.SDK_INT >= 31) when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
            else -> "SOFTWARE"
        } else if (info.isInsideSecureHardware) "HARDWARE" else "SOFTWARE"
    }
    fun proof(method: String, target: String, access: String, nonce: String): String {
        check(isDeviceProofTarget(method, URI(target))) { "SESSION_PROOF_TARGET_REJECTED" }
        check(nonce.length <= 512 && access.length <= 4096)
        val jwk = JSONObject().put("kty","EC").put("crv","P-256").put("x",x).put("y",y)
        val header = JSONObject().put("typ","dpop+jwt").put("alg","ES256").put("jwk",jwk)
        val random = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val claims = JSONObject().put("jti",encode(random)).put("htm",method).put("htu",target).put("iat",now())
        if (nonce.isNotEmpty()) claims.put("nonce",nonce)
        if (access.isNotEmpty()) claims.put("ath",encode(MessageDigest.getInstance("SHA-256").digest(access.toByteArray(Charsets.US_ASCII))))
        val message = encode(header.toString().toByteArray())+"."+encode(claims.toString().toByteArray())
        val signature = Signature.getInstance("SHA256withECDSA").apply { initSign(private as java.security.PrivateKey); update(message.toByteArray(Charsets.US_ASCII)) }.sign()
        return message+"."+encode(jose(signature))
    }
    companion object {
        fun encode(raw: ByteArray): String = Base64.encodeToString(raw,Base64.NO_WRAP or Base64.NO_PADDING or Base64.URL_SAFE)
        fun jose(der: ByteArray): ByteArray {
            var index = 0
            fun byte(): Int { check(index < der.size); return der[index++].toInt() and 255 }
            check(byte()==0x30 && byte()==der.size-2)
            fun integer(): ByteArray {
                check(byte()==2); val count=byte(); check(count in 1..33 && index+count<=der.size)
                val part=der.copyOfRange(index,index+count); index+=count
                check(part[0].toInt() and 128 == 0)
                val value=if (part.size>1 && part[0]==0.toByte()) { check(part[1].toInt() and 128 != 0);part.copyOfRange(1,part.size) } else part
                check(value.size<=32 && value.any { it!=0.toByte() });return ByteArray(32-value.size)+value
            }
            val result=integer()+integer();check(index==der.size);der.fill(0);return result
        }
    }
    /** Keep the API-28 exception type out of the constructor on Android 26/27. */
    @android.annotation.TargetApi(28)
    private object StrongBoxSupport {
        fun generate(action: (Boolean)->Unit) {
            try { action(true) } catch (_: StrongBoxUnavailableException) { action(false) }
        }
    }
}

private val SUBSCRIPTION_RESET_LINK_PATH =
    Regex("^/api/m/v1/account/subscriptions/[1-9][0-9]{0,9}/reset-link$")

internal fun isDeviceProofTarget(method: String, uri: URI): Boolean {
    if (uri.scheme != "https" || uri.host == null || uri.userInfo != null ||
        uri.query != null || uri.fragment != null || uri.port != -1) return false
    val exactPath = uri.rawPath == uri.path
    return when (uri.path) {
        "/api/m/v1/auth/register", "/api/m/v1/auth/email-resend",
        "/api/m/v1/auth/tg/start", "/api/m/v1/auth/tg/poll",
        "/api/m/v1/account/link/telegram/start", "/api/m/v1/account/link/telegram/poll",
        "/api/m/v1/account/link/telegram/code", "/api/m/v1/account/link/telegram/code/status",
        "/api/m/v1/account/link/google",
        "/api/m/v1/account/email-password",
        "/api/m/v1/account/password",
        "/api/m/v1/account/close",
        "/api/m/v1/account/close/telegram/start", "/api/m/v1/account/close/telegram/poll",
        "/api/m/v1/account/devices/revoke",
        "/api/m/v1/auth/pair/claim", "/api/m/v1/auth/pair/poll",
        "/api/m/v1/guest/session", "/api/m/v1/guest/upgrade",
        "/api/m/v1/billing/balance/pay",
        "/api/m/v1/billing/balance/topup-link",
        "/api/m/v1/billing/upgrade",
        "/api/m/v1/support/consultant/chat" ->
            method == "POST" && exactPath
        "/api/m/v1/account", "/api/m/v1/account/devices", "/api/m/v1/subscription/link",
        "/api/m/v1/account/transactions", "/api/m/v1/account/referral",
        "/api/m/v1/account/referrals" ->
            method == "GET" && exactPath
        "/api/m/v1/account/settings" ->
            method == "PATCH" && exactPath
        "/api/m/v1/billing/trial" -> method in setOf("GET", "POST") && exactPath
        "/api/m/v1/support/tickets" -> method in setOf("GET", "POST") && exactPath
        "/api/m/v1/billing/checkout-link", "/api/m/v1/billing/checkout-status",
        "/api/m/v1/billing/checkout-resume", "/api/m/v1/billing/quote",
        "/api/m/v1/auth/select" -> method == "POST"
        "/api/m/v1/billing/plans", "/api/m/v1/subscription",
        "/api/m/v1/subscriptions" -> method == "GET"
        "/api/m/v1/auth/session", "/api/m/v1/auth/refresh", "/api/m/v1/auth/logout",
        "/api/m/v1/profile" -> method == "GET" || method == "POST"
        else -> method == "POST" && exactPath && SUBSCRIPTION_RESET_LINK_PATH.matches(uri.path)
    }
}
