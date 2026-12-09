import java.security.MessageDigest
import java.util.Properties

plugins { id("com.android.library") }

val releaseTrustDir = providers.gradleProperty("netodeReleaseTrustDir").orNull?.let { file(it) }
val releaseRootSha256 = providers.gradleProperty("netodeReleaseRootSha256").orNull
val recoveryRelease = providers.gradleProperty("netodeRecoveryRelease").map {
    require(it in setOf("true", "false")) { "netodeRecoveryRelease must be true or false" }
    it == "true"
}.getOrElse(false)
val recoveryVpnQa = providers.gradleProperty("netodeRecoveryVpnQa").map {
    require(it in setOf("true", "false")) { "netodeRecoveryVpnQa must be true or false" }
    it == "true"
}.getOrElse(false)
val directReleaseCandidate = providers.gradleProperty("netodeDirectReleaseCandidate").map {
    require(it in setOf("true", "false")) { "netodeDirectReleaseCandidate must be true or false" }
    it == "true"
}.getOrElse(false)
val androidIntegrationPilot = providers.gradleProperty("netodeAndroidIntegrationPilot").map {
    require(it in setOf("true", "false")) { "netodeAndroidIntegrationPilot must be true or false" }
    it == "true"
}.getOrElse(false)
require(!androidIntegrationPilot || directReleaseCandidate) { "Android integration pilot requires a direct candidate" }
require((releaseTrustDir == null) == (releaseRootSha256 == null)) {
    "Set both netodeReleaseTrustDir and netodeReleaseRootSha256 for a trusted release build"
}
require(!(recoveryRelease || directReleaseCandidate) || releaseTrustDir != null) {
    "The recovery and direct VPN builds require trusted release assets"
}
require(!recoveryVpnQa || recoveryRelease) { "VPN QA requires the recovery release feed" }
if (releaseTrustDir != null) {
    require(releaseRootSha256!!.matches(Regex("[a-f0-9]{64}"))) { "Expected a lowercase SHA-256 for the approved root" }
    val files = releaseTrustDir.walkTopDown().filter { it.isFile }.map { it.relativeTo(releaseTrustDir).invariantSeparatorsPath }.toSet()
    require(files == setOf("netode/root.json", "netode/metadata-seed.json")) {
        "The release trust assets directory must contain only netode/root.json and netode/metadata-seed.json"
    }
    val sha = MessageDigest.getInstance("SHA-256")
        .digest(releaseTrustDir.resolve("netode/root.json").readBytes()).joinToString("") { "%02x".format(it) }
    require(sha == releaseRootSha256) { "Release root differs from its approved SHA-256" }
}

android {
    namespace = "xyz.netode.core"
    compileSdk = 36
    defaultConfig {
        minSdk = 26
        manifestPlaceholders["supportsAlwaysOn"] = "false"
        manifestPlaceholders["vpnQuickTileEnabled"] = "false"
        buildConfigField("String", "RELEASE_ROOT_SHA256", "\"\"")
        buildConfigField("boolean", "RECOVERY_RELEASE", "false")
        buildConfigField("boolean", "RELEASE_MOBILE_ENABLED", "false")
    }
    buildTypes {
        getByName("debug") { manifestPlaceholders["supportsAlwaysOn"] = "true" }
        getByName("release") {
            manifestPlaceholders["supportsAlwaysOn"] = androidIntegrationPilot.toString()
            manifestPlaceholders["vpnQuickTileEnabled"] = androidIntegrationPilot.toString()
            buildConfigField("String", "RELEASE_ROOT_SHA256", "\"${releaseRootSha256.orEmpty()}\"")
            buildConfigField("boolean", "RECOVERY_RELEASE", (recoveryRelease || directReleaseCandidate).toString())
            buildConfigField("boolean", "RELEASE_MOBILE_ENABLED", (recoveryVpnQa || directReleaseCandidate).toString())
        }
    }
    releaseTrustDir?.let { sourceSets.getByName("release").assets.directories.add(it.path) }
    buildFeatures { aidl = true; buildConfig = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
dependencies {
    implementation(files("libs/netcore.aar"))
    implementation("androidx.datastore:datastore-core:1.2.1")
    testImplementation("junit:junit:4.13.2")
}

// Gradle can also be invoked directly or with -SkipNative. Reject an old AAR
// instead of silently packaging a dependency without the reviewed close fixes.
val verifyNativeAar by tasks.registering {
    doLast {
        val nativeRoot = projectDir.parentFile
        fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256")
            .digest(bytes).joinToString("") { "%02x".format(it) }
        val receipt = nativeRoot.resolve("android/libs/netcore-build.properties")
        check(receipt.isFile) { "Native build receipt missing; run scripts/build-native.ps1" }
        val values = Properties().apply { receipt.inputStream().use { load(it) } }
        val aar = nativeRoot.resolve("android/libs/netcore.aar")
        check(aar.isFile && values.getProperty("format") == "1" &&
            values.getProperty("aar.sha256") == hash(aar.readBytes())) {
            "Native AAR changed or is unverified; run scripts/build-native.ps1"
        }
        val excluded = setOf(".git", "build", ".gradle", "__pycache__")
        val paths = mutableListOf(nativeRoot.resolve("go.mod"), nativeRoot.resolve("go.sum"))
        for (directory in listOf("api", "bind", "common", "cmd", "upstream", "patches")) {
            paths += nativeRoot.resolve(directory).walkTopDown().onEnter { it.name !in excluded }
                .filter { it.isFile && it.name !in excluded }.toList()
        }
        val entries = paths.map { it.relativeTo(nativeRoot).invariantSeparatorsPath to hash(it.readBytes()) }
            .sortedBy { it.first }
        val inputText = entries.joinToString("") { (name, digest) -> "$digest  $name\n" }
        check(values.getProperty("inputs.sha256") == hash(inputText.toByteArray(Charsets.UTF_8))) {
            "Native sources changed since AAR build; run scripts/build-native.ps1"
        }
    }
}
tasks.named("preBuild") { dependsOn(verifyNativeAar) }
