import java.security.MessageDigest
import java.util.Properties

plugins { id("com.android.library") }

val releaseTrustDir = providers.gradleProperty("netodeReleaseTrustDir").orNull?.let { file(it) }
val releaseRootSha256 = providers.gradleProperty("netodeReleaseRootSha256").orNull
val recoveryRelease = providers.gradleProperty("netodeRecoveryRelease").map {
    require(it in setOf("true", "false")) { "netodeRecoveryRelease must be true or false" }
    it == "true"
}.getOrElse(false)

require((releaseTrustDir == null) == (releaseRootSha256 == null)) {
    "Set both netodeReleaseTrustDir and netodeReleaseRootSha256 for a trusted release build"
}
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

val singboxAar = file("libs/netcore.aar")
val xrayAar = file("libs/netcore-xray.aar")

android {
    namespace = "xyz.netode.core"
    compileSdk = 36
    flavorDimensions += "engine"
    defaultConfig {
        minSdk = 26
        manifestPlaceholders["supportsAlwaysOn"] = "true"
        manifestPlaceholders["vpnQuickTileEnabled"] = "true"
        buildConfigField("String", "RELEASE_ROOT_SHA256", "\"\"")
        buildConfigField("boolean", "RECOVERY_RELEASE", "false")
        buildConfigField("boolean", "RELEASE_MOBILE_ENABLED", "false")
    }
    productFlavors {
        create("singbox") {
            dimension = "engine"
            isDefault = true
            buildConfigField("String", "ENGINE_NAME", "\"singbox\"")
        }
        create("xray") {
            dimension = "engine"
            buildConfigField("String", "ENGINE_NAME", "\"xray\"")
        }
    }
    buildTypes {
        getByName("debug") {
            manifestPlaceholders["supportsAlwaysOn"] = "true"
            manifestPlaceholders["vpnQuickTileEnabled"] = "true"
        }
        getByName("release") {
            manifestPlaceholders["supportsAlwaysOn"] = "true"
            manifestPlaceholders["vpnQuickTileEnabled"] = "true"
            buildConfigField("String", "RELEASE_ROOT_SHA256", "\"${releaseRootSha256.orEmpty()}\"")
            buildConfigField("boolean", "RECOVERY_RELEASE", recoveryRelease.toString())
            buildConfigField("boolean", "RELEASE_MOBILE_ENABLED", (releaseTrustDir != null).toString())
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
    add("singboxImplementation", files(singboxAar))
    add("xrayImplementation", files(xrayAar))
    implementation("androidx.datastore:datastore-core:1.2.1")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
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
        check(
            aar.isFile && values.getProperty("format") == "1" &&
                values.getProperty("aar.sha256") == hash(aar.readBytes()),
        ) {
            "Native AAR changed or is unverified; run scripts/build-native.ps1"
        }
        val recordedXraySha = values.getProperty("xray.aar.sha256")
        val xrayFile = nativeRoot.resolve("android/libs/netcore-xray.aar")
        if (!recordedXraySha.isNullOrEmpty() || xrayFile.isFile) {
            check(xrayFile.isFile && recordedXraySha == hash(xrayFile.readBytes())) {
                "Xray native AAR changed or is unverified; run scripts/build-native.ps1"
            }
        }
        val excluded = setOf(".git", "build", ".gradle", "__pycache__")
        val paths = mutableListOf(nativeRoot.resolve("go.mod"), nativeRoot.resolve("go.sum"))
        for (directory in listOf("api", "bind", "common", "cmd", "engine", "tun", "upstream", "patches")) {
            val dir = nativeRoot.resolve(directory)
            if (!dir.exists()) continue
            paths += dir.walkTopDown().onEnter { it.name !in excluded }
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

// Preserve `:vpn-core-android:testDebugUnitTest` lifecycle alias across engine flavors.
afterEvaluate {
    if (tasks.findByName("testDebugUnitTest") == null) {
        tasks.register("testDebugUnitTest") {
            group = "verification"
            description = "Runs debug unit tests for all engine flavors (singbox and xray)."
            dependsOn("testSingboxDebugUnitTest", "testXrayDebugUnitTest")
        }
    }
}
