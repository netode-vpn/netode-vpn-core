plugins { id("com.android.library") }
android {
    namespace = "xyz.netode.core"
    compileSdk = 36
    defaultConfig { minSdk = 26; manifestPlaceholders["supportsAlwaysOn"] = "false" }
    buildTypes { getByName("debug") { manifestPlaceholders["supportsAlwaysOn"] = "true" } }
    buildFeatures { aidl = true; buildConfig = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
dependencies {
    implementation(files("libs/netcore.aar"))
    implementation("androidx.datastore:datastore-core:1.2.1")
}
