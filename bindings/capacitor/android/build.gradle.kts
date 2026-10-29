// Versions come from settings.gradle.kts when built standalone, and from the host
// app's root build when included by Capacitor (which forbids versions here).
plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

group = "org.nettun"
version = "0.1.0"

// The protocol registry of examples/desktop/backend, bound with gomobile by
// examples/desktop/backend/build-android.sh. Optional: without it the `backend`
// transport type reports that it is not built (src/nobackend). A library cannot
// bundle a local AAR, so this one is compiled against it only; the app adds
// `implementation(files("<path>/nettun-tunnel.aar"))` itself (the sample's
// run-emulator.sh does).
val backendAar = file("libs/nettun-tunnel.aar")

android {
    namespace = "org.nettun.capacitor"
    // Capacitor 8 compiles against 36; versions must exist in the (read-only) nix SDK.
    compileSdk = 36
    buildToolsVersion = "36.0.0"

    defaultConfig {
        minSdk = 26
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    sourceSets.getByName("main").kotlin.srcDir(if (backendAar.exists()) "src/backend/kotlin" else "src/nobackend/kotlin")
}

dependencies {
    implementation("org.nettun:nettun")
    if (backendAar.exists()) {
        compileOnly(files(backendAar))
    }
    implementation("com.capacitorjs:core:8.5.3")
    implementation("androidx.core:core-ktx:1.17.0")
    // @ActivityCallback hands back an androidx ActivityResult; Capacitor has it as `implementation`.
    implementation("androidx.activity:activity:1.11.0")
}
