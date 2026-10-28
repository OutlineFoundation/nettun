plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

group = "org.nettun"
version = "0.1.0"

android {
    namespace = "org.nettun"
    compileSdk = 35
    // Versions present in the nix-provided SDK (it is read-only, so AGP cannot install others).
    buildToolsVersion = "35.0.0"
    ndkVersion = "29.0.14206865"

    defaultConfig {
        minSdk = 26
        ndk {
            // libnettun.so is produced by cargo-ndk into src/main/jniLibs for these ABIs.
            abiFilters += listOf("x86_64", "arm64-v8a")
        }
        externalNativeBuild {
            cmake {
                arguments += "-DNETTUN_INCLUDE=${rootDir}/../../crates/nettun-ffi/include"
                // The nix SDK's ninja cannot run; the dev shell points at a working one.
                System.getenv("NETTUN_NINJA")?.let { arguments += "-DCMAKE_MAKE_PROGRAM=$it" }
            }
        }
    }
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "4.1.2"
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    packaging {
        jniLibs.useLegacyPackaging = false
    }
}

dependencies {
    // Part of the public API: Dialers transports are suspend functions.
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
    testImplementation("junit:junit:4.13.2")
    // The real org.json for unit tests; the Android stub in android.jar throws.
    testImplementation("org.json:json:20250107")
}
