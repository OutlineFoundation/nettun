plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "org.nettun.sample"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    // Versions present in the nix-provided SDK (it is read-only, so AGP cannot install others).
    ndkVersion = "29.0.14206865"

    defaultConfig {
        applicationId = "org.nettun.sample"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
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
    implementation("androidx.core:core-ktx:1.15.0")
}
