# Android builds, without the emulator: libnettun.so for the Android ABIs, the Kotlin
# binding as an AAR, the Kotlin sample APK and the Capacitor plugin module. Gradle
# dependencies come from nixpkgs' MITM cache; each Gradle project keeps its lockfile in
# `deps.json` next to its build file, refreshed with the update script, for example
#
#   $(nix build .#kotlinAar.mitmCache.updateScript --print-out-paths --no-link)
#
# after any change to the Gradle files or the plugin versions.
{
  pkgs,
  root,
  rustPlatform,
  android,
}:
let
  lib = pkgs.lib;
  # The SDK without the emulator and its system image: nothing here runs one.
  sdk = android.buildSdkRoot;

  rustSrc = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      (root + "/Cargo.toml")
      (root + "/Cargo.lock")
      (root + "/crates")
    ];
  };

  # The C ABI library cross-built for the ABIs the Kotlin binding ships, laid out as
  # Gradle's jniLibs expects: <abi>/libnettun.so.
  androidLib = rustPlatform.buildRustPackage {
    pname = "nettun-android";
    version = "0.1.0";
    src = rustSrc;
    cargoLock.lockFile = root + "/Cargo.lock";
    nativeBuildInputs = [ pkgs.cargo-ndk ];
    env.ANDROID_NDK_HOME = "${sdk}/ndk-bundle";
    buildPhase = ''
      runHook preBuild
      cargo ndk -t arm64-v8a -t x86_64 -o $out/jniLibs build -p nettun-ffi --release --offline
      runHook postBuild
    '';
    installPhase = "true";
    doCheck = false;
    meta.description = "nettun C ABI library for Android (arm64-v8a, x86_64)";
  };

  # The Gradle pieces every Android project here shares: the read-only SDK, the
  # NDK's cmake with a ninja that runs from the nix store, and the SDK's aapt2 in
  # place of the one AGP would download.
  gradleCommon = buildTools: {
    nativeBuildInputs = [ pkgs.gradle ];
    env = {
      ANDROID_HOME = sdk;
      ANDROID_SDK_ROOT = sdk;
      ANDROID_NDK_HOME = "${sdk}/ndk-bundle";
      NETTUN_NINJA = "${pkgs.ninja}/bin/ninja";
    };
    gradleFlags = [ "-Pandroid.aapt2FromMavenOverride=${sdk}/build-tools/${buildTools}/aapt2" ];
    # nixpkgs' default update task resolves every configuration, and AGP's test
    # configurations fail variant matching; fetching what the build task needs is
    # exactly what the build will ask for.
    gradleUpdateTask = "assemble";
    # The composite builds write next to the Kotlin binding, outside sourceRoot,
    # which unpackPhase leaves read-only.
    postUnpack = "chmod -R u+w source";
    # AGP and the NDK write under $HOME; the build user has none.
    preConfigure = ''
      export HOME=$(mktemp -d)
    '';
    meta.sourceProvenance = with lib.sourceTypes; [
      fromSource
      binaryBytecode # Gradle dependencies from the MITM cache
    ];
  };

  # Sources of the Kotlin binding, with the C header its JNI shim includes.
  kotlinFiles = lib.fileset.unions [
    (root + "/bindings/kotlin/build.gradle.kts")
    (root + "/bindings/kotlin/settings.gradle.kts")
    (root + "/bindings/kotlin/gradle.properties")
    (root + "/bindings/kotlin/nettun/build.gradle.kts")
    (root + "/bindings/kotlin/nettun/src")
    (root + "/crates/nettun-ffi/include")
    # The unit tests check TunnelConfig against the shared fixture.
    (root + "/crates/nettun-ffi/fixtures")
  ];

  # Put libnettun.so where the binding's CMake and packaging look for it. `dir` is
  # the binding's directory relative to the build's working directory.
  placeJniLibs = dir: ''
    mkdir -p ${dir}/nettun/src/main/jniLibs
    cp -r ${androidLib}/jniLibs/. ${dir}/nettun/src/main/jniLibs/
    chmod -R u+w ${dir}/nettun/src/main/jniLibs
  '';

  kotlinAar = pkgs.stdenv.mkDerivation (
    finalAttrs:
    gradleCommon "35.0.0"
    // {
      pname = "nettun-kotlin";
      version = "0.1.0";
      src = lib.fileset.toSource {
        inherit root;
        fileset = kotlinFiles;
      };
      sourceRoot = "${finalAttrs.src.name}/bindings/kotlin";
      mitmCache = pkgs.gradle.fetchDeps {
        pkg = finalAttrs.finalPackage;
        data = root + "/bindings/kotlin/deps.json";
      };
      preBuild = placeJniLibs ".";
      gradleBuildTask = ":nettun:assembleRelease :nettun:testReleaseUnitTest";
      gradleUpdateTask = ":nettun:assembleRelease :nettun:testReleaseUnitTest";
      installPhase = ''
        runHook preInstall
        install -Dm644 nettun/build/outputs/aar/*-release.aar $out/nettun-release.aar
        runHook postInstall
      '';
      meta.description = "nettun Kotlin binding as an Android library";
    }
  );

  androidSample = pkgs.stdenv.mkDerivation (
    finalAttrs:
    gradleCommon "35.0.0"
    // {
      pname = "nettun-android-sample";
      version = "0.1.0";
      src = lib.fileset.toSource {
        inherit root;
        fileset = lib.fileset.unions [
          kotlinFiles
          (root + "/examples/android/build.gradle.kts")
          (root + "/examples/android/settings.gradle.kts")
          (root + "/examples/android/gradle.properties")
          (root + "/examples/android/app/build.gradle.kts")
          (root + "/examples/android/app/src")
        ];
      };
      sourceRoot = "${finalAttrs.src.name}/examples/android";
      mitmCache = pkgs.gradle.fetchDeps {
        pkg = finalAttrs.finalPackage;
        data = root + "/examples/android/deps.json";
      };
      preBuild = placeJniLibs "../../bindings/kotlin";
      gradleBuildTask = ":app:assembleDebug";
      # Lock what that task fetches and no more: a release build also runs lint,
      # which downloads Google's Play SDK index, a file replaced in place whose
      # hash no lockfile can hold for long.
      gradleUpdateTask = ":app:assembleDebug";
      installPhase = ''
        runHook preInstall
        install -Dm644 app/build/outputs/apk/debug/app-debug.apk $out/nettun-sample-debug.apk
        runHook postInstall
      '';
      meta.description = "nettun Android sample app on the Kotlin binding";
    }
  );

  capacitorPlugin = pkgs.stdenv.mkDerivation (
    finalAttrs:
    gradleCommon "36.0.0"
    // {
      pname = "nettun-capacitor-android";
      version = "0.1.0";
      src = lib.fileset.toSource {
        inherit root;
        fileset = lib.fileset.unions [
          kotlinFiles
          (root + "/bindings/capacitor/android/build.gradle.kts")
          (root + "/bindings/capacitor/android/settings.gradle.kts")
          (root + "/bindings/capacitor/android/gradle.properties")
          (root + "/bindings/capacitor/android/src")
        ];
      };
      sourceRoot = "${finalAttrs.src.name}/bindings/capacitor/android";
      mitmCache = pkgs.gradle.fetchDeps {
        pkg = finalAttrs.finalPackage;
        data = root + "/bindings/capacitor/android/deps.json";
      };
      preBuild = placeJniLibs "../../kotlin";
      gradleBuildTask = "assembleRelease";
      installPhase = ''
        runHook preInstall
        install -Dm644 build/outputs/aar/*-release.aar $out/nettun-capacitor-release.aar
        runHook postInstall
      '';
      meta.description = "nettun Capacitor plugin, Android module";
    }
  );
in
{
  inherit
    androidLib
    kotlinAar
    androidSample
    capacitorPlugin
    ;
}
