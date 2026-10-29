# Development shell: Rust toolchain, cross tooling, the Windows VM harness and the
# Android SDK. Everything the commands in AGENTS.md need.
{
  pkgs,
  toolchain,
  android,
}:
pkgs.mkShell {
  packages = with pkgs; [
    toolchain.rustToolchain
    rust-analyzer
    cargo-ndk
    cargo-nextest
    cargo-deny # licence and source policy (deny.toml)
    go-task # `task --list`: the operations in Taskfile.yml
    actionlint # .github/workflows, also run by the `workflows` flake check
    zizmor
    rust-cbindgen
    pkg-config
    iproute2
    # Local SOCKS5 proxy for manual testing inside the VM only. Never run the
    # tunnel on the host: it captures all of its traffic.
    microsocks
    # Shadowsocks server for the Capacitor sample's backend run (emulator only).
    shadowsocks-rust
    # Windows test VM (scripts/windows/vm.sh).
    qemu_kvm
    swtpm
    xorriso
    socat
    openssh
    # mingw binutils (dlltool, ld) for Windows cross-links; the cc wrapper itself
    # stays off PATH so cgo keeps the native compiler.
    pkgsCross.mingwW64.stdenv.cc.bintools.bintools
    # Android SDK, NDK, emulator (nix/android.nix), plus JDK and Gradle for the
    # sample app. Gradle fetches its dependencies from the network.
    android.androidSdk
    jdk21 # Capacitor 8 compiles with Java 21; the Kotlin binding targets 17
    gradle
    ninja # the SDK's bundled ninja does not run from the nix store
    # bindings/js, bindings/capacitor (python3 serves the Capacitor sample's probe)
    nodejs
    python3
    # examples/desktop/app: the npm package only declares electron, the binary
    # runs from here (NixOS cannot run the downloaded one).
    electron
  ];

  # examples/desktop/app: no electron binary download on npm install; the npm
  # package runs nixpkgs' binary instead, so `npm start` works.
  ELECTRON_SKIP_BINARY_DOWNLOAD = "1";
  ELECTRON_OVERRIDE_DIST_PATH = "${pkgs.electron}/libexec/electron";

  ANDROID_HOME = android.androidSdkRoot;
  ANDROID_SDK_ROOT = android.androidSdkRoot;
  ANDROID_NDK_HOME = "${android.androidSdkRoot}/ndk-bundle";
  ANDROID_NDK_ROOT = "${android.androidSdkRoot}/ndk-bundle";
  JAVA_HOME = "${pkgs.jdk21}";
  NETTUN_NINJA = "${pkgs.ninja}/bin/ninja";

  # Windows cross-linker by full path: putting the mingw cc wrapper on PATH would
  # shadow the native cc that cgo needs.
  CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = "${pkgs.pkgsCross.mingwW64.stdenv.cc}/bin/x86_64-w64-mingw32-gcc";
  # The Rust windows-gnu target links libpthread.a, which nixpkgs' mcfgthread-based
  # mingw gcc does not ship; point it at winpthreads.
  CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS = "-L native=${pkgs.pkgsCross.mingwW64.windows.pthreads}/lib";
  # C programs linked with that gcc (tests/c for the Windows VM test) need its
  # mcfgthread runtime; link it and libgcc statically so the exe only needs system
  # DLLs and nettun.dll.
  NETTUN_MINGW_LDFLAGS = "-static -L${pkgs.pkgsCross.mingwW64.windows.mcfgthreads}/lib";

  OVMF_FD = "${pkgs.OVMF.fd}/FV";

  RUST_SRC_PATH = "${toolchain.rustToolchain}/lib/rustlib/src/rust/library";
  RUST_BACKTRACE = "1";
}
