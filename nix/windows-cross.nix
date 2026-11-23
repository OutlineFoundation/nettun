# What a Windows cross-link needs on top of the Rust toolchain: the mingw binutils
# and the linker settings. Shared by the development shell and by the small
# `windows` shell CI uses, which must not pull in the Android SDK.
{ pkgs }:
{
  packages = [
    # mingw binutils (dlltool, ld) for Windows cross-links; the cc wrapper itself
    # stays off PATH so cgo keeps the native compiler.
    pkgs.pkgsCross.mingwW64.stdenv.cc.bintools.bintools
  ];

  env = {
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
  };
}
