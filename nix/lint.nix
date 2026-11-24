# Static checks, as a flake check so `nix flake check` and CI fail on them:
# rustfmt, clippy with warnings denied on the Linux, Android, Windows, macOS and
# iOS targets (type-checking only, no linker needed), the licence header on every
# Rust file, the generated C header being up to date, and the offline cargo-deny
# policies. The lint tables live in Cargo.toml and
# clippy.toml; this file only runs them.
{
  pkgs,
  root,
  rustPlatform,
}:
let
  lib = pkgs.lib;
  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      (root + "/Cargo.toml")
      (root + "/Cargo.lock")
      (root + "/clippy.toml")
      (root + "/cbindgen.toml")
      (root + "/deny.toml")
      (root + "/scripts/check-headers.sh")
      (root + "/crates")
    ];
  };
in
rustPlatform.buildRustPackage {
  pname = "nettun-lint";
  version = "0.1.0";
  inherit src;
  cargoLock.lockFile = root + "/Cargo.lock";
  nativeBuildInputs = [
    pkgs.cargo-deny
    pkgs.rust-cbindgen
  ];
  doCheck = false;
  # `--profile lint`: see `[profile.lint]` in Cargo.toml.

  buildPhase = ''
    runHook preBuild
    export HOME=$TMPDIR

    echo "== licence headers"
    bash scripts/check-headers.sh "$PWD"

    echo "== rustfmt"
    cargo fmt --all -- --check

    echo "== clippy (host)"
    cargo clippy --workspace --all-targets --offline --profile lint -- -D warnings
    echo "== clippy (android)"
    cargo clippy -p nettun-ffi --target aarch64-linux-android --offline --profile lint -- -D warnings
    echo "== clippy (windows)"
    cargo clippy -p nettun-ffi -p nettun-cli -p nettun-winsmoke \
      --target x86_64-pc-windows-gnu --offline --profile lint -- -D warnings
    echo "== clippy (macos)"
    cargo clippy -p nettun-ffi -p nettun-cli \
      --target aarch64-apple-darwin --offline --profile lint -- -D warnings
    echo "== clippy (ios)"
    cargo clippy -p nettun-ffi \
      --target aarch64-apple-ios --offline --profile lint -- -D warnings

    # Documentation, private items included: the platform modules are private and
    # only exist on their target, so a comment broken there (a code fence left
    # open turns prose into a doctest) is seen by no other check on Linux.
    for target in "" x86_64-pc-windows-gnu aarch64-linux-android aarch64-apple-darwin aarch64-apple-ios; do
      echo "== rustdoc (''${target:-host})"
      RUSTDOCFLAGS="-D warnings" cargo doc -p nettun-core -p nettun-socks5 -p nettun-ffi \
        --no-deps --document-private-items --offline --profile lint \
        ''${target:+--target "$target"}
    done

    echo "== generated C header"
    cbindgen --config cbindgen.toml --crate nettun-ffi --output "$TMPDIR/nettun.h"
    diff -u crates/nettun-ffi/include/nettun.h "$TMPDIR/nettun.h"

    echo "== cargo deny"
    cargo deny --offline check licenses bans sources
    runHook postBuild
  '';
  installPhase = ''
    mkdir -p $out
    echo ok > $out/lint
  '';
}
