# Static checks, as a flake check so `nix flake check` and CI fail on them:
# rustfmt, clippy with warnings denied on the Linux, Android and Windows targets
# (type-checking only, no linker needed), the licence header on every Rust file
# and the offline cargo-deny policies. The lint tables live in Cargo.toml and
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
  nativeBuildInputs = [ pkgs.cargo-deny ];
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

    echo "== cargo deny"
    cargo deny --offline check licenses bans sources
    runHook postBuild
  '';
  installPhase = ''
    mkdir -p $out
    echo ok > $out/lint
  '';
}
