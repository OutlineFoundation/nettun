# Rust toolchain from rust-overlay, with the cross targets we build for from Linux.
# The Apple targets are type-checked only (clippy in nix/lint.nix); linking and
# running them needs a macOS host.
{ pkgs }:
let
  rustToolchain = pkgs.rust-bin.stable.latest.default.override {
    extensions = [
      "rust-src"
      "rust-analyzer"
      "clippy"
      "rustfmt"
    ];
    targets = [
      "x86_64-unknown-linux-gnu"
      "aarch64-unknown-linux-gnu"
      "aarch64-linux-android"
      "x86_64-linux-android"
      "x86_64-pc-windows-gnu"
      "aarch64-apple-darwin"
      "aarch64-apple-ios"
    ];
  };
in
{
  inherit rustToolchain;
  rustPlatform = pkgs.makeRustPlatform {
    cargo = rustToolchain;
    rustc = rustToolchain;
  };
}
