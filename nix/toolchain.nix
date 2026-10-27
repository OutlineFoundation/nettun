# Rust toolchain from rust-overlay, with the cross targets we build for from Linux.
# Apple targets need a macOS host and are not listed here.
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
