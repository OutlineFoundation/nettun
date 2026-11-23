{
  description = "nettun: transport-agnostic VPN tunnel plumbing with a C ABI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  # Everything of substance lives under nix/; this file only wires it together:
  #   nix/toolchain.nix  Rust toolchain and rustPlatform
  #   nix/android.nix    Android SDK composition
  #   nix/lint.nix       rustfmt, clippy on every target, licence headers, cargo-deny
  #   nix/workflows.nix  actionlint and zizmor on the GitHub Actions workflows
  #   nix/packages.nix   the library, the C ABI test, the Go programs
  #   nix/android-packages.nix  Android library, Kotlin AAR, sample APK, Capacitor module
  #   nix/shell.nix      the development shell
  #   nix/vm-test.nix    the end-to-end NixOS test (script in nix/vm-test/test.py)
  outputs =
    {
      nixpkgs,
      rust-overlay,
      flake-utils,
      ...
    }:
    # x86_64-darwin is gone from nixpkgs; Apple builds need an arm64 Mac anyway.
    flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ] (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
          config = {
            allowUnfree = true; # the Android NDK is unfree
            android_sdk.accept_license = true;
          };
        };
        lib = pkgs.lib;

        toolchain = import ./nix/toolchain.nix { inherit pkgs; };
        android = import ./nix/android.nix { inherit pkgs; };
        windowsCross = import ./nix/windows-cross.nix { inherit pkgs; };
        packages = import ./nix/packages.nix {
          inherit pkgs;
          inherit (toolchain) rustPlatform;
          root = ./.;
        };
        androidPackages = import ./nix/android-packages.nix {
          inherit pkgs android;
          inherit (toolchain) rustPlatform;
          root = ./.;
        };
      in
      {
        packages =
          packages
          // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux androidPackages
          // {
            default = packages.nettun;
          };

        checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
          {
            e2e = import ./nix/vm-test.nix { inherit pkgs packages; };
            lint = import ./nix/lint.nix {
              inherit pkgs;
              inherit (toolchain) rustPlatform;
              root = ./.;
            };
            workflows = import ./nix/workflows.nix {
              inherit pkgs;
              root = ./.;
            };
          }
          // androidPackages
        );

        devShells.default = import ./nix/shell.nix {
          inherit
            pkgs
            toolchain
            android
            windowsCross
            ;
        };
        # Only what a Windows cross-link needs. CI builds with it: the full shell
        # brings the Android SDK and its system image, which fill a hosted runner's
        # disk.
        devShells.windows = pkgs.mkShell (
          {
            packages = [ toolchain.rustToolchain ] ++ windowsCross.packages;
          }
          // windowsCross.env
        );

        formatter = pkgs.nixfmt;
      }
    );
}
