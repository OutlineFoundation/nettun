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
  #   nix/packages.nix   the library, the C ABI test, the Go programs
  #   nix/shell.nix      the development shell
  #   nix/vm-test.nix    the end-to-end NixOS test (script in nix/vm-test/test.py)
  outputs =
    {
      nixpkgs,
      rust-overlay,
      flake-utils,
      ...
    }:
    flake-utils.lib.eachDefaultSystem (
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
        packages = import ./nix/packages.nix {
          inherit pkgs;
          inherit (toolchain) rustPlatform;
          root = ./.;
        };
      in
      {
        packages = packages // {
          default = packages.nettun;
        };

        checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          e2e = import ./nix/vm-test.nix { inherit pkgs packages; };
        };

        devShells.default = import ./nix/shell.nix { inherit pkgs toolchain android; };

        formatter = pkgs.nixfmt;
      }
    );
}
