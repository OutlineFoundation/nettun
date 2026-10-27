# The library, the C ABI test program, and the Go programs built on the binding.
# `root` is the repository root; sources are selected with filesets so that doc
# edits do not trigger rebuilds.
{
  pkgs,
  root,
  rustPlatform,
}:
let
  lib = pkgs.lib;

  rustSrc = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      (root + "/Cargo.toml")
      (root + "/Cargo.lock")
      (root + "/crates")
    ];
  };

  nettun = rustPlatform.buildRustPackage {
    pname = "nettun";
    version = "0.1.0";
    src = rustSrc;
    cargoLock.lockFile = root + "/Cargo.lock";
    # Unit tests run in CI through `cargo test`; keep the VM test build fast.
    doCheck = false;
    postInstall = ''
      install -Dm644 crates/nettun-ffi/include/nettun.h $out/include/nettun.h
    '';
    meta = {
      description = "Transport-agnostic VPN tunnel plumbing";
      license = lib.licenses.asl20;
      mainProgram = "nettun";
    };
  };

  # C consumer of the ABI, built against the installed library and header.
  nettunAbiTest = pkgs.stdenv.mkDerivation {
    name = "nettun-abi-test";
    src = root + "/tests/c";
    buildInputs = [ nettun ];
    buildPhase = ''
      $CC -Wall -Wextra -O2 -o nettun-abi-test nettun_abi_test.c -lnettun -lpthread
    '';
    installPhase = ''
      install -Dm755 nettun-abi-test $out/bin/nettun-abi-test
    '';
  };

  # The Go binding (bindings/go) needs the header next to it; Go sources that
  # use it via a `replace` directive need it inside their source tree too.
  goSrc = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      (root + "/bindings/go")
      (root + "/examples/go-outline")
      (root + "/crates/nettun-ffi/include")
    ];
  };

  # Conformance program of the Go binding, run in the VM test.
  goConformance = pkgs.buildGoModule {
    pname = "nettun-go-conformance";
    version = "0.1.0";
    src = goSrc;
    modRoot = "bindings/go";
    vendorHash = "sha256-sMnbsSJWGIIzk6Ia6sqHiJsONFe2vYWYjP3MbqtSisM=";
    buildInputs = [ nettun ];
    env.CGO_ENABLED = 1;
    postInstall = "mv $out/bin/conformance $out/bin/nettun-go-conformance";
  };

  # Go host application using the Outline SDK as the transport, via the binding.
  goOutlineExample = pkgs.buildGoModule {
    pname = "nettun-go-outline";
    version = "0.1.0";
    src = goSrc;
    modRoot = "examples/go-outline";
    vendorHash = "sha256-5rr1s4C29mVFQn2EE60UKJuoAjCNDk2384fXuSn+bkc=";
    buildInputs = [ nettun ];
    env.CGO_ENABLED = 1;
  };
  # Conformance program of the JS binding (koffi over the C ABI), run in the VM test.
  # koffi ships prebuilt native modules; nothing is compiled here.
  jsConformance = pkgs.buildNpmPackage {
    pname = "nettun-js-conformance";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = root + "/bindings/js";
      fileset = lib.fileset.unions [
        (root + "/bindings/js/package.json")
        (root + "/bindings/js/package-lock.json")
        (root + "/bindings/js/index.js")
        (root + "/bindings/js/conformance.js")
      ];
    };
    npmDepsHash = "sha256-YhRb/m5jybGI2UjxGSEaps+Et68w7WXKKN5BYHzxNxA=";
    dontNpmBuild = true;
    # The binding finds the library through NETTUN_LIBRARY.
    nativeBuildInputs = [ pkgs.makeWrapper ];
    postInstall = ''
      wrapProgram $out/bin/nettun-js-conformance \
        --set NETTUN_LIBRARY ${nettun}/lib/libnettun.so
    '';
  };
in
{
  inherit
    nettun
    nettunAbiTest
    goConformance
    goOutlineExample
    jsConformance
    ;
}
