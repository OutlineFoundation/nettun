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
      (root + "/examples/desktop/backend")
      (root + "/crates/nettun-ffi/include")
      (root + "/crates/nettun-ffi/fixtures")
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
  # The desktop example's backend (every protocol of its registry) and the custom
  # protocol's server, run in the VM test.
  desktopBackend = pkgs.buildGoModule {
    pname = "nettun-desktop-backend";
    version = "0.1.0";
    src = goSrc;
    modRoot = "examples/desktop/backend";
    subPackages = [
      "cmd/nettun-backend"
      "cmd/udptun-server"
    ];
    # `go mod vendor` drops the lwIP C sources of the SDK's tun2socks dependency;
    # keeping the module cache instead preserves them.
    proxyVendor = true;
    vendorHash = "sha256-jEqJ80kesXYPLZb167MHfZbSq0qK7TQWyBtDnS2c5gU=";
    buildInputs = [ nettun ];
    env.CGO_ENABLED = 1;
  };

  # The desktop app's control client without Electron (dist/cli.js), run in the VM
  # test to drive the backend over its socket the way the app does.
  desktopCli = pkgs.buildNpmPackage {
    pname = "nettun-desktop-cli";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = root + "/examples/desktop/app";
      fileset = lib.fileset.unions [
        (root + "/examples/desktop/app/package.json")
        (root + "/examples/desktop/app/package-lock.json")
        (root + "/examples/desktop/app/tsconfig.json")
        (root + "/examples/desktop/app/tsconfig.renderer.json")
        (root + "/examples/desktop/app/src")
      ];
    };
    npmDepsHash = "sha256-xr+VUIaFkQlPoLMVF4ImQzd9hH1Ls8UfdIfa5ol1o+Q=";
    npmFlags = [ "--ignore-scripts" ]; # no electron binary download
    env.ELECTRON_SKIP_BINARY_DOWNLOAD = "1";
    dontNpmInstall = true;
    nativeBuildInputs = [ pkgs.makeWrapper ];
    installPhase = ''
      mkdir -p $out/lib/nettun-desktop $out/bin
      cp -r dist $out/lib/nettun-desktop/
      makeWrapper ${pkgs.nodejs}/bin/node $out/bin/nettun-desktop-cli \
        --add-flags $out/lib/nettun-desktop/dist/cli.js \
        --set NETTUN_BACKEND ${desktopBackend}/bin/nettun-backend
    '';
  };

  # Conformance program of the JS binding (koffi over the C ABI), run in the VM test.
  # koffi ships prebuilt native modules; nothing is compiled here.
  jsConformance = pkgs.buildNpmPackage {
    pname = "nettun-js-conformance";
    version = "0.1.0";
    src = lib.fileset.toSource {
      inherit root;
      fileset = lib.fileset.unions [
        (root + "/bindings/js/package.json")
        (root + "/bindings/js/package-lock.json")
        (root + "/bindings/js/tsconfig.json")
        (root + "/bindings/js/tsconfig.fixture.json")
        (root + "/bindings/js/fixture-check.ts")
        (root + "/bindings/js/src")
        # The build type-checks the binding against the shared config fixture.
        (root + "/crates/nettun-ffi/fixtures")
      ];
    };
    sourceRoot = "source/bindings/js";
    npmDepsHash = "sha256-qLwcTOrHy4/4HM5VsTGvlYrrt9V9KHn2FrxX/b7u7lM=";
    # The binding finds the library through NETTUN_LIBRARY.
    nativeBuildInputs = [ pkgs.makeWrapper ];
    postInstall = ''
      wrapProgram $out/bin/nettun-js-conformance \
        --set NETTUN_LIBRARY ${nettun}/lib/libnettun.so
    '';
  };
  # The documentation site (docs/, Docusaurus), built offline from the lockfile.
  docs = pkgs.buildNpmPackage {
    pname = "nettun-docs";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = root + "/docs";
      fileset = lib.fileset.unions [
        (root + "/docs/package.json")
        (root + "/docs/package-lock.json")
        (root + "/docs/docusaurus.config.ts")
        (root + "/docs/sidebars.ts")
        (root + "/docs/tsconfig.json")
        (root + "/docs/docs")
        (root + "/docs/src")
        (root + "/docs/static")
      ];
    };
    npmDepsHash = "sha256-W/SZDqZNR5mtwv7QKlP+fCpgcQ6+03exm3OQ69mo67A=";
    installPhase = ''
      runHook preInstall
      cp -r build $out
      runHook postInstall
    '';
  };
in
{
  inherit
    docs
    nettun
    nettunAbiTest
    desktopBackend
    desktopCli
    goConformance
    goOutlineExample
    jsConformance
    ;
}
