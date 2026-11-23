# Android SDKs. The SDK license is accepted in the nixpkgs config set up in flake.nix.
#
# Two compositions of the same versions: `androidSdk` for the development shell,
# with the emulator and an x86_64 system image for the sample apps, and `buildSdk`
# for the packages in nix/android-packages.nix, which only compile. The system
# image alone is several gigabytes, more than a hosted CI runner has left.
{ pkgs }:
let
  compose =
    extra:
    (pkgs.androidenv.composeAndroidPackages (
      {
        # 35 for the sample app and the Kotlin binding; 36 for Capacitor 8.
        platformVersions = [
          "35"
          "36"
        ];
        buildToolsVersions = [
          "35.0.0"
          "36.0.0"
        ];
        includeNDK = true;
        extraLicenses = [ "android-sdk-preview-license" ];
      }
      // extra
    )).androidsdk;
  androidSdk = compose {
    includeEmulator = true;
    includeSystemImages = true;
    systemImageTypes = [ "google_apis" ];
    abiVersions = [ "x86_64" ];
  };
  buildSdk = compose {
    includeEmulator = false;
    includeSystemImages = false;
  };
in
{
  inherit androidSdk buildSdk;
  androidSdkRoot = "${androidSdk}/libexec/android-sdk";
  buildSdkRoot = "${buildSdk}/libexec/android-sdk";
}
