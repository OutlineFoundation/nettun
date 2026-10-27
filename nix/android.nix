# Android SDK with NDK, emulator and an x86_64 system image for the sample app.
# The SDK license is accepted in the nixpkgs config set up in flake.nix.
{ pkgs }:
let
  androidSdk =
    (pkgs.androidenv.composeAndroidPackages {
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
      includeEmulator = true;
      includeSystemImages = true;
      systemImageTypes = [ "google_apis" ];
      abiVersions = [ "x86_64" ];
      extraLicenses = [ "android-sdk-preview-license" ];
    }).androidsdk;
in
{
  inherit androidSdk;
  androidSdkRoot = "${androidSdk}/libexec/android-sdk";
}
