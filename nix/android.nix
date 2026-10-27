# Android SDK with NDK, emulator and an x86_64 system image for the sample app.
# The SDK license is accepted in the nixpkgs config set up in flake.nix.
{ pkgs }:
let
  androidSdk =
    (pkgs.androidenv.composeAndroidPackages {
      platformVersions = [ "35" ];
      buildToolsVersions = [ "35.0.0" ];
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
