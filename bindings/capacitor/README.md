# nettun for Capacitor

A Capacitor plugin that starts and stops a nettun tunnel from a web app. It is a
control plane: the tunnel runs natively (an Android `VpnService` today, an iOS
Network Extension once `bindings/swift` exists), and everything crossing the API is
plain data, because on iOS the tunnel lives in another process. Transports are
chosen by name and configured with an object; they are never implemented in JS.

```ts
import { Nettun } from '@nettun/capacitor';

await Nettun.addListener('stateChanged', ({ state }) => console.log(state));
await Nettun.start({
  transport: { type: 'socks5', address: '10.0.2.2:1080' },
  tunnel: { dns: ['1.1.1.1'], routes: { exclude: ['203.0.113.7/32'] } },
});
// ...
await Nettun.stop();
```

## Android

`android/` is a library module on `bindings/kotlin` (composite build) and
Capacitor 8's `com.capacitorjs:core`. It contains the plugin, a `VpnService` that
builds the device from the `tunnel` config, and a transport registry:

```kotlin
// Before Nettun.start() reaches the service, typically in Application.onCreate():
NettunTransports.register("outline") { config, service -> /* a Transport using service.protect */ }
```

The service applies `routes` itself, since on Android they are the
`VpnService.Builder`'s: `include` (everything by default), minus `exclude`, minus
the local network unless `local_network` is `tunnel`. The local network is the
private-range subnets the device is on-link with when the tunnel starts
(`LocalNetwork` in the Kotlin binding); the excluded prefixes are cut out of the
routes by arithmetic, so this works below Android 13 too.

`socks5` is registered out of the box. The host app must add the Kotlin plugin to
its root `build.gradle`, include the Kotlin binding as a composite build in
`settings.gradle`, and raise `minSdkVersion` to 26; `examples/capacitor/run-emulator.sh`
applies all three to a generated project. Capacitor 8 needs SDK 36 and Java 21.

`examples/capacitor` is a page that starts the tunnel on load, probes a URL through
it and stops. `run-emulator.sh` builds it and runs it in a headless emulator against
a SOCKS5 proxy on the host; the `nettun-sample:` lines in logcat are the evidence.

The first `start()` shows Android's VPN consent dialog; `start()` resolves once the
service has been asked to start, and `stateChanged` reports `connected`. Android
installs the VPN routes shortly after that, so wait for the network to be usable
before opening connections (ConnectivityManager's VPN network callback).

## iOS

Not implemented yet: depends on `bindings/swift` and a Mac to test. The plugin would
configure a `NETunnelProviderManager` and the extension would run nettun with
`start_with_packets`.

## Web and Electron

The web implementation reports unavailable. Electron apps use `bindings/js`
directly in the main process.
