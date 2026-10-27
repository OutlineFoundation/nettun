# nettun for Kotlin (Android)

Hand-written binding over `nettun.h`: an Android library module (`:nettun`, group
`org.nettun`) with a small JNI shim in C and a Kotlin API. Not published; consume it
as a Gradle composite build, as `examples/android` does:

```kotlin
// settings.gradle.kts
includeBuild("../../bindings/kotlin") {
    dependencySubstitution { substitute(module("org.nettun:nettun")).using(project(":nettun")) }
}
// app/build.gradle.kts
implementation("org.nettun:nettun")
```

`libnettun.so` comes from cargo-ndk into `nettun/src/main/jniLibs` (see
`examples/android/run-emulator.sh`); the JNI shim links it by name.

```kotlin
val tunnel = Tunnel(null, Transport.Socks5("10.0.2.2:1080")) { event -> Log.i(TAG, "$event") }
val pfd = Builder().addAddress("10.85.0.2", 24).addRoute("0.0.0.0", 0).establish()!!
tunnel.startWithFd(pfd.detachFd(), SocketProtector { fd -> protect(fd) })   // in a VpnService
// ...
tunnel.close()
```

Transports: `Socks5`, `Dialers(StreamDialer, PacketListener)` with blocking
`StreamConn`/`PacketConn` implemented in Kotlin, `Packets(send)` with
`Tunnel.transportInject`, `PacketsFd(fd)`, and `DeviceHandoff(attach, detach)`.

Every socket a `Dialers` transport opens must go through `VpnService.protect`
**before connecting, and after the socket has a descriptor**: an unconnected
`java.net.Socket` has none yet, so bind it first (`socket.bind(InetSocketAddress(0))`);
`DatagramSocket()` binds on construction. Otherwise the connection to the proxy is
captured by the VPN and loops back into nettun.

On Android nettun's own logs go to logcat under the tag `nettun` once
`Nettun.initLogging(level)` is called.

`examples/android` is the conformance app: the built-in SOCKS5 transport and a
Kotlin SOCKS5 `Dialers` transport, each proving an HTTP fetch through the tunnel in
the emulator. Two things it had to learn: Android installs the VPN routes
asynchronously after `establish()`, so wait for the VPN network (or a moment) before
opening connections; and a proxy without UDP support (microsocks) breaks DNS over UDP,
so probe by IP or expect Android's slow DNS-over-TLS fallback.
