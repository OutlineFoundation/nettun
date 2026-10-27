# nettun for Node.js

Hand-written TypeScript binding over `nettun.h` through [koffi](https://koffi.dev).
Package name `nettun`, private until published; consume it with a path dependency.
`npm run build` compiles `src/` to `dist/` with declarations; the nix package does the
same.

The library is located through `NETTUN_LIBRARY` (full path to `libnettun.so`, or the
DLL on Windows), falling back to the loader path.

```js
const nettun = require('nettun');

const tunnel = new nettun.Tunnel({ dns: ['1.1.1.1'] }, nettun.socks5('127.0.0.1:1080'),
  (event) => console.log(event));
await tunnel.start();            // or startWithFd / startWithPackets
// ...
await tunnel.stop();
await tunnel.close();
```

Calls that block in the library (`start*`, `stop`, `close`) are asynchronous. nettun
calls back into JS from its own threads, and koffi can only run those callbacks when
the event loop is free, so the blocking calls run off the main thread.

Transports: `socks5(address, user, pass)`, `packets(send)` with `tunnel.transportInject`
for the return direction, `packetsFd(fd)`, and `deviceHandoff(attach, detach)`. The
`Dialers` shape is not implemented yet. The ABI's non-blocking callbacks fit Node's
sockets (`read_stream` drains a buffer filled by `'data'` events and
`nettun_transport_wake` reports readiness); until then run the engine as a local SOCKS5
proxy, which is how Outline's desktop client works.

`conformance.js` is the program the VM test runs.
