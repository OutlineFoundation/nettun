// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package org.nettun

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel

/**
 * One nettun tunnel. Thread-safe; may be used from inside the event handler.
 *
 * Three ways to get a device: [start] (nettun creates it; desktop only),
 * [startWithFd] (the descriptor from `VpnService.Builder.establish()`, detached;
 * nettun takes ownership), or [startWithPackets] (no descriptor; packets through
 * callbacks).
 */
class Tunnel(
    configJson: String,
    private val transport: Transport,
    private val onEventHandler: ((Event) -> Unit)? = null,
) : AutoCloseable {
    /** Typed config; `null` means library defaults. */
    constructor(config: TunnelConfig?, transport: Transport, onEvent: ((Event) -> Unit)? = null) :
        this((config ?: TunnelConfig()).toJson(), transport, onEvent)

    private var handle: Long
    private var protector: SocketProtector? = null
    private var packetHandler: ((ByteArray) -> Unit)? = null
    private val streams = ConcurrentHashMap<Long, StreamBridge>()
    private val packets = ConcurrentHashMap<Long, PacketBridge>()
    private val nextId = AtomicLong(1)
    /** Runs a [Transport.Dialers] transport's suspend functions; nettun's own
     *  threads only ever see non-blocking calls. */
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + CoroutineName("nettun"))

    init {
        Nettun.version() // loads the native library
        val err = arrayOfNulls<String>(1)
        val cfg = configJson
        handle = when (transport) {
            is Transport.Dialers -> nativeNew(cfg, 0, null, null, null, -1, err)
            is Transport.Packets -> nativeNew(cfg, 1, null, null, null, -1, err)
            is Transport.DeviceHandoff -> nativeNew(cfg, 2, null, null, null, -1, err)
            is Transport.Socks5 -> nativeNew(cfg, 3, transport.address, transport.username, transport.password, -1, err)
            is Transport.PacketsFd -> nativeNew(cfg, 4, null, null, null, transport.fd.toLong(), err)
        }
        if (handle == 0L) throw NettunException.fromJson(err[0] ?: "{}")
    }

    private fun live(): Long {
        if (handle == 0L) throw NettunException("invalid_state", "tunnel is closed")
        return handle
    }

    private fun check(err: String?) {
        if (err != null) throw NettunException.fromJson(err)
    }

    /** Create the device, routes and DNS. Not available on Android; use [startWithFd]. */
    fun start() = check(nativeStart(live()))

    /** Run over a device the host created. nettun takes ownership of `fd`. */
    fun startWithFd(fd: Int, protector: SocketProtector? = null) {
        this.protector = protector
        check(nativeStartWithFd(live(), fd, protector != null))
    }

    /** Run over a host-driven device: `onPacket` gets outbound packets. */
    fun startWithPackets(onPacket: (ByteArray) -> Unit, protector: SocketProtector? = null) {
        this.protector = protector
        this.packetHandler = onPacket
        check(nativeStartWithPackets(live(), protector != null))
    }

    /** Feed one inbound packet when started with [startWithPackets]. */
    fun injectPacket(packet: ByteArray) = check(nativeInjectPacket(live(), packet))

    /** Deliver one packet arriving from a [Transport.Packets] transport. */
    fun transportInject(packet: ByteArray) = check(nativeTransportInject(live(), packet))

    /** Stop the session and undo platform state. Idempotent. */
    fun stop() = check(nativeStop(live()))

    /**
     * Keep `fd` out of the tunnel. Only valid while connected. [destination] is the
     * address the socket is about to connect to (`"ip"` or `"ip:port"`), which the
     * C ABI takes for platforms that choose an interface by it; Android's
     * `VpnService.protect` needs none.
     */
    fun protectSocket(fd: Int, destination: String? = null) = check(nativeProtectSocket(live(), fd, destination))

    fun status(): Status = Status.parse(nativeStatus(live()))

    /** Stop if running and release the native handle. */
    override fun close() {
        val h = handle
        if (h == 0L) return
        handle = 0L
        nativeFree(h)
        scope.cancel()
    }

    /** Tell nettun a stream or packet handle changed state; see `nettun_transport_wake`. */
    private fun wake(id: Long, flags: Int) {
        val h = handle
        if (h != 0L) nativeTransportWake(h, id, flags)
    }

    // ---- called from the JNI shim on nettun's threads ----

    @Suppress("unused")
    private fun protect(fd: Int): Boolean = protector?.protect(fd) ?: true

    @Suppress("unused")
    private fun onEvent(json: String) {
        val e = Event.parse(json) ?: return
        onEventHandler?.invoke(e)
    }

    @Suppress("unused")
    private fun onPacket(buf: ByteArray) {
        packetHandler?.invoke(buf)
    }

    // The dialers shape is non-blocking: these return at once, with WOULD_BLOCK
    // when nothing can be done yet, and the bridges call wake() later.

    @Suppress("unused")
    private fun dialStream(address: String): Long {
        val d = (transport as? Transport.Dialers) ?: return 0
        val id = nextId.getAndIncrement()
        streams[id] = StreamBridge(scope, { flags -> wake(id, flags) }) { d.dialer.dialStream(address) }
        return id
    }

    @Suppress("unused")
    private fun readStream(h: Long, buf: ByteArray): Int = streams[h]?.read(buf) ?: -1

    @Suppress("unused")
    private fun writeStream(h: Long, buf: ByteArray): Int = streams[h]?.write(buf) ?: -1

    @Suppress("unused")
    private fun closeStream(h: Long) {
        streams.remove(h)?.close()
    }

    @Suppress("unused")
    private fun listenPacket(): Long {
        val d = (transport as? Transport.Dialers) ?: return 0
        val id = nextId.getAndIncrement()
        packets[id] = PacketBridge(scope, { flags -> wake(id, flags) }) { d.listener.listenPacket() }
        return id
    }

    @Suppress("unused")
    private fun sendPacketTo(h: Long, buf: ByteArray, address: String): Int = packets[h]?.send(buf, address) ?: -1

    @Suppress("unused")
    private fun recvPacketFrom(h: Long, buf: ByteArray, addrOut: Array<String?>): Int =
        packets[h]?.recv(buf, addrOut) ?: -1

    @Suppress("unused")
    private fun closePacket(h: Long) {
        packets.remove(h)?.close()
    }

    @Suppress("unused")
    private fun sendPacket(buf: ByteArray): Int {
        (transport as? Transport.Packets)?.send?.invoke(buf) ?: return -1
        return buf.size
    }

    @Suppress("unused")
    private fun attachDevice(fd: Int): Int {
        (transport as? Transport.DeviceHandoff)?.attach?.invoke(fd) ?: return 1
        return 0
    }

    @Suppress("unused")
    private fun detachDevice() {
        (transport as? Transport.DeviceHandoff)?.detach?.invoke()
    }

    // ---- native ----

    private external fun nativeNew(
        configJson: String, kind: Int, socksAddr: String?, socksUser: String?, socksPass: String?,
        packetFd: Long, errorOut: Array<String?>,
    ): Long
    private external fun nativeStart(h: Long): String?
    private external fun nativeStartWithFd(h: Long, fd: Int, withProtect: Boolean): String?
    private external fun nativeStartWithPackets(h: Long, withProtect: Boolean): String?
    private external fun nativeInjectPacket(h: Long, buf: ByteArray): String?
    private external fun nativeTransportInject(h: Long, buf: ByteArray): String?
    private external fun nativeStop(h: Long): String?
    private external fun nativeProtectSocket(h: Long, fd: Int, destination: String?): String?
    private external fun nativeTransportWake(h: Long, handle: Long, flags: Int): String?
    private external fun nativeStatus(h: Long): String
    private external fun nativeFree(h: Long)
}
