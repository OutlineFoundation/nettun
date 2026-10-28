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

/**
 * A connected, bidirectional byte stream to one destination.
 *
 * The suspend functions run on [kotlinx.coroutines.Dispatchers.IO] in a scope the
 * [Tunnel] owns, one reader and one writer coroutine per stream. Blocking inside
 * them works (it costs an IO thread while it blocks); suspending is cheaper.
 */
interface StreamConn {
    /** Returns bytes read, 0 at end of stream, or throws. */
    suspend fun read(buf: ByteArray): Int
    /** Writes all of `buf`, or throws. */
    suspend fun write(buf: ByteArray)
    /** Must make a pending [read] or [write] return or throw. Called from any thread. */
    fun close()
}

/** An unconnected datagram socket. Same threading as [StreamConn]. */
interface PacketConn {
    suspend fun sendTo(buf: ByteArray, address: String)
    /** Returns the datagram length and its source as "ip:port" / "[v6]:port". */
    suspend fun recvFrom(buf: ByteArray): Pair<Int, String>
    /** Must make a pending [recvFrom] return or throw. Called from any thread. */
    fun close()
}

interface StreamDialer {
    /** Open a stream to `address` ("ip:port" or "[v6]:port"). Throw on failure. */
    suspend fun dialStream(address: String): StreamConn
}

interface PacketListener {
    suspend fun listenPacket(): PacketConn
}

/** Keeps a socket out of the tunnel; return false (or throw) to report failure. */
fun interface SocketProtector {
    fun protect(fd: Int): Boolean
}

/**
 * Where captured traffic goes. One of the shapes below; see nettun's transport docs.
 * The transport must keep its own sockets out of the tunnel: on Android, through the
 * [android.net.VpnService.protect] methods, exposed by [Tunnel.protectSocket].
 */
sealed class Transport {
    /** nettun's built-in SOCKS5 client. */
    data class Socks5(val address: String, val username: String? = null, val password: String? = null) : Transport()

    /** Proxy-shaped: nettun runs a userspace TCP/IP stack and dials per flow through
     *  the suspending [StreamDialer] and [PacketListener]; nettun itself never blocks
     *  a thread on them. */
    data class Dialers(val dialer: StreamDialer, val listener: PacketListener) : Transport()

    /** VPN-shaped, driven from Kotlin: `send` gets every packet leaving the device;
     *  packets coming back are fed with [Tunnel.transportInject]. */
    class Packets(val send: (ByteArray) -> Unit) : Transport()

    /** VPN-shaped over a descriptor speaking raw IP packets; nettun owns it. */
    data class PacketsFd(val fd: Int) : Transport()

    /** The engine drives the device: `attach(fd)` until `detach()`; never close the fd. */
    class DeviceHandoff(val attach: (Int) -> Unit, val detach: () -> Unit) : Transport()
}
