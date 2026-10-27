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

/** A connected, bidirectional byte stream to one destination. Calls block. */
interface StreamConn {
    /** Returns bytes read, 0 at end of stream, or throws. */
    fun read(buf: ByteArray): Int
    /** Returns bytes written (may be short), or throws. */
    fun write(buf: ByteArray): Int
    /** Must unblock a pending [read]. */
    fun close()
}

/** An unconnected datagram socket. Calls block. */
interface PacketConn {
    fun sendTo(buf: ByteArray, address: String): Int
    /** Returns the datagram length and its source as "ip:port" / "[v6]:port". */
    fun recvFrom(buf: ByteArray): Pair<Int, String>
    /** Must unblock a pending [recvFrom]. */
    fun close()
}

fun interface StreamDialer {
    /** Open a stream to `address` ("ip:port" or "[v6]:port"). Throw on failure. */
    fun dialStream(address: String): StreamConn
}

fun interface PacketListener {
    fun listenPacket(): PacketConn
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

    /** Proxy-shaped: nettun runs a userspace TCP/IP stack and dials per flow. */
    data class Dialers(val dialer: StreamDialer, val listener: PacketListener) : Transport()

    /** VPN-shaped, driven from Kotlin: `send` gets every packet leaving the device;
     *  packets coming back are fed with [Tunnel.transportInject]. */
    class Packets(val send: (ByteArray) -> Unit) : Transport()

    /** VPN-shaped over a descriptor speaking raw IP packets; nettun owns it. */
    data class PacketsFd(val fd: Int) : Transport()

    /** The engine drives the device: `attach(fd)` until `detach()`; never close the fd. */
    class DeviceHandoff(val attach: (Int) -> Unit, val detach: () -> Unit) : Transport()
}
