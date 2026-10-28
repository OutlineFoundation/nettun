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

package org.nettun.sample

import android.net.VpnService
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.nettun.PacketConn
import org.nettun.PacketListener
import org.nettun.StreamConn
import org.nettun.StreamDialer
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * A `Dialers` transport written in Kotlin: a minimal SOCKS5 CONNECT client for streams
 * and plain UDP for packets, every socket protected through [VpnService.protect].
 * This is the shape an Outline-style engine takes on Android; the built-in SOCKS5
 * transport does the same thing in Rust.
 *
 * The binding calls these suspend functions on `Dispatchers.IO`; this sample keeps
 * ordinary blocking sockets behind them, so each idle read parks an IO thread (64 by
 * default). nettun's own threads never block either way. A production transport
 * would use non-blocking channels or a coroutine-aware socket library.
 */
class Socks5Dialers(private val service: VpnService, proxy: String) : StreamDialer, PacketListener {
    private val proxyHost: String = proxy.substringBeforeLast(':')
    private val proxyPort: Int = proxy.substringAfterLast(':').toInt()

    override suspend fun dialStream(address: String): StreamConn = withContext(Dispatchers.IO) {
        val socket = Socket()
        // An unconnected Socket has no descriptor yet, so protect() would have nothing
        // to act on; binding creates it. Protect before connect, or the connection to
        // the proxy is itself captured by the VPN and loops back into nettun.
        socket.bind(InetSocketAddress(0))
        if (!service.protect(socket)) throw IOException("VpnService.protect failed")
        socket.connect(InetSocketAddress(proxyHost, proxyPort), 10_000)
        socket.tcpNoDelay = true
        val out = socket.getOutputStream()
        val input = socket.getInputStream()

        out.write(byteArrayOf(5, 1, 0))
        val methods = ByteArray(2)
        readFully(input, methods)
        if (methods[1] != 0.toByte()) throw IOException("socks5: auth method rejected")

        val host = address.substringBeforeLast(':').trim('[', ']')
        val port = address.substringAfterLast(':').toInt()
        val ip = InetAddress.getByName(host).address
        val req = ByteArray(4 + ip.size + 2)
        req[0] = 5; req[1] = 1; req[2] = 0; req[3] = if (ip.size == 4) 1 else 4
        ip.copyInto(req, 4)
        req[4 + ip.size] = (port shr 8).toByte()
        req[5 + ip.size] = port.toByte()
        out.write(req)

        val head = ByteArray(4)
        readFully(input, head)
        if (head[1] != 0.toByte()) throw IOException("socks5: connect refused (${head[1]})")
        val bound = ByteArray(when (head[3].toInt()) { 1 -> 4; 4 -> 16; else -> throw IOException("socks5: bad atyp") } + 2)
        readFully(input, bound)

        object : StreamConn {
            override suspend fun read(buf: ByteArray): Int = withContext(Dispatchers.IO) {
                input.read(buf).let { if (it < 0) 0 else it }
            }
            override suspend fun write(buf: ByteArray) {
                withContext(Dispatchers.IO) { out.write(buf) }
            }
            override fun close() = socket.close()
        }
    }

    override suspend fun listenPacket(): PacketConn = withContext(Dispatchers.IO) {
        val socket = DatagramSocket()
        if (!service.protect(socket)) throw IOException("VpnService.protect failed")
        object : PacketConn {
            override suspend fun sendTo(buf: ByteArray, address: String) {
                withContext(Dispatchers.IO) {
                    val host = address.substringBeforeLast(':').trim('[', ']')
                    val port = address.substringAfterLast(':').toInt()
                    socket.send(DatagramPacket(buf, buf.size, InetAddress.getByName(host), port))
                }
                Log.d(NettunVpnService.TAG, "udp ${buf.size} bytes -> $address")
            }
            override suspend fun recvFrom(buf: ByteArray): Pair<Int, String> = withContext(Dispatchers.IO) {
                val p = DatagramPacket(buf, buf.size)
                socket.receive(p)
                val src = p.address.hostAddress ?: ""
                val formatted = if (src.contains(':')) "[$src]:${p.port}" else "$src:${p.port}"
                Log.d(NettunVpnService.TAG, "udp ${p.length} bytes <- $formatted")
                p.length to formatted
            }
            override fun close() = socket.close()
        }
    }

    private fun readFully(input: java.io.InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = input.read(buf, off, buf.size - off)
            if (n < 0) throw IOException("socks5: short read")
            off += n
        }
    }
}
