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

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.os.Build
import java.net.InetAddress

/**
 * `routes.local_network: "direct"` for a host that owns the device. On Linux and
 * Windows nettun applies it; on Android the routes are the `VpnService.Builder`'s,
 * so the host reads the local network here and leaves it out of the routes it
 * adds. The Capacitor plugin's VpnService does this. Needs `ACCESS_NETWORK_STATE`,
 * which the binding's manifest declares.
 *
 * The rule is nettun's everywhere: a prefix the machine reaches on-link stays on
 * the physical network when it lies inside a private range, and nothing outside
 * those ranges does, whatever on-link route the network hands out.
 */
object LocalNetwork {
    /** The private ranges; `local_ranges()` in nettun-core is the reference. */
    val RANGES = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7")

    /**
     * The on-link prefixes of the network the device uses now that count as local
     * network. Call before the VpnService is established: afterwards the active
     * network is the VPN itself. They are those of that moment: a device that
     * moves to another network keeps them until the next start.
     */
    fun current(cm: ConnectivityManager): List<String> {
        val network = cm.activeNetwork ?: return emptyList()
        val caps = cm.getNetworkCapabilities(network)
        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return emptyList()
        val props = cm.getLinkProperties(network) ?: return emptyList()
        val onLink = props.routes
            .filter { r ->
                val gw = r.gateway
                val unicast = Build.VERSION.SDK_INT < 33 || r.type == RouteInfo.RTN_UNICAST
                unicast && (gw == null || gw.isAnyLocalAddress)
            }
            .mapNotNull { r -> r.destination.address.hostAddress?.let { "${it.substringBefore('%')}/${r.destination.prefixLength}" } }
        return local(onLink)
    }

    /** Those of [onLink] that lie inside a private range, without repeats. */
    fun local(onLink: List<String>): List<String> {
        val ranges = RANGES.map(::parse)
        return onLink.map(::parse).filter { p -> ranges.any { it.contains(p) } }.distinct().map { it.toString() }
    }

    /**
     * [include] with [exclude] taken out, as the prefixes to hand to
     * `VpnService.Builder.addRoute`: works on every Android version, where
     * `excludeRoute` needs Android 13. A prefix without a length is one address.
     */
    fun subtract(include: List<String>, exclude: List<String>): List<String> {
        var nets = include.map(::parse).distinct()
        for (e in exclude.map(::parse)) nets = nets.flatMap { it.minus(e) }
        return nets.map { it.toString() }
    }

    private data class Prefix(val bytes: List<Byte>, val len: Int) {
        fun contains(o: Prefix): Boolean =
            bytes.size == o.bytes.size && len <= o.len && (0 until len).all { bit(it) == o.bit(it) }

        fun bit(i: Int): Boolean = (bytes[i / 8].toInt() shr (7 - i % 8)) and 1 == 1

        /** This prefix without [o]: nothing, itself, or the halves that miss it. */
        fun minus(o: Prefix): List<Prefix> = when {
            o.contains(this) -> emptyList()
            !contains(o) -> listOf(this)
            else -> listOf(half(false), half(true)).flatMap { it.minus(o) }
        }

        private fun half(upper: Boolean): Prefix {
            val b = bytes.toMutableList()
            if (upper) b[len / 8] = (b[len / 8].toInt() or (0x80 shr (len % 8))).toByte()
            return Prefix(b, len + 1)
        }

        override fun toString(): String = "${InetAddress.getByAddress(bytes.toByteArray()).hostAddress}/$len"
    }

    private fun parse(s: String): Prefix {
        val addr = s.substringBefore('/').trim()
        // An address literal only: a name would be looked up.
        val literal = if (':' in addr) addr.all { it.isDigit() || it in ".:abcdefABCDEF" } else addr.all { it.isDigit() || it == '.' }
        require(addr.isNotEmpty() && literal) { "not an address prefix: $s" }
        val raw = InetAddress.getByName(addr).address
        val bits = raw.size * 8
        val len = if ('/' in s) s.substringAfter('/').trim().toIntOrNull() else bits
        require(len != null && len in 0..bits) { "not an address prefix: $s" }
        val masked = raw.mapIndexed { i, b ->
            val keep = (len - i * 8).coerceIn(0, 8)
            (b.toInt() and (0xff shl (8 - keep))).toByte()
        }
        return Prefix(masked, len)
    }
}
