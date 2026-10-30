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
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject

/**
 * The network's own resolvers for `split.direct_upstream: "system"`. On Android the
 * host owns the device, so nettun cannot read them and refuses the keyword; the
 * host reads them here and puts them in the config before starting. The Capacitor
 * plugin's VpnService does this. Needs `ACCESS_NETWORK_STATE`, which the binding's
 * manifest declares.
 */
object SystemResolvers {
    /** The word in `split.direct_upstream` that stands for the network's resolvers. */
    const val KEYWORD = "system"

    /**
     * The DNS servers of the network the device uses now, or null when private DNS
     * is active: the user chose encrypted resolution, and plain queries to these
     * servers would undo it. Empty when nothing is known. Call before the
     * VpnService is established: afterwards the active network is the VPN itself.
     */
    fun current(cm: ConnectivityManager): List<String>? {
        val network = cm.activeNetwork ?: return emptyList()
        val caps = cm.getNetworkCapabilities(network)
        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return emptyList()
        val props = cm.getLinkProperties(network) ?: return emptyList()
        if (Build.VERSION.SDK_INT >= 28 && props.isPrivateDnsActive) return null
        return props.dnsServers
            .mapNotNull { it.hostAddress?.substringBefore('%') }
            .filter { it != "::1" && !it.startsWith("127.") }
            .distinct()
    }

    /**
     * Replace [KEYWORD] in `split.direct_upstream` of a tunnel config (nettun's
     * JSON document) with [resolvers], in place, keeping the order and dropping
     * repeats. Returns the resolvers used, or null when the keyword was absent.
     *
     * @throws IllegalStateException when the keyword is present but [resolvers] is
     *   null (private DNS active) or empty (none known), so the start fails
     *   instead of resolving nowhere.
     */
    fun expand(config: JSONObject, resolvers: List<String>?): List<String>? {
        val split = config.optJSONObject("split") ?: return null
        val direct = split.optJSONArray("direct_upstream") ?: return null
        val entries = List(direct.length()) { direct.getString(it) }
        if (KEYWORD !in entries) return null
        checkNotNull(resolvers) {
            "split: direct_upstream \"$KEYWORD\" while private DNS is active: list the resolvers, or turn private DNS off"
        }
        check(resolvers.isNotEmpty()) { "split: direct_upstream \"$KEYWORD\": no resolver is known for the current network" }
        val out = LinkedHashSet<String>()
        for (e in entries) if (e == KEYWORD) out.addAll(resolvers) else out.add(e)
        split.put("direct_upstream", JSONArray(out.toList()))
        return resolvers
    }
}
