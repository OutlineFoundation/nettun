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

import org.json.JSONArray
import org.json.JSONObject

/** Error carrying the ABI's `kind` string. */
class NettunException(val kind: String, val detail: String) : Exception("$kind: $detail") {
    companion object {
        internal fun fromJson(json: String): NettunException = try {
            val o = JSONObject(json)
            NettunException(o.optString("kind", "internal"), o.optString("message", json))
        } catch (_: Exception) {
            NettunException("internal", json)
        }
    }
}

/**
 * Mirrors nettun's TunnelConfig field for field. Null fields take the library
 * defaults. `TunnelConfigTest` proves the mirror against the shared fixture
 * (`crates/nettun-ffi/fixtures/config.json`). The Linux and Windows sections are
 * carried for completeness; Android ignores them.
 */
data class TunnelConfig(
    val interfaceName: String? = null,
    /** e.g. "10.85.0.2/24" */
    val ipv4: String? = null,
    val ipv6: String? = null,
    val mtu: Int? = null,
    val dns: List<String>? = null,
    val includeRoutes: List<String>? = null,
    val excludeRoutes: List<String>? = null,
    /**
     * "direct" (default) or "tunnel". On Android the host owns the routes: this is
     * carried in the configuration for the host's `VpnService.Builder` to apply.
     */
    val localNetwork: String? = null,
    val linux: LinuxConfig? = null,
    val windows: WindowsConfig? = null,
    val reconnectMaxAttempts: Int? = null,
    val reconnectInitialBackoffMs: Long? = null,
    val reconnectMaxBackoffMs: Long? = null,
    /** Split tunneling by name; Dialers transports only. */
    val split: SplitConfig? = null,
    /** Fail closed while reconnecting; refused with a host device such as Android's. */
    val killSwitch: Boolean? = null,
) {
    fun toJson(): String {
        val o = JSONObject()
        interfaceName?.let { o.put("interface_name", it) }
        ipv4?.let { o.put("ipv4", it) }
        ipv6?.let { o.put("ipv6", it) }
        mtu?.let { o.put("mtu", it) }
        dns?.let { o.put("dns", JSONArray(it)) }
        if (includeRoutes != null || excludeRoutes != null || localNetwork != null) {
            val r = JSONObject()
            includeRoutes?.let { r.put("include", JSONArray(it)) }
            excludeRoutes?.let { r.put("exclude", JSONArray(it)) }
            localNetwork?.let { r.put("local_network", it) }
            o.put("routes", r)
        }
        linux?.let { o.put("linux", it.toJson()) }
        windows?.let { o.put("windows", it.toJson()) }
        if (reconnectMaxAttempts != null) {
            val r = JSONObject().put("max_attempts", reconnectMaxAttempts)
            reconnectInitialBackoffMs?.let { r.put("initial_backoff_ms", it) }
            reconnectMaxBackoffMs?.let { r.put("max_backoff_ms", it) }
            o.put("reconnect", r)
        }
        split?.let { o.put("split", it.toJson()) }
        killSwitch?.let { o.put("kill_switch", it) }
        return o.toString()
    }
}

/**
 * Split tunneling by name: `mode` is "off", "exclude" (the domains go directly, the
 * rest through the tunnel) or "include" (the reverse); resolvers are "ip" or
 * "ip:port". `dns` must point at the device gateway so nettun sees the names.
 * `firefoxCanary` (default true) answers Firefox's DNS-over-HTTPS canary domain
 * with NXDOMAIN so a Firefox in its default mode uses the system resolver.
 */
data class SplitConfig(
    val mode: String? = null,
    val domains: List<String>? = null,
    /** Prefixes (or addresses) decided per flow at the relay, whatever resolved them. */
    val prefixes: List<String>? = null,
    val upstream: List<String>? = null,
    val directUpstream: List<String>? = null,
    val firefoxCanary: Boolean? = null,
) {
    internal fun toJson(): JSONObject {
        val o = JSONObject()
        mode?.let { o.put("mode", it) }
        domains?.let { o.put("domains", JSONArray(it)) }
        prefixes?.let { o.put("prefixes", JSONArray(it)) }
        upstream?.let { o.put("upstream", JSONArray(it)) }
        directUpstream?.let { o.put("direct_upstream", JSONArray(it)) }
        firefoxCanary?.let { o.put("firefox_canary", it) }
        return o
    }
}

/** Linux policy-routing knobs. */
data class LinuxConfig(
    val routingTable: Int? = null,
    val rulePriority: Int? = null,
    val fwmark: Int? = null,
    val bypassUids: List<Int>? = null,
    /** Loosen strict reverse-path filtering for the session (default true). */
    val loosenRpFilter: Boolean? = null,
) {
    internal fun toJson(): JSONObject {
        val o = JSONObject()
        routingTable?.let { o.put("routing_table", it) }
        rulePriority?.let { o.put("rule_priority", it) }
        fwmark?.let { o.put("fwmark", it) }
        bypassUids?.let { o.put("bypass_uids", JSONArray(it)) }
        loosenRpFilter?.let { o.put("loosen_rp_filter", it) }
        return o
    }
}

/** Windows knobs. */
data class WindowsConfig(
    val wintunPath: String? = null,
    val dnsFilter: Boolean? = null,
    val flushDnsCache: Boolean? = null,
    val killSwitchAllow: List<KillSwitchAllow>? = null,
) {
    internal fun toJson(): JSONObject {
        val o = JSONObject()
        wintunPath?.let { o.put("wintun_path", it) }
        dnsFilter?.let { o.put("dns_filter", it) }
        flushDnsCache?.let { o.put("flush_dns_cache", it) }
        killSwitchAllow?.let { list ->
            o.put("kill_switch_allow", JSONArray(list.map { it.toJson() }))
        }
        return o
    }
}

/** A port the Windows kill switch lets through; `protocol` is "tcp" or "udp". */
data class KillSwitchAllow(val protocol: String, val port: Int) {
    internal fun toJson(): JSONObject = JSONObject().put("protocol", protocol).put("port", port)
}

enum class TunnelState { DISCONNECTED, CONNECTING, CONNECTED, RECONNECTING, DISCONNECTING;

    companion object {
        internal fun parse(s: String) = entries.firstOrNull { it.name.equals(s, ignoreCase = true) } ?: DISCONNECTED
    }
}

/** Events delivered from a thread nettun owns. */
sealed class Event {
    data class StateChanged(val state: TunnelState) : Event()
    data class Error(val kind: String, val message: String) : Event()
    data object NetworkChanged : Event()

    companion object {
        internal fun parse(json: String): Event? {
            val o = JSONObject(json)
            return when (o.optString("type")) {
                "state_changed" -> StateChanged(TunnelState.parse(o.optString("state")))
                "error" -> Error(o.optString("kind", "internal"), o.optString("message"))
                "network_changed" -> NetworkChanged
                else -> null
            }
        }
    }
}

data class Stats(
    val txBytes: Long,
    val rxBytes: Long,
    val tcpSessions: Long,
    val udpSessions: Long,
    val activeSessions: Long,
)

/**
 * [systemResolvers] is empty on Android: the host owns the device and knows the
 * network (see `SystemResolvers`).
 */
data class Status(val state: TunnelState, val stats: Stats?, val systemResolvers: List<String> = emptyList()) {
    companion object {
        internal fun parse(json: String): Status {
            val o = JSONObject(json)
            val s = o.optJSONObject("stats")
            return Status(
                TunnelState.parse(o.optString("state")),
                s?.let {
                    Stats(
                        it.optLong("tx_bytes"), it.optLong("rx_bytes"), it.optLong("tcp_sessions"),
                        it.optLong("udp_sessions"), it.optLong("active_sessions"),
                    )
                },
                o.optJSONArray("system_resolvers")?.let { a -> List(a.length()) { a.getString(it) } } ?: emptyList(),
            )
        }
    }
}
