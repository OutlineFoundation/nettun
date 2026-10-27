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

/** Mirrors nettun's TunnelConfig. Null fields take the library defaults. */
data class TunnelConfig(
    val interfaceName: String? = null,
    /** e.g. "10.85.0.2/24" */
    val ipv4: String? = null,
    val ipv6: String? = null,
    val mtu: Int? = null,
    val dns: List<String>? = null,
    val includeRoutes: List<String>? = null,
    val excludeRoutes: List<String>? = null,
    val reconnectMaxAttempts: Int? = null,
    val reconnectInitialBackoffMs: Long? = null,
) {
    fun toJson(): String {
        val o = JSONObject()
        interfaceName?.let { o.put("interface_name", it) }
        ipv4?.let { o.put("ipv4", it) }
        ipv6?.let { o.put("ipv6", it) }
        mtu?.let { o.put("mtu", it) }
        dns?.let { o.put("dns", JSONArray(it)) }
        if (includeRoutes != null || excludeRoutes != null) {
            val r = JSONObject()
            includeRoutes?.let { r.put("include", JSONArray(it)) }
            excludeRoutes?.let { r.put("exclude", JSONArray(it)) }
            o.put("routes", r)
        }
        if (reconnectMaxAttempts != null) {
            val r = JSONObject().put("max_attempts", reconnectMaxAttempts)
            reconnectInitialBackoffMs?.let { r.put("initial_backoff_ms", it) }
            o.put("reconnect", r)
        }
        return o.toString()
    }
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

data class Status(val state: TunnelState, val stats: Stats?) {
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
            )
        }
    }
}
