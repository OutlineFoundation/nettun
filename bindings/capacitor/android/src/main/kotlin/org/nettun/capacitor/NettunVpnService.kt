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

package org.nettun.capacitor

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.util.Log
import org.json.JSONObject
import org.nettun.Event
import org.nettun.LocalNetwork
import org.nettun.Nettun
import org.nettun.SocketProtector
import org.nettun.SystemResolvers
import org.nettun.Tunnel
import org.nettun.TunnelState

/**
 * The VpnService behind the plugin. Builds the device from the `tunnel` config,
 * creates the transport from the `transport` config through [NettunTransports], and
 * hands the descriptor to nettun. State and events go through [NettunBus].
 */
class NettunVpnService : VpnService() {
    private var tunnel: Tunnel? = null

    companion object {
        const val TAG = "nettun"
        const val ACTION_STOP = "org.nettun.capacitor.STOP"
        const val EXTRA_TRANSPORT = "transport"
        const val EXTRA_TUNNEL = "tunnel"
        private const val CHANNEL = "nettun"

        @Volatile
        private var instance: NettunVpnService? = null

        /** Live status as nettun's JSON document (`state`, `stats`), or disconnected. */
        fun statusJson(): JSONObject {
            val svc = instance ?: return JSONObject().put("state", "disconnected")
            if (svc.backend) return JSONObject(NettunBackend.status())
            val s = svc.tunnel?.status() ?: return JSONObject().put("state", "disconnected")
            val out = JSONObject().put("state", s.state.name.lowercase())
            s.stats?.let {
                out.put(
                    "stats",
                    JSONObject()
                        .put("tx_bytes", it.txBytes)
                        .put("rx_bytes", it.rxBytes)
                        .put("tcp_sessions", it.tcpSessions)
                        .put("udp_sessions", it.udpSessions)
                        .put("active_sessions", it.activeSessions),
                )
            }
            return out
        }
    }

    /** Whether the running session is one of the backend's protocols. */
    @Volatile
    private var backend = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutdown()
            stopSelf()
            return START_NOT_STICKY
        }
        val transportJson = intent?.getStringExtra(EXTRA_TRANSPORT) ?: "{}"
        val tunnelJson = intent?.getStringExtra(EXTRA_TUNNEL) ?: "{}"
        startForeground(1, buildNotification())
        instance = this

        try {
            Nettun.initLogging("info")
            val cfg = JSONObject(tunnelJson)
            // `split.direct_upstream: "system"`: nettun cannot see the network on
            // Android, so the network's resolvers are read here, before the device
            // exists and becomes the active network, and put in its place.
            val cm = getSystemService(ConnectivityManager::class.java)
            SystemResolvers.expand(cfg, SystemResolvers.current(cm))
                ?.let { Log.i(TAG, "split: direct_upstream \"system\" = $it") }
            val pfd = buildDevice(cfg).establish()
                ?: throw IllegalStateException("VPN not permitted (establish returned null)")
            // Only device-independent keys go to nettun; the device itself is
            // Android's. `dns` and `split` are nettun's business too: the split by
            // name needs nettun to be the resolver the device points at.
            val nettunCfg = JSONObject()
            for (key in listOf("mtu", "reconnect", "dns", "split")) {
                if (cfg.has(key)) nettunCfg.put(key, cfg.get(key))
            }
            val transportCfg = JSONObject(transportJson)
            if (transportCfg.optString("type") == "backend") {
                val spec = JSONObject()
                    .put("protocol", transportCfg.getString("protocol"))
                    .put("config", transportCfg.optString("config"))
                    .put("tunnel", nettunCfg)
                backend = true
                // nettun takes ownership of the descriptor and closes it on stop.
                NettunBackend.start(spec.toString(), pfd.detachFd(), { fd -> protect(fd) }, ::onBackendEvent)
            } else {
                val transport = NettunTransports.create(transportCfg, this)
                val t = Tunnel(nettunCfg.toString(), transport, ::onNettunEvent)
                t.startWithFd(pfd.detachFd(), SocketProtector { fd -> protect(fd) })
                tunnel = t
            }
        } catch (e: Exception) {
            Log.e(TAG, "start failed: $e")
            NettunBus.emit("error", JSONObject().put("kind", "start_failed").put("message", e.toString()))
            NettunBus.emit("stateChanged", JSONObject().put("state", "disconnected"))
            shutdown()
            stopSelf()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    private fun buildDevice(cfg: JSONObject): Builder {
        val b = Builder().setSession(cfg.optString("session").ifEmpty { "nettun" })
        val (v4, v4len) = parsePrefix(cfg.optString("ipv4").ifEmpty { "10.85.0.2/24" })
        b.addAddress(v4, v4len)
        val v6 = cfg.optString("ipv6")
        if (v6.isNotEmpty()) {
            val (a, l) = parsePrefix(v6)
            b.addAddress(a, l)
        }
        b.setMtu(cfg.optInt("mtu", 1500))
        cfg.optJSONArray("dns")?.let { arr -> for (i in 0 until arr.length()) b.addDnsServer(arr.getString(i)) }
        cfg.optJSONArray("excluded_apps")?.let { arr ->
            for (i in 0 until arr.length()) {
                val pkg = arr.getString(i)
                try {
                    b.addDisallowedApplication(pkg)
                } catch (e: android.content.pm.PackageManager.NameNotFoundException) {
                    Log.w(TAG, "excluded app not installed, skipped: $pkg")
                }
            }
        }
        // Routes: what the config includes, minus what it excludes and, unless
        // `routes.local_network` is "tunnel", minus the local network (nettun's
        // default everywhere). Taken out by arithmetic, not `excludeRoute`, which
        // needs Android 13.
        val routes = cfg.optJSONObject("routes")
        fun strings(key: String) = routes?.optJSONArray(key)?.let { arr -> List(arr.length()) { arr.getString(it) } }.orEmpty()
        val wanted = { p: String -> v6.isNotEmpty() || ':' !in p }
        val include = strings("include").ifEmpty { listOf("0.0.0.0/0", "::/0") }.filter(wanted)
        val local = when (val mode = routes?.optString("local_network").orEmpty().ifEmpty { "direct" }) {
            "direct" -> LocalNetwork.current(getSystemService(ConnectivityManager::class.java)).filter(wanted)
            "tunnel" -> emptyList()
            else -> throw IllegalArgumentException("routes.local_network: \"$mode\" is neither \"direct\" nor \"tunnel\"")
        }
        if (local.isNotEmpty()) Log.i(TAG, "local network left direct: $local")
        for (route in LocalNetwork.subtract(include, strings("exclude").filter(wanted) + local)) {
            val (a, l) = parsePrefix(route)
            b.addRoute(a, l)
        }
        return b
    }

    private fun parsePrefix(s: String): Pair<String, Int> {
        val addr = s.substringBefore('/')
        val len = s.substringAfter('/', "").toIntOrNull() ?: if (addr.contains(':')) 128 else 32
        return addr to len
    }

    private fun onNettunEvent(e: Event) {
        when (e) {
            is Event.StateChanged -> {
                NettunBus.emit("stateChanged", JSONObject().put("state", e.state.name.lowercase()))
                if (e.state == TunnelState.DISCONNECTED) stopSelf()
            }
            is Event.Error -> NettunBus.emit("error", JSONObject().put("kind", e.kind).put("message", e.message))
            Event.NetworkChanged -> NettunBus.emit("networkChanged", JSONObject())
        }
    }

    /** The backend's events arrive as nettun's JSON documents. */
    private fun onBackendEvent(json: String) {
        val e = JSONObject(json)
        when (e.optString("type")) {
            "state_changed" -> {
                val state = e.optString("state")
                NettunBus.emit("stateChanged", JSONObject().put("state", state))
                if (state == "disconnected") stopSelf()
            }
            "error" -> NettunBus.emit("error", JSONObject().put("kind", e.optString("kind")).put("message", e.optString("message")))
            "network_changed" -> NettunBus.emit("networkChanged", JSONObject())
        }
    }

    private fun shutdown() {
        tunnel?.let { t ->
            // close() blocks on the tunnel's teardown; keep it off the main thread.
            Thread({ t.close() }, "nettun-close").start()
        }
        tunnel = null
        if (backend) {
            backend = false
            Thread({ runCatching { NettunBackend.stop() }.onFailure { Log.e(TAG, "backend stop: $it") } }, "nettun-backend-stop").start()
        }
        instance = null
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW))
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("VPN")
            .setContentText("connected")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .build()
    }
}
