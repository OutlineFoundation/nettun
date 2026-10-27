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
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.util.Log
import org.json.JSONObject
import org.nettun.Event
import org.nettun.Nettun
import org.nettun.SocketProtector
import org.nettun.Tunnel
import org.nettun.TunnelState
import java.net.InetAddress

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

        /** Live status, or disconnected when no service is running. */
        fun status(): org.nettun.Status =
            instance?.tunnel?.status() ?: org.nettun.Status(TunnelState.DISCONNECTED, null)
    }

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
            val pfd = buildDevice(cfg).establish()
                ?: throw IllegalStateException("VPN not permitted (establish returned null)")
            val transport = NettunTransports.create(JSONObject(transportJson), this)
            // Only device-independent keys go to nettun; the device itself is Android's.
            val nettunCfg = JSONObject()
            if (cfg.has("mtu")) nettunCfg.put("mtu", cfg.getInt("mtu"))
            if (cfg.has("reconnect")) nettunCfg.put("reconnect", cfg.getJSONObject("reconnect"))
            val t = Tunnel(nettunCfg.toString(), transport, ::onNettunEvent)
            // nettun takes ownership of the descriptor and closes it on stop.
            t.startWithFd(pfd.detachFd(), SocketProtector { fd -> protect(fd) })
            tunnel = t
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
        val routes = cfg.optJSONObject("routes")
        val include = routes?.optJSONArray("include")
        if (include == null || include.length() == 0) {
            b.addRoute("0.0.0.0", 0)
            if (v6.isNotEmpty()) b.addRoute("::", 0)
        } else {
            for (i in 0 until include.length()) {
                val (a, l) = parsePrefix(include.getString(i))
                if (a.contains(':') && v6.isEmpty()) continue
                b.addRoute(a, l)
            }
        }
        routes?.optJSONArray("exclude")?.let { arr ->
            if (Build.VERSION.SDK_INT >= 33) {
                for (i in 0 until arr.length()) {
                    val (a, l) = parsePrefix(arr.getString(i))
                    b.excludeRoute(IpPrefix(InetAddress.getByName(a), l))
                }
            } else {
                Log.w(TAG, "routes.exclude needs Android 13; ignored")
            }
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

    private fun shutdown() {
        tunnel?.let { t ->
            // close() blocks on the tunnel's teardown; keep it off the main thread.
            Thread({ t.close() }, "nettun-close").start()
        }
        tunnel = null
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
