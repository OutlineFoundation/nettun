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

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.util.Log
import org.nettun.Event
import org.nettun.LocalNetwork
import org.nettun.Nettun
import org.nettun.SocketProtector
import org.nettun.Transport
import org.nettun.Tunnel
import org.nettun.TunnelState
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

/**
 * Minimal VpnService on the Kotlin binding. Android creates the device; nettun gets
 * its descriptor through [Tunnel.startWithFd] with [VpnService.protect] as the
 * protector. Intent extras:
 *
 *  - `transport`: `socks5` (built-in client, default) or `dialers` ([Socks5Dialers] in Kotlin)
 *  - `socks`: proxy `HOST:PORT`; from the emulator `10.0.2.2:1080` reaches the host
 *  - `probe`: URL fetched once after connecting, status logged
 */
class NettunVpnService : VpnService() {
    private var tunnel: Tunnel? = null
    private var probeUrl: String? = null

    companion object {
        const val TAG = "nettun"
        const val CHANNEL = "nettun"
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "org.nettun.sample.STOP") {
            tunnel?.close()
            tunnel = null
            stopSelf()
            return START_NOT_STICKY
        }
        val socks = intent?.getStringExtra("socks") ?: "10.0.2.2:1080"
        val kind = intent?.getStringExtra("transport") ?: "socks5"
        probeUrl = intent?.getStringExtra("probe")
        startForeground(1, buildNotification())

        // Everything goes into the device except the local network, nettun's default
        // (`routes.local_network: "direct"`), which on Android is the host's to
        // apply: the subnets this device is on are read from the network, before
        // the device exists, and cut out of its routes.
        val local = LocalNetwork.current(getSystemService(ConnectivityManager::class.java)).filter { ':' !in it }
        Log.i(TAG, "local network left direct: $local")
        val builder = Builder()
            .setSession("nettun sample")
            .addAddress("10.85.0.2", 24)
            .addDnsServer("1.1.1.1")
            .setMtu(1500)
        for (route in LocalNetwork.subtract(listOf("0.0.0.0/0"), local)) {
            builder.addRoute(route.substringBefore('/'), route.substringAfter('/').toInt())
        }
        val pfd = builder.establish()
        if (pfd == null) {
            Log.e(TAG, "establish() returned null: VPN not permitted")
            stopSelf()
            return START_NOT_STICKY
        }

        Nettun.initLogging(intent?.getStringExtra("log") ?: "debug")
        Log.i(TAG, "nettun ${Nettun.version()}, transport=$kind")
        val transport: Transport = when (kind) {
            "dialers" -> Socks5Dialers(this, socks).let { Transport.Dialers(it, it) }
            else -> Transport.Socks5(socks)
        }
        try {
            val t = Tunnel(null, transport, ::onNettunEvent)
            // nettun takes ownership of the descriptor and closes it on stop.
            t.startWithFd(pfd.detachFd(), SocketProtector { fd -> protect(fd) })
            tunnel = t
        } catch (e: Exception) {
            Log.e(TAG, "start failed: $e")
            stopSelf()
        }
        return START_STICKY
    }

    private fun onNettunEvent(e: Event) {
        Log.i(TAG, "event: $e")
        if (e is Event.StateChanged && e.state == TunnelState.CONNECTED) {
            // Android installs the VPN routes asynchronously after establish(); a
            // connection opened before that leaves on the physical interface and is
            // cut off once the routes land. Real apps wait for the VPN network through
            // ConnectivityManager; the sample just waits a moment.
            probeUrl?.let { url -> thread(name = "nettun-probe") { Thread.sleep(3000); probe(url) } }
        }
    }

    private fun probe(url: String) {
        try {
            // A connection pooled from a previous session would belong to a device that
            // no longer exists; always open a fresh one.
            System.setProperty("http.keepAlive", "false")
            val conn = URL(url).openConnection() as HttpURLConnection
            conn.setRequestProperty("Connection", "close")
            conn.connectTimeout = 15000
            conn.readTimeout = 15000
            val code = conn.responseCode
            Log.i(TAG, "probe $url -> HTTP $code")
            Log.i(TAG, "status: ${tunnel?.status()}")
            conn.disconnect()
        } catch (e: Exception) {
            Log.e(TAG, "probe $url failed: $e")
        }
    }

    override fun onDestroy() {
        tunnel?.close()
        tunnel = null
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "nettun", NotificationManager.IMPORTANCE_LOW))
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("nettun sample")
            .setContentText("tunnel running")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .build()
    }
}
