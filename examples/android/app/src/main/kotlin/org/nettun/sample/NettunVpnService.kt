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
import android.net.VpnService
import android.util.Log
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

/**
 * Minimal VpnService driving nettun over the C ABI through [nativeStart].
 *
 * Android creates the tun device; nettun gets its descriptor via `start_with_fd` and
 * calls back into [protect] for every socket the transport opens. The transport is
 * nettun's built-in SOCKS5 client pointed at `--es socks HOST:PORT` (from the
 * emulator, `10.0.2.2:1080` reaches a proxy on the host).
 *
 * After connecting, the service fetches `--es probe URL` once and logs the HTTP
 * status, so a test can confirm traffic flowed through the tunnel.
 */
class NettunVpnService : VpnService() {
    private external fun nativeStart(fd: Int, socksAddr: String, configJson: String): String?
    private external fun nativeStop()
    private external fun nativeStatus(): String

    private var probeUrl: String? = null

    companion object {
        const val TAG = "nettun"
        const val CHANNEL = "nettun"
        init {
            System.loadLibrary("nettun_jni")
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "org.nettun.sample.STOP") {
            nativeStop()
            stopSelf()
            return START_NOT_STICKY
        }
        val socks = intent?.getStringExtra("socks") ?: "10.0.2.2:1080"
        probeUrl = intent?.getStringExtra("probe")
        startForeground(1, buildNotification())

        val pfd = Builder()
            .setSession("nettun sample")
            .addAddress("10.85.0.2", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .setMtu(1500)
            .establish()
        if (pfd == null) {
            Log.e(TAG, "establish() returned null: VPN not permitted")
            stopSelf()
            return START_NOT_STICKY
        }
        // nettun takes ownership of the descriptor and closes it on stop.
        val fd = pfd.detachFd()
        val err = nativeStart(fd, socks, "{}")
        if (err != null) {
            Log.e(TAG, "start failed: $err")
            stopSelf()
        }
        return START_STICKY
    }

    /** Called from the JNI protect callback on nettun's threads. */
    @Suppress("unused")
    fun onNettunEvent(json: String) {
        Log.i(TAG, "event: $json")
        if (json.contains("\"state\":\"connected\"")) {
            probeUrl?.let { url -> thread(name = "nettun-probe") { probe(url) } }
        }
    }

    private fun probe(url: String) {
        try {
            val conn = URL(url).openConnection() as HttpURLConnection
            conn.connectTimeout = 15000
            conn.readTimeout = 15000
            val code = conn.responseCode
            Log.i(TAG, "probe $url -> HTTP $code")
            Log.i(TAG, "status: ${nativeStatus()}")
            conn.disconnect()
        } catch (e: Exception) {
            Log.e(TAG, "probe $url failed: $e")
        }
    }

    override fun onDestroy() {
        nativeStop()
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "nettun", NotificationManager.IMPORTANCE_LOW)
        )
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("nettun sample")
            .setContentText("tunnel running")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .build()
    }
}
