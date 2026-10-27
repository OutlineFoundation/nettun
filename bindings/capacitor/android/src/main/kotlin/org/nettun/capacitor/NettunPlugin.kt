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

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import androidx.activity.result.ActivityResult
import androidx.core.content.ContextCompat
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.ActivityCallback
import com.getcapacitor.annotation.CapacitorPlugin
import org.json.JSONObject

/** The `Nettun` plugin: `start`, `stop`, `status`, and the events of the tunnel. */
@CapacitorPlugin(name = "Nettun")
class NettunPlugin : Plugin() {
    private val listener = NettunBus.Listener { name, data -> notifyListeners(name, JSObject.fromJSONObject(data)) }

    override fun load() {
        NettunBus.subscribe(listener)
    }

    override fun handleOnDestroy() {
        NettunBus.unsubscribe(listener)
        super.handleOnDestroy()
    }

    @PluginMethod
    fun start(call: PluginCall) {
        if (call.getObject("transport") == null) {
            call.reject("transport is required", "invalid_config")
            return
        }
        val consent = VpnService.prepare(context)
        if (consent != null) {
            startActivityForResult(call, consent, "onVpnConsent")
        } else {
            launch(call)
        }
    }

    @ActivityCallback
    private fun onVpnConsent(call: PluginCall?, result: ActivityResult) {
        if (call == null) return
        if (result.resultCode == Activity.RESULT_OK) launch(call) else call.reject("VPN consent denied", "permission_denied")
    }

    private fun launch(call: PluginCall) {
        val intent = Intent(context, NettunVpnService::class.java)
            .putExtra(NettunVpnService.EXTRA_TRANSPORT, call.getObject("transport").toString())
            .putExtra(NettunVpnService.EXTRA_TUNNEL, (call.getObject("tunnel") ?: JSObject()).toString())
        ContextCompat.startForegroundService(context, intent)
        call.resolve()
    }

    @PluginMethod
    fun stop(call: PluginCall) {
        context.startService(Intent(context, NettunVpnService::class.java).setAction(NettunVpnService.ACTION_STOP))
        call.resolve()
    }

    @PluginMethod
    fun status(call: PluginCall) {
        val s = NettunVpnService.status()
        val out = JSObject().put("state", s.state.name.lowercase())
        s.stats?.let {
            out.put(
                "stats",
                JSONObject()
                    .put("tx_bytes", it.txBytes).put("rx_bytes", it.rxBytes)
                    .put("tcp_sessions", it.tcpSessions).put("udp_sessions", it.udpSessions)
                    .put("active_sessions", it.activeSessions),
            )
        }
        call.resolve(out)
    }
}
