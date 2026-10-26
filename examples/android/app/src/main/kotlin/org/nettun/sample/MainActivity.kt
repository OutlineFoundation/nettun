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

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.util.Log

/**
 * Launcher with no UI: asks for VPN consent if needed, then starts [NettunVpnService]
 * with the intent extras it received (`socks`, `probe`, or action `STOP`) and exits.
 * Only the app itself may start a VpnService, so `adb shell am start` goes through here.
 */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (intent?.action == "org.nettun.sample.STOP") {
            startService(Intent(this, NettunVpnService::class.java).setAction("org.nettun.sample.STOP"))
            finish()
            return
        }
        val consent = VpnService.prepare(this)
        if (consent != null) {
            startActivityForResult(consent, 1)
        } else {
            launch()
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode == RESULT_OK) launch() else Log.e(NettunVpnService.TAG, "VPN consent denied")
        finish()
    }

    private fun launch() {
        val service = Intent(this, NettunVpnService::class.java)
        intent?.extras?.let { service.putExtras(it) }
        startForegroundService(service)
        finish()
    }
}
