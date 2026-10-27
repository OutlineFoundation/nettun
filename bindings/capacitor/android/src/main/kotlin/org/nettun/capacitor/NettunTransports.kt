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

import android.net.VpnService
import org.json.JSONObject
import org.nettun.Transport
import java.util.concurrent.ConcurrentHashMap

/**
 * Transports available to the plugin, by the `type` string of the JS `transport`
 * object. `socks5` is built in; apps register native engines (an Outline SDK
 * transport, for instance) before starting the tunnel:
 *
 * ```kotlin
 * NettunTransports.register("outline") { config, service -> Transport.Dialers(...) }
 * ```
 *
 * The factory receives the JS config object and the running `VpnService`, whose
 * `protect` methods it must use on every socket it opens.
 */
object NettunTransports {
    fun interface Factory {
        fun create(config: JSONObject, service: VpnService): Transport
    }

    private val factories = ConcurrentHashMap<String, Factory>()

    init {
        register("socks5") { config, _ ->
            Transport.Socks5(
                config.getString("address"),
                config.optString("username").ifEmpty { null },
                config.optString("password").ifEmpty { null },
            )
        }
    }

    fun register(type: String, factory: Factory) {
        factories[type] = factory
    }

    fun create(config: JSONObject, service: VpnService): Transport {
        val type = config.optString("type")
        val factory = factories[type] ?: throw IllegalArgumentException("unknown transport type \"$type\"")
        return factory.create(config, service)
    }
}
