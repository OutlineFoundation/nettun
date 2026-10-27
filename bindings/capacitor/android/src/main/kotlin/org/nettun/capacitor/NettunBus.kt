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

import org.json.JSONObject
import org.nettun.Status
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Process-wide bridge between the VpnService (which owns the tunnel) and the plugin
 * (which talks to JS). Events carry the Capacitor event name and its payload.
 */
object NettunBus {
    fun interface Listener {
        fun onEvent(name: String, data: JSONObject)
    }

    private val listeners = CopyOnWriteArrayList<Listener>()

    @Volatile
    var status: Status? = null
        internal set

    fun subscribe(listener: Listener) {
        listeners.add(listener)
    }

    fun unsubscribe(listener: Listener) {
        listeners.remove(listener)
    }

    internal fun emit(name: String, data: JSONObject) {
        for (l in listeners) l.onEvent(name, data)
    }
}
