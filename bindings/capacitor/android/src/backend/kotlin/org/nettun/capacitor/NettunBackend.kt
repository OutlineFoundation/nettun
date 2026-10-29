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

import org.nettun.mobile.Listener
import org.nettun.mobile.Mobile
import org.nettun.mobile.Protector

/**
 * The protocol registry of `examples/desktop/backend`, bound with gomobile
 * (`libs/nettun-tunnel.aar`, built by `examples/desktop/backend/build-android.sh`).
 * The `backend` transport type runs one of its protocols over the VpnService's
 * device. This file is compiled when the AAR is present; `src/nobackend` is the
 * stand-in otherwise.
 */
object NettunBackend {
    const val AVAILABLE = true

    /** The registry as JSON: name, summary, shape, config help, example. */
    fun protocols(): String = Mobile.protocols()

    /** Start `spec` (protocol, config, tunnel) over the device `fd`; nettun owns the descriptor. */
    fun start(spec: String, fd: Int, protect: (Int) -> Boolean, onEvent: (String) -> Unit) {
        Mobile.start(
            spec,
            fd.toLong(),
            object : Protector { override fun protect(fd: Long): Boolean = protect(fd.toInt()) },
            object : Listener { override fun onEvent(json: String) = onEvent(json) },
        )
    }

    fun stop() = Mobile.stop()

    /** nettun's status document, or the disconnected state. */
    fun status(): String = Mobile.status()
}
