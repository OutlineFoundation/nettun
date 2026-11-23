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

import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `TunnelConfig` mirrors nettun's configuration field for field: built with the
 * values of the shared fixture (`crates/nettun-ffi/fixtures/config.json`, every
 * field set to a non-default value), its JSON must equal the fixture. A field
 * added in Rust and to the fixture fails here until the binding carries it.
 */
class TunnelConfigTest {
    @Test
    fun mirrorsTheFixture() {
        val path = System.getenv("NETTUN_CONFIG_FIXTURE") ?: "../../../crates/nettun-ffi/fixtures/config.json"
        val want = JSONObject(File(path).readText())
        val config = TunnelConfig(
            interfaceName = "nettun-fixture",
            ipv4 = "10.99.0.2/24",
            ipv6 = "fd00:99::2/64",
            mtu = 1400,
            dns = listOf("10.99.0.1", "fd00:99::1"),
            includeRoutes = listOf("0.0.0.0/0", "::/0"),
            excludeRoutes = listOf("192.168.0.0/16", "fd00:1::/64"),
            localNetwork = "tunnel",
            linux = LinuxConfig(routingTable = 4242, rulePriority = 4242, fwmark = 4242, bypassUids = listOf(1000, 1001), loosenRpFilter = false),
            windows = WindowsConfig(
                wintunPath = "C:\\nettun\\wintun.dll",
                dnsFilter = false,
                flushDnsCache = false,
                killSwitchAllow = listOf(KillSwitchAllow("tcp", 22), KillSwitchAllow("udp", 53)),
            ),
            reconnectMaxAttempts = 7,
            reconnectInitialBackoffMs = 250,
            reconnectMaxBackoffMs = 4000,
            split = SplitConfig(
                mode = "exclude",
                domains = listOf("bank.example", "*.corp.example"),
                prefixes = listOf("203.0.113.0/24", "2001:db8::/32"),
                upstream = listOf("9.9.9.9", "1.1.1.1:5353"),
                directUpstream = listOf("192.168.1.1"),
                firefoxCanary = false,
            ),
            killSwitch = true,
        )
        val got = JSONObject(config.toJson())
        assertTrue("toJson must produce the fixture\n got: $got\nwant: $want", want.similar(got))
    }
}
