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

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/** The expansion of `direct_upstream: "system"` a host performs before starting. */
class SystemResolversTest {
    private fun config(direct: String) =
        JSONObject("""{"dns":["10.85.0.1"],"split":{"mode":"exclude","domains":["a.example"],"upstream":["9.9.9.9"],"direct_upstream":$direct}}""")

    @Test
    fun replacesTheKeywordInPlaceKeepingOrderAndDroppingRepeats() {
        val cfg = config("""["1.1.1.1","system","9.9.9.9"]""")
        val used = SystemResolvers.expand(cfg, listOf("192.0.2.1", "9.9.9.9", "192.0.2.1"))
        assertEquals(listOf("192.0.2.1", "9.9.9.9", "192.0.2.1"), used)
        val direct = cfg.getJSONObject("split").getJSONArray("direct_upstream")
        assertEquals(listOf("1.1.1.1", "192.0.2.1", "9.9.9.9"), List(direct.length()) { direct.getString(it) })
    }

    @Test
    fun leavesConfigsWithoutTheKeywordAlone() {
        val cfg = config("""["1.1.1.1"]""")
        val before = cfg.toString()
        assertNull(SystemResolvers.expand(cfg, listOf("192.0.2.1")))
        assertEquals(before, cfg.toString())
        assertNull(SystemResolvers.expand(JSONObject("""{"dns":["10.85.0.1"]}"""), null))
    }

    @Test
    fun refusesWhenPrivateDnsIsActiveOrNothingIsKnown() {
        val e = assertThrows(IllegalStateException::class.java) { SystemResolvers.expand(config("""["system"]"""), null) }
        assert(e.message!!.contains("private DNS"))
        val e2 = assertThrows(IllegalStateException::class.java) { SystemResolvers.expand(config("""["system"]"""), emptyList()) }
        assert(e2.message!!.contains("no resolver"))
    }
}
