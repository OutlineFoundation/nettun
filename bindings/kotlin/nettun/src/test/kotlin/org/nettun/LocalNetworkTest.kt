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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** The routes a host adds to keep the local network out of the device. */
class LocalNetworkTest {
    @Test
    fun onlyOnLinkPrefixesInsideAPrivateRangeAreLocal() {
        val onLink = listOf(
            "192.168.1.0/24",
            "192.168.1.0/24", // repeated
            "10.0.2.15/24", // host bits set
            "fe80::/64",
            "fd00:1::/64",
            "0.0.0.0/1", // what a hostile network hands out
            "8.8.8.0/24",
            "128.0.0.0/1",
            "0.0.0.0/0",
            "2001:db8::/32",
            "100.64.0.0/10", // carrier-grade NAT is not a local network
        )
        assertEquals(
            listOf("192.168.1.0/24", "10.0.2.0/24", "fe80:0:0:0:0:0:0:0/64", "fd00:1:0:0:0:0:0:0/64"),
            LocalNetwork.local(onLink),
        )
    }

    @Test
    fun aPrefixIsTakenOutOfTheRoutesThatContainIt() {
        assertEquals(
            listOf("0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/9", "192.128.0.0/11", "192.160.0.0/13", "192.169.0.0/16",
                "192.170.0.0/15", "192.172.0.0/14", "192.176.0.0/12", "192.192.0.0/10", "193.0.0.0/8", "194.0.0.0/7",
                "196.0.0.0/6", "200.0.0.0/5", "208.0.0.0/4", "224.0.0.0/3").sorted(),
            LocalNetwork.subtract(listOf("0.0.0.0/0"), listOf("192.168.0.0/16")).sorted(),
        )
    }

    @Test
    fun whatIsLeftCoversEverythingButTheExcludedPrefixes() {
        val left = LocalNetwork.subtract(listOf("0.0.0.0/0", "::/0"), listOf("192.168.1.0/24", "10.0.0.0/8", "fd00:1::/64"))
        // Sizes add up: the whole space minus what was taken out, family by family.
        val v4 = left.filter { '.' in it }.sumOf { 1L shl (32 - it.substringAfter('/').toInt()) }
        assertEquals((1L shl 32) - (1L shl 8) - (1L shl 24), v4)
        val v6 = left.filter { ':' in it }.map { it.substringAfter('/').toInt() }.sorted()
        assertEquals((1..64).toList(), v6)
        // And nothing left overlaps an excluded prefix.
        for (e in listOf("192.168.1.0/24", "10.0.0.0/8", "fd00:1::/64")) {
            assertEquals(left, LocalNetwork.subtract(left, listOf(e)))
        }
    }

    @Test
    fun routesThatDoNotMeetAreLeftAlone() {
        assertEquals(listOf("203.0.113.0/24"), LocalNetwork.subtract(listOf("203.0.113.9/24"), listOf("192.168.0.0/16", "fd00::/8")))
        assertEquals(emptyList<String>(), LocalNetwork.subtract(listOf("192.168.1.0/24"), listOf("192.168.0.0/16")))
        assertEquals(listOf("192.0.2.0/32"), LocalNetwork.subtract(listOf("192.0.2.0/31"), listOf("192.0.2.1")))
    }

    @Test
    fun namesAndBadLengthsAreRefused() {
        assertThrows(IllegalArgumentException::class.java) { LocalNetwork.subtract(listOf("example.com/24"), emptyList()) }
        assertThrows(IllegalArgumentException::class.java) { LocalNetwork.subtract(listOf("10.0.0.0/33"), emptyList()) }
        assertThrows(IllegalArgumentException::class.java) { LocalNetwork.local(listOf("10.0.0.0/x")) }
    }
}
