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
//! Thin wrappers over the IP Helper and Winsock calls the adapter needs: address
//! conversion, interface lookup, the routing table and the default-route search
//! shared by routing (exclude prefixes) and socket protection.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NOT_FOUND, NO_ERROR, WIN32_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToIndex, FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6, SOCKADDR_INET};

use crate::error::Error;

pub(crate) fn luid(value: u64) -> NET_LUID_LH {
    NET_LUID_LH { Value: value }
}

/// Read a `BOOLEAN` field the system filled in. windows-sys types them as `bool`,
/// which Rust may only ever observe as 0 or 1; the kernel is not bound by that, so
/// never let the compiler read these fields directly (or use them as a niche by
/// wrapping a system-filled struct in `Option` or `Result`).
#[allow(clippy::trivially_copy_pass_by_ref)] // by reference on purpose: passing by value would read the bool
pub(crate) fn flag(b: &bool) -> bool {
    // SAFETY: a bool is one byte; reading it as u8 is always valid.
    unsafe { *std::ptr::from_ref::<bool>(b).cast::<u8>() != 0 }
}

pub(crate) fn luid_value(luid: NET_LUID_LH) -> u64 {
    // SAFETY: both union variants are plain integers covering the same 64 bits.
    unsafe { luid.Value }
}

pub(crate) fn os_error(code: WIN32_ERROR) -> io::Error {
    io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
}

/// Routing error for a failed IP Helper call; access denied becomes a permission
/// error so hosts can tell "run elevated" from "the table changed under us".
pub(crate) fn routing_err(what: &str, code: WIN32_ERROR) -> Error {
    let msg = format!("{what}: {}", os_error(code));
    if code == ERROR_ACCESS_DENIED {
        Error::Permission(msg)
    } else {
        Error::Routing(msg)
    }
}

pub(crate) fn family_of(addr: IpAddr) -> ADDRESS_FAMILY {
    match addr {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    }
}

pub(crate) fn unspecified(family: ADDRESS_FAMILY) -> IpAddr {
    if family == AF_INET6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    }
}

pub(crate) fn sockaddr(addr: IpAddr) -> SOCKADDR_INET {
    let mut sa = SOCKADDR_INET::default();
    match addr {
        IpAddr::V4(v4) => {
            sa.Ipv4.sin_family = AF_INET;
            sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            sa.Ipv6.sin6_family = AF_INET6;
            sa.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    sa
}

pub(crate) fn ip_of(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family tag is the first field of every variant and is valid in a
    // zero-initialised union; the variant it names is the one the system filled in.
    unsafe {
        match sa.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sa.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

pub(crate) fn interface_index(luid_value: u64) -> io::Result<u32> {
    let mut index = 0u32;
    // SAFETY: both pointers reference live stack values of the right types.
    let rc = unsafe { ConvertInterfaceLuidToIndex(&luid(luid_value), &mut index) };
    if rc != NO_ERROR {
        return Err(os_error(rc));
    }
    Ok(index)
}

/// Fill `row` with the IP interface entry of one family. `false` when the family is
/// not bound to the interface (IPv6 disabled on the host, or the row not yet created).
pub(crate) fn interface_entry(
    luid_value: u64,
    family: ADDRESS_FAMILY,
    row: &mut MIB_IPINTERFACE_ROW,
) -> bool {
    *row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: luid(luid_value),
        ..Default::default()
    };
    // SAFETY: `row` is a live, fully initialised struct keyed by family and luid.
    let rc = unsafe { GetIpInterfaceEntry(row) };
    rc == NO_ERROR
}

/// Set the interface metric of one family, waiting up to `wait` for the row to
/// appear (Windows creates it asynchronously after the adapter). `Ok(false)` when it
/// never does, which means the family is disabled on the host.
pub(crate) fn set_interface_metric(
    luid_value: u64,
    family: ADDRESS_FAMILY,
    metric: u32,
    wait: Duration,
) -> io::Result<bool> {
    let deadline = Instant::now() + wait;
    let mut row = MIB_IPINTERFACE_ROW::default();
    while !interface_entry(luid_value, family, &mut row) {
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // Documented requirement of SetIpInterfaceEntry: the site prefix length must be
    // zero on input.
    row.SitePrefixLength = 0;
    row.UseAutomaticMetric = false;
    row.Metric = metric;
    // SAFETY: `row` came from GetIpInterfaceEntry and is still fully initialised.
    let rc = unsafe { SetIpInterfaceEntry(&mut row) };
    if rc != NO_ERROR {
        return Err(os_error(rc));
    }
    Ok(true)
}

/// A snapshot of the unicast routing table (one family, or both with `AF_UNSPEC`).
pub(crate) struct ForwardTable(*mut MIB_IPFORWARD_TABLE2);

impl ForwardTable {
    pub fn load(family: ADDRESS_FAMILY) -> io::Result<Self> {
        let mut table = std::ptr::null_mut();
        // SAFETY: on success the system allocates the table and we own it until
        // FreeMibTable in Drop.
        let rc = unsafe { GetIpForwardTable2(family, &mut table) };
        if rc != NO_ERROR || table.is_null() {
            return Err(os_error(if rc == NO_ERROR { ERROR_NOT_FOUND } else { rc }));
        }
        Ok(Self(table))
    }

    pub fn rows(&self) -> &[MIB_IPFORWARD_ROW2] {
        // SAFETY: the table is a valid allocation holding `NumEntries` rows laid out
        // contiguously after the header, which is how the system defines it.
        unsafe {
            let n = (*self.0).NumEntries as usize;
            let first = std::ptr::addr_of!((*self.0).Table).cast::<MIB_IPFORWARD_ROW2>();
            std::slice::from_raw_parts(first, n)
        }
    }
}

impl Drop for ForwardTable {
    fn drop(&mut self) {
        // SAFETY: the pointer came from GetIpForwardTable2 and is freed exactly once.
        unsafe { FreeMibTable(self.0.cast()) }
    }
}

/// Whether `prefix/len` contains `ip`. Addresses of different families never match.
fn covers(prefix: IpAddr, len: u8, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (IpAddr::V4(p), IpAddr::V4(a)) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(len.min(32)))
                .unwrap_or(0);
            u32::from(p) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(p), IpAddr::V6(a)) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(len.min(128)))
                .unwrap_or(0);
            u128::from(p) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

/// The route the system would take to `dest` among `routes` (prefix, prefix
/// length, metric, interface index): the longest prefix containing it, the lowest
/// metric among equals. Returns the interface index.
fn best_route(routes: impl Iterator<Item = (IpAddr, u8, u32, u32)>, dest: IpAddr) -> Option<u32> {
    routes
        .filter(|&(prefix, len, _, _)| covers(prefix, len, dest))
        .max_by_key(|&(_, len, metric, _)| (len, std::cmp::Reverse(metric)))
        .map(|(_, _, _, index)| index)
}

/// The index of the interface a packet to `dest` leaves by when `skip_luid` (the
/// device nettun created, which captures everything) is left out of the routing
/// table: what the Linux main table answers for a marked socket. `None` when no
/// route on a connected interface leads there.
pub(crate) fn interface_towards(dest: IpAddr, skip_luid: u64) -> io::Result<Option<u32>> {
    let family = if dest.is_ipv4() { AF_INET } else { AF_INET6 };
    let table = ForwardTable::load(family)?;
    let mut iface = MIB_IPINTERFACE_ROW::default();
    let routes = table.rows().iter().filter_map(|row| {
        let luid = luid_value(row.InterfaceLuid);
        if flag(&row.Loopback) || luid == skip_luid {
            return None;
        }
        let prefix = ip_of(&row.DestinationPrefix.Prefix)?;
        let len = row.DestinationPrefix.PrefixLength;
        // Checked before the interface is queried: most rows do not lead to `dest`.
        if !covers(prefix, len, dest) {
            return None;
        }
        if !interface_entry(luid, family, &mut iface) || !flag(&iface.Connected) {
            return None;
        }
        let metric = row.Metric.saturating_add(iface.Metric);
        Some((prefix, len, metric, row.InterfaceIndex))
    });
    Ok(best_route(routes, dest))
}

/// A default route on a physical interface: where traffic goes when nettun does not
/// capture it, and where protected sockets are bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DefaultRoute {
    pub luid: u64,
    pub index: u32,
    pub next_hop: IpAddr,
    pub metric: u32,
}

/// The lowest-metric default route of `family` on any connected interface other
/// than `skip_luid` (the device nettun created). `None` when the host has no way
/// out for that family.
pub(crate) fn default_route(
    family: ADDRESS_FAMILY,
    skip_luid: u64,
) -> io::Result<Option<DefaultRoute>> {
    let table = ForwardTable::load(family)?;
    let mut best: Option<DefaultRoute> = None;
    let mut iface = MIB_IPINTERFACE_ROW::default();
    for row in table.rows() {
        if row.DestinationPrefix.PrefixLength != 0 || flag(&row.Loopback) {
            continue;
        }
        let luid = luid_value(row.InterfaceLuid);
        if luid == skip_luid {
            continue;
        }
        let Some(next_hop) = ip_of(&row.NextHop) else {
            continue;
        };
        if !interface_entry(luid, family, &mut iface) || !flag(&iface.Connected) {
            continue;
        }
        let metric = row.Metric.saturating_add(iface.Metric);
        if best.is_none_or(|b| metric < b.metric) {
            best = Some(DefaultRoute {
                luid,
                index: row.InterfaceIndex,
                next_hop,
                metric,
            });
        }
    }
    Ok(best)
}

#[cfg(test)]
mod tests {
    use super::{best_route, covers};
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
    }

    #[test]
    fn a_prefix_covers_its_addresses_and_no_other_family() {
        assert!(covers(ip("0.0.0.0"), 0, ip("203.0.113.7")));
        assert!(covers(ip("10.20.0.0"), 16, ip("10.20.255.1")));
        assert!(!covers(ip("10.20.0.0"), 16, ip("10.21.0.1")));
        assert!(covers(ip("10.20.0.5"), 32, ip("10.20.0.5")));
        assert!(covers(ip("::"), 0, ip("2001:db8::1")));
        assert!(covers(ip("2001:db8::"), 32, ip("2001:db8:1::1")));
        assert!(!covers(ip("2001:db8::"), 32, ip("2001:db9::1")));
        assert!(!covers(ip("0.0.0.0"), 0, ip("2001:db8::1")));
    }

    #[test]
    fn the_longest_prefix_wins_then_the_lowest_metric() {
        // The default route on interface 4, a second network on interface 9, and
        // the same network again on interface 11 at a worse metric.
        let routes = [
            (ip("0.0.0.0"), 0, 25, 4),
            (ip("10.20.0.0"), 16, 300, 9),
            (ip("10.20.0.0"), 16, 400, 11),
        ];
        assert_eq!(best_route(routes.into_iter(), ip("10.20.3.4")), Some(9));
        assert_eq!(best_route(routes.into_iter(), ip("203.0.113.7")), Some(4));
        assert_eq!(best_route(routes.into_iter(), ip("2001:db8::1")), None);
    }
}
