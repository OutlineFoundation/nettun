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
//! The synthetic address pool: a name gets one address for the life of the
//! tunnel, reconnects included, since applications keep the addresses they were
//! given; an address names at most one name.
//!
//! When every address has been handed out, the one unused for the longest is
//! given to the new name, and only if nothing can still hold it: no flow is
//! open to it and it was neither answered nor connected to within [`HOLD`].
//! Otherwise the new name gets none, and the resolver answers SERVFAIL: an
//! application told "try again" is better off than one whose next connection
//! to an address it was given reaches another name.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use parking_lot::Mutex;
use tracing::warn;

/// How long after its last answer or flow an address still belongs to its name.
/// Well past the TTL of a synthetic answer, for the applications and resolver
/// caches that keep an address longer than they were told to.
pub(crate) const HOLD: Duration = Duration::from_secs(600);

pub(crate) struct Pool {
    base: u32,
    size: u32,
    inner: Mutex<Inner>,
    /// Whether exhaustion was reported; once per tunnel is enough.
    warned: AtomicBool,
}

#[derive(Default)]
struct Inner {
    /// The first offset never handed out.
    fresh: u32,
    slots: HashMap<u32, Slot>,
    by_name: HashMap<String, u32>,
    /// The slots without an open flow, least recently used first.
    idle: BTreeMap<u64, u32>,
    seq: u64,
}

struct Slot {
    name: String,
    /// Key in `idle` while `flows` is zero.
    seq: u64,
    /// When it was last answered, or last had a flow.
    used: Instant,
    flows: u32,
}

impl Inner {
    /// Mark the idle slot at `offset` as used at `now`.
    fn touch(&mut self, offset: u32, now: Instant) {
        self.seq += 1;
        let seq = self.seq;
        if let Some(slot) = self.slots.get_mut(&offset) {
            slot.used = slot.used.max(now);
            if slot.flows == 0 {
                self.idle.remove(&slot.seq);
                self.idle.insert(seq, offset);
            }
            slot.seq = seq;
        }
    }
}

/// An open flow to a synthetic address: the address keeps its name while this
/// lives.
pub(crate) struct Lease {
    pool: Arc<Pool>,
    offset: u32,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut inner = self.pool.inner.lock();
        let Some(slot) = inner.slots.get_mut(&self.offset) else {
            return;
        };
        slot.flows = slot.flows.saturating_sub(1);
        if slot.flows == 0 {
            inner.touch(self.offset, Instant::now());
        }
    }
}

impl Pool {
    pub fn new(range: Ipv4Net) -> Self {
        // Skip the network address and the first host: some stacks treat .0 and
        // .1 of a range specially, and the gateway of a /15 is nobody's business.
        let base = u32::from(range.network()) + 2;
        let size = u32::from(range.broadcast()) - base;
        Self {
            base,
            size,
            inner: Mutex::new(Inner::default()),
            warned: AtomicBool::new(false),
        }
    }

    /// The address of `name`, allocating one on first use. `None` when every
    /// address is still held by another name.
    pub fn assign(&self, name: &str) -> Option<Ipv4Addr> {
        self.assign_at(name, Instant::now())
    }

    fn assign_at(&self, name: &str, now: Instant) -> Option<Ipv4Addr> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut inner = self.inner.lock();
        if let Some(&offset) = inner.by_name.get(&name) {
            inner.touch(offset, now);
            return Some(Ipv4Addr::from(self.base + offset));
        }
        let offset = if inner.fresh < self.size {
            inner.fresh += 1;
            inner.fresh - 1
        } else {
            let free = inner
                .idle
                .first_key_value()
                .map(|(&seq, &offset)| (seq, offset));
            let reusable = free.filter(|(_, offset)| {
                inner
                    .slots
                    .get(offset)
                    .is_some_and(|s| now.saturating_duration_since(s.used) >= HOLD)
            });
            let Some((seq, offset)) = reusable else {
                if !self.warned.swap(true, Ordering::Relaxed) {
                    warn!(
                        addresses = self.size,
                        "every synthetic address is in use; names without one get SERVFAIL"
                    );
                }
                return None;
            };
            inner.idle.remove(&seq);
            if let Some(old) = inner.slots.remove(&offset) {
                inner.by_name.remove(&old.name);
            }
            offset
        };
        inner.seq += 1;
        let seq = inner.seq;
        inner.idle.insert(seq, offset);
        inner.slots.insert(
            offset,
            Slot {
                name: name.clone(),
                seq,
                used: now,
                flows: 0,
            },
        );
        inner.by_name.insert(name, offset);
        Some(Ipv4Addr::from(self.base + offset))
    }

    /// The name mapped to `ip`, if any, for a flow opening to it: the address
    /// is not given to another name while the lease lives.
    pub fn lease(self: &Arc<Self>, ip: Ipv4Addr) -> Option<(String, Lease)> {
        let offset = u32::from(ip).checked_sub(self.base)?;
        let mut inner = self.inner.lock();
        let slot = inner.slots.get_mut(&offset)?;
        slot.flows += 1;
        let (name, seq) = (slot.name.clone(), slot.seq);
        inner.idle.remove(&seq);
        Some((
            name,
            Lease {
                pool: self.clone(),
                offset,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn pool(range: &str) -> Arc<Pool> {
        Arc::new(Pool::new(range.parse().unwrap()))
    }

    fn name_of(pool: &Arc<Pool>, ip: Ipv4Addr) -> Option<String> {
        pool.lease(ip).map(|(name, _)| name)
    }

    #[test]
    fn names_keep_their_address_and_addresses_name_one_name() {
        let pool = pool("198.18.0.0/15");
        let a = pool.assign("a.example").unwrap();
        let b = pool.assign("b.example").unwrap();
        assert_ne!(a, b);
        assert_eq!(pool.assign("A.example."), Some(a));
        assert_eq!(name_of(&pool, a).as_deref(), Some("a.example"));
        assert_eq!(name_of(&pool, Ipv4Addr::new(198, 19, 255, 254)), None);
        assert_eq!(name_of(&pool, Ipv4Addr::new(10, 0, 0, 1)), None);
    }

    #[test]
    fn an_address_is_not_reassigned_while_it_may_be_held() {
        let pool = pool("198.18.0.0/30"); // base .2, one slot
        let t0 = Instant::now();
        let a = pool.assign_at("a.example", t0).unwrap();
        // Just answered: an application may connect to it any moment.
        assert_eq!(pool.assign_at("b.example", t0 + HOLD / 2), None);
        assert_eq!(name_of(&pool, a).as_deref(), Some("a.example"));
        // Asked for again, which holds it for another period.
        assert_eq!(pool.assign_at("a.example", t0 + HOLD / 2), Some(a));
        assert_eq!(pool.assign_at("b.example", t0 + HOLD), None);
        // Unused for the whole period: it goes to the new name.
        assert_eq!(pool.assign_at("b.example", t0 + HOLD * 2), Some(a));
        assert_eq!(name_of(&pool, a).as_deref(), Some("b.example"));
        // And the old name competes for it like any other.
        assert_eq!(pool.assign_at("a.example", t0 + HOLD * 2), None);
    }

    #[test]
    fn an_address_with_an_open_flow_is_never_reassigned() {
        let pool = pool("198.18.0.0/30");
        let t0 = Instant::now();
        let a = pool.assign_at("a.example", t0).unwrap();
        let (_, first) = pool.lease(a).unwrap();
        let (_, second) = pool.lease(a).unwrap();
        let later = t0 + HOLD * 100;
        assert_eq!(pool.assign_at("b.example", later), None);
        drop(first);
        assert_eq!(pool.assign_at("b.example", later), None);
        // The last flow closing counts as a use, at the time it closes.
        drop(second);
        assert_eq!(pool.assign_at("b.example", Instant::now() + HOLD / 2), None);
        assert_eq!(
            pool.assign_at("b.example", Instant::now() + HOLD * 2),
            Some(a)
        );
    }

    #[test]
    fn exhaustion_reuses_the_address_unused_for_the_longest() {
        let pool = pool("198.18.0.0/29"); // base .2, five slots
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let addrs: Vec<_> = (0..5u32)
            .map(|i| {
                pool.assign_at(&format!("n{i}.example"), t0 + s * i)
                    .unwrap()
            })
            .collect();
        // n0 is asked for again and n1 connected to: n2 is now the oldest.
        pool.assign_at("n0.example", t0 + s * 10).unwrap();
        let flow = pool.lease(addrs[1]).unwrap();
        let later = t0 + HOLD * 2;
        assert_eq!(pool.assign_at("new.example", later), Some(addrs[2]));
        assert_eq!(pool.assign_at("newer.example", later), Some(addrs[3]));
        assert_eq!(pool.assign_at("newest.example", later), Some(addrs[4]));
        assert_eq!(pool.assign_at("last.example", later), Some(addrs[0]));
        // Only the address with the flow is left, and it stays.
        assert_eq!(pool.assign_at("none.example", later), None);
        assert_eq!(flow.0, "n1.example");
    }
}
