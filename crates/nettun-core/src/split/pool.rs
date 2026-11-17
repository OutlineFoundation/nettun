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
//! given; an address names at most one name. When the range is exhausted the
//! oldest allocation is reused.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use parking_lot::Mutex;

pub(crate) struct Pool {
    base: u32,
    size: u32,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    next: u32,
    by_offset: HashMap<u32, String>,
    by_name: HashMap<String, u32>,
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
        }
    }

    /// The address of `name`, allocating one on first use.
    pub fn assign(&self, name: &str) -> Ipv4Addr {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut inner = self.inner.lock();
        if let Some(&offset) = inner.by_name.get(&name) {
            return Ipv4Addr::from(self.base + offset);
        }
        let offset = inner.next;
        inner.next = (inner.next + 1) % self.size;
        if let Some(old) = inner.by_offset.insert(offset, name.clone()) {
            inner.by_name.remove(&old);
        }
        inner.by_name.insert(name, offset);
        Ipv4Addr::from(self.base + offset)
    }

    /// The name mapped to `ip`, if any.
    pub fn name_of(&self, ip: Ipv4Addr) -> Option<String> {
        let offset = u32::from(ip).checked_sub(self.base)?;
        if offset >= self.size {
            return None;
        }
        self.inner.lock().by_offset.get(&offset).cloned()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn names_keep_their_address_and_addresses_name_one_name() {
        let pool = Pool::new("198.18.0.0/15".parse().unwrap());
        let a = pool.assign("a.example");
        let b = pool.assign("b.example");
        assert_ne!(a, b);
        assert_eq!(pool.assign("A.example."), a);
        assert_eq!(pool.name_of(a).as_deref(), Some("a.example"));
        assert_eq!(pool.name_of(Ipv4Addr::new(198, 19, 255, 254)), None);
        assert_eq!(pool.name_of(Ipv4Addr::new(10, 0, 0, 1)), None);
    }

    #[test]
    fn exhaustion_reuses_the_oldest_slot() {
        let pool = Pool::new("198.18.0.0/30".parse().unwrap()); // base .2, one slot
        let a = pool.assign("a.example");
        let b = pool.assign("b.example");
        assert_eq!(a, b);
        assert_eq!(pool.name_of(a).as_deref(), Some("b.example"));
    }
}
