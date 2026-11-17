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
//! Reverse-path filtering, loosened for the session where it is strict.
//!
//! With `rp_filter=1` the kernel drops a packet unless a route back to its source
//! leaves through the interface it arrived on. That lookup carries neither the
//! mark nor the owner of the socket the packet is for, so it follows the capture
//! rule into the device: every reply to a socket that bypasses the tunnel (a
//! protected one, a bypass user's) is dropped and the tunnel carries nothing.
//! Loose mode (2) only asks that the source be reachable through some interface,
//! which the capture rule satisfies.
//!
//! The effective setting of an interface is the higher of `conf/all` and its
//! own, so writing 2 to `conf/all` loosens all of them, present and future, and
//! one value is all there is to restore. It is recorded under `/run` first (root
//! only, gone at reboot like the setting) and put back at stop, or at the next
//! start or cleanup after a crash.

use std::path::Path;

use tracing::{debug, info, warn};

const CONF: &str = "/proc/sys/net/ipv4/conf";
const RECORD: &str = "/run/nettun/rp_filter";
const STRICT: u8 = 1;
const LOOSE: u8 = 2;

/// The setting was loosened for this session; [`RpFilter::restore`] puts it back.
pub(crate) struct RpFilter(());

fn read(path: &Path) -> Option<u8> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn all(conf: &Path) -> std::path::PathBuf {
    conf.join("all").join("rp_filter")
}

/// Whether some interface other than loopback filters strictly, or a new one
/// would (`default`), given `conf/all`.
fn strict_somewhere(conf: &Path, all: u8) -> bool {
    if all >= LOOSE {
        return false;
    }
    if all == STRICT {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(conf) else {
        return false;
    };
    entries.flatten().any(|e| {
        let name = e.file_name();
        name != "all" && name != "lo" && read(&e.path().join("rp_filter")) == Some(STRICT)
    })
}

/// Put back the setting a run that did not stop cleanly left loosened. Called at
/// every start and by cleanup. Returns whether there was something to put back.
pub(crate) fn restore_stale() -> bool {
    restore_at(Path::new(CONF), Path::new(RECORD))
}

fn restore_at(conf: &Path, record: &Path) -> bool {
    let Some(original) = read(record) else {
        return false;
    };
    let all = all(conf);
    // Only undo our own change: if something else set another value since, that
    // is the value the system should keep.
    if read(&all) == Some(LOOSE) {
        match std::fs::write(&all, original.to_string()) {
            Ok(()) => info!(rp_filter = original, "reverse-path filtering restored"),
            Err(e) => warn!(error = %e, "could not restore reverse-path filtering"),
        }
    } else {
        debug!("reverse-path filtering was changed by something else; left as it is");
    }
    if let Err(e) = std::fs::remove_file(record) {
        warn!(error = %e, "could not remove {}", record.display());
    }
    true
}

impl RpFilter {
    /// Loosen reverse-path filtering if it is strict anywhere. `None` when there
    /// was nothing to do, or when it could not be done, which is logged: the
    /// tunnel then comes up and carries nothing until the host changes the
    /// setting itself.
    pub fn apply() -> Option<Self> {
        Self::apply_at(Path::new(CONF), Path::new(RECORD))
    }

    fn apply_at(conf: &Path, record: &Path) -> Option<Self> {
        let all_path = all(conf);
        let original = read(&all_path)?;
        if !strict_somewhere(conf, original) {
            return None;
        }
        // The record first: a crash after the change must find it.
        let recorded = record
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(record, original.to_string()));
        if let Err(e) = recorded {
            warn!(error = %e, "strict reverse-path filtering left in place, its original value could not be recorded at {}; replies to sockets outside the tunnel will be dropped", record.display());
            return None;
        }
        if let Err(e) = std::fs::write(&all_path, LOOSE.to_string()) {
            warn!(error = %e, "could not loosen strict reverse-path filtering; replies to sockets outside the tunnel will be dropped");
            let _ = std::fs::remove_file(record);
            return None;
        }
        info!(
            was = original,
            "reverse-path filtering loosened for the session (net.ipv4.conf.all.rp_filter=2)"
        );
        Some(RpFilter(()))
    }

    /// Put the original setting back.
    pub fn restore(self) {
        let RpFilter(()) = self;
        restore_stale();
    }
}

/// Say that filtering is strict and stays so, for `linux.loosen_rp_filter: false`.
pub(crate) fn warn_if_strict() {
    let conf = Path::new(CONF);
    if read(&all(conf)).is_some_and(|all| strict_somewhere(conf, all)) {
        warn!(
            "reverse-path filtering is strict (rp_filter=1) and linux.loosen_rp_filter is off: \
             replies to sockets outside the tunnel will be dropped"
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A fake `/proc/sys/net/ipv4/conf` with the given `rp_filter` values.
    fn conf(values: &[(&str, u8)]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nettun-rpfilter-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        for (name, value) in values {
            std::fs::create_dir_all(dir.join(name)).unwrap();
            std::fs::write(dir.join(name).join("rp_filter"), format!("{value}\n")).unwrap();
        }
        dir
    }

    fn value(conf: &Path, name: &str) -> u8 {
        read(&conf.join(name).join("rp_filter")).unwrap()
    }

    #[test]
    fn strict_filtering_is_loosened_and_restored() {
        let dir = conf(&[("all", 1), ("default", 1), ("lo", 0), ("eth0", 1)]);
        let record = dir.join("run").join("rp_filter");
        let _session = RpFilter::apply_at(&dir, &record).unwrap();
        assert_eq!(value(&dir, "all"), 2);
        assert_eq!(value(&dir, "eth0"), 1, "only conf/all is written");
        assert_eq!(read(&record), Some(1));
        assert!(restore_at(&dir, &record));
        assert_eq!(value(&dir, "all"), 1);
        assert!(!record.exists());
        assert!(!restore_at(&dir, &record), "nothing left to restore");
    }

    #[test]
    fn one_strict_interface_is_enough_and_loopback_is_not() {
        let dir = conf(&[("all", 0), ("default", 0), ("lo", 1), ("eth0", 2)]);
        let record = dir.join("record");
        assert!(RpFilter::apply_at(&dir, &record).is_none());
        assert!(!record.exists());
        std::fs::write(dir.join("eth0").join("rp_filter"), "1").unwrap();
        assert!(RpFilter::apply_at(&dir, &record).is_some());
        assert_eq!(value(&dir, "all"), 2);
        assert_eq!(read(&record), Some(0));
    }

    #[test]
    fn loose_everywhere_is_left_alone() {
        let dir = conf(&[("all", 2), ("default", 1), ("eth0", 1)]);
        let record = dir.join("record");
        assert!(RpFilter::apply_at(&dir, &record).is_none());
        assert_eq!(value(&dir, "all"), 2);
    }

    #[test]
    fn a_value_set_by_something_else_is_kept() {
        let dir = conf(&[("all", 1), ("eth0", 1)]);
        let record = dir.join("record");
        let _session = RpFilter::apply_at(&dir, &record).unwrap();
        // The process dies; an administrator then turns filtering off.
        std::fs::write(dir.join("all").join("rp_filter"), "0").unwrap();
        assert!(restore_at(&dir, &record));
        assert_eq!(value(&dir, "all"), 0);
        assert!(!record.exists());
    }
}
