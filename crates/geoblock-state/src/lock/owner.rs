//! Contract: the owner line written into the lock file after acquisition (oracle `LockOwner`).
//! Inputs: `/proc/self/{stat,cgroup,exe}`, the boot id, the monotonic clock, the lock identity;
//! or the text of a lock file to parse.
//! Outputs: `LockOwner`; its line is Python `json.dumps(asdict(owner), sort_keys=True,
//! separators=(",", ":")) + "\n"` byte for byte (ASCII-escaped).
//! Invariants: an owner is only produced with every identity field non-empty (the oracle refuses
//! an incomplete identity); parsing applies the oracle's `_owner_from_text` rules: exactly the
//! eight keys, positive pid, positive inode, non-negative device, non-empty strings.
//! Must not: write files.

use std::path::Path;

use geoblock_core::canon::canonical_json;
use serde::{Deserialize, Serialize};

use crate::clock;
use crate::error::StateError;

/// Identity of the process holding (or that last held) the writer lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockOwner {
    pub pid: u32,
    pub proc_start_time: String,
    pub boot_id: String,
    pub executable: String,
    pub cgroup: String,
    pub acquired_monotonic_ns: u64,
    pub lock_dev: u64,
    pub lock_ino: u64,
}

fn read_trimmed(path: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Field 22 (`starttime`) of `/proc/self/stat`, as the oracle extracts it.
fn proc_start_time(stat: &str) -> Option<String> {
    let (_, rest) = stat.rsplit_once(") ")?;
    rest.split_whitespace().nth(19).map(str::to_owned)
}

impl LockOwner {
    /// The identity of this process for the lock with `identity = (dev, ino)`.
    pub(crate) fn current(identity: (u64, u64), lock_path: &Path) -> Result<Self, StateError> {
        let start = read_trimmed("/proc/self/stat").and_then(|stat| proc_start_time(&stat));
        let boot_id = read_trimmed("/proc/sys/kernel/random/boot_id");
        let executable = std::fs::canonicalize("/proc/self/exe")
            .or_else(|_| std::fs::read_link("/proc/self/exe"))
            .ok()
            .map(|path| path.to_string_lossy().into_owned())
            .filter(|text| !text.is_empty());
        let cgroup = read_trimmed("/proc/self/cgroup");
        let (Some(proc_start_time), Some(boot_id), Some(executable), Some(cgroup)) =
            (start, boot_id, executable, cgroup)
        else {
            return Err(StateError::unsafe_lock(
                lock_path,
                "complete process identity is unavailable",
            ));
        };
        Ok(Self {
            pid: std::process::id(),
            proc_start_time,
            boot_id,
            executable,
            cgroup,
            acquired_monotonic_ns: clock::monotonic_ns(),
            lock_dev: identity.0,
            lock_ino: identity.1,
        })
    }

    /// The exact bytes the oracle writes (including the trailing newline).
    pub(crate) fn line(&self, lock_path: &Path) -> Result<String, StateError> {
        let value = serde_json::to_value(self)
            .map_err(|_| StateError::unsafe_lock(lock_path, "lock owner is not serializable"))?;
        let mut text = canonical_json(&value);
        text.push('\n');
        Ok(text)
    }

    /// Oracle `_owner_from_text` plus the identity check of `read_lock_owner`.
    pub(crate) fn parse(text: &str, identity: (u64, u64)) -> Option<Self> {
        let owner: Self = serde_json::from_str(text).ok()?;
        let complete = [
            &owner.proc_start_time,
            &owner.boot_id,
            &owner.executable,
            &owner.cgroup,
        ]
        .iter()
        .all(|text| !text.is_empty());
        (complete
            && owner.pid > 0
            && owner.lock_ino > 0
            && (owner.lock_dev, owner.lock_ino) == identity)
            .then_some(owner)
    }
}

#[cfg(test)]
mod tests {
    use super::{LockOwner, proc_start_time};
    use std::path::Path;

    fn sample() -> LockOwner {
        LockOwner {
            pid: 12,
            proc_start_time: "345".to_owned(),
            boot_id: "b".to_owned(),
            executable: "/usr/bin/python3.14".to_owned(),
            cgroup: "0::/caf\u{e9}".to_owned(),
            acquired_monotonic_ns: 9,
            lock_dev: 2049,
            lock_ino: 77,
        }
    }

    #[test]
    fn line_is_python_compact_sorted_ascii_json() {
        assert_eq!(
            sample().line(Path::new("/l")).unwrap(),
            "{\"acquired_monotonic_ns\":9,\"boot_id\":\"b\",\"cgroup\":\"0::/caf\\u00e9\",\
             \"executable\":\"/usr/bin/python3.14\",\"lock_dev\":2049,\"lock_ino\":77,\
             \"pid\":12,\"proc_start_time\":\"345\"}\n"
        );
    }

    #[test]
    fn parse_round_trips_and_applies_the_oracle_rules() {
        let line = sample().line(Path::new("/l")).unwrap();
        assert_eq!(LockOwner::parse(&line, (2049, 77)), Some(sample()));
        assert_eq!(LockOwner::parse(&line, (2049, 78)), None, "inode mismatch");
        // The oracle's own regression: an empty proc_start_time is not an owner.
        let empty = "{\"acquired_monotonic_ns\":1,\"boot_id\":\"boot\",\"cgroup\":\"cg\",\
                     \"executable\":\"exe\",\"lock_dev\":1,\"lock_ino\":1,\"pid\":1,\
                     \"proc_start_time\":\"\"}";
        assert_eq!(LockOwner::parse(empty, (1, 1)), None);
        let extra = line.replace("{", "{\"x\":1,");
        assert_eq!(LockOwner::parse(&extra, (2049, 77)), None);
        let zero_pid = line.replace("\"pid\":12", "\"pid\":0");
        assert_eq!(LockOwner::parse(&zero_pid, (2049, 77)), None);
        assert_eq!(LockOwner::parse("", (2049, 77)), None);
    }

    #[test]
    fn start_time_survives_parentheses_in_comm() {
        let stat = "42 (a) b) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 777 19";
        assert_eq!(proc_start_time(stat).as_deref(), Some("777"));
    }

    #[test]
    fn current_identity_is_complete() {
        let owner = LockOwner::current((1, 2), Path::new("/l")).unwrap();
        assert_eq!(owner.pid, std::process::id());
        assert!(owner.proc_start_time.bytes().all(|b| b.is_ascii_digit()));
    }
}
