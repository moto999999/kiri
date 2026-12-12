//! Daemon-side recovery supervisor for a restore attempt whose
//! agent/guardian ownership chain was lost (M2.22 §4).
//!
//! The agent's guardian (M2.20 C3) is the first responder on agent
//! loss while it lives. This module is the daemon-owned fallback for
//! the narrower fault the guardian cannot cover: agent **and**
//! guardian both gone while the daemon itself survives, with a
//! restored tree or a CRIU helper possibly still alive.
//!
//! Trust rules (fail closed, never invent ownership):
//! - The cgroup to act on is identified only by the identity the
//!   *agent reported at preparation* (protocol 22: path + stat
//!   dev/ino + leaf name) and the daemon persisted in the restore
//!   intent. Nothing here derives a path from a manifest, a caller,
//!   or an attempt id alone, and a directory recreated at the same
//!   path (different ino/dev) is refused.
//! - Freeze comes before any kill, and cleanup is claimed only
//!   after a fresh proof: `cgroup.events` not populated,
//!   `cgroup.procs` empty, and every pid observed in the attempt
//!   cgroup gone by (pid, starttime) identity (a zombie counts as
//!   gone: it cannot act). Any doubt is `Unproven`, and the caller
//!   keeps the intent `Degraded` with resources retained.
//! - The daemon can only act where it shares the kernel/cgroupfs
//!   with the agent (Linux host-process mode — including the
//!   disposable-VM lab, where daemon and agent run in one guest).
//!   In VM mode the guest cgroup path simply does not resolve (or
//!   resolves with a foreign dev/ino) on the host, the identity
//!   check fails, and the outcome stays `Unproven`: there the outer
//!   boundary remains guest-init death / unit supervision, exactly
//!   as documented for M2.20 simultaneous loss. This module never
//!   claims recovery it cannot prove.
//!
//! Residual boundary, shared with the agent census (M2.20 §9): a
//! helper that escaped the destination cgroup *before* the daemon's
//! first snapshot and left no pid in the cgroup cannot be enumerated
//! here. The snapshot is taken before the freeze/kill, immediately
//! at link-loss handling, to minimise that window.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The persisted destination-cgroup identity of one restore attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptIdentity {
    pub attempt_id: String,
    pub cgroup_name: String,
    pub cgroup_path: PathBuf,
    pub cgroup_ino: u64,
    pub cgroup_dev: u64,
}

impl AttemptIdentity {
    /// Builds the identity from a durable intent's recorded fields.
    /// `None` when preparation never reported a cgroup (nothing for
    /// the daemon to prove ownership of).
    pub fn from_intent(
        attempt_id: &str,
        cgroup_name: &str,
        cgroup_path: &str,
        cgroup_ino: u64,
        cgroup_dev: u64,
    ) -> Option<AttemptIdentity> {
        if attempt_id.is_empty()
            || cgroup_name.is_empty()
            || cgroup_path.is_empty()
            || cgroup_ino == 0
            || cgroup_dev == 0
        {
            return None;
        }
        Some(AttemptIdentity {
            attempt_id: attempt_id.to_string(),
            cgroup_name: cgroup_name.to_string(),
            cgroup_path: PathBuf::from(cgroup_path),
            cgroup_ino,
            cgroup_dev,
        })
    }
}

/// Filesystem seam for the supervisor (production: real cgroupfs;
/// tests: an in-memory fake tree).
pub trait AttemptCgroupOps: Send + Sync {
    /// (dev, ino) of the directory at `path`, if it stat's as a dir.
    fn identity(&self, path: &Path) -> Option<(u64, u64)>;
    /// Freeze the cgroup (`cgroup.freeze = 1`).
    fn freeze(&self, path: &Path) -> io::Result<()>;
    /// Whether the cgroup currently reports frozen (best effort).
    fn frozen(&self, path: &Path) -> Option<bool>;
    /// `cgroup.kill = 1`: SIGKILL every member.
    fn kill(&self, path: &Path) -> io::Result<()>;
    /// Current member pids (`cgroup.procs`).
    fn procs(&self, path: &Path) -> io::Result<Vec<u32>>;
    /// `populated` from `cgroup.events` (None = unreadable).
    fn populated(&self, path: &Path) -> Option<bool>;
    /// `(starttime, is_zombie)` for a live-or-zombie pid, if readable.
    fn proc_identity(&self, pid: u32) -> Option<(u64, bool)>;
}

/// Production ops over the real cgroupfs. Only meaningful where the
/// daemon shares the agent's kernel (host-process mode); elsewhere
/// every call simply finds nothing and the identity check fails.
pub struct RealAttemptCgroupOps;

impl AttemptCgroupOps for RealAttemptCgroupOps {
    fn identity(&self, path: &Path) -> Option<(u64, u64)> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let md = std::fs::metadata(path).ok()?;
            if !md.is_dir() {
                return None;
            }
            Some((md.dev(), md.ino()))
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            None
        }
    }

    fn freeze(&self, path: &Path) -> io::Result<()> {
        std::fs::write(path.join("cgroup.freeze"), "1")
    }

    fn frozen(&self, path: &Path) -> Option<bool> {
        let events = std::fs::read_to_string(path.join("cgroup.events")).ok()?;
        events.lines().any(|l| l == "frozen 1").then_some(true).or(Some(false))
    }

    fn kill(&self, path: &Path) -> io::Result<()> {
        std::fs::write(path.join("cgroup.kill"), "1")
    }

    fn procs(&self, path: &Path) -> io::Result<Vec<u32>> {
        let text = std::fs::read_to_string(path.join("cgroup.procs"))?;
        Ok(text
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
            .collect())
    }

    fn populated(&self, path: &Path) -> Option<bool> {
        let events = std::fs::read_to_string(path.join("cgroup.events")).ok()?;
        for line in events.lines() {
            if let Some(v) = line.strip_prefix("populated ") {
                return Some(v.trim() == "1");
            }
        }
        None
    }

    fn proc_identity(&self, pid: u32) -> Option<(u64, bool)> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // comm is parenthesised and may contain spaces/parens: fields
        // after the last ')' are state, ppid, ..., starttime (field 22).
        let rest = stat.rsplit_once(')')?.1;
        let mut fields = rest.split_whitespace();
        let state = fields.next()?;
        let _ppid = fields.next()?;
        // starttime is overall field 22; after comm it is the 20th
        // field of the remainder (state is field 3).
        let starttime: u64 = fields.nth(17)?.parse().ok()?;
        Some((starttime, state == "Z"))
    }
}

/// Outcome of one supervisor run. Only `ProvenEmpty` may release
/// intent resources; everything else keeps them retained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    /// Identity matched, froze, killed, and a fresh proof shows no
    /// process of the attempt remains anywhere it was observed.
    ProvenEmpty { members_seen: usize },
    /// The path at the recorded location is not the recorded cgroup
    /// (removed/recreated, or not visible from this daemon at all):
    /// refused to act on it.
    IdentityMismatch,
    /// Identity matched but termination could not be proven within
    /// the grace window (or the census was unreadable at some point).
    Unproven { reason: String },
}

/// The supervisor run, operating only through `ops`.
///
/// Steps: verify identity → snapshot members (pid + starttime) →
/// freeze → verify frozen if readable → give a surviving guardian
/// the grace window (it is already SIGSTOP-first killing; daemon
/// freeze is idempotent with its own) → `cgroup.kill` if still
/// populated → re-verify identity → proof loop (populated=0,
/// procs empty, every snapshotted pid gone by identity). A member
/// that escaped the cgroup but was in the snapshot is still tracked
/// by (pid, starttime) until proven gone; it is never killed by
/// pid — only the verified cgroup is written to, so an unrelated
/// workload's cgroup can never be frozen or killed here.
pub fn recover_attempt(
    identity: &AttemptIdentity,
    ops: &dyn AttemptCgroupOps,
    grace: Duration,
    poll: Duration,
) -> RecoveryOutcome {
    let path = &identity.cgroup_path;
    // Leaf-name binding: the recorded path must end in the recorded
    // leaf, which the daemon generated as restore-<attempt>. A path
    // whose leaf disagrees was not recorded for this attempt.
    if path.file_name().and_then(|n| n.to_str()) != Some(identity.cgroup_name.as_str())
        || identity.cgroup_name != format!("restore-{}", identity.attempt_id)
    {
        return RecoveryOutcome::IdentityMismatch;
    }
    if ops.identity(path) != Some((identity.cgroup_dev, identity.cgroup_ino)) {
        return RecoveryOutcome::IdentityMismatch;
    }
    // Snapshot before freezing: escaping members are still members
    // at this instant and get tracked by identity below.
    let snapshot = match ops.procs(path) {
        Ok(pids) => pids
            .into_iter()
            .filter_map(|pid| ops.proc_identity(pid).map(|(start, _)| (pid, start)))
            .collect::<Vec<(u32, u64)>>(),
        Err(e) => {
            return RecoveryOutcome::Unproven {
                reason: format!("attempt cgroup census unreadable: {e}"),
            };
        }
    };
    if let Err(e) = ops.freeze(path) {
        return RecoveryOutcome::Unproven {
            reason: format!("freezing the attempt cgroup failed: {e}"),
        };
    }
    // Grace: a surviving guardian recovers on its own clock; killing
    // under its freeze is the same action, but let its proof land
    // first when it is already working.
    let deadline = std::time::Instant::now() + grace;
    loop {
        if proof_satisfied(identity, ops, &snapshot) {
            return RecoveryOutcome::ProvenEmpty {
                members_seen: snapshot.len(),
            };
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(poll.min(deadline.saturating_duration_since(std::time::Instant::now())));
    }
    // Still alive after grace: kill through the verified cgroup only.
    if ops.frozen(path) == Some(false) {
        return RecoveryOutcome::Unproven {
            reason: "attempt cgroup did not freeze".into(),
        };
    }
    if let Err(e) = ops.kill(path) {
        return RecoveryOutcome::Unproven {
            reason: format!("cgroup.kill on the attempt cgroup failed: {e}"),
        };
    }
    let deadline = std::time::Instant::now() + grace.max(Duration::from_secs(1));
    loop {
        if proof_satisfied(identity, ops, &snapshot) {
            return RecoveryOutcome::ProvenEmpty {
                members_seen: snapshot.len(),
            };
        }
        if std::time::Instant::now() >= deadline {
            return RecoveryOutcome::Unproven {
                reason: "attempt processes still present after cgroup.kill".into(),
            };
        }
        std::thread::sleep(poll.min(deadline.saturating_duration_since(std::time::Instant::now())));
    }
}

/// `populated=0` + empty `cgroup.procs` + every snapshotted pid gone
/// (or a zombie, which cannot act, or a reused pid whose starttime
/// no longer matches — that identity is a different process).
fn proof_satisfied(
    identity: &AttemptIdentity,
    ops: &dyn AttemptCgroupOps,
    snapshot: &[(u32, u64)],
) -> bool {
    if ops.identity(&identity.cgroup_path) != Some((identity.cgroup_dev, identity.cgroup_ino)) {
        return false;
    }
    if ops.populated(&identity.cgroup_path) != Some(false) {
        return false;
    }
    match ops.procs(&identity.cgroup_path) {
        Ok(pids) if pids.is_empty() => {}
        _ => return false,
    }
    for (pid, start) in snapshot {
        match ops.proc_identity(*pid) {
            None => {}
            Some((now_start, zombie)) => {
                if now_start == *start && !zombie {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeTree {
        dev_ino: Mutex<Option<(u64, u64)>>,
        frozen: Mutex<bool>,
        populated: Mutex<bool>,
        members: Mutex<Vec<u32>>,
        ident: Mutex<HashMap<u32, (u64, bool)>>,
        kill_empties: Mutex<bool>,
        kill_count: Mutex<usize>,
        freeze_count: Mutex<usize>,
    }

    impl AttemptCgroupOps for FakeTree {
        fn identity(&self, _path: &Path) -> Option<(u64, u64)> {
            *self.dev_ino.lock().unwrap()
        }
        fn freeze(&self, _path: &Path) -> io::Result<()> {
            *self.frozen.lock().unwrap() = true;
            *self.freeze_count.lock().unwrap() += 1;
            Ok(())
        }
        fn frozen(&self, _path: &Path) -> Option<bool> {
            Some(*self.frozen.lock().unwrap())
        }
        fn kill(&self, _path: &Path) -> io::Result<()> {
            *self.kill_count.lock().unwrap() += 1;
            if *self.kill_empties.lock().unwrap() {
                self.members.lock().unwrap().clear();
                *self.populated.lock().unwrap() = false;
                self.ident.lock().unwrap().clear();
            }
            Ok(())
        }
        fn procs(&self, _path: &Path) -> io::Result<Vec<u32>> {
            Ok(self.members.lock().unwrap().clone())
        }
        fn populated(&self, _path: &Path) -> Option<bool> {
            Some(*self.populated.lock().unwrap())
        }
        fn proc_identity(&self, pid: u32) -> Option<(u64, bool)> {
            self.ident.lock().unwrap().get(&pid).copied()
        }
    }

    fn identity() -> AttemptIdentity {
        AttemptIdentity {
            attempt_id: "attempt-abc".into(),
            cgroup_name: "restore-attempt-abc".into(),
            cgroup_path: PathBuf::from("/sys/fs/cgroup/kiri/restore-attempt-abc"),
            cgroup_ino: 42,
            cgroup_dev: 7,
        }
    }

    fn tree() -> FakeTree {
        let t = FakeTree::default();
        *t.dev_ino.lock().unwrap() = Some((7, 42));
        *t.members.lock().unwrap() = vec![100, 101];
        t.ident.lock().unwrap().insert(100, (111, false));
        t.ident.lock().unwrap().insert(101, (222, false));
        *t.populated.lock().unwrap() = true;
        *t.kill_empties.lock().unwrap() = true;
        t
    }

    #[test]
    fn freezes_kills_and_proves_empty_on_exact_identity() {
        let t = tree();
        let out = recover_attempt(
            &identity(),
            &t,
            Duration::from_millis(30),
            Duration::from_millis(5),
        );
        assert_eq!(out, RecoveryOutcome::ProvenEmpty { members_seen: 2 });
        assert_eq!(*t.freeze_count.lock().unwrap(), 1);
        assert!(*t.kill_count.lock().unwrap() >= 1, "still populated after grace: kill used");
    }

    #[test]
    fn a_recreated_cgroup_at_the_same_path_is_refused() {
        let t = tree();
        *t.dev_ino.lock().unwrap() = Some((7, 999)); // recreated dir
        let out = recover_attempt(
            &identity(),
            &t,
            Duration::from_millis(10),
            Duration::from_millis(5),
        );
        assert_eq!(out, RecoveryOutcome::IdentityMismatch);
        assert_eq!(*t.freeze_count.lock().unwrap(), 0, "never frozen a foreign cgroup");
        assert_eq!(*t.kill_count.lock().unwrap(), 0);
    }

    #[test]
    fn a_path_whose_leaf_is_not_the_attempt_cgroup_is_refused() {
        let t = tree();
        let mut id = identity();
        id.cgroup_path = PathBuf::from("/sys/fs/cgroup/kiri/some-other-container");
        let out = recover_attempt(&id, &t, Duration::from_millis(10), Duration::from_millis(5));
        assert_eq!(out, RecoveryOutcome::IdentityMismatch);
        assert_eq!(*t.freeze_count.lock().unwrap(), 0);
    }

    #[test]
    fn unproven_when_processes_survive_kill() {
        let t = tree();
        *t.kill_empties.lock().unwrap() = false;
        let out = recover_attempt(
            &identity(),
            &t,
            Duration::from_millis(20),
            Duration::from_millis(5),
        );
        assert!(matches!(out, RecoveryOutcome::Unproven { .. }), "{out:?}");
        assert_eq!(*t.freeze_count.lock().unwrap(), 1, "freeze still attempted first");
    }

    #[test]
    fn an_already_empty_cgroup_proves_without_a_kill() {
        let t = tree();
        // Guardian already emptied the cgroup before the daemon looked;
        // pid 100 now belongs to an unrelated process (different
        // starttime) and is not in the snapshot: proof needs no kill.
        t.members.lock().unwrap().clear();
        *t.populated.lock().unwrap() = false;
        t.ident.lock().unwrap().insert(100, (555, false));
        t.ident.lock().unwrap().remove(&101);
        let out = recover_attempt(
            &identity(),
            &t,
            Duration::from_millis(10),
            Duration::from_millis(5),
        );
        assert_eq!(out, RecoveryOutcome::ProvenEmpty { members_seen: 0 });
        assert_eq!(*t.kill_count.lock().unwrap(), 0, "empty proof accepted without a kill");
    }

    #[test]
    fn proof_tracks_snapshot_pids_by_starttime() {
        let t = tree();
        t.members.lock().unwrap().clear();
        *t.populated.lock().unwrap() = false;
        let snap = vec![(100, 111)];
        // pid 100 reused by someone else: different starttime, not the attempt.
        t.ident.lock().unwrap().insert(100, (555, false));
        assert!(proof_satisfied(&identity(), &t, &snap));
        // The attempt's own process still alive under its identity: not proven.
        t.ident.lock().unwrap().insert(100, (111, false));
        assert!(!proof_satisfied(&identity(), &t, &snap));
        // A zombie with the attempt identity cannot act: counts as gone.
        t.ident.lock().unwrap().insert(100, (111, true));
        assert!(proof_satisfied(&identity(), &t, &snap));
        // Still populated: not proven regardless of pids.
        *t.populated.lock().unwrap() = true;
        assert!(!proof_satisfied(&identity(), &t, &snap));
    }

    #[test]
    fn intent_without_identity_has_no_recovery_target() {
        assert!(AttemptIdentity::from_intent("", "restore-x", "/cg/restore-x", 1, 1).is_none());
        assert!(AttemptIdentity::from_intent("attempt-x", "", "/cg/restore-x", 1, 1).is_none());
        assert!(AttemptIdentity::from_intent("attempt-x", "restore-attempt-x", "", 1, 1).is_none());
        assert!(AttemptIdentity::from_intent("attempt-x", "restore-attempt-x", "/cg", 0, 1).is_none());
        assert!(AttemptIdentity::from_intent("attempt-x", "restore-attempt-x", "/cg", 1, 0).is_none());
        assert!(AttemptIdentity::from_intent("attempt-x", "restore-attempt-x", "/cg", 1, 1).is_some());
    }
}
