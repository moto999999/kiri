//! Complete process census + pidfd kill proof for restore
//! (M2.20 C3/C6), shared by the agent (adoption barriers, failure
//! transactions) and the guardian (agent-loss recovery).
//!
//! The proof discipline is the M2.17 one, made production code:
//! enumerate the *complete* process table (any enumeration failure
//! is an error, never a partial view), select by destination-cgroup
//! membership and/or CRIU-subtree descent, pin every selected task
//! with a pidfd verified against its `(pid, starttime)` identity,
//! kill through the pidfd (never a bare numeric pid), confirm each
//! pidfd reports exit, and only then believe "empty" — re-scanning
//! until a fresh complete census, `cgroup.procs` and
//! `cgroup.events populated 0` all agree. An inconclusive result
//! stays inconclusive: callers must not clean up around it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use super::procfs::{
    CensusError, PidFd, ProcError, ProcSource, RealProcSource, TaskInfo, scan_all_processes,
};

/// The cgroup-v2 path of a process from its `/proc/<pid>/cgroup`
/// content (`0::/some/path` line), if present.
pub fn cgroup_v2_path(content: &str) -> Option<String> {
    content.lines().find_map(|l| {
        let (_, p) = l.rsplit_once("::")?;
        Some(p.to_string())
    })
}

/// Destination-relative cgroup path (`/a/b`) for a directory under
/// the cgroup root, or the raw path string when outside the root.
pub fn cgroup_rel(dir: &Path, root: &Path) -> String {
    match dir.strip_prefix(root) {
        Ok(rel) if rel.as_os_str().is_empty() => "/".to_string(),
        Ok(rel) => format!("/{}", rel.to_string_lossy()),
        Err(_) => dir.to_string_lossy().into_owned(),
    }
}

/// Reads `/proc/<pid>/cgroup` content. `Err(NotFound)` = vanished.
pub fn read_process_cgroup(pid: i32) -> Result<String, std::io::Error> {
    fs::read_to_string(format!("/proc/{pid}/cgroup"))
}

/// One complete process-table snapshot keyed by pid.
pub type Snapshot = BTreeMap<i32, TaskInfo>;

/// Complete snapshot or an explicit error (never partial).
pub fn snapshot() -> Result<Snapshot, CensusError> {
    scan_all_processes(&RealProcSource)
}

/// Members of `dir` (under `root`) in a snapshot: `Ok(members)` only
/// when every live pid's cgroup could be read (a vanished pid is
/// skipped — it exited during the scan and cannot be a member of a
/// *fresh* census; any other read error aborts the proof).
pub fn cgroup_members(
    snap: &Snapshot,
    dir: &Path,
    root: &Path,
    read_cgroup: &dyn Fn(i32) -> Result<String, std::io::Error>,
) -> Result<Vec<TaskInfo>, String> {
    let rel = cgroup_rel(dir, root);
    let mut out = Vec::new();
    for (pid, info) in snap {
        match read_cgroup(*pid) {
            Ok(content) => {
                if cgroup_v2_path(&content).as_deref() == Some(rel.as_str()) {
                    out.push(*info);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("reading /proc/{pid}/cgroup: {e}")),
        }
    }
    Ok(out)
}

pub fn cgroup_members_real(
    snap: &Snapshot,
    dir: &Path,
    root: &Path,
) -> Result<Vec<TaskInfo>, String> {
    cgroup_members(snap, dir, root, &read_process_cgroup)
}

/// All descendants of `root_pid` in a snapshot (root excluded),
/// following ppid links. The restored root is a *sibling* of CRIU
/// (`rst_sibling`), never in this set for the CRIU pid — callers
/// rely on that to avoid classifying the adopted tree as helpers.
pub fn descendants(snap: &Snapshot, root_pid: i32) -> BTreeSet<i32> {
    let mut children: BTreeMap<i32, Vec<i32>> = BTreeMap::new();
    for info in snap.values() {
        children.entry(info.ppid).or_default().push(info.pid);
    }
    let mut found = BTreeSet::new();
    let mut stack = vec![root_pid];
    while let Some(pid) = stack.pop() {
        if let Some(kids) = children.get(&pid) {
            for kid in kids {
                if found.insert(*kid) {
                    stack.push(*kid);
                }
            }
        }
    }
    found.remove(&root_pid);
    found
}

/// Whether `pid` is `root_pid` or one of its descendants.
pub fn in_tree(snap: &Snapshot, root_pid: i32, pid: i32) -> bool {
    pid == root_pid || descendants(snap, root_pid).contains(&pid)
}

/// A task pinned by pidfd + census identity.
pub struct Tracked {
    pub pid: i32,
    pub starttime: u64,
    pub pidfd: PidFd,
}

/// Opens pidfds for each `(pid, starttime)` and verifies identity:
/// the pidfd is opened first, then `/proc/<pid>/stat` is re-read
/// and must still show the same starttime (a mismatch means the
/// pid was reused between census and pin — the entry is dropped,
/// never signalled). Tasks that already exited (`Vanished` from
/// either step) are reported in `gone`, not tracked.
pub fn track_identities(wanted: &[(i32, u64)]) -> Result<(Vec<Tracked>, Vec<(i32, u64)>), String> {
    let src = RealProcSource;
    let mut tracked = Vec::new();
    let mut gone = Vec::new();
    for &(pid, starttime) in wanted {
        let pidfd = match src.open_pidfd(pid) {
            Ok(f) => f,
            Err(ProcError::Vanished) => {
                gone.push((pid, starttime));
                continue;
            }
            Err(e) => return Err(format!("pidfd_open {pid}: {e}")),
        };
        match src.process_stat(pid) {
            Ok(now) if now.starttime == starttime => tracked.push(Tracked {
                pid,
                starttime,
                pidfd,
            }),
            Ok(_) => {
                gone.push((pid, starttime));
            }
            Err(ProcError::Vanished) => gone.push((pid, starttime)),
            Err(e) => return Err(format!("verifying {pid} after pidfd_open: {e}")),
        }
    }
    Ok((tracked, gone))
}

/// SIGKILLs tracked tasks through their pidfds, returning how many
/// signals were delivered (an already-exited task — `Vanished` —
/// is success-equivalent: the goal is that it is gone).
pub fn kill_tracked(tracked: &[Tracked]) -> Result<usize, String> {
    let src = RealProcSource;
    let mut delivered = 0;
    for t in tracked {
        match src.send_signal(&t.pidfd, libc::SIGKILL) {
            Ok(()) => delivered += 1,
            Err(ProcError::Vanished) => {}
            Err(e) => return Err(format!("SIGKILL via pidfd to {}: {e}", t.pid)),
        }
    }
    Ok(delivered)
}

/// True when every tracked pidfd reports exit.
pub fn all_exited(tracked: &[Tracked]) -> bool {
    let src = RealProcSource;
    tracked.iter().all(|t| src.pidfd_exited(&t.pidfd))
}

/// Waits (bounded) until every tracked pidfd reports exit.
pub fn confirm_all_exited(tracked: &[Tracked], timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if all_exited(tracked) {
            return true;
        }
        if Instant::now() >= deadline {
            return all_exited(tracked);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Writes `cgroup.kill` (best effort per call; the census proof,
/// not this write, is authoritative).
pub fn cgroup_kill(dir: &Path) {
    let _ = fs::write(dir.join("cgroup.kill"), "1");
}

/// Freezes/thaws and waits until `cgroup.events` agrees (`frozen 1`
/// / `frozen 0`), bounded. Reuses the agent's `cgroup::freeze`
/// shape but reports through `Result` without the long poll hiding
/// failures: a freeze that never lands is an error.
pub fn freeze(dir: &Path, frozen: bool) -> Result<(), String> {
    super::cgroup::freeze(dir, frozen).map_err(|e| format!("freeze {frozen}: {e}"))
}

/// The full empty proof for a destination cgroup from one snapshot:
/// no members in a complete census. (`cgroup.procs`/`populated 0`
/// are checked by [`empty_proof`] against the live directory.)
pub fn census_has_no_member(snap: &Snapshot, dir: &Path, root: &Path) -> Result<bool, String> {
    Ok(cgroup_members_real(snap, dir, root)?.is_empty())
}

/// Complete empty proof: `cgroup.procs` empty, `cgroup.events`
/// reports `populated 0`, and a fresh complete census finds no
/// member. Any incomplete step is `Err` (refuse cleanup).
pub fn empty_proof(dir: &Path, root: &Path) -> Result<bool, String> {
    let procs = fs::read_to_string(dir.join("cgroup.procs"))
        .map_err(|e| format!("reading cgroup.procs: {e}"))?;
    if procs.lines().any(|l| !l.trim().is_empty()) {
        return Ok(false);
    }
    let events = fs::read_to_string(dir.join("cgroup.events"))
        .map_err(|e| format!("reading cgroup.events: {e}"))?;
    if !events.lines().any(|l| l == "populated 0") {
        return Err("cgroup.events does not prove populated 0".into());
    }
    let snap = snapshot().map_err(|e| format!("complete scan failed: {e}"))?;
    census_has_no_member(&snap, dir, root)
}

/// Outcome of a kill-proof transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillProof {
    /// Every tracked task confirmed exited AND the destination
    /// cgroup proven empty by a fresh complete census.
    pub proven: bool,
    /// Distinct processes signalled (helpers + CRIU + workload
    /// members killed through pidfds/cgroup.kill).
    pub killed: usize,
}

/// The C3/C6 kill transaction (guardian recovery and agent failure
/// paths share it): kill every task in the destination cgroup and
/// every CRIU-subtree descendant (helpers that escaped the cgroup
/// included) through verified pidfds, `cgroup.kill` the destination
/// for the workload itself, then re-scan until the census proof
/// holds. Bounded by `timeout`; `proven=false` on expiry — callers
/// must keep the guardian armed / refuse cleanup, never retry-as-ok.
///
/// `exclude_root`: when `Some((pid, starttime))`, that tree (the
/// adopted workload on a *success-path helper cleanup*) is never
/// targeted. Failure paths pass `None`.
pub fn kill_and_prove(
    dest_dir: &Path,
    dest_root: &Path,
    criu: Option<(i32, u64)>,
    exclude_root: Option<(i32, u64)>,
    timeout: Duration,
) -> KillProof {
    let deadline = Instant::now() + timeout;
    let mut tracked: Vec<Tracked> = Vec::new();
    let mut killed: usize = 0;
    loop {
        let snap = match snapshot() {
            Ok(s) => s,
            Err(_) => {
                if Instant::now() >= deadline {
                    return KillProof {
                        proven: false,
                        killed,
                    };
                }
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
        };
        let mut wanted: Vec<(i32, u64)> = Vec::new();
        let mut push = |pid: i32, start: u64, wanted: &mut Vec<(i32, u64)>| {
            if let Some((rp, rs)) = exclude_root {
                if pid == rp || (pid == rp && start == rs) {
                    return;
                }
            }
            if !wanted.contains(&(pid, start)) {
                wanted.push((pid, start));
            }
        };
        // Destination members (workload + CRIU inside the cgroup).
        if let Ok(members) = cgroup_members_real(&snap, dest_dir, dest_root) {
            for m in &members {
                push(m.pid, m.starttime, &mut wanted);
            }
        }
        // CRIU subtree (helpers wherever they now live).
        if let Some((cpid, _)) = criu {
            if let Some(info) = snap.get(&cpid) {
                push(cpid, info.starttime, &mut wanted);
            }
            for pid in descendants(&snap, cpid) {
                if let Some(info) = snap.get(&pid) {
                    push(pid, info.starttime, &mut wanted);
                }
            }
        }
        // Drop excluded-root descendants explicitly (success path:
        // the adopted tree may include processes a stale census
        // snapshot still attaches under a restorer helper).
        if let Some((rp, _)) = exclude_root {
            let tree = descendants(&snap, rp);
            wanted.retain(|(pid, _)| pid != &rp && !tree.contains(pid));
        }
        // Pin anything not already tracked, kill, confirm.
        let untracked: Vec<(i32, u64)> = wanted
            .iter()
            .copied()
            .filter(|(pid, start)| {
                !tracked
                    .iter()
                    .any(|t| t.pid == *pid && t.starttime == *start)
            })
            .collect();
        match track_identities(&untracked) {
            Ok((mut fresh, _gone)) => tracked.append(&mut fresh),
            Err(_) => {
                if Instant::now() >= deadline {
                    return KillProof {
                        proven: false,
                        killed,
                    };
                }
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
        }
        // Signal everything tracked (re-signalling an exited task
        // through its pidfd is a harmless Vanished).
        let _ = kill_tracked(&tracked);
        killed = tracked.len();
        if exclude_root.is_none() {
            cgroup_kill(dest_dir);
        }
        let exited = confirm_all_exited(&tracked, Duration::from_millis(200));
        if exited {
            // Proof needs a FRESH census, not just pidfd exits.
            let proven = match exclude_root {
                // Failure path: destination completely empty and
                // the CRIU subtree gone.
                None => match empty_proof(dest_dir, dest_root) {
                    Ok(true) => match (snapshot().ok(), criu) {
                        (Some(s2), Some((cpid, _))) => {
                            // A zombie CRIU (exited, awaiting reap by
                            // the blocked loop) is gone for proof
                            // purposes: it cannot act and its
                            // descendants were reparented at exit.
                            let criu_gone = match s2.get(&cpid) {
                                None => true,
                                Some(i) => i.state == b'Z',
                            };
                            criu_gone && descendants(&s2, cpid).is_empty()
                        }
                        _ => true,
                    },
                    _ => false,
                },
                // Success path (helper cleanup only): every tracked
                // process is exited, every destination member belongs
                // to the excluded (adopted) root tree, and no
                // CRIU-subtree process outside that tree remains in
                // a fresh census. The destination stays populated
                // by design.
                Some((rp, rs)) => match snapshot() {
                    Ok(s2) => {
                        let root_ok = s2.get(&rp).is_some_and(|i| i.starttime == rs);
                        let members_ok = root_ok
                            && matches!(
                                cgroup_members_real(&s2, dest_dir, dest_root),
                                Ok(m) if m.iter().all(|i| i.pid == rp || in_tree(&s2, rp, i.pid))
                            );
                        let subtree_clear = match criu {
                            Some((cpid, _)) => {
                                descendants(&s2, cpid).iter().all(|p| in_tree(&s2, rp, *p))
                            }
                            None => true,
                        };
                        members_ok && subtree_clear
                    }
                    Err(_) => false,
                },
            };
            if proven {
                return KillProof {
                    proven: true,
                    killed,
                };
            }
        }
        if Instant::now() >= deadline {
            return KillProof {
                proven: false,
                killed,
            };
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(pid: i32, ppid: i32, start: u64) -> TaskInfo {
        TaskInfo {
            pid,
            ppid,
            starttime: start,
            state: b'R',
        }
    }

    #[test]
    fn descendants_follow_ppid_links_and_exclude_root() {
        let snap: Snapshot = [
            (1, task(1, 0, 10)),
            (100, task(100, 1, 11)),   // agent
            (200, task(200, 100, 12)), // criu (agent child)
            (201, task(201, 200, 13)), // criu helper
            (202, task(202, 201, 14)), // helper's child
            (300, task(300, 100, 15)), // restored root (sibling)
            (301, task(301, 300, 16)), // workload child
        ]
        .into_iter()
        .collect();
        assert_eq!(descendants(&snap, 200), BTreeSet::from([201, 202]));
        assert!(
            !descendants(&snap, 200).contains(&300),
            "restored root is a sibling, not a helper"
        );
        assert!(in_tree(&snap, 300, 301));
        assert!(!in_tree(&snap, 300, 200));
    }

    #[test]
    fn cgroup_membership_selects_by_v2_path() {
        let snap: Snapshot = [
            (10, task(10, 1, 1)),
            (11, task(11, 1, 2)),
            (12, task(12, 1, 3)),
        ]
        .into_iter()
        .collect();
        let read = |pid: i32| -> Result<String, std::io::Error> {
            Ok(match pid {
                10 => "0::/agent/restore-a1\n".to_string(),
                11 => "0::/other\n".to_string(),
                _ => "0::/agent/restore-a1\n".to_string(),
            })
        };
        let members = cgroup_members(
            &snap,
            Path::new("/sys/fs/cgroup/agent/restore-a1"),
            Path::new("/sys/fs/cgroup"),
            &read,
        )
        .unwrap();
        let pids: Vec<i32> = members.iter().map(|m| m.pid).collect();
        assert_eq!(pids, vec![10, 12]);
    }

    #[test]
    fn cgroup_membership_fails_closed_on_unreadable_member() {
        let snap: Snapshot = [(10, task(10, 1, 1))].into_iter().collect();
        let read = |_pid: i32| -> Result<String, std::io::Error> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "nope",
            ))
        };
        assert!(cgroup_members(&snap, Path::new("/x"), Path::new("/"), &read).is_err());
    }

    #[test]
    fn cgroup_rel_shapes() {
        assert_eq!(
            cgroup_rel(Path::new("/sys/fs/cgroup"), Path::new("/sys/fs/cgroup")),
            "/"
        );
        assert_eq!(
            cgroup_rel(Path::new("/sys/fs/cgroup/a/b"), Path::new("/sys/fs/cgroup")),
            "/a/b"
        );
        assert_eq!(cgroup_v2_path("0::/a/b\n"), Some("/a/b".to_string()));
    }
}
