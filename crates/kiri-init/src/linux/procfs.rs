//! Fail-closed `/proc` process census (M2.15.1).
//!
//! Replaces the M2.15 best-effort scan (`read_dir("/proc")` +
//! `entries.flatten()`, silently skipping unreadable processes) with
//! an explicit, fallible census: no partial census is ever returned as
//! authoritative. Errors are classified so callers can tell a process
//! that genuinely vanished from one that could not be inspected
//! (permission, malformed stat, enumeration failure) — only the first,
//! and only for processes outside the tree being censused, may be
//! treated as benign.
//!
//! The census is taken through the [`ProcSource`] seam: production
//! reads the real `/proc`; tests inject scripted sources so failure
//! modes (enumeration errors, permission failures, processes
//! disappearing mid-scan, dangling parent relationships, cycles) are
//! deterministic and never depend on manipulating the host `/proc`.
//!
//! Tree membership is by ppid ancestry from the pinned root. The
//! returned [`Census`] also carries every thread of every tree process
//! (`/proc/<pid>/task`), because CRIU collects/stops per task: a
//! process-level view alone cannot prove every stopped task was
//! accounted for (see the thread resumption protocol in this module's
//! consumers).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;

/// One `/proc` process row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskInfo {
    pub pid: i32,
    pub ppid: i32,
    pub starttime: u64,
    pub state: u8,
}

/// One thread of a process (`/proc/<pid>/task/<tid>/stat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadInfo {
    pub tgid: i32,
    pub tid: i32,
    pub starttime: u64,
    pub state: u8,
}

/// Why one process-stat read (or one pid-listing step) failed.
/// `Vanished` is the *only* benign-looking outcome, and it is benign
/// only where the caller can prove the process was not a member of
/// the authoritative set (see [`census_tree`]'s dangling checks);
/// every other variant must fail closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcError {
    /// The process (or thread) no longer exists: `ENOENT` from its
    /// `/proc` entry (already reaped), or `ESRCH` from a pidfd call.
    Vanished,
    /// A permission/inspection refusal (`EACCES`/`EPERM`). The process
    /// exists but cannot be proven — fail closed, never skip.
    Permission(String),
    /// The stat data was present but unparsable or self-inconsistent.
    Malformed(String),
    /// The kernel lacks the capability (pidfd syscalls): checkpoint
    /// capture must fail closed rather than fall back to numeric-pid
    /// signalling.
    Unsupported(String),
    /// Any other I/O failure, including `/proc` enumeration errors.
    Io(String),
}

impl ProcError {
    pub fn is_vanished(&self) -> bool {
        matches!(self, ProcError::Vanished)
    }
}

impl std::fmt::Display for ProcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProcError::Vanished => write!(f, "process vanished"),
            ProcError::Permission(why) => write!(f, "permission denied inspecting process: {why}"),
            ProcError::Malformed(why) => write!(f, "malformed process stat: {why}"),
            ProcError::Unsupported(why) => write!(f, "unsupported kernel capability: {why}"),
            ProcError::Io(why) => write!(f, "process inspection failed: {why}"),
        }
    }
}

fn io_classify(context: &str, e: &io::Error) -> ProcError {
    match e.kind() {
        io::ErrorKind::NotFound => ProcError::Vanished,
        io::ErrorKind::PermissionDenied => ProcError::Permission(format!("{context}: {e}")),
        _ => ProcError::Io(format!("{context}: {e}")),
    }
}

/// One validated census of a process tree rooted at a pinned pid:
/// every descendant process (root included) and every thread of each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Census {
    pub root_pid: i32,
    /// Tree processes by pid (root included), in pid order.
    pub processes: BTreeMap<i32, TaskInfo>,
    /// Every thread of every tree process, keyed `(tgid, tid)`; the
    /// leader (`tid == tgid`) is always present.
    pub threads: BTreeMap<(i32, i32), ThreadInfo>,
}

impl Census {
    pub fn root(&self) -> Option<TaskInfo> {
        self.processes.get(&self.root_pid).copied()
    }

    pub fn process_count(&self) -> usize {
        self.processes.len()
    }

    pub fn thread_count(&self) -> usize {
        self.threads.len()
    }

    /// Threads of one process, leader first.
    pub fn threads_of(&self, pid: i32) -> Vec<ThreadInfo> {
        self.threads
            .iter()
            .filter(|((tgid, _), _)| *tgid == pid)
            .map(|(_, t)| *t)
            .collect()
    }
}

/// Why a census could not be completed authoritatively.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CensusError {
    /// A listing/stat/thread read failed (classified).
    Proc(ProcError),
    /// The pinned root is not in `/proc` at all (exited or reaped).
    RootMissing,
    /// The pid listing contained the same pid twice.
    Duplicate(i32),
    /// A present process's parent vanished mid-scan and could not be
    /// re-verified: the tree may be missing a member, so this census
    /// must not be trusted (see the dangling recheck in
    /// [`census_tree`]).
    Dangling { pid: i32, ppid: i32 },
    /// The ppid graph contains a cycle (impossible in a consistent
    /// snapshot; evidence of a torn scan).
    Cycle { pid: i32 },
    /// Observations contradict each other (e.g. leader thread missing
    /// or its starttime disagrees with the process row).
    Inconsistent(String),
}

impl std::fmt::Display for CensusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CensusError::Proc(e) => write!(f, "{e}"),
            CensusError::RootMissing => write!(f, "root process is not present in /proc"),
            CensusError::Duplicate(pid) => write!(f, "duplicate pid {pid} in process listing"),
            CensusError::Dangling { pid, ppid } => write!(
                f,
                "process {pid} still reports vanished parent {ppid}: census may be missing a tree member"
            ),
            CensusError::Cycle { pid } => {
                write!(f, "parent chain starting at {pid} contains a cycle")
            }
            CensusError::Inconsistent(why) => write!(f, "inconsistent census: {why}"),
        }
    }
}

impl From<ProcError> for CensusError {
    fn from(e: ProcError) -> Self {
        CensusError::Proc(e)
    }
}

/// The `/proc` seam. Production is [`RealProcSource`]; tests inject
/// scripted sources. Implementations must classify every failure —
/// returning `Ok` with partial data is a contract violation.
pub trait ProcSource {
    /// All pids visible in `/proc`, or an explicit error. Directory
    /// enumeration errors (the `read_dir("/proc")` call itself and
    /// every iterator item) propagate; known non-process entries
    /// (`cpuinfo`, `sys`, …) are skipped by the implementation.
    fn list_pids(&self) -> Result<Vec<i32>, ProcError>;
    /// One process's identity row, or a classified error.
    fn process_stat(&self, pid: i32) -> Result<TaskInfo, ProcError>;
    /// All threads of one process (leader included), or an error.
    /// A vanished *process* is `Vanished`; a vanished individual
    /// thread mid-listing is also `Vanished` (strict callers treat
    /// the whole census as failed — the thread may belong to the
    /// stopped tree being proven).
    fn thread_stats(&self, pid: i32) -> Result<Vec<ThreadInfo>, ProcError>;
    /// One thread's row, or a classified error.
    fn thread_stat(&self, pid: i32, tid: i32) -> Result<ThreadInfo, ProcError>;
}

/// Parses one `/proc/<pid>/stat` byte string. Byte-based (not
/// `read_to_string`): the comm field may contain arbitrary non-UTF-8
/// bytes. Layout: `pid (comm) state ppid … starttime …` with comm
/// allowed to contain spaces and parentheses, so parsing resumes
/// after the last `) `; starttime is field 22 (index 19 of the
/// post-comm split, where state is index 0).
pub fn parse_stat_bytes(bytes: &[u8], pid: i32) -> Result<TaskInfo, ProcError> {
    let malformed = |why: &str| ProcError::Malformed(format!("pid {pid}: {why}"));
    let line_pid_end = bytes
        .iter()
        .position(|b| *b == b' ')
        .ok_or_else(|| malformed("no field separator after pid"))?;
    let line_pid: i32 = std::str::from_utf8(&bytes[..line_pid_end])
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| malformed("non-numeric leading pid"))?;
    if line_pid != pid {
        return Err(malformed(&format!(
            "stat line belongs to pid {line_pid}, not requested pid {pid}"
        )));
    }
    let open = bytes
        .iter()
        .position(|b| *b == b'(')
        .ok_or_else(|| malformed("no comm opening paren"))?;
    if open == 0 || bytes[open - 1] != b' ' {
        return Err(malformed("comm paren is not preceded by a space"));
    }
    let rest_at = bytes
        .windows(2)
        .rposition(|w| w == b") ")
        .ok_or_else(|| malformed("no comm closing paren"))?;
    if rest_at < open {
        return Err(malformed("comm closing paren precedes opening paren"));
    }
    let rest = &bytes[rest_at + 2..];
    let mut fields = rest.split(|b| *b == b' ');
    let state_bytes = fields.next().unwrap_or_default();
    if state_bytes.len() != 1 || !state_bytes[0].is_ascii_alphabetic() {
        return Err(malformed("state field is not a single letter"));
    }
    let state = state_bytes[0];
    let ppid_field = fields.next().unwrap_or_default();
    if ppid_field.is_empty() {
        return Err(malformed("missing field at post-comm index 1 (ppid)"));
    }
    let ppid: i32 = std::str::from_utf8(ppid_field)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| malformed("ppid is not an integer"))?;
    if ppid < 0 {
        return Err(malformed("ppid is negative"));
    }
    // Skip post-comm indices 2..=18 (17 fields), starttime is index 19.
    let starttime_field = fields
        .nth(17)
        .filter(|f| !f.is_empty())
        .ok_or_else(|| malformed("stat line ends before starttime"))?;
    let starttime: u64 = std::str::from_utf8(starttime_field)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| malformed("starttime is not an integer"))?;
    Ok(TaskInfo {
        pid,
        ppid,
        starttime,
        state,
    })
}

fn thread_info_from(task: &TaskInfo, tgid: i32) -> ThreadInfo {
    ThreadInfo {
        tgid,
        tid: task.pid,
        starttime: task.starttime,
        state: task.state,
    }
}

/// Production [`ProcSource`] backed by the real `/proc`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealProcSource;

fn read_stat_file(path: &str, pid: i32) -> Result<TaskInfo, ProcError> {
    let bytes = fs::read(path).map_err(|e| io_classify(&format!("read {path}"), &e))?;
    parse_stat_bytes(&bytes, pid)
}

impl ProcSource for RealProcSource {
    fn list_pids(&self) -> Result<Vec<i32>, ProcError> {
        let entries = fs::read_dir("/proc").map_err(|e| io_classify("enumerate /proc", &e))?;
        let mut pids = Vec::new();
        for entry in entries {
            // Iterator errors propagate: a torn listing can never be
            // mistaken for a complete census.
            let entry = entry.map_err(|e| ProcError::Io(format!("enumerate /proc: {e}")))?;
            let name = entry.file_name();
            let bytes = name.as_encoded_bytes();
            if bytes.is_empty() || !bytes.iter().all(|b| b.is_ascii_digit()) {
                continue; // cpuinfo, sys, self, thread-self, …
            }
            match std::str::from_utf8(bytes)
                .ok()
                .and_then(|s| s.parse::<i32>().ok())
            {
                Some(pid) if pid > 0 => pids.push(pid),
                _ => {
                    return Err(ProcError::Malformed(format!(
                        "non-pid numeric /proc entry {:?}",
                        String::from_utf8_lossy(bytes)
                    )));
                }
            }
        }
        Ok(pids)
    }

    fn process_stat(&self, pid: i32) -> Result<TaskInfo, ProcError> {
        if pid <= 0 {
            return Err(ProcError::Malformed(format!("invalid pid {pid}")));
        }
        read_stat_file(&format!("/proc/{pid}/stat"), pid)
    }

    fn thread_stats(&self, pid: i32) -> Result<Vec<ThreadInfo>, ProcError> {
        if pid <= 0 {
            return Err(ProcError::Malformed(format!("invalid pid {pid}")));
        }
        let dir = format!("/proc/{pid}/task");
        let entries =
            fs::read_dir(&dir).map_err(|e| io_classify(&format!("enumerate {dir}"), &e))?;
        let mut out = Vec::new();
        let mut seen: HashSet<i32> = HashSet::new();
        for entry in entries {
            let entry = entry.map_err(|e| ProcError::Io(format!("enumerate {dir}: {e}")))?;
            let name = entry.file_name();
            let bytes = name.as_encoded_bytes();
            if bytes.is_empty() || !bytes.iter().all(|b| b.is_ascii_digit()) {
                return Err(ProcError::Malformed(format!(
                    "non-tid entry {:?} in {dir}",
                    String::from_utf8_lossy(bytes)
                )));
            }
            let tid: i32 = std::str::from_utf8(bytes)
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| ProcError::Malformed(format!("unparsable tid in {dir}")))?;
            if !seen.insert(tid) {
                return Err(ProcError::Malformed(format!(
                    "duplicate tid {tid} in {dir}"
                )));
            }
            let task = read_stat_file(&format!("{dir}/{tid}/stat"), tid)?;
            out.push(thread_info_from(&task, pid));
        }
        out.sort_by_key(|t| t.tid);
        Ok(out)
    }

    fn thread_stat(&self, pid: i32, tid: i32) -> Result<ThreadInfo, ProcError> {
        if pid <= 0 || tid <= 0 {
            return Err(ProcError::Malformed(format!("invalid thread {pid}/{tid}")));
        }
        let task = read_stat_file(&format!("/proc/{pid}/task/{tid}/stat"), tid)?;
        Ok(thread_info_from(&task, pid))
    }
}

/// Reads every process in `/proc` once (the raw material for a tree
/// census). `Vanished` races (a process that exited between listing
/// and stat) are collected and skipped; every other failure aborts.
/// Returns `(present, vanished_pids)`.
fn scan_all(src: &dyn ProcSource) -> Result<(BTreeMap<i32, TaskInfo>, HashSet<i32>), CensusError> {
    let pids = src.list_pids()?;
    let mut seen: HashSet<i32> = HashSet::with_capacity(pids.len());
    let mut by_pid: BTreeMap<i32, TaskInfo> = BTreeMap::new();
    let mut vanished: HashSet<i32> = HashSet::new();
    for pid in pids {
        if !seen.insert(pid) {
            return Err(CensusError::Duplicate(pid));
        }
        match src.process_stat(pid) {
            Ok(info) => {
                by_pid.insert(pid, info);
            }
            Err(ProcError::Vanished) => {
                vanished.insert(pid);
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok((by_pid, vanished))
}

/// Validates that the ppid graph over `by_pid` is acyclic. A cycle is
/// impossible in a consistent kernel snapshot (a child is created
/// after its parent), so one proves the observations were torn.
fn validate_acyclic(by_pid: &BTreeMap<i32, TaskInfo>) -> Result<(), CensusError> {
    for &start in by_pid.keys() {
        let mut cur = start;
        let mut steps = 0usize;
        loop {
            let Some(info) = by_pid.get(&cur) else { break };
            cur = info.ppid;
            steps += 1;
            if steps > by_pid.len() {
                return Err(CensusError::Cycle { pid: start });
            }
            if cur == start && steps > 1 {
                return Err(CensusError::Cycle { pid: start });
            }
            if cur == 0 {
                break;
            }
        }
    }
    Ok(())
}

/// Takes one authoritative census of the tree rooted at `root`.
///
/// Semantics:
/// - enumeration, permission, malformed-data, and I/O failures fail
///   the whole census (no partial result is ever returned);
/// - a listed pid whose stat reports `Vanished` is skipped *unless*
///   evidence proves it was a tree member: any still-present process
///   that reports the vanished pid as its parent, and still does so
///   on an immediate re-read (i.e. it was not simply reparented by a
///   parent that exited during the scan), makes the census
///   `Dangling` — a tree member may be missing. In the stopped tree
///   this census serves (post-CRIU), members cannot exit or be
///   reparented, so the recheck is exact; on a running tree the
///   recheck distinguishes the benign reparent race from a genuinely
///   torn observation;
/// - the pinned root must be present (`RootMissing` otherwise), the
///   ppid graph must be acyclic, and every member's leader thread
///   must be present with a matching starttime;
/// - threads are enumerated strictly: any thread-listing failure
///   (including a thread vanishing mid-listing) fails the census.
///
/// Callers that census a *running* tree (preflight) should use
/// [`census_with_retries`]; callers proving a stopped tree take one
/// census and fail closed on error.
pub fn census_tree(root: i32, src: &dyn ProcSource) -> Result<Census, CensusError> {
    if root <= 0 {
        return Err(CensusError::Inconsistent(format!(
            "invalid root pid {root}"
        )));
    }
    let (by_pid, vanished) = scan_all(src)?;
    validate_acyclic(&by_pid)?;
    if !by_pid.contains_key(&root) {
        return Err(CensusError::RootMissing);
    }

    // Dangling-parent recheck (see doc comment).
    for (pid, info) in &by_pid {
        if !vanished.contains(&info.ppid) {
            continue;
        }
        match src.process_stat(*pid) {
            Ok(now) if now.ppid != info.ppid => continue, // reparented mid-scan: benign race
            Ok(_) => match src.process_stat(info.ppid) {
                Err(ProcError::Vanished) => {
                    return Err(CensusError::Dangling {
                        pid: *pid,
                        ppid: info.ppid,
                    });
                }
                Ok(_) => continue,
                Err(e) => return Err(e.into()),
            },
            Err(ProcError::Vanished) => continue, // child itself exited; outside-proof churn
            Err(e) => return Err(e.into()),
        }
    }

    // Tree membership by ppid ancestry from the root.
    let mut children: HashMap<i32, Vec<i32>> = HashMap::new();
    for info in by_pid.values() {
        children.entry(info.ppid).or_default().push(info.pid);
    }
    let mut members: HashSet<i32> = HashSet::new();
    let mut stack = vec![root];
    while let Some(pid) = stack.pop() {
        if !members.insert(pid) {
            continue;
        }
        if let Some(kids) = children.get(&pid) {
            stack.extend(kids.iter().copied());
        }
    }

    // Explicit ancestor-walk validation (cycle/dangling proof for
    // every member, independent of how the set was derived).
    for &pid in &members {
        let mut cur = pid;
        let mut steps = 0usize;
        loop {
            if cur == root {
                break;
            }
            let Some(info) = by_pid.get(&cur) else {
                return Err(CensusError::Dangling { pid: cur, ppid: -1 });
            };
            cur = info.ppid;
            steps += 1;
            if steps > by_pid.len() {
                return Err(CensusError::Cycle { pid });
            }
        }
    }

    let mut processes: BTreeMap<i32, TaskInfo> = BTreeMap::new();
    let mut threads: BTreeMap<(i32, i32), ThreadInfo> = BTreeMap::new();
    let mut ordered: Vec<i32> = members.into_iter().collect();
    ordered.sort_unstable();
    for pid in ordered {
        let info = by_pid[&pid];
        let task_list = src.thread_stats(pid)?;
        let leader = task_list.iter().find(|t| t.tid == pid).ok_or_else(|| {
            CensusError::Inconsistent(format!(
                "process {pid} has no leader thread in its task listing"
            ))
        })?;
        if leader.starttime != info.starttime {
            return Err(CensusError::Inconsistent(format!(
                "process {pid} starttime {} disagrees with leader thread starttime {}",
                info.starttime, leader.starttime
            )));
        }
        let mut seen_tids: HashSet<i32> = HashSet::new();
        for t in task_list {
            if t.tgid != pid || !seen_tids.insert(t.tid) {
                return Err(CensusError::Inconsistent(format!(
                    "process {pid} task listing has a duplicate or foreign thread {}",
                    t.tid
                )));
            }
            threads.insert((pid, t.tid), t);
        }
        processes.insert(pid, info);
    }
    Ok(Census {
        root_pid: root,
        processes,
        threads,
    })
}

/// [`census_tree`] with bounded retries, for censusing a *running*
/// tree where short-lived processes/threads legitimately race the
/// scan. Retrying a complete, consistent census is safe; after the
/// last attempt the error is returned (fail closed).
pub fn census_with_retries(
    root: i32,
    src: &dyn ProcSource,
    attempts: usize,
) -> Result<Census, CensusError> {
    let attempts = attempts.max(1);
    let mut last = None;
    for _ in 0..attempts {
        match census_tree(root, src) {
            Ok(c) => return Ok(c),
            Err(e) => last = Some(e),
        }
    }
    Err(last.expect("attempts >= 1"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// Scripted source: each `on_*` queues one result, consumed in
    /// order, so recheck reads (dangling validation) are scripted
    /// explicitly. Unscripted stats read as `Vanished`.
    #[derive(Default)]
    struct FakeSource {
        lists: Mutex<VecDeque<Result<Vec<i32>, ProcError>>>,
        stats: Mutex<HashMap<i32, VecDeque<Result<TaskInfo, ProcError>>>>,
        threads: Mutex<HashMap<i32, VecDeque<Result<Vec<ThreadInfo>, ProcError>>>>,
    }

    impl FakeSource {
        fn new() -> Self {
            Self::default()
        }
        fn on_list(&self, r: Result<Vec<i32>, ProcError>) {
            self.lists.lock().unwrap().push_back(r);
        }
        fn on_stat(&self, pid: i32, r: Result<TaskInfo, ProcError>) {
            self.stats
                .lock()
                .unwrap()
                .entry(pid)
                .or_default()
                .push_back(r);
        }
        /// Queue a consistent stat + leader thread for `pid`.
        fn process(&self, pid: i32, ppid: i32, starttime: u64) {
            self.on_stat(
                pid,
                Ok(TaskInfo {
                    pid,
                    ppid,
                    starttime,
                    state: b'T',
                }),
            );
            self.on_threads(
                pid,
                Ok(vec![ThreadInfo {
                    tgid: pid,
                    tid: pid,
                    starttime,
                    state: b'T',
                }]),
            );
        }
        fn on_threads(&self, pid: i32, r: Result<Vec<ThreadInfo>, ProcError>) {
            self.threads
                .lock()
                .unwrap()
                .entry(pid)
                .or_default()
                .push_back(r);
        }
    }

    impl ProcSource for FakeSource {
        fn list_pids(&self) -> Result<Vec<i32>, ProcError> {
            self.lists
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(ProcError::Io("unscripted list".into())))
        }
        fn process_stat(&self, pid: i32) -> Result<TaskInfo, ProcError> {
            self.stats
                .lock()
                .unwrap()
                .get_mut(&pid)
                .and_then(|q| q.pop_front())
                .unwrap_or(Err(ProcError::Vanished))
        }
        fn thread_stats(&self, pid: i32) -> Result<Vec<ThreadInfo>, ProcError> {
            self.threads
                .lock()
                .unwrap()
                .get_mut(&pid)
                .and_then(|q| q.pop_front())
                .unwrap_or_else(|| Err(ProcError::Vanished))
        }
        fn thread_stat(&self, pid: i32, tid: i32) -> Result<ThreadInfo, ProcError> {
            // Tests script threads wholesale via thread_stats; a
            // single-thread read is answered from the same queues'
            // next canned listing when present.
            let list = self.thread_stats(pid)?;
            list.into_iter()
                .find(|t| t.tid == tid)
                .ok_or(ProcError::Vanished)
        }
    }

    fn task(pid: i32, ppid: i32, starttime: u64, state: u8) -> TaskInfo {
        TaskInfo {
            pid,
            ppid,
            starttime,
            state,
        }
    }

    #[test]
    fn stat_parser_handles_real_shapes_and_rejects_junk() {
        // Comm with spaces and parens; non-UTF-8 comm bytes.
        let line = b"4242 (my proc (x)\xff) S 7 4242 4242 0 -1 4194560 100 0 0 0 5 2 0 0 20 0 3 0 987654321 100 0";
        let info = parse_stat_bytes(line, 4242).unwrap();
        assert_eq!(info.ppid, 7);
        assert_eq!(info.state, b'S');
        assert_eq!(info.starttime, 987654321);
        // Truncated / wrong pid / non-numeric fields are Malformed.
        assert!(matches!(
            parse_stat_bytes(b"4242 (x) S", 4242),
            Err(ProcError::Malformed(_))
        ));
        assert!(matches!(
            parse_stat_bytes(line, 9999),
            Err(ProcError::Malformed(_))
        ));
        let bad_ppid = b"5 (x) S nope 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 111 0";
        assert!(matches!(
            parse_stat_bytes(bad_ppid, 5),
            Err(ProcError::Malformed(_))
        ));
        // 18 zero fields after state puts "nope" exactly at starttime.
        let bad_start = b"5 (x) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 nope 0";
        assert!(matches!(
            parse_stat_bytes(bad_start, 5),
            Err(ProcError::Malformed(_))
        ));
    }

    #[test]
    fn enumeration_and_stat_failures_fail_closed() {
        // /proc listing itself fails.
        let fake = FakeSource::new();
        fake.on_list(Err(ProcError::Io("read_dir failed".into())));
        assert!(matches!(
            census_tree(10, &fake),
            Err(CensusError::Proc(ProcError::Io(_)))
        ));

        // A tree member cannot be inspected (permission): never skip.
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10, 11]));
        fake.process(10, 7, 100);
        fake.on_stat(11, Err(ProcError::Permission("hidepid".into())));
        assert!(matches!(
            census_tree(10, &fake),
            Err(CensusError::Proc(ProcError::Permission(_)))
        ));

        // Malformed stat data on a member: fail, don't skip.
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10, 11]));
        fake.process(10, 7, 100);
        fake.on_stat(11, Err(ProcError::Malformed("truncated".into())));
        assert!(matches!(
            census_tree(10, &fake),
            Err(CensusError::Proc(ProcError::Malformed(_)))
        ));

        // Duplicate pid in the listing.
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10, 10]));
        fake.process(10, 7, 100);
        assert!(matches!(
            census_tree(10, &fake),
            Err(CensusError::Duplicate(10))
        ));
    }

    #[test]
    fn vanished_unrelated_pid_is_skipped_but_root_must_exist() {
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10, 99]));
        fake.process(10, 7, 100);
        fake.on_stat(99, Err(ProcError::Vanished));
        let census = census_tree(10, &fake).unwrap();
        assert_eq!(census.process_count(), 1);

        // Root vanished between listing and stat.
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10]));
        fake.on_stat(10, Err(ProcError::Vanished));
        assert!(matches!(
            census_tree(10, &fake),
            Err(CensusError::RootMissing)
        ));
    }

    #[test]
    fn dangling_child_of_vanished_member_rejects_census() {
        // Root 10 -> 11 (vanishes) -> 12 still reports ppid 11.
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10, 11, 12]));
        fake.process(10, 7, 100);
        fake.on_stat(11, Err(ProcError::Vanished));
        // First scan read of 12, then the dangling recheck read.
        fake.on_stat(12, Ok(task(12, 11, 300, b'T')));
        fake.on_stat(12, Ok(task(12, 11, 300, b'T')));
        assert!(matches!(
            census_tree(10, &fake),
            Err(CensusError::Dangling { pid: 12, ppid: 11 })
        ));
    }

    #[test]
    fn reparented_child_after_parent_exit_is_benign_race() {
        // Same shape, but 12's recheck shows it was reparented to the
        // root (11 exited during the scan): the recheck clears it.
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10, 11, 12]));
        fake.process(10, 7, 100);
        fake.on_stat(11, Err(ProcError::Vanished));
        fake.on_stat(12, Ok(task(12, 11, 300, b'S')));
        fake.on_stat(12, Ok(task(12, 10, 300, b'S'))); // recheck: ppid now root
        // 12 is not a member of the first-scan tree (ppid was 11), so
        // the census holds only the root — consistent for a running
        // tree; retries (preflight) would re-census.
        let census = census_tree(10, &fake).unwrap();
        assert_eq!(census.process_count(), 1);
    }

    #[test]
    fn cycle_in_parent_graph_rejects_census() {
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10, 11, 12]));
        fake.process(10, 7, 100);
        fake.on_stat(11, Ok(task(11, 12, 200, b'S')));
        fake.on_stat(12, Ok(task(12, 11, 300, b'S')));
        assert!(matches!(
            census_tree(10, &fake),
            Err(CensusError::Cycle { pid: 11 })
        ));
    }

    #[test]
    fn thread_listing_failures_and_leader_mismatch_reject_census() {
        // Member thread listing vanishes (thread exited mid-listing).
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10, 11]));
        fake.process(10, 7, 100);
        fake.on_stat(11, Ok(task(11, 10, 200, b'T')));
        fake.on_threads(11, Err(ProcError::Vanished));
        assert!(matches!(
            census_tree(10, &fake),
            Err(CensusError::Proc(ProcError::Vanished))
        ));

        // Leader thread starttime disagrees with the process row.
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10, 11]));
        fake.process(10, 7, 100);
        fake.on_stat(11, Ok(task(11, 10, 200, b'T')));
        fake.on_threads(
            11,
            Ok(vec![ThreadInfo {
                tgid: 11,
                tid: 11,
                starttime: 999,
                state: b'T',
            }]),
        );
        assert!(matches!(
            census_tree(10, &fake),
            Err(CensusError::Inconsistent(_))
        ));

        // No leader thread in the listing.
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10, 11]));
        fake.process(10, 7, 100);
        fake.on_stat(11, Ok(task(11, 10, 200, b'T')));
        fake.on_threads(
            11,
            Ok(vec![ThreadInfo {
                tgid: 11,
                tid: 11001,
                starttime: 200,
                state: b'T',
            }]),
        );
        assert!(matches!(
            census_tree(10, &fake),
            Err(CensusError::Inconsistent(_))
        ));
    }

    #[test]
    fn complete_tree_with_threads_censuses_exactly() {
        let fake = FakeSource::new();
        fake.on_list(Ok(vec![10, 11, 12, 77]));
        fake.process(10, 7, 100);
        fake.on_stat(11, Ok(task(11, 10, 200, b'T')));
        fake.on_threads(
            11,
            Ok(vec![
                ThreadInfo {
                    tgid: 11,
                    tid: 11,
                    starttime: 200,
                    state: b'T',
                },
                ThreadInfo {
                    tgid: 11,
                    tid: 11002,
                    starttime: 200,
                    state: b't',
                },
            ]),
        );
        fake.on_stat(12, Ok(task(12, 11, 300, b'T')));
        fake.on_threads(
            12,
            Ok(vec![ThreadInfo {
                tgid: 12,
                tid: 12,
                starttime: 300,
                state: b'T',
            }]),
        );
        fake.on_stat(77, Err(ProcError::Vanished)); // unrelated churn
        let census = census_tree(10, &fake).unwrap();
        assert_eq!(census.process_count(), 3);
        assert_eq!(census.thread_count(), 4);
        assert_eq!(census.root().unwrap().starttime, 100);
        assert_eq!(census.threads_of(11).len(), 2);
    }

    #[test]
    fn retries_recover_from_a_torn_first_scan() {
        let fake = FakeSource::new();
        // Attempt 1: permission failure. Attempt 2: complete.
        fake.on_list(Ok(vec![10]));
        fake.on_stat(10, Err(ProcError::Permission("transient".into())));
        fake.on_list(Ok(vec![10]));
        fake.process(10, 7, 100);
        let census = census_with_retries(10, &fake, 3).unwrap();
        assert_eq!(census.process_count(), 1);
    }

    #[test]
    fn real_proc_source_reads_this_process() {
        let src = RealProcSource;
        let me = std::process::id() as i32;
        let pids = src.list_pids().unwrap();
        assert!(pids.contains(&me));
        let info = src.process_stat(me).unwrap();
        assert_eq!(info.pid, me);
        assert!(info.starttime > 0);
        let threads = src.thread_stats(me).unwrap();
        assert!(
            threads
                .iter()
                .any(|t| t.tid == me && t.starttime == info.starttime)
        );
        // A pid far beyond pid_max is classified Vanished, not a
        // generic error.
        assert!(matches!(
            src.process_stat(999_999_999),
            Err(ProcError::Vanished)
        ));
    }
}
