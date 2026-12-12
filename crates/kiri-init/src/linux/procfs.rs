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
    /// One thread's row, or a classified error. (Seam for per-task
    /// revalidation; the current protocol validates leaders and
    /// verifies threads by census.)
    #[allow(dead_code)]
    fn thread_stat(&self, pid: i32, tid: i32) -> Result<ThreadInfo, ProcError>;

    // -- pidfd signalling (identity-safe) -----------------------------------
    //
    // A pidfd handle binds to one task incarnation at open time: if
    // the task exits and its pid is reused, the handle still refers
    // to the *original* task (signalling it then fails `Vanished`
    // rather than reaching the innocent new process). Numeric-pid
    // `kill` has no such guarantee and is never used for resumption.

    /// Stable reference to one task (`tid` may be a non-leader thread).
    type PidFd: Sized;
    /// Opens a pidfd for `tid`, or a classified error. Pidfds bind
    /// only thread-group *leaders* (the kernel refuses non-leader
    /// tids) — group stops are signalled through the leader and
    /// verified per thread. `Unsupported` means the kernel lacks
    /// pidfd support — callers must fail closed, never fall back to
    /// `kill(pid, …)`.
    fn open_pidfd(&self, tid: i32) -> Result<Self::PidFd, ProcError>;
    /// The tid the handle was opened for.
    fn pidfd_tid(&self, fd: &Self::PidFd) -> i32;
    /// Sends `sig` through the handle. `Vanished` means the task
    /// behind the handle has exited (the signal reached nobody).
    fn send_signal(&self, fd: &Self::PidFd, sig: i32) -> Result<(), ProcError>;
    /// True once the task behind the handle has exited (zombie counts
    /// as exited: its pid cannot be reused until reaped, and the
    /// pidfd reports readable from exit on).
    fn pidfd_exited(&self, fd: &Self::PidFd) -> bool;
}

/// Proves pidfd support on this kernel by opening (and immediately
/// closing) a pidfd for the calling process. `Unsupported` here must
/// refuse checkpoint capture before any workload is stopped.
pub fn ensure_pidfd_support<S: ProcSource>(src: &S) -> Result<(), ProcError> {
    let me = std::process::id() as i32;
    let handle = src.open_pidfd(me)?;
    let _ = src.pidfd_tid(&handle);
    Ok(())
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

    type PidFd = PidFd;

    fn open_pidfd(&self, tid: i32) -> Result<PidFd, ProcError> {
        PidFd::open(tid)
    }
    fn pidfd_tid(&self, fd: &PidFd) -> i32 {
        fd.tid
    }
    fn send_signal(&self, fd: &PidFd, sig: i32) -> Result<(), ProcError> {
        fd.send_signal(sig)
    }
    fn pidfd_exited(&self, fd: &PidFd) -> bool {
        fd.exited()
    }
}

/// A real pidfd: an owned descriptor bound to one task incarnation
/// for as long as it is kept alive. Closed deterministically on drop.
#[derive(Debug)]
pub struct PidFd {
    fd: std::os::fd::OwnedFd,
    tid: i32,
}

fn pidfd_errno(op: &str, tid: i32, errno: i32) -> ProcError {
    match errno {
        x if x == libc::ENOSYS || x == libc::EINVAL => ProcError::Unsupported(format!(
            "{op} for task {tid}: kernel pidfd support unavailable (errno {errno})"
        )),
        // ESRCH: no such process. ENOENT: pidfd_open on a non-leader
        // tid (or a vanished /proc entry) — same "no such task"
        // meaning for callers.
        x if x == libc::ESRCH || x == libc::ENOENT => ProcError::Vanished,
        x if x == libc::EPERM || x == libc::EACCES => {
            ProcError::Permission(format!("{op} for task {tid}: errno {errno}"))
        }
        other => ProcError::Io(format!("{op} for task {tid}: errno {other}")),
    }
}

/// One raw pidfd syscall with `EINTR` retry. Negative return means
/// errno was set by the kernel.
fn pidfd_syscall(
    nr: std::os::raw::c_long,
    a1: usize,
    a2: usize,
    a3: *mut std::ffi::c_void,
    a4: usize,
) -> std::os::raw::c_long {
    loop {
        // SAFETY: fixed syscall numbers from libc's SYS_* constants
        // with scalar/pointer arguments the kernel copies as needed.
        let r = unsafe { libc::syscall(nr, a1, a2, a3, a4) };
        if r == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return r;
    }
}

impl PidFd {
    pub fn open(tid: i32) -> Result<Self, ProcError> {
        if tid <= 0 {
            return Err(ProcError::Malformed(format!("invalid tid {tid}")));
        }
        // SAFETY: SYS_pidfd_open(pid, flags=0) — plain scalars.
        let r = pidfd_syscall(
            libc::SYS_pidfd_open,
            tid as usize,
            0,
            std::ptr::null_mut(),
            0,
        );
        if r < 0 {
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            return Err(pidfd_errno("pidfd_open", tid, errno));
        }
        if r > i32::MAX as std::os::raw::c_long {
            return Err(ProcError::Io(
                "pidfd_open returned an implausible fd".into(),
            ));
        }
        // SAFETY: the kernel returned a fresh owned descriptor.
        let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(r as i32) };
        Ok(PidFd { fd, tid })
    }

    pub fn send_signal(&self, sig: i32) -> Result<(), ProcError> {
        use std::os::fd::AsRawFd as _;
        // SAFETY: SYS_pidfd_send_signal(fd, sig, NULL, 0) on our own
        // owned pidfd — the kernel resolves the task behind the
        // descriptor, never a bare numeric pid.
        let r = pidfd_syscall(
            libc::SYS_pidfd_send_signal,
            self.fd.as_raw_fd() as usize,
            sig as usize,
            std::ptr::null_mut(),
            0,
        );
        if r < 0 {
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            return Err(pidfd_errno("pidfd_send_signal", self.tid, errno));
        }
        Ok(())
    }

    pub fn exited(&self) -> bool {
        use std::os::fd::AsRawFd as _;
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: valid pollfd for our descriptor, zero timeout.
        let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
        ready > 0 && pfd.revents & (libc::POLLIN | libc::POLLHUP) != 0
    }
}

/// Reads every process in `/proc` once (the raw material for a tree
/// census). `Vanished` races (a process that exited between listing
/// and stat) are collected and skipped; every other failure aborts.
/// Returns `(present, vanished_pids)`.
fn scan_all<S: ProcSource>(
    src: &S,
) -> Result<(BTreeMap<i32, TaskInfo>, HashSet<i32>), CensusError> {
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
pub fn census_tree<S: ProcSource>(root: i32, src: &S) -> Result<Census, CensusError> {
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
pub fn census_with_retries<S: ProcSource>(
    root: i32,
    src: &S,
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

/// One complete global process scan (no tree validation): every
/// present process by pid. Used by post-resume verification, where
/// membership is judged by pinned (pid, starttime) identity rather
/// than ppid ancestry (resumed processes may exit and their children
/// reparent). Enumeration/permission/malformed failures still fail
/// the scan; only genuinely vanished pids are skipped.
pub fn scan_all_processes<S: ProcSource>(src: &S) -> Result<BTreeMap<i32, TaskInfo>, CensusError> {
    Ok(scan_all(src)?.0)
}

// ---- verified resumption -----------------------------------------------------
//
// The protocol shared by the agent's normal capture path and the
// independent resume watchdog (M2.15.1): one authoritative census of
// the stopped tree, pidfd-validated SIGCONT to every stopped task,
// then per-identity verification. `resumed` is true only when every
// original process/thread is accounted for — present and running, or
// proven (via its pidfd) to have exited *after* a successful SIGCONT
// — and the pinned root is present, unchanged, and running. Absence
// of stopped tasks in a scan is never, by itself, success.

/// Bounds for [`resume_tree`].
#[derive(Debug, Clone, Copy)]
pub struct ResumeOptions {
    /// How long verification polls for every task to settle.
    pub verify_window: std::time::Duration,
    /// Retries for the initial (stopped-tree) census.
    pub census_retries: usize,
}

impl Default for ResumeOptions {
    fn default() -> Self {
        ResumeOptions {
            verify_window: std::time::Duration::from_secs(5),
            census_retries: 3,
        }
    }
}

/// The audited outcome of one [`resume_tree`] attempt. Counts are
/// process-level unless named `tasks`; `resumed` requires every
/// verification to be complete.
#[derive(Debug, Clone, Default)]
pub struct ResumeOutcome {
    pub resumed: bool,
    /// The pinned root is present with its original identity and no
    /// root task remains stopped.
    pub root_healthy: bool,
    pub original_processes: usize,
    pub original_threads: usize,
    pub already_running_processes: usize,
    /// Tasks (threads) that received a successful SIGCONT.
    pub signalled_tasks: usize,
    /// Original processes verified present and running at the end.
    pub confirmed_resumed_processes: usize,
    /// Original processes proven exited after successful resumption
    /// (or after running normally): acceptable, counted separately.
    pub exited_after_resume_processes: usize,
    /// Tasks whose SIGCONT could not be delivered (any cause).
    pub signal_failure_tasks: usize,
    /// Original processes that could not be accounted for (vanished
    /// before resumption, identity mismatch, still stopped at the
    /// deadline, or unverifiable). Nonzero ⇒ `resumed == false`.
    pub unverified_processes: usize,
    pub census_error: Option<String>,
    pub detail: String,
}

impl ResumeOutcome {
    fn fail_detail(&self) -> String {
        format!(
            "tree resume unverified: original={} threads={} already_running={} signalled={} confirmed={} exited_after={} signal_failures={} unverified={} root_healthy={}{}",
            self.original_processes,
            self.original_threads,
            self.already_running_processes,
            self.signalled_tasks,
            self.confirmed_resumed_processes,
            self.exited_after_resume_processes,
            self.signal_failure_tasks,
            self.unverified_processes,
            self.root_healthy,
            self.census_error
                .as_ref()
                .map(|e| format!(" census_error={e}"))
                .unwrap_or_default()
        )
    }
}

fn task_stopped(state: u8) -> bool {
    state == b'T' || state == b't'
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskVerdict {
    Running,
    ExitedAfterResume,
    /// Exited/disappeared before a successful resumption was proven.
    LostBeforeResume,
    /// Identity could not be validated (pid reuse / stat mismatch).
    IdentityMismatch,
    /// Signalling failed for a reason other than the task exiting.
    SignalFailed,
    /// Not yet settled when verification ended.
    Unresolved,
}

/// Per-process classification carried through verification polling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessVerdict {
    Running,
    ExitedAfterResume,
    TerminalFailure,
    Unresolved,
}

struct TaskRecord<S: ProcSource> {
    pid: i32,
    tid: i32,
    starttime: u64,
    was_stopped: bool,
    /// Kept alive from validation until the outcome is final: the
    /// pidfd is what binds signalling and exit proof to this exact
    /// task incarnation.
    handle: Option<S::PidFd>,
    signal_ok: bool,
    pre_verdict: Option<TaskVerdict>,
}

/// Resumes the tree rooted at (`root_pid`, `root_starttime`) and
/// verifies every original task, per the module protocol above.
/// Works on any [`ProcSource`]; production uses [`RealProcSource`]
/// for both the agent and the watchdog. Idempotent: resuming an
/// already-running tree signals nothing and verifies it running.
pub fn resume_tree<S: ProcSource>(
    root_pid: i32,
    root_starttime: u64,
    src: &S,
    opts: &ResumeOptions,
) -> ResumeOutcome {
    let mut out = ResumeOutcome::default();
    let census = match census_with_retries(root_pid, src, opts.census_retries) {
        Ok(c) => c,
        Err(e) => {
            out.census_error = Some(e.to_string());
            out.detail = out.fail_detail();
            return out;
        }
    };
    out.original_processes = census.process_count();
    out.original_threads = census.thread_count();
    let root_info = census.root();
    if root_info.is_none_or(|t| t.starttime != root_starttime) {
        // The pinned root is gone or replaced: never signal by
        // anything but validated identity, and report failure.
        out.unverified_processes = census.process_count();
        out.detail = format!(
            "root identity mismatch (pinned starttime {root_starttime}, observed {:?}): {}",
            root_info.map(|t| t.starttime),
            out.fail_detail()
        );
        return out;
    }

    // Which processes were already running (no stopped thread)?
    let mut running_pids: HashSet<i32> = HashSet::new();
    for pid in census.processes.keys() {
        let any_stopped = census
            .threads_of(*pid)
            .iter()
            .any(|t| task_stopped(t.state));
        if !any_stopped {
            running_pids.insert(*pid);
        }
    }
    out.already_running_processes = running_pids.len();

    // One record per original task (leader thread included).
    let mut records: Vec<TaskRecord<S>> = Vec::with_capacity(census.thread_count());
    let mut by_key: HashMap<(i32, i32), usize> = HashMap::new();
    for ((pid, tid), t) in &census.threads {
        by_key.insert((*pid, *tid), records.len());
        records.push(TaskRecord {
            pid: *pid,
            tid: *tid,
            starttime: t.starttime,
            was_stopped: task_stopped(t.state),
            handle: None,
            signal_ok: false,
            pre_verdict: None,
        });
    }

    // Signalling is per *process*: the Linux pidfd API binds only
    // thread-group leaders (`pidfd_open` on a non-leader tid fails).
    // A group stop (the CRIU --leave-stopped end state) clears for
    // the whole thread group when SIGCONT is delivered to the
    // leader — proven against the real kernel in
    // `multithreaded_process_resumes_all_threads` — so every stopped
    // process is signalled once through its leader pidfd, and every
    // thread is still *verified* individually below. A leader whose
    // pidfd cannot be validated fails its whole process closed.
    let needs_signal: HashMap<i32, bool> = census
        .processes
        .keys()
        .map(|pid| {
            let any = census
                .threads_of(*pid)
                .iter()
                .any(|t| task_stopped(t.state));
            (*pid, any)
        })
        .collect();

    // Identity validation + pidfd acquisition for every leader that
    // needs signalling, plus the root leader (its pidfd proves root
    // exit vs. absence in verification).
    for rec in records.iter_mut() {
        if rec.tid != rec.pid {
            continue;
        }
        let needs_handle = needs_signal[&rec.pid] || rec.pid == root_pid;
        if !needs_handle {
            continue;
        }
        match src.open_pidfd(rec.tid) {
            Err(ProcError::Vanished) => {
                rec.pre_verdict = Some(TaskVerdict::LostBeforeResume);
            }
            Err(_) => {
                rec.pre_verdict = Some(TaskVerdict::SignalFailed);
            }
            Ok(handle) => {
                // Re-validate identity *while holding the pidfd*: the
                // stat must still name this exact incarnation. A
                // mismatch means the pid was reused between census
                // and pidfd_open — the new process is never signalled.
                match src.process_stat(rec.pid) {
                    Ok(now) if now.starttime == rec.starttime => {
                        if src.pidfd_exited(&handle) {
                            rec.pre_verdict = Some(TaskVerdict::LostBeforeResume);
                        }
                        rec.handle = Some(handle);
                    }
                    Ok(_) => {
                        rec.pre_verdict = Some(TaskVerdict::IdentityMismatch);
                    }
                    Err(ProcError::Vanished) => {
                        rec.pre_verdict = Some(TaskVerdict::LostBeforeResume);
                    }
                    Err(_) => {
                        rec.pre_verdict = Some(TaskVerdict::IdentityMismatch);
                    }
                }
            }
        }
    }

    // SIGCONT every stopped process through its validated leader
    // pidfd; a success covers (and counts) all its stopped threads.
    for pid in census.processes.keys() {
        if !needs_signal[pid] {
            continue;
        }
        let leader_idx = by_key[&(*pid, *pid)];
        let leader_verdict = records[leader_idx].pre_verdict;
        let outcome: Result<(), TaskVerdict> = if let Some(v) = leader_verdict {
            Err(v)
        } else if let Some(handle) = &records[leader_idx].handle {
            if src.pidfd_exited(handle) {
                Err(TaskVerdict::LostBeforeResume)
            } else {
                match src.send_signal(handle, libc::SIGCONT) {
                    Ok(()) => Ok(()),
                    Err(ProcError::Vanished) => Err(TaskVerdict::LostBeforeResume),
                    Err(_) => Err(TaskVerdict::SignalFailed),
                }
            }
        } else {
            Err(TaskVerdict::IdentityMismatch)
        };
        let mut covered = 0usize;
        for rec in records
            .iter_mut()
            .filter(|r| r.pid == *pid && r.was_stopped)
        {
            covered += 1;
            match outcome {
                Ok(()) => rec.signal_ok = true,
                Err(v) => {
                    if rec.pre_verdict.is_none() {
                        rec.pre_verdict = Some(v);
                    }
                }
            }
        }
        if outcome.is_ok() {
            out.signalled_tasks += covered;
        }
    }
    out.signal_failure_tasks = records
        .iter()
        .filter(|r| r.pre_verdict == Some(TaskVerdict::SignalFailed))
        .count();

    // Verification polling: classify every original process by
    // identity in each complete global scan until all settle.
    let deadline = std::time::Instant::now() + opts.verify_window;
    let mut verdicts: HashMap<i32, ProcessVerdict> = HashMap::new();
    let mut root_healthy = false;
    loop {
        let scan = scan_all_processes(src);
        let mut new_stopped_descendant = false;
        let mut root_now_healthy = false;
        match scan {
            Ok(scan) => {
                // Per-process classification.
                for pid in census.processes.keys() {
                    let orig = census.processes[pid];
                    let present = scan
                        .get(pid)
                        .filter(|t| t.starttime == orig.starttime)
                        .copied();
                    let verdict =
                        classify_process(*pid, root_pid, &orig, present, &records, &by_key, src);
                    verdicts.insert(*pid, verdict);
                }
                // Root health: pinned identity present and running.
                if let Some(root_now) = scan
                    .get(&root_pid)
                    .filter(|t| t.starttime == root_starttime)
                {
                    let root_threads_stopped =
                        records.iter().filter(|r| r.pid == root_pid).any(|r| {
                            task_verdict_present(r, *root_now, src) == TaskVerdict::Unresolved
                        });
                    root_now_healthy = !task_stopped(root_now.state) && !root_threads_stopped;
                }
                // New stopped descendants of the root (forked during
                // verification) keep verification open: they were
                // created stopped (or stopped externally) out of a
                // tree we are proving resumed.
                for info in scan.values() {
                    let is_original = census
                        .processes
                        .get(&info.pid)
                        .is_some_and(|t| t.starttime == info.starttime);
                    if is_original {
                        continue;
                    }
                    if task_stopped(info.state) && is_descendant_of(&scan, info.pid, root_pid) {
                        new_stopped_descendant = true;
                        break;
                    }
                }
                root_healthy = root_now_healthy && !new_stopped_descendant;
            }
            Err(_) => {
                // A torn verification scan proves nothing this round.
                for pid in census.processes.keys() {
                    verdicts.insert(*pid, ProcessVerdict::Unresolved);
                }
            }
        }
        let settled = verdicts.values().all(|v| *v != ProcessVerdict::Unresolved);
        if settled && (root_healthy || root_definitively_gone(&verdicts, root_pid)) {
            break;
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // Final accounting from the last classification.
    let mut confirmed = 0usize;
    let mut exited_after = 0usize;
    let mut unverified = 0usize;
    for pid in census.processes.keys() {
        match verdicts.get(pid) {
            Some(ProcessVerdict::Running) => confirmed += 1,
            Some(ProcessVerdict::ExitedAfterResume) => exited_after += 1,
            _ => unverified += 1,
        }
    }
    out.confirmed_resumed_processes = confirmed;
    out.exited_after_resume_processes = exited_after;
    out.unverified_processes = unverified;
    out.root_healthy = root_healthy;
    out.resumed = out.root_healthy
        && unverified == 0
        && out.signal_failure_tasks == 0
        && out.census_error.is_none();
    out.detail = if out.resumed {
        format!(
            "resumed verified: original={} threads={} already_running={} signalled={} confirmed={} exited_after={} signal_failures=0 unverified=0 root_healthy=true",
            out.original_processes,
            out.original_threads,
            out.already_running_processes,
            out.signalled_tasks,
            out.confirmed_resumed_processes,
            out.exited_after_resume_processes,
        )
    } else {
        out.fail_detail()
    };
    out
}

fn root_definitively_gone(verdicts: &HashMap<i32, ProcessVerdict>, root_pid: i32) -> bool {
    matches!(
        verdicts.get(&root_pid),
        Some(ProcessVerdict::ExitedAfterResume | ProcessVerdict::TerminalFailure)
    )
}

/// Is `pid` a descendant of (or equal to) `root` in this scan's ppid
/// graph? Bounded walk; a cycle simply answers false.
fn is_descendant_of(scan: &BTreeMap<i32, TaskInfo>, pid: i32, root: i32) -> bool {
    let mut cur = pid;
    let mut steps = 0usize;
    loop {
        if cur == root {
            return true;
        }
        let Some(info) = scan.get(&cur) else {
            return false;
        };
        cur = info.ppid;
        steps += 1;
        if steps > scan.len() + 1 {
            return false;
        }
    }
}

/// Aggregates task verdicts into one process verdict.
fn classify_process<S: ProcSource>(
    pid: i32,
    root_pid: i32,
    orig: &TaskInfo,
    present: Option<TaskInfo>,
    records: &[TaskRecord<S>],
    by_key: &HashMap<(i32, i32), usize>,
    src: &S,
) -> ProcessVerdict {
    let _ = orig;
    let leader = &records[by_key[&(pid, pid)]];
    if present.is_none() {
        // Whole process (this identity) absent: judge by the leader.
        if let Some(v) = leader.pre_verdict {
            return match v {
                TaskVerdict::LostBeforeResume
                | TaskVerdict::IdentityMismatch
                | TaskVerdict::SignalFailed => ProcessVerdict::TerminalFailure,
                _ => ProcessVerdict::Unresolved,
            };
        }
        if let Some(handle) = &leader.handle {
            if src.pidfd_exited(handle) {
                return if !leader.was_stopped || leader.signal_ok {
                    ProcessVerdict::ExitedAfterResume
                } else {
                    ProcessVerdict::TerminalFailure
                };
            }
            return ProcessVerdict::Unresolved;
        }
        return if leader.was_stopped && !leader.signal_ok {
            ProcessVerdict::TerminalFailure
        } else {
            ProcessVerdict::ExitedAfterResume
        };
    }
    // Process present: every original thread must settle running or
    // exited-after-resume. The root itself may never count as
    // exited-after-resume (root health is judged separately, and a
    // root that exited is by definition not healthy).
    let mut all_running_or_exited = true;
    let mut any_running = false;
    for rec in records.iter().filter(|r| r.pid == pid) {
        let verdict = task_verdict_present(rec, present.unwrap(), src);
        match verdict {
            TaskVerdict::Running => any_running = true,
            TaskVerdict::ExitedAfterResume => {}
            TaskVerdict::Unresolved => all_running_or_exited = false,
            TaskVerdict::LostBeforeResume
            | TaskVerdict::IdentityMismatch
            | TaskVerdict::SignalFailed => return ProcessVerdict::TerminalFailure,
        }
    }
    if !all_running_or_exited {
        return ProcessVerdict::Unresolved;
    }
    if pid == root_pid {
        return if any_running {
            ProcessVerdict::Running
        } else {
            // Root present but every thread exited-after?? Impossible
            // for a present leader; treat as unresolved evidence.
            ProcessVerdict::Unresolved
        };
    }
    ProcessVerdict::Running
}

/// `verdict_for_task_in_scan` specialised for a present process row.
fn task_verdict_present<S: ProcSource>(
    rec: &TaskRecord<S>,
    present: TaskInfo,
    src: &S,
) -> TaskVerdict {
    if let Some(v) = rec.pre_verdict {
        return v;
    }
    if rec.tid == rec.pid {
        return if task_stopped(present.state) {
            TaskVerdict::Unresolved
        } else {
            TaskVerdict::Running
        };
    }
    match src.thread_stats(rec.pid) {
        Ok(list) => match list.iter().find(|t| t.tid == rec.tid) {
            Some(now) if now.starttime == rec.starttime => {
                if task_stopped(now.state) {
                    TaskVerdict::Unresolved
                } else {
                    TaskVerdict::Running
                }
            }
            Some(_) => TaskVerdict::Unresolved,
            None => {
                if !rec.was_stopped || rec.signal_ok {
                    TaskVerdict::ExitedAfterResume
                } else {
                    TaskVerdict::LostBeforeResume
                }
            }
        },
        Err(_) => TaskVerdict::Unresolved,
    }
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

        type PidFd = FakePidFd;
        fn open_pidfd(&self, tid: i32) -> Result<FakePidFd, ProcError> {
            Ok(FakePidFd { tid })
        }
        fn pidfd_tid(&self, fd: &FakePidFd) -> i32 {
            fd.tid
        }
        fn send_signal(&self, _fd: &FakePidFd, _sig: i32) -> Result<(), ProcError> {
            Ok(())
        }
        fn pidfd_exited(&self, _fd: &FakePidFd) -> bool {
            false
        }
    }

    struct FakePidFd {
        tid: i32,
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
        // The host kernel supports pidfds (the capability gate must
        // pass here; it is what lets resume_tree run at all).
        ensure_pidfd_support(&src).unwrap();
    }

    // ---- stateful simulation source for resume_tree -------------------------
    //
    // A faithful miniature kernel: processes/threads have states and
    // incarnations; SIGCONT through a pidfd only ever affects the
    // task incarnation the handle was opened for (generation check),
    // exactly like the real pidfd contract. The protocol logic under
    // test is resume_tree's; this fake only plays the kernel.

    #[derive(Clone)]
    struct SimThread {
        starttime: u64,
        state: u8,
    }

    struct SimProc {
        ppid: i32,
        starttime: u64,
        state: u8,
        generation: u64,
        threads: BTreeMap<i32, SimThread>,
        ignore_cont: bool,
        exit_on_cont: bool,
        signal_error: Option<ProcError>,
    }

    #[derive(Default)]
    struct SimSource {
        procs: Mutex<BTreeMap<i32, SimProc>>,
        exited_generations: Mutex<HashSet<(i32, u64)>>,
        pidfd_supported: Mutex<bool>,
        fail_list_times: Mutex<usize>,
        signals_sent: Mutex<usize>,
        reuse_on_open: Mutex<HashSet<i32>>,
        vanish_on_open: Mutex<HashSet<i32>>,
        spawn_on_first_cont: Mutex<Option<(i32, i32, u64, u8)>>,
        next_generation: Mutex<u64>,
    }

    struct SimPidFd {
        tid: i32,
        generation: u64,
    }

    impl SimSource {
        fn new() -> Self {
            SimSource {
                pidfd_supported: Mutex::new(true),
                ..Default::default()
            }
        }
        fn fresh_generation(&self) -> u64 {
            let mut g = self.next_generation.lock().unwrap();
            *g += 1;
            *g
        }
        /// Adds a process; `threads` lists non-leader (tid, state).
        fn add(&self, pid: i32, ppid: i32, starttime: u64, state: u8, threads: &[(i32, u8)]) {
            let generation = self.fresh_generation();
            let mut map = BTreeMap::new();
            map.insert(pid, SimThread { starttime, state });
            for (tid, st) in threads {
                map.insert(
                    *tid,
                    SimThread {
                        starttime,
                        state: *st,
                    },
                );
            }
            self.procs.lock().unwrap().insert(
                pid,
                SimProc {
                    ppid,
                    starttime,
                    state,
                    generation,
                    threads: map,
                    ignore_cont: false,
                    exit_on_cont: false,
                    signal_error: None,
                },
            );
        }
        fn mutate<F: FnOnce(&mut SimProc)>(&self, pid: i32, f: F) {
            if let Some(p) = self.procs.lock().unwrap().get_mut(&pid) {
                f(p);
            }
        }
        fn state_of(&self, pid: i32) -> Option<u8> {
            self.procs.lock().unwrap().get(&pid).map(|p| p.state)
        }
        fn remove(&self, pid: i32) {
            if let Some(p) = self.procs.lock().unwrap().remove(&pid) {
                self.exited_generations
                    .lock()
                    .unwrap()
                    .insert((pid, p.generation));
            }
        }
        /// Simulates pid reuse: the old incarnation exits and a new
        /// process takes the pid with a new starttime/state.
        fn replace_incarnation(&self, pid: i32, starttime: u64, state: u8) {
            let old_gen = self.procs.lock().unwrap().get(&pid).map(|p| p.generation);
            if let Some(g) = old_gen {
                self.exited_generations.lock().unwrap().insert((pid, g));
            }
            let generation = self.fresh_generation();
            let mut threads = BTreeMap::new();
            threads.insert(pid, SimThread { starttime, state });
            self.procs.lock().unwrap().insert(
                pid,
                SimProc {
                    ppid: 1,
                    starttime,
                    state,
                    generation,
                    threads,
                    ignore_cont: false,
                    exit_on_cont: false,
                    signal_error: None,
                },
            );
            let _ = old_gen;
        }
        fn find_thread(&self, tid: i32) -> Option<(i32, u64)> {
            // (owner pid, generation)
            self.procs
                .lock()
                .unwrap()
                .iter()
                .find_map(|(pid, p)| p.threads.contains_key(&tid).then_some((*pid, p.generation)))
        }
    }

    impl ProcSource for SimSource {
        type PidFd = SimPidFd;

        fn list_pids(&self) -> Result<Vec<i32>, ProcError> {
            let mut remaining = self.fail_list_times.lock().unwrap();
            if *remaining > 0 {
                *remaining -= 1;
                return Err(ProcError::Io("injected listing failure".into()));
            }
            drop(remaining);
            Ok(self.procs.lock().unwrap().keys().copied().collect())
        }
        fn process_stat(&self, pid: i32) -> Result<TaskInfo, ProcError> {
            self.procs
                .lock()
                .unwrap()
                .get(&pid)
                .map(|p| TaskInfo {
                    pid,
                    ppid: p.ppid,
                    starttime: p.starttime,
                    state: p.state,
                })
                .ok_or(ProcError::Vanished)
        }
        fn thread_stats(&self, pid: i32) -> Result<Vec<ThreadInfo>, ProcError> {
            let procs = self.procs.lock().unwrap();
            let p = procs.get(&pid).ok_or(ProcError::Vanished)?;
            Ok(p.threads
                .iter()
                .map(|(tid, t)| ThreadInfo {
                    tgid: pid,
                    tid: *tid,
                    starttime: t.starttime,
                    state: t.state,
                })
                .collect())
        }
        fn thread_stat(&self, pid: i32, tid: i32) -> Result<ThreadInfo, ProcError> {
            let procs = self.procs.lock().unwrap();
            let p = procs.get(&pid).ok_or(ProcError::Vanished)?;
            let t = p.threads.get(&tid).ok_or(ProcError::Vanished)?;
            Ok(ThreadInfo {
                tgid: pid,
                tid,
                starttime: t.starttime,
                state: t.state,
            })
        }
        fn open_pidfd(&self, tid: i32) -> Result<SimPidFd, ProcError> {
            if self.reuse_on_open.lock().unwrap().remove(&tid) {
                // The task exits and its pid is reused *before* the
                // open: the handle must bind to the new incarnation,
                // and resume_tree's starttime revalidation must then
                // refuse to signal it.
                let owner = self.find_thread(tid).map(|(pid, _)| pid).unwrap_or(tid);
                self.replace_incarnation(owner, 5555, b'S');
            }
            if self.vanish_on_open.lock().unwrap().remove(&tid) {
                let owner = self.find_thread(tid).map(|(pid, _)| pid).unwrap_or(tid);
                self.remove(owner);
                return Err(ProcError::Vanished);
            }
            if !*self.pidfd_supported.lock().unwrap() {
                return Err(ProcError::Unsupported("injected: no pidfd support".into()));
            }
            let (owner, generation) = self.find_thread(tid).ok_or(ProcError::Vanished)?;
            if owner != tid {
                // Kernel semantics: pidfd_open refuses non-leader tids.
                return Err(ProcError::Vanished);
            }
            Ok(SimPidFd { tid, generation })
        }
        fn pidfd_tid(&self, fd: &SimPidFd) -> i32 {
            fd.tid
        }
        fn send_signal(&self, fd: &SimPidFd, sig: i32) -> Result<(), ProcError> {
            let (owner, generation) = self.find_thread(fd.tid).ok_or(ProcError::Vanished)?;
            if generation != fd.generation {
                // Handle refers to a dead incarnation: like a real
                // pidfd, the signal reaches nobody (ESRCH) — never
                // the new process squatting on the pid.
                return Err(ProcError::Vanished);
            }
            {
                let procs = self.procs.lock().unwrap();
                let p = &procs[&owner];
                if let Some(e) = &p.signal_error {
                    return Err(e.clone());
                }
            }
            *self.signals_sent.lock().unwrap() += 1;
            if sig == libc::SIGCONT {
                let spawn = self.spawn_on_first_cont.lock().unwrap().take();
                if let Some((pid, ppid, start, state)) = spawn {
                    self.add(pid, ppid, start, state, &[]);
                }
                let mut procs = self.procs.lock().unwrap();
                let p = procs.get_mut(&owner).unwrap();
                if p.exit_on_cont {
                    let generation = p.generation;
                    drop(procs);
                    self.remove(owner);
                    let _ = generation;
                    return Ok(());
                }
                if !p.ignore_cont {
                    // Kernel group-stop semantics: SIGCONT to the
                    // leader clears the stop for every thread.
                    for t in p.threads.values_mut() {
                        t.state = b'S';
                    }
                    p.state = b'S';
                }
            }
            Ok(())
        }
        fn pidfd_exited(&self, fd: &SimPidFd) -> bool {
            match self.find_thread(fd.tid) {
                None => true,
                Some((_, generation)) => generation != fd.generation,
            }
        }
    }

    fn sim_tree() -> SimSource {
        // Root 10 (thread 1001 also stopped), child 11; all stopped.
        let sim = SimSource::new();
        sim.add(10, 7, 100, b'T', &[(1001, b't')]);
        sim.add(11, 10, 200, b'T', &[]);
        sim
    }

    fn fast_opts() -> ResumeOptions {
        ResumeOptions {
            verify_window: std::time::Duration::from_millis(400),
            census_retries: 2,
        }
    }

    #[test]
    fn resume_happy_path_accounts_every_task() {
        let sim = sim_tree();
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(out.resumed, "{}", out.detail);
        assert!(out.root_healthy);
        assert_eq!(out.original_processes, 2);
        assert_eq!(out.original_threads, 3);
        assert_eq!(out.already_running_processes, 0);
        assert_eq!(out.signalled_tasks, 3);
        assert_eq!(out.confirmed_resumed_processes, 2);
        assert_eq!(out.exited_after_resume_processes, 0);
        assert_eq!(out.unverified_processes, 0);
        assert_eq!(sim.state_of(10), Some(b'S'));
        assert_eq!(sim.state_of(11), Some(b'S'));
    }

    #[test]
    fn resume_already_running_signals_nothing() {
        let sim = SimSource::new();
        sim.add(10, 7, 100, b'S', &[(1001, b'S')]);
        sim.add(11, 10, 200, b'R', &[]);
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(out.resumed, "{}", out.detail);
        assert_eq!(out.already_running_processes, 2);
        assert_eq!(out.signalled_tasks, 0);
    }

    #[test]
    fn resume_root_identity_mismatch_signals_nobody() {
        let sim = sim_tree();
        let out = resume_tree(10, 999, &sim, &fast_opts());
        assert!(!out.resumed);
        assert!(!out.root_healthy);
        assert_eq!(*sim.signals_sent.lock().unwrap(), 0);
        assert_eq!(sim.state_of(10), Some(b'T'));
    }

    #[test]
    fn resume_pid_reuse_at_open_is_never_signalled() {
        let sim = sim_tree();
        sim.reuse_on_open.lock().unwrap().insert(11);
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(!out.resumed, "{}", out.detail);
        assert!(out.unverified_processes >= 1);
        // The replacement process (starttime 5555, running) was never
        // signalled: its state is untouched and no SIGCONT counted it.
        assert_eq!(sim.state_of(11), Some(b'S'));
        assert_eq!(sim.process_stat(11).unwrap().starttime, 5555);
    }

    #[test]
    fn resume_without_pidfd_support_fails_every_signal() {
        let sim = sim_tree();
        *sim.pidfd_supported.lock().unwrap() = false;
        assert!(matches!(
            ensure_pidfd_support(&sim),
            Err(ProcError::Unsupported(_))
        ));
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(!out.resumed);
        assert!(out.signal_failure_tasks >= 1, "{}", out.detail);
    }

    #[test]
    fn resume_partial_signal_failure_fails_closed() {
        let sim = sim_tree();
        sim.mutate(11, |p| {
            p.signal_error = Some(ProcError::Permission("injected".into()));
        });
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(!out.resumed, "{}", out.detail);
        assert_eq!(out.signal_failure_tasks, 1);
        // Root resumed fine, but partial success is still failure.
        assert!(out.root_healthy);
    }

    #[test]
    fn resume_descendant_remaining_stopped_fails() {
        let sim = sim_tree();
        sim.mutate(11, |p| p.ignore_cont = true);
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(!out.resumed, "{}", out.detail);
        assert!(out.unverified_processes >= 1);
    }

    #[test]
    fn resume_root_remaining_stopped_fails() {
        let sim = sim_tree();
        sim.mutate(10, |p| p.ignore_cont = true);
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(!out.resumed, "{}", out.detail);
        assert!(!out.root_healthy);
    }

    #[test]
    fn resume_exit_after_successful_sigcont_is_acceptable() {
        let sim = sim_tree();
        sim.mutate(11, |p| p.exit_on_cont = true);
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(out.resumed, "{}", out.detail);
        assert_eq!(out.exited_after_resume_processes, 1);
        assert_eq!(out.confirmed_resumed_processes, 1);
    }

    #[test]
    fn resume_disappearing_before_signal_is_failure() {
        let sim = sim_tree();
        sim.vanish_on_open.lock().unwrap().insert(11);
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(!out.resumed, "{}", out.detail);
        assert!(out.unverified_processes >= 1);
    }

    #[test]
    fn resume_new_stopped_descendant_blocks_success() {
        let sim = sim_tree();
        *sim.spawn_on_first_cont.lock().unwrap() = Some((99, 10, 500, b'T'));
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(
            !out.resumed,
            "new stopped descendant must block: {}",
            out.detail
        );
    }

    #[test]
    fn resume_new_running_descendant_is_progress() {
        let sim = sim_tree();
        *sim.spawn_on_first_cont.lock().unwrap() = Some((99, 10, 500, b'S'));
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(out.resumed, "{}", out.detail);
    }

    #[test]
    fn resume_is_idempotent() {
        let sim = sim_tree();
        let first = resume_tree(10, 100, &sim, &fast_opts());
        assert!(first.resumed, "{}", first.detail);
        let second = resume_tree(10, 100, &sim, &fast_opts());
        assert!(second.resumed, "{}", second.detail);
        assert_eq!(second.signalled_tasks, 0);
        assert_eq!(second.already_running_processes, 2);
    }

    #[test]
    fn resume_census_failure_is_reported_not_success() {
        let sim = sim_tree();
        *sim.fail_list_times.lock().unwrap() = 99;
        let out = resume_tree(10, 100, &sim, &fast_opts());
        assert!(!out.resumed);
        assert!(out.census_error.is_some(), "{}", out.detail);
    }

    /// Real multithreaded semantics on this kernel: a process whose
    /// threads are group-stopped by SIGSTOP, resumed by signalling
    /// every stopped task through its pidfd (the resume_tree
    /// protocol). Also proves the documented leader-SIGCONT
    /// behaviour for the report: SIGCONT to the leader alone clears
    /// the whole thread group (group stop), which is why CRIU's
    /// pstree_cont procedure suffices — but resume_tree signals
    /// every task regardless, so ptrace-stopped (`t`) threads, which
    /// are per-task stops, are covered too.
    #[test]
    fn multithreaded_process_resumes_all_threads() {
        let src = RealProcSource;
        let child = std::process::Command::new("python3")
            .args([
                "-c",
                "import threading,time\n\
                 ts=[threading.Thread(target=time.sleep,args=(60,),daemon=True) for _ in range(3)]\n\
                 [t.start() for t in ts]\n\
                 [t.join() for t in ts]\n",
            ])
            .spawn()
            .expect("python3 available for the thread test");
        let pid = child.id() as i32;
        let cleanup = |pid: i32| {
            // SAFETY: test-owned child.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                let mut status = 0;
                libc::waitpid(pid, &mut status, 0);
            }
        };
        // Let threads start.
        let start_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut thread_count = 0usize;
        while std::time::Instant::now() < start_deadline {
            if let Ok(list) = src.thread_stats(pid) {
                thread_count = list.len();
                if thread_count >= 4 {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            thread_count >= 4,
            "expected >=4 threads, saw {thread_count}"
        );
        let root_start = src.process_stat(pid).unwrap().starttime;

        // Group-stop the process, then resume via the real protocol.
        // SAFETY: test-owned child.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
        let stop_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let list = src.thread_stats(pid).unwrap();
            if list.iter().all(|t| t.state == b'T' || t.state == b't') {
                break;
            }
            if std::time::Instant::now() >= stop_deadline {
                cleanup(pid);
                panic!("threads never all stopped: {list:?}");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        // Leader-only SIGCONT semantics (documented evidence): on
        // Linux a group stop clears for the whole thread group.
        let leader_fd = src.open_pidfd(pid).unwrap();
        src.send_signal(&leader_fd, libc::SIGCONT).unwrap();
        let wake_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut all_awake = false;
        while std::time::Instant::now() < wake_deadline {
            let list = src.thread_stats(pid).unwrap();
            if list.iter().all(|t| t.state != b'T' && t.state != b't') {
                all_awake = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            all_awake,
            "leader SIGCONT must clear the group stop (kernel semantics)"
        );

        // Now the full protocol on a freshly stopped tree.
        // SAFETY: test-owned child.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
        std::thread::sleep(std::time::Duration::from_millis(100));
        let out = resume_tree(
            pid,
            root_start,
            &src,
            &ResumeOptions {
                verify_window: std::time::Duration::from_secs(5),
                census_retries: 3,
            },
        );
        assert!(out.resumed, "follow-up resume failed: {}", out.detail);
        assert!(out.original_threads >= 4, "{}", out.detail);
        assert_eq!(src.process_stat(pid).unwrap().starttime, root_start);
        let list = src.thread_stats(pid).unwrap();
        assert!(list.iter().all(|t| t.state != b'T' && t.state != b't'));
        cleanup(pid);
    }
}
