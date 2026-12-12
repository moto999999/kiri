//! Agent-side forensic checkpoint capture (M2.15).
//!
//! This runs in the agent — the process that owns the container
//! processes in this kernel (VM guest or Linux host process alike) —
//! because only it can prove process ownership (its `procs` map), read
//! `/proc` identity evidence (`pid` + starttime), invoke CRIU against
//! the right process tree, and resume that tree on every path.
//!
//! Capture strategy (M2.12 evidence): `criu dump --leave-stopped` with
//! the three Kiri-managed `/etc` external-mount mappings. While the
//! tree is stopped (tracer detached, tasks in `T`) the agent snapshots
//! the overlay upperdir (the consistency point that does not depend on
//! CRIU action-hook failure semantics), copies the etc payloads, then
//! resumes the tree itself: post-dump census → per-pid starttime
//! re-verification → SIGCONT → poll until no task remains stopped and
//! the root's identity is unchanged. A capture that cannot verify
//! resumption reports `RESUME_FAILED`; the host treats that as fatal
//! and never claims success.
//!
//! Staging lives at `<agent data root>/checkpoint-capture/<id>/`
//! (`0700`); the daemon pulls files chunk-by-chunk over the framed
//! protocol and discards staging when done. Payload bytes never ride
//! report frames. All external programs are trusted-path, shell-free,
//! env-sanitised (the M2.14 prober runner), with bounded output and
//! kill+reap timeouts.
//!
//! Known residual risk (documented in the M2.15 report): if the agent
//! process itself dies during the stopped window, leave-stopped tasks
//! stay stopped; the daemon observes link loss and reports resumption
//! unconfirmed rather than success. A detached resume watchdog is a
//! possible future hardening, not present in v1.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kiri_proto::{
    CheckpointCaptureReportOwned, CheckpointFactsReportOwned, checkpoint_mounts, checkpoint_ns,
    checkpoint_state, checkpoint_stdio,
};

use super::container::Paths;
use super::criu::{CommandOutcome, ProbeRunner};
use super::procfs::{
    CensusError, ProcError, ProcSource as _, RealProcSource, TaskInfo, census_tree,
    census_with_retries,
};

/// What the agent loop knows about one container's processes that the
/// `/proc` census cannot prove by itself: which pid is the container
/// root (vs an exec), and whether any exec of this container is live.
/// Built by `agent.rs` from its `procs` map, where a container root is
/// the entry with `container == None` and execs carry
/// `container == Some(engine_id)` — the exact distinction CRIU cannot
/// make (M2.12: CRIU silently excludes a live exec while exiting 0).
#[derive(Debug, Clone, Default)]
pub struct ContainerView {
    /// Host-kernel pid of the container root, if live.
    pub root_pid: Option<i32>,
    /// Live agent processes owned as execs of this container.
    pub exec_count: u32,
    /// The container root runs on a TTY.
    pub root_tty: bool,
    /// Root pids of every live container the agent owns (namespace
    /// sharing evidence).
    pub all_roots: Vec<i32>,
}

fn sanitize(text: &str, max: usize) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cleaned[..cleaned.floor_char_boundary(max)].to_string()
}

/// Classified single-process stat against the real `/proc`. Callers
/// that need the distinction (vanished vs. uninspectable) use this;
/// the lossy [`proc_stat`] shim remains for test helpers.
fn proc_stat_classified(pid: i32) -> Result<TaskInfo, ProcError> {
    RealProcSource.process_stat(pid)
}

/// Lossy stat shim for test helpers (any failure is `None`). Census
/// and identity decisions use [`proc_stat_classified`] /
/// [`census_tree`] instead (M2.15.1: no silent partial census).
fn proc_stat(pid: i32) -> Option<TaskInfo> {
    proc_stat_classified(pid).ok()
}

fn ns_inode(pid: i32, ns: &str) -> Option<u64> {
    let target = fs::read_link(format!("/proc/{pid}/ns/{ns}")).ok()?;
    let text = target.to_string_lossy();
    // `net:[4026531993]` shape.
    let inner = text
        .strip_prefix(ns)?
        .strip_prefix(":[")?
        .strip_suffix(']')?;
    inner.parse().ok()
}

const NS_NAMES: [&str; 7] = ["pid", "net", "ipc", "mnt", "uts", "cgroup", "user"];

fn ns_codes(root_pid: i32, all_roots: &[i32]) -> [u8; 7] {
    let me = std::process::id() as i32;
    let mut codes = [checkpoint_ns::UNKNOWN; 7];
    for (slot, ns) in NS_NAMES.iter().enumerate() {
        let Some(root_inode) = ns_inode(root_pid, ns) else {
            continue;
        };
        if ns_inode(me, ns) == Some(root_inode) {
            codes[slot] = checkpoint_ns::HOST;
            continue;
        }
        let shared = all_roots
            .iter()
            .filter(|&&pid| pid != root_pid)
            .any(|&pid| ns_inode(pid, ns) == Some(root_inode));
        codes[slot] = if shared {
            checkpoint_ns::SHARED
        } else {
            checkpoint_ns::OWN
        };
    }
    codes
}

/// Mountinfo octal escapes (`\040` space, `\011` tab, …) as the kernel
/// prints them.
fn unescape_mount(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let octal = &text[i + 1..i + 4];
            if let Ok(value) = u32::from_str_radix(octal, 8)
                && value < 256
            {
                out.push(value as u8);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn classify_mounts(root_pid: i32, engine_id: &str) -> u32 {
    let Ok(text) = fs::read_to_string(format!("/proc/{root_pid}/mountinfo")) else {
        return checkpoint_mounts::UNKNOWN;
    };
    classify_mounts_text(&text, engine_id)
}

/// Classifies one mountinfo text. Bind-mount sources live in the
/// *root* field (field 4: the path within the source mount); the
/// post-` - ` source field is the device name (`tmpfs`, …), which is
/// why the /etc bind check compares against the root field — mistaking
/// the device name for the source was the M2.15 VM-iteration bug that
/// flagged every real container `unknown`.
fn classify_mounts_text(text: &str, engine_id: &str) -> u32 {
    let mut flags = 0u32;
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            flags |= checkpoint_mounts::UNKNOWN;
            continue;
        };
        let mut fields = left.split_whitespace();
        let _id = fields.next();
        let _parent = fields.next();
        let _majmin = fields.next();
        let root_field = fields.next().unwrap_or_default();
        let Some(mountpoint) = fields.next() else {
            flags |= checkpoint_mounts::UNKNOWN;
            continue;
        };
        let mountpoint = unescape_mount(mountpoint);
        let bind_source = unescape_mount(root_field);
        let mut rfields = right.split_whitespace();
        let fstype = rfields.next().unwrap_or_default();
        if mountpoint == "/" {
            continue;
        }
        if mountpoint == "/proc" || mountpoint.starts_with("/proc/") {
            continue;
        }
        if mountpoint == "/sys" || mountpoint.starts_with("/sys/") {
            continue;
        }
        // The bind root field is relative to the source mount (the
        // `/run` tmpfs): `/kiri/<id>/hostname` in practice, but accept
        // the absolute `/run/kiri/<id>/hostname` form too.
        let etc_source = |name: &str| {
            bind_source == format!("/kiri/{engine_id}/{name}")
                || bind_source == format!("/run/kiri/{engine_id}/{name}")
        };
        match mountpoint.as_str() {
            "/etc/hostname" if etc_source("hostname") => {
                flags |= checkpoint_mounts::ETC_HOSTNAME;
                continue;
            }
            "/etc/hosts" if etc_source("hosts") => {
                flags |= checkpoint_mounts::ETC_HOSTS;
                continue;
            }
            "/etc/resolv.conf" if etc_source("resolv.conf") => {
                flags |= checkpoint_mounts::ETC_RESOLV;
                continue;
            }
            "/dev/shm" | "/run" if fstype == "tmpfs" => {
                flags |= checkpoint_mounts::RUNTIME_TMPFS;
                continue;
            }
            "/dev" if fstype == "tmpfs" => continue,
            // The agent's terminal bind (TTY containers reject on the
            // tty fact itself; the mount is runtime-made either way).
            "/dev/console" => continue,
            _ => {}
        }
        match fstype {
            // Runtime mounts the agent itself makes for every container.
            "proc" | "sysfs" | "cgroup2" | "cgroup" | "devpts" | "mqueue" | "tmpfs" => {
                if fstype == "tmpfs" {
                    // A tmpfs anywhere else is user-specified in v1 terms:
                    // unclassified, therefore rejected host-side.
                    flags |= checkpoint_mounts::UNKNOWN;
                }
            }
            "overlay" => flags |= checkpoint_mounts::UNKNOWN,
            _ => flags |= checkpoint_mounts::BIND,
        }
    }
    flags
}

#[derive(Debug, Default)]
struct UpperScan {
    exists: bool,
    size: u64,
    files: u32,
    socket: bool,
    detail: String,
}

/// No-follow pre-scan of the writable upperdir: counts entries and
/// apparent regular-file bytes, and refuses sockets (tar cannot
/// represent them; silently skipping one could lose workload state).
fn scan_upper(upper: &Path) -> UpperScan {
    let mut scan = UpperScan::default();
    match upper.symlink_metadata() {
        Ok(md) if md.is_dir() && !md.file_type().is_symlink() => scan.exists = true,
        Ok(_) => {
            scan.detail = "upperdir is not a plain directory".to_string();
            return scan;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return scan,
        Err(e) => {
            scan.detail = format!("upperdir stat: {e}");
            return scan;
        }
    }
    let mut stack = vec![upper.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(v) => v,
            Err(e) => {
                scan.detail = format!("upperdir read {}: {e}", dir.display());
                return scan;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // Symlink metadata: the type decision never follows a link.
            let Ok(md) = path.symlink_metadata() else {
                continue;
            };
            scan.files += 1;
            if md.file_type().is_socket() {
                scan.socket = true;
            } else if md.is_dir() {
                stack.push(path);
            } else if md.is_file() {
                scan.size = scan.size.saturating_add(md.len());
            }
        }
    }
    scan
}

fn etc_path(run_etc_root: &Path, engine_id: &str, name: &str) -> PathBuf {
    run_etc_root.join(engine_id).join(name)
}

fn etc_sizes(run_etc_root: &Path, engine_id: &str) -> [u64; 3] {
    let mut sizes = [0u64; 3];
    for (slot, name) in ["hostname", "hosts", "resolv.conf"].iter().enumerate() {
        if let Ok(md) = etc_path(run_etc_root, engine_id, name).symlink_metadata()
            && md.is_file()
            && !md.file_type().is_symlink()
        {
            sizes[slot] = md.len();
        }
    }
    sizes
}

fn stdio_kinds(root_pid: i32) -> [u8; 3] {
    let mut kinds = [checkpoint_stdio::ABSENT; 3];
    for fd in 0..3 {
        let Ok(target) = fs::read_link(format!("/proc/{root_pid}/fd/{fd}")) else {
            continue;
        };
        let text = target.to_string_lossy();
        kinds[fd as usize] = if text == "/dev/null" {
            checkpoint_stdio::DEV_NULL
        } else if text.starts_with("pipe:") {
            checkpoint_stdio::PIPE
        } else if text.starts_with("/dev/pts/")
            || text.starts_with("/dev/console")
            || text.contains("/dev/ptmx")
        {
            checkpoint_stdio::TTY
        } else {
            checkpoint_stdio::OTHER
        };
    }
    kinds
}

/// Read-only preflight: identity + ownership + mounts + upper scan.
/// Stops nothing and writes nothing.
pub fn preflight(
    paths: &Paths,
    engine_id: &str,
    view: &ContainerView,
    run_etc_root: &Path,
) -> CheckpointFactsReportOwned {
    let mut report = CheckpointFactsReportOwned {
        state: checkpoint_state::INTERNAL,
        root_pid: 0,
        root_starttime: 0,
        root_ppid: 0,
        tree_count: 0,
        exec_count: view.exec_count,
        root_state: 0,
        tty: view.root_tty,
        ns_codes: [checkpoint_ns::UNKNOWN; 7],
        mount_flags: checkpoint_mounts::UNKNOWN,
        upper_size: 0,
        upper_files: 0,
        etc_sizes: [0; 3],
        stdin_kind: checkpoint_stdio::ABSENT,
        stdout_kind: checkpoint_stdio::ABSENT,
        stderr_kind: checkpoint_stdio::ABSENT,
        comm: String::new(),
        detail: String::new(),
    };
    let Some(root_pid) = view.root_pid else {
        report.state = checkpoint_state::NOT_FOUND;
        report.detail = "agent has no live container root process".to_string();
        return report;
    };
    let root = match proc_stat_classified(root_pid) {
        Ok(root) => root,
        Err(ProcError::Vanished) => {
            report.state = checkpoint_state::NOT_FOUND;
            report.detail = "container root vanished from /proc".to_string();
            return report;
        }
        Err(e) => {
            // Present but uninspectable is not "not found": ambiguous
            // identity must fail closed as an internal preflight error.
            report.state = checkpoint_state::INTERNAL;
            report.detail = sanitize(&format!("container root cannot be inspected: {e}"), 512);
            return report;
        }
    };
    report.root_pid = root_pid as u32;
    report.root_starttime = root.starttime;
    report.root_ppid = root.ppid.max(0) as u32;
    report.root_state = root.state;
    // Running tree: short-lived processes may race the scan, so a
    // torn first census retries; a census that never completes
    // consistently is an internal failure, never a partial count.
    let census = match census_with_retries(root_pid, &RealProcSource, 3) {
        Ok(c) => c,
        Err(CensusError::RootMissing) => {
            report.state = checkpoint_state::NOT_FOUND;
            report.detail = "container root vanished from /proc census".to_string();
            return report;
        }
        Err(e) => {
            report.state = checkpoint_state::INTERNAL;
            report.detail = sanitize(&format!("process census incomplete: {e}"), 512);
            return report;
        }
    };
    report.tree_count = census.process_count() as u32;
    report.ns_codes = ns_codes(root_pid, &view.all_roots);
    let mut mount_flags = classify_mounts(root_pid, engine_id);
    let upper = paths.containers.join(engine_id).join("upper");
    let scan = scan_upper(&upper);
    if !scan.exists {
        mount_flags |= checkpoint_mounts::UPPER_MISSING;
    }
    if scan.socket {
        mount_flags |= checkpoint_mounts::UPPER_SOCKET;
    }
    report.mount_flags = mount_flags;
    report.upper_size = scan.size;
    report.upper_files = scan.files;
    report.etc_sizes = etc_sizes(run_etc_root, engine_id);
    let kinds = stdio_kinds(root_pid);
    report.stdin_kind = kinds[0];
    report.stdout_kind = kinds[1];
    report.stderr_kind = kinds[2];
    report.comm = sanitize(
        &fs::read_to_string(format!("/proc/{root_pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        64,
    );
    report.state = checkpoint_state::OK;
    report.detail = if scan.detail.is_empty() {
        "ok".to_string()
    } else {
        sanitize(&scan.detail, 512)
    };
    report
}

fn valid_checkpoint_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn staging_root(paths: &Paths) -> PathBuf {
    paths
        .containers
        .parent()
        .unwrap_or(paths.containers.as_path())
        .join("checkpoint-capture")
}

fn stage_dir(paths: &Paths, checkpoint_id: &str) -> Option<PathBuf> {
    valid_checkpoint_id(checkpoint_id)
        .then(|| staging_root(paths).join(format!("stage-{checkpoint_id}")))
}

/// Removes any stale capture staging (agent restart: no capture can be
/// in flight, and containers were swept with the old agent anyway).
pub fn cleanup_stale(paths: &Paths) {
    let _ = super::rmtree::remove_tree(&staging_root(paths));
}

/// Removes one staging tree after the host consumed or rejected it.
pub fn discard(paths: &Paths, checkpoint_id: &str) -> Result<(), String> {
    let Some(dir) = stage_dir(paths, checkpoint_id) else {
        return Err("invalid checkpoint id".to_string());
    };
    super::rmtree::remove_tree(&dir).map_err(|e| e.to_string())
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new().mode(0o700).create(path)
}

/// Resumes a leave-stopped tree whose census was just taken: verifies
/// each pid's starttime again immediately before signalling it (the
/// pid-reuse guard), SIGCONTs stopped tasks, then polls until the root
/// is verified present with its identity unchanged and no census task
/// remains in `T`/`t`. Returns (resumed, census_count, missing_count).
fn ensure_resumed(root_pid: i32, root_starttime: u64) -> (bool, u32, u32) {
    // Fail closed: an incomplete census is never treated as the tree.
    let census = match census_tree(root_pid, &RealProcSource) {
        Ok(c) => c,
        Err(_) => return (false, 0, 0),
    };
    let census_tasks: Vec<TaskInfo> = census.processes.values().copied().collect();
    let root_ok = census
        .processes
        .values()
        .any(|t| t.pid == root_pid && t.starttime == root_starttime);
    if !root_ok {
        // The pinned root is gone or replaced: never signal by pid alone.
        return (false, census.process_count() as u32, 1);
    }
    for task in &census_tasks {
        if task.state == b'T' || task.state == b't' {
            // Re-verify identity immediately before the signal.
            let Some(now) = proc_stat(task.pid) else {
                continue;
            };
            if now.starttime != task.starttime {
                continue;
            }
            // SAFETY: pid+starttime verified against a census of a
            // stopped tree; SIGCONT to a verified task of this container.
            unsafe {
                libc::kill(task.pid, libc::SIGCONT);
            }
        }
    }
    let known: std::collections::HashSet<i32> = census.processes.keys().copied().collect();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        // A failed verification census is not success: keep polling
        // (transient scans of a resuming tree may tear) until the
        // deadline, then fail closed.
        if let Ok(now_census) = census_tree(root_pid, &RealProcSource) {
            let root_now = now_census
                .processes
                .values()
                .find(|t| t.pid == root_pid && t.starttime == root_starttime);
            let root_running = root_now.is_some_and(|t| t.state != b'T' && t.state != b't');
            let any_stopped = now_census
                .processes
                .values()
                .any(|t| t.state == b'T' || t.state == b't');
            if root_running && !any_stopped {
                let present: std::collections::HashSet<i32> =
                    now_census.processes.keys().copied().collect();
                let missing = known.difference(&present).count() as u32;
                return (true, census.process_count() as u32, missing);
            }
        }
        if Instant::now() >= deadline {
            return (false, census.process_count() as u32, 0);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn first_detail(outcome: &CommandOutcome) -> String {
    let mut combined = String::from_utf8_lossy(&outcome.stderr).into_owned();
    if combined.trim().is_empty() {
        combined = String::from_utf8_lossy(&outcome.stdout).into_owned();
    }
    let text = combined.as_str();
    let line = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .next()
        .unwrap_or("command failed without output");
    sanitize(line, 300)
}

fn copy_etc_file(src: &Path, dst: &Path) -> Result<(), String> {
    let md = src
        .symlink_metadata()
        .map_err(|e| format!("etc source {}: {e}", src.display()))?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(format!(
            "etc source {} is not a regular file",
            src.display()
        ));
    }
    let mut input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(src)
        .map_err(|e| format!("etc source {}: {e}", src.display()))?;
    if !input.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err(format!("etc source {} changed type", src.display()));
    }
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)
        .map_err(|e| format!("etc payload {}: {e}", dst.display()))?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = input
            .read(&mut buf)
            .map_err(|e| format!("etc source {}: {e}", src.display()))?;
        if n == 0 {
            break;
        }
        output
            .write_all(&buf[..n])
            .map_err(|e| format!("etc payload {}: {e}", dst.display()))?;
    }
    output
        .sync_all()
        .map_err(|e| format!("etc payload {}: {e}", dst.display()))
}

/// One agent-side capture. `runner` executes the trusted CRIU/tar
/// programs (production: the M2.14 system runner; tests: fakes).
/// `resumed` in the report is the host's fatal-vs-recoverable signal:
/// it is true unless the dump was attempted and resumption could not
/// be verified.
#[allow(clippy::too_many_arguments)]
pub fn capture<R: ProbeRunner>(
    paths: &Paths,
    engine_id: &str,
    view: &ContainerView,
    run_etc_root: &Path,
    checkpoint_id: &str,
    expect_pid: i32,
    expect_starttime: u64,
    timeout_secs: u32,
    runner: &R,
    criu: Option<PathBuf>,
    tar: Option<PathBuf>,
) -> CheckpointCaptureReportOwned {
    let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_secs.max(1)));
    let remaining = |deadline: Instant| deadline.saturating_duration_since(Instant::now());
    let mut report = CheckpointCaptureReportOwned {
        state: checkpoint_state::INTERNAL,
        resumed: true,
        root_pid: expect_pid.max(0) as u32,
        root_starttime: expect_starttime,
        tree_count: 0,
        criu_file_count: 0,
        criu_total_bytes: 0,
        upper_size: 0,
        upper_files: 0,
        inventory: Vec::new(),
        detail: String::new(),
    };
    let fail = |report: &mut CheckpointCaptureReportOwned, state: u8, detail: String| {
        report.state = state;
        report.detail = sanitize(&detail, 512);
        report.clone()
    };

    // Identity pin: the exact process the host froze eligibility for.
    // Classified: a vanished root proves nothing was stopped by us
    // (resumed=true), but an uninspectable root cannot be proven
    // unstopped either (resumed=false, fatal downstream).
    let (identity_ok, root_stat) = match proc_stat_classified(expect_pid) {
        Ok(t) => (
            view.root_pid == Some(expect_pid)
                && view.exec_count == 0
                && t.starttime == expect_starttime
                && t.ppid == std::process::id() as i32,
            Ok(t),
        ),
        Err(e) => (false, Err(e)),
    };
    if !identity_ok {
        // Nothing was stopped by us; resumed stays true unless the tree
        // is currently stopped (or cannot be inspected) for another
        // reason we cannot explain.
        match &root_stat {
            Ok(t) => report.resumed = t.state != b'T' && t.state != b't',
            Err(ProcError::Vanished) => report.resumed = true,
            Err(_) => report.resumed = false,
        }
        return fail(
            &mut report,
            checkpoint_state::IDENTITY_CHANGED,
            "root identity or agent ownership changed since preflight".to_string(),
        );
    }

    let Some(stage) = stage_dir(paths, checkpoint_id) else {
        return fail(
            &mut report,
            checkpoint_state::INTERNAL,
            "invalid checkpoint id".to_string(),
        );
    };
    if stage.symlink_metadata().is_ok() {
        return fail(
            &mut report,
            checkpoint_state::INTERNAL,
            "capture staging already exists for this id".to_string(),
        );
    }
    // Private chain: staging root (0700, created once), stage, leaves.
    let root = staging_root(paths);
    if root.symlink_metadata().is_err() && create_private_dir(&root).is_err() {
        return fail(
            &mut report,
            checkpoint_state::INTERNAL,
            "staging root create failed".to_string(),
        );
    }
    for dir in [
        &stage,
        &stage.join("criu"),
        &stage.join("rootfs"),
        &stage.join("external"),
    ] {
        if create_private_dir(dir).is_err() {
            return fail(
                &mut report,
                checkpoint_state::INTERNAL,
                format!("staging create {} failed", dir.display()),
            );
        }
    }

    let Some(criu) = criu else {
        return fail(
            &mut report,
            checkpoint_state::INTERNAL,
            "no trusted CRIU executable".to_string(),
        );
    };
    let images_dir = stage.join("criu");
    let images_arg = images_dir.to_string_lossy().into_owned();
    let work_arg = stage.to_string_lossy().into_owned();
    let log_arg = stage.join("dump.log").to_string_lossy().into_owned();
    let root_arg = expect_pid.to_string();
    let args: Vec<String> = vec![
        "dump".into(),
        "--tree".into(),
        root_arg,
        "--images-dir".into(),
        images_arg,
        "--leave-stopped".into(),
        "--file-locks".into(),
        "--external".into(),
        "mnt[/etc/hostname]:hostname".into(),
        "--external".into(),
        "mnt[/etc/hosts]:hosts".into(),
        "--external".into(),
        "mnt[/etc/resolv.conf]:resolvconf".into(),
        "--work-dir".into(),
        work_arg,
        "-o".into(),
        log_arg,
        "-v2".into(),
    ];
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let budget = remaining(deadline);
    if budget.is_zero() {
        return fail(
            &mut report,
            checkpoint_state::TIMED_OUT,
            "capture timeout before dump".to_string(),
        );
    }
    let dump = runner.run(&criu, &arg_refs, budget, 64 * 1024);
    // From here the tree may be stopped (leave-stopped success, or a
    // failed dump that left tasks stopped): every path below resumes
    // and verifies before reporting.
    let mut dump_state: Option<u8> = None;
    let mut dump_detail = String::new();
    match dump {
        Ok(outcome) if outcome.timed_out => {
            dump_state = Some(checkpoint_state::TIMED_OUT);
            dump_detail = "CRIU dump timed out and was killed".to_string();
        }
        Ok(outcome) if outcome.exit_code == Some(0) => {}
        Ok(outcome) => {
            dump_state = Some(checkpoint_state::CRIU_FAILED);
            dump_detail = format!("CRIU dump failed: {}", first_detail(&outcome));
        }
        Err(e) => {
            dump_state = Some(checkpoint_state::CRIU_FAILED);
            dump_detail = format!("CRIU dump could not run: {e:?}");
        }
    }

    let mut snapshot_state: Option<u8> = None;
    let mut snapshot_detail = String::new();
    if dump_state.is_none() {
        // Consistency window: tree stopped, snapshot now.
        let upper = paths.containers.join(engine_id).join("upper");
        let scan = scan_upper(&upper);
        report.upper_files = scan.files;
        if scan.socket {
            snapshot_state = Some(checkpoint_state::SNAPSHOT_FAILED);
            snapshot_detail = "upperdir contains a socket tar cannot represent".to_string();
        } else if !scan.detail.is_empty() {
            snapshot_state = Some(checkpoint_state::SNAPSHOT_FAILED);
            snapshot_detail = scan.detail.clone();
        } else {
            match snapshot_upper(
                &upper,
                scan.exists,
                &stage.join("rootfs/upper.tar"),
                tar.as_deref(),
                runner,
                remaining(deadline),
            ) {
                Ok(()) => {}
                Err(detail) => {
                    snapshot_state = Some(checkpoint_state::SNAPSHOT_FAILED);
                    snapshot_detail = detail;
                }
            }
        }
        if snapshot_state.is_none() {
            for (name, payload) in [
                ("hostname", "etc-hostname"),
                ("hosts", "etc-hosts"),
                ("resolv.conf", "etc-resolv.conf"),
            ] {
                let src = etc_path(run_etc_root, engine_id, name);
                let dst = stage.join("external").join(payload);
                if let Err(e) = copy_etc_file(&src, &dst) {
                    snapshot_state = Some(checkpoint_state::SNAPSHOT_FAILED);
                    snapshot_detail = e;
                    break;
                }
            }
        }
    }

    // Resume + verify on every path that attempted the dump.
    let (resumed, census_count, missing) = ensure_resumed(expect_pid, expect_starttime);
    report.resumed = resumed;
    report.tree_count = census_count;
    if !resumed {
        return fail(
            &mut report,
            checkpoint_state::RESUME_FAILED,
            format!(
                "original container resumption could not be verified (tree {census_count}, missing {missing})"
            ),
        );
    }
    if let Some(state) = dump_state {
        return fail(&mut report, state, dump_detail);
    }
    if let Some(state) = snapshot_state {
        return fail(&mut report, state, snapshot_detail);
    }

    // Inventory: regular files only, artifact-relative `path␉size`.
    match inventory(&stage) {
        Ok((lines, count, total)) => {
            report.inventory = lines;
            report.criu_file_count = count;
            report.criu_total_bytes = total;
            if let Ok(md) = stage.join("rootfs/upper.tar").symlink_metadata() {
                report.upper_size = md.len();
            }
            report.state = checkpoint_state::OK;
            report.detail = "ok".to_string();
            report
        }
        Err(e) => fail(&mut report, checkpoint_state::SNAPSHOT_FAILED, e),
    }
}

fn snapshot_upper<R: ProbeRunner>(
    upper: &Path,
    exists: bool,
    dest: &Path,
    tar: Option<&Path>,
    runner: &R,
    budget: Duration,
) -> Result<(), String> {
    let Some(tar) = tar else {
        return Err("no trusted tar executable".to_string());
    };
    if budget.is_zero() {
        return Err("capture timeout before snapshot".to_string());
    }
    let upper_arg = upper.to_string_lossy().into_owned();
    let dest_arg = dest.to_string_lossy().into_owned();
    let args: Vec<String> = if exists {
        vec![
            "--create".into(),
            "--file".into(),
            dest_arg,
            "--acls".into(),
            "--xattrs".into(),
            "--sparse".into(),
            "--numeric-owner".into(),
            "--sort=name".into(),
            "-C".into(),
            upper_arg,
            ".".into(),
        ]
    } else {
        vec![
            "--create".into(),
            "--file".into(),
            dest_arg,
            "--files-from".into(),
            "/dev/null".into(),
        ]
    };
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match runner.run(tar, &arg_refs, budget, 64 * 1024) {
        Ok(outcome) => {
            if outcome.exit_code != Some(0) {
                eprintln!(
                    "kiri-init: upperdir tar failed: exit={:?} timed_out={} stdout={} stderr={}",
                    outcome.exit_code,
                    outcome.timed_out,
                    String::from_utf8_lossy(&outcome.stdout),
                    String::from_utf8_lossy(&outcome.stderr)
                );
            }
            snapshot_tar_outcome(outcome)
        }
        Err(e) => Err(format!("upperdir tar could not run: {e:?}")),
    }
}

fn snapshot_tar_outcome(outcome: CommandOutcome) -> Result<(), String> {
    if outcome.timed_out {
        return Err("upperdir snapshot timed out".to_string());
    }
    if outcome.exit_code == Some(0) {
        return Ok(());
    }
    Err(format!(
        "upperdir tar failed (exit {:?}): {}",
        outcome.exit_code,
        first_detail(&outcome)
    ))
}

fn inventory(stage: &Path) -> Result<(Vec<String>, u32, u64), String> {
    let mut lines = Vec::new();
    let mut criu_count = 0u32;
    let mut criu_total = 0u64;
    let mut stack = vec![stage.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries =
            fs::read_dir(&dir).map_err(|e| format!("inventory {}: {e}", dir.display()))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let md = path
                .symlink_metadata()
                .map_err(|e| format!("inventory {}: {e}", path.display()))?;
            let rel = path
                .strip_prefix(stage)
                .map_err(|_| "inventory path escapes staging".to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            if md.is_dir() {
                if !rel.contains('/') && !matches!(rel.as_str(), "criu" | "rootfs" | "external") {
                    continue;
                }
                stack.push(path);
            } else if md.is_file() {
                if !rel.contains('/') {
                    // CRIU work files at the staging root (dump.log,
                    // stats-dump) are diagnostics, not artifact payloads.
                    continue;
                }
                if rel.starts_with("criu/") {
                    criu_count += 1;
                    criu_total = criu_total.saturating_add(md.len());
                }
                lines.push(format!("{rel}\t{}", md.len()));
            } else {
                return Err(format!(
                    "staged entry {} is not a regular file",
                    path.display()
                ));
            }
        }
    }
    lines.sort();
    if criu_count == 0 {
        return Err("CRIU produced no images".to_string());
    }
    Ok((lines, criu_count, criu_total))
}

/// Host-side pull of one staged file. Confined to the staging tree:
/// plain components only, no symlink component, regular files only.
pub fn read_file_chunk(
    paths: &Paths,
    checkpoint_id: &str,
    relpath: &str,
    offset: u64,
    len: u32,
) -> Result<Vec<u8>, String> {
    let Some(stage) = stage_dir(paths, checkpoint_id) else {
        return Err("invalid checkpoint id".to_string());
    };
    let mut cur = stage;
    let parts: Vec<&str> = relpath.split('/').collect();
    if parts.len() > 8 || parts.is_empty() {
        return Err("invalid staged path".to_string());
    }
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty()
            || *part == "."
            || *part == ".."
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err("invalid staged path".to_string());
        }
        cur.push(part);
        let md = cur
            .symlink_metadata()
            .map_err(|e| format!("staged {}: {e}", cur.display()))?;
        if index + 1 < parts.len() {
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err("staged path component is not a plain directory".to_string());
            }
        } else if md.file_type().is_symlink() || !md.is_file() {
            return Err("staged path is not a regular file".to_string());
        }
    }
    // Prefix confinement: only artifact components are pullable.
    let first = parts.first().copied().unwrap_or_default();
    if !matches!(first, "criu" | "rootfs" | "external") {
        return Err("staged path outside artifact components".to_string());
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&cur)
        .map_err(|e| format!("staged {}: {e}", cur.display()))?;
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("staged seek: {e}"))?;
    let want = (len as usize).min(60 * 1024);
    let mut buf = vec![0u8; want];
    let mut filled = 0usize;
    while filled < want {
        let n = file
            .read(&mut buf[filled..])
            .map_err(|e| format!("staged read: {e}"))?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::Mutex;

    use crate::linux::criu::RunFailure;

    #[derive(Default)]
    struct FakeRunner {
        calls: Mutex<Vec<String>>,
        criu_exit: i32,
        tar_exit: i32,
        stop_pids: Vec<i32>,
        tar_bytes: Vec<u8>,
    }

    impl ProbeRunner for FakeRunner {
        fn run(
            &self,
            program: &Path,
            args: &[&str],
            _timeout: Duration,
            _max_output: usize,
        ) -> Result<CommandOutcome, RunFailure> {
            let joined = args.join(" ");
            self.calls.lock().unwrap().push(joined.clone());
            let outcome = |code: i32| CommandOutcome {
                exit_code: Some(code),
                stdout: Vec::new(),
                stderr: if code == 0 {
                    Vec::new()
                } else {
                    b"fake failure\n".to_vec()
                },
                timed_out: false,
                output_truncated: false,
            };
            if program.to_string_lossy().ends_with("criu") {
                if let Some(at) = args.iter().position(|a| *a == "--images-dir") {
                    let dir = Path::new(args[at + 1]);
                    let _ = fs::write(dir.join("core-1.img"), b"img-one");
                    let _ = fs::write(dir.join("pstree.img"), b"img-two");
                }
                if let Some(at) = args.iter().position(|a| *a == "--work-dir") {
                    let _ = fs::write(Path::new(args[at + 1]).join("dump.log"), b"log");
                }
                // Simulate CRIU --leave-stopped: stop the tree.
                for pid in &self.stop_pids {
                    // SAFETY: test-owned children.
                    unsafe {
                        libc::kill(*pid, libc::SIGSTOP);
                    }
                }
                Ok(outcome(self.criu_exit))
            } else if program.to_string_lossy().ends_with("tar") {
                if let Some(at) = args.iter().position(|a| *a == "--file") {
                    let _ = fs::write(&args[at + 1], &self.tar_bytes);
                }
                Ok(outcome(self.tar_exit))
            } else {
                Ok(outcome(1))
            }
        }
    }

    struct Fixture {
        root: PathBuf,
        paths: Paths,
        run_etc: PathBuf,
        engine_id: String,
        children: Vec<i32>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Never leak a stopped tree out of a failed test.
            for pid in &self.children {
                // SAFETY: test-owned children.
                unsafe {
                    libc::kill(*pid, libc::SIGCONT);
                    libc::kill(*pid, libc::SIGKILL);
                }
            }
            for pid in &self.children {
                // SAFETY: test-owned children, reaped below via waitpid.
                let mut status = 0;
                unsafe {
                    libc::waitpid(*pid, &mut status, 0);
                }
            }
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn fixture(name: &str, with_socket: bool) -> (Fixture, ContainerView, i32, u64) {
        let root =
            std::env::temp_dir().join(format!("kiri-agent-ckpt-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let containers = root.join("containers");
        let upper = containers.join("c1").join("upper");
        fs::create_dir_all(upper.join("dir")).unwrap();
        fs::write(upper.join("dir/file.txt"), b"state-v1").unwrap();
        fs::write(upper.join("top.txt"), b"top").unwrap();
        // A symlink out of the tree (must be archived as a link, and the
        // prescan must not follow it) and a fifo (archivable).
        let _ = std::os::unix::fs::symlink("/etc/passwd", upper.join("esc"));
        let _ = nix_mkfifo(&upper.join("pipe"));
        if with_socket {
            let _listener = UnixListener::bind(upper.join("sock")).unwrap();
            // Keep the listener alive via leak into the fixture root:
            // dropping it unlinks nothing on Linux (the path remains a
            // socket file while bound; after drop the file persists as
            // a socket inode until unlinked). Bind again is impossible,
            // so leak intentionally for the test duration.
            std::mem::forget(_listener);
        }
        let run_etc = root.join("run-kiri");
        fs::create_dir_all(run_etc.join("c1")).unwrap();
        fs::write(run_etc.join("c1/hostname"), b"host1\n").unwrap();
        fs::write(run_etc.join("c1/hosts"), b"127.0.0.1 localhost\n").unwrap();
        fs::write(run_etc.join("c1/resolv.conf"), b"nameserver 127.0.0.53\n").unwrap();

        // Fake workload tree: sh (root) -> sleep (child).
        let root_child = std::process::Command::new("sh")
            .args(["-c", "sleep 60 & wait"])
            .spawn()
            .unwrap();
        let root_pid = root_child.id() as i32;
        std::thread::sleep(Duration::from_millis(150));
        let census = census_with_retries(root_pid, &RealProcSource, 5)
            .expect("fake tree census must complete");
        assert!(
            census.process_count() >= 2,
            "fake tree needs a child: {census:?}"
        );
        let starttime = proc_stat(root_pid).unwrap().starttime;
        let view = ContainerView {
            root_pid: Some(root_pid),
            exec_count: 0,
            root_tty: false,
            all_roots: vec![root_pid],
        };
        let fx = Fixture {
            root: root.clone(),
            paths: Paths {
                layers: root.join("layers"),
                containers,
                cgroup: root.join("cgroup"),
                cgroup_root: root.join("cgroup"),
            },
            run_etc,
            engine_id: "c1".to_string(),
            children: census.processes.keys().copied().collect(),
        };
        // The sh child handle must not be waited twice; forget it (the
        // Drop impl reaps by pid).
        std::mem::forget(root_child);
        (fx, view, root_pid, starttime)
    }

    fn nix_mkfifo(path: &Path) -> std::io::Result<()> {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: NUL-terminated path.
        let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o644) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    fn state_of(pid: i32) -> u8 {
        proc_stat(pid).map(|t| t.state).unwrap_or(0)
    }

    #[test]
    fn capture_happy_path_resumes_and_inventories() {
        let (fx, view, root_pid, starttime) = fixture("happy", false);
        let runner = FakeRunner {
            stop_pids: fx.children.clone(),
            tar_bytes: b"fake-tar-bytes".to_vec(),
            ..Default::default()
        };
        let report = capture(
            &fx.paths,
            &fx.engine_id,
            &view,
            &fx.run_etc,
            "ckpt-happy",
            root_pid,
            starttime,
            30,
            &runner,
            Some(PathBuf::from("/fake/criu")),
            Some(PathBuf::from("/fake/tar")),
        );
        assert_eq!(
            report.state,
            checkpoint_state::OK,
            "detail: {}",
            report.detail
        );
        assert!(report.resumed);
        assert_eq!(report.criu_file_count, 2);
        assert_eq!(report.criu_total_bytes, 14);
        assert!(report.inventory.contains(&"criu/core-1.img\t7".to_string()));
        assert!(
            report
                .inventory
                .contains(&"rootfs/upper.tar\t14".to_string())
        );
        assert!(
            report
                .inventory
                .contains(&"external/etc-hosts\t20".to_string())
        );
        // The workload tree is running again, identity unchanged.
        assert_eq!(proc_stat(root_pid).unwrap().starttime, starttime);
        assert_ne!(state_of(root_pid), b'T');
        assert_ne!(state_of(root_pid), b't');
        // Pull path: chunked read + traversal refusal.
        let chunk = read_file_chunk(&fx.paths, "ckpt-happy", "rootfs/upper.tar", 0, 5).unwrap();
        assert_eq!(chunk, b"fake-");
        assert!(read_file_chunk(&fx.paths, "ckpt-happy", "../escape", 0, 5).is_err());
        assert!(read_file_chunk(&fx.paths, "ckpt-happy", "dump.log", 0, 5).is_err());
        discard(&fx.paths, "ckpt-happy").unwrap();
        assert!(
            stage_dir(&fx.paths, "ckpt-happy")
                .unwrap()
                .symlink_metadata()
                .is_err()
        );
    }

    #[test]
    fn capture_dump_failure_still_resumes() {
        let (fx, view, root_pid, starttime) = fixture("dumpfail", false);
        let runner = FakeRunner {
            criu_exit: 1,
            stop_pids: fx.children.clone(),
            ..Default::default()
        };
        let report = capture(
            &fx.paths,
            &fx.engine_id,
            &view,
            &fx.run_etc,
            "ckpt-fail",
            root_pid,
            starttime,
            30,
            &runner,
            Some(PathBuf::from("/fake/criu")),
            Some(PathBuf::from("/fake/tar")),
        );
        assert_eq!(report.state, checkpoint_state::CRIU_FAILED);
        assert!(
            report.resumed,
            "failure must still resume: {}",
            report.detail
        );
        assert_ne!(state_of(root_pid), b'T');
    }

    #[test]
    fn capture_socket_in_upper_fails_snapshot_and_resumes() {
        let (fx, view, root_pid, starttime) = fixture("socket", true);
        let runner = FakeRunner {
            stop_pids: fx.children.clone(),
            ..Default::default()
        };
        let report = capture(
            &fx.paths,
            &fx.engine_id,
            &view,
            &fx.run_etc,
            "ckpt-sock",
            root_pid,
            starttime,
            30,
            &runner,
            Some(PathBuf::from("/fake/criu")),
            Some(PathBuf::from("/fake/tar")),
        );
        assert_eq!(
            report.state,
            checkpoint_state::SNAPSHOT_FAILED,
            "{}",
            report.detail
        );
        assert!(report.resumed);
        assert_ne!(state_of(root_pid), b'T');
    }

    #[test]
    fn capture_identity_mismatch_never_runs_criu() {
        let (fx, view, root_pid, _starttime) = fixture("ident", false);
        let runner = FakeRunner::default();
        let report = capture(
            &fx.paths,
            &fx.engine_id,
            &view,
            &fx.run_etc,
            "ckpt-ident",
            root_pid,
            1, // not the real starttime
            30,
            &runner,
            Some(PathBuf::from("/fake/criu")),
            Some(PathBuf::from("/fake/tar")),
        );
        assert_eq!(report.state, checkpoint_state::IDENTITY_CHANGED);
        assert!(runner.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn mount_classification_matches_real_container_shape() {
        // Shape from the M2.12 baseline topology: bind sources are in
        // the root field (field 4), the device name (`tmpfs`) follows
        // the ` - ` separator.
        let text = "\
361 95 0:44 / / rw,relatime - overlay overlay rw,lowerdir=x,upperdir=/var/lib/kiri/containers/c1/upper
363 361 0:47 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
380 363 0:52 / /proc/scsi ro,nosuid,nodev,noexec,relatime - tmpfs tmpfs ro,size=0k
364 361 0:48 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
382 364 0:54 / /sys/firmware ro,nosuid,nodev,noexec,relatime - tmpfs tmpfs ro,size=0k
365 361 0:49 / /dev rw,nosuid,relatime - tmpfs tmpfs rw,size=65536k,mode=755
366 365 0:50 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw
367 365 0:51 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=65536k
368 365 0:46 / /dev/mqueue rw,nosuid,nodev,noexec,relatime - mqueue mqueue rw
369 361 0:55 / /run rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw
383 361 0:56 /kiri/c1/hostname /etc/hostname rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw
384 361 0:56 /kiri/c1/hosts /etc/hosts rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw
385 361 0:56 /kiri/c1/resolv.conf /etc/resolv.conf rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw
390 361 0:57 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw
";
        let flags = classify_mounts_text(text, "c1");
        assert_eq!(flags & checkpoint_mounts::UNKNOWN, 0, "{flags:#x}");
        assert_eq!(flags & checkpoint_mounts::BIND, 0, "{flags:#x}");
        assert_ne!(flags & checkpoint_mounts::RUNTIME_TMPFS, 0);
        assert_ne!(flags & checkpoint_mounts::ETC_HOSTNAME, 0);
        assert_ne!(flags & checkpoint_mounts::ETC_HOSTS, 0);
        assert_ne!(flags & checkpoint_mounts::ETC_RESOLV, 0);
        // A user bind and a stray tmpfs both classify as reject-worthy.
        let with_bind = format!("{text}391 361 0:58 / /bind rw,relatime - ext4 /dev/vda2 rw\n");
        assert_ne!(
            classify_mounts_text(&with_bind, "c1") & checkpoint_mounts::BIND,
            0
        );
        let with_tmpfs = format!("{text}392 361 0:59 / /data rw,relatime - tmpfs tmpfs rw\n");
        assert_ne!(
            classify_mounts_text(&with_tmpfs, "c1") & checkpoint_mounts::UNKNOWN,
            0
        );
    }

    #[test]
    fn preflight_reports_identity_and_host_namespaces() {
        let (fx, view, root_pid, starttime) = fixture("preflight", false);
        let report = preflight(&fx.paths, &fx.engine_id, &view, &fx.run_etc);
        assert_eq!(report.state, checkpoint_state::OK, "{}", report.detail);
        assert_eq!(report.root_pid, root_pid as u32);
        assert_eq!(report.root_starttime, starttime);
        assert_eq!(report.tree_count as usize, fx.children.len());
        // The fake tree shares the test process's namespaces (host).
        assert_eq!(report.ns_codes[1], checkpoint_ns::HOST);
        assert_eq!(report.etc_sizes, [6, 20, 22]);
        assert!(report.upper_files >= 4);
    }
}
