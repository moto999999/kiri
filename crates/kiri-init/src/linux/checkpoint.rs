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
//! Agent-death safety (M2.15.1): before CRIU runs, an independent
//! resume watchdog (`checkpoint_watchdog.rs`, same binary re-exec'd,
//! setsid, private socketpair channel) is armed and READY-proven; it
//! learns the CRIU identity at spawn and recovers the tree if the
//! agent dies (EOF/deadline), stopping CRIU first via pidfd. The
//! watchdog is disarmed only after this path verifies resumption
//! with the pidfd protocol (`procfs::resume_tree`) — a lost disarm
//! ack fails the capture. In the VM-guest PID 1 topology no
//! independent guardian can exist, so capture is refused there
//! (see the watchdog module docs).

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kiri_proto::{
    CheckpointCaptureReportOwned, CheckpointFactsReportOwned, checkpoint_mounts, checkpoint_ns,
    checkpoint_state, checkpoint_stdio,
};

use super::container::Paths;
use super::criu::{CommandOutcome, ProbeRunner};
use super::procfs::{
    CensusError, ProcError, ProcSource as _, RealProcSource, TaskInfo, census_with_retries,
    ensure_pidfd_support,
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
#[cfg(test)]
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
}

/// Names in an already-pinned directory descriptor, via
/// `/proc/self/fd/<fd>` (listing follows the descriptor, never a
/// path that could have been swapped). Iterator errors propagate.
fn read_dir_names(dir: &fs::File, what: &str) -> Result<Vec<Vec<u8>>, String> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;
    let entries = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
        .map_err(|e| format!("{what} enumerate: {e}"))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("{what} enumerate: {e}"))?;
        names.push(entry.file_name().as_bytes().to_vec());
    }
    Ok(names)
}

fn open_at_dir(dir: &fs::File, name: &std::ffi::CString) -> Result<fs::File, String> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    // SAFETY: `name` is NUL-terminated; O_NOFOLLOW + O_DIRECTORY pin
    // a plain subdirectory of the descriptor's directory.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "openat {}: {}",
            String::from_utf8_lossy(name.as_bytes()),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: fresh owned descriptor from openat.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

fn scan_dir_into(dir: &fs::File, scan: &mut UpperScan) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    for name in read_dir_names(dir, "upperdir")? {
        if name == b"." || name == b".." {
            continue;
        }
        let shown = String::from_utf8_lossy(&name).into_owned();
        let cname = std::ffi::CString::new(name)
            .map_err(|_| format!("upperdir entry {shown:?} contains a NUL byte"))?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstatat relative to the pinned descriptor, no-follow.
        let rc = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                cname.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(format!(
                "upperdir stat {shown}: {}",
                std::io::Error::last_os_error()
            ));
        }
        scan.files += 1;
        match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                let sub = open_at_dir(dir, &cname)?;
                scan_dir_into(&sub, scan)?;
            }
            libc::S_IFREG => {
                scan.size = scan.size.saturating_add(st.st_size.max(0) as u64);
            }
            libc::S_IFSOCK => scan.socket = true,
            libc::S_IFLNK | libc::S_IFIFO | libc::S_IFBLK | libc::S_IFCHR => {}
            other => {
                return Err(format!(
                    "upperdir entry {shown} has unrepresentable type {other:o}"
                ));
            }
        }
    }
    Ok(())
}

/// Descriptor-relative, no-follow pre-scan of the writable upperdir:
/// counts entries and apparent regular-file bytes, and flags sockets
/// (tar cannot represent them; silently skipping one could lose
/// workload state). Every enumeration, stat, and open failure is an
/// `Err` — an incomplete scan is never returned as a valid one.
/// Symlinks are counted but never followed or traversed (GNU tar
/// archives them as links). A missing upperdir is `exists=false`
/// (the read-only-rootfs case preflight already rejects).
fn scan_upper(upper: &Path) -> Result<UpperScan, String> {
    let mut scan = UpperScan::default();
    let root = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(upper)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(scan),
        Err(e) => return Err(format!("upperdir open {}: {e}", upper.display())),
    };
    scan.exists = true;
    scan_dir_into(&root, &mut scan)?;
    Ok(scan)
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

/// One sampled fd identity: `checkpoint_stdio` kind plus proven pipe
/// inode (0 when none). Pure classification of a `/proc/<pid>/fd/<n>`
/// link target — the race-safe call site reads the link while the tree
/// is stopped (leave-stopped window) and re-verifies root identity.
fn classify_fd_link(target: &str) -> (u8, u64) {
    if target == "/dev/null" {
        (checkpoint_stdio::DEV_NULL, 0)
    } else if let Some(inner) = target
        .strip_prefix("pipe:[")
        .and_then(|t| t.strip_suffix(']'))
    {
        match inner.parse::<u64>() {
            Ok(inode) if inode != 0 => (checkpoint_stdio::PIPE, inode),
            _ => (checkpoint_stdio::UNKNOWN, 0),
        }
    } else if target.starts_with("/dev/pts/")
        || target.starts_with("/dev/console")
        || target.contains("/dev/ptmx")
    {
        (checkpoint_stdio::TTY, 0)
    } else if target.is_empty() {
        (checkpoint_stdio::UNKNOWN, 0)
    } else {
        (checkpoint_stdio::OTHER, 0)
    }
}

/// Security facts parsed from one `/proc/<pid>/status` text. Every
/// field is independently `Option`: missing or malformed lines stay
/// unknown (never zero-filled, never a safe default).
#[derive(Debug, Default, PartialEq, Eq)]
struct StatusSecurity {
    uid: Option<u32>,
    gid: Option<u32>,
    groups: Option<Vec<u32>>,
    cap_eff: Option<u64>,
    cap_prm: Option<u64>,
    cap_inh: Option<u64>,
    cap_bnd: Option<u64>,
    cap_amb: Option<u64>,
    no_new_privs: Option<bool>,
    seccomp_mode: Option<u8>,
    seccomp_filters: Option<u32>,
}

fn parse_status_security(text: &str) -> StatusSecurity {
    let mut sec = StatusSecurity::default();
    let first_u32 = |v: &str| v.split_whitespace().next().and_then(|t| t.parse().ok());
    let hex_u64 = |v: &str| {
        u64::from_str_radix(v.trim(), 16).ok()
    };
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "Uid" => sec.uid = first_u32(value),
            "Gid" => sec.gid = first_u32(value),
            "Groups" => {
                let mut groups = Vec::new();
                let mut ok = true;
                for tok in value.split_whitespace() {
                    match tok.parse::<u32>() {
                        Ok(g) => groups.push(g),
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                // An empty Groups line is malformed for a live process;
                // keep it unknown rather than "no groups".
                sec.groups = if ok && !groups.is_empty() && groups.len() <= 256 {
                    Some(groups)
                } else {
                    None
                };
            }
            "CapEff" => sec.cap_eff = hex_u64(value),
            "CapPrm" => sec.cap_prm = hex_u64(value),
            "CapInh" => sec.cap_inh = hex_u64(value),
            "CapBnd" => sec.cap_bnd = hex_u64(value),
            "CapAmb" => sec.cap_amb = hex_u64(value),
            "NoNewPrivs" => {
                sec.no_new_privs = match value {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                };
            }
            "Seccomp" => {
                sec.seccomp_mode = match value {
                    "0" => Some(kiri_proto::checkpoint_sec::SECCOMP_DISABLED),
                    "1" => Some(kiri_proto::checkpoint_sec::SECCOMP_STRICT),
                    "2" => Some(kiri_proto::checkpoint_sec::SECCOMP_FILTER),
                    _ => None,
                };
            }
            "Seccomp_filters" => sec.seccomp_filters = value.parse().ok(),
            _ => {}
        }
    }
    sec
}

/// Parses `/proc/<pid>/net/dev` text into (interface_count,
/// loopback_only). `None` components when the text is unreadable or
/// has no data rows — never a guessed shape.
fn parse_net_dev(text: &str) -> (Option<u32>, Option<bool>) {
    let mut names: Vec<&str> = Vec::new();
    for line in text.lines().skip(2) {
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if !name.is_empty() {
            names.push(name);
        }
    }
    if names.is_empty() {
        return (None, None);
    }
    let loopback_only = names.iter().all(|n| *n == "lo");
    (Some(names.len() as u32), Some(loopback_only))
}

/// Established-TCP presence in one `/proc/<pid>/net/tcp{,6}` text:
/// `Some(true)` if any socket is in state `01` (ESTABLISHED), `Some(false)`
/// if the table parsed completely with none, `None` if unparseable.
fn tcp_established_in(text: &str) -> Option<bool> {
    // A real table starts with the header row; anything else (truncated
    // or foreign text) is unparseable, not an empty table.
    let mut lines = text.lines();
    let header = lines.next()?;
    // IPv4 headers name the field `rem_address`; IPv6 headers name it
    // `remote_address` — accept both (requiring `rem_address` made
    // every tcp6 table unparseable, M2.19 VM finding).
    if !header.contains("local_address")
        || !(header.contains("rem_address") || header.contains("remote_address"))
    {
        return None;
    }
    let mut rows = 0usize;
    for line in lines {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // sl local rem st ... — state is field index 3.
        let Some(state) = fields.get(3) else {
            return None;
        };
        rows += 1;
        if *state == "01" {
            return Some(true);
        }
    }
    let _ = rows;
    Some(false)
}

/// Bounded read of a proc file (dev-provided sizes); errors are the
/// caller's "unknown", never an empty-string fact.
fn read_bounded(path: &str, max: usize) -> Option<String> {
    read_bounded_classified(path, max).ok()
}

/// Bounded read preserving the I/O error kind: some callers must
/// distinguish "genuinely absent" (`ENOENT`) from permission/other
/// failures — an absent IPv6 table is evidence, a permission error
/// is not (M2.19 §3.2). Oversize/invalid UTF-8 is `InvalidData`.
fn read_bounded_classified(path: &str, max: usize) -> Result<String, std::io::Error> {
    let bytes = fs::read(path)?;
    if bytes.len() > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "proc file exceeds bound",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

/// One address family's established-TCP verdict in a netns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpFamily {
    /// Table read and parsed; no established socket.
    NoneEstablished,
    /// Table read and parsed; an established (state `01`) socket exists.
    Established,
    /// The family's table cannot prove absence (unreadable, oversize,
    /// malformed, or — for IPv4 — missing): fail closed.
    Unknown,
    /// IPv6 is genuinely unavailable in this netns: the tcp6 table is
    /// absent (`ENOENT`) *and* `if_inet6` is absent (`ENOENT`), which
    /// the kernel only produces when the IPv6 stack itself is not
    /// present for the namespace (no IPv6 sockets can exist). Distinct
    /// from a readable empty table and from every error case.
    Unavailable,
}

/// Classifies one family's table read through the injected seam.
fn tcp_family(
    table: Result<String, std::io::Error>,
    unavailable_proven: bool,
) -> TcpFamily {
    match table {
        Ok(text) => match tcp_established_in(&text) {
            Some(true) => TcpFamily::Established,
            Some(false) => TcpFamily::NoneEstablished,
            None => TcpFamily::Unknown,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && unavailable_proven => {
            TcpFamily::Unavailable
        }
        Err(_) => TcpFamily::Unknown,
    }
}

/// Established-TCP tri-state (`checkpoint_tcp` code) for a netns,
/// through the injected reader `read(path) -> Result<String, io::Error>`
/// (paths are the three `/proc/<pid>/net/...` names). Rules (M2.19
/// §3.2): any parsed established socket proves `Present` (dominates);
/// both families proven none-established — where IPv6 *unavailable*
/// (tcp6 `ENOENT` + if_inet6 `ENOENT`) counts as proven none — is
/// `AbsentProven`; every other combination (permission errors, I/O
/// errors, oversize, malformed headers, tcp6 `ENOENT` while if_inet6
/// exists, missing IPv4 table) stays `Unknown`. A missing/empty
/// table is never silently `AbsentProven` without the corroborating
/// `if_inet6` absence.
fn established_tcp_state(
    read: &dyn Fn(&str) -> Result<String, std::io::Error>,
) -> u8 {
    let v4 = tcp_family(read("tcp"), false);
    let v6_table = read("tcp6");
    let v6_unavailable = matches!(&v6_table, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        && matches!(read("if_inet6"), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    let v6 = tcp_family(v6_table, v6_unavailable);
    let proven_none = |f: TcpFamily| {
        matches!(f, TcpFamily::NoneEstablished | TcpFamily::Unavailable)
    };
    if v4 == TcpFamily::Established || v6 == TcpFamily::Established {
        kiri_proto::checkpoint_tcp::PRESENT
    } else if proven_none(v4) && proven_none(v6) {
        kiri_proto::checkpoint_tcp::ABSENT_PROVEN
    } else {
        kiri_proto::checkpoint_tcp::UNKNOWN
    }
}

/// File-lock absence proof (M2.19 §3.1). CRIU 4.3.1 alone cannot
/// prove there are no locks: its dump writes `filelocks.img` only
/// for locks matched to dumped FDs — an unmatched POSIX lock fails
/// the dump, but an unmatched flock/OFD lock is silently skipped
/// (file-lock.c `dump_file_locks`), and lock matching by inode can
/// miss on filesystems whose `/proc/locks` device encoding differs
/// from the FD's `st_dev`. The proof here is independent and
/// fail-closed, sampled in the stopped window (the tree cannot
/// change FDs or locks while seized):
///
/// 1. a *complete* FD inventory of the whole stopped tree — every
///    process's every FD stat'ed to `(major, minor, inode)`; any
///    enumeration/stat failure makes the inventory incomplete; and
/// 2. the complete global `/proc/locks` table (the kernel iterates
///    it under `file_rwsem`, a consistent snapshot), parsed strictly.
///
/// `ABSENT_PROVEN` iff the inventory completed, the table parsed,
/// and no lock entry matches any inventoried inode — regardless of
/// lock class (POSIX/flock/OFD/lease all count) and regardless of
/// the holder's pid (an external holder on a shared inode is
/// conservatively `Present`, never skipped). A lock held by the
/// tree at dump time persists to inventory time because stopped
/// tasks cannot close FDs or release locks. The daemon additionally
/// requires CRIU's own verdict to agree: a `filelocks.img` in the
/// artifact is `Present` no matter what this proof says.
type LockKey = (u32, u32, u64);

const MAX_LOCK_INVENTORY_FDS: usize = 65_536;
const MAX_LOCK_TREE_PIDS: usize = 4_096;

/// Parses `/proc/locks` text into (major, minor, inode) keys.
/// `None` on any malformed non-empty line (wrong field count, bad
/// numbers): a partially parsed table proves nothing.
fn parse_proc_locks(text: &str) -> Option<std::collections::HashSet<LockKey>> {
    let mut keys = std::collections::HashSet::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        // `1: POSIX ADVISORY READ 5433 08:01:7864448 128 128`
        if fields.len() < 8 || !fields[0].ends_with(':') {
            return None;
        }
        let mut dev = fields[5].split(':');
        let major = u32::from_str_radix(dev.next()?, 16).ok()?;
        let minor = u32::from_str_radix(dev.next()?, 16).ok()?;
        let inode: u64 = dev.next()?.parse().ok()?;
        if dev.next().is_some() {
            return None;
        }
        keys.insert((major, minor, inode));
    }
    Some(keys)
}

/// The lock-absence proof over injected seams:
/// `inventory(pids)` must return the complete FD-inode key set or
/// an error; `locks_text` is the bounded `/proc/locks` read.
fn lock_absence_proof(
    tree_pids: &[i32],
    inventory: &dyn Fn(&[i32]) -> Result<std::collections::HashSet<LockKey>, ()>,
    locks_text: Result<String, std::io::Error>,
) -> u8 {
    if tree_pids.is_empty() || tree_pids.len() > MAX_LOCK_TREE_PIDS {
        return kiri_proto::checkpoint_lock::UNKNOWN;
    }
    let Ok(inodes) = inventory(tree_pids) else {
        return kiri_proto::checkpoint_lock::UNKNOWN;
    };
    let Ok(text) = locks_text else {
        return kiri_proto::checkpoint_lock::UNKNOWN;
    };
    let Some(locks) = parse_proc_locks(&text) else {
        return kiri_proto::checkpoint_lock::UNKNOWN;
    };
    if locks.iter().any(|key| inodes.contains(key)) {
        kiri_proto::checkpoint_lock::PRESENT
    } else {
        kiri_proto::checkpoint_lock::ABSENT_PROVEN
    }
}

/// Complete FD inventory of a stopped tree against real `/proc`:
/// every pid's every fd stat'ed (`/proc/<pid>/fd/<n>` metadata
/// follows the magic link to the open file). Any failure — listing,
/// a non-numeric fd name, a stat error, or the fd bound — returns
/// `Err(())`: incomplete means unknown, never a partial set.
fn real_fd_inode_inventory(
    pids: &[i32],
) -> Result<std::collections::HashSet<LockKey>, ()> {
    use std::os::unix::fs::MetadataExt as _;
    let mut keys = std::collections::HashSet::new();
    for &pid in pids {
        let entries = fs::read_dir(format!("/proc/{pid}/fd")).map_err(|_| ())?;
        for entry in entries {
            let entry = entry.map_err(|_| ())?;
            let name = entry.file_name();
            let Some(fd) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                return Err(());
            };
            let md = fs::metadata(format!("/proc/{pid}/fd/{fd}")).map_err(|_| ())?;
            keys.insert((
                libc::major(md.dev()) as u32,
                libc::minor(md.dev()) as u32,
                md.ino(),
            ));
            if keys.len() > MAX_LOCK_INVENTORY_FDS {
                return Err(());
            }
        }
    }
    Ok(keys)
}

/// One LSM label's applicability state (M2.19 §3.3), before mapping
/// to the v2 schema's `Option<String>` (`Label`/`NotEnabled` →
/// `Some(..)`, `Unknown` → `None`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LsmLabel {
    /// LSM active and its label read (`""` = proven unconfined).
    Label(String),
    /// LSM not active on this host, proven via the kernel's active-LSM
    /// list (`/sys/kernel/security/lsm`): no label exists to read.
    NotEnabled,
    /// Active (or activity unknown) but the label could not be read
    /// or attributed: fail closed.
    Unknown,
}

/// Parses `/sys/kernel/security/lsm` content (comma-separated active
/// LSM names) into a set. `None` when malformed (empty tokens,
/// characters outside `[a-z0-9_]`): a malformed list proves nothing
/// about which LSMs are active. An empty (all-whitespace) list is a
/// proven empty set — the kernel lists no LSMs when none are active.
pub(super) fn parse_active_lsms(text: &str) -> Option<std::collections::HashSet<String>> {
    let mut set = std::collections::HashSet::new();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(set);
    }
    for token in trimmed.split(',') {
        let token = token.trim();
        if token.is_empty()
            || !token
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return None;
        }
        set.insert(token.to_string());
    }
    Some(set)
}

/// Whether a label string is SELinux-context-shaped
/// (`user:role:type[:level...]`, no spaces, context charset). Used
/// only to attribute the shared `attr/current` value when *both*
/// AppArmor and SELinux are active; single-LSM hosts need no shape
/// heuristic (the active list names the only candidate).
fn is_selinux_shaped(label: &str) -> bool {
    if label.contains(' ') || label.matches(':').count() < 2 {
        return false;
    }
    let parts: Vec<&str> = label.split(':').collect();
    parts.iter().all(|p| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b',' | b':'))
    })
}

/// Cleans one raw label: strips the trailing NUL/whitespace `attr`
/// files carry. Returns `None` for an interior NUL/control byte or
/// an overlong label (malformed — never a guessed label).
fn clean_label(raw: &str) -> Option<String> {
    let cleaned = raw.trim_end_matches('\0').trim_end();
    if cleaned.len() > 512
        || cleaned
            .bytes()
            .any(|b| b == 0 || (b < 0x20 && b != b'\t'))
    {
        return None;
    }
    Some(cleaned.to_string())
}

/// Attributes per-LSM labels for the root process (M2.19 §3.3).
/// `active` is the parsed `/sys/kernel/security/lsm` list (`None` =
/// unreadable/malformed: both labels stay unknown). `read_attr(name)`
/// reads one attr file by short name (`"current"`, `"apparmor/current"`,
/// `"selinux/current"`) for the process and returns its raw content
/// or the classified I/O error. Resolution per LSM:
///
/// * not in the active list → [`LsmLabel::NotEnabled`] (proven);
/// * a per-LSM attr file exists → its label (empty = proven
///   unconfined for that LSM);
/// * otherwise the shared `attr/current`: attributed to the sole
///   active candidate when exactly one of AppArmor/SELinux is
///   active; when both are active, attributed by SELinux shape
///   (the other LSM stays unknown — one shared file cannot prove
///   two labels), and an empty shared file proves neither;
/// * any read error (other than a missing per-LSM file, which falls
///   back) or malformed label → [`LsmLabel::Unknown`].
pub(super) fn attribute_lsm_labels(
    active: &Option<std::collections::HashSet<String>>,
    read_attr: &dyn Fn(&str) -> Result<String, std::io::Error>,
) -> (LsmLabel, LsmLabel) {
    let Some(active) = active else {
        return (LsmLabel::Unknown, LsmLabel::Unknown);
    };
    let apparmor_on = active.contains("apparmor");
    let selinux_on = active.contains("selinux");
    let shared_result = read_attr("current");
    let shared_present = shared_result.is_ok();
    let shared = shared_result.ok().and_then(|raw| clean_label(&raw));
    let per_lsm = |name: &str, on: bool| -> LsmLabel {
        if !on {
            return LsmLabel::NotEnabled;
        }
        match read_attr(&format!("{name}/current")) {
            Ok(raw) => return clean_label(&raw).map_or(LsmLabel::Unknown, LsmLabel::Label),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return LsmLabel::Unknown,
        }
        if apparmor_on && selinux_on {
            // One shared file, two candidates: attribute by shape
            // only; the unattributed LSM stays unknown.
            if !shared_present {
                return LsmLabel::Unknown;
            }
            let Some(label) = &shared else {
                return LsmLabel::Unknown;
            };
            if label.is_empty() {
                return LsmLabel::Unknown;
            }
            let selinux_shaped = is_selinux_shaped(label);
            if (name == "selinux") == selinux_shaped {
                LsmLabel::Label(label.clone())
            } else {
                LsmLabel::Unknown
            }
        } else {
            // Exactly one candidate is active (this one): the shared
            // file is its label, empty included.
            if !shared_present {
                return LsmLabel::Unknown;
            }
            shared
                .clone()
                .map_or(LsmLabel::Unknown, LsmLabel::Label)
        }
    };
    (
        per_lsm("apparmor", apparmor_on),
        per_lsm("selinux", selinux_on),
    )
}

/// Maps an attributed LSM state onto the v2/proto label option:
/// proven label → `Some(label)`, proven not-enabled → `Some("")`
/// (the schema defines `""` as proven-none: see `SecurityContext`),
/// unknown → `None`.
pub(super) fn lsm_label_option(state: &LsmLabel) -> Option<String> {
    match state {
        LsmLabel::Label(label) => Some(label.clone()),
        LsmLabel::NotEnabled => Some(String::new()),
        LsmLabel::Unknown => None,
    }
}

/// Samples the v2 runtime facts from the stopped root process: fd
/// identities (inodes), `/proc` security status, LSM label, network
/// shape and established-TCP state. Called only inside the verified
/// leave-stopped window; root identity (pid + starttime) is verified
/// before and after, and any mismatch or read failure degrades the
/// affected fact to unknown rather than failing the capture (the
/// artifact is then restore-ineligible, forensically still usable).
fn sample_stopped_facts(root_pid: i32, expect_starttime: u64, report: &mut CheckpointCaptureReportOwned) {
    let identity_ok = |pid: i32, starttime: u64| {
        proc_stat_classified(pid)
            .map(|t| t.starttime == starttime)
            .unwrap_or(false)
    };
    if !identity_ok(root_pid, expect_starttime) {
        return;
    }
    // Stdio identities from the actual captured-process FDs.
    let mut kinds = [checkpoint_stdio::UNKNOWN; 3];
    let mut inodes = [0u64; 3];
    for fd in 0..3usize {
        match fs::read_link(format!("/proc/{root_pid}/fd/{fd}")) {
            Ok(target) => {
                let (kind, inode) = classify_fd_link(&target.to_string_lossy());
                kinds[fd] = kind;
                inodes[fd] = inode;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                kinds[fd] = checkpoint_stdio::ABSENT;
            }
            Err(_) => {
                kinds[fd] = checkpoint_stdio::UNKNOWN;
            }
        }
    }
    // Security status.
    let sec = read_bounded(&format!("/proc/{root_pid}/status"), 64 * 1024)
        .map(|t| parse_status_security(&t))
        .unwrap_or_default();
    report.sec_uid = sec.uid;
    report.sec_gid = sec.gid;
    report.sec_groups = sec.groups;
    report.sec_cap_eff = sec.cap_eff;
    report.sec_cap_prm = sec.cap_prm;
    report.sec_cap_inh = sec.cap_inh;
    report.sec_cap_bnd = sec.cap_bnd;
    report.sec_cap_amb = sec.cap_amb;
    report.sec_no_new_privs = sec.no_new_privs;
    report.sec_seccomp_mode = sec.seccomp_mode;
    report.sec_seccomp_filters = sec.seccomp_filters;
    // LSM labels (M2.19 §3.3): the active-LSM list from
    // /sys/kernel/security/lsm is authoritative for *which* LSMs can
    // label this process; each label is then read from the process's
    // attr files and attributed per `attribute_lsm_labels`. An LSM
    // proven not enabled maps to Some("") (proven-none); an active
    // LSM whose label is unreadable or unattributable stays None.
    let active_lsms = read_bounded_classified("/sys/kernel/security/lsm", 512)
        .ok()
        .and_then(|text| parse_active_lsms(&text));
    let (apparmor, selinux) = attribute_lsm_labels(&active_lsms, &|name: &str| {
        read_bounded_classified(&format!("/proc/{root_pid}/attr/{name}"), 512)
    });
    report.apparmor_label = lsm_label_option(&apparmor);
    report.selinux_label = lsm_label_option(&selinux);
    // Network shape from the root's namespace tables.
    if let Some(text) = read_bounded(&format!("/proc/{root_pid}/net/dev"), 64 * 1024) {
        let (count, loopback_only) = parse_net_dev(&text);
        report.net_interface_count = count;
        report.net_loopback_only = loopback_only;
    }
    // Established TCP (M2.19 §3.2): family-classified reads distinguish
    // a parsed empty table, a genuinely unavailable IPv6 stack
    // (tcp6 + if_inet6 both ENOENT), and every error/malformed case,
    // which stays UNKNOWN.
    report.established_tcp = established_tcp_state(&|name: &str| {
        read_bounded_classified(&format!("/proc/{root_pid}/net/{name}"), 1024 * 1024)
    });
    // File-lock absence proof (M2.19 §3.1): complete FD inventory of
    // the stopped tree (fresh census; failure = unknown) against the
    // global /proc/locks table. Runs only inside the stopped window.
    report.lock_absence = match census_with_retries(root_pid, &RealProcSource, 3) {
        Ok(census) => {
            let pids: Vec<i32> = census.processes.keys().copied().collect();
            lock_absence_proof(
                &pids,
                &real_fd_inode_inventory,
                read_bounded_classified("/proc/locks", 16 * 1024 * 1024),
            )
        }
        Err(_) => kiri_proto::checkpoint_lock::UNKNOWN,
    };
    // Post-sample identity re-verification: if the process changed
    // under us (impossible while stopped, checked anyway), every
    // sampled fact is discarded back to unknown.
    if !identity_ok(root_pid, expect_starttime) {
        *report = CheckpointCaptureReportOwned {
            sampled_stdin_kind: checkpoint_stdio::UNKNOWN,
            sampled_stdout_kind: checkpoint_stdio::UNKNOWN,
            sampled_stderr_kind: checkpoint_stdio::UNKNOWN,
            ..report.clone()
        };
        report.sec_uid = None;
        report.sec_gid = None;
        report.sec_groups = None;
        report.sec_cap_eff = None;
        report.sec_cap_prm = None;
        report.sec_cap_inh = None;
        report.sec_cap_bnd = None;
        report.sec_cap_amb = None;
        report.sec_no_new_privs = None;
        report.sec_seccomp_mode = None;
        report.sec_seccomp_filters = None;
        report.apparmor_label = None;
        report.selinux_label = None;
        report.net_interface_count = None;
        report.net_loopback_only = None;
        report.established_tcp = kiri_proto::checkpoint_tcp::UNKNOWN;
        report.lock_absence = kiri_proto::checkpoint_lock::UNKNOWN;
        report.stdin_inode = 0;
        report.stdout_inode = 0;
        report.stderr_inode = 0;
        return;
    }
    report.sampled_stdin_kind = kinds[0];
    report.sampled_stdout_kind = kinds[1];
    report.sampled_stderr_kind = kinds[2];
    report.stdin_inode = inodes[0];
    report.stdout_inode = inodes[1];
    report.stderr_inode = inodes[2];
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
    // An incomplete upper scan is a failed preflight, never an OK
    // with a partial count (a socket is still reported via flags:
    // it is a complete scan that found one).
    let scan = match scan_upper(&upper) {
        Ok(scan) => scan,
        Err(e) => {
            report.state = checkpoint_state::INTERNAL;
            report.detail = sanitize(&format!("upperdir scan incomplete: {e}"), 512);
            return report;
        }
    };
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
    report.detail = "ok".to_string();
    report
}

pub(crate) fn valid_checkpoint_id(id: &str) -> bool {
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

/// Resumes a leave-stopped tree through the shared verified
/// protocol ([`super::procfs::resume_tree`]): complete census,
/// pidfd-validated SIGCONT per stopped task (never numeric-pid
/// `kill`), then per-identity verification of every original
/// process and thread. The watchdog runs the same protocol.
fn ensure_resumed(root_pid: i32, root_starttime: u64) -> super::procfs::ResumeOutcome {
    super::procfs::resume_tree(
        root_pid,
        root_starttime,
        &RealProcSource,
        &super::procfs::ResumeOptions::default(),
    )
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
    watchdog_spawner: &dyn super::checkpoint_watchdog::WatchdogSpawner,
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
            sampled_stdin_kind: checkpoint_stdio::UNKNOWN,
            sampled_stdout_kind: checkpoint_stdio::UNKNOWN,
            sampled_stderr_kind: checkpoint_stdio::UNKNOWN,
            stdin_inode: 0,
            stdout_inode: 0,
            stderr_inode: 0,
            sec_uid: None,
            sec_gid: None,
            sec_groups: None,
            sec_cap_eff: None,
            sec_cap_prm: None,
            sec_cap_inh: None,
            sec_cap_bnd: None,
            sec_cap_amb: None,
            sec_no_new_privs: None,
            sec_seccomp_mode: None,
            sec_seccomp_filters: None,
            apparmor_label: None,
            selinux_label: None,
            net_interface_count: None,
            net_loopback_only: None,
            established_tcp: kiri_proto::checkpoint_tcp::UNKNOWN,
            lock_absence: kiri_proto::checkpoint_lock::UNKNOWN,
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

    // Checkpoint-only capability: pidfd-based resumption signalling
    // (M2.15.1). A kernel without it refuses capture *before* CRIU
    // can stop anything — never a numeric-pid kill() fallback. This
    // requirement is isolated to checkpoint eligibility; nothing
    // else in Kiri depends on pidfds.
    if let Err(e) = ensure_pidfd_support(&RealProcSource) {
        return fail(
            &mut report,
            checkpoint_state::INTERNAL,
            format!(
                "pidfd-based resumption unavailable on this kernel; checkpoint capture refused before stopping the workload: {e}"
            ),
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
    // The single expected CRIU argv (M2.15.2): the watchdog derives
    // the same vector from the identity pinned at HELLO and runs
    // only that.
    let args = super::checkpoint_watchdog::expected_criu_args(expect_pid, &images_dir);
    let budget = remaining(deadline);
    if budget.is_zero() {
        return fail(
            &mut report,
            checkpoint_state::TIMED_OUT,
            "capture timeout before dump".to_string(),
        );
    }

    // Independent resume watchdog (M2.15.1): spawned and READY-proven
    // *before* CRIU can stop anything. No ready watchdog ⇒ no dump.
    // From here until the resume section below there are no early
    // returns: every path resumes, verifies, then disarms (or, if
    // resumption itself could not be verified, abandons the armed
    // watchdog to its deadline as the safety net).
    let watchdog = match watchdog_spawner.spawn_watchdog(
        &super::checkpoint_watchdog::WatchdogRequest {
            checkpoint_id: checkpoint_id.to_string(),
            root_pid: expect_pid,
            root_starttime: expect_starttime,
            images_dir: images_dir.clone(),
            arm_for: Duration::from_secs(u64::from(timeout_secs.max(1))) + Duration::from_secs(120),
        },
    ) {
        Ok(w) => w,
        Err(e) => {
            return fail(
                &mut report,
                checkpoint_state::INTERNAL,
                format!(
                    "checkpoint resume watchdog unavailable; capture refused before stopping the workload: {e}"
                ),
            );
        }
    };

    // The watchdog spawns, pidfd-pins and supervises CRIU itself
    // (M2.15.2): there is no agent-side spawn→notify window in
    // which CRIU could run untracked if the agent dies. This call
    // returns only after CRIU's positively-confirmed exit (helpers
    // included) with its bounded output. A supervision failure
    // fails the capture closed after verified resumption below.
    let mut supervision_failed: Option<String> = None;
    let dump = watchdog
        .launch_criu(&super::checkpoint_watchdog::CriuLaunchRequest {
            program: criu.clone(),
            args: args.clone(),
            timeout: budget,
            max_output: 64 * 1024,
        })
        .map(|out| CommandOutcome {
            exit_code: out.exit_code,
            stdout: out.stdout,
            stderr: out.stderr,
            timed_out: out.timed_out,
            output_truncated: out.output_truncated,
        })
        .inspect_err(|e| {
            supervision_failed = Some(e.clone());
        });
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
        let scan = match scan_upper(&upper) {
            Ok(scan) => scan,
            Err(e) => {
                snapshot_state = Some(checkpoint_state::SNAPSHOT_FAILED);
                snapshot_detail = e;
                UpperScan::default()
            }
        };
        report.upper_files = scan.files;
        if snapshot_state.is_some() {
            // Scan failed above; snapshot_state already set.
        } else if scan.socket {
            snapshot_state = Some(checkpoint_state::SNAPSHOT_FAILED);
            snapshot_detail = "upperdir contains a socket tar cannot represent".to_string();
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

    // V2 stopped-window sampling (M2.18): the tree is still stopped
    // (leave-stopped), so fd identities and /proc security facts read
    // here correspond exactly to the dumped process state. Sampling
    // never fails the capture — unprovable facts stay unknown and the
    // artifact is restore-ineligible (forensically still usable).
    if dump_state.is_none() && snapshot_state.is_none() {
        sample_stopped_facts(expect_pid, expect_starttime, &mut report);
    }

    // Resume + verify on every path that attempted the dump. The
    // protocol is idempotent, so a bounded retry covers transient
    // census tears while the agent (and watchdog) stand guard.
    let mut outcome = ensure_resumed(expect_pid, expect_starttime);
    for _ in 0..2 {
        if outcome.resumed || remaining(deadline).is_zero() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        outcome = ensure_resumed(expect_pid, expect_starttime);
    }
    report.resumed = outcome.resumed;
    report.tree_count = outcome.original_processes as u32;
    if !outcome.resumed {
        // Do NOT disarm: the armed watchdog remains the safety net
        // and will recover the tree at its deadline if it can.
        watchdog.abandon();
        return fail(
            &mut report,
            checkpoint_state::RESUME_FAILED,
            format!(
                "original container resumption could not be verified ({}); resume watchdog left armed to its deadline as the safety net",
                outcome.detail
            ),
        );
    }
    // Resumption verified: record it with the watchdog first (it
    // acks only in a terminal CRIU state), then DISARM must ack
    // too. A lost ack at either step is a capture failure (never
    // success), even though the tree was verified running above.
    if let Err(e) = watchdog.resumed_verified() {
        return fail(
            &mut report,
            checkpoint_state::INTERNAL,
            format!(
                "original container resumption verified ({}) but watchdog resumption record unconfirmed: {e}",
                outcome.detail
            ),
        );
    }
    if let Err(e) = watchdog.disarm() {
        return fail(
            &mut report,
            checkpoint_state::INTERNAL,
            format!(
                "original container resumption verified ({}) but watchdog disarm unconfirmed: {e}",
                outcome.detail
            ),
        );
    }
    if let Some(why) = supervision_failed {
        return fail(
            &mut report,
            checkpoint_state::INTERNAL,
            format!(
                "CRIU subprocess supervision failed (watchdog launch): {why}; tree resumed and watchdog disarmed"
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

fn valid_staged_component(part: &[u8]) -> bool {
    !part.is_empty()
        && part != b"."
        && part != b".."
        && part
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Default)]
struct InventoryState {
    lines: Vec<String>,
    criu_count: u32,
    criu_total: u64,
    top_dirs: std::collections::HashSet<String>,
    saw_upper_tar: bool,
}

fn inventory_walk(dir: &fs::File, prefix: &str, st: &mut InventoryState) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    for name_bytes in read_dir_names(dir, "inventory")? {
        let shown = String::from_utf8_lossy(&name_bytes).into_owned();
        let name = std::str::from_utf8(&name_bytes)
            .map_err(|_| format!("inventory: non-UTF-8 entry name {shown:?}"))?;
        if !valid_staged_component(name.as_bytes()) {
            return Err(format!(
                "inventory: entry name {name:?} is not a plain staged component"
            ));
        }
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        if rel.split('/').count() > 8 {
            return Err(format!("inventory: staged path {rel:?} is too deep"));
        }
        let cname = std::ffi::CString::new(name.as_bytes())
            .map_err(|_| format!("inventory: entry {rel:?} contains a NUL byte"))?;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstatat relative to the pinned descriptor, no-follow.
        let rc = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                cname.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(format!(
                "inventory {rel}: {}",
                std::io::Error::last_os_error()
            ));
        }
        match stat.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                if prefix.is_empty() {
                    if !matches!(name, "criu" | "rootfs" | "external") {
                        return Err(format!(
                            "inventory: unexpected top-level directory {name:?}"
                        ));
                    }
                    st.top_dirs.insert(name.to_string());
                }
                let sub = open_at_dir(dir, &cname).map_err(|e| format!("inventory {rel}: {e}"))?;
                inventory_walk(&sub, &rel, st)?;
            }
            libc::S_IFREG => {
                if prefix.is_empty() {
                    // The only tolerated staging-root files are CRIU
                    // diagnostics (never artifact payloads). Anything
                    // else at the top level is unknown: fail closed
                    // rather than silently omitting it.
                    if !matches!(name, "dump.log" | "stats-dump") {
                        return Err(format!("inventory: unexpected top-level file {name:?}"));
                    }
                    continue;
                }
                let size = stat.st_size.max(0) as u64;
                if rel == "rootfs/upper.tar" {
                    st.saw_upper_tar = true;
                }
                if rel.starts_with("criu/") {
                    st.criu_count += 1;
                    st.criu_total = st.criu_total.saturating_add(size);
                }
                st.lines.push(format!("{rel}\t{size}"));
            }
            other => {
                return Err(format!(
                    "inventory: staged entry {rel} is not a plain directory or regular file (type {other:o})"
                ));
            }
        }
    }
    Ok(())
}

/// The CRIU staging inventory: an authoritative, complete, sorted
/// description of the payloads about to be pulled. Descriptor-
/// relative and no-follow; every enumeration/stat/open failure,
/// symlink, special file, non-UTF-8 name, unrepresentable path, and
/// unknown top-level entry is an `Err` — an incomplete inventory is
/// never returned as OK. Only the documented CRIU diagnostic files
/// (`dump.log`, `stats-dump`) at the staging root are tolerated
/// outside the payload directories.
fn inventory(stage: &Path) -> Result<(Vec<String>, u32, u64), String> {
    let root = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(stage)
        .map_err(|e| format!("inventory open {}: {e}", stage.display()))?;
    let mut st = InventoryState::default();
    inventory_walk(&root, "", &mut st)?;
    for required in ["criu", "rootfs", "external"] {
        if !st.top_dirs.contains(required) {
            return Err(format!(
                "inventory: staging is missing the {required}/ directory"
            ));
        }
    }
    if !st.saw_upper_tar {
        return Err("inventory: staging is missing rootfs/upper.tar".to_string());
    }
    st.lines.sort();
    if st.criu_count == 0 {
        return Err("CRIU produced no images".to_string());
    }
    Ok((st.lines, st.criu_count, st.criu_total))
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
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&cur)
        .map_err(|e| format!("staged {}: {e}", cur.display()))?;
    // Re-verify the opened descriptor itself (the metadata check
    // above raced the open): only a regular file is pulled.
    let opened = file
        .metadata()
        .map_err(|e| format!("staged {}: {e}", cur.display()))?;
    if !opened.is_file() {
        return Err("staged path is not a regular file".to_string());
    }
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

    // ---- fake resume watchdogs -------------------------------------------

    use crate::linux::checkpoint_watchdog::{
        CriuLaunchOutcome, CriuLaunchRequest, ResumeWatchdog, WatchdogRequest, WatchdogSpawner,
    };
    use std::sync::Arc;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FakeWatchdogMode {
        Ready,
        SpawnErr,
        LaunchErr,
        DisarmErr,
    }

    struct FakeSpawner {
        mode: FakeWatchdogMode,
        calls: Arc<Mutex<Vec<String>>>,
        criu_runner: Option<Arc<FakeRunner>>,
    }

    struct FakeWatchdog {
        mode: FakeWatchdogMode,
        calls: Arc<Mutex<Vec<String>>>,
        criu_runner: Option<Arc<FakeRunner>>,
    }

    impl ResumeWatchdog for FakeWatchdog {
        fn launch_criu(&self, req: &CriuLaunchRequest) -> Result<CriuLaunchOutcome, String> {
            self.calls.lock().unwrap().push("launch".into());
            if self.mode == FakeWatchdogMode::LaunchErr {
                return Err("injected launch failure".into());
            }
            let runner = self
                .criu_runner
                .clone()
                .ok_or_else(|| "no fake CRIU runner wired".to_string())?;
            let arg_refs: Vec<&str> = req.args.iter().map(String::as_str).collect();
            match runner.run(&req.program, &arg_refs, req.timeout, req.max_output) {
                Ok(out) => Ok(CriuLaunchOutcome {
                    pid: 0,
                    starttime: 0,
                    exit_code: out.exit_code,
                    stdout: out.stdout,
                    stderr: out.stderr,
                    timed_out: out.timed_out,
                    output_truncated: out.output_truncated,
                }),
                Err(e) => Err(format!("{e:?}")),
            }
        }
        fn resumed_verified(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("resumed".into());
            Ok(())
        }
        fn disarm(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("disarm".into());
            if self.mode == FakeWatchdogMode::DisarmErr {
                Err("injected disarm ack loss".into())
            } else {
                Ok(())
            }
        }
        fn abandon(&self) {
            self.calls.lock().unwrap().push("abandon".into());
        }
    }

    impl WatchdogSpawner for FakeSpawner {
        fn spawn_watchdog(
            &self,
            _req: &WatchdogRequest,
        ) -> Result<Box<dyn ResumeWatchdog>, String> {
            self.calls.lock().unwrap().push("spawn".into());
            if self.mode == FakeWatchdogMode::SpawnErr {
                return Err("injected spawn failure".into());
            }
            Ok(Box::new(FakeWatchdog {
                mode: self.mode,
                calls: self.calls.clone(),
                criu_runner: self.criu_runner.clone(),
            }))
        }
    }

    fn fake_watcher() -> FakeSpawner {
        FakeSpawner {
            mode: FakeWatchdogMode::Ready,
            calls: Arc::new(Mutex::new(Vec::new())),
            criu_runner: None,
        }
    }

    fn fake_spawner(mode: FakeWatchdogMode) -> (FakeSpawner, Arc<Mutex<Vec<String>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            FakeSpawner {
                mode,
                calls: calls.clone(),
                criu_runner: None,
            },
            calls,
        )
    }

    /// Spawner whose fake watchdog launches CRIU through the given
    /// shared fake runner (the capture's tar runner is the same
    /// instance, exactly as in production both go through the
    /// capture's seams).
    fn fake_spawner_with_runner(
        mode: FakeWatchdogMode,
        runner: Arc<FakeRunner>,
    ) -> (FakeSpawner, Arc<Mutex<Vec<String>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            FakeSpawner {
                mode,
                calls: calls.clone(),
                criu_runner: Some(runner),
            },
            calls,
        )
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
        let runner = Arc::new(FakeRunner {
            stop_pids: fx.children.clone(),
            tar_bytes: b"fake-tar-bytes".to_vec(),
            ..Default::default()
        });
        let (spawner, _calls) = fake_spawner_with_runner(FakeWatchdogMode::Ready, runner.clone());
        let report = capture(
            &fx.paths,
            &fx.engine_id,
            &view,
            &fx.run_etc,
            "ckpt-happy",
            root_pid,
            starttime,
            30,
            &*runner,
            Some(PathBuf::from("/fake/criu")),
            Some(PathBuf::from("/fake/tar")),
            &spawner,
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
        let runner = Arc::new(FakeRunner {
            criu_exit: 1,
            stop_pids: fx.children.clone(),
            ..Default::default()
        });
        let (spawner, _calls) = fake_spawner_with_runner(FakeWatchdogMode::Ready, runner.clone());
        let report = capture(
            &fx.paths,
            &fx.engine_id,
            &view,
            &fx.run_etc,
            "ckpt-fail",
            root_pid,
            starttime,
            30,
            &*runner,
            Some(PathBuf::from("/fake/criu")),
            Some(PathBuf::from("/fake/tar")),
            &spawner,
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
        let runner = Arc::new(FakeRunner {
            stop_pids: fx.children.clone(),
            ..Default::default()
        });
        let (spawner, _calls) = fake_spawner_with_runner(FakeWatchdogMode::Ready, runner.clone());
        let report = capture(
            &fx.paths,
            &fx.engine_id,
            &view,
            &fx.run_etc,
            "ckpt-sock",
            root_pid,
            starttime,
            30,
            &*runner,
            Some(PathBuf::from("/fake/criu")),
            Some(PathBuf::from("/fake/tar")),
            &spawner,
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
            &fake_watcher(),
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

    // ---- fail-closed filesystem enumeration (M2.15.1) ---------------------

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "kiri-ckpt-fs-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn scan_upper_missing_symlink_root_and_symlink_escape() {
        let root = temp_root("scan");
        // Missing upper: exists=false, no error (read-only case).
        let missing = scan_upper(&root.join("nope")).unwrap();
        assert!(!missing.exists);

        let upper = root.join("upper");
        fs::create_dir_all(upper.join("sub")).unwrap();
        fs::write(upper.join("sub/f.txt"), b"12345").unwrap();
        fs::write(upper.join("top"), b"ab").unwrap();
        // Symlink *to a directory* outside the tree: counted as a
        // link, never traversed (outside file must not be counted).
        let outside = root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret"), b"must-not-count").unwrap();
        std::os::unix::fs::symlink(&outside, upper.join("linkdir")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", upper.join("esc")).unwrap();
        nix_mkfifo(&upper.join("pipe")).unwrap();
        let scan = scan_upper(&upper).unwrap();
        assert!(scan.exists);
        // sub, sub/f.txt, top, linkdir, esc, pipe = 6; outside/secret excluded.
        assert_eq!(scan.files, 6, "{scan:?}");
        assert_eq!(scan.size, 7);
        assert!(!scan.socket);

        // A symlink as the upper root itself is refused (O_NOFOLLOW).
        let link_root = root.join("upper-link");
        std::os::unix::fs::symlink(&upper, &link_root).unwrap();
        assert!(scan_upper(&link_root).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_upper_socket_is_flagged_and_errors_propagate() {
        let root = temp_root("scan-sock");
        let upper = root.join("upper");
        fs::create_dir_all(&upper).unwrap();
        let listener = UnixListener::bind(upper.join("sock")).unwrap();
        drop(listener);
        let scan = scan_upper(&upper).unwrap();
        assert!(scan.socket, "{scan:?}");

        // Permission-denied subdirectory: an error, never a partial scan.
        if unsafe { libc::geteuid() } != 0 {
            let locked = root.join("upper2/sub");
            fs::create_dir_all(&locked).unwrap();
            fs::write(locked.join("f"), b"x").unwrap();
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let denied = root.join("upper2");
            let result = scan_upper(&denied);
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                result.is_err(),
                "permission failure must propagate: {result:?}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    fn valid_stage(name: &str) -> PathBuf {
        let stage = temp_root(name).join("stage");
        for d in ["criu", "rootfs", "external"] {
            fs::create_dir_all(stage.join(d)).unwrap();
        }
        fs::write(stage.join("criu/core-1.img"), b"img-one").unwrap();
        fs::write(stage.join("criu/pstree.img"), b"img-two").unwrap();
        fs::write(stage.join("rootfs/upper.tar"), b"tar-bytes").unwrap();
        fs::write(stage.join("external/etc-hosts"), b"hosts").unwrap();
        fs::write(stage.join("dump.log"), b"log").unwrap();
        fs::write(stage.join("stats-dump"), b"stats").unwrap();
        stage
    }

    #[test]
    fn inventory_accepts_valid_stage_and_sorts() {
        let stage = valid_stage("inv-ok");
        let (lines, count, total) = inventory(&stage).unwrap();
        assert_eq!(count, 2);
        assert_eq!(total, 14);
        assert_eq!(
            lines,
            [
                "criu/core-1.img\t7",
                "criu/pstree.img\t7",
                "external/etc-hosts\t5",
                "rootfs/upper.tar\t9",
            ]
        );
        let _ = fs::remove_dir_all(stage.parent().unwrap());
    }

    #[test]
    fn inventory_rejects_unknown_and_unsafe_entries() {
        // Unknown top-level file.
        let stage = valid_stage("inv-top-file");
        fs::write(stage.join("mystery"), b"x").unwrap();
        assert!(
            inventory(&stage)
                .unwrap_err()
                .contains("unexpected top-level")
        );
        let _ = fs::remove_dir_all(stage.parent().unwrap());

        // Unknown top-level directory.
        let stage = valid_stage("inv-top-dir");
        fs::create_dir_all(stage.join("extra")).unwrap();
        fs::write(stage.join("extra/f"), b"x").unwrap();
        assert!(
            inventory(&stage)
                .unwrap_err()
                .contains("unexpected top-level")
        );
        let _ = fs::remove_dir_all(stage.parent().unwrap());

        // Symlink inside a payload directory.
        let stage = valid_stage("inv-symlink");
        std::os::unix::fs::symlink("/etc/passwd", stage.join("criu/link.img")).unwrap();
        assert!(inventory(&stage).is_err());
        let _ = fs::remove_dir_all(stage.parent().unwrap());

        // FIFO inside a payload directory.
        let stage = valid_stage("inv-fifo");
        nix_mkfifo(&stage.join("criu/pipe")).unwrap();
        assert!(inventory(&stage).is_err());
        let _ = fs::remove_dir_all(stage.parent().unwrap());

        // Non-UTF-8 filename must not be lossily replaced.
        let stage = valid_stage("inv-nonutf8");
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = std::ffi::OsString::from_vec(vec![0xff, b'.', b'i', b'm', b'g']);
            fs::write(stage.join("criu").join(bad), b"x").unwrap();
        }
        assert!(inventory(&stage).unwrap_err().contains("non-UTF-8"));
        let _ = fs::remove_dir_all(stage.parent().unwrap());

        // Unrepresentable name for the chunk API ('+' is refused there).
        let stage = valid_stage("inv-plus");
        fs::write(stage.join("criu/a+b.img"), b"x").unwrap();
        assert!(inventory(&stage).is_err());
        let _ = fs::remove_dir_all(stage.parent().unwrap());
    }

    #[test]
    fn inventory_requires_payload_dirs_and_upper_tar() {
        let stage = valid_stage("inv-missing-ext");
        let _ = fs::remove_dir_all(stage.join("external"));
        assert!(inventory(&stage).is_err());
        let _ = fs::remove_dir_all(stage.parent().unwrap());

        let stage = valid_stage("inv-missing-tar");
        let _ = fs::remove_file(stage.join("rootfs/upper.tar"));
        assert!(inventory(&stage).unwrap_err().contains("upper.tar"));
        let _ = fs::remove_dir_all(stage.parent().unwrap());

        let stage = valid_stage("inv-no-criu");
        let _ = fs::remove_file(stage.join("criu/core-1.img"));
        let _ = fs::remove_file(stage.join("criu/pstree.img"));
        assert!(inventory(&stage).is_err());
        let _ = fs::remove_dir_all(stage.parent().unwrap());
    }

    #[test]
    fn watchdog_spawn_failure_refuses_before_criu() {
        let (fx, view, root_pid, starttime) = fixture("wd-spawn", false);
        let runner = FakeRunner::default();
        let (spawner, calls) = fake_spawner(FakeWatchdogMode::SpawnErr);
        let report = capture(
            &fx.paths,
            &fx.engine_id,
            &view,
            &fx.run_etc,
            "ckpt-wd-spawn",
            root_pid,
            starttime,
            30,
            &runner,
            Some(PathBuf::from("/fake/criu")),
            Some(PathBuf::from("/fake/tar")),
            &spawner,
        );
        assert_eq!(
            report.state,
            checkpoint_state::INTERNAL,
            "{}",
            report.detail
        );
        assert!(report.detail.contains("watchdog"), "{}", report.detail);
        assert!(report.resumed, "nothing was stopped");
        assert!(
            runner.calls.lock().unwrap().is_empty(),
            "CRIU must never run"
        );
        assert!(calls.lock().unwrap().iter().any(|c| c == "spawn"));
    }

    #[test]
    fn watchdog_disarm_failure_blocks_success_but_tree_ran() {
        let (fx, view, root_pid, starttime) = fixture("wd-disarm", false);
        let runner = Arc::new(FakeRunner {
            stop_pids: fx.children.clone(),
            tar_bytes: b"fake-tar-bytes".to_vec(),
            ..Default::default()
        });
        let (spawner, calls) =
            fake_spawner_with_runner(FakeWatchdogMode::DisarmErr, runner.clone());
        let report = capture(
            &fx.paths,
            &fx.engine_id,
            &view,
            &fx.run_etc,
            "ckpt-wd-disarm",
            root_pid,
            starttime,
            30,
            &*runner,
            Some(PathBuf::from("/fake/criu")),
            Some(PathBuf::from("/fake/tar")),
            &spawner,
        );
        assert_eq!(
            report.state,
            checkpoint_state::INTERNAL,
            "{}",
            report.detail
        );
        assert!(report.detail.contains("disarm"), "{}", report.detail);
        assert!(
            report.resumed,
            "tree was verified running: {}",
            report.detail
        );
        assert_ne!(state_of(root_pid), b'T');
        assert!(calls.lock().unwrap().iter().any(|c| c == "disarm"));
        assert!(
            calls.lock().unwrap().iter().any(|c| c == "resumed"),
            "verified-resumption must be recorded before DISARM"
        );
    }

    #[test]
    fn watchdog_launch_failure_fails_closed_before_criu_runs() {
        let (fx, view, root_pid, starttime) = fixture("wd-launch", false);
        let runner = Arc::new(FakeRunner {
            stop_pids: fx.children.clone(),
            tar_bytes: b"fake-tar-bytes".to_vec(),
            ..Default::default()
        });
        let (spawner, calls) =
            fake_spawner_with_runner(FakeWatchdogMode::LaunchErr, runner.clone());
        let report = capture(
            &fx.paths,
            &fx.engine_id,
            &view,
            &fx.run_etc,
            "ckpt-wd-launch",
            root_pid,
            starttime,
            30,
            &*runner,
            Some(PathBuf::from("/fake/criu")),
            Some(PathBuf::from("/fake/tar")),
            &spawner,
        );
        assert_ne!(report.state, checkpoint_state::OK, "{}", report.detail);
        assert!(report.detail.contains("supervision"), "{}", report.detail);
        assert!(report.resumed, "{}", report.detail);
        assert_ne!(state_of(root_pid), b'T');
        // The watchdog refused the launch, so CRIU never ran and
        // the tree was never stopped by it.
        assert!(
            runner.calls.lock().unwrap().is_empty(),
            "CRIU must never run when launch is refused: {:?}",
            runner.calls.lock().unwrap()
        );
        assert!(
            calls.lock().unwrap().iter().any(|c| c == "launch"),
            "launch was attempted"
        );
        assert!(
            calls.lock().unwrap().iter().any(|c| c == "resumed"),
            "verified resumption recorded with the watchdog"
        );
    }

    #[test]
    fn classify_fd_link_covers_all_stdio_shapes() {
        use kiri_proto::checkpoint_stdio as io;
        assert_eq!(classify_fd_link("pipe:[31277]"), (io::PIPE, 31277));
        assert_eq!(classify_fd_link("/dev/null"), (io::DEV_NULL, 0));
        assert_eq!(classify_fd_link("/dev/pts/3"), (io::TTY, 0));
        assert_eq!(classify_fd_link("/dev/console"), (io::TTY, 0));
        assert_eq!(classify_fd_link("socket:[99]"), (io::OTHER, 0));
        assert_eq!(classify_fd_link("/some/file"), (io::OTHER, 0));
        // Malformed / zero pipe identities are unknown, never fabricated.
        assert_eq!(classify_fd_link("pipe:[0]"), (io::UNKNOWN, 0));
        assert_eq!(classify_fd_link("pipe:[abc]"), (io::UNKNOWN, 0));
        assert_eq!(classify_fd_link("pipe:[]"), (io::UNKNOWN, 0));
        assert_eq!(classify_fd_link(""), (io::UNKNOWN, 0));
    }

    #[test]
    fn parse_status_security_is_field_independent_and_fail_closed() {
        let text = "Name:\tcounter\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t1000 27 \nCapEff:\t0000000000000000\nCapPrm:\t0000000000000000\nCapInh:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t2\n";
        let sec = parse_status_security(text);
        assert_eq!(sec.uid, Some(1000));
        assert_eq!(sec.gid, Some(1000));
        assert_eq!(sec.groups, Some(vec![1000, 27]));
        assert_eq!(sec.cap_bnd, Some(0x1ff_ffff_ffff));
        assert_eq!(sec.no_new_privs, Some(true));
        assert_eq!(sec.seccomp_mode, Some(kiri_proto::checkpoint_sec::SECCOMP_FILTER));
        assert_eq!(sec.seccomp_filters, Some(2));
        // Missing lines stay unknown, malformed lines stay unknown,
        // and neither poisons the fields that did parse.
        let partial = parse_status_security("Uid:\t0\t0\t0\t0\nCapEff:\tnot-hex\nNoNewPrivs:\tyes\nSeccomp:\t9\n");
        assert_eq!(partial.uid, Some(0));
        assert_eq!(partial.cap_eff, None);
        assert_eq!(partial.no_new_privs, None);
        assert_eq!(partial.seccomp_mode, None);
        assert_eq!(partial.gid, None);
        // Empty Groups line is unknown, not "no groups".
        assert_eq!(parse_status_security("Groups:\t\n").groups, None);
        assert_eq!(parse_status_security("Groups:\t1 x 2\n").groups, None);
    }

    #[test]
    fn net_dev_and_tcp_parsers() {
        let one = "Inter-|   Receive                                                |Trans\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets...\n    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(one), (Some(1), Some(true)));
        let bridged = format!("{one}  eth0: 1 1 0 0\n");
        assert_eq!(parse_net_dev(&bridged), (Some(2), Some(false)));
        assert_eq!(parse_net_dev(""), (None, None));
        let tcp_listen = "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000\n";
        assert_eq!(tcp_established_in(tcp_listen), Some(false));
        let tcp_est = "  sl  local_address rem_address   st\n   0: 0100007F:9C40 0100007F:1F90 01 00000000:00000000\n";
        assert_eq!(tcp_established_in(tcp_est), Some(true));
        assert_eq!(tcp_established_in("garbage\n"), None);
        // IPv6 header spelling (`remote_address`) must parse too —
        // regressions here silently demoted every tcp6 table to
        // unknown (M2.19 VM finding).
        let tcp6_listen = "  sl  local_address                         remote_address                        st\n   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A\n";
        assert_eq!(tcp_established_in(tcp6_listen), Some(false));
        let tcp6_est = "  sl  local_address                         remote_address                        st\n   0: 00000000000000000000000001000000:9C40 00000000000000000000000001000000:1F90 01\n";
        assert_eq!(tcp_established_in(tcp6_est), Some(true));
    }

    #[test]
    fn established_tcp_state_distinguishes_every_family_state() {
        use std::io;
        let header = "  sl  local_address rem_address   st\n";
        let listening = format!("{header}   0: 00000000:0016 00000000:0000 0A\n");
        let established = format!("{header}   0: 0100007F:9C40 0100007F:1F90 01\n");
        // Injected reader over the three short names. Each source is
        // (error-kind, payload); "@NF" payload encodes an error of
        // that kind, anything else is Ok content. A fresh error is
        // built per call (io::Error is not Clone).
        type Src = (io::ErrorKind, String);
        let materialize = |src: &Src| -> Result<String, io::Error> {
            if src.1 == "@NF" {
                Err(io::Error::from(src.0))
            } else {
                Ok(src.1.clone())
            }
        };
        let run = |tcp: Src, tcp6: Src, inet6: Src| {
            established_tcp_state(&move |name: &str| match name {
                "tcp" => materialize(&tcp),
                "tcp6" => materialize(&tcp6),
                "if_inet6" => materialize(&inet6),
                _ => Err(io::Error::from(io::ErrorKind::NotFound)),
            })
        };
        let ok = |s: &str| (io::ErrorKind::NotFound, s.to_string());
        let nf_src = || (io::ErrorKind::NotFound, "@NF".to_string());
        let denied_src = || (io::ErrorKind::PermissionDenied, "@NF".to_string());
        let absent = kiri_proto::checkpoint_tcp::ABSENT_PROVEN;
        let present = kiri_proto::checkpoint_tcp::PRESENT;
        let unknown = kiri_proto::checkpoint_tcp::UNKNOWN;
        // Both tables parsed, none established -> proven absent.
        assert_eq!(run(ok(&listening), ok(&listening), ok("")), absent);
        // Header-only tables are parsed-empty, still proven absent.
        assert_eq!(run(ok(header), ok(header), ok("")), absent);
        // Established in either family proves present.
        assert_eq!(run(ok(&established), ok(&listening), ok("")), present);
        assert_eq!(run(ok(&listening), ok(&established), ok("")), present);
        // Present dominates even when the other family is unreadable.
        assert_eq!(run(ok(&established), denied_src(), ok("")), present);
        // IPv6 genuinely unavailable: tcp6 ENOENT + if_inet6 ENOENT.
        assert_eq!(run(ok(&listening), nf_src(), nf_src()), absent);
        // tcp6 ENOENT while if_inet6 exists: not proof — unknown.
        assert_eq!(run(ok(&listening), nf_src(), ok("")), unknown);
        // tcp6 ENOENT + if_inet6 permission error: unknown.
        assert_eq!(run(ok(&listening), nf_src(), denied_src()), unknown);
        // Permission/I/O errors and malformed tables stay unknown.
        assert_eq!(run(denied_src(), ok(&listening), ok("")), unknown);
        assert_eq!(run(ok(&listening), denied_src(), ok("")), unknown);
        assert_eq!(run(ok("garbage\n"), ok(&listening), ok("")), unknown);
        assert_eq!(run(ok(&listening), ok("garbage\n"), ok("")), unknown);
        // Missing IPv4 table is never unavailable-proof.
        assert_eq!(run(nf_src(), ok(&listening), ok("")), unknown);
        assert_eq!(run(nf_src(), nf_src(), nf_src()), unknown);
    }

    #[test]
    fn lsm_attribution_by_active_list() {
        use std::collections::HashSet;
        use std::io;
        let set = |names: &[&str]| -> Option<HashSet<String>> {
            parse_active_lsms(&names.join(","))
        };
        // Files are (name, Ok-content) or (name, Err-kind-tagged ""):
        // "@DENIED" content encodes a fresh permission error per call.
        let reader = |files: Vec<(&'static str, &'static str)>| {
            move |name: &str| -> Result<String, io::Error> {
                match files.iter().find(|(n, _)| *n == name) {
                    Some((_, content)) if *content != "@DENIED" => Ok((*content).to_string()),
                    Some(_) => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
                    None => Err(io::Error::from(io::ErrorKind::NotFound)),
                }
            }
        };
        // AppArmor-only host: label read for AppArmor, SELinux proven
        // not enabled (Some("") at the schema mapping).
        let (aa, se) = attribute_lsm_labels(
            &set(&["landlock", "apparmor"]),
            &reader(vec![("current", "kiri-default (enforce)\0")]),
        );
        assert_eq!(aa, LsmLabel::Label("kiri-default (enforce)".into()));
        assert_eq!(se, LsmLabel::NotEnabled);
        assert_eq!(lsm_label_option(&se), Some(String::new()));
        // SELinux-only host with an empty (unconfined) label.
        let (aa, se) = attribute_lsm_labels(
            &set(&["selinux"]),
            &reader(vec![("current", "")]),
        );
        assert_eq!(aa, LsmLabel::NotEnabled);
        assert_eq!(se, LsmLabel::Label(String::new()));
        // No LSMs active (proven empty list): both not enabled.
        let (aa, se) = attribute_lsm_labels(&parse_active_lsms("  \n"), &reader(vec![]));
        assert_eq!((aa, se), (LsmLabel::NotEnabled, LsmLabel::NotEnabled));
        // Active list unreadable/malformed: both unknown, never guessed.
        let (aa, se) = attribute_lsm_labels(
            &None,
            &reader(vec![("current", "kiri-default (enforce)")]),
        );
        assert_eq!((aa, se), (LsmLabel::Unknown, LsmLabel::Unknown));
        assert_eq!(parse_active_lsms("apparmor,,selinux"), None);
        assert_eq!(parse_active_lsms("appar mor"), None);
        assert_eq!(parse_active_lsms("APPARMOR"), None);
        // Both active, shared file holds a SELinux context: SELinux
        // attributed, AppArmor unknown (one file cannot prove both).
        let ctx = "system_u:system_r:container_t:s0:c1,c2";
        let (aa, se) = attribute_lsm_labels(
            &set(&["apparmor", "selinux"]),
            &reader(vec![("current", ctx)]),
        );
        assert_eq!(se, LsmLabel::Label(ctx.into()));
        assert_eq!(aa, LsmLabel::Unknown);
        // Both active, per-LSM file exists for AppArmor: it wins.
        let (aa, se) = attribute_lsm_labels(
            &set(&["apparmor", "selinux"]),
            &reader(vec![
                ("current", ctx),
                ("apparmor/current", "prof (enforce)"),
            ]),
        );
        assert_eq!(aa, LsmLabel::Label("prof (enforce)".into()));
        assert_eq!(se, LsmLabel::Label(ctx.into()));
        // Active AppArmor but label unreadable (permission): unknown
        // for AppArmor only; SELinux still proven not enabled.
        let (aa, se) = attribute_lsm_labels(
            &set(&["apparmor"]),
            &reader(vec![("current", "@DENIED")]),
        );
        assert_eq!(aa, LsmLabel::Unknown);
        assert_eq!(se, LsmLabel::NotEnabled);
        // Malformed label (interior NUL) stays unknown.
        let (aa, _) = attribute_lsm_labels(
            &set(&["apparmor"]),
            &reader(vec![("current", "a\0b")]),
        );
        assert_eq!(aa, LsmLabel::Unknown);
    }

    #[test]
    fn lock_absence_proof_is_complete_inventory_or_unknown() {
        use std::collections::HashSet;
        let present = kiri_proto::checkpoint_lock::PRESENT;
        let absent = kiri_proto::checkpoint_lock::ABSENT_PROVEN;
        let unknown = kiri_proto::checkpoint_lock::UNKNOWN;
        let locks = "1: POSIX ADVISORY READ 5433 08:01:7864448 128 128\n\
                     2: FLOCK ADVISORY WRITE 2001 08:01:7864554 0 EOF\n\
                     3: OFDLCK ADVISORY WRITE -1 00:2f:32388 0 EOF\n";
        let keys = parse_proc_locks(locks).expect("valid table");
        assert!(keys.contains(&(8, 1, 7_864_448)));
        assert!(keys.contains(&(8, 1, 7_864_554)));
        assert!(keys.contains(&(0x00, 0x2f, 32_388)));
        assert_eq!(parse_proc_locks(""), Some(HashSet::default()));
        assert_eq!(parse_proc_locks("garbage line\n"), None);
        assert_eq!(parse_proc_locks("1: POSIX ADVISORY READ 1 zz:01:9 0 EOF\n"), None);
        assert_eq!(parse_proc_locks("1: POSIX ADVISORY READ 1 08:01 0 EOF\n"), None);

        let inventory = |set: HashSet<LockKey>| move |_: &[i32]| Ok(set.clone());
        let none = inventory(HashSet::new());
        // Empty lock table + complete (empty) inventory: proven.
        assert_eq!(
            lock_absence_proof(&[10, 11], &none, Ok(String::new())),
            absent
        );
        // A lock on an inventoried inode (any class/holder): present.
        let one = inventory(HashSet::from([(8, 1, 7_864_448)]));
        assert_eq!(lock_absence_proof(&[10], &one, Ok(locks.into())), present);
        // Locks only on other inodes: proven absent for this tree.
        let other = inventory(HashSet::from([(8, 1, 42)]));
        assert_eq!(lock_absence_proof(&[10], &other, Ok(locks.into())), absent);
        // Incomplete inventory / unreadable or malformed table /
        // empty pid set: unknown, never absent.
        let failing = |_: &[i32]| Err(());
        assert_eq!(lock_absence_proof(&[10], &failing, Ok(locks.into())), unknown);
        assert_eq!(
            lock_absence_proof(
                &[10],
                &other,
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            ),
            unknown
        );
        assert_eq!(
            lock_absence_proof(&[10], &other, Ok("garbage\n".into())),
            unknown
        );
        assert_eq!(lock_absence_proof(&[], &other, Ok(locks.into())), unknown);
    }
}
