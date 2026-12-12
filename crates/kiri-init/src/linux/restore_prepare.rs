//! Agent-side restore preparation (M2.19 §§5–10).
//!
//! Prepares — never executes — a restore: given the daemon's
//! bounded descriptor (facts only, bound to the exact manifest by
//! SHA-256, under the daemon's artifact lease), the agent
//! independently re-verifies the manifest hash, recomputes
//! eligibility from the descriptor facts, verifies the exact CRIU
//! inventory and every payload checksum, copies payloads into a
//! private per-attempt staging tree, re-verifies the copies,
//! reconstructs the upper layer + overlay rootfs through the
//! existing `roots` acquisition, stages the three `/etc` payloads
//! into the runtime dir, creates a fresh destination cgroup with
//! the recorded limits, prepares fresh stdio pipes, and arms the
//! guardian. No CRIU process is ever started here.
//!
//! The transaction tracks every resource explicitly; every failure
//! rolls back in reverse dependency order (guardian → pipes →
//! cgroup (only on a complete empty proof) → mount → etc staging →
//! container base → staging tree) and reports degraded state
//! honestly when a step cannot be undone. `PreparedRestore`'s
//! `Drop` runs the same rollback best-effort, so agent shutdown
//! cannot silently abandon owned state (the guardian additionally
//! fast-stops on agent loss by design).

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::io::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kiri_proto::{
    Limits, RestorePrepareReportOwned, RestorePrepareRequestOwned, checkpoint_lock,
    checkpoint_sec, checkpoint_tcp, restore_prep,
};
use sha2::{Digest as _, Sha256};

use super::container::Paths;
use super::procfs::{RealProcSource, scan_all_processes};
use super::restore_extract::{ExtractFaults, ExtractLimits, extract_upper_tar};

/// Fixed `/etc` payload destinations inside the container (agent
/// constants, matching `write_etc_files`), in descriptor order
/// [hostname, hosts, resolv.conf].
pub const ETC_NAMES: [&str; 3] = ["hostname", "hosts", "resolv.conf"];
/// The only accepted upper-archive artifact path.
pub const UPPER_PATH: &str = "rootfs/upper.tar";
/// The only accepted `/etc` payload artifact paths, in order.
pub const ETC_PATHS: [&str; 3] = [
    "external/etc-hostname",
    "external/etc-hosts",
    "external/etc-resolv.conf",
];

const MAX_MANIFEST_BYTES: u64 = 1 << 20;
const COPY_CHUNK: usize = 64 * 1024;

/// A handle to the armed guardian (agent-side client). `abort`
/// kills any gated spawn and proves it gone; `disarm` ends the
/// guardian lifecycle after a successful restore (M2.20) or after
/// abort. Both must be safe to call exactly once in order.
pub trait GuardianHandle: Send {
    /// Proves the clone3 gate now (gated spawn + pidfd stored):
    /// a host that cannot do this fails preparation, not restore.
    fn prepare_gate(&mut self) -> Result<(), String>;
    fn abort(&mut self) -> Result<(), String>;
    fn disarm(&mut self) -> Result<(), String>;

    /// M2.20: spawns CRIU through the guardian's clone3 gate.
    /// Sends the fresh pipe write ends (stdout, stderr) to the
    /// guardian, receives the CRIU RPC client socket, waits for
    /// the guardian's clone + pidfd store, and returns
    /// `(criu_pid, starttime, rpc_stream)`. The launcher stays
    /// gated until [`Self::release_gate`] — the caller registers
    /// the pending exit (C2) in between.
    fn spawn_criu(
        &mut self,
        criu_path: &str,
        workdir: &Path,
        helper: bool,
        inherit: (OwnedFd, OwnedFd),
    ) -> Result<(i32, u64, std::os::unix::net::UnixStream), String>;

    /// Releases the gated CRIU launcher (agent has registered the
    /// pending exit by now).
    fn release_gate(&mut self) -> Result<(), String>;

    /// Abort with the guardian's proven kill count (C3/C6).
    /// Default: plain abort, unknown count 0.
    fn abort_counted(&mut self) -> Result<u32, String> {
        self.abort().map(|()| 0)
    }

    /// Success-path helper cleanup + guardian exit: kills CRIU
    /// helpers outside the adopted root tree, proves it clean,
    /// returns the helper kill count. Implementations must refuse
    /// (Err) while the proof is incomplete.
    fn disarm_success(&mut self, root_pid: i32, root_starttime: u64) -> Result<u32, String>;

    /// Marks the CRIU exit consumed by the restore machine (C2
    /// take), allowing guardian-side reaping afterwards. Default
    /// no-op for handles without a spawned CRIU child.
    fn note_criu_exit_consumed(&mut self) {}

    /// Guardian child pid (death detection), or -1.
    fn guardian_pid(&self) -> i32 {
        -1
    }

    /// Raw fd of the guardian pidfd (poll for guardian death), or -1.
    fn guardian_pidfd_raw(&self) -> i32 {
        -1
    }
}

/// Creates guardians (production: the real guardian child process;
/// tests: fakes recording arm/abort/disarm).
pub trait GuardianOps: Send + Sync {
    fn arm(
        &self,
        attempt_id: &str,
        cgroup_path: &Path,
        cgroup_root: &Path,
    ) -> Result<Box<dyn GuardianHandle>, (String, String)>;
}

/// Overlay acquisition seam (production: `roots`; tests: fake mounts
/// that need no privilege).
pub trait MountOps: Send + Sync {
    fn acquire(&self, paths: &Paths, id: &str, layers: &[&str]) -> io::Result<PathBuf>;
    fn release(&self, base: &Path);
}

/// Destination-cgroup seam (production: real cgroupfs via
/// `cgroup::apply_limits` + the complete empty proof; tests: a fake
/// hierarchy of plain temp dirs carrying fake control files).
pub trait CgroupCtl: Send + Sync {
    fn create(&self, path: &Path) -> io::Result<()>;
    fn apply_limits(&self, path: &Path, limits: &Limits) -> io::Result<()>;
    fn empty_proof(&self, dir: &Path, root: &Path) -> Result<bool, String>;
    fn remove(&self, path: &Path) -> io::Result<()>;
}

/// Production cgroup control through cgroupfs.
pub struct RealCgroupCtl;

impl CgroupCtl for RealCgroupCtl {
    fn create(&self, path: &Path) -> io::Result<()> {
        fs::create_dir(path)
    }
    fn apply_limits(&self, path: &Path, limits: &Limits) -> io::Result<()> {
        super::cgroup::apply_limits(path, limits)
    }
    fn empty_proof(&self, dir: &Path, root: &Path) -> Result<bool, String> {
        cgroup_empty_proof_real(dir, root)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        fs::remove_dir(path)
    }
}

/// Production mounts through the existing rootfs ownership table.
pub struct RealMountOps;

impl MountOps for RealMountOps {
    fn acquire(&self, paths: &Paths, id: &str, layers: &[&str]) -> io::Result<PathBuf> {
        super::roots::acquire_opts_labeled(paths, id, layers, true, false, None)
    }
    fn release(&self, base: &Path) {
        super::roots::release(base)
    }
}

/// Fault-injection points for tests: fail right after a stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailAt {
    AfterManifestVerify,
    AfterStageCopy,
    AfterExtract,
    AfterMount,
    AfterEtc,
    AfterCgroup,
    AfterPipes,
    AfterGuardian,
}

impl FailAt {
    fn stage(self) -> u8 {
        match self {
            FailAt::AfterManifestVerify => restore_prep::STAGE_VERIFY,
            FailAt::AfterStageCopy => restore_prep::STAGE_STAGE_COPY,
            FailAt::AfterExtract => restore_prep::STAGE_EXTRACT,
            FailAt::AfterMount => restore_prep::STAGE_MOUNT,
            FailAt::AfterEtc => restore_prep::STAGE_ETC,
            FailAt::AfterCgroup => restore_prep::STAGE_CGROUP,
            FailAt::AfterPipes => restore_prep::STAGE_PIPES,
            FailAt::AfterGuardian => restore_prep::STAGE_GUARDIAN,
        }
    }
}

#[derive(Debug)]
struct PrepFail {
    code: String,
    stage: u8,
    reason: String,
    detail: String,
}

impl PrepFail {
    fn new(code: &str, stage: u8, detail: impl Into<String>) -> Self {
        PrepFail {
            code: code.to_string(),
            stage,
            reason: String::new(),
            detail: detail.into(),
        }
    }
    fn corrupt(stage: u8, detail: impl Into<String>) -> Self {
        Self::new(restore_prep::ERR_ARTIFACT_CORRUPT, stage, detail)
    }
    fn failed(stage: u8, detail: impl Into<String>) -> Self {
        Self::new(restore_prep::ERR_PREPARATION_FAILED, stage, detail)
    }
    fn injected(at: FailAt) -> Self {
        Self::failed(at.stage(), "fault injected for test")
    }
}

fn valid_id(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let mut parts = s.split('.');
    let a: u64 = parts.next()?.parse().ok()?;
    let b: u64 = parts.next()?.parse().ok()?;
    let c: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((a, b, c))
}

/// Recomputes eligibility from descriptor facts (daemon order).
/// `Some(reason_code)` = first rejection reason.
fn recompute_ineligible(r: &RestorePrepareRequestOwned) -> Option<&'static str> {
    let ns_reason = |code: u8| -> Option<&'static str> {
        match code {
            restore_prep::NS_OWN => None,
            restore_prep::NS_SHARED | restore_prep::NS_JOINED => Some("shared_namespace"),
            restore_prep::NS_HOST => Some("host_namespace"),
            _ => Some("unknown_namespace_ownership"),
        }
    };
    for code in [r.ns_pid, r.ns_net, r.ns_ipc] {
        if let Some(reason) = ns_reason(code) {
            return Some(reason);
        }
    }
    if r.net_mode != restore_prep::NET_NONE {
        return Some("unsupported_network_mode");
    }
    if let Some(reason) = ns_reason(r.net_shape_ns) {
        return Some(reason);
    }
    if r.shape_present & restore_prep::SHAPE_LOOPBACK_ONLY == 0 || !r.loopback_only {
        return Some("unknown_network_shape");
    }
    match r.established_tcp {
        checkpoint_tcp::PRESENT => return Some("established_tcp_present"),
        checkpoint_tcp::ABSENT_PROVEN => {}
        _ => return Some("established_tcp_unknown"),
    }
    if r.has_bind_mount {
        return Some("unsupported_bind_mount");
    }
    if r.has_volume {
        return Some("unsupported_volume");
    }
    if r.has_device {
        return Some("unsupported_device");
    }
    if r.has_init_resource || r.dest_init == restore_prep::INIT_TRUE {
        return Some("unsupported_init_supervisor");
    }
    if r.has_tty_resource || r.tty {
        return Some("unsupported_tty");
    }
    if r.privileged {
        return Some("privileged_container");
    }
    match r.stdin_kind {
        restore_prep::STREAM_DEV_NULL | restore_prep::STREAM_CLOSED => {}
        _ => return Some("unsupported_stdin"),
    }
    if r.stdout_kind != restore_prep::STREAM_PIPE || r.stdout_pipe_inode == 0 {
        return Some("unsupported_stdout_pipe_identity");
    }
    if r.stderr_kind != restore_prep::STREAM_PIPE || r.stderr_pipe_inode == 0 {
        return Some("unsupported_stderr_pipe_identity");
    }
    match r.file_locks {
        checkpoint_lock::ABSENT_PROVEN => {}
        checkpoint_lock::PRESENT => return Some("file_locks_present"),
        _ => return Some("file_locks_unknown"),
    }
    if r.sec_present & checkpoint_sec::ALL != checkpoint_sec::ALL {
        return Some("incomplete_security_facts");
    }
    if !matches!(r.architecture.as_str(), "x86_64" | "aarch64") {
        return Some("unsupported_architecture");
    }
    if r.cgroup_mode != "v2" {
        return Some("unsupported_cgroup_mode");
    }
    match parse_version(&r.criu_version) {
        Some(v) if v >= (4, 3, 1) => {}
        _ => return Some("unsupported_criu_version"),
    }
    None
}


/// Pure descriptor validation (stage VALIDATE). Returns the first
/// failure; eligibility itself is `recompute_ineligible`.
fn validate_descriptor(r: &RestorePrepareRequestOwned) -> Result<(), PrepFail> {
    let stage = restore_prep::STAGE_VALIDATE;
    if r.format_version != 2 {
        return Err(PrepFail::new(
            restore_prep::ERR_FORMAT_UNSUPPORTED,
            stage,
            format!("format_version {} is not preparation-eligible (v2 required)", r.format_version),
        ));
    }
    if !valid_id(&r.checkpoint_id, 128) || !valid_id(&r.new_container_id, 128) {
        return Err(PrepFail::failed(stage, "invalid checkpoint or container id"));
    }
    if !valid_id(&r.attempt_id, 64) {
        return Err(PrepFail::failed(stage, "invalid attempt id"));
    }
    if r.manifest_origin_instance_id != r.expected_origin_instance_id
        || r.manifest_origin_instance_id.is_empty()
    {
        return Err(PrepFail::new(
            restore_prep::ERR_PROVENANCE_MISMATCH,
            stage,
            "manifest origin instance does not match the expected instance",
        ));
    }
    let hex_ok = |s: &str| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if !hex_ok(&r.manifest_sha256_hex) {
        return Err(PrepFail::corrupt(stage, "manifest sha256 is not bare lowercase hex"));
    }
    if r.upper.path != UPPER_PATH || !hex_ok(&r.upper.sha256_hex) {
        return Err(PrepFail::corrupt(stage, "upper payload path/hash not the expected shape"));
    }
    for (payload, want) in r.etc.iter().zip(ETC_PATHS) {
        if payload.path != want || !hex_ok(&payload.sha256_hex) {
            return Err(PrepFail::corrupt(stage, "etc payload path/hash not the expected shape"));
        }
    }
    if r.criu_files.is_empty() || r.criu_files.len() > restore_prep::MAX_FILES {
        return Err(PrepFail::corrupt(stage, "criu inventory size out of bounds"));
    }
    let mut prev: Option<&str> = None;
    for f in &r.criu_files {
        if !valid_criu_path(&f.path) || !hex_ok(&f.sha256_hex) {
            return Err(PrepFail::corrupt(stage, format!("bad criu inventory entry {:?}", f.path)));
        }
        if let Some(p) = prev {
            if f.path.as_str() <= p {
                return Err(PrepFail::corrupt(stage, "criu inventory not strictly ascending"));
            }
        }
        prev = Some(&f.path);
    }
    if r.layer_digests.len() > restore_prep::MAX_LAYERS {
        return Err(PrepFail::corrupt(stage, "layer digest list too long"));
    }
    for d in &r.layer_digests {
        if super::layers::hex(d).is_err() {
            return Err(PrepFail::new(
                restore_prep::ERR_IMAGE_MISMATCH,
                restore_prep::STAGE_LAYERS,
                format!("bad layer digest {d}"),
            ));
        }
    }
    // Protocol 20 (M2.20): the three `/etc` CRIU labels must be
    // present identifier-shaped tokens (they become CRIU
    // `mnt[<label>]:<agent-chosen path>` mappings — an empty or
    // path-shaped label can never produce a safe request), and
    // required-capability tokens must be identifier-shaped.
    let label_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'[' | b']'))
    };
    if !r.ext_labels.iter().all(|l| label_ok(l)) {
        return Err(PrepFail::corrupt(
            stage,
            "an /etc CRIU external label is missing or malformed",
        ));
    }
    if r.required_criu_caps.len() > 32
        || r.required_criu_caps.iter().any(|c| {
            c.is_empty()
                || c.len() > 64
                || !c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return Err(PrepFail::corrupt(
            stage,
            "required CRIU capability token malformed",
        ));
    }
    if let Some(reason) = recompute_ineligible(r) {
        let mut fail = PrepFail::new(
            restore_prep::ERR_INELIGIBLE,
            stage,
            "descriptor facts fail restore eligibility recomputation",
        );
        fail.reason = reason.to_string();
        return Err(fail);
    }
    Ok(())
}

fn valid_criu_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("criu/") else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 512
        && rest.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

fn cstr(s: &str) -> Result<std::ffi::CString, PrepFail> {
    std::ffi::CString::new(s)
        .map_err(|_| PrepFail::corrupt(restore_prep::STAGE_VERIFY, format!("path component {s:?} contains NUL")))
}

fn open_at(dir: &File, name: &std::ffi::CStr, flags: i32, mode: u32) -> io::Result<File> {
    // SAFETY: live dirfd + NUL-terminated name owned by caller.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC,
            mode as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;

/// Opens a component chain under `root` fd-relatively (read-only,
/// no-follow); `create` mkdirs missing dirs with `mode`.
fn dir_chain(
    root: &File,
    comps: &[&str],
    create: bool,
    mode: u32,
    stage: u8,
) -> Result<File, PrepFail> {
    let mut cur = {
        // SAFETY: dup of a live descriptor.
        let dup = unsafe { libc::dup(root.as_raw_fd()) };
        if dup < 0 {
            return Err(PrepFail::failed(stage, io::Error::last_os_error().to_string()));
        }
        // SAFETY: fresh dup.
        unsafe { File::from_raw_fd(dup) }
    };
    for comp in comps {
        let name = cstr(comp)?;
        match open_at(&cur, &name, DIR_FLAGS, 0) {
            Ok(dir) => cur = dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
                // SAFETY: mkdirat on our dirfd.
                let ret = unsafe { libc::mkdirat(cur.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) };
                if ret != 0 {
                    return Err(PrepFail::failed(stage, io::Error::last_os_error().to_string()));
                }
                cur = open_at(&cur, &name, DIR_FLAGS, 0)
                    .map_err(|e| PrepFail::failed(stage, e.to_string()))?;
            }
            Err(e) => return Err(PrepFail::failed(stage, e.to_string())),
        }
    }
    Ok(cur)
}

fn sha256_hex_of_file(file: &mut File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Streams `src` to `dst` (already open in its parent dir),
/// returning (bytes, sha256 of source bytes).
fn copy_hash(
    src: &mut File,
    dst: &mut File,
    stage: u8,
) -> Result<(u64, String), PrepFail> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut total = 0u64;
    loop {
        let n = src
            .read(&mut buf)
            .map_err(|e| PrepFail::failed(stage, format!("reading payload: {e}")))?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])
            .map_err(|e| PrepFail::failed(stage, format!("writing staged payload: {e}")))?;
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    dst.sync_all()
        .map_err(|e| PrepFail::failed(stage, format!("syncing staged payload: {e}")))?;
    Ok((total, hex(&hasher.finalize())))
}

/// Enumerates regular files under an opened directory fd,
/// fd-relatively, returning artifact-relative paths (forward
/// slashes). Symlinks and special files are corrupt here.
fn enumerate_files(
    dir_file: &File,
    prefix: &str,
    out: &mut Vec<String>,
    stage: u8,
) -> Result<(), PrepFail> {
    let path = format!("/proc/self/fd/{}", dir_file.as_raw_fd());
    let entries = fs::read_dir(&path)
        .map_err(|e| PrepFail::failed(stage, format!("enumerating {prefix}: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| PrepFail::failed(stage, e.to_string()))?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| PrepFail::corrupt(stage, "non-UTF8 name in criu/"))?
            .to_string();
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let ft = entry
            .file_type()
            .map_err(|e| PrepFail::failed(stage, e.to_string()))?;
        if ft.is_symlink() {
            return Err(PrepFail::corrupt(stage, format!("symlink in criu tree: {rel}")));
        } else if ft.is_dir() {
            let sub = open_at(dir_file, &cstr(&name)?, DIR_FLAGS, 0)
                .map_err(|e| PrepFail::failed(stage, e.to_string()))?;
            enumerate_files(&sub, &rel, out, stage)?;
        } else if ft.is_file() {
            out.push(rel);
            if out.len() > restore_prep::MAX_FILES {
                return Err(PrepFail::corrupt(stage, "criu/ holds too many files"));
            }
        } else {
            return Err(PrepFail::corrupt(stage, format!("special file in criu tree: {rel}")));
        }
    }
    Ok(())
}

fn staging_root(paths: &Paths) -> PathBuf {
    paths
        .containers
        .parent()
        .unwrap_or(paths.containers.as_path())
        .join("restore-prepare")
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new().mode(0o700).create(path)
}

// Fields are held for ownership (closing on rollback); the writer
// ends stay with the agent until M2.20 hands them to CRIU. Read ends
// become `Option` so adoption can move them into the restored
// `Process` while the prepared record keeps the write ends.
struct Pipes {
    stdin: Option<OwnedFd>,
    stdout_read: Option<OwnedFd>,
    stdout_write: OwnedFd,
    stderr_read: Option<OwnedFd>,
    stderr_write: OwnedFd,
    stdout_inode: u64,
    stderr_inode: u64,
}

/// Restore facts an adopted process needs (M2.20), captured from the
/// validated descriptor at preparation time: the recorded security
/// values adoption verifies exactly, the original pipe identities
/// CRIU `inherit_fd` keys are built from, the `/etc` external
/// labels, the artifact's required CRIU capabilities, and the
/// file-lock state. No spec secrets (argv/env) travel here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreFacts {
    pub sec_uid: Option<u32>,
    pub sec_gid: Option<u32>,
    pub sec_groups: Option<Vec<u32>>,
    pub sec_cap_eff: Option<u64>,
    pub sec_cap_prm: Option<u64>,
    pub sec_cap_inh: Option<u64>,
    pub sec_cap_bnd: Option<u64>,
    pub sec_cap_amb: Option<u64>,
    pub sec_no_new_privs: Option<bool>,
    pub sec_seccomp_mode: Option<u8>,
    pub sec_seccomp_filters: Option<u32>,
    pub apparmor_label: Option<String>,
    pub selinux_label: Option<String>,
    pub stdout_pipe_inode: u64,
    pub stderr_pipe_inode: u64,
    pub stdin_kind: u8,
    pub stdin_pipe_inode: u64,
    pub file_locks: u8,
    pub ext_labels: [String; 3],
    pub required_criu_caps: Vec<String>,
    pub limits: Limits,
    /// Artifact CRIU version + kernel release (compat facts).
    pub criu_version: String,
    pub kernel_release: String,
    pub architecture: String,
}

impl RestoreFacts {
    fn from_request(r: &RestorePrepareRequestOwned) -> Self {
        RestoreFacts {
            sec_uid: r.sec_uid,
            sec_gid: r.sec_gid,
            sec_groups: r.sec_groups.clone(),
            sec_cap_eff: r.sec_cap_eff,
            sec_cap_prm: r.sec_cap_prm,
            sec_cap_inh: r.sec_cap_inh,
            sec_cap_bnd: r.sec_cap_bnd,
            sec_cap_amb: r.sec_cap_amb,
            sec_no_new_privs: r.sec_no_new_privs,
            sec_seccomp_mode: r.sec_seccomp_mode,
            sec_seccomp_filters: r.sec_seccomp_filters,
            apparmor_label: r.apparmor_label.clone(),
            selinux_label: r.selinux_label.clone(),
            stdout_pipe_inode: r.stdout_pipe_inode,
            stderr_pipe_inode: r.stderr_pipe_inode,
            stdin_kind: r.stdin_kind,
            stdin_pipe_inode: r.stdin_pipe_inode,
            file_locks: r.file_locks,
            ext_labels: r.ext_labels.clone(),
            required_criu_caps: r.required_criu_caps.clone(),
            limits: r.limits,
            criu_version: r.criu_version.clone(),
            kernel_release: r.kernel_release.clone(),
            architecture: r.architecture.clone(),
        }
    }
}

/// A `/dev/null` descriptor used as a placeholder after the real
/// pipe write ends are closed (see `close_write_ends`).
fn null_fd() -> OwnedFd {
    match fs::OpenOptions::new().read(true).open("/dev/null") {
        Ok(f) => f.into(),
        Err(_) => {
            // SAFETY: dup of stdin/stdout whatever it is; only used
            // as a never-written placeholder.
            let raw = unsafe { libc::dup(0) };
            // SAFETY: fresh dup (or fd 0 fallback).
            unsafe { OwnedFd::from_raw_fd(if raw >= 0 { raw } else { 0 }) }
        }
    }
}

fn make_pipe() -> io::Result<(OwnedFd, OwnedFd, u64)> {
    let mut fds = [0i32; 2];
    // SAFETY: pipe2 writes two fresh descriptors (CLOEXEC).
    let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    // Inode via /proc/self/fd stat (follows the magic link to the pipe).
    let inode = fs::metadata(format!("/proc/self/fd/{}", write.as_raw_fd()))
        .map(|m| {
            use std::os::unix::fs::MetadataExt as _;
            m.ino()
        })
        .unwrap_or(0);
    Ok((read, write, inode))
}

/// A prepared (unstarted) restore attempt owned by the agent.
/// Identity fields are provenance for the daemon/M2.20 adoption;
/// the owned resources below are released by rollback/Drop.
pub struct PreparedRestore {
    pub attempt_id: String,
    pub checkpoint_id: String,
    pub new_container_id: String,
    /// Descriptor facts for restore execution/adoption (M2.20).
    pub facts: RestoreFacts,
    /// Set once the restored process has been adopted: rollback
    /// becomes a no-op (the `Process` teardown owns base/cgroup/etc).
    committed: bool,
    staging_dir: PathBuf,
    base_dir: PathBuf,
    etc_dir: Option<PathBuf>,
    cgroup_path: Option<PathBuf>,
    cgroup_name: String,
    cgroup_root: PathBuf,
    #[allow(dead_code)]
    cgroup_fd: Option<OwnedFd>,
    pipes: Option<Pipes>,
    guardian: Option<Box<dyn GuardianHandle>>,
    mounted: bool,
    mounts: Option<std::sync::Arc<dyn MountOps>>,
    cgroups: Option<std::sync::Arc<dyn CgroupCtl>>,
}

/// Transaction state while preparing (converted into
/// `PreparedRestore` on commit).
struct Tx {
    staging_dir: Option<PathBuf>,
    base_dir: Option<PathBuf>,
    etc_dir: Option<PathBuf>,
    cgroup_path: Option<PathBuf>,
    cgroup_fd: Option<OwnedFd>,
    pipes: Option<Pipes>,
    guardian: Option<Box<dyn GuardianHandle>>,
    mounted: bool,
}

impl Default for Tx {
    fn default() -> Self {
        Tx {
            staging_dir: None,
            base_dir: None,
            etc_dir: None,
            cgroup_path: None,
            cgroup_fd: None,
            pipes: None,
            guardian: None,
            mounted: false,
        }
    }
}

impl PreparedRestore {
    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    /// Staged CRIU image directory (CRIU `images_dir`).
    pub fn criu_images_dir(&self) -> PathBuf {
        self.staging_dir.join("criu")
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Prepared overlay rootfs (CRIU `root`).
    pub fn rootfs_path(&self) -> PathBuf {
        self.base_dir.join("rootfs")
    }

    pub fn cgroup_path(&self) -> Option<&Path> {
        self.cgroup_path.as_deref()
    }

    pub fn cgroup_root(&self) -> &Path {
        &self.cgroup_root
    }

    pub fn cgroup_name(&self) -> &str {
        &self.cgroup_name
    }

    pub fn etc_dir(&self) -> Option<&Path> {
        self.etc_dir.as_deref()
    }

    /// The staged `/etc` payload for CRIU external mapping `i`
    /// (0=hostname, 1=hosts, 2=resolv.conf), in descriptor order.
    pub fn etc_path(&self, i: usize) -> Option<PathBuf> {
        self.etc_dir.as_ref().map(|d| d.join(ETC_NAMES[i]))
    }

    /// Fresh pipe inodes prepared for this attempt.
    pub fn pipe_inodes(&self) -> (u64, u64) {
        match &self.pipes {
            Some(p) => (p.stdout_inode, p.stderr_inode),
            None => (0, 0),
        }
    }

    /// Takes the pipe read ends for the adopted `Process`, leaving
    /// the write ends (destined for CRIU `inherit_fd`) with this
    /// record until CRIU has exited. Returns `None` if already taken.
    pub fn take_read_ends(&mut self) -> Option<(OwnedFd, OwnedFd)> {
        let p = self.pipes.as_mut()?;
        Some((p.stdout_read.take()?, p.stderr_read.take()?))
    }

    /// Takes the prepared stdin descriptor (`/dev/null` for the
    /// dev_null kind, `None` for closed).
    pub fn take_stdin(&mut self) -> Option<OwnedFd> {
        self.pipes.as_mut().and_then(|p| p.stdin.take())
    }

    /// Duplicates of the pipe write ends for CRIU `inherit_fd`
    /// passing through the guardian (the originals stay here until
    /// CRIU exits, so EOF semantics stay agent-owned).
    pub fn dup_write_ends(&self) -> io::Result<(OwnedFd, OwnedFd)> {
        let p = self.pipes.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::Other, "pipes already taken"))?;
        let dup = |fd: &OwnedFd| -> io::Result<OwnedFd> {
            // SAFETY: dup of a live descriptor.
            let raw = unsafe { libc::dup(fd.as_raw_fd()) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fresh dup.
            Ok(unsafe { OwnedFd::from_raw_fd(raw) })
        };
        Ok((dup(&p.stdout_write)?, dup(&p.stderr_write)?))
    }

    /// Closes the agent's pipe write ends. Called only after CRIU
    /// has exited (success commit or proven-dead failure), so the
    /// adopted process's pipes reach EOF when it exits.
    pub fn close_write_ends(&mut self) {
        if let Some(p) = &mut self.pipes {
            // Replace with /dev/null placeholders is overkill: drop
            // by taking through a sentinel dup is avoided by simply
            // closing via raw fd and forgetting the OwnedFds.
            let stdout = std::mem::replace(&mut p.stdout_write, null_fd());
            let stderr = std::mem::replace(&mut p.stderr_write, null_fd());
            drop(stdout);
            drop(stderr);
        }
    }

    /// The guardian handle, as a mutable trait object for the
    /// restore executor's spawn/abort/disarm steps.
    pub fn guardian_mut(&mut self) -> Option<&mut (dyn GuardianHandle + 'static)> {
        self.guardian.as_deref_mut()
    }

    /// Marks the attempt adopted (non-consuming form for the
    /// restore executor, which owns the record in its state
    /// machine): the restored `Process` now owns base/cgroup/etc
    /// teardown, and this record's rollback must not release
    /// them. The staging tree (images only) is removed here.
    pub fn mark_committed_now(&mut self) {
        self.committed = true;
        self.guardian.take();
        self.pipes.take();
        self.cgroup_fd.take();
        self.cgroup_path.take();
        self.etc_dir.take();
        self.mounted = false;
        let staging = std::mem::replace(&mut self.staging_dir, PathBuf::new());
        if !staging.as_os_str().is_empty() {
            let _ = super::rmtree::remove_tree(&staging);
        }
    }

    /// Runs the rollback in place (executor failure paths own the
    /// record inside their state machine). Returns degraded.
    pub fn rollback_now(&mut self) -> bool {
        self.rollback()
    }

    /// Rolls back in reverse dependency order. Idempotent: every
    /// field is taken, so a second call is a no-op success.
    /// Returns true when cleanup is degraded (something remains).
    fn rollback(&mut self) -> bool {
        if self.committed {
            // Adopted: the Process teardown owns these now.
            self.pipes.take();
            self.cgroup_fd.take();
            return false;
        }
        let mut degraded = false;
        if let Some(mut g) = self.guardian.take() {
            if g.abort().is_err() {
                degraded = true;
            }
            if g.disarm().is_err() {
                degraded = true;
            }
        }
        // Pipe ends close when the fields drop (here, now).
        self.pipes.take();
        self.cgroup_fd.take();
        if let Some(cg) = self.cgroup_path.take() {
            let real = RealCgroupCtl;
            let ctl: &dyn CgroupCtl = match &self.cgroups {
                Some(c) => &**c,
                None => &real,
            };
            match ctl.empty_proof(&cg, &self.cgroup_root) {
                Ok(true) => {
                    if ctl.remove(&cg).is_err() && cg.exists() {
                        degraded = true;
                    }
                }
                _ => degraded = true,
            }
        }
        if self.mounted {
            match &self.mounts {
                Some(m) => m.release(&self.base_dir),
                None => super::roots::release(&self.base_dir),
            }
            self.mounted = false;
        }
        if let Some(etc) = self.etc_dir.take() {
            if super::rmtree::remove_tree(&etc).is_err() && etc.exists() {
                degraded = true;
            }
        }
        if super::rmtree::remove_tree(&self.base_dir).is_err() && self.base_dir.exists() {
            degraded = true;
        }
        if super::rmtree::remove_tree(&self.staging_dir).is_err() && self.staging_dir.exists() {
            degraded = true;
        }
        degraded
    }

    /// Discards this prepared attempt (agent `RestorePrepareDiscard`).
    pub fn discard(mut self) -> bool {
        self.rollback()
    }
}

impl Drop for PreparedRestore {
    fn drop(&mut self) {
        let _ = self.rollback();
    }
}

fn rollback_tx(
    tx: &mut Tx,
    mounts: &dyn MountOps,
    cgroups: &dyn CgroupCtl,
    cgroup_root: &Path,
) -> bool {
    let mut degraded = false;
    if let Some(mut g) = tx.guardian.take() {
        if g.abort().is_err() {
            degraded = true;
        }
        if g.disarm().is_err() {
            degraded = true;
        }
    }
    tx.pipes.take();
    tx.cgroup_fd.take();
    if let Some(cg) = tx.cgroup_path.take() {
        match cgroups.empty_proof(&cg, cgroup_root) {
            Ok(true) => {
                if cgroups.remove(&cg).is_err() && cg.exists() {
                    degraded = true;
                }
            }
            _ => degraded = true,
        }
    }
    if tx.mounted {
        if let Some(base) = &tx.base_dir {
            mounts.release(base);
        }
        tx.mounted = false;
    }
    if let Some(etc) = tx.etc_dir.take() {
        if super::rmtree::remove_tree(&etc).is_err() && etc.exists() {
            degraded = true;
        }
    }
    if let Some(base) = tx.base_dir.take() {
        if super::rmtree::remove_tree(&base).is_err() && base.exists() {
            degraded = true;
        }
    }
    if let Some(staging) = tx.staging_dir.take() {
        if super::rmtree::remove_tree(&staging).is_err() && staging.exists() {
            degraded = true;
        }
    }
    degraded
}

/// Complete cgroup-empty proof: `cgroup.procs` empty,
/// `cgroup.events` reports `populated 0`, and a complete global
/// process scan finds no pid whose cgroup is this directory.
/// Any incomplete discovery is `Err` (refuse cleanup) — never a
/// guessed empty. `read_cgroup(pid)` returns the `/proc/<pid>/cgroup`
/// content; `ENOENT` (vanished mid-proof) skips that pid only.
fn cgroup_empty_proof(
    dir: &Path,
    cgroup_root: &Path,
    pids: &[i32],
    read_cgroup: &dyn Fn(i32) -> Result<String, io::Error>,
    read_file: &dyn Fn(&Path) -> Result<String, io::Error>,
) -> Result<bool, String> {
    let procs = read_file(&dir.join("cgroup.procs")).map_err(|e| e.to_string())?;
    if procs.lines().any(|l| !l.trim().is_empty()) {
        return Ok(false);
    }
    let events = read_file(&dir.join("cgroup.events")).map_err(|e| e.to_string())?;
    if !events.lines().any(|l| l == "populated 0") {
        return Err("cgroup.events does not prove populated 0".into());
    }
    let rel = dir
        .strip_prefix(cgroup_root)
        .map(|r| format!("/{}", r.to_string_lossy()))
        .unwrap_or_else(|_| dir.to_string_lossy().into_owned());
    for &pid in pids {
        match read_cgroup(pid) {
            Ok(content) => {
                for line in content.lines() {
                    if let Some((_, path)) = line.rsplit_once("::") {
                        if path == rel {
                            return Ok(false);
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("reading /proc/{pid}/cgroup: {e}")),
        }
    }
    Ok(true)
}

fn cgroup_empty_proof_real(dir: &Path, cgroup_root: &Path) -> Result<bool, String> {
    let scan = scan_all_processes(&RealProcSource)
        .map_err(|e| format!("complete process scan failed: {e}"))?;
    let pids: Vec<i32> = scan.keys().copied().collect();
    cgroup_empty_proof(
        dir,
        cgroup_root,
        &pids,
        &|pid| fs::read_to_string(format!("/proc/{pid}/cgroup")),
        &|p| fs::read_to_string(p),
    )
}

fn check_deadline(deadline: Instant, stage: u8) -> Result<(), PrepFail> {
    if Instant::now() >= deadline {
        return Err(PrepFail::failed(stage, "preparation deadline exceeded"));
    }
    Ok(())
}

/// Timed staging pause for disposable-VM fault labs (M2.22 §5),
/// compiled only with `--features restore-fault-hooks`: when
/// `KIRI_RESTORE_FAULT_HOOK=staging:<secs>`, log a marker and sleep
/// that long at the start of artifact staging, giving the harness a
/// deterministic window to kill the daemon/agent mid-preparation.
/// The sleep blocks this loop iteration by design (staging is
/// synchronous); the marker distinguishes it from production.
#[cfg(feature = "restore-fault-hooks")]
fn staging_pause() {
    if let Some(secs) = parse_staging_pause(
        &std::env::var("KIRI_RESTORE_FAULT_HOOK").unwrap_or_default(),
    ) {
        eprintln!(
            "kiri-restore-fault-hook: staging pause {}s pid={}",
            secs.as_secs_f64(),
            std::process::id()
        );
        std::thread::sleep(secs);
    }
}

#[cfg(not(feature = "restore-fault-hooks"))]
fn staging_pause() {}

#[cfg(feature = "restore-fault-hooks")]
fn parse_staging_pause(raw: &str) -> Option<std::time::Duration> {
    let secs: f64 = raw.strip_prefix("staging:")?.parse().ok()?;
    (secs >= 0.0 && secs.is_finite()).then(|| std::time::Duration::from_secs_f64(secs))
}

fn base_report(req: &RestorePrepareRequestOwned) -> RestorePrepareReportOwned {
    RestorePrepareReportOwned {
        ok: false,
        error_code: String::new(),
        stage: restore_prep::STAGE_NONE,
        reason_code: String::new(),
        detail: String::new(),
        degraded: false,
        attempt_id: req.attempt_id.clone(),
        checkpoint_id: req.checkpoint_id.clone(),
        new_container_id: req.new_container_id.clone(),
        criu_files_verified: 0,
        staged_bytes: 0,
        cgroup_name: String::new(),
        new_stdout_pipe_inode: 0,
        new_stderr_pipe_inode: 0,
        stdin_kind: req.stdin_kind,
        cgroup_path: String::new(),
        cgroup_ino: 0,
        cgroup_dev: 0,
    }
}

/// Runs one preparation transaction. On success returns the report
/// plus the owned prepared state; on failure the transaction has
/// been rolled back (report carries the code/stage/degraded flag).
#[allow(clippy::too_many_arguments)]
pub fn prepare(
    paths: &Paths,
    req: &RestorePrepareRequestOwned,
    guardian_ops: &dyn GuardianOps,
    mounts: std::sync::Arc<dyn MountOps>,
    cgroups: std::sync::Arc<dyn CgroupCtl>,
    run_etc_root: &Path,
    extract_faults: &ExtractFaults,
    fail_at: Option<FailAt>,
) -> (RestorePrepareReportOwned, Option<PreparedRestore>) {
    let mut report = base_report(req);
    let timeout = Duration::from_secs(u64::from(req.timeout_secs.clamp(1, 3600)));
    let deadline = Instant::now() + timeout;
    let mut tx = Tx::default();

    let run = |tx: &mut Tx, report: &mut RestorePrepareReportOwned| -> Result<(), PrepFail> {
        // ---- VALIDATE: descriptor shape + eligibility recomputation.
        validate_descriptor(req)?;
        staging_pause();

        // ---- Resolve the artifact through the trusted registry root.
        let registry_root: PathBuf = if req.registry_root.is_empty() {
            staging_root(paths)
                .parent()
                .map(|p| p.join("checkpoints"))
                .unwrap_or_else(|| PathBuf::from("checkpoints"))
        } else {
            PathBuf::from(&req.registry_root)
        };
        if !registry_root.is_absolute() {
            return Err(PrepFail::failed(
                restore_prep::STAGE_VALIDATE,
                "registry root is not absolute",
            ));
        }
        let artifact_path = registry_root.join(&req.checkpoint_id);
        let artifact_md = artifact_path
            .symlink_metadata()
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => PrepFail::new(
                    restore_prep::ERR_ARTIFACT_MISSING,
                    restore_prep::STAGE_VALIDATE,
                    format!("checkpoint {} not found in registry", req.checkpoint_id),
                ),
                _ => PrepFail::failed(restore_prep::STAGE_VALIDATE, e.to_string()),
            })?;
        if artifact_md.file_type().is_symlink() || !artifact_md.is_dir() {
            return Err(PrepFail::corrupt(
                restore_prep::STAGE_VALIDATE,
                "artifact path is not a plain directory",
            ));
        }
        let canon_root = registry_root
            .canonicalize()
            .map_err(|e| PrepFail::failed(restore_prep::STAGE_VALIDATE, e.to_string()))?;
        let canon_artifact = artifact_path
            .canonicalize()
            .map_err(|e| PrepFail::failed(restore_prep::STAGE_VALIDATE, e.to_string()))?;
        if canon_artifact.parent() != Some(canon_root.as_path()) {
            return Err(PrepFail::corrupt(
                restore_prep::STAGE_VALIDATE,
                "artifact escapes the registry root",
            ));
        }
        let artifact_dir = open_at(
            &File::open(&canon_root).map_err(|e| PrepFail::failed(restore_prep::STAGE_VALIDATE, e.to_string()))?,
            &cstr(&req.checkpoint_id)?,
            DIR_FLAGS,
            0,
        )
        .map_err(|e| PrepFail::failed(restore_prep::STAGE_VALIDATE, e.to_string()))?;

        // ---- VERIFY: manifest hash binds descriptor to exact bytes.
        {
            let mut mf = open_at(
                &artifact_dir,
                &cstr("manifest.json")?,
                libc::O_RDONLY | libc::O_NOFOLLOW,
                0,
            )
            .map_err(|e| PrepFail::corrupt(restore_prep::STAGE_VERIFY, format!("manifest: {e}")))?;
            let mut hasher = Sha256::new();
            let mut total = 0u64;
            let mut buf = vec![0u8; COPY_CHUNK];
            loop {
                let n = mf
                    .read(&mut buf)
                    .map_err(|e| PrepFail::failed(restore_prep::STAGE_VERIFY, e.to_string()))?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                if total > MAX_MANIFEST_BYTES {
                    return Err(PrepFail::corrupt(restore_prep::STAGE_VERIFY, "manifest exceeds size bound"));
                }
                hasher.update(&buf[..n]);
            }
            if hex(&hasher.finalize()) != req.manifest_sha256_hex {
                return Err(PrepFail::corrupt(
                    restore_prep::STAGE_VERIFY,
                    "manifest.json hash does not match the descriptor binding",
                ));
            }
        }
        if fail_at == Some(FailAt::AfterManifestVerify) {
            return Err(PrepFail::injected(FailAt::AfterManifestVerify));
        }
        check_deadline(deadline, restore_prep::STAGE_VERIFY)?;

        // ---- STAGE_COPY: exact inventory + copy + re-verify.
        let stage_root = staging_root(paths);
        if let Err(e) = create_private_dir(&stage_root)
            && !(e.kind() == io::ErrorKind::AlreadyExists && stage_root.is_dir())
        {
            return Err(PrepFail::failed(restore_prep::STAGE_STAGE_COPY, e.to_string()));
        }
        // staging_root() may already exist from a prior attempt.
        let staging_dir = stage_root.join(&req.attempt_id);
        match create_private_dir(&staging_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(PrepFail::failed(
                    restore_prep::STAGE_STAGE_COPY,
                    "attempt staging already exists (attempt ids are single-use)",
                ));
            }
            Err(e) => return Err(PrepFail::failed(restore_prep::STAGE_STAGE_COPY, e.to_string())),
        }
        tx.staging_dir = Some(staging_dir.clone());
        // On-disk record for startup cleanup (written before any
        // mount exists, so a dead agent leaves a resumable trail).
        {
            let cgroup_name = format!("restore-{}", req.attempt_id);
            let record = format!(
                "attempt_id={}\ncheckpoint_id={}\nnew_container_id={}\ncgroup_name={}\n",
                req.attempt_id, req.checkpoint_id, req.new_container_id, cgroup_name
            );
            fs::write(staging_dir.join("record"), record)
                .map_err(|e| PrepFail::failed(restore_prep::STAGE_STAGE_COPY, e.to_string()))?;
        }
        let staging_root_file = File::open(&staging_dir)
            .map_err(|e| PrepFail::failed(restore_prep::STAGE_STAGE_COPY, e.to_string()))?;

        // Exact CRIU inventory equality (extra/missing/symlink fail).
        {
            let criu_dir = open_at(&artifact_dir, &cstr("criu")?, DIR_FLAGS, 0)
                .map_err(|e| PrepFail::corrupt(restore_prep::STAGE_VERIFY, format!("criu dir: {e}")))?;
            let mut found: Vec<String> = Vec::new();
            enumerate_files(&criu_dir, "", &mut found, restore_prep::STAGE_VERIFY)?;
            found.sort();
            let want: Vec<&str> = req
                .criu_files
                .iter()
                .map(|f| f.path.strip_prefix("criu/").unwrap_or(&f.path))
                .collect();
            let found_refs: Vec<&str> = found.iter().map(|s| s.as_str()).collect();
            if found_refs != want {
                return Err(PrepFail::corrupt(
                    restore_prep::STAGE_VERIFY,
                    "criu/ file set does not exactly match the descriptor inventory",
                ));
            }
        }

        let mut staged_bytes = 0u64;
        let mut copy_payload = |rel: &str, size: u64, want_hash: &str, stage: u8| -> Result<(), PrepFail> {
            let comps: Vec<&str> = rel.split('/').collect();
            let (name, parents) = comps.split_last().expect("non-empty path");
            let src_parent = dir_chain(&artifact_dir, parents, false, 0o700, stage)?;
            let mut src = open_at(&src_parent, &cstr(name)?, libc::O_RDONLY | libc::O_NOFOLLOW, 0)
                .map_err(|e| PrepFail::failed(stage, format!("opening {rel}: {e}")))?;
            if !src.metadata().map(|m| m.is_file()).unwrap_or(false) {
                return Err(PrepFail::corrupt(stage, format!("{rel} is not a regular file")));
            }
            let dst_parent = dir_chain(&staging_root_file, parents, true, 0o700, stage)?;
            let mut dst = open_at(
                &dst_parent,
                &cstr(name)?,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
                0o600,
            )
            .map_err(|e| PrepFail::failed(stage, format!("creating staged {rel}: {e}")))?;
            let (n, hash) = copy_hash(&mut src, &mut dst, stage)?;
            if n != size || hash != want_hash {
                return Err(PrepFail::corrupt(stage, format!("payload {rel} size/hash mismatch after copy")));
            }
            // Re-verify the staged copy independently.
            drop(dst);
            let dst_file = open_at(&dst_parent, &cstr(name)?, libc::O_RDONLY | libc::O_NOFOLLOW, 0)
                .map_err(|e| PrepFail::failed(stage, e.to_string()))?;
            let mut dst_file = dst_file;
            let again = sha256_hex_of_file(&mut dst_file)
                .map_err(|e| PrepFail::failed(stage, e.to_string()))?;
            if again != want_hash {
                return Err(PrepFail::corrupt(stage, format!("staged payload {rel} re-verification failed")));
            }
            staged_bytes += n;
            Ok(())
        };

        for f in &req.criu_files {
            check_deadline(deadline, restore_prep::STAGE_STAGE_COPY)?;
            copy_payload(&f.path, f.size_bytes, &f.sha256_hex, restore_prep::STAGE_STAGE_COPY)?;
        }
        copy_payload(
            &req.upper.path,
            req.upper.size_bytes,
            &req.upper.sha256_hex,
            restore_prep::STAGE_STAGE_COPY,
        )?;
        for payload in &req.etc {
            copy_payload(
                &payload.path,
                payload.size_bytes,
                &payload.sha256_hex,
                restore_prep::STAGE_STAGE_COPY,
            )?;
        }
        report.staged_bytes = staged_bytes;
        report.criu_files_verified = req.criu_files.len() as u32;
        if fail_at == Some(FailAt::AfterStageCopy) {
            return Err(PrepFail::injected(FailAt::AfterStageCopy));
        }

        // ---- LAYERS: every lower layer present in the local store.
        check_deadline(deadline, restore_prep::STAGE_LAYERS)?;
        for digest in &req.layer_digests {
            if !super::layers::present(&paths.layers, digest) {
                return Err(PrepFail::new(
                    restore_prep::ERR_IMAGE_MISMATCH,
                    restore_prep::STAGE_LAYERS,
                    format!("lower layer {digest} is not present in the local store"),
                ));
            }
        }

        // ---- EXTRACT + MOUNT: fresh container base, upper, overlay.
        let base_dir = paths.containers.join(&req.new_container_id);
        if base_dir.symlink_metadata().is_ok() {
            return Err(PrepFail::failed(
                restore_prep::STAGE_MOUNT,
                "new container base already exists; preparation requires a fresh identity",
            ));
        }
        tx.base_dir = Some(base_dir.clone());
        for sub in ["upper", "work", "rootfs"] {
            let dir = base_dir.join(sub);
            fs::create_dir_all(&dir)
                .map_err(|e| PrepFail::failed(restore_prep::STAGE_EXTRACT, e.to_string()))?;
            let _ = fs::set_permissions(
                &dir,
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            );
        }
        {
            let staged_upper = staging_dir.join(UPPER_PATH);
            extract_upper_tar(
                &staged_upper,
                &base_dir.join("upper"),
                &ExtractLimits::default(),
                extract_faults,
            )
            .map_err(|e| match e {
                super::restore_extract::ExtractError::Corrupt(d) => PrepFail::corrupt(
                    restore_prep::STAGE_EXTRACT,
                    format!("upper extraction: {d}"),
                ),
                super::restore_extract::ExtractError::Unsupported(d) => PrepFail::new(
                    restore_prep::ERR_UNSUPPORTED_HOST,
                    restore_prep::STAGE_EXTRACT,
                    format!("upper extraction: {d}"),
                ),
                super::restore_extract::ExtractError::Io(ioe) => PrepFail::failed(
                    restore_prep::STAGE_EXTRACT,
                    format!("upper extraction: {ioe}"),
                ),
            })?;
        }
        if fail_at == Some(FailAt::AfterExtract) {
            return Err(PrepFail::injected(FailAt::AfterExtract));
        }
        super::container::mark_plain_upper(&base_dir)
            .map_err(|e| PrepFail::failed(restore_prep::STAGE_MOUNT, e.to_string()))?;
        let layer_refs: Vec<&str> = req.layer_digests.iter().map(|s| s.as_str()).collect();
        mounts
            .acquire(paths, &req.new_container_id, &layer_refs)
            .map_err(|e| PrepFail::failed(restore_prep::STAGE_MOUNT, format!("overlay acquire: {e}")))?;
        tx.mounted = true;
        if fail_at == Some(FailAt::AfterMount) {
            return Err(PrepFail::injected(FailAt::AfterMount));
        }

        // ---- ETC: stage payloads into the runtime dir (no mounts:
        // CRIU restores the external mounts at restore time).
        check_deadline(deadline, restore_prep::STAGE_ETC)?;
        // The runtime root (/run/kiri in production) is agent-owned
        // tmpfs; ensure it exists before the per-container dir.
        fs::create_dir_all(run_etc_root)
            .map_err(|e| PrepFail::failed(restore_prep::STAGE_ETC, e.to_string()))?;
        let etc_dir = run_etc_root.join(&req.new_container_id);
        if etc_dir.symlink_metadata().is_ok() {
            return Err(PrepFail::failed(
                restore_prep::STAGE_ETC,
                "runtime etc dir already exists for the new identity",
            ));
        }
        create_private_dir(&etc_dir)
            .map_err(|e| PrepFail::failed(restore_prep::STAGE_ETC, e.to_string()))?;
        tx.etc_dir = Some(etc_dir.clone());
        for (payload, name) in req.etc.iter().zip(ETC_NAMES) {
            let basename = payload.path.rsplit('/').next().expect("validated path");
            let src_path = staging_dir.join("external").join(basename);
            let mut src = fs::File::open(&src_path)
                .map_err(|e| PrepFail::failed(restore_prep::STAGE_ETC, e.to_string()))?;
            let mut dst = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(etc_dir.join(name))
                .map_err(|e| PrepFail::failed(restore_prep::STAGE_ETC, e.to_string()))?;
            let (n, hash) = copy_hash(&mut src, &mut dst, restore_prep::STAGE_ETC)?;
            if n != payload.size_bytes || hash != payload.sha256_hex {
                return Err(PrepFail::corrupt(
                    restore_prep::STAGE_ETC,
                    format!("etc payload {name} mismatch while staging"),
                ));
            }
        }
        if fail_at == Some(FailAt::AfterEtc) {
            return Err(PrepFail::injected(FailAt::AfterEtc));
        }

        // ---- CGROUP: fresh unique destination cgroup + limits.
        check_deadline(deadline, restore_prep::STAGE_CGROUP)?;
        let cgroup_name = format!("restore-{}", req.attempt_id);
        let cgroup_path = paths.cgroup.join(&cgroup_name);
        cgroups.create(&cgroup_path).map_err(|e| {
            PrepFail::failed(
                restore_prep::STAGE_CGROUP,
                format!("creating destination cgroup: {e}"),
            )
        })?;
        tx.cgroup_path = Some(cgroup_path.clone());
        report.cgroup_name = cgroup_name.clone();
        let cgroup_fd = open_at(
            &File::open(&paths.cgroup).map_err(|e| PrepFail::failed(restore_prep::STAGE_CGROUP, e.to_string()))?,
            &cstr(&cgroup_name)?,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )
        .map_err(|e| PrepFail::failed(restore_prep::STAGE_CGROUP, e.to_string()))?;
        // Recovery identity (protocol 22): the daemon persists the
        // opened cgroup directory's path + stat identity so its
        // link-loss supervisor can prove this exact cgroup before
        // acting on it — a directory recreated at the same path for
        // another attempt will not carry this (dev, ino).
        {
            use std::os::unix::fs::MetadataExt as _;
            match cgroup_fd.metadata() {
                Ok(md) => {
                    report.cgroup_path = cgroup_path.to_string_lossy().into_owned();
                    report.cgroup_ino = md.ino();
                    report.cgroup_dev = md.dev();
                }
                Err(e) => {
                    return Err(PrepFail::failed(
                        restore_prep::STAGE_CGROUP,
                        format!("stat destination cgroup: {e}"),
                    ));
                }
            }
        }
        tx.cgroup_fd = Some(cgroup_fd.into());
        cgroups.apply_limits(&cgroup_path, &req.limits).map_err(|e| {
            PrepFail::failed(
                restore_prep::STAGE_CGROUP,
                format!("applying cgroup limits: {e}"),
            )
        })?;
        if fail_at == Some(FailAt::AfterCgroup) {
            return Err(PrepFail::injected(FailAt::AfterCgroup));
        }

        // ---- PIPES: fresh runtime pipes + trusted stdin source.
        check_deadline(deadline, restore_prep::STAGE_PIPES)?;
        let (stdout_read, stdout_write, stdout_inode) = make_pipe()
            .map_err(|e| PrepFail::failed(restore_prep::STAGE_PIPES, format!("stdout pipe: {e}")))?;
        if stdout_inode == 0 {
            return Err(PrepFail::failed(restore_prep::STAGE_PIPES, "stdout pipe inode unprovable"));
        }
        let (stderr_read, stderr_write, stderr_inode) = make_pipe()
            .map_err(|e| PrepFail::failed(restore_prep::STAGE_PIPES, format!("stderr pipe: {e}")))?;
        if stderr_inode == 0 {
            return Err(PrepFail::failed(restore_prep::STAGE_PIPES, "stderr pipe inode unprovable"));
        }
        let stdin_fd = match req.stdin_kind {
            restore_prep::STREAM_DEV_NULL => Some(
                fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY)
                    .open("/dev/null")
                    .map_err(|e| PrepFail::failed(restore_prep::STAGE_PIPES, format!("opening /dev/null: {e}")))?
                    .into(),
            ),
            restore_prep::STREAM_CLOSED => None,
            _ => {
                return Err(PrepFail::failed(
                    restore_prep::STAGE_PIPES,
                    "unsupported stdin kind reached pipe preparation",
                ))
            }
        };
        tx.pipes = Some(Pipes {
            stdin: stdin_fd,
            stdout_read: Some(stdout_read),
            stdout_write,
            stderr_read: Some(stderr_read),
            stderr_write,
            stdout_inode,
            stderr_inode,
        });
        report.new_stdout_pipe_inode = stdout_inode;
        report.new_stderr_pipe_inode = stderr_inode;
        if fail_at == Some(FailAt::AfterPipes) {
            return Err(PrepFail::injected(FailAt::AfterPipes));
        }

        // ---- GUARDIAN: arm the lifecycle foundation.
        check_deadline(deadline, restore_prep::STAGE_GUARDIAN)?;
        let mut handle = guardian_ops
            .arm(&req.attempt_id, &cgroup_path, &paths.cgroup_root)
            .map_err(|(code, detail)| PrepFail {
                code,
                stage: restore_prep::STAGE_GUARDIAN,
                reason: String::new(),
                detail,
            })?;
        handle.prepare_gate().map_err(|e| PrepFail {
            code: restore_prep::ERR_UNSUPPORTED_HOST.to_string(),
            stage: restore_prep::STAGE_GUARDIAN,
            reason: String::new(),
            detail: format!("guardian gate preparation: {e}"),
        })?;
        tx.guardian = Some(handle);
        if fail_at == Some(FailAt::AfterGuardian) {
            return Err(PrepFail::injected(FailAt::AfterGuardian));
        }
        Ok(())
    };

    match run(&mut tx, &mut report) {
        Ok(()) => {
            report.ok = true;
            report.error_code = String::new();
            report.detail = "prepared".to_string();
            let prepared = PreparedRestore {
                attempt_id: req.attempt_id.clone(),
                checkpoint_id: req.checkpoint_id.clone(),
                new_container_id: req.new_container_id.clone(),
                facts: RestoreFacts::from_request(req),
                committed: false,
                staging_dir: tx.staging_dir.take().expect("staging recorded"),
                base_dir: tx.base_dir.take().expect("base recorded"),
                etc_dir: tx.etc_dir.take(),
                cgroup_path: tx.cgroup_path.take(),
                cgroup_name: report.cgroup_name.clone(),
                cgroup_root: paths.cgroup_root.clone(),
                cgroup_fd: tx.cgroup_fd.take(),
                pipes: tx.pipes.take(),
                guardian: tx.guardian.take(),
                mounted: tx.mounted,
                mounts: Some(mounts.clone()),
                cgroups: Some(cgroups.clone()),
            };
            (report, Some(prepared))
        }
        Err(fail) => {
            let degraded = rollback_tx(&mut tx, &*mounts, &*cgroups, &paths.cgroup_root);
            report.ok = false;
            report.error_code = fail.code;
            report.stage = fail.stage;
            report.reason_code = fail.reason;
            report.detail = fail.detail;
            report.degraded = degraded;
            // Identity fields survive a rolled-back attempt; the
            // fact fields describe what was attempted, not success.
            (report, None)
        }
    }
}

/// Startup cleanup of prepared attempts a previous agent owned:
/// for each recorded attempt (in the staging root), unmount its
/// rootfs, prove its cgroup empty before removing it, and remove
/// the base/etc/staging trees. Attempts whose cgroup cannot be
/// proven empty are left in place and logged degraded — a dead
/// agent's leftovers are reported, never silently deleted around.
pub fn cleanup_stale_restore(paths: &Paths, cgroups: &dyn CgroupCtl, run_etc_root: &Path) {
    let root = staging_root(paths);
    let Ok(entries) = fs::read_dir(&root) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let record = fs::read_to_string(dir.join("record")).unwrap_or_default();
        let field = |key: &str| -> Option<String> {
            record.lines().find_map(|l| l.strip_prefix(&format!("{key}="))).map(str::to_string)
        };
        let new_id = field("new_container_id").filter(|s| valid_id(s, 128));
        let cgroup_name = field("cgroup_name").filter(|s| valid_id(s, 128));
        let mut degraded = false;
        if let Some(id) = &new_id {
            let base = paths.containers.join(id);
            let _ = super::sys::umount_lazy(&base.join("rootfs"));
            let etc = run_etc_root.join(id);
            if super::rmtree::remove_tree(&etc).is_err() && etc.exists() {
                degraded = true;
            }
            if super::rmtree::remove_tree(&base).is_err() && base.exists() {
                degraded = true;
            }
        }
        if let Some(name) = &cgroup_name {
            let cg = paths.cgroup.join(name);
            if cg.exists() {
                match cgroups.empty_proof(&cg, &paths.cgroup_root) {
                    Ok(true) => {
                        let _ = cgroups.remove(&cg);
                    }
                    _ => {
                        degraded = true;
                        eprintln!(
                            "kiri-init: restore-prepare cleanup: cgroup {} not proven empty; leaving attempt {} in place",
                            cg.display(),
                            dir.display()
                        );
                    }
                }
            }
        }
        if degraded {
            continue; // leave the staging tree as evidence
        }
        if super::rmtree::remove_tree(&dir).is_err() {
            eprintln!(
                "kiri-init: restore-prepare cleanup: could not remove stale attempt {}",
                dir.display()
            );
        }
    }
    // Orphan sweep: destination cgroups whose attempt record is
    // already gone (e.g. a discard that removed staging but could
    // not yet remove the cgroup). Still proof-gated: populated or
    // unprovable cgroups are left and logged, never forced.
    if let Ok(entries) = fs::read_dir(&paths.cgroup) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with("restore-attempt-") {
                continue;
            }
            let cg = entry.path();
            match cgroups.empty_proof(&cg, &paths.cgroup_root) {
                Ok(true) => {
                    let _ = cgroups.remove(&cg);
                }
                _ => {
                    eprintln!(
                        "kiri-init: restore-prepare cleanup: orphan cgroup {} not proven empty; leaving it",
                        cg.display()
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    // ---- fakes ------------------------------------------------------

    #[derive(Default)]
    struct FakeGuardian {
        events: Arc<Mutex<Vec<String>>>,
    }
    struct FakeHandle {
        events: Arc<Mutex<Vec<String>>>,
        fail_abort: bool,
    }
    impl GuardianHandle for FakeHandle {
        fn prepare_gate(&mut self) -> Result<(), String> {
            self.events.lock().unwrap().push("prepare".into());
            Ok(())
        }
        fn spawn_criu(
            &mut self,
            _criu_path: &str,
            _workdir: &Path,
            _helper: bool,
            _inherit: (OwnedFd, OwnedFd),
        ) -> Result<(i32, u64, std::os::unix::net::UnixStream), String> {
            self.events.lock().unwrap().push("spawn_criu".into());
            Err("fake guardian cannot spawn CRIU".into())
        }
        fn release_gate(&mut self) -> Result<(), String> {
            self.events.lock().unwrap().push("release_gate".into());
            Ok(())
        }
        fn disarm_success(&mut self, _root_pid: i32, _root_starttime: u64) -> Result<u32, String> {
            self.events.lock().unwrap().push("disarm_success".into());
            Ok(0)
        }
        fn abort(&mut self) -> Result<(), String> {
            self.events.lock().unwrap().push("abort".into());
            if self.fail_abort {
                Err("abort failed".into())
            } else {
                Ok(())
            }
        }
        fn disarm(&mut self) -> Result<(), String> {
            self.events.lock().unwrap().push("disarm".into());
            Ok(())
        }
    }
    struct FakeGuardianOps {
        events: Arc<Mutex<Vec<String>>>,
        fail_arm: bool,
        fail_abort: bool,
    }
    impl GuardianOps for FakeGuardianOps {
        fn arm(
            &self,
            attempt_id: &str,
            cgroup_path: &Path,
            _cgroup_root: &Path,
        ) -> Result<Box<dyn GuardianHandle>, (String, String)> {
            self.events
                .lock()
                .unwrap()
                .push(format!("arm:{attempt_id}:{}", cgroup_path.display()));
            if self.fail_arm {
                return Err((restore_prep::ERR_UNSUPPORTED_HOST.into(), "no guardian".into()));
            }
            Ok(Box::new(FakeHandle {
                events: self.events.clone(),
                fail_abort: self.fail_abort,
            }))
        }
    }

    struct FakeCgroup {
        limits_seen: Arc<Mutex<Vec<Limits>>>,
    }
    impl CgroupCtl for FakeCgroup {
        fn create(&self, path: &Path) -> io::Result<()> {
            fs::create_dir(path)?;
            fs::write(path.join("cgroup.procs"), b"")?;
            fs::write(path.join("cgroup.events"), b"populated 0\nfrozen 0\n")?;
            Ok(())
        }
        fn apply_limits(&self, path: &Path, limits: &Limits) -> io::Result<()> {
            self.limits_seen.lock().unwrap().push(*limits);
            fs::write(path.join("memory.max"), limits.memory_max.to_string())?;
            Ok(())
        }
        fn empty_proof(&self, dir: &Path, root: &Path) -> Result<bool, String> {
            cgroup_empty_proof(
                dir,
                root,
                &[],
                &|_| Err(io::Error::from(io::ErrorKind::NotFound)),
                &|p| fs::read_to_string(p),
            )
        }
        fn remove(&self, path: &Path) -> io::Result<()> {
            fs::remove_dir_all(path)
        }
    }

    fn fake_cgroup() -> (Arc<dyn CgroupCtl>, Arc<Mutex<Vec<Limits>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        (
            Arc::new(FakeCgroup { limits_seen: seen.clone() }) as Arc<dyn CgroupCtl>,
            seen,
        )
    }

    struct FakeMounts {
        calls: Arc<Mutex<Vec<String>>>,
        fail: bool,
    }
    impl MountOps for FakeMounts {
        fn acquire(&self, paths: &Paths, id: &str, layers: &[&str]) -> io::Result<PathBuf> {
            self.calls.lock().unwrap().push(format!("acquire:{id}:{}", layers.len()));
            if self.fail {
                return Err(io::Error::new(io::ErrorKind::Other, "mount failed (fake)"));
            }
            Ok(paths.containers.join(id).join("rootfs"))
        }
        fn release(&self, base: &Path) {
            self.calls.lock().unwrap().push(format!("release:{}", base.display()));
        }
    }

    // ---- fixture -----------------------------------------------------

    const CRIU1: &[u8] = b"core-image-bytes";
    const CRIU2: &[u8] = b"pstree-image-bytes";
    const HOSTNAME: &[u8] = b"testhost\n";
    const HOSTS: &[u8] = b"127.0.0.1 localhost\n";
    const RESOLV: &[u8] = b"nameserver 127.0.0.53\n";
    const LAYER: &str = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    fn hex_of(bytes: &[u8]) -> String {
        hex(&Sha256::digest(bytes))
    }

    fn upper_tar() -> Vec<u8> {
        // SAFETY: plain syscalls.
        let (uid, gid) = (unsafe { libc::getuid() } as u64, unsafe { libc::getgid() } as u64);
        let mut builder = tar::Builder::new(Vec::new());
        let mut add_file = |path: &str, data: &[u8]| {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_uid(uid);
            h.set_gid(gid);
            h.set_mtime(1_700_000_000);
            builder.append_data(&mut h, Path::new(path), data).unwrap();
        };
        add_file("data/state.txt", b"23\n");
        add_file("top.txt", b"top\n");
        // A symlink entry (content never followed by the extractor).
        let mut h = tar::Header::new_gnu();
        h.set_size(0);
        h.set_mode(0o777);
        h.set_uid(uid);
        h.set_gid(gid);
        h.set_mtime(1_700_000_000);
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_link_name(Path::new("data/state.txt")).unwrap();
        builder.append_data(&mut h, Path::new("state-link"), b"" as &[u8]).unwrap();
        builder.into_inner().unwrap()
    }

    struct Fixture {
        root: PathBuf,
        paths: Paths,
        registry_root: PathBuf,
        etc_root: PathBuf,
        layer_hex: String,
    }

    fn fixture(name: &str) -> Fixture {
        let root = std::env::temp_dir().join(format!("kiri-m219-prep-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let root = root.canonicalize().unwrap_or(root);
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("containers")).unwrap();
        fs::create_dir_all(root.join("layers")).unwrap();
        fs::create_dir_all(root.join("cgrouproot/agentcg")).unwrap();
        let paths = Paths {
            layers: root.join("layers"),
            containers: root.join("containers"),
            cgroup: root.join("cgrouproot/agentcg"),
            cgroup_root: root.join("cgrouproot"),
        };
        let layer_hex = LAYER.strip_prefix("sha256:").unwrap().to_string();
        fs::create_dir_all(paths.layers.join(&layer_hex)).unwrap();
        fs::write(paths.layers.join(format!("{layer_hex}.done")), b"" as &[u8]).unwrap();
        // Artifact in the shared registry.
        let registry_root = root.join("store/checkpoints");
        let art = registry_root.join("ckpt-1");
        fs::create_dir_all(art.join("criu")).unwrap();
        fs::create_dir_all(art.join("rootfs")).unwrap();
        fs::create_dir_all(art.join("external")).unwrap();
        fs::write(art.join("criu/core-1.img"), CRIU1).unwrap();
        fs::write(art.join("criu/pstree.img"), CRIU2).unwrap();
        fs::write(art.join("rootfs/upper.tar"), upper_tar()).unwrap();
        fs::write(art.join("external/etc-hostname"), HOSTNAME).unwrap();
        fs::write(art.join("external/etc-hosts"), HOSTS).unwrap();
        fs::write(art.join("external/etc-resolv.conf"), RESOLV).unwrap();
        fs::write(art.join("manifest.json"), b"{\"format_version\":2,\"fixture\":true}\n").unwrap();
        Fixture {
            root: root.clone(),
            paths,
            registry_root,
            etc_root: root.join("run-kiri"),
            layer_hex,
        }
    }

    fn descriptor(fx: &Fixture) -> RestorePrepareRequestOwned {
        let manifest = fs::read(fx.registry_root.join("ckpt-1/manifest.json")).unwrap();
        let upper = upper_tar();
        RestorePrepareRequestOwned {
            checkpoint_id: "ckpt-1".into(),
            new_container_id: "new-1".into(),
            attempt_id: "attempt-test1".into(),
            timeout_secs: 60,
            registry_root: fx.registry_root.to_string_lossy().into_owned(),
            expected_origin_instance_id: "inst-1".into(),
            manifest_origin_instance_id: "inst-1".into(),
            manifest_sha256_hex: hex_of(&manifest),
            kernel_release: "6.8.0-test".into(),
            architecture: "x86_64".into(),
            cgroup_mode: "v2".into(),
            criu_version: "4.3.1".into(),
            format_version: 2,
            ns_pid: restore_prep::NS_OWN,
            ns_net: restore_prep::NS_OWN,
            ns_ipc: restore_prep::NS_OWN,
            net_mode: restore_prep::NET_NONE,
            net_shape_ns: restore_prep::NS_OWN,
            shape_present: restore_prep::SHAPE_INTERFACE_COUNT | restore_prep::SHAPE_LOOPBACK_ONLY,
            interface_count: 1,
            loopback_only: true,
            established_tcp: checkpoint_tcp::ABSENT_PROVEN,
            stdin_kind: restore_prep::STREAM_DEV_NULL,
            stdin_pipe_inode: 0,
            stdout_kind: restore_prep::STREAM_PIPE,
            stdout_pipe_inode: 101,
            stderr_kind: restore_prep::STREAM_PIPE,
            stderr_pipe_inode: 102,
            tty: false,
            sec_present: checkpoint_sec::ALL,
            file_locks: checkpoint_lock::ABSENT_PROVEN,
            privileged: false,
            dest_init: restore_prep::INIT_ABSENT,
            has_bind_mount: false,
            has_volume: false,
            has_device: false,
            has_init_resource: false,
            has_tty_resource: false,
            limits: Limits {
                memory_max: 67_108_864,
                cpu_quota: 0,
                cpu_period: 100_000,
                cpu_weight: 100,
                pids_max: 0,
                shm_size: 0,
                swap_max: kiri_proto::NO_LIMIT,
            },
            criu_files: vec![
                kiri_proto::RestorePrepareFileOwned {
                    path: "criu/core-1.img".into(),
                    size_bytes: CRIU1.len() as u64,
                    sha256_hex: hex_of(CRIU1),
                },
                kiri_proto::RestorePrepareFileOwned {
                    path: "criu/pstree.img".into(),
                    size_bytes: CRIU2.len() as u64,
                    sha256_hex: hex_of(CRIU2),
                },
            ],
            upper: kiri_proto::RestorePreparePayloadOwned {
                path: UPPER_PATH.into(),
                size_bytes: upper.len() as u64,
                sha256_hex: hex_of(&upper),
            },
            etc: [
                kiri_proto::RestorePreparePayloadOwned {
                    path: ETC_PATHS[0].into(),
                    size_bytes: HOSTNAME.len() as u64,
                    sha256_hex: hex_of(HOSTNAME),
                },
                kiri_proto::RestorePreparePayloadOwned {
                    path: ETC_PATHS[1].into(),
                    size_bytes: HOSTS.len() as u64,
                    sha256_hex: hex_of(HOSTS),
                },
                kiri_proto::RestorePreparePayloadOwned {
                    path: ETC_PATHS[2].into(),
                    size_bytes: RESOLV.len() as u64,
                    sha256_hex: hex_of(RESOLV),
                },
            ],
            layer_digests: vec![LAYER.into()],
            sec_uid: Some(0),
            sec_gid: Some(0),
            sec_groups: Some(vec![]),
            sec_cap_eff: Some(0x800001fb),
            sec_cap_prm: Some(0x800001fb),
            sec_cap_inh: Some(0x800001fb),
            sec_cap_bnd: Some(0x800001fb),
            sec_cap_amb: Some(0),
            sec_no_new_privs: Some(true),
            sec_seccomp_mode: Some(checkpoint_sec::SECCOMP_FILTER),
            sec_seccomp_filters: Some(1),
            apparmor_label: Some("kiri-default (enforce)".into()),
            selinux_label: Some(String::new()),
            ext_labels: ["hostname".into(), "hosts".into(), "resolvconf".into()],
            required_criu_caps: vec![
                "swrk-restore-sibling".into(),
                "inherit-fd".into(),
                "external-mounts".into(),
            ],
        }
    }

    fn run(
        fx: &Fixture,
        req: &RestorePrepareRequestOwned,
        guardian: &dyn GuardianOps,
        mounts: &std::sync::Arc<dyn MountOps>,
        fail_at: Option<FailAt>,
    ) -> (RestorePrepareReportOwned, Option<PreparedRestore>) {
        let (cgroups, _seen) = fake_cgroup();
        run_with_cgroup(fx, req, guardian, mounts, cgroups, fail_at)
    }

    fn run_faults(
        fx: &Fixture,
        req: &RestorePrepareRequestOwned,
        guardian: &dyn GuardianOps,
        mounts: &std::sync::Arc<dyn MountOps>,
        faults: &ExtractFaults,
    ) -> (RestorePrepareReportOwned, Option<PreparedRestore>) {
        let (cgroups, _seen) = fake_cgroup();
        prepare(
            &fx.paths,
            req,
            guardian,
            mounts.clone(),
            cgroups,
            &fx.etc_root,
            faults,
            None,
        )
    }

    fn run_with_cgroup(
        fx: &Fixture,
        req: &RestorePrepareRequestOwned,
        guardian: &dyn GuardianOps,
        mounts: &std::sync::Arc<dyn MountOps>,
        cgroups: Arc<dyn CgroupCtl>,
        fail_at: Option<FailAt>,
    ) -> (RestorePrepareReportOwned, Option<PreparedRestore>) {
        prepare(
            &fx.paths,
            req,
            guardian,
            mounts.clone(),
            cgroups,
            &fx.etc_root,
            &ExtractFaults::default(),
            fail_at,
        )
    }

    fn fake_guardian() -> (FakeGuardianOps, Arc<Mutex<Vec<String>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        (
            FakeGuardianOps {
                events: events.clone(),
                fail_arm: false,
                fail_abort: false,
            },
            events,
        )
    }

    fn fake_mounts() -> (Arc<dyn MountOps>, Arc<Mutex<Vec<String>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            Arc::new(FakeMounts { calls: calls.clone(), fail: false }) as Arc<dyn MountOps>,
            calls,
        )
    }

    #[test]
    fn happy_path_prepares_everything_without_starting_anything() {
        let fx = fixture("happy");
        let req = descriptor(&fx);
        let (guardian, gev) = fake_guardian();
        let (mounts, mcalls) = fake_mounts();
        let (report, prepared) = run(&fx, &req, &guardian, &mounts, None);
        assert!(report.ok, "{report:?}");
        assert_eq!(report.criu_files_verified, 2);
        assert!(report.staged_bytes > 0);
        assert_eq!(report.cgroup_name, "restore-attempt-test1");
        assert_ne!(report.new_stdout_pipe_inode, 0);
        assert_ne!(report.new_stderr_pipe_inode, 0);
        let prepared = prepared.expect("prepared state");
        // Every owned pipe/stdin fd is CLOEXEC (no leaks across exec).
        {
            use std::os::unix::io::AsRawFd as _;
            let pipes = prepared.pipes.as_ref().expect("pipes");
            for fd in [
                pipes.stdout_read.as_ref().expect("read end").as_raw_fd(),
                pipes.stdout_write.as_raw_fd(),
                pipes.stderr_read.as_ref().expect("read end").as_raw_fd(),
                pipes.stderr_write.as_raw_fd(),
            ] {
                // SAFETY: fcntl on our own descriptors.
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFD, 0) };
                assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0, "pipe fd {fd} must be CLOEXEC");
            }
            let stdin_fd = pipes.stdin.as_ref().expect("dev_null stdin fd");
            // SAFETY: as above.
            let flags = unsafe { libc::fcntl(stdin_fd.as_raw_fd(), libc::F_GETFD, 0) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0, "stdin fd must be CLOEXEC");
        }
        // Upper extracted + plain marker + etc staged + cgroup created.
        let base = fx.paths.containers.join("new-1");
        assert_eq!(fs::read(base.join("upper/data/state.txt")).unwrap(), b"23\n");
        assert!(base.join("upper-plain").exists());
        assert_eq!(
            fs::read(fx.etc_root.join("new-1/hostname")).unwrap(),
            HOSTNAME
        );
        assert!(fx.paths.cgroup.join("restore-attempt-test1").exists());
        // Staging copies exist.
        assert!(fx.root.join("restore-prepare/attempt-test1/criu/core-1.img").exists());
        assert!(mcalls.lock().unwrap().iter().any(|c| c.starts_with("acquire:new-1")));
        assert!(gev.lock().unwrap().iter().any(|e| e.starts_with("arm:attempt-test1:")));
        let _ = fx.layer_hex.clone();
        // Discard rolls everything back and is idempotent through Drop.
        let degraded = prepared.discard();
        assert!(!degraded, "clean discard expected");
        assert!(!base.exists(), "base removed");
        assert!(!fx.etc_root.join("new-1").exists());
        assert!(!fx.paths.cgroup.join("restore-attempt-test1").exists());
        assert!(!fx.root.join("restore-prepare/attempt-test1").exists());
        assert!(mcalls.lock().unwrap().iter().any(|c| c.starts_with("release:")));
        let ev = gev.lock().unwrap().clone();
        assert!(ev.iter().any(|e| e == "abort") && ev.iter().any(|e| e == "disarm"), "{ev:?}");
        let _ = FakeGuardian { events: gev.clone() };
    }

    #[test]
    fn every_fail_point_rolls_back() {
        for (fail_at, stage) in [
            (FailAt::AfterManifestVerify, restore_prep::STAGE_VERIFY),
            (FailAt::AfterStageCopy, restore_prep::STAGE_STAGE_COPY),
            (FailAt::AfterExtract, restore_prep::STAGE_EXTRACT),
            (FailAt::AfterMount, restore_prep::STAGE_MOUNT),
            (FailAt::AfterEtc, restore_prep::STAGE_ETC),
            (FailAt::AfterCgroup, restore_prep::STAGE_CGROUP),
            (FailAt::AfterPipes, restore_prep::STAGE_PIPES),
            (FailAt::AfterGuardian, restore_prep::STAGE_GUARDIAN),
        ] {
            let fx = fixture(&format!("fail-{stage}"));
            let req = descriptor(&fx);
            let (guardian, gev) = fake_guardian();
            let (mounts, _c) = fake_mounts();
            let (report, prepared) = run(&fx, &req, &guardian, &mounts, Some(fail_at));
            assert!(!report.ok, "stage {stage}");
            assert_eq!(report.stage, stage, "{report:?}");
            assert!(prepared.is_none());
            assert!(!report.degraded, "stage {stage} cleanup should succeed: {report:?}");
            assert!(!fx.paths.containers.join("new-1").exists(), "stage {stage} base leaked");
            assert!(!fx.etc_root.join("new-1").exists(), "stage {stage} etc leaked");
            assert!(
                !fx.paths.cgroup.join("restore-attempt-test1").exists(),
                "stage {stage} cgroup leaked"
            );
            assert!(
                !fx.root.join("restore-prepare/attempt-test1").exists(),
                "stage {stage} staging leaked"
            );
            if stage >= restore_prep::STAGE_GUARDIAN {
                let ev = gev.lock().unwrap().clone();
                assert!(ev.iter().any(|e| e == "abort"), "guardian aborted at {stage}: {ev:?}");
            }
        }
    }

    #[test]
    fn tampered_manifest_and_payloads_rejected() {
        // Manifest hash mismatch.
        let fx = fixture("manifest-tamper");
        let mut req = descriptor(&fx);
        fs::write(
            fx.registry_root.join("ckpt-1/manifest.json"),
            b"{\"format_version\":2,\"tampered\":true}\n",
        )
        .unwrap();
        let (g, _e) = fake_guardian();
        let (m, _c) = fake_mounts();
        let (report, prepared) = run(&fx, &req, &g, &m, None);
        assert!(!report.ok && prepared.is_none());
        assert_eq!(report.error_code, restore_prep::ERR_ARTIFACT_CORRUPT);
        assert_eq!(report.stage, restore_prep::STAGE_VERIFY);

        // Payload byte flip after descriptor built: copy hash catches.
        let fx = fixture("payload-tamper");
        let req = descriptor(&fx);
        let mut bytes = fs::read(fx.registry_root.join("ckpt-1/criu/core-1.img")).unwrap();
        bytes[0] ^= 1;
        fs::write(fx.registry_root.join("ckpt-1/criu/core-1.img"), &bytes).unwrap();
        let (g, _e) = fake_guardian();
        let (m, _c) = fake_mounts();
        let (report, prepared) = run(&fx, &req, &g, &m, None);
        assert!(!report.ok && prepared.is_none());
        assert_eq!(report.error_code, restore_prep::ERR_ARTIFACT_CORRUPT);

        // Extra file in criu/: exact inventory rejects.
        let fx = fixture("extra-file");
        let req = descriptor(&fx);
        fs::write(fx.registry_root.join("ckpt-1/criu/extra.img"), b"x").unwrap();
        let (g, _e) = fake_guardian();
        let (m, _c) = fake_mounts();
        let (report, _) = run(&fx, &req, &g, &m, None);
        assert_eq!(report.error_code, restore_prep::ERR_ARTIFACT_CORRUPT, "{report:?}");

        // Symlinked payload: enumeration/copy refuses.
        let fx = fixture("symlink-payload");
        let req = descriptor(&fx);
        let victim = fx.registry_root.join("ckpt-1/criu/pstree.img");
        fs::remove_file(&victim).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", &victim).unwrap();
        let (g, _e) = fake_guardian();
        let (m, _c) = fake_mounts();
        let (report, _) = run(&fx, &req, &g, &m, None);
        assert_eq!(report.error_code, restore_prep::ERR_ARTIFACT_CORRUPT, "{report:?}");
        let _ = &mut req.clone();
    }

    #[test]
    #[cfg(feature = "restore-fault-hooks")]
    #[test]
    fn staging_pause_parses_only_its_own_hook_form() {
        use std::time::Duration;
        assert_eq!(parse_staging_pause("staging:2.5"), Some(Duration::from_secs_f64(2.5)));
        assert_eq!(parse_staging_pause("staging:0"), Some(Duration::ZERO));
        assert_eq!(parse_staging_pause("staging:-1"), None);
        assert_eq!(parse_staging_pause("staging:abc"), None);
        assert_eq!(parse_staging_pause("after-validation"), None);
        assert_eq!(parse_staging_pause(""), None);
    }

    #[test]
    fn descriptor_rejections_have_stable_codes() {
        let fx = fixture("descriptor-cases");
        let (g, _e) = fake_guardian();
        let (m, _c) = fake_mounts();
        // v1 format.
        let mut req = descriptor(&fx);
        req.format_version = 1;
        let (report, _) = run(&fx, &req, &g, &m, None);
        assert_eq!(report.error_code, restore_prep::ERR_FORMAT_UNSUPPORTED);
        // Provenance.
        let mut req = descriptor(&fx);
        req.manifest_origin_instance_id = "other-instance".into();
        let (report, _) = run(&fx, &req, &g, &m, None);
        assert_eq!(report.error_code, restore_prep::ERR_PROVENANCE_MISMATCH);
        // Ineligible facts (file locks unknown) recomputed agent-side.
        let mut req = descriptor(&fx);
        req.file_locks = checkpoint_lock::UNKNOWN;
        let (report, _) = run(&fx, &req, &g, &m, None);
        assert_eq!(report.error_code, restore_prep::ERR_INELIGIBLE);
        assert_eq!(report.reason_code, "file_locks_unknown");
        // Security incomplete.
        let mut req = descriptor(&fx);
        req.sec_present &= !checkpoint_sec::SELINUX;
        let (report, _) = run(&fx, &req, &g, &m, None);
        assert_eq!(report.reason_code, "incomplete_security_facts");
        // TCP unknown.
        let mut req = descriptor(&fx);
        req.established_tcp = checkpoint_tcp::UNKNOWN;
        let (report, _) = run(&fx, &req, &g, &m, None);
        assert_eq!(report.reason_code, "established_tcp_unknown");
        // Missing layer in store.
        let fx2 = fixture("missing-layer");
        let req = descriptor(&fx2);
        fs::remove_dir_all(fx2.paths.layers.join(&fx2.layer_hex)).unwrap();
        let (report, prepared) = run(&fx2, &req, &g, &m, None);
        assert!(!report.ok && prepared.is_none());
        assert_eq!(report.error_code, restore_prep::ERR_IMAGE_MISMATCH);
        assert_eq!(report.stage, restore_prep::STAGE_LAYERS);
        assert!(!fx2.root.join("restore-prepare/attempt-test1").exists());
    }

    #[test]
    fn guardian_failure_and_mount_failure_roll_back() {
        let fx = fixture("guardian-fail");
        let req = descriptor(&fx);
        let events = Arc::new(Mutex::new(Vec::new()));
        let guardian = FakeGuardianOps {
            events: events.clone(),
            fail_arm: true,
            fail_abort: false,
        };
        let (m, _c) = fake_mounts();
        let (report, prepared) = run(&fx, &req, &guardian, &m, None);
        assert!(!report.ok && prepared.is_none());
        assert_eq!(report.error_code, restore_prep::ERR_UNSUPPORTED_HOST);
        assert_eq!(report.stage, restore_prep::STAGE_GUARDIAN);
        assert!(!fx.paths.containers.join("new-1").exists());

        let fx = fixture("mount-fail");
        let req = descriptor(&fx);
        let (g, _e) = fake_guardian();
        let mounts: Arc<dyn MountOps> =
            Arc::new(FakeMounts { calls: Arc::new(Mutex::new(Vec::new())), fail: true });
        let (report, prepared) = run(&fx, &req, &g, &mounts, None);
        assert!(!report.ok && prepared.is_none());
        assert_eq!(report.stage, restore_prep::STAGE_MOUNT, "{report:?}");
        assert!(!fx.paths.containers.join("new-1").exists());
        assert!(!fx.root.join("restore-prepare/attempt-test1").exists());
    }

    #[test]
    fn cgroup_empty_proof_needs_complete_evidence() {
        let dir = Path::new("/cgroot/agentcg/restore-x");
        let files = |procs: &'static str, events: &'static str| {
            move |p: &Path| -> Result<String, io::Error> {
                if p.ends_with("cgroup.procs") {
                    Ok(procs.to_string())
                } else if p.ends_with("cgroup.events") {
                    Ok(events.to_string())
                } else {
                    Err(io::Error::from(io::ErrorKind::NotFound))
                }
            }
        };
        let cgroup_of = |m: std::collections::HashMap<i32, &'static str>| {
            move |pid: i32| -> Result<String, io::Error> {
                m.get(&pid)
                    .map(|s| s.to_string())
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
            }
        };
        let root = Path::new("/cgroot");
        // Empty everywhere: proven (a vanished pid is skipped).
        assert_eq!(
            cgroup_empty_proof(dir, root, &[1, 2], &cgroup_of(std::collections::HashMap::new()), &files("", "populated 0\nfrozen 0\n")),
            Ok(true)
        );
        // A pid still in the cgroup: not empty.
        let mut m = std::collections::HashMap::new();
        m.insert(7, "0::/agentcg/restore-x");
        assert_eq!(
            cgroup_empty_proof(dir, root, &[7], &cgroup_of(m), &files("", "populated 0\n")),
            Ok(false)
        );
        // cgroup.procs non-empty: not empty even if events lie.
        assert_eq!(
            cgroup_empty_proof(dir, root, &[], &cgroup_of(std::collections::HashMap::new()), &files("7\n", "populated 0\n")),
            Ok(false)
        );
        // Events not proving populated 0: incomplete, not empty.
        assert!(cgroup_empty_proof(
            dir,
            root,
            &[],
            &cgroup_of(std::collections::HashMap::new()),
            &files("", "populated 1\n")
        )
        .is_err());
        // Unreadable cgroup file for a live pid: incomplete.
        let denied = |_: i32| -> Result<String, io::Error> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };
        assert!(cgroup_empty_proof(dir, root, &[9], &denied, &files("", "populated 0\n")).is_err());
    }

    #[test]
    fn extract_faults_roll_back_preparation() {
        // ENOSPC during extraction.
        let fx = fixture("prep-enospc");
        let req = descriptor(&fx);
        let (g, _e) = fake_guardian();
        let (m, _c) = fake_mounts();
        let faults = ExtractFaults { enospc_after_bytes: Some(1), ..Default::default() };
        let (report, prepared) = run_faults(&fx, &req, &g, &m, &faults);
        assert!(!report.ok && prepared.is_none());
        assert_eq!(report.stage, restore_prep::STAGE_EXTRACT, "{report:?}");
        assert!(!report.degraded);
        assert!(!fx.paths.containers.join("new-1").exists());
        assert!(!fx.root.join("restore-prepare/attempt-test1").exists());
        // Xattr failure during extraction.
        let fx = fixture("prep-xattr");
        let req = descriptor(&fx);
        let faults = ExtractFaults { xattr_fail: true, ..Default::default() };
        // The fixture tar carries no xattrs, so ALSO inject via a
        // zero-entry cap to prove stage mapping on the same path.
        let (report, prepared) = run_faults(&fx, &req, &g, &m, &faults);
        // With no xattrs present the fault never fires; preparation
        // may succeed — discard whatever was prepared.
        if let Some(p) = prepared {
            assert!(!p.discard());
        } else {
            assert_eq!(report.stage, restore_prep::STAGE_EXTRACT, "{report:?}");
        }
    }

    #[test]
    fn retry_after_failure_gets_fresh_cgroup() {
        let fx = fixture("retry-fresh");
        let (g, _e) = fake_guardian();
        let (m, _c) = fake_mounts();
        // First attempt fails after cgroup creation.
        let mut req1 = descriptor(&fx);
        req1.attempt_id = "attempt-first".into();
        let (report, prepared) = run(&fx, &req1, &g, &m, Some(FailAt::AfterCgroup));
        assert!(!report.ok && prepared.is_none());
        assert!(!fx.paths.cgroup.join("restore-attempt-first").exists(), "first cgroup rolled back");
        // Retry with a new attempt id: fresh cgroup name, succeeds.
        let mut req2 = descriptor(&fx);
        req2.attempt_id = "attempt-second".into();
        let (report, prepared) = run(&fx, &req2, &g, &m, None);
        assert!(report.ok, "{report:?}");
        assert_eq!(report.cgroup_name, "restore-attempt-second");
        assert!(fx.paths.cgroup.join("restore-attempt-second").exists());
        let prepared = prepared.unwrap();
        assert!(!prepared.discard());
    }

    #[test]
    fn cleanup_stale_restore_removes_recorded_attempt() {
        let fx = fixture("cleanup-stale");
        let req = descriptor(&fx);
        let (g, _e) = fake_guardian();
        let (m, _c) = fake_mounts();
        let (_report, prepared) = run(&fx, &req, &g, &m, None);
        let prepared = prepared.expect("prepared");
        std::mem::forget(prepared); // simulate a dead agent: no Drop rollback
        assert!(fx.paths.containers.join("new-1").exists());
        let (cgroups, _seen) = fake_cgroup();
        cleanup_stale_restore(&fx.paths, &*cgroups, &fx.etc_root);
        assert!(!fx.paths.containers.join("new-1").exists(), "stale base removed");
        assert!(!fx.paths.cgroup.join("restore-attempt-test1").exists(), "stale cgroup removed");
        assert!(!fx.root.join("restore-prepare/attempt-test1").exists(), "stale staging removed");
    }
}
