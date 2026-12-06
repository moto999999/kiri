//! SELinux container confinement on a Linux host. Where the kernel has
//! SELinux active and `container-selinux` installed (`lxc_contexts`), every
//! container and every `docker exec` runs under `container_t` with a unique
//! Multi-Category Security (MCS) category pair (`s0:cX,cY`), its writable
//! root and private `:Z` mounts carry `container_file_t` with that same MCS
//! pair, and shared `:z` mounts, local volumes, and `/etc` files carry
//! `container_file_t:s0`.
//!
//! What happens on each kind of host:
//!
//! - no SELinux (macOS and Windows VMs, WSL 2, Ubuntu/Debian AppArmor hosts,
//!   or SELinux disabled): nothing changes, nothing is logged. `--security-opt
//!   label=...` and `:z` / `:Z` are validated and kept for inspect without
//!   breaking cross-platform workflows.
//! - SELinux active, but `lxc_contexts` is missing or unreadable (for example
//!   a minimal Fedora/RHEL host without `container-selinux`): one info line in
//!   the log suggesting `container-selinux`, and containers run unconfined.
//! - SELinux active, but this engine may not write thread `attr/exec` (user
//!   namespace or confined caller): one info line in the log, and containers
//!   run unconfined.
//! - SELinux active with `lxc_contexts` and permission to transition: one info
//!   line in the log, `name=selinux` in `docker info` `SecurityOptions`, and
//!   containers get `ProcessLabel` and `MountLabel`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// `statfs.f_type` of `selinuxfs` (`<linux/magic.h>`).
const SELINUX_MAGIC: i64 = 0xf97c_ff8c;

/// Number of MCS categories (`c0`..`c1023`), matching `go-selinux`.
const MCS_CATEGORIES: u16 = 1024;

/// A four-field SELinux security context (`user:role:type:level`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    pub user: String,
    pub role: String,
    pub kind: String,
    pub level: String,
}

impl Context {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut parts = raw.splitn(4, ':');
        let (Some(user), Some(role), Some(kind), Some(level)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!(
                "invalid SELinux context {raw:?}: expected user:role:type:level"
            ));
        };
        validate_ident("user", user)?;
        validate_ident("role", role)?;
        validate_ident("type", kind)?;
        validate_level(level)?;
        Ok(Context {
            user: user.to_owned(),
            role: role.to_owned(),
            kind: kind.to_owned(),
            level: level.to_owned(),
        })
    }
}

impl std::fmt::Display for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}:{}",
            self.user, self.role, self.kind, self.level
        )
    }
}

/// Active container SELinux policy read from `/etc/selinux/<type>/contexts/lxc_contexts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub process: Context,
    pub file: Context,
    pub shared_file: String,
    pub enforcing: bool,
}

/// What this engine found when it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// No SELinux, or disabled.
    Absent,
    /// SELinux active, but `lxc_contexts` is missing or invalid (why).
    NoPolicy(String),
    /// SELinux active, but this engine may not transition processes (why).
    NoPermission(String),
    /// SELinux active with valid container contexts.
    Loaded(Policy),
}

impl Host {
    /// Whether containers are confined under SELinux labels on this host.
    pub fn confines(&self) -> bool {
        matches!(self, Host::Loaded(_))
    }

    pub fn policy(&self) -> Option<&Policy> {
        match self {
            Host::Loaded(p) => Some(p),
            _ => None,
        }
    }
}

static HOST: OnceLock<Host> = OnceLock::new();

/// What `init` found; `Absent` before it ran (and on macOS and Windows).
pub fn host() -> &'static Host {
    HOST.get().unwrap_or(&Host::Absent)
}

/// Shared file context (`system_u:object_r:container_file_t:s0`) when confining.
pub fn shared_file_label() -> Option<&'static str> {
    host().policy().map(|p| p.shared_file.as_str())
}

/// Derives a shared `s0` file context from a container's `mount_label`.
pub fn shared_from_mount(mount_label: &str) -> Option<String> {
    if mount_label.is_empty() {
        return None;
    }
    let ctx = Context::parse(mount_label).ok()?;
    Some(
        Context {
            level: "s0".to_owned(),
            ..ctx
        }
        .to_string(),
    )
}

/// For `docker info`'s `SecurityOptions`, worded as Docker Engine words it.
pub fn info_option() -> Option<&'static str> {
    host().confines().then_some("name=selinux")
}

/// Guest `hostopts` line for the container's process label.
pub fn guest_process_line(label: &str) -> String {
    format!("selinux\t{label}")
}

/// Guest `hostopts` line for the container's private mount label.
pub fn guest_mount_line(label: &str) -> String {
    format!("selinux-mount\t{label}")
}

/// Guest `hostopts` line for the shared file label (`:z`, volumes, `/etc` files).
pub fn guest_shared_line(label: &str) -> String {
    format!("selinux-shared\t{label}")
}

/// Validates a single SELinux identifier (`user`, `role`, `type`, `filetype`):
/// non-empty, `<= 128` bytes, ASCII `[A-Za-z0-9._-]` only (never colons,
/// commas, quotes, slashes, whitespace, or control characters).
pub fn validate_ident(what: &str, val: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 128
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid SELinux {what} {val:?}"));
    }
    Ok(())
}

/// Validates an MLS/MCS level (`s0`, `s0:c12,c34`, `s0-s0:c0.c1023`):
/// non-empty, `<= 128` bytes, ASCII `[A-Za-z0-9._:,-]` only, with non-empty
/// colon and comma segments so quotes, `=`, whitespace, slashes, and control
/// characters can never enter a `context="..."` mount option.
pub fn validate_level(val: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 128
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b',' | b'-'))
        || val.starts_with([':', ',', '-'])
        || val.ends_with([':', ',', '-'])
        || val.split(':').any(str::is_empty)
        || val.split(',').any(str::is_empty)
    {
        return Err(format!("invalid SELinux level {val:?}"));
    }
    Ok(())
}

/// Parsed `--security-opt label=...` (`label:` too) settings.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LabelOpts {
    pub disabled: bool,
    pub user: Option<String>,
    pub role: Option<String>,
    pub kind: Option<String>,
    pub level: Option<String>,
    pub filetype: Option<String>,
}

impl LabelOpts {
    /// Whether an explicit process label component (`user`, `role`, `type`, `level`)
    /// was requested, overriding `--privileged` / `--ipc=host` / `--pid=host` defaults.
    pub fn has_process_override(&self) -> bool {
        self.user.is_some() || self.role.is_some() || self.kind.is_some() || self.level.is_some()
    }
}

/// Parses and validates all `label=` / `label:` entries in `security_opt`
/// (in order, so later entries override earlier ones).
pub fn parse_label_opts(security_opt: &[String]) -> Result<LabelOpts, String> {
    let mut out = LabelOpts::default();
    for raw in security_opt {
        let Some(rest) = raw
            .strip_prefix("label=")
            .or_else(|| raw.strip_prefix("label:"))
        else {
            continue;
        };
        if rest == "disable" {
            out = LabelOpts {
                disabled: true,
                ..LabelOpts::default()
            };
            continue;
        }
        let Some((key, val)) = rest.split_once(':') else {
            return Err(format!(
                "invalid --security-opt label option {raw:?}: expected disable or user/role/type/level/filetype:<value>"
            ));
        };
        match key {
            "user" => {
                validate_ident("user", val)?;
                out.disabled = false;
                out.user = Some(val.to_owned());
            }
            "role" => {
                validate_ident("role", val)?;
                out.disabled = false;
                out.role = Some(val.to_owned());
            }
            "type" => {
                validate_ident("type", val)?;
                out.disabled = false;
                out.kind = Some(val.to_owned());
            }
            "level" => {
                validate_level(val)?;
                out.disabled = false;
                out.level = Some(val.to_owned());
            }
            "filetype" => {
                validate_ident("filetype", val)?;
                out.disabled = false;
                out.filetype = Some(val.to_owned());
            }
            _ => {
                return Err(format!(
                    "invalid --security-opt label option {raw:?}: unknown directive {key:?} (expected disable, user, role, type, level, or filetype)"
                ));
            }
        }
    }
    Ok(out)
}

/// Extracts `(c1, c2)` (normalised `c1 < c2 < 1024`) from a full SELinux
/// context (`system_u:system_r:container_t:s0:c12,c34`) or MCS level (`s0:c12,c34`).
pub fn parse_mcs_pair(s: &str) -> Option<(u16, u16)> {
    let cats = match s.splitn(4, ':').nth(3) {
        Some(level) => level.strip_prefix("s0:")?,
        None => s.strip_prefix("s0:")?,
    };
    let (a, b) = cats.split_once(',')?;
    if b.contains(',') {
        return None;
    }
    let c1: u16 = a.strip_prefix('c')?.parse().ok()?;
    let c2: u16 = b.strip_prefix('c')?.parse().ok()?;
    if c1 == c2 || c1 >= MCS_CATEGORIES || c2 >= MCS_CATEGORIES {
        return None;
    }
    Some((c1.min(c2), c1.max(c2)))
}

/// Reference-counted pool of active MCS `(c1, c2)` category pairs (`0 <= c1 < c2 < 1024`).
#[derive(Debug, Default)]
pub struct McsPool {
    in_use: HashMap<(u16, u16), usize>,
    seed: u64,
}

impl McsPool {
    pub fn new() -> Self {
        Self::default()
    }

    fn next_u64(&mut self) -> u64 {
        if self.seed == 0 {
            use std::hash::{BuildHasher, Hasher};
            let h = std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish();
            self.seed = if h == 0 { 0x9e37_79b9_7f4a_7c15 } else { h };
        }
        // SplitMix64 step for fast uniform category probing.
        self.seed = self.seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Allocates an unused `(c1, c2)` pair and returns `"s0:c<c1>,c<c2>"`.
    pub fn alloc(&mut self) -> Result<String, String> {
        let total = (MCS_CATEGORIES as usize * (MCS_CATEGORIES as usize - 1)) / 2;
        if self.in_use.len() >= total {
            return Err("all SELinux MCS category pairs are in use".into());
        }
        for _ in 0..128 {
            let r = self.next_u64();
            let a = (r as u16) % MCS_CATEGORIES;
            let b = ((r >> 16) as u16) % MCS_CATEGORIES;
            if a == b {
                continue;
            }
            let pair = (a.min(b), a.max(b));
            if !self.in_use.contains_key(&pair) {
                self.in_use.insert(pair, 1);
                return Ok(format!("s0:c{},c{}", pair.0, pair.1));
            }
        }
        for c1 in 0..MCS_CATEGORIES {
            for c2 in (c1 + 1)..MCS_CATEGORIES {
                let pair = (c1, c2);
                if !self.in_use.contains_key(&pair) {
                    self.in_use.insert(pair, 1);
                    return Ok(format!("s0:c{},c{}", pair.0, pair.1));
                }
            }
        }
        Err("all SELinux MCS category pairs are in use".into())
    }

    /// Reserves `label`'s MCS pair (if it has one).
    #[cfg(test)]
    pub fn reserve(&mut self, label: &str) {
        if let Some(pair) = parse_mcs_pair(label) {
            *self.in_use.entry(pair).or_insert(0) += 1;
        }
    }

    /// Releases one reference to `label`'s MCS pair (if it has one).
    pub fn release(&mut self, label: &str) {
        if let Some(pair) = parse_mcs_pair(label)
            && let Some(n) = self.in_use.get_mut(&pair)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.in_use.remove(&pair);
            }
        }
    }

    /// Reserves the MCS pair(s) held by one container's `(process_label, mount_label)`
    /// without double-counting when both labels carry the same MCS pair.
    pub fn reserve_container(&mut self, process_label: &str, mount_label: &str) {
        let p = parse_mcs_pair(process_label);
        let m = parse_mcs_pair(mount_label);
        if let Some(pair) = p {
            *self.in_use.entry(pair).or_insert(0) += 1;
        }
        if let Some(pair) = m
            && Some(pair) != p
        {
            *self.in_use.entry(pair).or_insert(0) += 1;
        }
    }

    /// Releases the MCS pair(s) held by one container's `(process_label, mount_label)`.
    pub fn release_container(&mut self, process_label: &str, mount_label: &str) {
        let p = parse_mcs_pair(process_label);
        let m = parse_mcs_pair(mount_label);
        if p.is_some() {
            self.release(process_label);
        }
        if m.is_some() && m != p {
            self.release(mount_label);
        }
    }

    #[cfg(test)]
    pub fn is_reserved(&self, c1: u16, c2: u16) -> bool {
        let pair = (c1.min(c2), c1.max(c2));
        self.in_use.get(&pair).copied().unwrap_or(0) > 0
    }
}

fn global_pool() -> &'static Mutex<McsPool> {
    static POOL: OnceLock<Mutex<McsPool>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(McsPool::new()))
}

pub fn reserve_container_labels(process_label: &str, mount_label: &str) {
    global_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .reserve_container(process_label, mount_label);
}

pub fn release_container_labels(process_label: &str, mount_label: &str) {
    global_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .release_container(process_label, mount_label);
}

/// Whether `:z` / `:Z` bind-mount relabelling will run for a container with
/// `security_opt` and `unconfined_by_mode` on `host` (matching
/// `opencontainers/selinux` `label.Relabel`, which is a no-op when SELinux is
/// disabled or the container's `MountLabel` is empty).
pub fn relabel_active(security_opt: &[String], unconfined_by_mode: bool, host: &Host) -> bool {
    host.confines()
        && parse_label_opts(security_opt).is_ok_and(|opts| {
            !opts.disabled && (!unconfined_by_mode || opts.has_process_override())
        })
}

/// Whether `:z` / `:Z` bind-mount relabelling will run on [`host()`].
pub fn host_relabels(security_opt: &[String], unconfined_by_mode: bool) -> bool {
    relabel_active(security_opt, unconfined_by_mode, host())
}

/// Computes `(process_label, mount_label)` for a new container.
///
/// Always validates `security_opt` `label=...` syntax even when `!host.confines()`,
/// returning `(None, None)` on non-SELinux hosts. When `unconfined_by_mode` is
/// true (`--privileged`, `--ipc=host`, or `--pid=host`), defaults to `(None, None)`
/// unless the user explicitly passed `label=user/role/type/level:...`.
pub fn labels_for_in(
    security_opt: &[String],
    unconfined_by_mode: bool,
    host: &Host,
    pool: &mut McsPool,
) -> Result<(Option<String>, Option<String>), String> {
    let opts = parse_label_opts(security_opt)?;
    let Some(policy) = host.policy() else {
        return Ok((None, None));
    };
    if opts.disabled || (unconfined_by_mode && !opts.has_process_override()) {
        return Ok((None, None));
    }
    let (level, allocated_pair) = match opts.level {
        Some(lvl) => (lvl, false),
        None => (pool.alloc()?, true),
    };
    let pcon = Context {
        user: opts
            .user
            .clone()
            .unwrap_or_else(|| policy.process.user.clone()),
        role: opts.role.unwrap_or_else(|| policy.process.role.clone()),
        kind: opts.kind.unwrap_or_else(|| policy.process.kind.clone()),
        level: level.clone(),
    };
    let fcon = Context {
        user: opts.user.unwrap_or_else(|| policy.file.user.clone()),
        // Files keep `object_r` (`policy.file.role`), matching `go-selinux`.
        role: policy.file.role.clone(),
        kind: opts.filetype.unwrap_or_else(|| policy.file.kind.clone()),
        level,
    };
    let (p_str, m_str) = (pcon.to_string(), fcon.to_string());
    if !allocated_pair {
        pool.reserve_container(&p_str, &m_str);
    }
    Ok((Some(p_str), Some(m_str)))
}

/// Computes `(process_label, mount_label)` against the active [`host()`] and global MCS pool.
pub fn labels_for(
    security_opt: &[String],
    unconfined_by_mode: bool,
) -> Result<(Option<String>, Option<String>), String> {
    let mut pool = global_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    labels_for_in(security_opt, unconfined_by_mode, host(), &mut pool)
}

/// System paths that `:z` and `:Z` must never relabel when SELinux is active,
/// matching `opencontainers/selinux` (`excludePaths` in `selinux_linux.go`)
/// while allowing subdirectories such as `/home/alice/data`, `/tmp/work`, or
/// `/var/tmp/build`.
const FORBIDDEN_RELABEL_TARGETS: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/etc/passwd",
    "/etc/pki",
    "/etc/shadow",
    "/home",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/media",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/usr/bin",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libx32",
    "/usr/sbin",
    "/var",
    "/var/lib",
    "/var/lib/kiri",
    "/var/log",
    "/var/run",
];

fn lexical_clean(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts: Vec<Component<'_>> = Vec::new();
    let mut is_abs = false;
    for c in path.components() {
        match c {
            Component::RootDir => {
                is_abs = true;
                parts.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                } else if !is_abs {
                    parts.push(c);
                }
            }
            Component::Normal(_) | Component::Prefix(_) => parts.push(c),
        }
    }
    let mut out = PathBuf::new();
    if is_abs {
        out.push("/");
    }
    for p in parts {
        out.push(p.as_os_str());
    }
    out
}

fn resolve_deepest(path: &Path) -> PathBuf {
    let cur = lexical_clean(path);
    let mut prefix = cur.clone();
    let mut tail = Vec::new();
    while prefix != Path::new("/") {
        if std::fs::symlink_metadata(&prefix).is_ok() {
            break;
        }
        let Some(name) = prefix.file_name().map(std::ffi::OsStr::to_os_string) else {
            break;
        };
        tail.push(name);
        if !prefix.pop() {
            break;
        }
    }
    match std::fs::canonicalize(&prefix) {
        Ok(mut real) => {
            for comp in tail.into_iter().rev() {
                real.push(comp);
            }
            real
        }
        Err(_) => cur,
    }
}

fn is_forbidden_relabel(p: &Path) -> bool {
    let Some(s) = p.to_str() else { return false };
    FORBIDDEN_RELABEL_TARGETS.contains(&s)
}

/// Guards `:z` / `:Z` bind-mount sources so `/` and top-level system directories
/// (directly or via symlinks) are refused before relabelling.
pub fn check_relabel_source(src: &str, root: &Path) -> Result<(), String> {
    if !src.starts_with('/') {
        return Err(format!(
            "invalid mount source {src}: must be an absolute path"
        ));
    }
    let lex = lexical_clean(Path::new(src));
    if is_forbidden_relabel(&lex) {
        return Err(format!("SELinux relabelling of {src} is not allowed"));
    }
    let base = if root == Path::new("/") {
        PathBuf::from("/")
    } else {
        std::fs::canonicalize(root).unwrap_or_else(|_| lexical_clean(root))
    };
    let on_disk = if root == Path::new("/") {
        PathBuf::from(src)
    } else {
        base.join(src.trim_start_matches('/'))
    };
    let resolved = resolve_deepest(&on_disk);
    let rel_to_root = if base == Path::new("/") {
        resolved
    } else if let Ok(stripped) = resolved.strip_prefix(&base) {
        Path::new("/").join(stripped)
    } else {
        return Err(format!("SELinux relabelling of {src} is not allowed"));
    };
    // On macOS `/tmp`, `/var`, and `/etc` symlink into `/private/...`; check
    // `/private/<dir>` exact top-level roots too while allowing `/private/tmp/x`.
    let mapped = rel_to_root
        .to_str()
        .and_then(|s| s.strip_prefix("/private"))
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        .map(|rest| {
            if rest.is_empty() {
                PathBuf::from("/")
            } else {
                PathBuf::from(rest)
            }
        });
    if is_forbidden_relabel(&rel_to_root) || mapped.as_deref().is_some_and(is_forbidden_relabel) {
        return Err(format!("SELinux relabelling of {src} is not allowed"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn is_selinuxfs(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `st` is zeroed plain data and `c` is a valid NUL-terminated path.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: statfs writes into `st`.
    unsafe { libc::statfs(c.as_ptr(), &mut st) == 0 && st.f_type as i64 == SELINUX_MAGIC }
}

#[cfg(not(target_os = "linux"))]
fn is_selinuxfs(_path: &Path) -> bool {
    false
}

/// Reads `<root>/sys/fs/selinux/enforce`, returning `Some(true)` for enforcing
/// (`1`), `Some(false)` for permissive (`0`), or `None` when SELinux is absent.
pub fn enforce_mode(root: &Path) -> Option<bool> {
    let selinux_dir = root.join("sys/fs/selinux");
    if root == Path::new("/") && !is_selinuxfs(&selinux_dir) {
        return None;
    }
    let raw = std::fs::read_to_string(selinux_dir.join("enforce")).ok()?;
    match raw.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// Parses `SELINUXTYPE=` from `/etc/selinux/config` text (defaulting to `"targeted"`).
pub fn parse_selinux_type(config_text: &str) -> String {
    for line in config_text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() == "SELINUXTYPE" {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty()
                && val.len() <= 64
                && val
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return val.to_owned();
            }
        }
    }
    "targeted".to_owned()
}

/// Parses `process` and `file` contexts from `lxc_contexts` text.
pub fn parse_lxc_contexts(text: &str) -> Result<(Context, Context), String> {
    let mut process = None;
    let mut file = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let val = v.trim().trim_matches('"').trim();
        match k.trim() {
            "process" => process = Some(Context::parse(val)?),
            "file" => file = Some(Context::parse(val)?),
            _ => {}
        }
    }
    let process = process.ok_or_else(|| "lxc_contexts has no `process` entry".to_owned())?;
    let file = file.ok_or_else(|| "lxc_contexts has no `file` entry".to_owned())?;
    Ok((process, file))
}

/// Checks whether this process is barred from setting child SELinux execution labels.
pub fn may_not_transition(root: &Path) -> Option<String> {
    let uid_map = std::fs::read_to_string(root.join("proc/self/uid_map")).unwrap_or_default();
    if !uid_map.is_empty()
        && uid_map.split_whitespace().collect::<Vec<_>>() != ["0", "0", "4294967295"]
    {
        return Some("the engine runs in a user namespace".into());
    }
    let candidates = [
        root.join("proc/thread-self/attr/selinux/exec"),
        root.join("proc/thread-self/attr/exec"),
        root.join("proc/self/attr/selinux/exec"),
        root.join("proc/self/attr/exec"),
    ];
    let mut last_denied = None;
    for attr in &candidates {
        match std::fs::OpenOptions::new().write(true).open(attr) {
            Ok(_) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    || matches!(
                        e.raw_os_error(),
                        Some(libc::EACCES | libc::EPERM | libc::EROFS)
                    ) =>
            {
                last_denied = Some(format!("{}: {e}", attr.display()));
                break;
            }
            Err(_) => return None,
        }
    }
    last_denied.or_else(|| Some("procfs SELinux exec attribute is unavailable".into()))
}

/// Detects SELinux state under `root` (`/` in production, or a mock root in tests).
pub fn start(root: &Path) -> Host {
    let Some(enforcing) = enforce_mode(root) else {
        return Host::Absent;
    };
    let cfg = std::fs::read_to_string(root.join("etc/selinux/config")).unwrap_or_default();
    let policy_type = parse_selinux_type(&cfg);
    let lxc_path = root
        .join("etc/selinux")
        .join(&policy_type)
        .join("contexts/lxc_contexts");
    let lxc_text = match std::fs::read_to_string(&lxc_path) {
        Ok(t) => t,
        Err(e) => return Host::NoPolicy(format!("{}: {e}", lxc_path.display())),
    };
    let (process, file) = match parse_lxc_contexts(&lxc_text) {
        Ok(pair) => pair,
        Err(why) => return Host::NoPolicy(format!("{}: {why}", lxc_path.display())),
    };
    if let Some(why) = may_not_transition(root) {
        return Host::NoPermission(why);
    }
    let shared_file = Context {
        level: "s0".to_owned(),
        ..file.clone()
    }
    .to_string();
    Host::Loaded(Policy {
        process,
        file,
        shared_file,
        enforcing,
    })
}

/// At engine start, on a Linux host: detects SELinux policy and logs once.
#[cfg(target_os = "linux")]
pub fn init() -> &'static Host {
    let t0 = std::time::Instant::now();
    let h = start(Path::new("/"));
    match &h {
        Host::Absent => {}
        Host::NoPolicy(why) => crate::diag::info!(
            "SELinux is enabled, but container policy was not found (install container-selinux): containers run without SELinux confinement",
            reason = why
        ),
        Host::NoPermission(why) => crate::diag::info!(
            "SELinux is enabled, but this engine may not transition processes: containers run without SELinux confinement",
            reason = why
        ),
        Host::Loaded(policy) => crate::diag::info!(
            format!(
                "SELinux: containers run under {} ({})",
                policy.process.kind,
                if policy.enforcing {
                    "enforcing"
                } else {
                    "permissive"
                }
            ),
            ms = t0.elapsed().as_millis()
        ),
    }
    let _ = HOST.set(h);
    host()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(o: &[&str]) -> Vec<String> {
        o.iter().map(|s| s.to_string()).collect()
    }

    fn loaded_host(enforcing: bool) -> Host {
        let (process, file) = parse_lxc_contexts(
            "process = \"system_u:system_r:container_t:s0\"\nfile = \"system_u:object_r:container_file_t:s0\"\n",
        )
        .unwrap();
        let shared_file = file.to_string();
        Host::Loaded(Policy {
            process,
            file,
            shared_file,
            enforcing,
        })
    }

    #[test]
    fn selinux_config_and_lxc_contexts_parse_cleanly() {
        assert_eq!(parse_selinux_type(""), "targeted");
        assert_eq!(
            parse_selinux_type("# comment\nSELINUX=enforcing\nSELINUXTYPE = \"mls\" # inline\n"),
            "mls"
        );
        assert_eq!(
            parse_selinux_type("SELINUXTYPE=../../etc/passwd\n"),
            "targeted",
            "path traversal falls back safely to targeted"
        );

        let text = "# Fedora container-selinux\ncontent = \"system_u:object_r:virt_var_lib_t:s0\"\nprocess = \"system_u:system_r:container_t:s0\"\nfile = \"system_u:object_r:container_file_t:s0\"\n";
        let (proc_ctx, file_ctx) = parse_lxc_contexts(text).unwrap();
        assert_eq!(proc_ctx.to_string(), "system_u:system_r:container_t:s0");
        assert_eq!(
            file_ctx.to_string(),
            "system_u:object_r:container_file_t:s0"
        );

        assert!(parse_lxc_contexts("process = \"system_u:system_r:container_t:s0\"\n").is_err());
        assert!(parse_lxc_contexts("file = \"system_u:object_r:container_file_t:s0\"\n").is_err());
        assert!(
            parse_lxc_contexts(
                "process = \"bad\"\nfile = \"system_u:object_r:container_file_t:s0\"\n"
            )
            .is_err()
        );
    }

    #[test]
    fn label_security_opts_validate_and_prevent_context_injection() {
        let mut pool = McsPool::new();
        let on = loaded_host(true);

        // Default container gets container_t and container_file_t with matching unique MCS pair.
        let (p1, m1) = labels_for_in(&opts(&[]), false, &on, &mut pool).unwrap();
        let (p2, m2) = labels_for_in(&opts(&[]), false, &on, &mut pool).unwrap();
        let (p1, m1) = (p1.unwrap(), m1.unwrap());
        let (p2, m2) = (p2.unwrap(), m2.unwrap());
        assert!(p1.starts_with("system_u:system_r:container_t:s0:c"), "{p1}");
        assert!(
            m1.starts_with("system_u:object_r:container_file_t:s0:c"),
            "{m1}"
        );
        assert_eq!(parse_mcs_pair(&p1), parse_mcs_pair(&m1));
        assert_ne!(
            parse_mcs_pair(&p1),
            parse_mcs_pair(&p2),
            "each container gets a distinct MCS pair"
        );
        assert_ne!(m1, m2);

        // Disable (both `=` and `:`) runs unconfined.
        assert_eq!(
            labels_for_in(&opts(&["label=disable"]), false, &on, &mut pool).unwrap(),
            (None, None)
        );
        assert_eq!(
            labels_for_in(&opts(&["label:disable"]), false, &on, &mut pool).unwrap(),
            (None, None)
        );

        // Component overrides match go-selinux (`role` stays `object_r` on files).
        let (p, m) = labels_for_in(
            &opts(&[
                "label=user:unconfined_u",
                "label:role:unconfined_r",
                "label=type:spc_t",
                "label=filetype:container_ro_file_t",
                "label=level:s0:c10,c20",
            ]),
            false,
            &on,
            &mut pool,
        )
        .unwrap();
        assert_eq!(
            p.as_deref(),
            Some("unconfined_u:unconfined_r:spc_t:s0:c10,c20")
        );
        assert_eq!(
            m.as_deref(),
            Some("unconfined_u:object_r:container_ro_file_t:s0:c10,c20")
        );
        assert!(pool.is_reserved(10, 20));

        // `--privileged` / `--ipc=host` defaults to unconfined unless an explicit process label override is given.
        assert_eq!(
            labels_for_in(&opts(&[]), true, &on, &mut pool).unwrap(),
            (None, None)
        );
        let (priv_p, priv_m) = labels_for_in(
            &opts(&["label=type:spc_t", "label=level:s0:c3,c4"]),
            true,
            &on,
            &mut pool,
        )
        .unwrap();
        assert_eq!(priv_p.as_deref(), Some("system_u:system_r:spc_t:s0:c3,c4"));
        assert_eq!(
            priv_m.as_deref(),
            Some("system_u:object_r:container_file_t:s0:c3,c4")
        );

        // Non-SELinux hosts still validate syntax so typos/injections fail with 400, while returning (None, None).
        for off in [
            Host::Absent,
            Host::NoPolicy("missing".into()),
            Host::NoPermission("denied".into()),
        ] {
            assert_eq!(
                labels_for_in(&opts(&["label=type:spc_t"]), false, &off, &mut pool).unwrap(),
                (None, None)
            );
            assert_eq!(
                labels_for_in(&opts(&["label=disable"]), false, &off, &mut pool).unwrap(),
                (None, None)
            );
            assert!(labels_for_in(&opts(&["label=bogus:val"]), false, &off, &mut pool).is_err());
        }

        // Injection and malformed label options are rejected.
        for bad in [
            "label=",
            "label=foo",
            "label=bogus:x",
            "label=type:",
            "label=type:spc_t,ro",
            "label=type:spc_t:s0",
            "label=type:spc_t\",exec",
            "label=user:sys:u",
            "label=role:sys,r",
            "label=filetype:bad/type",
            "label=level:",
            "label=level:s0\",suid",
            "label=level:s0,uid=0",
            "label=level:s0,",
            "label=level:,c1",
            "label=level:s0:c1\nc2",
            "label=type:has space",
        ] {
            assert!(
                labels_for_in(&opts(&[bad]), false, &on, &mut pool).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn mcs_pool_reserves_refcounts_and_releases_pairs() {
        let mut pool = McsPool::new();
        let p = "system_u:system_r:container_t:s0:c7,c42";
        let m = "system_u:object_r:container_file_t:s0:c7,c42";
        assert_eq!(parse_mcs_pair(p), Some((7, 42)));
        assert_eq!(parse_mcs_pair("s0:c42,c7"), Some((7, 42)));
        assert_eq!(
            parse_mcs_pair("system_u:object_r:container_file_t:s0"),
            None
        );
        assert_eq!(parse_mcs_pair("s0:c5,c5"), None);
        assert_eq!(parse_mcs_pair("s0:c0,c1024"), None);

        // Two containers sharing the same MCS pair keep it reserved until both are removed.
        pool.reserve_container(p, m);
        pool.reserve_container(p, m);
        assert!(pool.is_reserved(7, 42));
        pool.release_container(p, m);
        assert!(pool.is_reserved(7, 42), "still held by second container");
        pool.release_container(p, m);
        assert!(!pool.is_reserved(7, 42), "freed once last container goes");
    }

    #[test]
    fn start_classifies_absent_no_policy_no_permission_and_loaded() {
        let base = std::env::temp_dir().join(format!("kiri-selinux-detect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        // 1. Absent when /sys/fs/selinux/enforce is missing.
        let r_absent = base.join("absent");
        std::fs::create_dir_all(&r_absent).unwrap();
        assert_eq!(start(&r_absent), Host::Absent);

        // 2. NoPolicy when enforce=1 but lxc_contexts is missing (minimal Fedora without container-selinux).
        let r_nopol = base.join("nopol");
        std::fs::create_dir_all(r_nopol.join("sys/fs/selinux")).unwrap();
        std::fs::write(r_nopol.join("sys/fs/selinux/enforce"), "1\n").unwrap();
        let h_nopol = start(&r_nopol);
        assert!(!h_nopol.confines());
        assert!(matches!(h_nopol, Host::NoPolicy(_)), "{h_nopol:?}");

        // 3. NoPermission when running in a non-initial user namespace.
        let r_userns = base.join("userns");
        std::fs::create_dir_all(r_userns.join("sys/fs/selinux")).unwrap();
        std::fs::write(r_userns.join("sys/fs/selinux/enforce"), "1\n").unwrap();
        std::fs::create_dir_all(r_userns.join("etc/selinux/targeted/contexts")).unwrap();
        std::fs::write(
            r_userns.join("etc/selinux/targeted/contexts/lxc_contexts"),
            "process = \"system_u:system_r:container_t:s0\"\nfile = \"system_u:object_r:container_file_t:s0\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(r_userns.join("proc/self")).unwrap();
        std::fs::write(r_userns.join("proc/self/uid_map"), "0 100000 65536\n").unwrap();
        let h_userns = start(&r_userns);
        assert!(!h_userns.confines());
        assert!(
            matches!(h_userns, Host::NoPermission(ref w) if w.contains("user namespace")),
            "{h_userns:?}"
        );

        // 4. Loaded when enforce=1 (or 0), lxc_contexts valid, host uid_map, and writable attr/selinux/exec.
        let r_loaded = base.join("loaded");
        std::fs::create_dir_all(r_loaded.join("sys/fs/selinux")).unwrap();
        std::fs::write(r_loaded.join("sys/fs/selinux/enforce"), "0\n").unwrap();
        std::fs::create_dir_all(r_loaded.join("etc/selinux/custom/contexts")).unwrap();
        std::fs::write(
            r_loaded.join("etc/selinux/config"),
            "SELINUX=permissive\nSELINUXTYPE=custom\n",
        )
        .unwrap();
        std::fs::write(
            r_loaded.join("etc/selinux/custom/contexts/lxc_contexts"),
            "process = \"system_u:system_r:container_t:s0\"\nfile = \"system_u:object_r:container_file_t:s0\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(r_loaded.join("proc/thread-self/attr/selinux")).unwrap();
        std::fs::write(r_loaded.join("proc/thread-self/attr/selinux/exec"), "").unwrap();
        std::fs::create_dir_all(r_loaded.join("proc/self")).unwrap();
        std::fs::write(
            r_loaded.join("proc/self/uid_map"),
            "         0          0 4294967295\n",
        )
        .unwrap();
        let h_loaded = start(&r_loaded);
        assert!(h_loaded.confines());
        let Host::Loaded(pol) = h_loaded else {
            panic!("expected Loaded")
        };
        assert!(!pol.enforcing);
        assert_eq!(pol.process.to_string(), "system_u:system_r:container_t:s0");
        assert_eq!(pol.shared_file, "system_u:object_r:container_file_t:s0");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn relabel_source_guard_blocks_system_roots_and_symlinks_while_allowing_subdirs() {
        let root = std::env::temp_dir().join(format!("kiri-relabel-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(root.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        std::fs::create_dir_all(root.join("home/alice/project")).unwrap();
        std::fs::create_dir_all(root.join("opt/app")).unwrap();
        std::fs::create_dir_all(root.join("tmp/work")).unwrap();
        std::fs::create_dir_all(root.join("var/tmp/data")).unwrap();
        std::os::unix::fs::symlink(root.join("etc"), root.join("tmp/link_to_etc")).unwrap();

        for bad in [
            "/",
            "/etc",
            "/etc/passwd",
            "/etc/pki",
            "/etc/shadow",
            "/usr",
            "/var",
            "/var/log",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/boot",
            "/proc",
            "/sys",
            "/dev",
            "/run",
            "/home",
            "/root",
            "/opt",
            "/srv",
            "/media",
            "/tmp",
            "/var/lib/kiri",
            "/tmp/../etc",
            "/tmp/link_to_etc",
        ] {
            assert!(
                check_relabel_source(bad, &root).is_err(),
                "{bad} must be refused"
            );
        }

        for ok in [
            "/home/alice",
            "/home/alice/project",
            "/opt/app",
            "/tmp/work",
            "/var/tmp/data",
        ] {
            check_relabel_source(ok, &root)
                .unwrap_or_else(|e| panic!("{ok} should be allowed: {e}"));
        }

        let loaded = Host::Loaded(Policy {
            enforcing: true,
            process: Context::parse("system_u:system_r:container_t:s0").unwrap(),
            file: Context::parse("system_u:object_r:container_file_t:s0").unwrap(),
            shared_file: "system_u:object_r:container_file_t:s0".into(),
        });
        assert!(!relabel_active(&[], false, &Host::Absent));
        assert!(relabel_active(&[], false, &loaded));
        assert!(!relabel_active(&["label=disable".into()], false, &loaded));
        assert!(!relabel_active(&[], true, &loaded));
        assert!(relabel_active(&["label=type:spc_t".into()], true, &loaded));

        let _ = std::fs::remove_dir_all(&root);
    }
}
