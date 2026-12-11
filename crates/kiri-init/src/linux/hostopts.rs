//! HostConfig settings applied when a container starts, from the `opts`
//! lines of `Run` and `Exec`: resource limits (`--ulimit`), sysctls,
//! devices and device rules, supplementary groups (`--group-add`), and the
//! AppArmor profile on a Linux host that has AppArmor. The
//! daemon has checked them already; this side refuses anything malformed
//! rather than trusting it.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

use kiri_proto::StrList;

use super::devices::{self, Rule};
use super::sys;

/// Which namespace a sysctl is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ns {
    Net,
    Ipc,
    Uts,
}

#[derive(Debug)]
pub struct Sysctl {
    pub ns: Ns,
    /// Relative to /proc/sys.
    pub path: String,
    pub value: String,
}

#[derive(Debug)]
pub struct Device {
    pub host: String,
    pub container: String,
    pub perms: String,
}

/// A device node to make in the container, worked out before clone.
#[derive(Debug)]
pub struct Node {
    /// Relative to the container root.
    pub target: CString,
    /// File type and permission bits, as on the host's node.
    pub mode: libc::mode_t,
    pub major: u32,
    pub minor: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Container IPC namespace mode (`--ipc`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum IpcMode {
    #[default]
    Private,
    Shareable,
    Host,
    None,
    Container(String),
}

#[derive(Debug, Default)]
pub struct HostOpts {
    /// (RLIMIT_* resource, soft, hard); u64::MAX is unlimited.
    pub rlimits: Vec<(u32, u64, u64)>,
    pub sysctls: Vec<Sysctl>,
    pub devices: Vec<Device>,
    pub rules: Vec<Rule>,
    /// `--group-add`: names (looked up in the container's /etc/group) or ids.
    pub groups: Vec<String>,
    /// `MaskedPaths` and `ReadonlyPaths` when the API set them; `None` keeps
    /// the default (Docker's lists, or nothing for a privileged container).
    pub masked: Option<Vec<CString>>,
    pub readonly: Option<Vec<CString>>,
    /// `--cgroupns host`: share the agent's cgroup namespace instead of
    /// unsharing one rooted at the container's cgroup.
    pub cgroupns_host: bool,
    /// `--ipc`: `Private` by default.
    pub ipc: IpcMode,
    /// `--uts host`: share the agent's UTS namespace instead of unsharing one.
    pub uts_host: bool,
    /// Timer slack (`timerslack_ns`, in nanoseconds) applied to the container's
    /// init process so high-frequency background pollers coalesce cleanly (#989).
    pub timer_slack_ns: Option<u64>,
    /// Keep `/dev/loopN` and `/dev/loopNpM` block nodes in the machine's `/dev`
    /// tmpfs synced with `/sys/class/block` on kernel uevents (#977).
    pub devsync_loop: bool,
    /// The AppArmor profile the process runs under (see `apparmor`); none
    /// leaves it as the agent is.
    pub apparmor: Option<String>,
    /// SELinux process execution label (`system_u:system_r:container_t:s0:cX,cY`).
    pub selinux: Option<String>,
    /// SELinux private mount label (`system_u:object_r:container_file_t:s0:cX,cY`).
    pub selinux_mount: Option<String>,
    /// SELinux shared file label (`system_u:object_r:container_file_t:s0`).
    pub selinux_shared: Option<String>,
    /// CRI cgroup v2 unified entries (`memory.high`, `memory.oom.group`,
    /// …) written into the container cgroup at start (M2.6c).
    pub unified: Vec<(String, String)>,
    /// CRI oom_score_adj written to the container init's
    /// `/proc/self/oom_score_adj` before exec (M2.6c).
    pub oom_score_adj: Option<i32>,
}

fn bad(line: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("bad host option {line:?}"))
}

pub fn parse(list: StrList<'_>) -> io::Result<HostOpts> {
    let mut o = HostOpts::default();
    for line in list.iter() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["rlimit", res, soft, hard] => {
                let n = |s: &str| s.parse::<u64>().map_err(|_| bad(line));
                let res: u32 = res.parse().map_err(|_| bad(line))?;
                if res > 15 {
                    return Err(bad(line));
                }
                o.rlimits.push((res, n(soft)?, n(hard)?));
            }
            ["sysctl", ns, path, value] => {
                let ns = match *ns {
                    "net" => Ns::Net,
                    "ipc" => Ns::Ipc,
                    "uts" => Ns::Uts,
                    _ => return Err(bad(line)),
                };
                let first = path.split('/').next().unwrap_or("");
                let allowed = match ns {
                    Ns::Net => first == "net",
                    Ns::Ipc => (first == "kernel" && path.split('/').count() == 2) || path.starts_with("fs/mqueue/"),
                    Ns::Uts => *path == "kernel/domainname",
                };
                if !allowed || path.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
                    return Err(bad(line));
                }
                o.sysctls.push(Sysctl { ns, path: (*path).to_owned(), value: (*value).to_owned() });
            }
            ["device", host, container, perms] => {
                for p in [host, container] {
                    if !p.starts_with('/') || p.split('/').any(|c| c == "..") {
                        return Err(bad(line));
                    }
                }
                devices::access_bits(perms).ok_or_else(|| bad(line))?;
                o.devices.push(Device { host: (*host).to_owned(), container: (*container).to_owned(), perms: (*perms).to_owned() });
            }
            ["devrule", kind, major, minor, perms] => o.rules.push(devices::parse_rule(kind, major, minor, perms).ok_or_else(|| bad(line))?),
            ["group", g] if !g.is_empty() => o.groups.push((*g).to_owned()),
            [kind @ ("masked" | "readonly"), paths @ ..] => {
                let paths = paths
                    .iter()
                    .map(|p| {
                        if p.starts_with('/') && !p.split('/').any(|c| c == "..") {
                            CString::new(*p).map_err(|_| bad(line))
                        } else {
                            Err(bad(line))
                        }
                    })
                    .collect::<io::Result<Vec<_>>>()?;
                *(if *kind == "masked" { &mut o.masked } else { &mut o.readonly }) = Some(paths);
            }
            ["cgroupns", "host"] => o.cgroupns_host = true,
            ["ipc", "private"] => o.ipc = IpcMode::Private,
            ["ipc", "shareable"] => o.ipc = IpcMode::Shareable,
            ["ipc", "host"] => o.ipc = IpcMode::Host,
            ["ipc", "none"] => o.ipc = IpcMode::None,
            ["ipc", "container", id] if !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') => {
                o.ipc = IpcMode::Container((*id).to_owned());
            }
            ["uts", "host"] => o.uts_host = true,
            ["timerslack", ns] => {
                let ns: u64 = ns.parse().map_err(|_| bad(line))?;
                if ns == 0 || ns > 1_000_000_000 {
                    return Err(bad(line));
                }
                o.timer_slack_ns = Some(ns);
            }
            ["devsync", "loop"] => o.devsync_loop = true,
            ["apparmor", p] if valid_profile(p) => o.apparmor = Some((*p).to_owned()),
            ["selinux", c] if super::selinux::valid_context(c) => o.selinux = Some((*c).to_owned()),
            ["selinux-mount", c] if super::selinux::valid_context(c) => o.selinux_mount = Some((*c).to_owned()),
            ["selinux-shared", c] if super::selinux::valid_context(c) => o.selinux_shared = Some((*c).to_owned()),
            ["unified", key, value] if valid_unified_key(key) && !value.is_empty() => {
                o.unified.push(((*key).to_owned(), (*value).to_owned()));
            }
            ["oomscoreadj", n] => {
                let n: i32 = n.parse().map_err(|_| bad(line))?;
                if !(-1000..=1000).contains(&n) {
                    return Err(bad(line));
                }
                o.oom_score_adj = Some(n);
            }
            _ => return Err(bad(line)),
        }
    }
    Ok(o)
}

/// A profile name the kernel can be asked for: printable, no spaces (the
/// request is `exec <name>`), not empty.
fn valid_profile(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && name.bytes().all(|b| b.is_ascii_graphic())
}

/// A cgroup v2 unified-control file name (`memory.high`): lowercase
/// ASCII letters/digits plus `_`, `.`, `-`. Mirrors the daemon-side
/// validation (`daemon/hostopts.rs`); the key becomes a file name
/// inside the container cgroup, so no separators are allowed.
fn valid_unified_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 64
        && k.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
}

/// Docker's error for a device it cannot add.
fn gather_error(path: &str, e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("error gathering device information while adding custom device {path:?}: {e}"))
}

/// Returns `"kvm_intel"` or `"kvm_amd"` when `/proc/cpuinfo` `flags` advertises
/// `vmx` or `svm`, so `--device /dev/kvm` on WSL 2 or a Linux host without
/// `udev` autoloads the CPU's KVM module when `/dev/kvm` is not yet created (#1163).
fn kvm_module_for_cpuinfo(cpuinfo: &str) -> Option<&'static str> {
    for line in cpuinfo.lines() {
        let Some((key, val)) = line.split_once(':') else { continue };
        if key.trim() != "flags" {
            continue;
        }
        for flag in val.split_ascii_whitespace() {
            if flag == "vmx" {
                return Some("kvm_intel");
            }
            if flag == "svm" {
                return Some("kvm_amd");
            }
        }
    }
    None
}

/// The nodes `--device` asks for and the rules that let the container use
/// them. A directory adds every device below it, as Docker does.
pub fn resolve_devices(opts: &HostOpts) -> io::Result<(Vec<Node>, Vec<Rule>)> {
    let mut nodes = Vec::new();
    let mut rules = opts.rules.clone();
    for d in &opts.devices {
        let access = devices::access_bits(&d.perms).unwrap_or(devices::MKNOD | devices::READ | devices::WRITE);
        if d.host == "/dev/kvm"
            && fs::metadata(&d.host).is_err()
            && let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo")
            && let Some(module) = kvm_module_for_cpuinfo(&cpuinfo)
        {
            let _ = super::firewall::try_modprobe(module);
        }
        let meta = fs::metadata(&d.host).map_err(|e| gather_error(&d.host, errno_text(&e)))?;
        let mut found = Vec::new();
        if meta.is_dir() {
            walk(Path::new(&d.host), Path::new(&d.container), &mut found)?;
        } else if meta.file_type().is_char_device() || meta.file_type().is_block_device() {
            found.push((d.container.clone(), meta));
        } else {
            return Err(gather_error(&d.host, "not a device node"));
        }
        for (target, m) in found {
            let (major, minor) = (libc::major(m.rdev()) as u32, libc::minor(m.rdev()) as u32);
            let kind = if m.file_type().is_block_device() { 1 } else { 2 };
            rules.push(Rule { kind, major: Some(major), minor: Some(minor), access });
            let rel = target.trim_start_matches('/');
            nodes.push(Node { target: CString::new(rel).map_err(|_| gather_error(&d.host, "bad path"))?, mode: m.mode(), major, minor, uid: m.uid(), gid: m.gid() });
        }
    }
    Ok((nodes, rules))
}

/// Device nodes under `host`, each with its path under `container`.
fn walk(host: &Path, container: &Path, out: &mut Vec<(String, fs::Metadata)>) -> io::Result<()> {
    for e in fs::read_dir(host).map_err(|e| gather_error(&host.to_string_lossy(), errno_text(&e)))?.flatten() {
        let Ok(m) = fs::metadata(e.path()) else { continue };
        let target = container.join(e.file_name());
        if m.is_dir() {
            walk(&e.path(), &target, out)?;
        } else if m.file_type().is_char_device() || m.file_type().is_block_device() {
            out.push((target.to_string_lossy().into_owned(), m));
        }
    }
    Ok(())
}

/// Makes the device nodes in the container (relative paths looked up
/// inside `root`, its root before pivot_root). A node already there (a
/// privileged container's copy of the host's devices) is left alone.
pub fn make_nodes(root: BorrowedFd<'_>, nodes: &[Node]) -> io::Result<()> {
    for n in nodes {
        let path = Path::new(std::ffi::OsStr::from_bytes(n.target.as_bytes()));
        let at = super::inroot::open(root, path, super::inroot::Last::Node(n.mode, libc::makedev(n.major, n.minor)))?;
        if !at.created {
            continue;
        }
        let p = at.proc_path();
        // SAFETY: valid NUL-terminated path; mknod applied the umask, and the
        // node keeps the host node's mode and owner, as Docker's does.
        unsafe {
            libc::chmod(p.as_ptr(), n.mode & 0o7777);
            libc::chown(p.as_ptr(), n.uid, n.gid);
        }
    }
    Ok(())
}

/// What Docker writes in every container with a network namespace of its
/// own: a non-root process may listen on any port (nginx or Caddy on 80 as
/// a user) and ping without CAP_NET_RAW. A `--sysctl` for the same key
/// wins, as it does on Docker.
const NET_DEFAULTS: [(&str, &str); 2] = [("net/ipv4/ip_unprivileged_port_start", "0"), ("net/ipv4/ping_group_range", "0 2147483647")];

/// Puts Docker's defaults first in `sysctls`, leaving out any key the
/// container sets itself.
pub fn add_net_defaults(sysctls: &mut Vec<Sysctl>) {
    let defaults = NET_DEFAULTS
        .iter()
        .filter(|(path, _)| !sysctls.iter().any(|s| s.path == *path))
        .map(|(path, value)| Sysctl { ns: Ns::Net, path: (*path).to_owned(), value: (*value).to_owned() });
    let mine: Vec<Sysctl> = defaults.collect();
    sysctls.splice(0..0, mine);
}

thread_local! {
    static OWN_NS: std::cell::RefCell<[Option<(fs::File, (u64, u64))>; 3]> = const { std::cell::RefCell::new([None, None, None]) };
}

fn own_ns_entry(ns: Ns) -> io::Result<(std::os::fd::RawFd, (u64, u64))> {
    let (slot, name) = match ns {
        Ns::Net => (0, "net"),
        Ns::Ipc => (1, "ipc"),
        Ns::Uts => (2, "uts"),
    };
    OWN_NS.with(|arr| {
        let mut arr = arr.borrow_mut();
        if let Some((f, id)) = &arr[slot] {
            return Ok((f.as_raw_fd(), *id));
        }
        let f = fs::File::open(format!("/proc/self/ns/{name}"))?;
        let m = f.metadata()?;
        let id = (m.dev(), m.ino());
        let raw = f.as_raw_fd();
        arr[slot] = Some((f, id));
        Ok((raw, id))
    })
}

/// Writes the sysctls from the agent, inside the container's namespaces:
/// /proc/sys shows the calling task's network, IPC and UTS namespace, so
/// the agent joins the one each key belongs to, writes, and comes back.
/// Runs after the network is set up, so per-interface keys (eth0) exist.
pub fn apply_sysctls(pid: libc::pid_t, netns: Option<&fs::File>, sysctls: &[Sysctl]) -> io::Result<()> {
    let mut i = 0;
    while i < sysctls.len() {
        let ns = sysctls[i].ns;
        let mut end = i + 1;
        while end < sysctls.len() && sysctls[end].ns == ns {
            end += 1;
        }
        let (name, kind) = match ns {
            Ns::Net => ("net", libc::CLONE_NEWNET),
            Ns::Ipc => ("ipc", libc::CLONE_NEWIPC),
            Ns::Uts => ("uts", libc::CLONE_NEWUTS),
        };
        let (own_fd, own_id) = own_ns_entry(ns)?;
        let opened;
        let theirs = match (ns, netns) {
            (Ns::Net, Some(f)) => f,
            _ => {
                opened = fs::File::open(format!("/proc/{pid}/ns/{name}"))?;
                &opened
            }
        };
        let tm = theirs.metadata()?;
        // The container shares the agent's own namespace (host network,
        // directly or through `--network container:`): the key would change
        // the whole VM or Linux host. The daemon refuses this first.
        if (tm.dev(), tm.ino()) == own_id {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("sysctl {:?} not allowed in host {name} namespace", sysctls[i].path.replace('/', ".")),
            ));
        }
        sys::setns(theirs.as_raw_fd(), kind)?;
        let mut result = Ok(());
        for s in &sysctls[i..end] {
            if let Err(e) = fs::write(format!("/proc/sys/{}", s.path), &s.value) {
                result = Err(io::Error::new(e.kind(), format!("write sysctl key {}: {}", s.path.replace('/', "."), errno_text(&e))));
                break;
            }
        }
        // Coming back must work, or the agent itself is in the container.
        if let Err(e) = sys::setns(own_fd, kind) {
            eprintln!("kiri-init: cannot leave a container's {name} namespace: {e}");
            std::process::abort();
        }
        result?;
        i = end;
    }
    Ok(())
}

/// The limits the engine's agent sets on itself as it starts, before it
/// starts anything, so that every container and build step inherits them
/// (a run's own `--ulimit` still replaces them in the child). In the VM the
/// agent is PID 1 and has the kernel's defaults; in a WSL distro or a
/// container it has whatever started it.
///
/// No process and no core-size limit, soft or hard: dockerd and containerd
/// run with `LimitNPROC=infinity` and `LimitCORE=infinity`, so a container
/// or a BuildKit RUN says unlimited to `ulimit -u` and `ulimit -c`. The
/// kernel gives PID 1 a process limit from the memory (32142 in an 8 GiB
/// VM) and a soft core size of 0. The process limit counts a user's
/// processes in the whole VM, never root's; what holds a fork bomb back is
/// a container's pids limit (`--pids-limit`), unset by default as with
/// Docker.
pub fn agent_rlimits() -> Vec<(u32, u64, u64)> {
    vec![(libc::RLIMIT_NPROC as u32, u64::MAX, u64::MAX), (libc::RLIMIT_CORE as u32, u64::MAX, u64::MAX)]
}

/// Sets the resource limits in the child, before it drops capabilities
/// (raising a hard limit needs CAP_SYS_RESOURCE). runc's error on failure.
pub fn set_rlimits(rlimits: &[(u32, u64, u64)]) -> io::Result<()> {
    for &(res, soft, hard) in rlimits {
        let lim = [soft, hard];
        // SAFETY: prlimit64 on ourselves with a valid { cur, max } pair of u64s.
        let r = unsafe { libc::syscall(libc::SYS_prlimit64, 0, res as libc::c_long, lim.as_ptr(), std::ptr::null_mut::<u64>()) };
        if r != 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(e.kind(), format!("error setting rlimit type {res}: {}", errno_text(&e))));
        }
    }
    Ok(())
}

/// An errno as Go prints it (`no such file or directory`), for messages
/// that match Docker's.
pub fn errno_text(e: &io::Error) -> String {
    let Some(n) = e.raw_os_error() else { return e.to_string() };
    // SAFETY: strerror returns a valid NUL-terminated string for any errno.
    let s = unsafe { std::ffi::CStr::from_ptr(libc::strerror(n)) }.to_string_lossy().into_owned();
    let mut c = s.chars();
    c.next().map(|f| f.to_lowercase().chain(c).collect()).unwrap_or(s)
}

/// The supplementary groups for a user, as Docker gives them: the user's
/// own group `gid` first, then, read from the container's /etc/passwd and
/// /etc/group as runc does, every group that lists the user, unless the run
/// named a group (`user:group`), then `--group-add`.
pub fn supplementary_groups(user: &str, uid: u32, gid: u32, add: &[String]) -> io::Result<Vec<libc::gid_t>> {
    let group_file = fs::read_to_string("/etc/group").unwrap_or_default();
    groups_from(&group_file, user, || user_name(uid), gid, add)
}

/// [`supplementary_groups`] over `group_file`'s text; `uid_name` gives the
/// name /etc/passwd has for a numeric user.
fn groups_from(group_file: &str, user: &str, uid_name: impl FnOnce() -> Option<String>, gid: u32, add: &[String]) -> io::Result<Vec<libc::gid_t>> {
    let groups: Vec<Vec<&str>> = group_file.lines().map(|l| l.split(':').collect()).filter(|f: &Vec<&str>| f.len() >= 3).collect();
    // Docker always lists the primary group, so getgroups() includes it
    // (moby's getUser starts AdditionalGids with the user's gid).
    let mut out = vec![gid];
    let (name, group) = user.split_once(':').map_or((user, None), |(u, g)| (u, Some(g)));
    if group.is_none() {
        let name = if name.is_empty() || name.parse::<u32>().is_ok() { uid_name() } else { Some(name.to_owned()) };
        if let Some(name) = name {
            for f in &groups {
                if f.get(3).is_some_and(|members| members.split(',').any(|m| m.trim() == name)) {
                    if let Ok(gid) = f[2].parse() {
                        out.push(gid);
                    }
                }
            }
        }
    }
    for g in add {
        let gid = match g.parse::<u32>() {
            Ok(id) => id,
            Err(_) => groups
                .iter()
                .find(|f| f[0] == g)
                .and_then(|f| f[2].parse().ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("unable to find group {g}: no matching entries in group file")))?,
        };
        out.push(gid);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// The name /etc/passwd gives `uid`.
fn user_name(uid: u32) -> Option<String> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 3 && f[2].parse() == Ok(uid)).then(|| f[0].to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_and_containers_get_no_process_or_core_size_limit_as_with_docker() {
        // dockerd and containerd run with LimitNPROC=infinity and
        // LimitCORE=infinity, and a container or a BuildKit RUN inherits
        // them: `ulimit -u` and `ulimit -c` say unlimited. The kernel gives
        // PID 1 a process limit from the memory (32142 in an 8 GiB VM) and a
        // soft core size of 0.
        const INF: u64 = u64::MAX;
        assert_eq!(agent_rlimits(), [(libc::RLIMIT_NPROC as u32, INF, INF), (libc::RLIMIT_CORE as u32, INF, INF)]);
    }

    #[test]
    fn the_users_own_group_is_a_supplementary_group_as_with_docker() {
        let group = "root:x:0:root\nwheel:x:10:root,app\napp:x:1000:\nextra:x:2000:\n";
        let groups = |user: &str, gid: u32, add: &[&str]| {
            let add: Vec<String> = add.iter().map(|g| g.to_string()).collect();
            groups_from(group, user, || Some("app".to_owned()), gid, &add).unwrap()
        };
        // --user 1000:1000: the named group, nothing from /etc/group.
        assert_eq!(groups("1000:1000", 1000, &[]), [1000]);
        // --user app (and its uid alone): its group, then its memberships.
        assert_eq!(groups("app", 1000, &[]), [10, 1000]);
        assert_eq!(groups("1000", 1000, &[]), [10, 1000]);
        // --group-add beside it; a group given twice is listed once.
        assert_eq!(groups("1000:1000", 1000, &["2000", "app"]), [1000, 2000]);
        assert_eq!(groups("65534:1234", 1234, &[]), [1234]);
        assert!(groups_from(group, "1000:1000", || None, 1000, &["nope".to_owned()]).is_err());
    }

    fn list(lines: &[&str]) -> Vec<u8> {
        let mut buf = Vec::new();
        kiri_proto::encode_retain(&mut buf, lines);
        buf
    }

    #[test]
    fn a_container_gets_dockers_port_and_ping_defaults_unless_it_sets_them() {
        let mut none = Vec::new();
        add_net_defaults(&mut none);
        let keys: Vec<(&str, &str)> = none.iter().map(|s| (s.path.as_str(), s.value.as_str())).collect();
        assert_eq!(keys, [("net/ipv4/ip_unprivileged_port_start", "0"), ("net/ipv4/ping_group_range", "0 2147483647")]);
        let mut own = vec![Sysctl { ns: Ns::Net, path: "net/ipv4/ip_unprivileged_port_start".into(), value: "1024".into() }];
        add_net_defaults(&mut own);
        let keys: Vec<(&str, &str)> = own.iter().map(|s| (s.path.as_str(), s.value.as_str())).collect();
        assert_eq!(keys, [("net/ipv4/ping_group_range", "0 2147483647"), ("net/ipv4/ip_unprivileged_port_start", "1024")], "--sysctl wins");
    }

    #[test]
    fn parses_and_refuses() {
        let buf = list(&["rlimit\t7\t65536\t65536", "sysctl\tnet\tnet/core/somaxconn\t1024", "device\t/dev/fuse\t/dev/fuse\trwm", "devrule\tc\t10\t229\trwm", "group\tvideo"]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        let o = parse(l).unwrap();
        assert_eq!(o.rlimits, [(7, 65536, 65536)]);
        assert_eq!((o.sysctls[0].ns, o.sysctls[0].path.as_str()), (Ns::Net, "net/core/somaxconn"));
        assert_eq!(o.devices[0].container, "/dev/fuse");
        assert_eq!(o.rules.len(), 1);
        assert_eq!(o.groups, ["video"]);
        assert!(o.masked.is_none() && o.readonly.is_none());
        assert!(!o.cgroupns_host);
        let buf = list(&["masked", "readonly\t/proc/sys\t/data", "cgroupns\thost"]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        let o = parse(l).unwrap();
        assert_eq!(o.masked, Some(vec![]));
        assert_eq!(o.readonly, Some(vec![c"/proc/sys".to_owned(), c"/data".to_owned()]));
        assert!(o.cgroupns_host);
        assert_eq!(o.timer_slack_ns, None);
        let buf = list(&[
            "timerslack\t10000000",
            "devsync\tloop",
            "apparmor\tkiri-default",
            "selinux\tsystem_u:system_r:container_t:s0:c1,c2",
            "selinux-mount\tsystem_u:object_r:container_file_t:s0:c1,c2",
            "selinux-shared\tsystem_u:object_r:container_file_t:s0",
            "ipc\tshareable",
            "uts\thost",
        ]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        let o = parse(l).unwrap();
        assert_eq!(o.timer_slack_ns, Some(10_000_000));
        assert!(o.devsync_loop);
        assert_eq!(o.apparmor.as_deref(), Some("kiri-default"));
        assert_eq!(o.selinux.as_deref(), Some("system_u:system_r:container_t:s0:c1,c2"));
        assert_eq!(o.selinux_mount.as_deref(), Some("system_u:object_r:container_file_t:s0:c1,c2"));
        assert_eq!(o.selinux_shared.as_deref(), Some("system_u:object_r:container_file_t:s0"));
        assert_eq!(o.ipc, IpcMode::Shareable);
        assert!(o.uts_host);
        let buf = list(&["ipc\tcontainer\t0123456789ab"]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        assert_eq!(parse(l).unwrap().ipc, IpcMode::Container("0123456789ab".into()));
        // CRI unified + oom_score_adj lines (M2.6c).
        let buf = list(&["unified\tmemory.oom.group\t1", "unified\tmemory.high\tmax", "oomscoreadj\t-100"]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        let o = parse(l).unwrap();
        assert_eq!(o.unified, [("memory.oom.group".to_string(), "1".to_string()), ("memory.high".to_string(), "max".to_string())]);
        assert_eq!(o.oom_score_adj, Some(-100));
        for bad_line in ["unified\t../memory.max\t1", "unified\tmemory.high\t", "oomscoreadj\t5000", "oomscoreadj\tabc"] {
            let buf = list(&[bad_line]);
            let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
            assert!(parse(l).is_err(), "refused: {bad_line:?}");
        }
        let buf = list(&["group\tvideo"]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        assert_eq!(parse(l).unwrap().apparmor, None);
        for bad_path in ["masked\tproc/kcore", "masked\t/../etc", "readonly\t/proc/../etc"] {
            let buf = list(&[bad_path]);
            let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
            assert!(parse(l).is_err(), "{bad_path}");
        }
        for bad in [
            "apparmor\t",
            "apparmor\ttwo words",
            "apparmor\ta\tb",
            "selinux",
            "selinux\t",
            "selinux\tcontainer_t",
            "selinux\tsystem_u:system_r:container_t:s0\",ro",
            "selinux-mount\tsystem_u:object_r:container_file_t:s0,uid=0",
            "selinux-shared\tsystem_u:object_r:container_file_t:s0\textra",
            "sysctl\tnet\tkernel/core_pattern\t|x",
            "sysctl\tipc\tkernel/../x\t1",
            "sysctl\tuts\tkernel/hostname\tx",
            "rlimit\t99\t1\t1",
            "device\tdev\t/x\trwm",
            "cgroupns",
            "cgroupns\tprivate",
            "cgroupns\tbogus",
            "ipc",
            "ipc\tbogus",
            "ipc\tcontainer",
            "ipc\tcontainer\t",
            "ipc\tcontainer\t../bad",
            "uts",
            "uts\tprivate",
            "uts\tbogus",
            "timerslack",
            "timerslack\t0",
            "timerslack\t1000000001",
            "timerslack\tnope",
            "devsync",
            "devsync\tall",
            "devsync\tloop\textra",
            "nope",
        ] {
            let buf = list(&[bad]);
            let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
            assert!(parse(l).is_err(), "{bad}");
        }
    }

    #[test]
    fn own_namespace_is_refused() {
        // A "container" that is this very process shares every namespace.
        let me = std::process::id() as libc::pid_t;
        let (_, own_net) = own_ns_entry(Ns::Net).unwrap();
        let me_net = fs::File::open(format!("/proc/{me}/ns/net")).unwrap().metadata().unwrap();
        let me_ipc = fs::File::open("/proc/self/ns/ipc").unwrap().metadata().unwrap();
        assert_eq!(own_net, (me_net.dev(), me_net.ino()));
        assert_ne!(own_net, (me_ipc.dev(), me_ipc.ino()));
        let s = Sysctl { ns: Ns::Net, path: "net/ipv4/ip_unprivileged_port_start".into(), value: "77".into() };
        let e = apply_sysctls(me, None, &[s]).unwrap_err();
        assert_eq!(e.to_string(), "sysctl \"net.ipv4.ip_unprivileged_port_start\" not allowed in host net namespace");
    }

    #[test]
    fn kvm_module_for_cpuinfo_and_kiri_start_autoload() {
        assert_eq!(
            kvm_module_for_cpuinfo("processor\t: 0\nflags\t\t: fpu vme de vmx sse2\n"),
            Some("kvm_intel")
        );
        assert_eq!(
            kvm_module_for_cpuinfo("processor\t: 0\nflags\t\t: fpu svm npt lbrv\n"),
            Some("kvm_amd")
        );
        assert_eq!(
            kvm_module_for_cpuinfo("processor\t: 0\nflags\t\t: fpu svm_lock vmx_disabled\n"),
            None
        );
        assert_eq!(
            kvm_module_for_cpuinfo("Features\t: fp asimd evtstrm aes pmull\n"),
            None
        );
        let script = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contrib/wsl/kiri-linux/kiri-start"),
        )
        .unwrap();
        assert!(script.contains("modprobe -q kvm_intel 9>&- 2>/dev/null || true"));
        assert!(script.contains("modprobe -q kvm_amd 9>&- 2>/dev/null || true"));
    }
}
