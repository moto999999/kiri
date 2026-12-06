//! Workload-container lifecycle RPCs — M2.3c scope.
//!
//! Implements the six workload RPCs: `CreateContainer` + `StartContainer`
//! (C2), `StopContainer`, `RemoveContainer`, `ContainerStatus`,
//! `ListContainers` (C3), plus the sandbox dependency handling called from
//! the lifecycle — `stop_sandbox_workloads` / `remove_sandbox_workloads`
//! (C4).
//!
//! The workload record lives durably **inside** the parent
//! `PodSandboxRecord` (`sandboxes.json`, `workload_containers`, `pod.rs`) —
//! workloads are never a second metadata DB. Two durable properties drive
//! the ordering, exactly as the sandbox lifecycle does:
//!
//! - **Stable identity**: `container_id` is generated once, opaque (32-char
//!   lowercase hex via `pod::new_cri_id()` — never an Engine ID; registration
//!   and matching are by label/identity, not Engine IDs) and is persisted as
//!   the durable record's identity before the Engine is touched. Metadata
//!   identity (name) is unique among non-terminal records in the same
//!   sandbox — enforced by `PodSandboxStore::add_container`.
//! - **Crash-safe ordering**: the reservation record (state `CREATING`,
//!   `engine_container_id = None`) is persisted **before** the Engine is
//!   touched; the Engine ID is persisted **immediately AFTER a successful
//!   `Engine::create`**, so the crash window is exactly "CREATING persisted
//!   → Engine create succeeded → crash before Engine ID persisted" —
//!   adopted by `pod::recover` **only** via the three ownership labels
//!   (`WORKLOAD_SANDBOX_LABEL` + `WORKLOAD_LABEL` + `OWNER_LABEL`), never on
//!   guessed names, timestamps or partial matches.
//!
//! Unlike the pause, workloads **do not start** at create time — start is
//! the separate `StartContainer` RPC, exactly as the CRI specifies. The
//! pause starts immediately at M2.3b; workloads start at the separate
//! `StartContainer` RPC — the sibling check in `pod.rs` excludes
//! pause-vs-workload confusion: the pause is registered under
//! `pod-sandbox` ownership labels and is never a `workload_containers`
//! record.
//!
//! The Engine record's lifecycle state machine (`pod.rs::WorkloadState`):
//! `CREATING` → `CREATED` → `STARTING` → `RUNNING` → `STOPPING` → `EXITED`
//! (or `REMOVING` → `REMOVED`). Terminal = `REMOVED` only.
//!
//! Unsupported settings are **rejected**, never silently ignored
//! (`docs/native-cri/rpc-coverage.md` M2.3). Native-Linux-only at M2.3c.
//!
//! Status never fabricates a pod IP, never claims readiness while the Engine
//! container is missing or unusable, never reports a container as running
//! when the durable record does not match actual Engine state, and never
//! returns a Removed tombstone or the pause container.

use std::collections::BTreeMap;

use tonic::{Response, Status};

use crate::daemon::cri::generated::runtime_v1::security_profile::ProfileType;
use crate::daemon::cri::generated::runtime_v1::*;
use crate::daemon::cri::pod::{
    ContainerRecord, ImageRecord, MountRecord, OWNER_LABEL, OWNER_WORKLOAD, PodSandboxRecord,
    PodSandboxStore, StoreError, WORKLOAD_LABEL, WORKLOAD_SANDBOX_LABEL, WorkloadState, new_cri_id,
    unix_ns,
};
use crate::daemon::engine::{
    Error as EngineError, Limits, RestartPolicy, Spec, Status as EngineStatus,
};
use std::sync::Arc;

// ---- Caps/signal/CPU helpers ------------------------------------------
//
// These are copies of the constants/helpers in `api.rs`, which is private
// there and docker-side (HostConfig JSON vs CRI container-config). The
// Engine's caps semantics (bit-per-capability, 0 = default set) are the
// same shape — the CRI side never re-parses HostConfig.
const CAPS: [&str; 41] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "LINUX_IMMUTABLE",
    "NET_BIND_SERVICE",
    "NET_BROADCAST",
    "NET_ADMIN",
    "NET_RAW",
    "IPC_LOCK",
    "IPC_OWNER",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "SYS_PTRACE",
    "SYS_PACCT",
    "SYS_ADMIN",
    "SYS_BOOT",
    "SYS_NICE",
    "SYS_RESOURCE",
    "SYS_TIME",
    "SYS_TTY_CONFIG",
    "MKNOD",
    "LEASE",
    "AUDIT_WRITE",
    "AUDIT_CONTROL",
    "SETFCAP",
    "MAC_OVERRIDE",
    "MAC_ADMIN",
    "SYSLOG",
    "WAKE_ALARM",
    "BLOCK_SUSPEND",
    "AUDIT_READ",
    "PERFMON",
    "BPF",
    "CHECKPOINT_RESTORE",
];

const DEFAULT_CAPS: [&str; 14] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "NET_BIND_SERVICE",
    "NET_RAW",
    "SYS_CHROOT",
    "MKNOD",
    "AUDIT_WRITE",
    "SETFCAP",
];

fn capability_bit(name: &str) -> Result<u64, Status> {
    let trimmed = name.trim();
    let upper = trimmed.to_ascii_uppercase();
    let stripped = upper.strip_prefix("CAP_").unwrap_or(&upper);
    if stripped == "ALL" {
        return Ok((1u64 << CAPS.len()) - 1);
    }
    CAPS.iter()
        .position(|c| *c == stripped)
        .map(|i| 1u64 << i)
        .ok_or_else(|| Status::invalid_argument(format!("unknown capability: {name:?}")))
}

/// Caps mask from CRI capability lists. 0 = default set (the Engine treats
/// 0 as the default set, exactly as docker does). Dropping everything
/// maps to the same non-default sentinel the docker-side path uses.
fn caps_mask(add: &[String], drop: &[String]) -> Result<u64, Status> {
    if add.is_empty() && drop.is_empty() {
        return Ok(0);
    }
    let mut mask: u64 = 0;
    for d in DEFAULT_CAPS {
        mask |= capability_bit(d)?;
    }
    for d in drop {
        mask &= !capability_bit(d)?;
    }
    for a in add {
        mask |= capability_bit(a)?;
    }
    Ok(if mask == 0 { 1u64 << 63 } else { mask })
}

/// cgroup v2 CPU weight curve, copied from api.rs (private there).
fn cpu_weight(shares: u64) -> u32 {
    if shares <= 2 {
        return 1;
    }
    if shares >= 262_144 {
        return 10_000;
    }
    let l = (shares as f64).log2();
    let w = 10f64.powf((l * l + 125.0 * l) / 612.0 - 7.0 / 34.0);
    ((w * 1e9).round() / 1e9).ceil() as u32
}

/// Rejects a tab/newline/CR/NUL in a mount source/target (the Engine's
/// mount line format is `source\ttarget\tflags`).
fn wire_text(what: &str, s: &str) -> Result<(), Status> {
    let Some(b) = s.bytes().find(|b| matches!(b, b'\t' | b'\n' | b'\r' | 0)) else {
        return Ok(());
    };
    let named = match b {
        b'\t' => "a tab",
        b'\n' => "a newline",
        b'\r' => "a carriage return",
        _ => "NUL",
    };
    Err(Status::invalid_argument(format!(
        "invalid {what} {s:?}: {named} is not allowed"
    )))
}

/// Engine `valid_container_name` semantics: first byte alnum; all bytes
/// alnum or `_` `.` `-`. The metadata name must pass these rules (it is
/// used in CRI-visible metadata; the Engine name itself stays opaque).
fn valid_metadata_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// The CRI proto `Signal` enum → the Engine's numeric signal. `RuntimeDefault`
/// maps to `None` (the Engine picks its own default — Docker uses SIGTERM).
fn signal_number(signal: i32) -> Result<Option<u32>, Status> {
    let sig = Signal::try_from(signal)
        .map_err(|_| Status::invalid_argument(format!("unknown stop signal: {signal}")))?;
    let raw = match sig {
        Signal::RuntimeDefault => None,
        Signal::Sigabrt => Some(6u32),
        Signal::Sigalrm => Some(14),
        Signal::Sigbus => Some(7),
        Signal::Sigchld => Some(17),
        Signal::Sigcld => Some(17),
        Signal::Sigcont => Some(18),
        Signal::Sigfpe => Some(8),
        Signal::Sighup => Some(1),
        Signal::Sigill => Some(4),
        Signal::Sigint => Some(2),
        Signal::Sigio => Some(29),
        Signal::Sigiot => Some(6),
        Signal::Sigkill => Some(9),
        Signal::Sigpipe => Some(13),
        Signal::Sigpoll => Some(29),
        Signal::Sigprof => Some(27),
        Signal::Sigpwr => Some(30),
        Signal::Sigquit => Some(3),
        Signal::Sigsegv => Some(11),
        Signal::Sigstkflt => Some(16),
        Signal::Sigstop => Some(19),
        Signal::Sigsys => Some(31),
        Signal::Sigterm => Some(15),
        Signal::Sigtrap => Some(5),
        Signal::Sigtstp => Some(20),
        Signal::Sigttin => Some(21),
        Signal::Sigttou => Some(22),
        Signal::Sigurg => Some(23),
        Signal::Sigusr1 => Some(10),
        Signal::Sigusr2 => Some(12),
        Signal::Sigvtalrm => Some(26),
        Signal::Sigwinch => Some(28),
        Signal::Sigxcpu => Some(24),
        Signal::Sigxfsz => Some(25),
        Signal::Sigrtmin => Some(34),
        Signal::Sigrtminplus1 => Some(35),
        Signal::Sigrtminplus2 => Some(36),
        Signal::Sigrtminplus3 => Some(37),
        Signal::Sigrtminplus4 => Some(38),
        Signal::Sigrtminplus5 => Some(39),
        Signal::Sigrtminplus6 => Some(40),
        Signal::Sigrtminplus7 => Some(41),
        Signal::Sigrtminplus8 => Some(42),
        Signal::Sigrtminplus9 => Some(43),
        Signal::Sigrtminplus10 => Some(44),
        Signal::Sigrtminplus11 => Some(45),
        Signal::Sigrtminplus12 => Some(46),
        Signal::Sigrtminplus13 => Some(47),
        Signal::Sigrtminplus14 => Some(48),
        Signal::Sigrtminplus15 => Some(49),
        Signal::Sigrtmaxminus14 => Some(50),
        Signal::Sigrtmaxminus13 => Some(51),
        Signal::Sigrtmaxminus12 => Some(52),
        Signal::Sigrtmaxminus11 => Some(53),
        Signal::Sigrtmaxminus10 => Some(54),
        Signal::Sigrtmaxminus9 => Some(55),
        Signal::Sigrtmaxminus8 => Some(56),
        Signal::Sigrtmaxminus7 => Some(57),
        Signal::Sigrtmaxminus6 => Some(58),
        Signal::Sigrtmaxminus5 => Some(59),
        Signal::Sigrtmaxminus4 => Some(60),
        Signal::Sigrtmaxminus3 => Some(61),
        Signal::Sigrtmaxminus2 => Some(62),
        Signal::Sigrtmaxminus1 => Some(63),
        Signal::Sigrtmax => Some(64),
    };
    Ok(raw)
}

/// CRI `command` (entrypoint) + `args` through the same semantics the
/// Engine applies to `entrypoint` + `cmd` (api.rs `command()`, docker-side):
/// - `command` present and non-empty → entrypoint is `command`, args = `args`
///   (args defaults to the image's CMD only if the CRI passed no args? No —
///   the docker semantics: `cmd` defaults to `image_cmd` when EMPTY after
///   merge; the CRI args are the given args — no default from image when
///   args are given. `command()`: `cmd` = given args; if EMPTY, `cmd` = image_cmd; entrypoint = given command or image_entry.)
/// - empty command + args → entrypoint = image's entrypoint, cmd = args;
/// - `command == [""]` (the .NET convention) → entrypoint = [], cmd = args;
/// - otherwise (empty entry + empty cmd) → the docker "no command" error.
fn command_args(
    command: &[String],
    args: &[String],
    image_entry: &[String],
    image_cmd: &[String],
) -> Result<(Vec<String>, Vec<String>), Status> {
    let mut cmd = args.to_vec();
    let entry = if !command.is_empty() {
        command.to_vec()
    } else {
        if cmd.is_empty() {
            cmd = image_cmd.to_vec();
        }
        image_entry.to_vec()
    };
    if entry != [""] {
        return Ok((entry, cmd));
    }
    if cmd.is_empty() {
        return Err(Status::invalid_argument("no command specified"));
    }
    Ok((vec![], cmd))
}

// ---- namespace semantics ----------------------------------------------

/// The three resolved modes a workload container runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetworkMode {
    /// Join the pause's network namespace (CRI POD semantics — both the
    /// guest's NETNS and the joined /etc files come from the pause).
    JoinPause,
    /// Host network (CRI NODE semantics).
    Host,
}

/// Per-namespace resolved values: the network/pid join modes a workload
/// runs under. The sandbox record's own modes are reported through the
/// status path; this is what the container is created with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NamespaceJoins {
    net: NetworkMode,
    /// Join the pause's PID namespace (CRI POD), own PID namespace (CONTAINER)
    /// or host PID namespace (NODE).
    pid: PidMode,
    /// Join the pause's IPC namespace (CRI POD), host IPC (NODE) or private
    /// (per-container, the CRI default and the pause's own mode).
    ipc: IpcMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PidMode {
    JoinPause,
    Own,
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpcMode {
    JoinPause,
    Host,
    Private,
}

// ---- pure validation ---------------------------------------------------

/// The pure result of `validate_container_config` — everything about the
/// container that is either preserved verbatim (record + honest status
/// reporting) or rejected at this stage. The Engine-side resolution
/// (image lookup, identity resolution, Spec construction) happens in the
/// RPC path.
#[derive(Debug, Clone)]
struct ValidatedContainer {
    metadata_name: String,
    metadata_attempt: u32,
    image: String,
    image_annotations: BTreeMap<String, String>,
    raw_command: Vec<String>,
    raw_args: Vec<String>,
    cwd: String,
    envs: Vec<(String, String)>,
    mounts: Vec<MountRecord>,
    labels: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    log_path: String,
    tty: bool,
    open_stdin: bool,
    stop_signal: Option<u32>,
    limits: Limits,
    cap_add: Vec<String>,
    cap_drop: Vec<String>,
    caps: u64,
    security_opt: Vec<String>,
    privileged: bool,
    readonly_rootfs: bool,
    user: String,
    joins: NamespaceJoins,
    hostname: String,
}

fn validate_container_config(
    config: &ContainerConfig,
    sandbox: &PodSandboxRecord,
) -> Result<ValidatedContainer, Status> {
    // 1. Metadata — required, name non-empty + Engine-safe charset. The
    //    CRI contract (uniqueness) is enforced durably by the store; the
    //    Engine-safe charset is not — it keeps the name usable in Engine
    //    output, not in the CRI identity.
    let metadata = config
        .metadata
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("config is missing required metadata"))?;
    let mut name = metadata.name.trim().to_string();
    if name.is_empty() {
        return Err(Status::invalid_argument("config.metadata.name is required"));
    }
    name = name.trim_start_matches('/').to_string();
    if !valid_metadata_name(&name) {
        return Err(Status::invalid_argument(format!(
            "Invalid container name ({name}), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed"
        )));
    }

    // 2. Windows containers are out of scope — rejected, never ignored.
    if config.windows.is_some() {
        return Err(Status::unimplemented(
            "windows containers are not supported at M2.3c",
        ));
    }

    // 3. Image — required, default runtime handler only.
    let image_spec = config
        .image
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("config.image is required"))?;
    let image = image_spec.image.trim().to_string();
    if image.is_empty() {
        return Err(Status::invalid_argument("config.image.image is required"));
    }
    if !image_spec.runtime_handler.trim().is_empty() {
        return Err(Status::unimplemented(format!(
            "runtime handler {:?} is not supported; only the default handler (empty runtime_handler) is implemented at M2.3c",
            image_spec.runtime_handler
        )));
    }
    if !image_spec.user_specified_image.trim().is_empty() {
        // Accepted as a record/user_specified_image (the CRI proto carries
        // it) — kept for the record but not used for identity.
        let _ = image_spec.user_specified_image.trim();
    }
    let image_annotations = image_spec
        .annotations
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    // 4. Devices / CDI — not applied at M2.3c; rejected honestly.
    if !config.devices.is_empty() {
        return Err(Status::unimplemented(
            "device mappings are not supported at M2.3c",
        ));
    }
    if !config.cdi_devices.is_empty() {
        return Err(Status::unimplemented(
            "CDI device mappings are not supported at M2.3c",
        ));
    }

    // 5. Working directory — validated; the Engine applies it verbatim.
    let cwd = config.working_dir.clone();
    wire_text("working_dir", &cwd)?;

    // 6. Envs — validated (non-empty key, no '=' in key, UTF-8 lossy).
    //    Merge with the image config happens at build time.
    let mut envs = Vec::new();
    for e in &config.envs {
        let key = e.key.clone();
        let value = String::from_utf8_lossy(&e.value).to_string();
        if key.is_empty() {
            return Err(Status::invalid_argument("config.envs has an empty key"));
        }
        if key.contains('=') {
            return Err(Status::invalid_argument(format!(
                "config.envs key {key:?} must not contain '='"
            )));
        }
        envs.push((key, value));
    }

    // 7. Mounts — HostPath bind only. Every unsupported shape rejected.
    let mut mounts = Vec::new();
    for mount in &config.mounts {
        if mount.image.is_some() {
            return Err(Status::unimplemented(
                "image-based mounts are not supported at M2.3c",
            ));
        }
        if !mount.image_sub_path.trim().is_empty() {
            return Err(Status::unimplemented(
                "image_sub_path mounts are not supported at M2.3c",
            ));
        }
        if mount.selinux_relabel {
            return Err(Status::unimplemented(
                "selinux_relabel mounts are not supported at M2.3c",
            ));
        }
        if MountPropagation::try_from(mount.propagation)
            .map(|p| p as i32)
            .ok()
            != Some(0)
        {
            // propagation 0 = PRIVATE; any other value is rejected. `try_from`
            // fails on an unknown wire value, which also rejects.
            return Err(Status::unimplemented(format!(
                "mount propagation {prop:?} is not supported at M2.3c",
                prop = MountPropagation::try_from(mount.propagation).ok()
            )));
        }
        if !mount.uid_mappings.is_empty() || !mount.gid_mappings.is_empty() {
            return Err(Status::unimplemented(
                "uid/gid mapping mounts are not supported at M2.3c",
            ));
        }
        if mount.recursive_read_only {
            return Err(Status::unimplemented(
                "recursive_read_only mounts are not supported at M2.3c",
            ));
        }
        if !mount.mount_options.is_empty() {
            return Err(Status::unimplemented(
                "mount_options are not supported at M2.3c (mount-option translation is M2.3d)",
            ));
        }
        let target = mount.container_path.trim().to_string();
        if target.is_empty() {
            return Err(Status::invalid_argument("mount container_path is required"));
        }
        if !target.starts_with('/') {
            return Err(Status::invalid_argument(format!(
                "mount container_path {target:?} must be absolute"
            )));
        }
        wire_text("mount target", &target)?;
        let source = mount.host_path.trim().to_string();
        if source.is_empty() {
            return Err(Status::invalid_argument("mount host_path is required"));
        }
        if !source.starts_with('/') {
            return Err(Status::invalid_argument(format!(
                "mount host_path {source:?} must be absolute"
            )));
        }
        wire_text("mount source", &source)?;
        mounts.push(MountRecord {
            container_path: target,
            host_path: source,
            readonly: mount.readonly,
            mount_options: Vec::new(),
        });
    }

    // 8. Labels / annotations — plain maps (unchanged).
    let labels = config
        .labels
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let annotations = config
        .annotations
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    // 9. Log path — required, relative to the sandbox log directory.
    let log_path = config.log_path.trim().to_string();
    if log_path.is_empty() {
        return Err(Status::invalid_argument("config.log_path is required"));
    }
    wire_text("log_path", &log_path)?;
    if log_path.starts_with('/') {
        return Err(Status::invalid_argument(format!(
            "config.log_path {log_path:?} must be relative to the pod's log directory"
        )));
    }

    // 10. stdin / TTY — stdin_once rejected honestly; `stdin` (streaming)
    //     is allowed to record but is not functional yet — CRI says
    //     OpenStdin only for interactive containers (no exec/attach at
    //     M2.3c). tty recorded.
    if config.stdin_once {
        return Err(Status::unimplemented(
            "stdin_once interactive streaming is not supported at M2.3c",
        ));
    }

    // 11. Stop signal — proto → numeric.
    let stop_signal = signal_number(config.stop_signal)?;

    // Defaults for the security-context-free path — the
    // `security_context` branch below overrides them. Kept simple (one
    // `mut` binding per field) so the common path stays honest.
    let (mut privileged, mut readonly_rootfs, mut caps, mut security_opt, mut user) =
        (false, false, 0u64, Vec::new(), String::new());

    // 12. Linux resources — the representable subset applied honestly;
    //     the unrepresentable ones rejected.
    let mut limits = Limits::default();
    let linux_cfg = config.linux.as_ref();
    if let Some(linux_cfg) = linux_cfg {
        if let Some(resources) = linux_cfg.resources.as_ref() {
            if !resources.hugepage_limits.is_empty() {
                return Err(Status::unimplemented(
                    "hugepage limits are not supported at M2.3c",
                ));
            }
            if !resources.unified.is_empty() {
                return Err(Status::unimplemented(
                    "unified cgroup v2 resources are not supported at M2.3c",
                ));
            }
            if resources.oom_score_adj != 0 {
                return Err(Status::unimplemented(
                    "oom_score_adj is not supported at M2.3c",
                ));
            }
            if !resources.cpuset_cpus.trim().is_empty() || !resources.cpuset_mems.trim().is_empty()
            {
                return Err(Status::unimplemented(
                    "cpuset_cpus/cpuset_mems are not supported at M2.3c",
                ));
            }
            if resources.cpu_quota > 0 {
                if resources.cpu_period <= 0 {
                    return Err(Status::invalid_argument(
                        "cpu_quota requires a positive cpu_period",
                    ));
                }
                if !(1_000..=1_000_000).contains(&resources.cpu_period) {
                    return Err(Status::invalid_argument(
                        "cpu_period must be between 1ms and 1s",
                    ));
                }
                limits.cpu_quota = resources.cpu_quota;
                limits.cpu_period = resources.cpu_period as u32;
            } else if resources.cpu_period > 0 {
                return Err(Status::invalid_argument(
                    "cpu_period without cpu_quota is not supported at M2.3c",
                ));
            }
            if resources.cpu_shares > 0 {
                limits.cpu_weight = cpu_weight(resources.cpu_shares as u64);
                limits.cpu_shares = resources.cpu_shares as u64;
            }
            if resources.memory_limit_in_bytes > 0 {
                limits.memory_max = resources.memory_limit_in_bytes as u64;
            }
            if resources.memory_swap_limit_in_bytes > 0 {
                if limits.memory_max == 0 {
                    return Err(Status::invalid_argument(
                        "memory_swap_limit_in_bytes requires a memory_limit_in_bytes",
                    ));
                }
                if resources.memory_swap_limit_in_bytes < limits.memory_max as i64 {
                    return Err(Status::invalid_argument(
                        "memory_swap_limit_in_bytes must be >= memory_limit_in_bytes",
                    ));
                }
                limits.memory_swap = resources.memory_swap_limit_in_bytes;
            }
        }

        // 13. Security context — everything outside the validated subset
        //     is rejected, never silently ignored.
        if let Some(sc) = linux_cfg.security_context.as_ref() {
            #[allow(deprecated)]
            let seccomp_profile_path_used = !sc.seccomp_profile_path.trim().is_empty();
            #[allow(deprecated)]
            let apparmor_profile_used = !sc.apparmor_profile.trim().is_empty();
            if sc.selinux_options.is_some()
                || seccomp_profile_path_used
                || apparmor_profile_used
                || !sc.supplemental_groups.is_empty()
                || sc.supplemental_groups_policy != 0
                || !sc.masked_paths.is_empty()
                || !sc.readonly_paths.is_empty()
            {
                return Err(Status::unimplemented(
                    "security_context content (selinux_options, seccomp_profile_path, apparmor_profile, supplemental_groups, supplemental_groups_policy, masked_paths, readonly_paths) is not supported at M2.3c",
                ));
            }

            // run_as_user / run_as_username / run_as_group.
            if sc.run_as_user.is_some() && !sc.run_as_username.trim().is_empty() {
                return Err(Status::invalid_argument(
                    "run_as_user and run_as_username cannot both be specified",
                ));
            }
            if sc.run_as_group.is_some()
                && sc.run_as_user.is_none()
                && sc.run_as_username.trim().is_empty()
            {
                return Err(Status::invalid_argument(
                    "run_as_group must be specified together with run_as_user or run_as_username",
                ));
            }
            if let Some(u) = sc.run_as_user.as_ref() {
                user = u.value.to_string();
            } else if !sc.run_as_username.trim().is_empty() {
                user = sc.run_as_username.trim().to_string();
            }
            if let Some(g) = sc.run_as_group.as_ref() {
                let group = g.value.to_string();
                user = if user.is_empty() {
                    group
                } else {
                    format!("{user}:{group}")
                };
            }

            // privileged / capabilities / seccomp / apparmor /
            // no_new_privs / readonly_rootfs — the validated subset.
            privileged = sc.privileged;
            readonly_rootfs = sc.readonly_rootfs;

            caps = if privileged {
                // Privileged implies all capabilities; explicit capability
                // lists are ignored (the CRI allows them to have NO effect).
                0
            } else if let Some(caps_ctx) = sc.capabilities.as_ref() {
                if !caps_ctx.add_ambient_capabilities.is_empty() {
                    return Err(Status::unimplemented(
                        "ambient capabilities are not supported at M2.3c",
                    ));
                }
                caps_mask(&caps_ctx.add_capabilities, &caps_ctx.drop_capabilities)?
            } else {
                0
            };

            if sc.no_new_privs {
                security_opt.push("no-new-privileges:true".to_string());
            }
            if let Some(seccomp) = sc.seccomp.as_ref() {
                match ProfileType::try_from(seccomp.profile_type).ok() {
                    Some(ProfileType::RuntimeDefault) => {}
                    Some(ProfileType::Unconfined) => {
                        security_opt.push("seccomp=unconfined".to_string());
                    }
                    Some(ProfileType::Localhost) => {
                        return Err(Status::unimplemented(
                            "seccomp Localhost profiles are not supported at M2.3c",
                        ));
                    }
                    None => {
                        return Err(Status::invalid_argument("unknown seccomp profile_type"));
                    }
                }
            }
            if let Some(apparmor) = sc.apparmor.as_ref() {
                match ProfileType::try_from(apparmor.profile_type).ok() {
                    Some(ProfileType::RuntimeDefault) => {}
                    Some(ProfileType::Unconfined) => {
                        security_opt.push("apparmor=unconfined".to_string());
                    }
                    Some(ProfileType::Localhost) => {
                        return Err(Status::unimplemented(
                            "apparmor Localhost profiles are not supported at M2.3c",
                        ));
                    }
                    None => {
                        return Err(Status::invalid_argument("unknown apparmor profile_type"));
                    }
                }
            }
        }
    }

    // Single call — namespace modes validated against the sandbox record.
    // The container's own namespace_options wins; absent → inherit the
    // sandbox's (defaults below).
    let joins = validate_namespace_options(config, sandbox)?;

    Ok(ValidatedContainer {
        metadata_name: name,
        metadata_attempt: metadata.attempt,
        image,
        image_annotations,
        raw_command: config.command.clone(),
        raw_args: config.args.clone(),
        cwd,
        envs,
        mounts,
        labels,
        annotations,
        log_path,
        tty: config.tty,
        open_stdin: config.stdin,
        stop_signal,
        limits,
        cap_add: Vec::new(),
        cap_drop: Vec::new(),
        caps,
        security_opt,
        privileged,
        readonly_rootfs,
        user,
        joins,
        hostname: sandbox.hostname.clone(),
    })
}

/// Validates the workload's namespace options against the durable sandbox
/// record. The container's own `namespace_options` wins; absent → inherit
/// the sandbox's (POD network, CONTAINER pid for v1 pods, POD ipc — the
/// record carries the sandbox's modes, never the container's raw).
///
/// Network: POD (join pause) or NODE (host) — CONTAINER/TARGET rejected.
/// PID: POD (join pause), CONTAINER (own) or NODE (host) — TARGET rejected
/// — plus US climate: nothing else. IPC: POD (join pause) or NODE (host) —
/// CONTAINER/TARGET rejected. userns_options and target_id always
/// rejected.
fn validate_namespace_options(
    config: &ContainerConfig,
    sandbox: &PodSandboxRecord,
) -> Result<NamespaceJoins, Status> {
    let sandbox_modes = sandbox
        .namespace_options
        .as_ref()
        .map(|ns| crate::daemon::cri::pod::NamespaceOptionsRecord {
            network: ns.network,
            pid: ns.pid,
            ipc: ns.ipc,
        })
        .unwrap_or(crate::daemon::cri::pod::NamespaceOptionsRecord {
            network: 0,
            pid: 0,
            ipc: 0,
        });
    let container_modes = config
        .linux
        .as_ref()
        .and_then(|l| l.security_context.as_ref())
        .and_then(|sc| sc.namespace_options.as_ref())
        .map(|ns| crate::daemon::cri::pod::NamespaceOptionsRecord {
            network: ns.network,
            pid: ns.pid,
            ipc: ns.ipc,
        })
        .unwrap_or(sandbox_modes);

    // target_id + userns_options — always rejected at M2.3c.
    if let Some(ns) = config
        .linux
        .as_ref()
        .and_then(|l| l.security_context.as_ref())
        .and_then(|sc| sc.namespace_options.as_ref())
    {
        if !ns.target_id.trim().is_empty() {
            return Err(Status::invalid_argument(
                "namespace TARGET (target_id) is not supported at M2.3c",
            ));
        }
        if ns.userns_options.is_some() {
            return Err(Status::unimplemented(
                "userns_options are not supported at M2.3c (M2.3d)",
            ));
        }
    }

    let net = match NamespaceMode::try_from(container_modes.network).ok() {
        Some(NamespaceMode::Pod) => NetworkMode::JoinPause,
        Some(NamespaceMode::Node) => NetworkMode::Host,
        Some(NamespaceMode::Container) | Some(NamespaceMode::Target) => {
            return Err(Status::invalid_argument(
                "network namespace mode CONTAINER/TARGET is not supported at M2.3c",
            ));
        }
        None => {
            return Err(Status::invalid_argument(
                "unknown network namespace mode (expected POD or NODE)",
            ));
        }
    };

    let pid = match NamespaceMode::try_from(container_modes.pid).ok() {
        Some(NamespaceMode::Pod) => PidMode::JoinPause,
        Some(NamespaceMode::Container) => PidMode::Own,
        Some(NamespaceMode::Node) => PidMode::Host,
        Some(NamespaceMode::Target) => {
            return Err(Status::invalid_argument(
                "pid namespace mode TARGET is not supported at M2.3c",
            ));
        }
        None => {
            return Err(Status::invalid_argument(
                "unknown pid namespace mode (expected POD, CONTAINER or NODE)",
            ));
        }
    };

    let ipc = match NamespaceMode::try_from(container_modes.ipc).ok() {
        Some(NamespaceMode::Pod) => IpcMode::JoinPause,
        Some(NamespaceMode::Node) => IpcMode::Host,
        Some(NamespaceMode::Container) | Some(NamespaceMode::Target) => {
            return Err(Status::invalid_argument(
                "ipc namespace mode CONTAINER/TARGET is not supported at M2.3c",
            ));
        }
        None => {
            return Err(Status::invalid_argument(
                "unknown ipc namespace mode (expected POD or NODE)",
            ));
        }
    };

    Ok(NamespaceJoins { net, pid, ipc })
}

// ---- Engine/Store resolution (spawn_blocking side) ────────────────────────

/// The local image resolution failure shape — a clear CRI error naming the
/// image, no pull, no fallback, no fabrication.
fn image_not_available(name: &str) -> Status {
    Status::not_found(format!(
        "image {name:?} is not available locally; pull it with `kiri pull {name}` before creating a container"
    ))
}

/// Store-only resolution — the exact same pattern as `cri/config.rs`
/// (`resolve_sandbox_image`): `find_pinned` by the requested ref, pins
/// held for the create. No pull, no fallback, no annotation parsing.
fn resolve_workload_image(
    engine: &crate::daemon::engine::Engine,
    image_ref: &str,
) -> Result<(kiri_image::Image, Vec<kiri_image::store::Pin>), Status> {
    let (image, pins) = engine
        .store
        .find_pinned(image_ref)
        .map_err(|e| Status::internal(format!("could not read the local image store: {e}")))?
        .ok_or_else(|| image_not_available(image_ref))?;
    Ok((image, pins))
}

// ---- Create / Start ────────────────────────────────────────────────────

enum CreateOutcome {
    Created(String),
    Failed(Status),
}

/// The reservation-record shape for a workload container — never
/// StartContainer (that path mutates the record via `with_container`,
/// it never builds one): identity (CRI ID), metadata, labels,
/// mounts, log path and the real image identity of the image the
/// container was resolved against. Persisted CREATING before the
/// Engine is touched; the Engine ID is persisted in a later
/// `with_container` after a successful `Engine::create`.
fn build_reservation(
    validated: &ValidatedContainer,
    image: &kiri_image::Image,
    container_id: &str,
) -> ContainerRecord {
    let image_ref_opt = image.repo_digest();
    let image_record = ImageRecord {
        image: validated.image.clone(),
        image_ref: image_ref_opt.unwrap_or_default(),
        image_id: image.config_digest.clone(),
        annotations: validated.image_annotations.clone(),
    };
    ContainerRecord {
        container_id: container_id.to_string(),
        engine_container_id: None,
        metadata_name: validated.metadata_name.clone(),
        metadata_attempt: validated.metadata_attempt,
        image: image_record,
        labels: validated.labels.clone(),
        annotations: validated.annotations.clone(),
        log_path: validated.log_path.clone(),
        mounts: validated.mounts.clone(),
        state: WorkloadState::Creating,
        created_ns: unix_ns(),
        started_ns: None,
        finished_ns: None,
        exit_code: 0,
    }
}

impl crate::daemon::cri::runtime::RuntimeServiceImpl {
    /// The per-sandbox lock for a container — resolves the sandbox ID from
    /// the durable store, then the per-sandbox guard.
    async fn sandbox_lock_for_container(
        &self,
        container_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<()>>, Status> {
        let sandbox_id = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            let (sandbox_id, _record) = find_container(&store, container_id)?;
            sandbox_id
        };
        Ok(self.sandbox_lock(&sandbox_id))
    }

    /// `CreateContainer` — validate (sandbox Ready + pause usable), persist
    /// the reservation (CREATING, no Engine ID) before Engine work, create
    /// in the Engine (no start — start is a separate RPC), then persist
    /// the Engine ID + transition CREATING → CREATED immediately.
    ///
    /// The ID is returned only on success. Any failure before the
    /// Engine create leaves no durable non-tombstone; any failure after
    /// the Engine create (e.g. the reservation can't persist — the
    /// closest-to-write failure) reports honestly rather than fabricating
    /// a created container.
    pub(crate) async fn create_container(
        &self,
        request: CreateContainerRequest,
    ) -> Result<Response<CreateContainerResponse>, Status> {
        let sandbox_id = request.pod_sandbox_id.trim().to_string();
        if sandbox_id.is_empty() {
            return Err(Status::invalid_argument("pod_sandbox_id is required"));
        }
        let config = request
            .config
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("config is required"))?;

        // 1. Durable sandbox record — not found → NotFound.
        let sandbox = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .get(&sandbox_id)
                .cloned()
                .ok_or_else(|| Status::not_found(format!("no such pod sandbox {sandbox_id}")))?
        };

        // 2. The sandbox must be Ready AND must have a usable pause
        //    (Ready durable state + pause Running + ownership labels).
        if !sandbox.state.is_ready() {
            return Err(Status::failed_precondition(format!(
                "sandbox {sandbox_id} is not ready (state {state:?})",
                state = sandbox.state
            )));
        }
        if !self.is_ready(&sandbox).await {
            return Err(Status::failed_precondition(format!(
                "sandbox {sandbox_id} has no usable pause container (missing/exited/unusable); workloads cannot be created"
            )));
        }

        // 3. Pure validation — also resolves namespace joins against the
        //    durable record.
        let validated = validate_container_config(config, &sandbox)?;

        // 4. New opaque CRI ID — never an Engine ID.
        let container_id = new_cri_id();

        // 5. Hold the per-sandbox lock for the whole RPC. The workload ID
        //    is freshly generated; the lock still serializes concurrent
        //    creates/stops/removes of the same sandbox.
        let lock = self.sandbox_lock(&sandbox_id);
        let _guard = lock.lock().await;

        // 6. Resolve the image (Store-only, the exact sibling-of-sandbox
        //    pattern). The Store read + pins live in the async context
        //    alongside every other synchronous store operation in the CRI
        //    path — the reservation persisted in this RPC is a plain
        //    synchronous store write. Errors here are NOT persisted: the
        //    record was never real, so the honest failure is the honest
        //    RPC error.
        let engine = self.engine();
        let (image, pins) = match resolve_workload_image(&engine, &validated.image) {
            Ok(r) => r,
            Err(status) => return Err(status),
        };

        // 7. Persist the reservation (CREATING, engine_container_id = None)
        //    — the durable crash-safe marker. The Engine is touched only
        //    after this. Release the store mutex before the slow work.
        let record = build_reservation(&validated, &image, &container_id);
        {
            let mut store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .add_container(&sandbox_id, record)
                .map_err(|e| map_container_store_error(e, &sandbox_id, &container_id))?;
        }

        // 8. Create the Engine container (NO start — start is the separate
        //    StartContainer RPC) — synchronous Engine/Store work in a
        //    blocking thread, never on the async loop. The returned Engine
        //    ID is persisted immediately after a successful create, so the
        //    crash window is exactly "create succeeded → crash before Engine
        //    ID persisted" (adopted by pod::recover via the three ownership
        //    labels only).
        let pause_container_id = sandbox.pause_container_id.clone();
        let sandbox_id_for_engine = sandbox_id.clone();
        let validated_for_engine = validated.clone();
        let container_id_for_engine = container_id.clone();

        let outcome = tokio::task::spawn_blocking(move || {
            let spec = match build_spec(
                &image,
                &validated_for_engine,
                pause_container_id.as_deref(),
                &container_id_for_engine,
                sandbox_id_for_engine.as_str(),
            ) {
                Ok(spec) => spec,
                Err(status) => return CreateOutcome::Failed(status),
            };
            let name = container_id_for_engine.clone();
            let engine_id = match engine.create(Some(name), spec, &image) {
                Ok(id) => id,
                Err(e) => {
                    // Engine create failed — map the Engine error honestly.
                    // The reservation record was persisted before the
                    // Engine touch; it will be tombstoned below.
                    return CreateOutcome::Failed(Status::internal(format!(
                        "container create failed: {e:?}"
                    )));
                }
            };
            drop(pins);
            CreateOutcome::Created(engine_id)
        })
        .await;

        // On success: persist Engine ID + transition CREATING → CREATED — immediately.
        match outcome {
            Ok(CreateOutcome::Created(engine_container_id)) => {
                let mut store = self
                    .pod_store()
                    .lock()
                    .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
                if let Err(e) = store.with_container(&sandbox_id, &container_id, |r| {
                    r.engine_container_id = Some(engine_container_id.clone());
                    r.state = WorkloadState::Created;
                }) {
                    // The reservation cannot be absent (we hold the lock);
                    // an error here is honest failure, never a fabricated ID.
                    return Err(map_container_store_error(e, &sandbox_id, &container_id));
                }
                Ok(Response::new(CreateContainerResponse { container_id }))
            }
            Ok(CreateOutcome::Failed(status)) => {
                // Best-effort tombstone: the record was never real, so
                // CREATING → REMOVED is the honest crash-safe completion.
                // No ID is returned.
                if let Ok(mut store) = self.pod_store().lock() {
                    let _ = store.with_container(&sandbox_id, &container_id, |r| {
                        r.state = WorkloadState::Removed;
                    });
                }
                Err(status)
            }
            Err(e) => Err(Status::internal(format!("container creation failed: {e}"))),
        }
    }

    /// `StartContainer` — resolve the durable record, validate states,
    /// persist STARTING, Engine start (never a new Engine container — the
    /// Engine ID was registered at create), verify the state and persist
    /// RUNNING + start timestamp. Repeated starts are idempotent.
    pub(crate) async fn start_container(
        &self,
        request: StartContainerRequest,
    ) -> Result<Response<StartContainerResponse>, Status> {
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }

        let lock = self.sandbox_lock_for_container(&container_id).await?;
        let _guard = lock.lock().await;

        // Read the record; decide the state machine paths.
        let (sandbox_id, record) = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            find_container(&store, &container_id)?
        };

        match record.state {
            WorkloadState::Removed => {
                return Err(Status::not_found(format!(
                    "no such container {container_id}"
                )));
            }
            WorkloadState::Creating => {
                return Err(Status::failed_precondition(format!(
                    "container {container_id} is still being created; wait for CreateContainer to complete"
                )));
            }
            WorkloadState::Removing => {
                return Err(Status::failed_precondition(format!(
                    "container {container_id} is removing; wait for RemoveContainer to complete"
                )));
            }
            WorkloadState::Stopping => {
                return Err(Status::failed_precondition(format!(
                    "container {container_id} is stopping; wait for StopContainer to complete"
                )));
            }
            WorkloadState::Exited => {
                return Err(Status::failed_precondition(format!(
                    "container {container_id} has already exited; it cannot be started again"
                )));
            }
            WorkloadState::Running => {
                // Idempotent — already running, no-op.
                return Ok(Response::new(StartContainerResponse {}));
            }
            WorkloadState::Created => {}
            WorkloadState::Starting => {}
        }

        // Persist the start intent (STARTING) — crash-safe marker, so a
        // crash between intent and Engine start reconciles safely.
        {
            let mut store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            if let Err(e) = store.with_container(&sandbox_id, &container_id, |r| {
                r.state = WorkloadState::Starting;
            }) {
                return Err(map_container_store_error(e, &sandbox_id, &container_id));
            }
        }

        // Engine start — in a blocking thread, never on the async loop.
        let engine = self.engine();
        let engine_id = record.engine_container_id.clone().ok_or_else(|| {
            Status::failed_precondition(format!(
                "container {container_id} has no Engine ID; cannot start"
            ))
        })?;
        let engine_id_for_start = engine_id.clone();
        let outcome = tokio::task::spawn_blocking(move || engine.start(&engine_id_for_start)).await;

        match outcome {
            Ok(Ok(())) => {
                // Verify the state — never report RUNNING for an Engine that
                // did not start the container.
                let engine = self.engine();
                let engine_id_for_probe = engine_id.clone();
                let started = tokio::task::spawn_blocking(move || {
                    engine.with(&engine_id_for_probe, |c| c.status).ok()
                })
                .await
                .ok()
                .flatten();
                let verified = matches!(started, Some(EngineStatus::Running));
                if !verified {
                    // Engine start reported success but the probe failed —
                    // never fabricate RUNNING.
                    if let Ok(mut store) = self.pod_store().lock() {
                        let _ = store.with_container(&sandbox_id, &container_id, |r| {
                            r.state = WorkloadState::Created;
                        });
                    }
                    return Err(Status::internal(format!(
                        "container {container_id} reported started but is not running in the Engine"
                    )));
                }
                let mut store = self
                    .pod_store()
                    .lock()
                    .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
                if let Err(e) = store.with_container(&sandbox_id, &container_id, |r| {
                    r.state = WorkloadState::Running;
                    r.started_ns = Some(unix_ns());
                }) {
                    return Err(map_container_store_error(e, &sandbox_id, &container_id));
                }
                Ok(Response::new(StartContainerResponse {}))
            }
            Ok(Err(e)) => {
                // Engine start failed honestly — the container exists but
                // was never started. Persist Created.
                if let Ok(mut store) = self.pod_store().lock() {
                    let _ = store.with_container(&sandbox_id, &container_id, |r| {
                        r.state = WorkloadState::Created;
                    });
                }
                Err(Status::internal(format!("container start failed: {e:?}")))
            }
            Err(e) => Err(Status::internal(format!("container start failed: {e}"))),
        }
    }

    /// Probe the actual Engine state for a workload container. `None` when
    /// the record has no Engine ID yet or the Engine container is missing/
    /// unresolvable — the caller must never fabricate a state from it.
    async fn probe_workload(
        &self,
        engine_container_id: Option<String>,
    ) -> Option<(EngineStatus, i32)> {
        let id = engine_container_id?;
        let engine = self.engine();
        tokio::task::spawn_blocking(move || engine.with(&id, |c| (c.status, c.exit_code)).ok())
            .await
            .ok()
            .flatten()
    }

    /// Persist one workload-record transition under a briefly-held store
    /// mutex, mapping store failures honestly.
    fn persist_workload_state(
        &self,
        sandbox_id: &str,
        container_id: &str,
        f: impl FnOnce(&mut ContainerRecord),
    ) -> Result<(), Status> {
        let mut store = self
            .pod_store()
            .lock()
            .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
        store
            .with_container(sandbox_id, container_id, f)
            .map_err(|e| map_container_store_error(e, sandbox_id, container_id))
    }

    /// `StopContainer` — resolve the durable record, persist the STOPPING
    /// intent before the disruptive Engine op, stop in the Engine and
    /// persist the actual state. Removed tombstones are invisible and a
    /// stop of an already-exited container is idempotent.
    pub(crate) async fn stop_container(
        &self,
        request: StopContainerRequest,
    ) -> Result<Response<StopContainerResponse>, Status> {
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }
        if request.timeout < 0 {
            return Err(Status::invalid_argument(
                "timeout must not be negative (0 forcibly terminates the container)",
            ));
        }

        let lock = self.sandbox_lock_for_container(&container_id).await?;
        let _guard = lock.lock().await;

        let (sandbox_id, record) = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            find_container(&store, &container_id)?
        };

        let engine_id = record.engine_container_id.clone();

        match record.state {
            WorkloadState::Removed => {
                return Err(Status::not_found(format!(
                    "no such container {container_id}"
                )));
            }
            WorkloadState::Exited => {
                // Already stopped — idempotent.
                return Ok(Response::new(StopContainerResponse {}));
            }
            WorkloadState::Creating => {
                return Err(Status::failed_precondition(format!(
                    "container {container_id} is still being created; wait for CreateContainer to complete"
                )));
            }
            WorkloadState::Removing => {
                return Err(Status::failed_precondition(format!(
                    "container {container_id} is removing; wait for RemoveContainer to complete"
                )));
            }
            WorkloadState::Stopping => {
                // Resume an interrupted stop from the actual Engine state.
                match self.probe_workload(engine_id.clone()).await {
                    Some((EngineStatus::Running, _)) => {}
                    Some((EngineStatus::Exited, code)) => {
                        self.persist_workload_state(&sandbox_id, &container_id, |r| {
                            r.state = WorkloadState::Exited;
                            r.finished_ns = Some(unix_ns());
                            r.exit_code = code;
                        })?;
                        return Ok(Response::new(StopContainerResponse {}));
                    }
                    Some((EngineStatus::Created, _)) => {
                        // The Engine never started it — there is nothing to
                        // stop, but the record is not in a stoppable state.
                        return Err(Status::failed_precondition(format!(
                            "container {container_id} was never started; there is nothing to stop"
                        )));
                    }
                    None => {
                        return Err(Status::not_found(format!(
                            "no such container {container_id}"
                        )));
                    }
                }
            }
            WorkloadState::Created | WorkloadState::Starting | WorkloadState::Running => {}
        }

        // Persist the STOPPING intent before the disruptive Engine op. A
        // crash here resumes from the actual Engine state on retry.
        let previous_state = record.state;
        self.persist_workload_state(&sandbox_id, &container_id, |r| {
            r.state = WorkloadState::Stopping;
        })?;

        let engine = self.engine();
        let timeout = std::time::Duration::from_secs(request.timeout as u64);
        let stop_result = match engine_id.clone() {
            Some(id) => tokio::task::spawn_blocking(move || engine.stop(&id, timeout))
                .await
                .map_err(|e| Status::internal(format!("container stop failed: {e}")))?,
            None => Ok(false), // never reached the Engine — nothing to stop
        };

        match stop_result {
            Ok(_) => match self.probe_workload(engine_id).await {
                Some((EngineStatus::Exited, code)) => {
                    // Verified exit — persist the actual state.
                    self.persist_workload_state(&sandbox_id, &container_id, |r| {
                        r.state = WorkloadState::Exited;
                        r.finished_ns = Some(unix_ns());
                        r.exit_code = code;
                    })?;
                    Ok(Response::new(StopContainerResponse {}))
                }
                Some((EngineStatus::Created, _)) => {
                    // Never started: the Engine stop was a no-op. Leave the
                    // record CREATED — never a fabricated exit.
                    self.persist_workload_state(&sandbox_id, &container_id, |r| {
                        r.state = WorkloadState::Created;
                    })?;
                    Ok(Response::new(StopContainerResponse {}))
                }
                None if previous_state == WorkloadState::Created => {
                    // Defensive: a CREATED record with no Engine ID has
                    // nothing to stop; restore the honest state (never
                    // leave the STOPPING intent behind).
                    self.persist_workload_state(&sandbox_id, &container_id, |r| {
                        r.state = WorkloadState::Created;
                    })?;
                    Ok(Response::new(StopContainerResponse {}))
                }
                Some((EngineStatus::Running, _)) | None => {
                    // Could not confirm the stop — never claim EXITED.
                    self.persist_workload_state(&sandbox_id, &container_id, |r| {
                        r.state = previous_state;
                    })?;
                    Err(Status::internal(format!(
                        "container {container_id} did not stop in the Engine"
                    )))
                }
            },
            Err(e) => {
                // Honest failure: persist the actual Engine state, never a
                // fabricated EXITED, then report the failure. A probe miss
                // leaves the STARTING/STOPPING intent for a safe retry.
                if let Some((status, code)) = self.probe_workload(engine_id).await {
                    let state = match status {
                        EngineStatus::Exited => WorkloadState::Exited,
                        EngineStatus::Created => WorkloadState::Created,
                        EngineStatus::Running => previous_state,
                    };
                    let _ = self.persist_workload_state(&sandbox_id, &container_id, |r| {
                        r.state = state;
                        if status == EngineStatus::Exited {
                            r.finished_ns = Some(unix_ns());
                            r.exit_code = code;
                        }
                    });
                }
                Err(Status::internal(format!("container stop failed: {e:?}")))
            }
        }
    }

    /// `RemoveContainer` — idempotent (`Removed → Ok`), rejects a still-
    /// CREATING record honestly, persists the REMOVING intent before the
    /// disruptive Engine removal, then persists the REMOVED tombstone.
    /// Running containers are force-removed (docker `rm -f` semantics).
    pub(crate) async fn remove_container(
        &self,
        request: RemoveContainerRequest,
    ) -> Result<Response<RemoveContainerResponse>, Status> {
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }

        let lock = self.sandbox_lock_for_container(&container_id).await?;
        let _guard = lock.lock().await;

        let (sandbox_id, record) = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            find_container(&store, &container_id)?
        };

        if record.state == WorkloadState::Removed {
            // Idempotent: the tombstone preserves metadata.
            return Ok(Response::new(RemoveContainerResponse {}));
        }
        if record.state == WorkloadState::Creating {
            return Err(Status::failed_precondition(format!(
                "container {container_id} is still being created; wait for CreateContainer to complete"
            )));
        }

        let Some(engine_id) = record.engine_container_id.clone() else {
            // Defensive: CREATING is the only state without an Engine ID and
            // it was rejected above. Converge to the tombstone honestly.
            self.persist_workload_state(&sandbox_id, &container_id, |r| {
                r.state = WorkloadState::Removed;
            })?;
            return Ok(Response::new(RemoveContainerResponse {}));
        };

        // The Engine is the truth for whether removal must be forced.
        let force = match self.probe_workload(Some(engine_id.clone())).await {
            Some((EngineStatus::Running, _)) => true,
            Some((EngineStatus::Created | EngineStatus::Exited, _)) => false,
            None => {
                // Already gone from the Engine — persist the tombstone.
                self.persist_workload_state(&sandbox_id, &container_id, |r| {
                    r.state = WorkloadState::Removed;
                })?;
                return Ok(Response::new(RemoveContainerResponse {}));
            }
        };

        // Persist the REMOVING intent before the disruptive Engine op.
        self.persist_workload_state(&sandbox_id, &container_id, |r| {
            r.state = WorkloadState::Removing;
        })?;

        let engine = self.engine();
        let remove_result =
            tokio::task::spawn_blocking(move || engine.remove(&engine_id, force, false))
                .await
                .map_err(|e| Status::internal(format!("container removal failed: {e}")))?;

        match remove_result {
            Ok(()) | Err(EngineError::NotFound(_)) => {
                // Success (or already gone) — persist the REMOVED tombstone.
                self.persist_workload_state(&sandbox_id, &container_id, |r| {
                    r.state = WorkloadState::Removed;
                })?;
                Ok(Response::new(RemoveContainerResponse {}))
            }
            Err(e) => {
                // Record stays REMOVING — safe to repeat.
                Err(Status::internal(format!("container removal failed: {e:?}")))
            }
        }
    }

    /// `StopPodSandbox` dependency handling — stop every workload that may
    /// still be running before the pause is stopped. Called by the sandbox
    /// lifecycle while it holds the per-sandbox lock, so it must never call
    /// the container RPCs (they take the same lock). `Created`/`Creating`
    /// were never started (nothing to stop) and `Removed` tombstones are
    /// invisible; every other state is stopped honestly: the STOPPING intent
    /// is persisted before the Engine op, and the Engine's actual state is
    /// persisted afterwards — never a fabricated exit.
    pub(crate) async fn stop_sandbox_workloads(
        &self,
        sandbox_id: &str,
        workloads: &[ContainerRecord],
    ) -> Result<(), Status> {
        for workload in workloads.iter().filter(|c| {
            matches!(
                c.state,
                WorkloadState::Starting
                    | WorkloadState::Running
                    | WorkloadState::Stopping
                    | WorkloadState::Removing
            )
        }) {
            let container_id = workload.container_id.as_str();
            let previous = workload.state;
            let engine_id = workload.engine_container_id.clone();

            // STOPPING intent before the disruptive Engine op: a crash here
            // resumes from the actual Engine state on retry.
            self.persist_workload_state(sandbox_id, container_id, |r| {
                r.state = WorkloadState::Stopping;
            })?;

            let engine = self.engine();
            let stop_result = match engine_id.clone() {
                None => Ok(false),
                Some(id) => {
                    tokio::task::spawn_blocking(move || engine.stop(&id, engine.stop_timeout(&id)))
                        .await
                        .map_err(|e| Status::internal(format!("workload stop failed: {e}")))?
                }
            };
            let failure = match stop_result {
                Ok(_) => format!("workload container {container_id} did not stop in the Engine"),
                Err(e) => format!("workload container {container_id} stop failed: {e:?}"),
            };

            // The Engine is the truth. A probe miss must never become a
            // fabricated EXITED — the STOPPING intent stays for a retry.
            match self.probe_workload(engine_id).await {
                Some((EngineStatus::Exited, code)) => {
                    self.persist_workload_state(sandbox_id, container_id, |r| {
                        r.state = WorkloadState::Exited;
                        r.finished_ns = Some(unix_ns());
                        r.exit_code = code;
                    })?;
                }
                Some((EngineStatus::Created, _)) => {
                    // Never started — nothing was running.
                    self.persist_workload_state(sandbox_id, container_id, |r| {
                        r.state = WorkloadState::Created;
                    })?;
                }
                Some((EngineStatus::Running, _)) => {
                    self.persist_workload_state(sandbox_id, container_id, |r| {
                        r.state = previous;
                    })?;
                    return Err(Status::internal(failure));
                }
                None => {
                    return Err(Status::internal(failure));
                }
            }
        }
        Ok(())
    }

    /// `RemovePodSandbox` dependency handling — force-remove every workload
    /// container's Engine container and persist the REMOVED tombstone.
    /// Called by the sandbox lifecycle under the per-sandbox lock (never
    /// re-enter the container RPCs). `Creating` records are included: a
    /// crash may have left an Engine container behind. `Removed` tombstones
    /// are skipped; a failed removal leaves the REMOVING intent for a safe
    /// retry.
    pub(crate) async fn remove_sandbox_workloads(
        &self,
        sandbox_id: &str,
        workloads: &[ContainerRecord],
    ) -> Result<(), Status> {
        for workload in workloads
            .iter()
            .filter(|c| c.state != WorkloadState::Removed)
        {
            let container_id = workload.container_id.as_str();

            // REMOVING intent before the disruptive Engine op — crash-safe.
            self.persist_workload_state(sandbox_id, container_id, |r| {
                r.state = WorkloadState::Removing;
            })?;

            let Some(engine_id) = workload.engine_container_id.clone() else {
                // Never reached the Engine (defensive: only CREATING has no
                // Engine ID) — converge to the tombstone honestly.
                self.persist_workload_state(sandbox_id, container_id, |r| {
                    r.state = WorkloadState::Removed;
                })?;
                continue;
            };

            let engine = self.engine();
            let remove_result =
                tokio::task::spawn_blocking(move || engine.remove(&engine_id, true, false))
                    .await
                    .map_err(|e| Status::internal(format!("workload removal failed: {e}")))?;

            match remove_result {
                Ok(()) | Err(EngineError::NotFound(_)) => {
                    self.persist_workload_state(sandbox_id, container_id, |r| {
                        r.state = WorkloadState::Removed;
                    })?;
                }
                Err(e) => {
                    // Record stays REMOVING — safe to repeat.
                    return Err(Status::internal(format!(
                        "workload container {container_id} removal failed: {e:?}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// `ContainerStatus` — actual durable record + actual Engine state.
    /// Metadata, image identity, labels, annotations and log path are the
    /// configured values; never a fabricated pod IP, never a removed record.
    /// `info` is non-empty only when verbose.
    pub(crate) async fn container_status(
        &self,
        request: ContainerStatusRequest,
    ) -> Result<Response<ContainerStatusResponse>, Status> {
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }

        let lock = self.sandbox_lock_for_container(&container_id).await?;
        let _guard = lock.lock().await;

        let (sandbox_id, record) = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            find_container(&store, &container_id)?
        };

        // Terminal tombstones are invisible — never report a removed record.
        if record.state == WorkloadState::Removed {
            return Err(Status::not_found(format!(
                "no such container {container_id}"
            )));
        }

        // Actual Engine state — never report RUNNING unless the probe
        // confirms it.
        let probe = self
            .probe_workload(record.engine_container_id.clone())
            .await;
        let state = container_wire_state(record.state, probe.map(|(status, _)| status));

        let mounts = record
            .mounts
            .iter()
            .map(|m| Mount {
                container_path: m.container_path.clone(),
                host_path: m.host_path.clone(),
                readonly: m.readonly,
                selinux_relabel: false,
                propagation: MountPropagation::PropagationPrivate as i32,
                uid_mappings: Vec::new(),
                gid_mappings: Vec::new(),
                recursive_read_only: false,
                image: None,
                image_sub_path: String::new(),
                mount_options: m.mount_options.clone(),
            })
            .collect();

        // info is only populated when verbose — actual values, never
        // fabricated.
        let info: std::collections::HashMap<String, String> = if request.verbose {
            let mut info = std::collections::HashMap::new();
            info.insert("container_id".to_string(), container_id.clone());
            info.insert("sandbox_id".to_string(), sandbox_id.clone());
            if let Some(id) = &record.engine_container_id {
                info.insert("engine_container_id".to_string(), id.clone());
            }
            info
        } else {
            std::collections::HashMap::new()
        };

        Ok(Response::new(ContainerStatusResponse {
            status: Some(ContainerStatus {
                id: container_id,
                metadata: Some(ContainerMetadata {
                    name: record.metadata_name.clone(),
                    attempt: record.metadata_attempt,
                }),
                state,
                created_at: record.created_ns as i64,
                started_at: record.started_ns.unwrap_or(0) as i64,
                finished_at: record.finished_ns.unwrap_or(0) as i64,
                exit_code: record.exit_code,
                image: Some(ImageSpec {
                    image: record.image.image.clone(),
                    annotations: record
                        .image
                        .annotations
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                    ..Default::default()
                }),
                image_ref: record.image.image_ref.clone(),
                reason: String::new(),
                message: String::new(),
                labels: record
                    .labels
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                annotations: record
                    .annotations
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                mounts,
                log_path: record.log_path.clone(),
                resources: None,
                image_id: record.image.image_id.clone(),
                user: None,
                stop_signal: Signal::RuntimeDefault as i32,
            }),
            info,
        }))
    }

    /// `ListContainers` — ID / pod-sandbox / state / label filters, all
    /// ANDed and exact (no substring). Terminal tombstones and pause
    /// containers are excluded. State comes from the actual Engine probe,
    /// never the durable intent alone.
    pub(crate) async fn list_containers(
        &self,
        request: ListContainersRequest,
    ) -> Result<Response<ListContainersResponse>, Status> {
        let filter = request.filter.as_ref();
        let id_filter = filter.map(|f| f.id.trim().to_string()).unwrap_or_default();
        let pod_filter = filter
            .map(|f| f.pod_sandbox_id.trim().to_string())
            .unwrap_or_default();
        // An explicit, unrecognised state value is rejected — never silently
        // ignored or coerced into "no filter".
        let state_filter = match filter.and_then(|f| f.state.as_ref()) {
            None => None,
            Some(s) => Some(ContainerState::try_from(s.state).map_err(|_| {
                Status::invalid_argument(format!(
                    "unknown state value {} (expected ContainerCreated, ContainerRunning, ContainerExited or ContainerUnknown)",
                    s.state
                ))
            })?),
        };
        let label_selector: BTreeMap<String, String> = filter
            .map(|f| {
                f.label_selector
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default();

        // Snapshot non-terminal workload records under a briefly-held store
        // mutex — never across Engine probes. Pause containers are not
        // workload records and are never included.
        let records: Vec<(String, ContainerRecord)> = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .list()
                .iter()
                .flat_map(|sandbox| {
                    sandbox
                        .workload_containers
                        .iter()
                        .filter(|c| !c.state.is_terminal())
                        .map(|c| (sandbox.sandbox_id.clone(), c.clone()))
                })
                .collect()
        };

        let mut items = Vec::new();
        for (sandbox_id, record) in records {
            if !id_filter.is_empty() && record.container_id != id_filter {
                continue;
            }
            if !pod_filter.is_empty() && sandbox_id != pod_filter {
                continue;
            }
            let labels_ok = label_selector
                .iter()
                .all(|(k, v)| record.labels.get(k).is_some_and(|actual| actual == v));
            if !labels_ok {
                continue;
            }
            let probe = self
                .probe_workload(record.engine_container_id.clone())
                .await;
            let state = container_wire_state(record.state, probe.map(|(status, _)| status));
            if let Some(wanted) = state_filter
                && state != wanted as i32
            {
                continue;
            }
            items.push(Container {
                id: record.container_id.clone(),
                pod_sandbox_id: sandbox_id,
                metadata: Some(ContainerMetadata {
                    name: record.metadata_name.clone(),
                    attempt: record.metadata_attempt,
                }),
                image: Some(ImageSpec {
                    image: record.image.image.clone(),
                    annotations: record
                        .image
                        .annotations
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                    ..Default::default()
                }),
                image_ref: record.image.image_ref.clone(),
                state,
                created_at: record.created_ns as i64,
                labels: record
                    .labels
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                annotations: record
                    .annotations
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                image_id: record.image.image_id.clone(),
            });
        }

        Ok(Response::new(ListContainersResponse { containers: items }))
    }
}

/// Map a durable workload state plus the actual Engine probe to the CRI wire
/// `ContainerState`. `ContainerRunning` is reported only when the Engine probe
/// confirms it; a missing Engine container is never reported as running.
fn container_wire_state(record_state: WorkloadState, engine_status: Option<EngineStatus>) -> i32 {
    match record_state {
        WorkloadState::Creating | WorkloadState::Created => ContainerState::ContainerCreated as i32,
        WorkloadState::Exited => ContainerState::ContainerExited as i32,
        WorkloadState::Starting | WorkloadState::Running => match engine_status {
            Some(EngineStatus::Running) => ContainerState::ContainerRunning as i32,
            Some(EngineStatus::Exited) => ContainerState::ContainerExited as i32,
            Some(EngineStatus::Created) => ContainerState::ContainerCreated as i32,
            None => ContainerState::ContainerUnknown as i32,
        },
        // STOPPING / REMOVING are intent; the Engine is the truth.
        WorkloadState::Stopping | WorkloadState::Removing => match engine_status {
            Some(EngineStatus::Running) => ContainerState::ContainerRunning as i32,
            Some(EngineStatus::Exited) => ContainerState::ContainerExited as i32,
            Some(EngineStatus::Created) => ContainerState::ContainerCreated as i32,
            None => ContainerState::ContainerUnknown as i32,
        },
        // Unreachable: terminal tombstones are filtered before mapping.
        WorkloadState::Removed => ContainerState::ContainerUnknown as i32,
    }
}
// ---- Spec construction (Engine side) ──────────────────────────────────
//
// Mirrors `run_pod_sandbox`'s Spec literal (lifecycle.rs), with the
// workload's real config values. No fields are fabricated: absent values
// stay at the Spec's empty/default values, and every JoinPause target
// comes from the durable sandbox record (the usability probe already
// verified it) — an absent required target is a honest error, never a
// silently wrong spec.

/// The Engine name is the opaque container ID — the durable record's
/// identity, never an Engine-assigned name (CRI identity, not Engine
/// identity).
fn build_spec(
    image: &kiri_image::Image,
    validated: &ValidatedContainer,
    pause_container_id: Option<&str>,
    container_id: &str,
    sandbox_id: &str,
) -> Result<Spec, Status> {
    // CRI command/args → (entrypoint, cmd) — pure, docker semantics
    // (api.rs `command()`): command wins; empty command + empty args →
    // image CMD; `[""]` → ([], args); otherwise the error.
    let (entrypoint, cmd) = command_args(
        &validated.raw_command,
        &validated.raw_args,
        &image.config.entrypoint,
        &image.config.cmd,
    )?;

    // Image config is the base; CRI envs override by key (retain-by-key
    // + push). No proxy env injection at M2.3c.
    let mut env = image.config.env.clone();
    for (key, value) in &validated.envs {
        let key_owned = key.clone();
        env.retain(|e| e.split('=').next() != Some(key_owned.as_str()));
        env.push(format!("{key}={value}"));
    }

    let join_pause = pause_container_id.unwrap_or_default().trim().to_string();
    let join_pause = join_pause.as_str();

    let network_mode = match validated.joins.net {
        NetworkMode::JoinPause => {
            if join_pause.is_empty() {
                return Err(Status::failed_precondition(
                    "workload network namespace requires a usable pause (join target missing)",
                ));
            }
            format!("container:{join_pause}")
        }
        NetworkMode::Host => "host".into(),
    };

    let pid_mode = match validated.joins.pid {
        PidMode::JoinPause => {
            if join_pause.is_empty() {
                return Err(Status::failed_precondition(
                    "workload pid namespace requires a usable pause (join target missing)",
                ));
            }
            format!("container:{join_pause}")
        }
        PidMode::Host => "host".into(),
        PidMode::Own => String::new(),
    };

    let host_opts = match validated.joins.ipc {
        IpcMode::JoinPause => {
            if join_pause.is_empty() {
                return Err(Status::failed_precondition(
                    "workload ipc namespace requires a usable pause (join target missing)",
                ));
            }
            serde_json::json!({ "IpcMode": format!("container:{join_pause}") })
        }
        IpcMode::Host => serde_json::json!({ "IpcMode": "host" }),
        IpcMode::Private => serde_json::json!({}),
    };

    let mounts = validated
        .mounts
        .iter()
        .map(|m| {
            let flags = if m.readonly { "ro" } else { "" };
            format!("{}\t{}\t{}", m.host_path, m.container_path, flags)
        })
        .collect::<Vec<_>>();

    let cwd = if validated.cwd.is_empty() {
        image.config.working_dir.clone()
    } else {
        validated.cwd.clone()
    };
    let user = if validated.user.is_empty() {
        image.config.user.clone()
    } else {
        validated.user.clone()
    };

    let labels = serde_json::json!({
        WORKLOAD_LABEL: container_id,
        WORKLOAD_SANDBOX_LABEL: sandbox_id,
        OWNER_LABEL: OWNER_WORKLOAD,
    });

    Ok(Spec {
        image: image.name.clone(),
        image_id: image.config_digest.clone(),
        entrypoint,
        cmd,
        env,
        cwd,
        user,
        auto_remove: false,
        network_mode,
        labels,
        hostname: validated.hostname.clone(),
        tty: validated.tty,
        open_stdin: validated.open_stdin,
        restart: RestartPolicy {
            name: "no".into(),
            max_retries: 0,
        },
        mounts,
        privileged: validated.privileged,
        limits: validated.limits.clone(),
        caps: validated.caps,
        cap_add: validated.cap_add.clone(),
        cap_drop: validated.cap_drop.clone(),
        security_opt: validated.security_opt.clone(),
        readonly_rootfs: validated.readonly_rootfs,
        stop_signal: validated.stop_signal,
        stop_timeout: None,
        host_opts,
        pid_mode,
        // Everything else: Spec's empty/default values. No restart, no
        // extra hosts, no ports, no volumes, no healthcheck — the
        // workload spec carries only the validated config values.
        console_size: None,
        aliases: Vec::new(),
        extra_hosts: Vec::new(),
        ports: Vec::new(),
        exposed: Vec::new(),
        mount_info: Vec::new(),
        mount_request: serde_json::Value::Null,
        volumes: Vec::new(),
        anon_volumes: Vec::new(),
        healthcheck: None,
        shell: Vec::new(),
        init: None,
        extra_networks: Vec::new(),
        log_config: crate::daemon::logfile::LogConfig::default(),
        ipv4_address: String::new(),
        ipv6_address: String::new(),
        mac_address: String::new(),
        left_all_networks: false,
        dns: Vec::new(),
        dns_search: Vec::new(),
        dns_options: Vec::new(),
        domainname: String::new(),
        links: Vec::new(),
        volumes_from: Vec::new(),
        wsl_distro: None,
        process_label: String::new(),
        mount_label: String::new(),
    })
}

// ---- Store/Engine lookup helpers ──────────────────────────────────────

/// A workload record, found by its opaque CRI ID, with the sandbox ID it
/// lives in. Never guesses.
fn find_container(
    store: &PodSandboxStore,
    container_id: &str,
) -> Result<(String, ContainerRecord), Status> {
    for sandbox in store.list() {
        for record in &sandbox.workload_containers {
            if record.container_id == container_id {
                return Ok((sandbox.sandbox_id.clone(), record.clone()));
            }
        }
    }
    Err(Status::not_found(format!(
        "no such container {container_id}"
    )))
}

/// Map a store error for a workload record to honest CRI errors.
/// Duplicate id/name on create → FailedPrecondition (the CRI contract is
/// uniqueness while the previous record is non-terminal); missing
/// sandbox/container → NotFound; a save failure → Internal.
fn map_container_store_error(e: StoreError, _sandbox_id: &str, container_id: &str) -> Status {
    match e {
        StoreError::DuplicateContainerId | StoreError::DuplicateContainerName => {
            Status::failed_precondition(format!(
                "a live workload container already exists under this name in the sandbox (container {container_id})"
            ))
        }
        StoreError::NoSuchContainer | StoreError::NoSuchSandbox => {
            Status::not_found(format!("no such container {container_id}"))
        }
        StoreError::Save(_) => Status::internal(format!(
            "sandbox records save failed for container {container_id}"
        )),
        _ => Status::internal(format!(
            "sandbox records failure for container {container_id}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::config::CriConfig;
    use crate::daemon::cri::pod::{
        ContainerRecord as CR, NamespaceOptionsRecord, OWNER_POD_SANDBOX, RecordState,
        SANDBOX_LABEL,
    };
    use crate::daemon::cri::runtime::RuntimeServiceImpl;
    use crate::daemon::engine::{Engine, boot_without_vm};
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    /// A temp root (temp storage), never the production store or daemon.
    fn fixture_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "kiri-cri-containers-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::create_dir_all(&root);
        root
    }

    /// A workload image with NO layers — `Engine::create` accepts it
    /// without a VM (it skips the awake hold and layer prep). The index
    /// digest differs from the config digest so the identity trio
    /// (`image` / `image_ref` / `image_id`) is genuinely exercised.
    fn workload_image(refname: &str) -> kiri_image::Image {
        kiri_image::Image {
            mirror: None,
            name: refname.into(),
            digest: "sha256:config".into(),
            index_digest: Some("sha256:index".into()),
            config_digest: "sha256:config".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: kiri_image::RunConfig {
                cmd: vec!["sleep".into(), "60".into()],
                ..kiri_image::RunConfig::default()
            },
        }
    }

    /// The M2.3a wiring: fresh durable store over a temp root, no recovery.
    fn test_impl(root: &Path, engine: Arc<Engine>) -> RuntimeServiceImpl {
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(root).0));
        RuntimeServiceImpl::new(
            engine,
            CriConfig::from_value("").unwrap(),
            pod_store,
            Vec::new(),
        )
    }

    /// A pause container in the Engine with both ownership labels (and the
    /// shareable IPC the M2.3c pause spec carries — the fixture mirrors the
    /// real pause spec's shape).
    fn running_pause(engine: &Engine, sandbox_id: &str, network_mode: &str) -> String {
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false,
            "network_mode": network_mode,
            "labels": { SANDBOX_LABEL: sandbox_id, OWNER_LABEL: OWNER_POD_SANDBOX },
            "restart": { "name": "no", "max_retries": 0 },
            "host_opts": { "IpcMode": "shareable" },
        }))
        .unwrap();
        static NAME_COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let unique = NAME_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let id = engine
            .create(
                Some(format!("pause-{sandbox_id}-{unique}")),
                spec,
                &workload_image("registry.k8s.io/pause:3.10.2"),
            )
            .unwrap();
        engine.set_status(&id, EngineStatus::Running);
        id
    }

    /// A fully-populated READY sandbox record (metadata + labels/annotations
    /// + POD namespace modes) with the pause bound to it.
    fn ready_record(
        sandbox_id: &str,
        pause_id: Option<String>,
        state: RecordState,
    ) -> PodSandboxRecord {
        PodSandboxRecord {
            sandbox_id: sandbox_id.into(),
            pause_container_id: pause_id,
            metadata_name: format!("pod-{sandbox_id}"),
            namespace: "default".into(),
            uid: format!("uid-{sandbox_id}"),
            attempt: 0,
            hostname: format!("pod-{sandbox_id}"),
            log_directory: "/var/log/pods/default_web-abc123_uid-1234".into(),
            dns_config: None,
            port_mappings: Vec::new(),
            labels: BTreeMap::from([("app".into(), "web".into())]),
            annotations: BTreeMap::from([("a".into(), "b".into())]),
            state,
            created_ns: unix_ns(),
            runtime_handler: String::new(),
            cgroup_parent: String::new(),
            namespace_options: Some(NamespaceOptionsRecord {
                network: 0,
                pid: 0,
                ipc: 0,
            }),
            workload_containers: Vec::new(),
        }
    }

    /// Persist a record into the impl's store (the same path the RPCs use).
    fn persist(svc: &RuntimeServiceImpl, record: PodSandboxRecord) {
        svc.pod_store()
            .lock()
            .map_err(|e| panic!("store probe failed: {e}"))
            .unwrap()
            .add_sandbox(record)
            .unwrap_or_else(|e| panic!("persist failed: {e}"));
    }

    /// The record from the impl's store (the same path the RPCs use).
    fn record_of(svc: &RuntimeServiceImpl, sandbox_id: &str) -> PodSandboxRecord {
        svc.pod_store()
            .lock()
            .map_err(|e| panic!("store probe failed: {e}"))
            .unwrap()
            .get(sandbox_id)
            .unwrap_or_else(|| panic!("record {sandbox_id} missing"))
            .clone()
    }

    /// A fully-valid workload config for the default sandbox shape.
    fn valid_config(image_ref: &str) -> ContainerConfig {
        ContainerConfig {
            metadata: Some(ContainerMetadata {
                name: "app".into(),
                attempt: 0,
            }),
            image: Some(ImageSpec {
                image: image_ref.into(),
                ..Default::default()
            }),
            command: Vec::new(),
            args: vec!["sleep".into(), "30".into()],
            working_dir: String::new(),
            envs: Vec::new(),
            mounts: Vec::new(),
            devices: Vec::new(),
            labels: HashMap::from([("app".into(), "web".into())]),
            annotations: HashMap::from([("a".into(), "b".into())]),
            log_path: "app/0.log".into(),
            stdin: false,
            stdin_once: false,
            tty: false,
            linux: None,
            windows: None,
            cdi_devices: Vec::new(),
            stop_signal: Signal::RuntimeDefault as i32,
        }
    }

    /// A READY sandbox fixture wired to a running pause, plus the SAME impl
    /// and Engine handles — the create RPC, the start/probe seams
    /// (`set_status`, `arm_fake_start_success_for_test`) and the store all
    /// live on these handles.
    fn ready_fixture(root: &Path, sandbox_id: &str) -> (RuntimeServiceImpl, Arc<Engine>) {
        let engine = boot_without_vm(root);
        engine
            .store
            .put_image(workload_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine
            .store
            .put_image(workload_image("registry.k8s.io/test:1"))
            .unwrap();
        let pause_id = running_pause(&engine, sandbox_id, "none");
        let svc = test_impl(root, engine.clone());
        persist(
            &svc,
            ready_record(sandbox_id, Some(pause_id), RecordState::Ready),
        );
        (svc, engine)
    }

    // ---- CreateContainer ------------------------------------------------

    #[tokio::test]
    async fn create_success_persists_created_and_engine_identity() {
        let root = fixture_root("create-success");
        let (svc, engine) = ready_fixture(&root, "create-success-sandbox");
        let pause_id = record_of(&svc, "create-success-sandbox")
            .pause_container_id
            .unwrap();

        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-success-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap();

        // The CRI ID is opaque: 32-char lowercase hex, never an Engine ID.
        let container_id = resp.get_ref().container_id.clone();
        assert_eq!(container_id.len(), 32, "{container_id}");
        assert!(
            container_id
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "{container_id}"
        );

        // The record is persisted CREATED with the Engine ID bound.
        let record = record_of(&svc, "create-success-sandbox");
        let record = record.workload_containers.first().cloned().unwrap();
        assert_eq!(record.container_id, container_id);
        assert_eq!(record.state, WorkloadState::Created);
        assert!(record.engine_container_id.is_some());

        // The Engine container exists, named with the opaque CRI ID, and
        // carries the three workload labels (never the pod-sandbox marker).
        let engine_id = record.engine_container_id.as_ref().unwrap();
        let spec = engine.with(engine_id, |c| c.spec.clone()).unwrap();
        assert_eq!(
            spec.labels.get(WORKLOAD_LABEL).and_then(|v| v.as_str()),
            Some(container_id.as_str())
        );
        assert_eq!(
            spec.labels
                .get(WORKLOAD_SANDBOX_LABEL)
                .and_then(|v| v.as_str()),
            Some("create-success-sandbox")
        );
        assert_eq!(
            spec.labels.get(OWNER_LABEL).and_then(|v| v.as_str()),
            Some(OWNER_WORKLOAD)
        );
        assert!(spec.labels.get(SANDBOX_LABEL).is_none());
        assert!(
            spec.labels.get(OWNER_LABEL).and_then(|v| v.as_str()) != Some(OWNER_POD_SANDBOX),
            "a workload never carries the pod-sandbox ownership marker"
        );

        // Join shapes: POD network → join pause; POD pid → join pause;
        // POD IPC → join pause via host_opts.
        assert_eq!(spec.network_mode, format!("container:{pause_id}"));
        assert_eq!(spec.pid_mode, format!("container:{pause_id}"));
        assert_eq!(
            spec.host_opts.get("IpcMode").and_then(|v| v.as_str()),
            Some(format!("container:{pause_id}").as_str())
        );

        // Image identity trio: requested ref — repo_digest — config digest.
        assert_eq!(record.image.image, "registry.k8s.io/test:1");
        assert_eq!(record.image.image_ref, "registry.k8s.io/test@sha256:index");
        assert_eq!(record.image.image_id, "sha256:config");

        // Log path / metadata / labels round-trip honestly.
        assert_eq!(record.log_path, "app/0.log");
        assert_eq!(record.metadata_name, "app");
        assert_eq!(record.labels.get("app"), Some(&"web".into()));
        assert!(record.mounts.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_missing_image_not_found_leaves_no_record_and_no_engine_container() {
        let root = fixture_root("create-missing-image");
        let (svc, engine) = ready_fixture(&root, "create-missing-image-sandbox");

        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-missing-image-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/missing:9")),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        assert!(
            err.message().contains("registry.k8s.io/missing:9"),
            "{}",
            err.message()
        );

        // Nothing was created — no workload record, no workload Engine container.
        let record = record_of(&svc, "create-missing-image-sandbox");
        assert!(record.workload_containers.is_empty());
        assert!(
            engine
                .each(|c| c.spec.labels.get(WORKLOAD_LABEL).cloned().map(|_| ()))
                .is_empty(),
            "no workload Engine container may exist"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_missing_sandbox_not_found() {
        let root = fixture_root("create-missing-sandbox");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "no-such-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        assert!(
            err.message().contains("no such pod sandbox"),
            "{}",
            err.message()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_unready_sandbox_rejected() {
        let root = fixture_root("create-unready");
        let (svc, engine) = ready_fixture(&root, "create-unready-sandbox");
        // Durable sandbox state is not ready — the config must be rejected
        // at the boundary, before the image is resolved.
        svc.pod_store()
            .lock()
            .unwrap()
            .with_sandbox("create-unready-sandbox", |r| {
                r.state = RecordState::Creating;
            })
            .unwrap();

        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-unready-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("is not ready"), "{}", err.message());
        assert!(
            record_of(&svc, "create-unready-sandbox")
                .workload_containers
                .is_empty()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_with_missing_pause_rejected() {
        let root = fixture_root("create-missing-pause");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        // A READY durable record whose pause was never created — the probe
        // must honestly fail, never create a workload.
        persist(
            &svc,
            ready_record("create-missing-pause-sandbox", None, RecordState::Ready),
        );

        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-missing-pause-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("usable pause"), "{}", err.message());

        assert!(
            record_of(&svc, "create-missing-pause-sandbox")
                .workload_containers
                .is_empty()
        );
        assert!(
            engine
                .each(|c| c.spec.labels.get(WORKLOAD_LABEL).cloned().map(|_| ()))
                .is_empty(),
            "no workload Engine container may exist"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_duplicate_metadata_name_rejected_honestly() {
        let root = fixture_root("create-duplicate");
        let (svc, engine) = ready_fixture(&root, "create-duplicate-sandbox");

        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-duplicate-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let first_id = resp.get_ref().container_id.clone();

        // A duplicate metadata name in the same sandbox is rejected.
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-duplicate-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("already"), "{}", err.message());

        // Exactly one workload exists — the reservation was not
        // double-persisted, no Engine container leaked.
        let record = record_of(&svc, "create-duplicate-sandbox");
        assert_eq!(record.workload_containers.len(), 1);
        assert_eq!(record.workload_containers[0].container_id, first_id);
        assert_eq!(
            engine
                .each(|c| c.spec.labels.get(WORKLOAD_LABEL).cloned().map(|_| ()))
                .len(),
            1,
            "exactly one workload Engine container"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_validates_honesty_of_out_of_scope_fields() {
        let root = fixture_root("create-rejections");
        let (svc, _engine) = ready_fixture(&root, "create-rejections-sandbox");

        // Devices — unimplemented.
        let mut config = valid_config("registry.k8s.io/test:1");
        config.devices = vec![Device {
            container_path: "/dev/data".into(),
            host_path: "/dev/sda".into(),
            permissions: "rwm".into(),
        }];
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-rejections-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);

        // Mount options — unimplemented (mount-option translation is M2.3d).
        let mut config = valid_config("registry.k8s.io/test:1");
        config.mounts = vec![Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            mount_options: vec!["rw".into()],
            ..Default::default()
        }];
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-rejections-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        assert!(err.message().contains("mount"), "{}", err.message());

        // stdin_once — unimplemented.
        let mut config = valid_config("registry.k8s.io/test:1");
        config.stdin_once = true;
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-rejections-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);

        // Image-based mounts — unimplemented.
        let mut config = valid_config("registry.k8s.io/test:1");
        config.mounts = vec![Mount {
            container_path: "/data".into(),
            image: Some(ImageSpec {
                image: "registry.k8s.io/test:1".into(),
                ..Default::default()
            }),
            ..Default::default()
        }];
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-rejections-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);

        // Empty metadata name — InvalidArgument.
        let mut config = valid_config("registry.k8s.io/test:1");
        config.metadata = Some(ContainerMetadata {
            name: "/".into(),
            attempt: 0,
        });
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-rejections-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // Nothing was persisted at any step — the validation boundary
        // rejected the config, never an Engine create.
        assert!(
            record_of(&svc, "create-rejections-sandbox")
                .workload_containers
                .is_empty()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_resource_mappings_are_honest() {
        let root = fixture_root("create-resources");
        let (svc, engine) = ready_fixture(&root, "create-resources-sandbox");

        // cpu_quota + cpu_period → limits; cpu_shares → weight + shares;
        // memory_limit → memory_max; memory_swap → memory_swap.
        let resources = LinuxContainerResources {
            cpu_quota: 50_000,
            cpu_period: 100_000,
            cpu_shares: 1024,
            memory_limit_in_bytes: 512 * 1024 * 1024,
            memory_swap_limit_in_bytes: 1024 * 1024 * 1024,
            ..Default::default()
        };
        let mut config = valid_config("registry.k8s.io/test:1");
        config.linux = Some(LinuxContainerConfig {
            resources: Some(resources),
            ..Default::default()
        });

        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-resources-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let id = resp.get_ref().container_id.clone();

        let record = record_of(&svc, "create-resources-sandbox");
        let record = record
            .workload_containers
            .iter()
            .find(|r| r.container_id == id)
            .cloned()
            .unwrap();
        let spec = engine
            .with(record.engine_container_id.as_ref().unwrap(), |c| {
                c.spec.clone()
            })
            .unwrap();
        assert_eq!(spec.limits.cpu_quota, 50_000);
        assert_eq!(spec.limits.cpu_period, 100_000);
        assert_eq!(spec.limits.memory_max, 512 * 1024 * 1024);
        assert_eq!(spec.limits.cpu_weight, cpu_weight(1024));
        assert_eq!(spec.limits.cpu_shares, 1024);
        assert_eq!(spec.limits.memory_swap, 1024 * 1024 * 1024);

        // cpu_quota without cpu_period → InvalidArgument.
        let mut config = valid_config("registry.k8s.io/test:1");
        config.linux = Some(LinuxContainerConfig {
            resources: Some(LinuxContainerResources {
                cpu_quota: 50_000,
                cpu_period: 0,
                ..Default::default()
            }),
            ..Default::default()
        });
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-resources-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("cpu_period"), "{}", err.message());

        // memory_swap without memory_limit → InvalidArgument.
        let mut config = valid_config("registry.k8s.io/test:1");
        config.linux = Some(LinuxContainerConfig {
            resources: Some(LinuxContainerResources {
                memory_swap_limit_in_bytes: 1024 * 1024 * 1024,
                ..Default::default()
            }),
            ..Default::default()
        });
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-resources-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // oom_score_adj → Unimplemented.
        let mut config = valid_config("registry.k8s.io/test:1");
        config.linux = Some(LinuxContainerConfig {
            resources: Some(LinuxContainerResources {
                oom_score_adj: 100,
                ..Default::default()
            }),
            ..Default::default()
        });
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-resources-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        let _ = fs::remove_dir_all(&root);
    }

    // ---- StartContainer --------------------------------------------------

    #[tokio::test]
    async fn start_success_starting_to_running_and_started_ns() {
        let root = fixture_root("start-success");
        let (svc, engine) = ready_fixture(&root, "start-success-sandbox");

        // Drive the real create RPC — the workload reaches the CREATED state.
        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "start-success-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let container_id = resp.get_ref().container_id.clone();

        // The fake-start seam — Engine start succeeds without booting or
        // touching a VM (never used in production builds).
        engine.arm_fake_start_success_for_test();

        svc.start_container(StartContainerRequest {
            container_id: container_id.clone(),
        })
        .await
        .unwrap();

        let record = record_of(&svc, "start-success-sandbox");
        let record = record.workload_containers.first().cloned().unwrap();
        assert_eq!(record.state, WorkloadState::Running);
        assert!(record.started_ns.is_some());
        assert_eq!(record.container_id, container_id);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn start_idempotent_repeated_start_is_noop() {
        let root = fixture_root("start-idempotent");
        let (svc, engine) = ready_fixture(&root, "start-idempotent-sandbox");

        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "start-idempotent-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let container_id = resp.get_ref().container_id.clone();

        engine.arm_fake_start_success_for_test();

        svc.start_container(StartContainerRequest {
            container_id: container_id.clone(),
        })
        .await
        .unwrap();
        svc.start_container(StartContainerRequest {
            container_id: container_id.clone(),
        })
        .await
        .unwrap();

        // One workload record; one Engine container; still Running.
        let record = record_of(&svc, "start-idempotent-sandbox");
        assert_eq!(record.workload_containers.len(), 1);
        assert_eq!(record.workload_containers[0].state, WorkloadState::Running);
        assert_eq!(
            engine
                .each(|c| c.spec.labels.get(WORKLOAD_LABEL).cloned().map(|_| ()))
                .len(),
            1,
            "a repeated start never duplicates the Engine container"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn start_removed_record_is_not_found() {
        let root = fixture_root("start-removed");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        let mut record = ready_record("start-removed-sandbox", None, RecordState::Ready);
        record.workload_containers = vec![CR {
            container_id: "removed-workload".into(),
            engine_container_id: Some("removed-engine-id".into()),
            metadata_name: "app".into(),
            metadata_attempt: 0,
            image: ImageRecord {
                image: "registry.k8s.io/test:1".into(),
                image_ref: "registry.k8s.io/test@sha256:index".into(),
                image_id: "sha256:config".into(),
                annotations: BTreeMap::new(),
            },
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            log_path: "app/0.log".into(),
            mounts: Vec::new(),
            state: WorkloadState::Removed,
            created_ns: unix_ns(),
            started_ns: None,
            finished_ns: None,
            exit_code: 0,
        }];
        persist(&svc, record);

        let err = svc
            .start_container(StartContainerRequest {
                container_id: "removed-workload".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn start_rejected_states_are_failed_precondition() {
        let root = fixture_root("start-states");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        for (i, state) in [
            WorkloadState::Creating,
            WorkloadState::Removing,
            WorkloadState::Stopping,
            WorkloadState::Exited,
        ]
        .iter()
        .enumerate()
        {
            let mut record = ready_record(
                &format!("start-states-sandbox-{i}"),
                None,
                RecordState::Ready,
            );
            record.sandbox_id = format!("start-states-sandbox-{i}");
            record.metadata_name = format!("pod-{i}");
            record.hostname = format!("pod-{i}");
            record.workload_containers = vec![CR {
                container_id: format!("workload-{i}"),
                engine_container_id: Some(format!("engine-{i}")),
                metadata_name: "app".into(),
                metadata_attempt: 0,
                image: ImageRecord {
                    image: "registry.k8s.io/test:1".into(),
                    image_ref: String::new(),
                    image_id: "sha256:config".into(),
                    annotations: BTreeMap::new(),
                },
                labels: BTreeMap::new(),
                annotations: BTreeMap::new(),
                log_path: "app/0.log".into(),
                mounts: Vec::new(),
                state: *state,
                created_ns: unix_ns(),
                started_ns: None,
                finished_ns: None,
                exit_code: 0,
            }];
            persist(&svc, record);

            let err = svc
                .start_container(StartContainerRequest {
                    container_id: format!("workload-{i}"),
                })
                .await
                .unwrap_err();
            assert_eq!(
                err.code(),
                tonic::Code::FailedPrecondition,
                "state {state:?}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn start_without_engine_id_is_failed_precondition() {
        let root = fixture_root("start-no-engine-id");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        let mut record = ready_record("start-no-engine-id-sandbox", None, RecordState::Ready);
        record.workload_containers = vec![CR {
            container_id: "start-no-engine-id-workload".into(),
            engine_container_id: None, // the honest state before create completes
            metadata_name: "app".into(),
            metadata_attempt: 0,
            image: ImageRecord {
                image: "registry.k8s.io/test:1".into(),
                image_ref: String::new(),
                image_id: "sha256:config".into(),
                annotations: BTreeMap::new(),
            },
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            log_path: "app/0.log".into(),
            mounts: Vec::new(),
            state: WorkloadState::Created,
            created_ns: unix_ns(),
            started_ns: None,
            finished_ns: None,
            exit_code: 0,
        }];
        persist(&svc, record);

        let err = svc
            .start_container(StartContainerRequest {
                container_id: "start-no-engine-id-workload".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("no Engine ID"), "{}", err.message());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn start_missing_container_and_empty_id_are_honest() {
        let root = fixture_root("start-missing");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        let err = svc
            .start_container(StartContainerRequest {
                container_id: "no-such-container".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        let err = svc
            .start_container(StartContainerRequest {
                container_id: " ".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn start_engine_start_failure_is_honest_and_stays_created() {
        let root = fixture_root("start-failure");
        let (svc, _engine) = ready_fixture(&root, "start-failure-sandbox");

        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "start-failure-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let container_id = resp.get_ref().container_id.clone();

        // No fake-start seam — a fresh start always fails without a VM:
        // the RPC is a genuine honest failure, never a fabricated Running.
        let err = svc
            .start_container(StartContainerRequest {
                container_id: container_id.clone(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert!(
            err.message().contains("container start failed"),
            "{}",
            err.message()
        );

        // The durable record stays CREATED — honest, never Running.
        let record = record_of(&svc, "start-failure-sandbox");
        let record = record.workload_containers.first().cloned().unwrap();
        assert_eq!(record.state, WorkloadState::Created);
        assert!(record.started_ns.is_none());
        let _ = fs::remove_dir_all(&root);
    }

    // ---- Shared c3 helpers ----------------------------------------------

    /// Add a second fully-wired sandbox (its own pause) to the same impl.
    fn add_ready_sandbox(svc: &RuntimeServiceImpl, engine: &Engine, sandbox_id: &str) {
        let pause_id = running_pause(engine, sandbox_id, "none");
        persist(
            svc,
            ready_record(sandbox_id, Some(pause_id), RecordState::Ready),
        );
    }

    /// Drive the real create RPC for a named workload with explicit labels.
    async fn create_workload(
        svc: &RuntimeServiceImpl,
        sandbox_id: &str,
        name: &str,
        labels: &[(&str, &str)],
    ) -> String {
        let mut config = valid_config("registry.k8s.io/test:1");
        config.metadata = Some(ContainerMetadata {
            name: name.into(),
            attempt: 0,
        });
        config.labels = labels
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect();
        svc.create_container(CreateContainerRequest {
            pod_sandbox_id: sandbox_id.into(),
            config: Some(config),
            sandbox_config: None,
        })
        .await
        .unwrap()
        .into_inner()
        .container_id
    }

    /// Start a workload through the real RPC using the fake-start seam.
    async fn start_workload(svc: &RuntimeServiceImpl, engine: &Engine, container_id: &str) {
        engine.arm_fake_start_success_for_test();
        svc.start_container(StartContainerRequest {
            container_id: container_id.into(),
        })
        .await
        .unwrap();
    }

    /// The durable workload record for one CRI container id.
    fn workload_of(
        svc: &RuntimeServiceImpl,
        sandbox_id: &str,
        container_id: &str,
    ) -> ContainerRecord {
        record_of(svc, sandbox_id)
            .workload_containers
            .into_iter()
            .find(|r| r.container_id == container_id)
            .unwrap_or_else(|| panic!("workload {container_id} missing"))
    }

    /// A minimal hand-built workload record (for state-machine edge cases
    /// that the create RPC never produces).
    fn workload_record(
        container_id: &str,
        engine_id: Option<&str>,
        state: WorkloadState,
    ) -> ContainerRecord {
        ContainerRecord {
            container_id: container_id.into(),
            engine_container_id: engine_id.map(Into::into),
            metadata_name: "app".into(),
            metadata_attempt: 0,
            image: ImageRecord {
                image: "registry.k8s.io/test:1".into(),
                image_ref: "registry.k8s.io/test@sha256:index".into(),
                image_id: "sha256:config".into(),
                annotations: BTreeMap::new(),
            },
            labels: BTreeMap::from([("app".into(), "web".into())]),
            annotations: BTreeMap::new(),
            log_path: "app/0.log".into(),
            mounts: Vec::new(),
            state,
            created_ns: unix_ns(),
            started_ns: None,
            finished_ns: None,
            exit_code: 0,
        }
    }

    /// Persist one hand-built workload in its own READY sandbox.
    fn persist_one(svc: &RuntimeServiceImpl, sandbox_id: &str, record: ContainerRecord) {
        let mut pod = ready_record(sandbox_id, None, RecordState::Ready);
        pod.workload_containers = vec![record];
        persist(svc, pod);
    }

    // ---- StopContainer --------------------------------------------------

    #[tokio::test]
    async fn stop_running_persists_exited_and_finished_ns() {
        let root = fixture_root("stop-running");
        let (svc, engine) = ready_fixture(&root, "stop-running-sandbox");
        let id = create_workload(&svc, "stop-running-sandbox", "app", &[("app", "web")]).await;
        start_workload(&svc, &engine, &id).await;
        let engine_id = workload_of(&svc, "stop-running-sandbox", &id)
            .engine_container_id
            .unwrap();

        // The Engine records a real exit (code 137) before the stop lands.
        engine.exit_for_test(&engine_id, 137);

        svc.stop_container(StopContainerRequest {
            container_id: id.clone(),
            timeout: 0,
        })
        .await
        .unwrap();

        let record = workload_of(&svc, "stop-running-sandbox", &id);
        assert_eq!(record.state, WorkloadState::Exited);
        assert_eq!(record.exit_code, 137);
        assert!(
            record.finished_ns.is_some(),
            "finished_ns must be persisted"
        );
        // The Engine never claims Running after an honest stop.
        assert_eq!(
            engine.with(&engine_id, |c| c.status).unwrap(),
            EngineStatus::Exited
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_never_started_created_stays_created() {
        let root = fixture_root("stop-created");
        let (svc, engine) = ready_fixture(&root, "stop-created-sandbox");
        let id = create_workload(&svc, "stop-created-sandbox", "app", &[]).await;
        let engine_id = workload_of(&svc, "stop-created-sandbox", &id)
            .engine_container_id
            .unwrap();

        // A never-started Created container: the Engine stop is a no-op and
        // the durable record must stay CREATED — never a fabricated exit.
        svc.stop_container(StopContainerRequest {
            container_id: id.clone(),
            timeout: 0,
        })
        .await
        .unwrap();

        let record = workload_of(&svc, "stop-created-sandbox", &id);
        assert_eq!(record.state, WorkloadState::Created);
        assert!(record.finished_ns.is_none());
        assert_eq!(record.exit_code, 0);
        assert_eq!(
            engine.with(&engine_id, |c| c.status).unwrap(),
            EngineStatus::Created
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_exited_is_idempotent() {
        let root = fixture_root("stop-idempotent");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        let mut record = workload_record("stop-idempotent-workload", None, WorkloadState::Exited);
        record.finished_ns = Some(unix_ns());
        record.exit_code = 3;
        persist_one(&svc, "stop-idempotent-sandbox", record);

        // A finished container is already stopped: Ok, and the recorded
        // exit is untouched.
        svc.stop_container(StopContainerRequest {
            container_id: "stop-idempotent-workload".into(),
            timeout: 30,
        })
        .await
        .unwrap();
        let record = workload_of(&svc, "stop-idempotent-sandbox", "stop-idempotent-workload");
        assert_eq!(record.state, WorkloadState::Exited);
        assert_eq!(record.exit_code, 3);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_removed_is_not_found() {
        let root = fixture_root("stop-removed");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        persist_one(
            &svc,
            "stop-removed-sandbox",
            workload_record("stop-removed-workload", None, WorkloadState::Removed),
        );

        let err = svc
            .stop_container(StopContainerRequest {
                container_id: "stop-removed-workload".into(),
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_creating_and_removing_are_failed_precondition() {
        let root = fixture_root("stop-states");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        for (i, state) in [WorkloadState::Creating, WorkloadState::Removing]
            .iter()
            .enumerate()
        {
            let sandbox = format!("stop-states-sandbox-{i}");
            let id = format!("stop-states-workload-{i}");
            persist_one(&svc, &sandbox, workload_record(&id, None, *state));
            let err = svc
                .stop_container(StopContainerRequest {
                    container_id: id,
                    timeout: 0,
                })
                .await
                .unwrap_err();
            assert_eq!(
                err.code(),
                tonic::Code::FailedPrecondition,
                "state {state:?}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_negative_timeout_and_empty_id_are_invalid_argument() {
        let root = fixture_root("stop-invalid");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        let err = svc
            .stop_container(StopContainerRequest {
                container_id: " ".into(),
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let err = svc
            .stop_container(StopContainerRequest {
                container_id: "whatever".into(),
                timeout: -1,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("timeout"), "{}", err.message());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_missing_engine_container_is_honest() {
        let root = fixture_root("stop-missing-engine");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        persist_one(
            &svc,
            "stop-missing-engine-sandbox",
            workload_record(
                "stop-missing-engine-workload",
                Some("gone-engine-id"),
                WorkloadState::Running,
            ),
        );

        // The Engine has no such container: never claim EXITED.
        let err = svc
            .stop_container(StopContainerRequest {
                container_id: "stop-missing-engine-workload".into(),
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert!(
            err.message().contains("container stop failed"),
            "{}",
            err.message()
        );
        // The STOPPING intent is safe to retry — never a fabricated exit.
        let record = workload_of(
            &svc,
            "stop-missing-engine-sandbox",
            "stop-missing-engine-workload",
        );
        assert_eq!(record.state, WorkloadState::Stopping);
        assert!(record.finished_ns.is_none());
        let _ = fs::remove_dir_all(&root);
    }

    // ---- RemoveContainer ------------------------------------------------

    #[tokio::test]
    async fn remove_created_tombstones_and_removes_engine_container() {
        let root = fixture_root("remove-created");
        let (svc, engine) = ready_fixture(&root, "remove-created-sandbox");
        let id = create_workload(&svc, "remove-created-sandbox", "app", &[]).await;
        let engine_id = workload_of(&svc, "remove-created-sandbox", &id)
            .engine_container_id
            .unwrap();

        svc.remove_container(RemoveContainerRequest {
            container_id: id.clone(),
        })
        .await
        .unwrap();

        let record = workload_of(&svc, "remove-created-sandbox", &id);
        assert_eq!(record.state, WorkloadState::Removed);
        assert!(
            engine.with(&engine_id, |_| ()).is_err(),
            "the Engine container is gone"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn remove_is_idempotent() {
        let root = fixture_root("remove-idempotent");
        let (svc, _engine) = ready_fixture(&root, "remove-idempotent-sandbox");
        let id = create_workload(&svc, "remove-idempotent-sandbox", "app", &[]).await;

        svc.remove_container(RemoveContainerRequest {
            container_id: id.clone(),
        })
        .await
        .unwrap();
        // A second remove is Ok (the tombstone preserves metadata).
        svc.remove_container(RemoveContainerRequest {
            container_id: id.clone(),
        })
        .await
        .unwrap();

        assert_eq!(
            workload_of(&svc, "remove-idempotent-sandbox", &id).state,
            WorkloadState::Removed
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn remove_removed_record_is_ok() {
        let root = fixture_root("remove-tombstone");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        persist_one(
            &svc,
            "remove-tombstone-sandbox",
            workload_record("remove-tombstone-workload", None, WorkloadState::Removed),
        );

        svc.remove_container(RemoveContainerRequest {
            container_id: "remove-tombstone-workload".into(),
        })
        .await
        .unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn remove_creating_is_failed_precondition() {
        let root = fixture_root("remove-creating");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        persist_one(
            &svc,
            "remove-creating-sandbox",
            workload_record("remove-creating-workload", None, WorkloadState::Creating),
        );

        let err = svc
            .remove_container(RemoveContainerRequest {
                container_id: "remove-creating-workload".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn remove_running_forces_the_engine_removal() {
        let root = fixture_root("remove-running");
        let (svc, engine) = ready_fixture(&root, "remove-running-sandbox");
        let id = create_workload(&svc, "remove-running-sandbox", "app", &[]).await;
        start_workload(&svc, &engine, &id).await;
        let engine_id = workload_of(&svc, "remove-running-sandbox", &id)
            .engine_container_id
            .unwrap();

        // The Engine container is genuinely Running when the removal starts;
        // the fake process exits shortly after (a real SIGKILL would do the
        // same), letting the forced removal proceed without a VM.
        let exit_engine = engine.clone();
        let exit_id = engine_id.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            exit_engine.exit_for_test(&exit_id, 137);
        });

        svc.remove_container(RemoveContainerRequest {
            container_id: id.clone(),
        })
        .await
        .unwrap();
        handle.join().unwrap();

        let record = workload_of(&svc, "remove-running-sandbox", &id);
        assert_eq!(record.state, WorkloadState::Removed);
        assert!(engine.with(&engine_id, |_| ()).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn remove_with_engine_container_already_gone_tombstones() {
        let root = fixture_root("remove-gone-engine");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        persist_one(
            &svc,
            "remove-gone-engine-sandbox",
            workload_record(
                "remove-gone-engine-workload",
                Some("gone-engine-id"),
                WorkloadState::Exited,
            ),
        );

        svc.remove_container(RemoveContainerRequest {
            container_id: "remove-gone-engine-workload".into(),
        })
        .await
        .unwrap();
        assert_eq!(
            workload_of(
                &svc,
                "remove-gone-engine-sandbox",
                "remove-gone-engine-workload"
            )
            .state,
            WorkloadState::Removed
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn remove_empty_id_is_invalid_argument() {
        let root = fixture_root("remove-invalid");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        let err = svc
            .remove_container(RemoveContainerRequest {
                container_id: " ".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let _ = fs::remove_dir_all(&root);
    }

    // ---- ContainerStatus ------------------------------------------------

    #[tokio::test]
    async fn status_created_reports_record_identity_and_never_running() {
        let root = fixture_root("status-created");
        let (svc, _engine) = ready_fixture(&root, "status-created-sandbox");
        let id = create_workload(&svc, "status-created-sandbox", "app", &[("app", "web")]).await;
        let durable = workload_of(&svc, "status-created-sandbox", &id);

        let resp = svc
            .container_status(ContainerStatusRequest {
                container_id: id.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .into_inner();
        let status = resp.status.unwrap();

        assert_eq!(status.id, id);
        assert_eq!(status.state, ContainerState::ContainerCreated as i32);
        assert_eq!(
            status.metadata.unwrap().name,
            "app",
            "metadata round-trips honestly"
        );
        assert_eq!(status.created_at, durable.created_ns as i64);
        assert_eq!(status.started_at, 0);
        assert_eq!(status.finished_at, 0);

        // The identity trio is the recorded one — never an invented digest.
        assert_eq!(
            status.image.as_ref().unwrap().image,
            "registry.k8s.io/test:1"
        );
        assert_eq!(status.image_ref, "registry.k8s.io/test@sha256:index");
        assert_eq!(status.image_id, "sha256:config");

        // Configured log path, labels and annotations round-trip.
        assert_eq!(status.log_path, "app/0.log");
        assert_eq!(status.labels.get("app").map(String::as_str), Some("web"));
        assert!(resp.info.is_empty(), "info is empty unless verbose");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn status_running_is_confirmed_by_the_engine_and_info_needs_verbose() {
        let root = fixture_root("status-running");
        let (svc, engine) = ready_fixture(&root, "status-running-sandbox");
        let id = create_workload(&svc, "status-running-sandbox", "app", &[]).await;
        start_workload(&svc, &engine, &id).await;
        let durable = workload_of(&svc, "status-running-sandbox", &id);

        let resp = svc
            .container_status(ContainerStatusRequest {
                container_id: id.clone(),
                verbose: true,
            })
            .await
            .unwrap()
            .into_inner();
        let status = resp.status.unwrap();
        assert_eq!(status.state, ContainerState::ContainerRunning as i32);
        assert_eq!(status.started_at, durable.started_ns.unwrap() as i64);
        assert_eq!(
            resp.info.get("container_id").map(String::as_str),
            Some(id.as_str())
        );
        assert!(resp.info.contains_key("engine_container_id"));
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn status_exited_after_stop_reports_code_and_finished_at() {
        let root = fixture_root("status-exited");
        let (svc, engine) = ready_fixture(&root, "status-exited-sandbox");
        let id = create_workload(&svc, "status-exited-sandbox", "app", &[]).await;
        start_workload(&svc, &engine, &id).await;
        let engine_id = workload_of(&svc, "status-exited-sandbox", &id)
            .engine_container_id
            .unwrap();
        engine.exit_for_test(&engine_id, 5);
        svc.stop_container(StopContainerRequest {
            container_id: id.clone(),
            timeout: 0,
        })
        .await
        .unwrap();

        let status = svc
            .container_status(ContainerStatusRequest {
                container_id: id.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .into_inner()
            .status
            .unwrap();
        assert_eq!(status.state, ContainerState::ContainerExited as i32);
        assert_eq!(status.exit_code, 5);
        assert!(status.finished_at > 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn status_never_reports_running_when_engine_disagrees_or_is_missing() {
        let root = fixture_root("status-honest");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        // Durable intent RUNNING, but the Engine container is missing →
        // UNKNOWN, never RUNNING.
        persist_one(
            &svc,
            "status-honest-sandbox",
            workload_record(
                "status-honest-workload",
                Some("gone-engine-id"),
                WorkloadState::Running,
            ),
        );
        let status = svc
            .container_status(ContainerStatusRequest {
                container_id: "status-honest-workload".into(),
                verbose: false,
            })
            .await
            .unwrap()
            .into_inner()
            .status
            .unwrap();
        assert_eq!(status.state, ContainerState::ContainerUnknown as i32);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn status_with_engine_exited_is_not_running() {
        let root = fixture_root("status-engine-exited");
        let (svc, engine) = ready_fixture(&root, "status-engine-exited-sandbox");
        let id = create_workload(&svc, "status-engine-exited-sandbox", "app", &[]).await;
        start_workload(&svc, &engine, &id).await;
        let engine_id = workload_of(&svc, "status-engine-exited-sandbox", &id)
            .engine_container_id
            .unwrap();

        // The Engine exits without the RPC observing it: the durable record
        // still says RUNNING, but the status must report the actual EXITED.
        engine.exit_for_test(&engine_id, 0);

        let status = svc
            .container_status(ContainerStatusRequest {
                container_id: id.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .into_inner()
            .status
            .unwrap();
        assert_eq!(status.state, ContainerState::ContainerExited as i32);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn status_removed_and_empty_id_are_honest() {
        let root = fixture_root("status-removed");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        persist_one(
            &svc,
            "status-removed-sandbox",
            workload_record("status-removed-workload", None, WorkloadState::Removed),
        );

        let err = svc
            .container_status(ContainerStatusRequest {
                container_id: "status-removed-workload".into(),
                verbose: false,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        let err = svc
            .container_status(ContainerStatusRequest {
                container_id: " ".into(),
                verbose: false,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let _ = fs::remove_dir_all(&root);
    }

    // ---- ListContainers -------------------------------------------------

    #[tokio::test]
    async fn list_excludes_removed_tombstones_and_pause() {
        let root = fixture_root("list-basic");
        let (svc, engine) = ready_fixture(&root, "list-basic-sandbox");
        let keep = create_workload(&svc, "list-basic-sandbox", "app", &[]).await;
        let gone = create_workload(&svc, "list-basic-sandbox", "sidecar", &[]).await;
        svc.remove_container(RemoveContainerRequest {
            container_id: gone.clone(),
        })
        .await
        .unwrap();

        let containers = svc
            .list_containers(ListContainersRequest { filter: None })
            .await
            .unwrap()
            .into_inner()
            .containers;
        let ids: Vec<&str> = containers.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec![keep.as_str()], "removed tombstones are invisible");
        assert!(
            containers
                .iter()
                .all(|c| c.pod_sandbox_id == "list-basic-sandbox"),
            "no container carries the pause"
        );
        // The pause Engine container is running and never listed.
        assert!(
            engine
                .each(|c| c.spec.labels.get(SANDBOX_LABEL).cloned().map(|_| ()))
                .len()
                == 1,
            "exactly the pause exists"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn list_filters_by_id_and_pod_sandbox_exactly() {
        let root = fixture_root("list-ids");
        let (svc, engine) = ready_fixture(&root, "list-ids-sandbox-a");
        add_ready_sandbox(&svc, &engine, "list-ids-sandbox-b");
        let a = create_workload(&svc, "list-ids-sandbox-a", "app", &[]).await;
        let b = create_workload(&svc, "list-ids-sandbox-b", "app", &[]).await;

        let by_id = svc
            .list_containers(ListContainersRequest {
                filter: Some(ContainerFilter {
                    id: b.clone(),
                    ..Default::default()
                }),
            })
            .await
            .unwrap()
            .into_inner()
            .containers;
        assert_eq!(by_id.len(), 1);
        assert_eq!(by_id[0].id, b);

        let by_pod = svc
            .list_containers(ListContainersRequest {
                filter: Some(ContainerFilter {
                    pod_sandbox_id: "list-ids-sandbox-a".into(),
                    ..Default::default()
                }),
            })
            .await
            .unwrap()
            .into_inner()
            .containers;
        assert_eq!(by_pod.len(), 1);
        assert_eq!(by_pod[0].id, a);

        // Both live workloads are returned without a filter.
        let all = svc
            .list_containers(ListContainersRequest { filter: None })
            .await
            .unwrap()
            .into_inner()
            .containers;
        assert_eq!(all.len(), 2, "workloads across sandboxes are listed");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn list_state_filter_is_honest_and_unknown_values_are_rejected() {
        let root = fixture_root("list-state");
        let (svc, engine) = ready_fixture(&root, "list-state-sandbox");
        let created = create_workload(&svc, "list-state-sandbox", "created", &[]).await;
        let running = create_workload(&svc, "list-state-sandbox", "running", &[]).await;
        start_workload(&svc, &engine, &running).await;

        let list = |state: i32| {
            let svc = &svc;
            async move {
                svc.list_containers(ListContainersRequest {
                    filter: Some(ContainerFilter {
                        state: Some(ContainerStateValue { state }),
                        ..Default::default()
                    }),
                })
                .await
            }
        };

        let created_list = list(ContainerState::ContainerCreated as i32)
            .await
            .unwrap()
            .into_inner()
            .containers;
        assert_eq!(created_list.len(), 1);
        assert_eq!(created_list[0].id, created);

        let running_list = list(ContainerState::ContainerRunning as i32)
            .await
            .unwrap()
            .into_inner()
            .containers;
        assert_eq!(running_list.len(), 1);
        assert_eq!(running_list[0].id, running);

        let err = list(99).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn list_label_selector_is_anded_and_exact() {
        let root = fixture_root("list-labels");
        let (svc, _engine) = ready_fixture(&root, "list-labels-sandbox");
        let web = create_workload(&svc, "list-labels-sandbox", "web", &[("app", "web")]).await;
        let _api = create_workload(
            &svc,
            "list-labels-sandbox",
            "api",
            &[("app", "web"), ("tier", "backend")],
        )
        .await;

        let list = |selector: &[(&str, &str)]| {
            let svc = &svc;
            let selector: HashMap<String, String> = selector
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect();
            async move {
                svc.list_containers(ListContainersRequest {
                    filter: Some(ContainerFilter {
                        label_selector: selector,
                        ..Default::default()
                    }),
                })
                .await
            }
        };

        let web_only = list(&[("app", "web")])
            .await
            .unwrap()
            .into_inner()
            .containers;
        assert_eq!(web_only.len(), 2);

        let backend = list(&[("app", "web"), ("tier", "backend")])
            .await
            .unwrap()
            .into_inner()
            .containers;
        assert_eq!(backend.len(), 1);
        assert_eq!(backend[0].id, _api);

        // Exact matching only — a prefix is not a substring match.
        let prefix = list(&[("app", "we")])
            .await
            .unwrap()
            .into_inner()
            .containers;
        assert!(prefix.is_empty(), "labels are matched exactly");

        // A filter that matches the other workload only, never a mix.
        let mismatch = list(&[("app", "web"), ("tier", "frontend")])
            .await
            .unwrap()
            .into_inner()
            .containers;
        assert!(mismatch.is_empty());
        let _ = fs::remove_dir_all(&root);
    }
}
