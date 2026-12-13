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
use crate::daemon::cri::mounts::{self, wire_text};
use crate::daemon::cri::pod::{
    CniAttachmentRecord, CniAttachmentState, ContainerRecord, ImageRecord, MountRecord,
    OWNER_LABEL, OWNER_WORKLOAD, PodSandboxRecord, PodSandboxStore, StoreError, WORKLOAD_LABEL,
    WORKLOAD_SANDBOX_LABEL, WorkloadState, cri_log_path_for, new_cri_id, unix_ns,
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

/// Largest seccomp localhost profile accepted (M2.23): profiles are
/// node-local JSON files; the bound keeps a hostile or mistaken path
/// from pushing unbounded bytes into the durable container record.
const MAX_LOCALHOST_SECCOMP_BYTES: u64 = 1 << 20;

/// The `security_opt` entry for a seccomp `LOCALHOST` profile
/// (M2.23): the proto requires `localhost_ref` to be an absolute
/// path to the profile JSON on this host (the daemon and the
/// workload share the kernel in the supported topologies). The file
/// is read and bounded here; compilation happens in the Engine
/// (`seccomp=…` → `seccomp_program`), exactly as for a Docker
/// `--security-opt seccomp=<json>`. Callers skip this entirely for
/// privileged contexts (containerd/CRI semantics: privileged
/// ignores seccomp profiles).
pub(crate) fn seccomp_localhost_opt(profile: &SecurityProfile) -> Result<String, Status> {
    use std::io::Read;
    let reference = profile.localhost_ref.trim();
    let path = std::path::Path::new(reference);
    if reference.is_empty() || !path.is_absolute() {
        return Err(Status::invalid_argument(
            "seccomp localhost_ref must be an absolute path to a profile on this host",
        ));
    }
    let mut bytes = Vec::new();
    let read = std::fs::File::open(path)
        .and_then(|mut f| {
            f.by_ref()
                .take(MAX_LOCALHOST_SECCOMP_BYTES + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|e| {
            Status::invalid_argument(format!(
                "seccomp profile {reference:?} cannot be read on this host: {e}"
            ))
        })?;
    let _ = read;
    if bytes.len() as u64 > MAX_LOCALHOST_SECCOMP_BYTES {
        return Err(Status::invalid_argument(format!(
            "seccomp profile {reference:?} exceeds the {MAX_LOCALHOST_SECCOMP_BYTES}-byte limit"
        )));
    }
    let json = String::from_utf8(bytes).map_err(|_| {
        Status::invalid_argument(format!("seccomp profile {reference:?} is not valid UTF-8"))
    })?;
    let parsed: serde_json::Value = serde_json::from_str(json.trim()).map_err(|e| {
        Status::invalid_argument(format!("seccomp profile {reference:?} is not valid JSON: {e}"))
    })?;
    if !parsed.is_object() {
        return Err(Status::invalid_argument(format!(
            "seccomp profile {reference:?} must be a JSON object"
        )));
    }
    Ok(format!("seccomp={}", json.trim()))
}

/// The `security_opt` entry for a named AppArmor profile (M2.23),
/// from either the new field's `localhost/<name>` ref or the
/// deprecated `apparmor_profile` string (same shape). `None` means
/// Kiri's default handling. The name rules mirror the daemon's
/// `apparmor::choice`; on a host that confines containers the
/// profile must be loaded — checked here so `CreateContainer`
/// fails honestly (the suite expects create-time failure for an
/// unloaded profile, and the Engine's start-time check remains as
/// the backstop).
pub(crate) fn apparmor_named_opt(raw: &str) -> Result<Option<String>, Status> {
    let name = raw.trim().strip_prefix("localhost/").unwrap_or(raw.trim());
    if name.is_empty() {
        return Ok(None);
    }
    if name == "unconfined" {
        return Ok(Some("apparmor=unconfined".to_string()));
    }
    if name.len() > 255 || !name.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Status::invalid_argument(format!(
            "invalid AppArmor profile name {name:?}"
        )));
    }
    let host = crate::daemon::apparmor::host();
    if host.confines()
        && !crate::daemon::apparmor::listed(&crate::daemon::apparmor::loaded_profiles(), name)
    {
        return Err(Status::invalid_argument(format!(
            "AppArmor profile {name:?} is not loaded on this host (load it with apparmor_parser first)"
        )));
    }
    Ok(Some(format!("apparmor={name}")))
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

#[cfg(test)]
mod localhost_profile_tests {
    use super::*;

    fn profile(reference: &str) -> SecurityProfile {
        SecurityProfile {
            profile_type: ProfileType::Localhost as i32,
            localhost_ref: reference.to_string(),
        }
    }

    #[test]
    fn seccomp_localhost_reads_absolute_profile_file() {
        let dir = std::env::temp_dir().join(format!(
            "kiri-m223-seccomp-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("block.json");
        std::fs::write(&path, r#"{"defaultAction":"SCMP_ACT_ERRNO"}"#).unwrap();
        let opt = seccomp_localhost_opt(&profile(path.to_str().unwrap())).unwrap();
        assert_eq!(opt, r#"seccomp={"defaultAction":"SCMP_ACT_ERRNO"}"#);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn seccomp_localhost_rejects_relative_missing_and_malformed() {
        let err = seccomp_localhost_opt(&profile("profiles/a.json")).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let missing = std::env::temp_dir().join("kiri-m223-seccomp-absent.json");
        let _ = std::fs::remove_file(&missing);
        let err = seccomp_localhost_opt(&profile(missing.to_str().unwrap())).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        // Not JSON objects are rejected before reaching the Engine.
        let dir = std::env::temp_dir().join(format!("kiri-m223-seccomp-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.json");
        std::fs::write(&path, "not json").unwrap();
        let err = seccomp_localhost_opt(&profile(path.to_str().unwrap())).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apparmor_named_opt_strips_localhost_prefix_and_validates() {
        assert_eq!(
            apparmor_named_opt("localhost/cri-test-profile").unwrap(),
            Some("apparmor=cri-test-profile".to_string())
        );
        assert_eq!(
            apparmor_named_opt("cri-test-profile").unwrap(),
            Some("apparmor=cri-test-profile".to_string())
        );
        assert_eq!(
            apparmor_named_opt("localhost/unconfined").unwrap(),
            Some("apparmor=unconfined".to_string())
        );
        assert_eq!(apparmor_named_opt("  ").unwrap(), None);
        let err = apparmor_named_opt("bad profile").unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }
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
    /// The sandbox's log directory, from the durable record — joined
    /// with `log_path` for the Engine Spec's CRI log tee (M2.5c).
    log_directory: String,
    tty: bool,
    open_stdin: bool,
    stdin_once: bool,
    stop_signal: Option<u32>,
    limits: Limits,
    /// CRI unified cgroup entries + oom_score_adj (M2.6c), carried to
    /// the agent via host_opts lines (daemon/hostopts.rs). `oom_score_adj`
    /// 0 means unset (kubelet's QoS values are never exactly 0 in
    /// practice; the sandbox/workload paths treat 0 as "not specified").
    unified: std::collections::BTreeMap<String, String>,
    oom_score_adj: i32,
    /// Masked/readonly paths + supplemental groups (M2.6c): kubelet
    /// always sends its default masked/readonly lists; carried via
    /// host_opts (MaskedPaths/ReadonlyPaths/GroupAdd lines the agent
    /// already applies for Docker containers).
    masked_paths: Vec<String>,
    readonly_paths: Vec<String>,
    supplemental_groups: Vec<i64>,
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

    // 7. Mounts — HostPath binds with M2.3d mount-option translation
    // (`cri/mounts.rs`): HostPath source/destination, the readonly/writable
    // contract and the OCI `noexec`/`nodev`/`nosuid` trio. Every other
    // shape (image/image_sub_path/selinux_relabel/recursive_read_only/
    // uid/gid mappings/non-PRIVATE propagation/unknown or contradictory
    // words/duplicate destinations) is rejected honestly — never silently
    // ignored.
    let mounts = mounts::translate_mounts(&config.mounts)?;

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

    // 9. Log path — relative to the sandbox log directory when set.
    // Empty is accepted (M2.23 critest evidence: most suite
    // containers are created without a log_path; only log-reading
    // specs set one): it means no CRI log sink for this container
    // (`cri_log_path_for` already maps empty to no sink), never a
    // fabricated joined path.
    let log_path = config.log_path.trim().to_string();
    wire_text("log_path", &log_path)?;
    if log_path.starts_with('/') {
        return Err(Status::invalid_argument(format!(
            "config.log_path {log_path:?} must be relative to the pod's log directory"
        )));
    }
    // The joined path is written to (the CRI log tee, M2.5c): a `..`
    // component would escape the pod log directory, so it is refused
    // rather than sanitized into a different file than asked for.
    if std::path::Path::new(&log_path)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(Status::invalid_argument(format!(
            "config.log_path {log_path:?} must not contain '..' components"
        )));
    }

    // 10. stdin / TTY — `stdin` recorded; `stdin_once` accepted and
    // recorded (M2.23): the first CRI attach session for such a
    // container closes its stdin when the session ends
    // (remotecommand `run_attach`), matching client stdin-EOF
    // behaviour that already existed there. tty recorded.

    // 11. Stop signal — proto → numeric.
    let stop_signal = signal_number(config.stop_signal)?;

    // Defaults for the security-context-free path — the
    // `security_context` branch below overrides them. Kept simple (one
    // `mut` binding per field) so the common path stays honest.
    let (mut privileged, mut readonly_rootfs, mut caps, mut security_opt, mut user) =
        (false, false, 0u64, Vec::new(), String::new());

    // 12. Linux resources — the representable subset applied honestly;
    //     the unrepresentable ones rejected. Unified + oom_score_adj
    //     (M2.6c): kubelet always sends them on cgroup v2
    //     (memory.oom.group / memory.high from MemoryQoS, QoS-derived
    //     oom_score_adj), so they are validated and carried to the
    //     agent via host_opts lines and applied for real there.
    let mut limits = Limits::default();
    let mut masked_paths: Vec<String> = Vec::new();
    let mut readonly_paths: Vec<String> = Vec::new();
    let mut supplemental_groups: Vec<i64> = Vec::new();
    let mut unified: std::collections::BTreeMap<String, String> = Default::default();
    let mut oom_score_adj: i32 = 0;
    let linux_cfg = config.linux.as_ref();
    if let Some(linux_cfg) = linux_cfg {
        if let Some(resources) = linux_cfg.resources.as_ref() {
            // Kubelet always sends hugepage entries (limit 0 = none);
            // only a positive limit is a request we cannot honor.
            if resources.hugepage_limits.iter().any(|h| h.limit > 0) {
                return Err(Status::unimplemented(
                    "hugepage limits are not supported at M2.3c",
                ));
            }
            for (key, value) in &resources.unified {
                if !crate::daemon::hostopts::valid_unified_key(key) {
                    return Err(Status::invalid_argument(format!(
                        "invalid unified cgroup key {key:?}"
                    )));
                }
                if value.is_empty() || value.contains(['\t', '\n', '\r', '\0']) {
                    return Err(Status::invalid_argument(format!(
                        "invalid unified cgroup value for {key:?}"
                    )));
                }
                unified.insert(key.clone(), value.clone());
            }
            if resources.oom_score_adj != 0 {
                if !(-1000..=1000).contains(&resources.oom_score_adj) {
                    return Err(Status::invalid_argument(
                        "oom_score_adj must be between -1000 and 1000",
                    ));
                }
                oom_score_adj = resources.oom_score_adj as i32;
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
            } else if resources.cpu_quota <= 0 {
                // Unlimited (kubelet sends quota=-1 or 0 with a period
                // when CFS quota is on but no CPU limit is set):
                // Kiri's zero quota is unlimited; keep a sane period.
                if resources.cpu_period > 0 {
                    if !(1_000..=1_000_000).contains(&resources.cpu_period) {
                        return Err(Status::invalid_argument(
                            "cpu_period must be between 1ms and 1s",
                        ));
                    }
                    limits.cpu_period = resources.cpu_period as u32;
                }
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
            // The deprecated apparmor_profile string is translated
            // below (M2.23), subordinate to the new apparmor field.
            if sc.selinux_options.is_some()
                || seccomp_profile_path_used
                || sc.supplemental_groups_policy != 0
            {
                return Err(Status::unimplemented(
                    "security_context content (selinux_options, seccomp_profile_path, supplemental_groups_policy) is not supported at M2.3c",
                ));
            }
            // Masked/readonly paths + supplemental groups (M2.6c):
            // kubelet always sends its default masked/readonly lists.
            // Paths must be absolute with no controls/parent components
            // (mirrors the agent's hostopts validation); groups ride
            // host_opts GroupAdd like the sandbox mappings.
            for (what, paths) in [
                ("masked_paths", &sc.masked_paths),
                ("readonly_paths", &sc.readonly_paths),
            ] {
                for p in paths {
                    if !p.starts_with('/')
                        || p.contains(['\t', '\n', '\r', '\0'])
                        || p.split('/').any(|c| c == "..")
                    {
                        return Err(Status::invalid_argument(format!(
                            "{what} entry {p:?} must be an absolute path"
                        )));
                    }
                }
            }
            masked_paths = sc.masked_paths.clone();
            readonly_paths = sc.readonly_paths.clone();
            supplemental_groups = sc.supplemental_groups.clone();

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
                        // M2.23: read + compile via the existing
                        // seccomp= machinery; privileged ignores
                        // seccomp profiles (suite semantics).
                        if !privileged {
                            security_opt.push(seccomp_localhost_opt(seccomp)?);
                        }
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
                        if let Some(opt) = apparmor_named_opt(&apparmor.localhost_ref)? {
                            security_opt.push(opt);
                        }
                    }
                    None => {
                        return Err(Status::invalid_argument("unknown apparmor profile_type"));
                    }
                }
            } else {
                // Deprecated apparmor_profile string (M2.23): only
                // when the new field is absent (new field wins).
                #[allow(deprecated)]
                let deprecated = sc.apparmor_profile.trim();
                if !deprecated.is_empty() {
                    if let Some(opt) = apparmor_named_opt(deprecated)? {
                        security_opt.push(opt);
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
        log_directory: sandbox.log_directory.clone(),
        tty: config.tty,
        open_stdin: config.stdin,
        stdin_once: config.stdin_once,
        stop_signal,
        limits,
        unified,
        oom_score_adj,
        masked_paths,
        readonly_paths,
        supplemental_groups,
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
        crate::daemon::cri::lifecycle::validate_userns_options(ns.userns_options.as_ref())?;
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

/// The `CreateContainerRequest.sandbox_config` repeated config, validated
/// against the durable source-of-truth record.
///
/// Policy (documented in `docs/native-cri/rpc-coverage.md`):
/// * **absent** — Ok (M2.3c compatibility: the repeated config carries no
///   authority over image resolution, mounts or the durable record).
/// * **present** — the repeated config must be the same config that was
///   passed to `RunPodSandboxRequest`:
///   - metadata identity (uid / name / namespace / attempt) == the record;
///   - immutable context: hostname + log_directory == the record;
///   - namespace configuration (network/pid/ipc mode values, never TARGET/
///     userns) == the record's persisted modes;
///   - DNS configuration (servers/searches/options) == the record's
///     persisted DNS record;
///   - sandbox overhead/resources and the applied security_context
///     subset (privileged, readonly_rootfs, run_as, supplemental
///     groups, seccomp/AppArmor opts) == the recorded values (M2.6c);
///   - nothing RunPodSandbox rejected (windows, SELinux,
///     Localhost profiles, namespace TARGET/userns) — such a repeated
///     config is not the config that created this sandbox and is a
///     material contradiction.
///
/// The durable record stays the source of truth: the create proceeds with
/// the record's values, `sandbox_config` is never merged into, persisted
/// onto or otherwise applied to the record, and no image-pulling is
/// involved (image resolution is unchanged, Store-only).
fn validate_sandbox_config(
    record: &PodSandboxRecord,
    repeated: Option<&PodSandboxConfig>,
) -> Result<(), Status> {
    let Some(sc) = repeated else {
        return Ok(()); // absent — existing M2.3c compatibility
    };

    let err = |what: &str| {
        Status::invalid_argument(format!(
            "sandbox_config {what} contradicts the persisted sandbox record"
        ))
    };

    // Everything the original RunPodSandbox rejected must stay rejected —
    // a repeated config carrying any of it is not the same config.
    if sc.windows.is_some() {
        return Err(Status::unimplemented(
            "sandbox_config carries windows configuration that RunPodSandbox rejected at M2.3b",
        ));
    }

    let metadata = sc
        .metadata
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("sandbox_config is missing required metadata"))?;
    if metadata.uid.trim() != record.uid {
        return Err(err("carries a different metadata.uid"));
    }
    if metadata.name.trim() != record.metadata_name {
        return Err(err("carries a different metadata.name"));
    }
    if metadata.namespace.trim() != record.namespace {
        return Err(err("carries a different metadata.namespace"));
    }
    if metadata.attempt != record.attempt {
        return Err(err("carries a different metadata.attempt"));
    }

    // Immutable context. Hostname is trimmed at creation time; the durable
    // record stores the trimmed value, so compare trimmed.
    if sc.hostname.trim() != record.hostname {
        return Err(err("carries a different hostname"));
    }
    if sc.log_directory != record.log_directory {
        return Err(err("carries a different log_directory"));
    }

    let linux = sc.linux.as_ref();
    // Pod sysctls (M2.23): the repeated sandbox_config must carry
    // exactly the sysctls recorded at RunPodSandbox (which validated
    // and applied them to the pause).
    {
        let repeated_sysctls: std::collections::BTreeMap<String, String> = linux
            .map(|l| l.sysctls.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        if repeated_sysctls != record.sysctls {
            return Err(err("carries different sysctls"));
        }
    }
    // Sandbox overhead/resources (M2.6c): normalized with the same
    // validation as RunPodSandbox, then compared exactly to the record.
    let repeated_overhead = match linux.and_then(|l| l.overhead.as_ref()) {
        Some(r) => Some(crate::daemon::cri::lifecycle::validate_sandbox_resources(
            r,
        )?),
        None => None,
    };
    if repeated_overhead != record.overhead {
        return Err(err("carries different overhead"));
    }
    let repeated_resources = match linux.and_then(|l| l.resources.as_ref()) {
        Some(r) => Some(crate::daemon::cri::lifecycle::validate_sandbox_resources(
            r,
        )?),
        None => None,
    };
    if repeated_resources != record.resources {
        return Err(err("carries different resources"));
    }

    // security_context: still-rejected content stays rejected; the
    // applied subset (M2.6c) must match the recorded pause mappings.
    if let Some(sc) = linux.and_then(|l| l.security_context.as_ref()) {
        #[allow(deprecated)]
        let seccomp_profile_path_used = !sc.seccomp_profile_path.trim().is_empty();
        if sc.selinux_options.is_some()
            || seccomp_profile_path_used
            || sc.supplemental_groups_policy != 0
        {
            return Err(Status::unimplemented(
                "sandbox_config carries security_context content that RunPodSandbox rejected",
            ));
        }
        if sc.run_as_group.is_some() && sc.run_as_user.is_none() {
            return Err(Status::invalid_argument(
                "sandbox_config run_as_group must be specified together with run_as_user",
            ));
        }
        let mut repeated_user = String::new();
        if let Some(u) = sc.run_as_user.as_ref() {
            repeated_user = u.value.to_string();
        }
        if let Some(g) = sc.run_as_group.as_ref() {
            let group = g.value.to_string();
            repeated_user = if repeated_user.is_empty() {
                group
            } else {
                format!("{repeated_user}:{group}")
            };
        }
        let mut repeated_opt: Vec<String> = Vec::new();
        if let Some(seccomp) = sc.seccomp.as_ref() {
            match ProfileType::try_from(seccomp.profile_type).ok() {
                Some(ProfileType::RuntimeDefault) => {}
                Some(ProfileType::Unconfined) => {
                    repeated_opt.push("seccomp=unconfined".to_string());
                }
                Some(ProfileType::Localhost) => {
                    if !sc.privileged {
                        repeated_opt.push(seccomp_localhost_opt(seccomp)?);
                    }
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
                    repeated_opt.push("apparmor=unconfined".to_string());
                }
                Some(ProfileType::Localhost) => {
                    if let Some(opt) = apparmor_named_opt(&apparmor.localhost_ref)? {
                        repeated_opt.push(opt);
                    }
                }
                None => {
                    return Err(Status::invalid_argument("unknown apparmor profile_type"));
                }
            }
        }
        if sc.privileged != record.privileged {
            return Err(err("carries different privileged"));
        }
        if sc.readonly_rootfs != record.readonly_rootfs {
            return Err(err("carries different readonly_rootfs"));
        }
        if repeated_user != record.run_as {
            return Err(err("carries different run_as user/group"));
        }
        if sc.supplemental_groups != record.supplemental_groups {
            return Err(err("carries different supplemental groups"));
        }
        if repeated_opt != record.security_opt {
            return Err(err("carries different seccomp/apparmor opts"));
        }
    }

    // Namespace configuration — the repeated config's raw mode values must
    // match the durable record exactly (the record only ever holds
    // POD/NODE values — anything else was rejected at M2.3b).
    let record_ns = record.namespace_options.as_ref().cloned().unwrap_or(
        crate::daemon::cri::pod::NamespaceOptionsRecord {
            network: 0,
            pid: 0,
            ipc: 0,
        },
    );
    let ns = linux
        .and_then(|l| l.security_context.as_ref())
        .and_then(|sc| sc.namespace_options.as_ref());
    if let Some(ns_opt) = ns {
        if !ns_opt.target_id.trim().is_empty() {
            return Err(Status::invalid_argument(
                "sandbox_config carries namespace TARGET (target_id), which RunPodSandbox rejected at M2.3b",
            ));
        }
        crate::daemon::cri::lifecycle::validate_userns_options(ns_opt.userns_options.as_ref())?;
    }
    let repeated_net = ns.map(|n| n.network).unwrap_or(0);
    let repeated_pid = ns.map(|n| n.pid).unwrap_or(0);
    let repeated_ipc = ns.map(|n| n.ipc).unwrap_or(0);
    if repeated_net != record_ns.network {
        return Err(err("carries different network namespace configuration"));
    }
    if repeated_pid != record_ns.pid {
        return Err(err("carries different pid namespace configuration"));
    }
    if repeated_ipc != record_ns.ipc {
        return Err(err("carries different ipc namespace configuration"));
    }

    // DNS configuration — must match the record exactly (absent ≡ absent).
    let repeated_dns = sc.dns_config.as_ref().map(|d| {
        (
            d.servers.as_slice(),
            d.searches.as_slice(),
            d.options.as_slice(),
        )
    });
    let record_dns = record.dns_config.as_ref().map(|d| {
        (
            d.nameservers.as_slice(),
            d.searches.as_slice(),
            d.options.as_slice(),
        )
    });
    match (repeated_dns, record_dns) {
        (None, None) => {}
        (Some(r), Some(rec)) if r == rec => {}
        _ => return Err(err("carries different DNS configuration")),
    }

    Ok(())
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
        stdin_once: validated.stdin_once,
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
    pub(crate) async fn sandbox_lock_for_container(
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

        // 1.5. sandbox_config — the repeated PodSandboxConfig, validated
        //    against the durable source-of-truth record (never merged
        //    into or persisted onto it; absent → existing compatibility).
        validate_sandbox_config(&sandbox, request.sandbox_config.as_ref())?;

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
                {
                    let mut store = self.pod_store().lock().map_err(|e| {
                        Status::internal(format!("sandbox records probe failed: {e}"))
                    })?;
                    if let Err(e) = store.with_container(&sandbox_id, &container_id, |r| {
                        r.engine_container_id = Some(engine_container_id.clone());
                        r.state = WorkloadState::Created;
                    }) {
                        // The reservation cannot be absent (we hold the lock);
                        // an error here is honest failure, never a fabricated ID.
                        return Err(map_container_store_error(e, &sandbox_id, &container_id));
                    }
                }
                self.publish_container_event(
                    &sandbox_id,
                    &container_id,
                    ContainerEventType::ContainerCreatedEvent,
                )
                .await;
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
                // did not start the container. A container that already
                // EXITED by probe time is a legitimate fast exit (one-shot
                // commands finish in milliseconds; kubelet handles that
                // via ContainerStatus): persist Exited and report success.
                // Reverting to Created instead (the pre-M2.6c behavior)
                // made every fast-exiting container fail StartContainer,
                // and kubelet's create-retry then hit the duplicate-name
                // guard forever (found in-VM with a hostNetwork pod).
                let probe = self.probe_workload(Some(engine_id.clone())).await;
                let verified = matches!(
                    probe,
                    Some((EngineStatus::Running, _)) | Some((EngineStatus::Exited, _))
                );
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
                if let Some((EngineStatus::Exited, exit_code)) = probe {
                    {
                        let mut store = self.pod_store().lock().map_err(|e| {
                            Status::internal(format!("sandbox records probe failed: {e}"))
                        })?;
                        if let Err(e) = store.with_container(&sandbox_id, &container_id, |r| {
                            r.state = WorkloadState::Exited;
                            r.started_ns = Some(unix_ns());
                            r.finished_ns = Some(unix_ns());
                            r.exit_code = exit_code;
                        }) {
                            return Err(map_container_store_error(e, &sandbox_id, &container_id));
                        }
                    }
                    // Fast exit: the process started, then exited,
                    // before StartContainer could report Running.
                    self.publish_container_event(
                        &sandbox_id,
                        &container_id,
                        ContainerEventType::ContainerStartedEvent,
                    )
                    .await;
                    self.publish_container_event(
                        &sandbox_id,
                        &container_id,
                        ContainerEventType::ContainerStoppedEvent,
                    )
                    .await;
                    return Ok(Response::new(StartContainerResponse {}));
                }
                {
                    let mut store = self.pod_store().lock().map_err(|e| {
                        Status::internal(format!("sandbox records probe failed: {e}"))
                    })?;
                    if let Err(e) = store.with_container(&sandbox_id, &container_id, |r| {
                        r.state = WorkloadState::Running;
                        r.started_ns = Some(unix_ns());
                    }) {
                        return Err(map_container_store_error(e, &sandbox_id, &container_id));
                    }
                }
                self.publish_container_event(
                    &sandbox_id,
                    &container_id,
                    ContainerEventType::ContainerStartedEvent,
                )
                .await;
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
    pub(crate) async fn probe_workload(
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

    /// The active CRI log sink path for a workload's Engine container
    /// (M2.6a), or `None` when no sink is active — no Engine container
    /// yet, a legacy container whose retrofit was impossible, or a
    /// non-CRI container. `ContainerStatus` advertises a kubelet log
    /// path only when this returns `Some`.
    pub(crate) async fn probe_cri_log_sink(
        &self,
        engine_container_id: Option<String>,
    ) -> Option<String> {
        let id = engine_container_id?;
        let engine = self.engine();
        tokio::task::spawn_blocking(move || engine.cri_log_sink_path(&id).ok().flatten())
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

        // Idempotent for a never-existing id (cri-api: StopContainer
        // "must not return an error if the container has already been
        // stopped"; M2.23 critest Idempotence specs stop a random
        // UUID): probe before taking the sandbox lock, which itself
        // resolves the container. CRI ids are runtime-generated
        // UUIDs, so no create can race this probe with the same id.
        {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            if find_container(&store, &container_id).is_err() {
                return Ok(Response::new(StopContainerResponse {}));
            }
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
                // Already removed (hence already stopped) — idempotent,
                // mirroring the sandbox terminal-tombstone path and the
                // never-existing-id probe above.
                return Ok(Response::new(StopContainerResponse {}));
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
                        self.publish_container_event(
                            &sandbox_id,
                            &container_id,
                            ContainerEventType::ContainerStoppedEvent,
                        )
                        .await;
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
                    self.publish_container_event(
                        &sandbox_id,
                        &container_id,
                        ContainerEventType::ContainerStoppedEvent,
                    )
                    .await;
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
                    if status == EngineStatus::Exited {
                        // The exit is verified and persisted even
                        // though this stop RPC reports the earlier
                        // Engine failure; the retry is idempotent.
                        self.publish_container_event(
                            &sandbox_id,
                            &container_id,
                            ContainerEventType::ContainerStoppedEvent,
                        )
                        .await;
                    }
                }
                Err(Status::internal(format!("container stop failed: {e:?}")))
            }
        }
    }

    /// `RemoveContainer` — idempotent (`Removed → Ok`, never-existing
    /// id → Ok per cri-api "must not return an error if the container
    /// has already been removed"), rejects a still-CREATING record
    /// honestly, persists the REMOVING intent before the disruptive
    /// Engine removal, then persists the REMOVED tombstone.
    /// Running containers are force-removed (docker `rm -f` semantics).
    pub(crate) async fn remove_container(
        &self,
        request: RemoveContainerRequest,
    ) -> Result<Response<RemoveContainerResponse>, Status> {
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }

        // Idempotent for a never-existing id (see stop_container).
        {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            if find_container(&store, &container_id).is_err() {
                return Ok(Response::new(RemoveContainerResponse {}));
            }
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
            self.publish_container_event(
                &sandbox_id,
                &container_id,
                ContainerEventType::ContainerDeletedEvent,
            )
            .await;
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
                self.publish_container_event(
                    &sandbox_id,
                    &container_id,
                    ContainerEventType::ContainerDeletedEvent,
                )
                .await;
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
                self.publish_container_event(
                    &sandbox_id,
                    &container_id,
                    ContainerEventType::ContainerDeletedEvent,
                )
                .await;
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
                    self.publish_container_event(
                        sandbox_id,
                        container_id,
                        ContainerEventType::ContainerStoppedEvent,
                    )
                    .await;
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
                self.publish_container_event(
                    sandbox_id,
                    container_id,
                    ContainerEventType::ContainerDeletedEvent,
                )
                .await;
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
                    self.publish_container_event(
                        sandbox_id,
                        container_id,
                        ContainerEventType::ContainerDeletedEvent,
                    )
                    .await;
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
    /// Metadata, image identity, labels and annotations are the
    /// configured values; the log path is the joined kubelet log file
    /// the CRI tee writes (M2.5c). Never a fabricated pod IP, never a
    /// removed record. `info` is non-empty only when verbose.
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

        let (sandbox_id, mut record) = {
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

        // Natural exit convergence (M2.23): a container that exited on
        // its own (no Stop RPC) still carries its stale Running record
        // with exit_code 0 — reporting that was wrong (critest AppArmor
        // touch container: denied by policy, exited 1, reported 0).
        // Converge the record from the Engine probe exactly as the
        // Stopping-resume path in stop_container does, and derive the
        // OOMKill reason from the Engine's oom_killed flag.
        let mut reason = String::new();
        if let Some((EngineStatus::Exited, code)) = probe {
            if record.state == WorkloadState::Running {
                let finished = unix_ns();
                self.persist_workload_state(&sandbox_id, &container_id, |r| {
                    r.state = WorkloadState::Exited;
                    r.exit_code = code;
                    r.finished_ns = Some(finished);
                })?;
                record.state = WorkloadState::Exited;
                record.exit_code = code;
                record.finished_ns = Some(finished);
            }
            if let Some(engine_id) = record.engine_container_id.clone() {
                let engine = self.engine();
                let oom = tokio::task::spawn_blocking(move || {
                    engine.with(&engine_id, |c| c.oom_killed).unwrap_or(false)
                })
                .await
                .unwrap_or(false);
                if oom {
                    reason = "OOMKilled".to_string();
                }
            }
        }

        // The kubelet log path is advertised only when an active CRI
        // sink exists on the Engine container (M2.6a): pre-M2.5c
        // containers are retrofitted at recovery, and any container
        // still without a sink reports no path rather than a joined
        // path whose file would never be written in CRI format.
        let log_path = self
            .probe_cri_log_sink(record.engine_container_id.clone())
            .await
            .unwrap_or_default();

        let mounts = record
            .mounts
            .iter()
            .map(|m| Mount {
                container_path: m.container_path.clone(),
                host_path: m.host_path.clone(),
                readonly: m.readonly,
                selinux_relabel: false,
                propagation: m.propagation,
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
                reason,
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
                // Kubelet reads this path directly (`GetContainerLogs`
                // passes it to its log reader), so it is the active
                // CRI sink's absolute path — empty when there is no
                // sink (M2.6a), never a constructed-but-unwritten path
                // and never the bare relative configured path.
                log_path,
                resources: None,
                image_id: record.image.image_id.clone(),
                user: None,
                stop_signal: Signal::RuntimeDefault as i32,
            }),
            info,
        }))
    }

    /// `ReopenContainerLog` (M2.5c) — after kubelet-side log rotation,
    /// forget the open CRI log file so the next record reopens the path
    /// (the new file rotation created). The Engine log itself is
    /// untouched. A container still being created, or one with no
    /// active CRI log sink (a legacy container that could not be
    /// retrofitted, M2.6a), has no CRI log to reopen
    /// (`FailedPrecondition`); a removed or unknown container is
    /// `NotFound`, an empty id `InvalidArgument`.
    pub(crate) async fn reopen_container_log(
        &self,
        request: ReopenContainerLogRequest,
    ) -> Result<Response<ReopenContainerLogResponse>, Status> {
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }
        let lock = self.sandbox_lock_for_container(&container_id).await?;
        let _guard = lock.lock().await;
        let record = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            find_container(&store, &container_id)?.1
        };
        if record.state == WorkloadState::Removed {
            return Err(Status::not_found(format!(
                "no such container {container_id}"
            )));
        }
        let engine_id = record.engine_container_id.clone().ok_or_else(|| {
            Status::failed_precondition(format!(
                "container {container_id} is still being created; its log cannot be reopened yet"
            ))
        })?;
        let engine = self.engine();
        tokio::task::spawn_blocking(move || engine.reopen_log(&engine_id))
            .await
            .map_err(|e| Status::internal(format!("reopening container log failed: {e}")))?
            .map_err(|e| match e {
                EngineError::NotFound(m) => Status::not_found(m),
                EngineError::Conflict(m) => Status::failed_precondition(m),
                other => Status::internal(format!("reopening container log failed: {other:?}")),
            })?;
        Ok(Response::new(ReopenContainerLogResponse {}))
    }

    /// `ExecSync` (M2.6e) — synchronous exec for kubelet probes and
    /// lifecycle hooks. Runs through the Engine's exec machinery
    /// (`exec_create` + `exec_start`, the same path Docker exec and
    /// healthchecks use): stdout/stderr are collected separately,
    /// each capped at 16 MiB per the CRI spec (CVE-2022-1708), excess
    /// drained and discarded so the command proceeds. `timeout`
    /// (seconds, 0 = run forever) bounds our wait; on expiry the guest
    /// exec process tree is terminated for real (M2.7a:
    /// `Engine::terminate_exec` — stdin closed, SIGTERM to the exec's
    /// process group, bounded wait, SIGKILL escalation), the exit is
    /// awaited, only then is the exec record forgotten, and
    /// `DeadlineExceeded` returned. If termination cannot be confirmed
    /// the record is retained and the error says so — dropping the
    /// host-side record is never treated as proof the guest stopped.
    pub(crate) async fn exec_sync(
        &self,
        request: ExecSyncRequest,
    ) -> Result<Response<ExecSyncResponse>, Status> {
        const CAP: usize = 16 * 1024 * 1024;
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }
        if request.cmd.is_empty() {
            return Err(Status::invalid_argument("cmd is required"));
        }
        if request.timeout < 0 {
            return Err(Status::invalid_argument("timeout must be >= 0"));
        }
        let lock = self.sandbox_lock_for_container(&container_id).await?;
        let _guard = lock.lock().await;
        let record = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            find_container(&store, &container_id)?.1
        };
        if record.state == WorkloadState::Removed {
            return Err(Status::not_found(format!(
                "no such container {container_id}"
            )));
        }
        let engine_id = record.engine_container_id.clone().ok_or_else(|| {
            Status::failed_precondition(format!(
                "container {container_id} is still being created; cannot exec yet"
            ))
        })?;
        let cmd = request.cmd.clone();
        let timeout = request.timeout;
        let engine = self.engine();
        let outcome = tokio::task::spawn_blocking(move || {
            let config = crate::daemon::engine::ExecConfig {
                console_size: None,
                argv: cmd,
                env: Vec::new(),
                cwd: "/".into(),
                user: String::new(),
                tty: false,
                stdin: false,
                privileged: false,
                internal: false,
            };
            let map_err = |e: EngineError| -> Status {
                match e {
                    EngineError::NotFound(m) => Status::not_found(m),
                    EngineError::Conflict(m) => Status::failed_precondition(m),
                    EngineError::BadRequest(m) => Status::invalid_argument(m),
                    other => Status::internal(format!("exec failed: {other:?}")),
                }
            };
            let exec_id = engine.exec_create(&engine_id, config).map_err(map_err)?;
            let (_tty, rx) = match engine.exec_start(&exec_id) {
                Ok(v) => v,
                Err(e) => {
                    engine.forget_exec(&exec_id);
                    return Err(map_err(e));
                }
            };
            let deadline = (timeout > 0).then(|| {
                std::time::Instant::now() + std::time::Duration::from_secs(timeout as u64)
            });
            let mut stdout: Vec<u8> = Vec::new();
            let mut stderr: Vec<u8> = Vec::new();
            // M2.7a: on deadline expiry, terminate the guest process tree
            // for real and await the recorded exit before forgetting the
            // exec record. A process that already exited on its own (the
            // timeout raced normal completion) keeps its real exit code:
            // the caller drains what is buffered and completes normally.
            let mut append = |stream: kiri_proto::Stream, data: &[u8],
                              stdout: &mut Vec<u8>,
                              stderr: &mut Vec<u8>| {
                let buf = match stream {
                    kiri_proto::Stream::Stdout => stdout,
                    kiri_proto::Stream::Stderr => stderr,
                };
                if buf.len() < CAP {
                    let take = (CAP - buf.len()).min(data.len());
                    buf.extend_from_slice(&data[..take]);
                }
            };
            macro_rules! deadline_exceeded {
                () => {{
                    let exited = engine
                        .with_exec(&exec_id, |e| e.exit_code)
                        .ok()
                        .flatten()
                        .is_some();
                    if exited {
                        while let Ok((stream, data)) = rx.try_recv() {
                            append(stream, &data, &mut stdout, &mut stderr);
                        }
                        break;
                    }
                    match engine.terminate_exec(
                        &exec_id,
                        std::time::Duration::from_secs(2),
                        std::time::Duration::from_secs(5),
                    ) {
                        Ok(_) => {
                            engine.forget_exec(&exec_id);
                            return Err(Status::deadline_exceeded(format!(
                                "exec timed out after {timeout}s"
                            )));
                        }
                        Err(e) => {
                            crate::diag::warn!(
                                "timed-out CRI exec could not be terminated; its record is retained for inspection",
                                error = format!("{e:?}")
                            );
                            return Err(Status::deadline_exceeded(format!(
                                "exec timed out after {timeout}s and termination could not be confirmed: {e:?}"
                            )));
                        }
                    }
                }};
            }
            loop {
                let item = match deadline {
                    Some(d) => {
                        let now = std::time::Instant::now();
                        if now >= d {
                            deadline_exceeded!()
                        }
                        match rx.recv_timeout(d - now) {
                            Ok(v) => Some(v),
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                                deadline_exceeded!()
                            }
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => None,
                        }
                    }
                    None => rx.recv().ok(),
                };
                let Some((stream, data)) = item else { break };
                append(stream, &data, &mut stdout, &mut stderr);
            }
            let exit_code = engine
                .with_exec(&exec_id, |e| e.exit_code.unwrap_or(-1))
                .unwrap_or(-1);
            engine.forget_exec(&exec_id);
            Ok::<_, Status>((exit_code, stdout, stderr))
        })
        .await
        .map_err(|e| Status::internal(format!("exec failed to run: {e}")))??;
        let (exit_code, stdout, stderr) = outcome;
        Ok(Response::new(ExecSyncResponse {
            stdout,
            stderr,
            exit_code,
        }))
    }

    /// `UpdateContainerResources` (M2.6e) — pod resize. Kubelet sends
    /// the full desired `LinuxContainerResources`; cpu quota/period,
    /// shares, memory and swap merge onto the container's current
    /// Engine limits (positive fields replace, negative quota clears
    /// to unlimited, zero leaves unchanged) and apply live via
    /// `Engine::update` (persisted in the Engine spec). Unified/oom
    /// changes are rejected `Unimplemented` when they differ from what
    /// was applied at start (they ride host_opts, which update does
    /// not rewrite); identical/absent values are accepted.
    pub(crate) async fn update_container_resources(
        &self,
        request: UpdateContainerResourcesRequest,
    ) -> Result<Response<UpdateContainerResourcesResponse>, Status> {
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }
        let lock = self.sandbox_lock_for_container(&container_id).await?;
        let _guard = lock.lock().await;
        let record = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            find_container(&store, &container_id)?.1
        };
        if record.state == WorkloadState::Removed {
            return Err(Status::not_found(format!(
                "no such container {container_id}"
            )));
        }
        let engine_id = record.engine_container_id.clone().ok_or_else(|| {
            Status::failed_precondition(format!(
                "container {container_id} is still being created; resources cannot be updated yet"
            ))
        })?;
        let Some(resources) = request.linux else {
            return Ok(Response::new(UpdateContainerResourcesResponse {}));
        };
        if resources.hugepage_limits.iter().any(|h| h.limit > 0) {
            return Err(Status::unimplemented("hugepage limits are not supported"));
        }
        if !resources.cpuset_cpus.trim().is_empty() || !resources.cpuset_mems.trim().is_empty() {
            return Err(Status::unimplemented(
                "cpuset_cpus/cpuset_mems are not supported",
            ));
        }
        if !resources.unified.is_empty() || resources.oom_score_adj != 0 {
            // Compare against what start applied (spec.host_opts).
            let engine = self.engine();
            let eid = engine_id.clone();
            let (cur_unified, cur_oom) = tokio::task::spawn_blocking(move || {
                engine.with(&eid, |c| {
                    (
                        c.spec.host_opts["Unified"].clone(),
                        c.spec.host_opts["OomScoreAdj"].as_i64().unwrap_or(0),
                    )
                })
            })
            .await
            .map_err(|e| Status::internal(format!("resource update probe failed: {e}")))?
            .map_err(|e| Status::internal(format!("resource update probe failed: {e:?}")))?;
            let want_unified = serde_json::json!(resources.unified);
            let unified_differs = !resources.unified.is_empty()
                && (cur_unified.is_null() || cur_unified != want_unified);
            let oom_differs = resources.oom_score_adj != 0 && resources.oom_score_adj != cur_oom;
            if unified_differs || oom_differs {
                return Err(Status::unimplemented(
                    "changing unified cgroup resources or oom_score_adj via update is not supported",
                ));
            }
        }
        let engine = self.engine();
        let eid = engine_id.clone();
        let merged = tokio::task::spawn_blocking(move || {
            let mut limits = engine.with(&eid, |c| c.spec.limits.clone())?;
            if resources.cpu_quota > 0 {
                if !(1_000..=1_000_000).contains(&resources.cpu_period) {
                    return Err(EngineError::BadRequest(
                        "cpu_period must be between 1ms and 1s".into(),
                    ));
                }
                limits.cpu_quota = resources.cpu_quota;
                limits.cpu_period = resources.cpu_period as u32;
            } else if resources.cpu_quota < 0 {
                limits.cpu_quota = 0;
                if resources.cpu_period > 0 {
                    if !(1_000..=1_000_000).contains(&resources.cpu_period) {
                        return Err(EngineError::BadRequest(
                            "cpu_period must be between 1ms and 1s".into(),
                        ));
                    }
                    limits.cpu_period = resources.cpu_period as u32;
                }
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
                    return Err(EngineError::BadRequest(
                        "memory_swap_limit_in_bytes requires a memory_limit_in_bytes".into(),
                    ));
                }
                if resources.memory_swap_limit_in_bytes < limits.memory_max as i64 {
                    return Err(EngineError::BadRequest(
                        "memory_swap_limit_in_bytes must be >= memory_limit_in_bytes".into(),
                    ));
                }
                limits.memory_swap = resources.memory_swap_limit_in_bytes;
            }
            engine.update(&eid, limits, None)
        })
        .await
        .map_err(|e| Status::internal(format!("resource update failed to run: {e}")))?
        .map_err(|e| match e {
            EngineError::NotFound(m) => Status::not_found(m),
            EngineError::Conflict(m) => Status::failed_precondition(m),
            EngineError::BadRequest(m) => Status::invalid_argument(m),
            other => Status::internal(format!("resource update failed: {other:?}")),
        })?;
        let _ = merged;
        Ok(Response::new(UpdateContainerResourcesResponse {}))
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
pub(crate) fn container_wire_state(
    record_state: WorkloadState,
    engine_status: Option<EngineStatus>,
) -> i32 {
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

    let mut host_opts = match validated.joins.ipc {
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
    // CRI unified cgroup entries + oom_score_adj (M2.6c): carried in
    // host_opts, emitted as guest lines by daemon/hostopts.rs and
    // applied by the agent (cgroup writes / init oom_score_adj).
    if !validated.unified.is_empty() {
        host_opts["Unified"] = serde_json::json!(validated.unified);
    }
    if validated.oom_score_adj != 0 {
        host_opts["OomScoreAdj"] = serde_json::json!(validated.oom_score_adj);
    }
    if !validated.masked_paths.is_empty() {
        host_opts["MaskedPaths"] = serde_json::json!(validated.masked_paths);
    }
    if !validated.readonly_paths.is_empty() {
        host_opts["ReadonlyPaths"] = serde_json::json!(validated.readonly_paths);
    }
    if !validated.supplemental_groups.is_empty() {
        host_opts["GroupAdd"] = serde_json::json!(
            validated
                .supplemental_groups
                .iter()
                .map(|g| g.to_string())
                .collect::<Vec<_>>()
        );
    }

    // Mount flags from the validated record: `ro` for the readonly
    // contract plus the `noexec`/`nodev`/`nosuid` trio in first-occurrence
    // order (`cri/mounts.rs` — only flags Kiri actually enforces are
    // serialized; the positive words are Linux defaults and serialize as
    // no flag).
    let mount_lines = validated
        .mounts
        .iter()
        .map(|m| {
            let flags = mounts::engine_flags(m);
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

    // The CRI log tee (M2.5c): the kubelet-readable log file is the
    // sandbox log directory joined with the container's relative log
    // path (`..` was rejected at validation, so this stays inside the
    // pod log directory). Empty only when the record carries no log
    // directory (legacy records) — then no tee is written.
    let cri_log_path =
        cri_log_path_for(&validated.log_directory, &validated.log_path).unwrap_or_default();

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
        mounts: mount_lines,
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
        cri_log_path,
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
pub(crate) fn find_container(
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
        ContainerRecord as CR, DnsConfigRecord, NamespaceOptionsRecord, OWNER_POD_SANDBOX,
        RecordState, SANDBOX_LABEL,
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
        // M2.4: fake CNI tree + resolvable netns + fake-exit seam, same
        // as the lifecycle fixtures (RunPodSandbox now executes CNI ADD
        // for POD sandboxes; these tests drive that production path).
        use std::os::unix::fs::PermissionsExt;
        let conf = root.join("cni/net.d");
        let bin = root.join("cni/bin");
        let log = root.join("cni/log");
        for d in [&conf, &bin, &log] {
            let _ = std::fs::create_dir_all(d);
        }
        let out = root.join("cni/flannel-out.json");
        let _ = std::fs::write(
            &out,
            r#"{"cniVersion":"1.0.0","interfaces":[{"name":"eth0"}],"ips":[{"address":"10.42.0.5/24","gateway":"10.42.0.1","interface":0}],"routes":[{"dst":"0.0.0.0/0","gw":"10.42.0.1"}]}"#,
        );
        for name in ["flannel", "portmap"] {
            let script = format!(
                "#!/bin/sh\nLOGDIR='{}'\nmkdir -p \"$LOGDIR\"\nN=$(ls \"$LOGDIR\"/{name}-*.txt 2>/dev/null | wc -l)\nF=\"$LOGDIR/{name}-$N.txt\"\ncat > \"$F.stdin\"\n{{ echo \"CNI_COMMAND=$CNI_COMMAND\"; echo \"---stdin---\"; cat \"$F.stdin\"; }} > \"$F\"\ncase \"$CNI_COMMAND\" in\nADD) cat '{}' ;;\nDEL) printf '{{}}' ;;\nVERSION) printf '%s' '{{\"cniVersion\":\"1.0.0\",\"supportedVersions\":[\"1.0.0\"]}}' ;;\n*) printf '{{}}' ;;\nesac\n",
                log.display(),
                out.display()
            );
            let path = bin.join(name);
            std::fs::write(&path, script).unwrap();
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        let _ = std::fs::write(
            conf.join("10-flannel.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"},{"type":"portmap","capabilities":{"portMappings":true}}]}"#,
        );
        engine.arm_fake_exit_for_test();
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(root).0));
        let config = CriConfig::from_value("").unwrap().with_cni(
            Some(conf),
            Some(bin),
            std::time::Duration::from_secs(5),
        );
        RuntimeServiceImpl::with_netns_resolver(
            engine,
            config,
            pod_store,
            Vec::new(),
            Arc::new(|_| PathBuf::from("/proc/self/ns/net")),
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
            sysctls: BTreeMap::new(),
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
            cni: CniAttachmentRecord {
                state: CniAttachmentState::Attached,
                required: true,
                network_name: "cbr0".into(),
                conf_path: "/fake/10-flannel.conflist".into(),
                cni_version: "1.0.0".into(),
                snapshot: Some(serde_json::json!({
                    "cniVersion": "1.0.0",
                    "name": "cbr0",
                    "plugins": [
                        {"type": "flannel"},
                        {"type": "portmap", "capabilities": {"portMappings": true}},
                    ],
                })),
                netns_path: "/proc/self/ns/net".into(),
                result: Some(serde_json::json!({
                    "cniVersion": "1.0.0",
                    "ips": [{"address": "10.42.0.5/24", "gateway": "10.42.0.1", "interface": 0}],
                })),
                primary_ip: Some("10.42.0.5".into()),
                ..CniAttachmentRecord::default()
            },
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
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

    /// M2.3d1 — the mount translation path, exercised end to end through the
    /// real CRI -> durable record -> Engine path:
    /// - the durable record carries the validated, deduped MountRecord;
    /// - the Engine spec line serializes exactly the enforced flags
    ///   (`ro` + the `noexec`/`nodev`/`nosuid` trio in first-occurrence
    ///   order; no other words serialize);
    /// - ContainerStatus reports the same validated mounts.
    #[tokio::test]
    async fn create_container_mount_options_translate_through_engine_spec() {
        let root = fixture_root("create-mounts-engine");
        let (svc, engine) = ready_fixture(&root, "create-mounts-engine-sandbox");

        let mut config = valid_config("registry.k8s.io/test:1");
        config.mounts = vec![Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            readonly: true,
            mount_options: vec!["noexec".into(), "nodev".into(), "nosuid".into()],
            ..Default::default()
        }];
        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-mounts-engine-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let container_id = resp.get_ref().container_id.clone();

        // Durable record: validated, readonly, deduped options.
        let record = record_of(&svc, "create-mounts-engine-sandbox");
        let record = record.workload_containers.first().cloned().unwrap();
        assert_eq!(record.mounts.len(), 1);
        let record_mount = &record.mounts[0];
        assert_eq!(record_mount.container_path, "/data");
        assert_eq!(record_mount.host_path, "/host/data");
        assert!(record_mount.readonly);
        assert_eq!(
            record_mount.mount_options,
            vec!["noexec", "nodev", "nosuid"]
        );

        // Engine spec line: `ro` + the enforced flags, first-occurrence
        // order — and nothing else.
        let engine_id = record.engine_container_id.as_ref().unwrap();
        let spec = engine.with(engine_id, |c| c.spec.clone()).unwrap();
        assert_eq!(spec.mounts.len(), 1, "{spec:?}");
        assert_eq!(spec.mounts[0], "/host/data\t/data\tro,noexec,nodev,nosuid");

        // ContainerStatus reports the same validated mounts.
        let status = svc
            .container_status(ContainerStatusRequest {
                container_id: container_id.clone(),
                verbose: false,
            })
            .await
            .unwrap();
        let status = status.get_ref();
        let status = status.status.as_ref().unwrap();
        let mount = status.mounts.first().unwrap();
        assert_eq!(mount.container_path, "/data");
        assert_eq!(mount.host_path, "/host/data");
        assert!(mount.readonly);
        assert_eq!(mount.mount_options, vec!["noexec", "nodev", "nosuid"]);

        let _ = fs::remove_dir_all(&root);
    }

    /// M2.3d1 — writable bind mounts: the Engine line carries only the
    /// enforced negative flags (positive words are Linux defaults and
    /// serialize as no flag).
    #[tokio::test]
    async fn create_container_mount_options_serializes_only_enforced_flags() {
        let root = fixture_root("create-mounts-flags");
        let (svc, engine) = ready_fixture(&root, "create-mounts-flags-sandbox");

        let mut config = valid_config("registry.k8s.io/test:1");
        config.mounts = vec![Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            mount_options: vec!["noexec".into()],
            ..Default::default()
        }];
        let _ = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-mounts-flags-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap();

        let record = record_of(&svc, "create-mounts-flags-sandbox");
        let record = record.workload_containers.first().cloned().unwrap();
        assert_eq!(record.mounts.len(), 1);
        assert!(!record.mounts[0].readonly);
        assert_eq!(record.mounts[0].mount_options, vec!["noexec"]);

        let engine_id = record.engine_container_id.as_ref().unwrap();
        let spec = engine.with(engine_id, |c| c.spec.clone()).unwrap();
        assert_eq!(spec.mounts.len(), 1, "{spec:?}");
        assert_eq!(spec.mounts[0], "/host/data\t/data\tnoexec");

        let _ = fs::remove_dir_all(&root);
    }

    /// M2.3d1 — contradictory mount-option pairs are rejected honestly
    /// (never silently resolved into a weaker mount).
    #[tokio::test]
    async fn create_container_contradictory_mount_options_rejected() {
        let root = fixture_root("create-mounts-contradictory");
        let (svc, _engine) = ready_fixture(&root, "create-mounts-contradictory-sandbox");

        let mut config = valid_config("registry.k8s.io/test:1");
        config.mounts = vec![Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            mount_options: vec!["noexec".into(), "exec".into()],
            ..Default::default()
        }];
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-mounts-contradictory-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("contradictory"), "{}", err.message());

        let _ = fs::remove_dir_all(&root);
    }

    /// M2.3d1 — duplicate mount destinations are rejected at the boundary.
    #[tokio::test]
    async fn create_container_duplicate_mount_destinations_rejected() {
        let root = fixture_root("create-mounts-duplicate");
        let (svc, _engine) = ready_fixture(&root, "create-mounts-duplicate-sandbox");

        let mut config = valid_config("registry.k8s.io/test:1");
        config.mounts = vec![
            Mount {
                container_path: "/data".into(),
                host_path: "/host/a".into(),
                ..Default::default()
            },
            Mount {
                container_path: "/data/".into(),
                host_path: "/host/b".into(),
                ..Default::default()
            },
        ];
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "create-mounts-duplicate-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("duplicate"), "{}", err.message());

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

        // Unknown mount-option words — rejected honestly (M2.3d translation
        // supports only the OCI trio + the readonly/writable contract).
        let mut config = valid_config("registry.k8s.io/test:1");
        config.mounts = vec![Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            mount_options: vec!["size=64m".into()],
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
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("mount option"), "{}", err.message());

        // (stdin_once acceptance is covered by
        // `create_accepts_stdin_once_and_records_it` — M2.23.)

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

        // oom_score_adj + unified (M2.6c): kubelet always sends both on
        // cgroup v2; accepted and carried into the Engine spec's
        // host_opts for the agent to apply.
        let mut config = valid_config("registry.k8s.io/test:1");
        config.metadata = Some(ContainerMetadata {
            name: "app-oom".into(),
            attempt: 0,
        });
        config.linux = Some(LinuxContainerConfig {
            resources: Some(LinuxContainerResources {
                oom_score_adj: 100,
                unified: HashMap::from([("memory.oom.group".to_string(), "1".to_string())]),
                ..Default::default()
            }),
            // Kubelet always sends its default masked/readonly lists
            // plus any fsGroup supplemental groups (M2.6c).
            security_context: Some(LinuxContainerSecurityContext {
                masked_paths: vec!["/proc/kcore".into()],
                readonly_paths: vec!["/proc/sys".into()],
                supplemental_groups: vec![42],
                ..LinuxContainerSecurityContext::default()
            }),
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
        let created_id = resp.get_ref().container_id.clone();
        let engine_id = workload_of(&svc, "create-resources-sandbox", &created_id)
            .engine_container_id
            .unwrap();
        let host_opts = engine
            .with(&engine_id, |c| c.spec.host_opts.clone())
            .unwrap();
        assert_eq!(host_opts["OomScoreAdj"].as_i64(), Some(100), "{host_opts}");
        assert_eq!(
            host_opts["Unified"]["memory.oom.group"].as_str(),
            Some("1"),
            "{host_opts}"
        );
        assert_eq!(
            host_opts["MaskedPaths"].as_array().map(|a| a.len()),
            Some(1),
            "{host_opts}"
        );
        assert_eq!(host_opts["ReadonlyPaths"][0].as_str(), Some("/proc/sys"));
        assert_eq!(host_opts["GroupAdd"][0].as_str(), Some("42"));

        // Out-of-range oom_score_adj → InvalidArgument.
        let mut config = valid_config("registry.k8s.io/test:1");
        config.metadata = Some(ContainerMetadata {
            name: "app2".into(),
            attempt: 0,
        });
        config.linux = Some(LinuxContainerConfig {
            resources: Some(LinuxContainerResources {
                oom_score_adj: 5000,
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
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    // ---- CreateContainer: namespace matrix ─────────────────────────────────

    /// The namespace-mode matrix, mirroring the kubelet v1.37.3 kubelet's
    /// per-container namespace-options behavior. A workload's own
    /// `namespace_options` wins; absent → inherit the durable sandbox
    /// record's (POD network, CONTAINER pid for v1 pods, POD IPC — the
    /// kubelet's ordinary default pod). shareProcessNamespace → PID POD.
    /// hostNetwork → Network NODE; hostIPC → IPC NODE; hostPID → PID NODE.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Want {
        JoinPause,
        Host,
        Own,
    }

    struct MatrixCase {
        name: &'static str,
        pause_network: &'static str,
        net: i32,
        pid: i32,
        ipc: i32,
        want_net: Want,
        want_pid: Want,
        want_ipc: Want,
    }

    fn matrix_fixture(
        root: &Path,
        sandbox_id: &str,
        case: &MatrixCase,
    ) -> (RuntimeServiceImpl, Arc<Engine>, String) {
        let engine = boot_without_vm(root);
        engine
            .store
            .put_image(workload_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine
            .store
            .put_image(workload_image("registry.k8s.io/test:1"))
            .unwrap();
        let pause_id = running_pause(&engine, sandbox_id, case.pause_network);
        let svc = test_impl(root, engine.clone());
        let mut record = ready_record(sandbox_id, Some(pause_id.clone()), RecordState::Ready);
        record.namespace_options = Some(NamespaceOptionsRecord {
            network: case.net,
            pid: case.pid,
            ipc: case.ipc,
        });
        persist(&svc, record);
        (svc, engine, pause_id)
    }

    #[tokio::test]
    async fn create_namespace_matrix_resolves_the_engine_spec_from_the_production_path() {
        // (name, pause network_mode, net, pid, ipc, want net/pid/ipc)
        // raw record values: POD=0, CONTAINER=1, NODE=2, TARGET=3
        let cases = vec![
            MatrixCase {
                name: "default-pod",
                pause_network: "none",
                net: 0,
                pid: 1,
                ipc: 0,
                want_net: Want::JoinPause,
                want_pid: Want::Own,
                want_ipc: Want::JoinPause,
            },
            MatrixCase {
                name: "share-process-namespace",
                pause_network: "none",
                net: 0,
                pid: 0,
                ipc: 0,
                want_net: Want::JoinPause,
                want_pid: Want::JoinPause,
                want_ipc: Want::JoinPause,
            },
            MatrixCase {
                name: "host-network",
                pause_network: "host",
                net: 2,
                pid: 1,
                ipc: 0,
                want_net: Want::Host,
                want_pid: Want::Own,
                want_ipc: Want::JoinPause,
            },
            MatrixCase {
                name: "host-ipc",
                pause_network: "none",
                net: 0,
                pid: 1,
                ipc: 2,
                want_net: Want::JoinPause,
                want_pid: Want::Own,
                want_ipc: Want::Host,
            },
            MatrixCase {
                name: "host-pid",
                pause_network: "none",
                net: 0,
                pid: 2,
                ipc: 0,
                want_net: Want::JoinPause,
                want_pid: Want::Host,
                want_ipc: Want::JoinPause,
            },
            MatrixCase {
                name: "all-host",
                pause_network: "host",
                net: 2,
                pid: 2,
                ipc: 2,
                want_net: Want::Host,
                want_pid: Want::Host,
                want_ipc: Want::Host,
            },
        ];

        for case in cases {
            let root = fixture_root(&format!("matrix-{}", case.name));
            let sandbox_id = format!("matrix-{}-sandbox", case.name);
            let (svc, engine, pause_id) = matrix_fixture(&root, &sandbox_id, &case);

            let resp = svc
                .create_container(CreateContainerRequest {
                    pod_sandbox_id: sandbox_id.clone(),
                    config: Some(valid_config("registry.k8s.io/test:1")),
                    sandbox_config: None,
                })
                .await
                .unwrap_or_else(|e| panic!("{}: create failed: {e}", case.name));
            assert!(!resp.get_ref().container_id.is_empty());

            let record = record_of(&svc, &sandbox_id);
            let record = record.workload_containers.first().cloned().unwrap();
            let engine_id = record.engine_container_id.as_ref().unwrap();

            // The actual Engine Spec from the production path — not the
            // standalone mapping helper.
            let spec = engine.with(engine_id, |c| c.spec.clone()).unwrap();

            let want_network_mode = match case.want_net {
                Want::JoinPause => format!("container:{pause_id}"),
                Want::Host => "host".into(),
                Want::Own => panic!("network mode cannot be Own"),
            };
            let want_pid_mode = match case.want_pid {
                Want::JoinPause => format!("container:{pause_id}"),
                Want::Host => "host".into(),
                Want::Own => String::new(),
            };
            let want_ipc = match case.want_ipc {
                Want::JoinPause => format!("container:{pause_id}"),
                Want::Host => "host".into(),
                Want::Own => panic!("ipc mode cannot be Own"),
            };

            assert_eq!(spec.network_mode, want_network_mode, "{} net", case.name);
            assert_eq!(spec.pid_mode, want_pid_mode, "{} pid", case.name);
            assert_eq!(
                spec.host_opts.get("IpcMode").and_then(|v| v.as_str()),
                Some(want_ipc.as_str()),
                "{} ipc",
                case.name
            );

            // Join requirements: the donor Engine ID is the pause's real
            // Engine ID — the workload points at exactly it.
            if case.want_net == Want::JoinPause {
                assert!(
                    spec.network_mode.ends_with(&pause_id),
                    "{} net donor is the pause Engine ID",
                    case.name
                );
            }
            if case.want_pid == Want::JoinPause {
                assert!(
                    spec.pid_mode.ends_with(&pause_id),
                    "{} pid donor is the pause Engine ID",
                    case.name
                );
            }
            if case.want_ipc == Want::JoinPause {
                let ipc_mode = spec
                    .host_opts
                    .get("IpcMode")
                    .and_then(|v| v.as_str())
                    .unwrap();
                assert!(
                    ipc_mode.ends_with(&pause_id),
                    "{} ipc donor is the pause Engine ID",
                    case.name
                );
            }

            // Host modes must not accidentally join the pause: the spec
            // names the host namespace explicitly, never the pause.
            if case.want_net == Want::Host {
                assert!(
                    !spec.network_mode.contains("container:"),
                    "host network must not join the pause"
                );
            }
            if case.want_pid == Want::Host {
                assert!(
                    !spec.pid_mode.contains("container:"),
                    "host pid must not join the pause"
                );
            }
            if case.want_ipc == Want::Host {
                let ipc_mode = spec
                    .host_opts
                    .get("IpcMode")
                    .and_then(|v| v.as_str())
                    .unwrap();
                assert!(
                    !ipc_mode.contains("container:"),
                    "host ipc must not join the pause"
                );
            }

            // A workload-private PID (Own) carries no pid_mode at all.
            if case.want_pid == Want::Own {
                assert!(
                    spec.pid_mode.is_empty(),
                    "{} pid must be own (empty pid_mode)",
                    case.name
                );
            }

            // The pause it joined is the same Engine ID bound in the
            // durable record — never an Engine-assigned name.
            let record = record_of(&svc, &sandbox_id);
            assert_eq!(
                record.pause_container_id.as_ref().unwrap(),
                &pause_id,
                "{} pause donor unchanged",
                case.name
            );

            let _ = fs::remove_dir_all(&root);
        }
    }

    #[tokio::test]
    async fn create_namespace_matrix_rejects_unsupported_and_contradictory_modes() {
        let cases = vec![
            (
                "container-net",
                Some(NamespaceOption {
                    network: 1,
                    pid: 0,
                    ipc: 0,
                    target_id: String::new(),
                    userns_options: None,
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                "target-net",
                Some(NamespaceOption {
                    network: 3,
                    pid: 0,
                    ipc: 0,
                    target_id: String::new(),
                    userns_options: None,
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                "target-pid",
                Some(NamespaceOption {
                    network: 0,
                    pid: 3,
                    ipc: 0,
                    target_id: String::new(),
                    userns_options: None,
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                "container-ipc",
                Some(NamespaceOption {
                    network: 0,
                    pid: 0,
                    ipc: 1,
                    target_id: String::new(),
                    userns_options: None,
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                "unknown-net",
                Some(NamespaceOption {
                    network: 99,
                    pid: 0,
                    ipc: 0,
                    target_id: String::new(),
                    userns_options: None,
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                "target-id",
                Some(NamespaceOption {
                    network: 0,
                    pid: 0,
                    ipc: 0,
                    target_id: "some-container-id".into(),
                    userns_options: None,
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                "userns-options",
                Some(NamespaceOption {
                    network: 0,
                    pid: 0,
                    ipc: 0,
                    target_id: String::new(),
                    userns_options: Some(UserNamespace {
                        mode: 0,
                        uids: Vec::new(),
                        gids: Vec::new(),
                    }),
                }),
                tonic::Code::Unimplemented,
            ),
        ];

        for (name, ns_opts, want_code) in cases {
            let root = fixture_root(&format!("matrix-reject-{name}"));
            let sandbox_id = format!("matrix-reject-{name}-sandbox");
            let case = MatrixCase {
                name: "reject",
                pause_network: "none",
                net: 0,
                pid: 1,
                ipc: 0,
                want_net: Want::JoinPause,
                want_pid: Want::Own,
                want_ipc: Want::JoinPause,
            };
            let (svc, _engine, _pause_id) = matrix_fixture(&root, &sandbox_id, &case);

            let mut config = valid_config("registry.k8s.io/test:1");
            config.linux = Some(LinuxContainerConfig {
                resources: None,
                security_context: Some(LinuxContainerSecurityContext {
                    namespace_options: ns_opts,
                    ..LinuxContainerSecurityContext::default()
                }),
            });

            let err = svc
                .create_container(CreateContainerRequest {
                    pod_sandbox_id: sandbox_id.clone(),
                    config: Some(config),
                    sandbox_config: None,
                })
                .await
                .unwrap_err();
            assert_eq!(
                err.code(),
                want_code,
                "{name} should be rejected with the documented code"
            );

            // The rejection never persists a workload record or an Engine
            // container — no half-created workloads.
            let record = record_of(&svc, &sandbox_id);
            assert!(
                record.workload_containers.is_empty(),
                "{name}: rejected create must not persist a workload"
            );

            let _ = fs::remove_dir_all(&root);
        }
    }

    // ---- CreateContainer: sandbox_config validation ──────────────────────

    /// Access-helper: build the repeated-config shape that matches the
    /// durable record exactly (metadata + hostname + log_directory + modes
    /// + DNS). The durable record is the source of truth — this config is
    /// what is repeated, never applied.
    fn repeated_config_for(record: &PodSandboxRecord) -> PodSandboxConfig {
        PodSandboxConfig {
            metadata: Some(PodSandboxMetadata {
                name: record.metadata_name.clone(),
                uid: record.uid.clone(),
                namespace: record.namespace.clone(),
                attempt: record.attempt,
            }),
            hostname: record.hostname.clone(),
            log_directory: record.log_directory.clone(),
            dns_config: record.dns_config.as_ref().map(|d| DnsConfig {
                servers: d.nameservers.clone(),
                searches: d.searches.clone(),
                options: d.options.clone(),
            }),
            port_mappings: Vec::new(),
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
            linux: Some(LinuxPodSandboxConfig {
                cgroup_parent: record.cgroup_parent.clone(),
                security_context: Some(LinuxSandboxSecurityContext {
                    namespace_options: Some(NamespaceOption {
                        network: record
                            .namespace_options
                            .as_ref()
                            .map(|ns| ns.network)
                            .unwrap_or(0),
                        pid: record
                            .namespace_options
                            .as_ref()
                            .map(|ns| ns.pid)
                            .unwrap_or(0),
                        ipc: record
                            .namespace_options
                            .as_ref()
                            .map(|ns| ns.ipc)
                            .unwrap_or(0),
                        target_id: String::new(),
                        userns_options: None,
                    }),
                    ..LinuxSandboxSecurityContext::default()
                }),
                sysctls: record.sysctls.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                overhead: None,
                resources: None,
            }),
            windows: None,
        }
    }

    #[tokio::test]
    async fn create_sandbox_config_matching_repeated_config_is_accepted() {
        let root = fixture_root("sc-valid");
        let (svc, _engine) = ready_fixture(&root, "sc-valid-sandbox");
        let record_before = record_of(&svc, "sc-valid-sandbox");

        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-valid-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record_before)),
            })
            .await
            .unwrap();
        assert!(!resp.get_ref().container_id.is_empty());

        // The durable record is never mutated by the repeated config —
        // only the workload list legitimately gains the create's own new
        // workload (the durable record is the source of truth).
        let record_after = record_of(&svc, "sc-valid-sandbox");
        assert_eq!(record_after.metadata_name, record_before.metadata_name);
        assert_eq!(record_after.uid, record_before.uid);
        assert_eq!(record_after.namespace, record_before.namespace);
        assert_eq!(record_after.attempt, record_before.attempt);
        assert_eq!(record_after.hostname, record_before.hostname);
        assert_eq!(record_after.log_directory, record_before.log_directory);
        assert_eq!(record_after.dns_config, record_before.dns_config);
        assert_eq!(
            record_after.namespace_options,
            record_before.namespace_options
        );
        assert_eq!(record_after.workload_containers.len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_sandbox_config_matching_repeated_config_with_dns_is_accepted() {
        // The same acceptance, but with a DNS-carrying durable record:
        // the repeated config must carry the same nameservers/searches/options.
        let root = fixture_root("sc-valid-dns");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(workload_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine
            .store
            .put_image(workload_image("registry.k8s.io/test:1"))
            .unwrap();
        let pause_id = running_pause(&engine, "sc-valid-dns-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        let mut record = ready_record("sc-valid-dns-sandbox", Some(pause_id), RecordState::Ready);
        record.dns_config = Some(DnsConfigRecord {
            nameservers: vec!["10.96.0.10".into()],
            searches: vec!["default.svc.cluster.local".into()],
            options: vec!["ndots:2".into()],
        });
        persist(&svc, record.clone());

        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-valid-dns-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record)),
            })
            .await
            .unwrap();
        assert!(!resp.get_ref().container_id.is_empty());

        let record_after = record_of(&svc, "sc-valid-dns-sandbox");
        assert_eq!(record_after.dns_config, record.dns_config);
        assert_eq!(record_after.workload_containers.len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_sandbox_config_absent_is_existing_compatibility() {
        let root = fixture_root("sc-absent");
        let (svc, _engine) = ready_fixture(&root, "sc-absent-sandbox");
        let record_before = record_of(&svc, "sc-absent-sandbox");

        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-absent-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap();
        assert!(!resp.get_ref().container_id.is_empty());

        let record_after = record_of(&svc, "sc-absent-sandbox");
        assert_eq!(record_after.dns_config, record_before.dns_config);
        assert_eq!(
            record_after.namespace_options,
            record_before.namespace_options
        );
        assert_eq!(record_after.workload_containers.len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_sandbox_config_mismatched_metadata_rejected() {
        let root = fixture_root("sc-metadata");
        let (svc, _engine) = ready_fixture(&root, "sc-metadata-sandbox");
        let record_before = record_of(&svc, "sc-metadata-sandbox");

        // wrong uid
        let mut record = record_before.clone();
        record.uid = "a-different-uid".into();
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-metadata-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record)),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // wrong attempt
        let mut record = record_before.clone();
        record.attempt = 1;
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-metadata-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record)),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // wrong namespace
        let mut record = record_before.clone();
        record.namespace = "other-namespace".into();
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-metadata-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record)),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // wrong metadata name
        let mut record = record_before.clone();
        record.metadata_name = "a-different-name".into();
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-metadata-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record)),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // metadata absent entirely
        let mut cfg = repeated_config_for(&record_before);
        cfg.metadata = None;
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-metadata-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(cfg),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // no record mutation by the rejected repeated configs
        let record_after = record_of(&svc, "sc-metadata-sandbox");
        assert_eq!(record_after.metadata_name, record_before.metadata_name);
        assert_eq!(record_after.uid, record_before.uid);
        assert_eq!(record_after.namespace, record_before.namespace);
        assert_eq!(record_after.attempt, record_before.attempt);
        assert!(record_after.workload_containers.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_sandbox_config_mismatched_namespace_and_dns_rejected() {
        let root = fixture_root("sc-ns-dns");
        let (svc, _engine) = ready_fixture(&root, "sc-ns-dns-sandbox");
        let record_before = record_of(&svc, "sc-ns-dns-sandbox");

        // namespace configuration mismatch (network mode differs)
        let mut record = record_before.clone();
        record.namespace_options = Some(NamespaceOptionsRecord {
            network: 2,
            pid: 0,
            ipc: 0,
        });
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-ns-dns-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record)),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // namespace configuration mismatch (pid mode differs)
        let mut record = record_before.clone();
        record.namespace_options = Some(NamespaceOptionsRecord {
            network: 0,
            pid: 2,
            ipc: 0,
        });
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-ns-dns-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record)),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // DNS configuration mismatch: repeated config carries DNS the
        // record does not have (absent ≡ absent required)
        let mut record = record_before.clone();
        record.dns_config = Some(DnsConfigRecord {
            nameservers: vec!["10.96.0.99".into()],
            searches: Vec::new(),
            options: Vec::new(),
        });
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-ns-dns-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record)),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // DNS configuration mismatch: same nameservers, different searches
        let mut record = record_before.clone();
        record.dns_config = Some(DnsConfigRecord {
            nameservers: vec!["10.96.0.10".into()],
            searches: vec!["wrong.svc.cluster.local".into()],
            options: Vec::new(),
        });
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-ns-dns-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record)),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // record never mutated by the rejected repeated configs
        let record_after = record_of(&svc, "sc-ns-dns-sandbox");
        assert_eq!(record_after.dns_config, record_before.dns_config);
        assert_eq!(
            record_after.namespace_options,
            record_before.namespace_options
        );
        assert!(record_after.workload_containers.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_sandbox_config_dns_present_in_record_absent_in_repeated_rejected() {
        // The store record carries DNS; the repeated config omits it —
        // must be rejected (not silently reconciled).
        let root = fixture_root("sc-dns-absent-repeated");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(workload_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine
            .store
            .put_image(workload_image("registry.k8s.io/test:1"))
            .unwrap();
        let pause_id = running_pause(&engine, "sc-dns-absent-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        let mut record = ready_record("sc-dns-absent-sandbox", Some(pause_id), RecordState::Ready);
        record.dns_config = Some(DnsConfigRecord {
            nameservers: vec!["10.96.0.10".into()],
            searches: vec!["default.svc.cluster.local".into()],
            options: vec!["ndots:2".into()],
        });
        persist(&svc, record.clone());

        let mut cfg = repeated_config_for(&record);
        cfg.dns_config = None;
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-dns-absent-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(cfg),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let record_after = record_of(&svc, "sc-dns-absent-sandbox");
        assert_eq!(record_after.dns_config, record.dns_config);
        assert!(record_after.workload_containers.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_sandbox_config_immutable_context_mismatch_rejected() {
        let root = fixture_root("sc-context");
        let (svc, _engine) = ready_fixture(&root, "sc-context-sandbox");
        let record_before = record_of(&svc, "sc-context-sandbox");

        // different hostname
        let mut record = record_before.clone();
        record.hostname = "a-different-hostname".into();
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-context-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record)),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // different log_directory
        let mut record = record_before.clone();
        record.log_directory = "/var/log/pods/different".into();
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-context-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(repeated_config_for(&record)),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // windows config riding along (RunPodSandbox rejected it)
        let mut cfg = repeated_config_for(&record_before);
        cfg.windows = Some(WindowsPodSandboxConfig {
            security_context: Some(WindowsSandboxSecurityContext::default()),
        });
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-context-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(cfg),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);

        // sysctls riding along that the record does not carry (M2.23:
        // RunPodSandbox now validates/applies sysctls; a repeated
        // config must match the record exactly)
        let mut cfg = repeated_config_for(&record_before);
        if let Some(l) = cfg.linux.as_mut() {
            l.sysctls = HashMap::from([("net.some".into(), "1".into())]);
        }
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-context-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(cfg),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // overhead riding along (record carries none — mismatch, M2.6c)
        let mut cfg = repeated_config_for(&record_before);
        if let Some(l) = cfg.linux.as_mut() {
            l.overhead = Some(LinuxContainerResources::default());
        }
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-context-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(cfg),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // privileged riding along (record carries false — mismatch, M2.6c)
        let mut cfg = repeated_config_for(&record_before);
        if let Some(l) = cfg.linux.as_mut() {
            if let Some(sc) = l.security_context.as_mut() {
                sc.privileged = true;
            }
        }
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "sc-context-sandbox".into(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: Some(cfg),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let _ = fs::remove_dir_all(&root);
    }

    // ---- CreateContainer: workload inherits the pause resolver ─────────────

    /// Build a fully-valid pod sandbox config for the production
    /// `run_pod_sandbox` path, with the given DNS config. Drives the
    /// actual production create/start/persist flow so the pause Engine
    /// Spec carries the translated cluster DNS (not a test-only shape).
    fn valid_sandbox_config(
        name: &str,
        dns: Option<DnsConfig>,
        namespace_options: Option<NamespaceOption>,
    ) -> PodSandboxConfig {
        PodSandboxConfig {
            metadata: Some(PodSandboxMetadata {
                name: name.into(),
                uid: format!("uid-{name}"),
                namespace: "default".into(),
                attempt: 0,
            }),
            hostname: name.into(),
            log_directory: format!("/var/log/pods/{name}"),
            dns_config: dns,
            port_mappings: Vec::new(),
            labels: HashMap::from([("app".into(), "web".into())]),
            annotations: HashMap::from([("a".into(), "b".into())]),
            linux: Some(LinuxPodSandboxConfig {
                cgroup_parent: String::new(),
                security_context: Some(LinuxSandboxSecurityContext {
                    namespace_options,
                    ..LinuxSandboxSecurityContext::default()
                }),
                sysctls: HashMap::new(),
                overhead: None,
                resources: None,
            }),
            windows: None,
        }
    }

    /// The workload Engine Spec must NOT carry its own DNS nameservers —
    /// it inherits the pause's /etc/resolv.conf through the NETNS join
    /// (kiri-init binds the donor container's resolv.conf; see
    /// `write_etc_files`). A redundant per-workload DNS config would
    /// silently diverge from the pause and break cluster DNS for
    /// network-joined workloads.
    #[tokio::test]
    async fn create_network_joined_workload_carries_no_dns_of_its_own() {
        let root = fixture_root("workload-no-dns");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(workload_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine
            .store
            .put_image(workload_image("registry.k8s.io/test:1"))
            .unwrap();
        let svc = test_impl(&root, engine.clone());

        // Drive the actual production sandbox flow: pause created,
        // spec → --dns/--dns-search/--dns-option/domainname semantics
        // translated and persisted.
        engine.arm_fake_start_success_for_test();
        let config = valid_sandbox_config(
            "workload-no-dns",
            Some(DnsConfig {
                servers: vec!["10.96.0.10".into()],
                searches: vec!["default.svc.cluster.local".into()],
                options: vec!["ndots:2".into()],
            }),
            None,
        );
        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let sandbox_id = resp.get_ref().pod_sandbox_id.clone();

        let rec = record_of(&svc, &sandbox_id);
        let pause_id = rec.pause_container_id.clone().unwrap();

        // The pause spec carries the cluster DNS verbatim (the render
        // chain — spec → net_opts → kiri-init's resolv.conf — is
        // covered by engine.rs net_opts_tests and kiri-init's
        // resolv_conf_follows_the_dns_settings).
        let pause_spec = engine.with(&pause_id, |c| c.spec.clone()).unwrap();
        assert_eq!(pause_spec.dns, vec!["10.96.0.10".to_string()]);
        assert_eq!(
            pause_spec.dns_search,
            vec!["default.svc.cluster.local".to_string()]
        );
        assert_eq!(pause_spec.dns_options, vec!["ndots:2".to_string()]);

        // The workload create path in production.
        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: sandbox_id.clone(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let container_id = resp.get_ref().container_id.clone();
        assert!(!container_id.is_empty());

        let record_after = record_of(&svc, &sandbox_id);
        let workload = record_after.workload_containers.first().cloned().unwrap();
        let engine_id = workload.engine_container_id.as_ref().unwrap();

        let spec = engine.with(engine_id, |c| c.spec.clone()).unwrap();
        assert!(
            spec.dns.is_empty(),
            "workload must not duplicate the pause nameservers"
        );
        assert!(
            spec.dns_search.is_empty(),
            "workload must not duplicate the pause search domains"
        );
        assert!(
            spec.dns_options.is_empty(),
            "workload must not duplicate the pause options"
        );
        assert_eq!(spec.domainname, "");
        // The join is real: the workload points at the pause's Engine ID.
        // No per-container namespace_options were set — the workload
        // honestly inherits the sandbox record's CRI-default POD modes.
        assert_eq!(spec.network_mode, format!("container:{pause_id}"));
        assert_eq!(spec.pid_mode, format!("container:{pause_id}"));
        assert_eq!(
            spec.host_opts.get("IpcMode").and_then(|v| v.as_str()),
            Some(format!("container:{pause_id}").as_str()),
            "network-joined workload joins the pause IPC"
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// The same invariant for a host-networked workload: no cluster DNS
    /// is fabricated on it (it renders the host upstream resolver through
    /// the host netns — the kubelet's hostNetwork behavior).
    #[tokio::test]
    async fn create_host_network_workload_carries_no_cluster_dns_of_its_own() {
        let root = fixture_root("workload-hostnet");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(workload_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine
            .store
            .put_image(workload_image("registry.k8s.io/test:1"))
            .unwrap();
        let svc = test_impl(&root, engine.clone());

        // hostNetwork: NODE network mode — the pause is created with
        // network_mode="host" and the workload must NOT carry cluster DNS.
        engine.arm_fake_start_success_for_test();
        let config = valid_sandbox_config(
            "workload-hostnet",
            Some(DnsConfig {
                servers: vec!["10.96.0.10".into()],
                searches: vec!["default.svc.cluster.local".into()],
                options: vec!["ndots:2".into()],
            }),
            Some(NamespaceOption {
                network: 2, // NODE
                pid: 0,     // POD (shareProcessNamespace semantics)
                ipc: 0,     // POD
                target_id: String::new(),
                userns_options: None,
            }),
        );
        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let sandbox_id = resp.get_ref().pod_sandbox_id.clone();
        let rec = record_of(&svc, &sandbox_id);
        let pause_id = rec.pause_container_id.clone().unwrap();
        let pause_spec = engine.with(&pause_id, |c| c.spec.clone()).unwrap();
        assert_eq!(
            pause_spec.network_mode, "host",
            "hostNetwork pause uses the host netns"
        );

        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: sandbox_id.clone(),
                config: Some(valid_config("registry.k8s.io/test:1")),
                sandbox_config: None,
            })
            .await
            .unwrap();
        assert!(!resp.get_ref().container_id.is_empty());

        let record_after = record_of(&svc, &sandbox_id);
        let workload = record_after.workload_containers.first().cloned().unwrap();
        let engine_id = workload.engine_container_id.as_ref().unwrap();

        let spec = engine.with(engine_id, |c| c.spec.clone()).unwrap();
        assert!(
            spec.dns.is_empty(),
            "hostNetwork workload carries no cluster resolver"
        );
        assert!(spec.dns_search.is_empty());
        assert!(spec.dns_options.is_empty());
        assert_eq!(
            spec.network_mode, "host",
            "hostNetwork workload joins the host netns"
        );
        // PID is POD here (shareProcessNamespace) → the workload joins the
        // pause's PID namespace — netns/host is unaffected.
        assert_eq!(spec.pid_mode, format!("container:{pause_id}"));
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
            stdin_once: false,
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
                stdin_once: false,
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
            stdin_once: false,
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
            stdin_once: false,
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

    // ---- container lifecycle events (M2.7e) --------------------------

    #[tokio::test]
    async fn lifecycle_transitions_publish_events_in_order() {
        let root = fixture_root("lifecycle-events");
        let (svc, engine) = ready_fixture(&root, "events-sandbox");
        let mut rx = svc.container_events().subscribe();

        let id = create_workload(&svc, "events-sandbox", "app", &[("app", "web")]).await;
        start_workload(&svc, &engine, &id).await;
        let engine_id = workload_of(&svc, "events-sandbox", &id)
            .engine_container_id
            .unwrap();
        engine.exit_for_test(&engine_id, 0);
        svc.stop_container(StopContainerRequest {
            container_id: id.clone(),
            timeout: 0,
        })
        .await
        .unwrap();
        svc.remove_container(RemoveContainerRequest {
            container_id: id.clone(),
        })
        .await
        .unwrap();
        // Idempotent repeat remove emits nothing new.
        svc.remove_container(RemoveContainerRequest {
            container_id: id.clone(),
        })
        .await
        .unwrap();

        let mut seen = Vec::new();
        for _ in 0..4 {
            let event = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .expect("event stream closed early");
            assert_eq!(
                event.container_id, id,
                "events carry CRI ids, never Engine ids"
            );
            seen.push(event.container_event_type);
        }
        assert_eq!(
            seen,
            vec![
                ContainerEventType::ContainerCreatedEvent as i32,
                ContainerEventType::ContainerStartedEvent as i32,
                ContainerEventType::ContainerStoppedEvent as i32,
                ContainerEventType::ContainerDeletedEvent as i32,
            ]
        );
        assert!(rx.try_recv().is_err(), "no duplicate/idempotent events");
        let _ = fs::remove_dir_all(&root);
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
    async fn stop_removed_is_ok() {
        // M2.23 critest Idempotence: already-removed (hence stopped)
        // is success, mirroring the sandbox tombstone path.
        let root = fixture_root("stop-removed");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        persist_one(
            &svc,
            "stop-removed-sandbox",
            workload_record("stop-removed-workload", None, WorkloadState::Removed),
        );

        svc.stop_container(StopContainerRequest {
            container_id: "stop-removed-workload".into(),
            timeout: 0,
        })
        .await
        .unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    /// M2.23 critest Idempotence: stop/remove of a never-existing
    /// container id must not error.
    #[tokio::test]
    async fn stop_remove_missing_container_is_ok() {
        let root = fixture_root("stop-remove-missing");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        svc.stop_container(StopContainerRequest {
            container_id: "never-existed".into(),
            timeout: 0,
        })
        .await
        .unwrap();
        svc.remove_container(RemoveContainerRequest {
            container_id: "never-existed".into(),
        })
        .await
        .unwrap();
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

        // Log path is the joined kubelet location (M2.5c), labels and
        // annotations round-trip as configured.
        assert_eq!(
            status.log_path,
            "/var/log/pods/default_web-abc123_uid-1234/app/0.log"
        );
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

    /// M2.23: a container that exits naturally (no Stop RPC) must
    /// report its real exit code / finished time, converge its
    /// durable record, and carry the OOMKilled reason when the
    /// Engine saw an OOM kill.
    #[tokio::test]
    async fn status_converges_natural_exit_and_oom_reason() {
        let root = fixture_root("status-natural-exit");
        let (svc, engine) = ready_fixture(&root, "status-natural-sandbox");
        let id = create_workload(&svc, "status-natural-sandbox", "app", &[]).await;
        start_workload(&svc, &engine, &id).await;
        let engine_id = workload_of(&svc, "status-natural-sandbox", &id)
            .engine_container_id
            .unwrap();
        engine.exit_for_test(&engine_id, 3);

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
        assert_eq!(status.exit_code, 3);
        assert!(status.finished_at > 0);
        assert_eq!(status.reason, "");
        // The durable record converged (no Stop RPC was involved).
        let record = workload_of(&svc, "status-natural-sandbox", &id);
        assert_eq!(record.state, WorkloadState::Exited);
        assert_eq!(record.exit_code, 3);
        assert!(record.finished_ns.is_some());

        // OOM variant: reason OOMKilled, exit 137.
        let id2 = create_workload(&svc, "status-natural-sandbox", "app2", &[]).await;
        start_workload(&svc, &engine, &id2).await;
        let engine_id2 = workload_of(&svc, "status-natural-sandbox", &id2)
            .engine_container_id
            .unwrap();
        engine.exit_for_test_oom(&engine_id2, 137);
        let status2 = svc
            .container_status(ContainerStatusRequest {
                container_id: id2.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .into_inner()
            .status
            .unwrap();
        assert_eq!(status2.state, ContainerState::ContainerExited as i32);
        assert_eq!(status2.exit_code, 137);
        assert_eq!(status2.reason, "OOMKilled");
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

    // ---- ReopenContainerLog + CRI log path (M2.5c) ----------------------

    #[tokio::test]
    async fn create_sets_cri_log_path_on_the_engine_spec() {
        let root = fixture_root("cri-log-spec");
        let (svc, engine) = ready_fixture(&root, "cri-log-spec-sandbox");
        let id = create_workload(&svc, "cri-log-spec-sandbox", "app", &[]).await;
        let engine_id = workload_of(&svc, "cri-log-spec-sandbox", &id)
            .engine_container_id
            .unwrap();
        let cri_log_path = engine
            .with(&engine_id, |c| c.spec.cri_log_path.clone())
            .unwrap();
        assert_eq!(
            cri_log_path, "/var/log/pods/default_web-abc123_uid-1234/app/0.log",
            "sandbox log directory joined with the relative log path"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn create_rejects_log_path_traversal() {
        let root = fixture_root("cri-log-traversal");
        let (svc, _engine) = ready_fixture(&root, "cri-log-traversal-sandbox");
        for bad in ["../escape/0.log", "app/../../escape.log"] {
            let mut config = valid_config("registry.k8s.io/test:1");
            config.log_path = bad.into();
            let err = svc
                .create_container(CreateContainerRequest {
                    pod_sandbox_id: "cri-log-traversal-sandbox".into(),
                    config: Some(config),
                    sandbox_config: None,
                })
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "{bad}: {err}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// M2.23: most critest containers carry no log_path; empty is
    /// accepted and means no CRI log sink (empty Engine cri_log_path).
    #[tokio::test]
    async fn create_accepts_empty_log_path() {
        let root = fixture_root("cri-log-empty");
        let (svc, engine) = ready_fixture(&root, "cri-log-empty-sandbox");
        let mut config = valid_config("registry.k8s.io/test:1");
        config.log_path = String::new();
        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "cri-log-empty-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let id = resp.get_ref().container_id.clone();
        let record = workload_of(&svc, "cri-log-empty-sandbox", &id);
        assert_eq!(record.log_path, "");
        let cri_log_path = engine
            .with(
                &record.engine_container_id.clone().unwrap(),
                |c| c.spec.cri_log_path.clone(),
            )
            .unwrap();
        assert_eq!(cri_log_path, "", "no sink is fabricated for an empty log_path");
        let _ = fs::remove_dir_all(&root);
    }

    /// M2.23: stdin_once is accepted and recorded durably.
    #[tokio::test]
    async fn create_accepts_stdin_once_and_records_it() {
        let root = fixture_root("cri-stdin-once");
        let (svc, _engine) = ready_fixture(&root, "cri-stdin-once-sandbox");
        let mut config = valid_config("registry.k8s.io/test:1");
        config.stdin = true;
        config.stdin_once = true;
        let resp = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: "cri-stdin-once-sandbox".into(),
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let record = workload_of(
            &svc,
            "cri-stdin-once-sandbox",
            &resp.get_ref().container_id,
        );
        assert!(record.stdin_once);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn reopen_container_log_succeeds_and_validates() {
        let root = fixture_root("cri-reopen-log");
        let (svc, engine) = ready_fixture(&root, "cri-reopen-sandbox");
        let id = create_workload(&svc, "cri-reopen-sandbox", "app", &[]).await;
        start_workload(&svc, &engine, &id).await;

        svc.reopen_container_log(ReopenContainerLogRequest {
            container_id: id.clone(),
        })
        .await
        .unwrap();

        let err = svc
            .reopen_container_log(ReopenContainerLogRequest {
                container_id: " ".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let err = svc
            .reopen_container_log(ReopenContainerLogRequest {
                container_id: "no-such-container".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        // A removed container's log cannot be reopened.
        svc.remove_container(RemoveContainerRequest {
            container_id: id.clone(),
        })
        .await
        .unwrap();
        let err = svc
            .reopen_container_log(ReopenContainerLogRequest { container_id: id })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        let _ = fs::remove_dir_all(&root);
    }

    // ---- ExecSync validation (M2.6e) ------------------------------------
    // The success path needs a guest VM (exec_start), exercised in-VM
    // via an exec-probe pod; here the validation/error shapes.

    #[tokio::test]
    async fn exec_sync_validates_and_reports_missing_or_unready() {
        let root = fixture_root("exec-sync-validate");
        let (svc, _engine) = ready_fixture(&root, "exec-validate-sandbox");
        let id = create_workload(&svc, "exec-validate-sandbox", "app", &[]).await;

        let err = svc
            .exec_sync(ExecSyncRequest {
                container_id: " ".into(),
                cmd: vec!["true".into()],
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let err = svc
            .exec_sync(ExecSyncRequest {
                container_id: id.clone(),
                cmd: Vec::new(),
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let err = svc
            .exec_sync(ExecSyncRequest {
                container_id: id.clone(),
                cmd: vec!["true".into()],
                timeout: -1,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let err = svc
            .exec_sync(ExecSyncRequest {
                container_id: "no-such-container".into(),
                cmd: vec!["true".into()],
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        // Created but never started: exec_create refuses honestly.
        let err = svc
            .exec_sync(ExecSyncRequest {
                container_id: id.clone(),
                cmd: vec!["true".into()],
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err}");

        svc.remove_container(RemoveContainerRequest {
            container_id: id.clone(),
        })
        .await
        .unwrap();
        let err = svc
            .exec_sync(ExecSyncRequest {
                container_id: id,
                cmd: vec!["true".into()],
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        let _ = fs::remove_dir_all(&root);
    }

    /// M2.14: ExecSync goes through the gated Engine exec paths, so
    /// a held checkpoint gate refuses it (FailedPrecondition carrying
    /// the gate's Conflict) instead of running a probe process
    /// underneath a capture.
    #[tokio::test]
    async fn exec_sync_is_refused_under_checkpoint_gate() {
        let root = fixture_root("exec-sync-gate");
        let (svc, engine) = ready_fixture(&root, "exec-sync-gate-sandbox");
        let id = create_workload(&svc, "exec-sync-gate-sandbox", "app", &[]).await;
        let engine_id = workload_of(&svc, "exec-sync-gate-sandbox", &id)
            .engine_container_id
            .unwrap();
        engine.set_status(&engine_id, crate::daemon::engine::Status::Running);
        let (guard, _) = engine.acquire_checkpoint_gate(&engine_id).unwrap();
        let err = svc
            .exec_sync(ExecSyncRequest {
                container_id: id.clone(),
                cmd: vec!["true".into()],
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err}");
        assert!(
            err.message().contains("checkpoint admission is closed"),
            "{err}"
        );
        drop(guard);
        // After the guard drops the refusal is gone (the exec now
        // fails only because no VM is running in this fixture).
        let err = svc
            .exec_sync(ExecSyncRequest {
                container_id: id.clone(),
                cmd: vec!["true".into()],
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert!(
            !err.message().contains("checkpoint admission is closed"),
            "{err}"
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn update_container_resources_merges_limits_and_rejects_unified_change() {
        let root = fixture_root("update-resources");
        let (svc, engine) = ready_fixture(&root, "update-resources-sandbox");
        let id = create_workload(&svc, "update-resources-sandbox", "app", &[]).await;
        let engine_id = workload_of(&svc, "update-resources-sandbox", &id)
            .engine_container_id
            .unwrap();

        svc.update_container_resources(UpdateContainerResourcesRequest {
            container_id: id.clone(),
            linux: Some(LinuxContainerResources {
                cpu_quota: 50_000,
                cpu_period: 100_000,
                cpu_shares: 512,
                memory_limit_in_bytes: 268_435_456,
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
        let limits = engine.with(&engine_id, |c| c.spec.limits.clone()).unwrap();
        assert_eq!(limits.cpu_quota, 50_000);
        assert_eq!(limits.cpu_period, 100_000);
        assert_eq!(limits.cpu_shares, 512);
        assert_eq!(limits.memory_max, 268_435_456);

        // Unified change vs what start applied (nothing) → Unimplemented.
        let err = svc
            .update_container_resources(UpdateContainerResourcesRequest {
                container_id: id.clone(),
                linux: Some(LinuxContainerResources {
                    unified: HashMap::from([("memory.oom.group".to_string(), "1".to_string())]),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented, "{err}");

        let err = svc
            .update_container_resources(UpdateContainerResourcesRequest {
                container_id: "no-such-container".into(),
                linux: None,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        let _ = fs::remove_dir_all(&root);
    }

    // ---- Legacy CRI log retrofit (M2.6a) -------------------------------
    //
    // A workload created before `Spec.cri_log_path` existed persists
    // with an empty path. Engine load therefore gave it no CRI sink,
    // while ContainerStatus still constructed a kubelet log path from
    // the durable records and ReopenContainerLog succeeded as a no-op.
    // Recovery must retrofit the sink from the durable sandbox +
    // workload records and persist it in the Engine spec; output from
    // before the retrofit stays in the binary engine log (never
    // presented as CRI format).

    /// Builds the pre-M2.5c shape: an Engine container created from an
    /// old-style spec (no `cri_log_path` field at all) plus the durable
    /// sandbox/workload records a pre-M2.5c daemon would have left.
    /// Returns the impl, the engine, the Engine container id and the
    /// opaque CRI container id.
    fn legacy_fixture(
        root: &Path,
        sandbox_id: &str,
        log_directory: String,
    ) -> (RuntimeServiceImpl, Arc<Engine>, String, String) {
        let engine = boot_without_vm(root);
        engine
            .store
            .put_image(workload_image("registry.k8s.io/test:1"))
            .unwrap();
        let pause_id = running_pause(&engine, sandbox_id, "none");
        let svc = test_impl(root, engine.clone());

        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "registry.k8s.io/test:1", "image_id": "sha256:config",
            "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false,
            "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        assert!(
            spec.cri_log_path.is_empty(),
            "an old-style persisted spec has no CRI log path"
        );
        let engine_id = engine
            .create(
                Some("legacy-app".into()),
                spec,
                &workload_image("registry.k8s.io/test:1"),
            )
            .unwrap();
        assert_eq!(
            engine.cri_log_sink_path(&engine_id).unwrap(),
            None,
            "a pre-M2.5c container starts with no CRI sink"
        );

        let container_id = "legacycri0000000000000001".to_string();
        let mut record = ready_record(sandbox_id, Some(pause_id), RecordState::Ready);
        record.log_directory = log_directory;
        record.workload_containers = vec![CR {
            container_id: container_id.clone(),
            engine_container_id: Some(engine_id.clone()),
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
            stdin_once: false,
            mounts: Vec::new(),
            state: WorkloadState::Created,
            created_ns: 1,
            started_ns: None,
            finished_ns: None,
            exit_code: 0,
        }];
        persist(&svc, record);
        (svc, engine, engine_id, container_id)
    }

    #[tokio::test]
    async fn legacy_container_without_cri_log_path_is_retrofitted_on_recovery() {
        let root = fixture_root("legacy-cri-log");
        let log_directory = root
            .join("pods")
            .join("default_legacy_uid")
            .display()
            .to_string();
        let joined = format!("{log_directory}/app/0.log");
        let (svc, engine, engine_id, container_id) =
            legacy_fixture(&root, "legacy-sandbox", log_directory);

        // Before recovery: no sink, so no kubelet log path is
        // advertised and reopening is not a fabricated success.
        let status = svc
            .container_status(ContainerStatusRequest {
                container_id: container_id.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .into_inner()
            .status
            .unwrap();
        assert_eq!(
            status.log_path, "",
            "no CRI sink -> no kubelet log path advertised"
        );
        let err = svc
            .reopen_container_log(ReopenContainerLogRequest {
                container_id: container_id.clone(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err}");

        // Recovery (the production boot pass in `serve_until_shutdown`).
        let diagnostics = {
            let mut store = svc
                .pod_store()
                .lock()
                .map_err(|e| panic!("store probe failed: {e}"))
                .unwrap();
            store.recover(&engine)
        };
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("retrofitted CRI log sink")),
            "recovery reports the retrofit: {diagnostics:?}"
        );

        // The path is persisted in the Engine spec (so the next restart
        // loads it directly), the sink is active, and its file exists.
        assert_eq!(
            engine
                .with(&engine_id, |c| c.spec.cri_log_path.clone())
                .unwrap(),
            joined
        );
        assert_eq!(
            engine.cri_log_sink_path(&engine_id).unwrap(),
            Some(joined.clone())
        );
        assert!(Path::new(&joined).exists(), "retrofit creates the CRI file");
        let persisted = fs::read_to_string(root.join("containers.json")).unwrap();
        assert!(
            persisted.contains(&joined),
            "retrofit persisted to containers.json: {persisted}"
        );

        // Status now advertises the real sink path and reopen succeeds.
        let status = svc
            .container_status(ContainerStatusRequest {
                container_id: container_id.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .into_inner()
            .status
            .unwrap();
        assert_eq!(status.log_path, joined);
        svc.reopen_container_log(ReopenContainerLogRequest { container_id })
            .await
            .unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn legacy_container_without_log_directory_reports_no_log_path() {
        let root = fixture_root("legacy-cri-log-nodir");
        // No durable log directory: no path can be reconstructed, so
        // recovery installs no sink and status/reopen stay honest.
        let (svc, engine, engine_id, container_id) =
            legacy_fixture(&root, "legacy-nodir-sandbox", String::new());

        let diagnostics = {
            let mut store = svc
                .pod_store()
                .lock()
                .map_err(|e| panic!("store probe failed: {e}"))
                .unwrap();
            store.recover(&engine)
        };
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("no CRI sink installed")),
            "recovery reports the missing sink: {diagnostics:?}"
        );
        assert_eq!(
            engine
                .with(&engine_id, |c| c.spec.cri_log_path.clone())
                .unwrap(),
            "",
            "nothing is persisted when no path can be reconstructed"
        );
        assert_eq!(engine.cri_log_sink_path(&engine_id).unwrap(), None);

        let status = svc
            .container_status(ContainerStatusRequest {
                container_id: container_id.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .into_inner()
            .status
            .unwrap();
        assert_eq!(status.log_path, "", "no sink -> no advertised log path");
        let err = svc
            .reopen_container_log(ReopenContainerLogRequest { container_id })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err}");
        let _ = fs::remove_dir_all(&root);
    }
}
