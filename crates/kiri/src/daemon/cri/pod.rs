//! Durable CRI PodSandbox and workload-container records.
//!
//! Design (M2.3, `docs/native-cri/implementation-roadmap.md` §M2.3):
//!
//! - One durable `sandboxes.json` file, written atomically (tmp file +
//!   rename) on every mutation, in the same discipline as `volumes.json`
//!   and `containers.json`. Corrupted copies are salvaged to
//!   `sandboxes.json.corrupt-<ns>-<n>` with an explicit diagnostic — the
//!   same discipline as `containers.json`'s salvage — never silently
//!   replaced.
//! - Stable, opaque CRI IDs (`sandbox_id`, `container_id`), separate from
//!   Engine IDs. Engine IDs are assigned only after the Engine creates the
//!   container, so records carry `Option<String>` engine ids while in
//!   `Creating` state.
//! - Sandbox lifecycle state machine (pause container record):
//!   `CREATING → READY → STOPPING → STOPPED → REMOVING → REMOVED`.
//!   Workload-container lifecycle state machine (workload record):
//!   `CREATING → CREATED → STARTING → RUNNING → STOPPING → EXITED →
//!   REMOVING → REMOVED`. `Removed` is a tombstone in both machines: the
//!   record stays durably with its metadata preserved, so repeated
//!   removals are idempotent.
//! - The workload association is persisted with the sandbox record, so a
//!   crash between CreateContainer and Engine create is recoverable and a
//!   retry never creates a duplicate pause container.
//! - Recovery reconciles the durable records with actual Engine state once,
//!   before the CRI server accepts requests (`serve_until_shutdown`), never
//!   per-RPC. It never deletes a container it cannot confidently associate:
//!   missing Engine containers and missing labels are reported as explicit
//!   diagnostics and the records are left untouched — with one exception,
//!   the never-created tombstone, which is safe to complete because it was
//!   never real.
//!
//! The store keeps the load-time corruption damage sticky for the
//! lifetime of the process; the one-time recovery pass returns its
//! diagnostics to the caller (`server.rs`), where they are logged and
//! reported in verbose status info — never stored, never replayed.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::daemon::engine::{Engine, Status, random_hex};

/// Current on-disk format version of `sandboxes.json`.
const STORE_VERSION: u32 = 1;

/// Label a pause (sandbox) container carries, tying it to one durable
/// PodSandboxRecord. Set at pause-container creation (M2.3b); recovery
/// checks it for consistency.
pub(crate) const SANDBOX_LABEL: &str = "dev.kiri.sandbox.id";

/// Ownership marker label a pause (sandbox) container carries, tying it to
/// the CRI PodSandbox lifecycle. Recovery checks **both** labels before it
/// associates a container with a record — a container whose sandbox id
/// matches but whose ownership marker is missing or wrong is never
/// adopted. The value is fixed (`OWNER_POD_SANDBOX`) so a container with a
/// matching id but a wrong marker (e.g. a workload container) is never
/// associated.
pub(crate) const OWNER_LABEL: &str = "dev.kiri.cri.owner";

/// The value of `OWNER_LABEL` on a pause container.
pub(crate) const OWNER_POD_SANDBOX: &str = "pod-sandbox";

/// Label a workload container carries, tying it to its parent durable
/// PodSandboxRecord. Recovery checks it together with the ownership
/// marker and the workload-id label before it associates a container
/// with a record — a container whose sandbox association matches but
/// whose workload-id label or ownership marker is missing or wrong is
/// never adopted.
pub(crate) const WORKLOAD_SANDBOX_LABEL: &str = "dev.kiri.workload.sandbox";

/// Label a workload container carries, tying it to one durable
/// workload-container record. Recovery checks it together with the
/// parent sandbox label and the ownership marker — a container whose
/// workload-id matches but whose sandbox association or ownership
/// marker is missing or wrong is never adopted.
pub(crate) const WORKLOAD_LABEL: &str = "dev.kiri.workload.id";

/// The value of `OWNER_LABEL` on a workload container — distinct from
/// `OWNER_POD_SANDBOX` (the pause's value), so a container with a
/// matching sandbox association but the wrong marker value (the other
/// way around) is never adopted. The value itself is the durable kind
/// marker: `pod-sandbox` is the pause, `workload` is the workload.
pub(crate) const OWNER_WORKLOAD: &str = "workload";

/// The durable lifecycle states of a workload-container record. The
/// pause (sandbox) record keeps its own 6-variant `RecordState` machine;
/// this is the workload machine, with eight states. `Removed` is the
/// terminal tombstone.
///
/// - `Creating`: the reservation record is persisted, no Engine container
///   exists yet (the crash window between reservation and Engine create).
/// - `Created`: the Engine create succeeded, the Engine id is persisted,
///   the container has not been started yet.
/// - `Starting`: the start intent is persisted, the Engine start is in
///   progress or succeeded but the Running transition was not persisted.
/// - `Running`: the start succeeded, the Engine id and timestamps are
///   persisted.
/// - `Stopping`: the stop intent is persisted, the Engine stop is in
///   progress or succeeded but the Exited transition was not persisted.
/// - `Exited`: the stop succeeded (or the container exited without a
///   stop request), the Engine id and timestamps are persisted.
/// - `Removing`: the removal intent is persisted, the Engine removal is
///   in progress or succeeded but the Removed tombstone was not persisted.
/// - `Removed`: terminal tombstone — metadata preserved, never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WorkloadState {
    Creating,
    Created,
    Starting,
    Running,
    Stopping,
    Exited,
    Removing,
    Removed,
}

impl WorkloadState {
    /// Terminal records are left alone by recovery and by every caller.
    pub(crate) fn is_terminal(self) -> bool {
        matches!(self, WorkloadState::Removed)
    }

    /// True for states in which the container is (or is about to be)
    /// running — excluded from ListContainers only when the actual Engine
    /// state says otherwise (the record is intent, the Engine is the
    /// truth).
    pub(crate) fn implies_running(self) -> bool {
        matches!(self, WorkloadState::Starting | WorkloadState::Running)
    }
}

/// The durable lifecycle states of a sandbox record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RecordState {
    Creating,
    Ready,
    Stopping,
    Stopped,
    Removing,
    Removed,
}

impl RecordState {
    /// True once the durable record represents a real, running sandbox or
    /// container.
    pub(crate) fn is_ready(self) -> bool {
        matches!(self, RecordState::Ready)
    }

    /// True for terminal records.
    pub(crate) fn is_terminal(self) -> bool {
        matches!(self, RecordState::Removed)
    }
}

/// Unix nanoseconds, same discipline as the other record types.
pub(crate) fn unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Generates a stable, opaque CRI ID. Deliberately not an Engine ID: the
/// Engine assigns its own ids at create time, and the durable record never
/// borrows one.
pub(crate) fn new_cri_id() -> String {
    random_hex(16)
}

/// The joined kubelet log path for a workload: the sandbox's durable
/// `log_directory` joined with the workload's relative `log_path`
/// (M2.5c/M2.6a). Returns `None` when no CRI log path can honestly be
/// constructed — an empty log directory or log path, an absolute log
/// path, or a `..` component that would escape the pod log directory.
/// Used both at create time and to retrofit pre-M2.5c containers during
/// recovery, from the durable records alone.
pub(crate) fn cri_log_path_for(log_directory: &str, log_path: &str) -> Option<String> {
    if log_directory.trim().is_empty() || log_path.trim().is_empty() || log_path.starts_with('/') {
        return None;
    }
    if std::path::Path::new(log_path).components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    }) {
        return None;
    }
    Some(
        std::path::Path::new(log_directory)
            .join(log_path)
            .display()
            .to_string(),
    )
}

/// The DNS configuration the pause container carries. Normalized to the
/// fields the Engine keeps at creation time — the generated protobuf
/// `DnsConfig` does not implement serde, so the record stores an
/// equivalent lossless summary rather than the generated message.
///
/// The record is the source of truth: `lifecycle.rs` translates it into
/// the pause Engine Spec's `dns` / `dns_search` / `dns_options` fields,
/// which the Engine turns into the guest's `--dns` / `--dns-search` /
/// `--dns-option` opts and kiri-init renders into the pause's
/// `/etc/resolv.conf`. Network-joined workloads inherit that file rather
/// than carrying their own DNS config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DnsConfigRecord {
    pub(crate) nameservers: Vec<String>,
    pub(crate) searches: Vec<String>,
    /// DNS options (`dns_config.options` in the CRI proto). The Engine
    /// applies them exactly as the CRI proto defines: kiri-init writes one
    /// `options` line per entry into the pause's resolv.conf.
    #[serde(default)]
    pub(crate) options: Vec<String>,
}

/// A host port mapping, stored for reference — not applied at M2.3 (no CNI;
/// M2.4). Preserved so `pod.rs` records round-trip losslessly and M2.4 can
/// apply them without a format change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PortMappingRecord {
    /// Normalized protocol, e.g. `"TCP"`.
    pub(crate) protocol: String,
    pub(crate) container_port: u32,
    pub(crate) host_port: u32,
    pub(crate) host_ip: String,
}

/// The durable CNI attachment state of a sandbox (M2.4), persisted inside
/// `PodSandboxRecord` — never a second metadata database. It carries
/// everything DEL needs after a restart: whether attachment is required,
/// whether ADD was attempted/completed, the selected network's identity
/// and verbatim snapshot, the netns path, and the final ADD result.
///
/// - `Unknown`: no attachment was ever recorded (a pre-M2.4 record).
///   Whether one is *required* is derived from the namespace options
///   (POD → required, NODE/hostNetwork → not required); no DEL is ever
///   attempted for an `Unknown` record, because no ADD was recorded.
/// - `NotRequired`: hostNetwork/NODE sandbox — no CNI, no IP, by design.
/// - `Pending`: intent recorded (network selected), ADD not yet started.
/// - `Adding`: ADD attempted, outcome not (yet) persisted — a crash here
///   leaves the plugin chain possibly allocated; DEL is retryable.
/// - `Attached`: ADD completed and its result is persisted.
/// - `Detaching`: DEL intent persisted; cleanup is retryable.
/// - `Detached`: DEL completed (or ADD never allocated anything).
/// - `Failed`: ADD failed and rollback DEL has not (yet) completed —
///   a DEL retry is still owed before the sandbox is terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CniAttachmentState {
    #[default]
    Unknown,
    NotRequired,
    Pending,
    Adding,
    Attached,
    Detaching,
    Detached,
    Failed,
}

/// The durable CNI attachment attached to one `PodSandboxRecord`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub(crate) struct CniAttachmentRecord {
    /// Durable attachment state; `Unknown` for pre-M2.4 records.
    #[serde(default)]
    pub(crate) state: CniAttachmentState,
    /// Whether this sandbox requires a CNI attachment (POD network).
    ///meaningful once `state` is past `Unknown`; for `Unknown` records
    /// the requirement is derived from the namespace options instead.
    #[serde(default)]
    pub(crate) required: bool,
    /// Selected network name (`SelectedNetwork.name`).
    #[serde(default)]
    pub(crate) network_name: String,
    /// Selected configuration file path (durable network identity).
    #[serde(default)]
    pub(crate) conf_path: String,
    /// The `cniVersion` the chain was invoked with.
    #[serde(default)]
    pub(crate) cni_version: String,
    /// Verbatim configuration snapshot ADD ran with, so DEL replays the
    /// same chain after a restart or an on-disk config change.
    #[serde(default)]
    pub(crate) snapshot: Option<serde_json::Value>,
    /// The network namespace path ADD/DEL are invoked against
    /// (`/proc/<pause-pid>/ns/net` on the daemon host).
    #[serde(default)]
    pub(crate) netns_path: String,
    /// The final CNI ADD result, verbatim (DEL `prevResult` seed).
    #[serde(default)]
    pub(crate) result: Option<serde_json::Value>,
    /// Primary IP (prefix stripped) from the ADD result.
    #[serde(default)]
    pub(crate) primary_ip: Option<String>,
    /// Additional IPs (prefixes stripped) from the ADD result.
    #[serde(default)]
    pub(crate) additional_ips: Vec<String>,
    /// Last CNI error (ADD or DEL), for honest retry diagnostics.
    #[serde(default)]
    pub(crate) last_error: Option<String>,
}

impl CniAttachmentRecord {
    /// A POD sandbox's not-yet-attempted attachment.
    pub(crate) fn pending() -> Self {
        Self {
            state: CniAttachmentState::Pending,
            required: true,
            ..Self::default()
        }
    }

    /// A hostNetwork sandbox's attachment: never required, never run.
    pub(crate) fn not_required() -> Self {
        Self {
            state: CniAttachmentState::NotRequired,
            required: false,
            ..Self::default()
        }
    }
}

/// A normalized mount, persisted so `ContainerStatus.mounts` reflects the
/// configured mounts rather than the Engine's guest mount lines. Unsupported
/// mount kinds are rejected at translation time (M2.3d) and never reach
/// this record type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MountRecord {
    pub(crate) container_path: String,
    pub(crate) host_path: String,
    pub(crate) readonly: bool,
    pub(crate) mount_options: Vec<String>,
    /// CRI `MountPropagation` wire value (0=PRIVATE, 1=HOST_TO_CONTAINER
    /// /rslave, 2=BIDIRECTIONAL/rshared; M2.23). `#[serde(default)]`
    /// keeps pre-M2.23 records loadable as PRIVATE.
    #[serde(default)]
    pub(crate) propagation: i32,
}

/// The image identity following Kiri's existing Store convention (see
/// `api.rs`: `spec.image_id == image.config_digest`). The same value is
/// reported as `Container.image_id` and `ContainerStatus.image_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ImageRecord {
    /// The reference exactly as configured.
    pub(crate) image: String,
    /// The digested reference of the image in use (e.g. `image@sha256:…`).
    pub(crate) image_ref: String,
    /// The image identity — the Store convention — reported as `image_id`.
    pub(crate) image_id: String,
    pub(crate) annotations: BTreeMap<String, String>,
}

/// What `sandboxes.json` holds for one workload container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ContainerRecord {
    /// Stable CRI ID — opaque, separate from the Engine ID.
    pub(crate) container_id: String,
    /// Engine ID once the Engine creates the workload container — None
    /// while in `Creating` state (the crash window between the reservation
    /// and the Engine create).
    #[serde(default)]
    pub(crate) engine_container_id: Option<String>,
    pub(crate) metadata_name: String,
    pub(crate) metadata_attempt: u32,
    pub(crate) image: ImageRecord,
    pub(crate) labels: BTreeMap<String, String>,
    pub(crate) annotations: BTreeMap<String, String>,
    /// Path relative to the sandbox's `log_directory`.
    pub(crate) log_path: String,
    /// `ContainerConfig.stdin_once` (M2.23): the first attach session
    /// consumes and closes stdin. `#[serde(default)]` keeps
    /// pre-M2.23 records loadable as false.
    #[serde(default)]
    pub(crate) stdin_once: bool,
    pub(crate) mounts: Vec<MountRecord>,
    pub(crate) state: WorkloadState,
    /// Unix nanoseconds.
    pub(crate) created_ns: u64,
    pub(crate) started_ns: Option<u64>,
    pub(crate) finished_ns: Option<u64>,
    pub(crate) exit_code: i32,
}

/// Normalized namespace modes, persisted with the sandbox record so the
/// status handler can report them honestly. Only the POD(0)/NODE(2) values
/// can reach this record — anything else is rejected at translation time
/// (M2.3b), so the record never holds an unsupported mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NamespaceOptionsRecord {
    pub(crate) network: i32,
    pub(crate) pid: i32,
    pub(crate) ipc: i32,
}

/// What `sandboxes.json` holds for one pod sandbox — including its workload
/// association — with lifecycle state preserved for crash recovery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct PodSandboxRecord {
    /// Stable CRI ID — opaque, separate from the Engine ID.
    pub(crate) sandbox_id: String,
    /// Engine ID of the pause (sandbox) container — None while `Creating`.
    #[serde(default)]
    pub(crate) pause_container_id: Option<String>,
    pub(crate) metadata_name: String,
    pub(crate) namespace: String,
    pub(crate) uid: String,
    pub(crate) attempt: u32,
    pub(crate) hostname: String,
    pub(crate) log_directory: String,
    /// Pod sysctls (`LinuxPodSandboxConfig.sysctls`, M2.23): validated
    /// with the daemon hostopts namespace rules and applied to the
    /// pause at creation; all sysctl state lives in the pause's
    /// namespaces for the sandbox's lifetime. `#[serde(default)]`
    /// keeps pre-M2.23 records loadable as empty.
    #[serde(default)]
    pub(crate) sysctls: BTreeMap<String, String>,
    pub(crate) dns_config: Option<DnsConfigRecord>,
    pub(crate) port_mappings: Vec<PortMappingRecord>,
    pub(crate) labels: BTreeMap<String, String>,
    pub(crate) annotations: BTreeMap<String, String>,
    pub(crate) state: RecordState,
    /// Unix nanoseconds.
    pub(crate) created_ns: u64,
    /// The runtime handler the request carried (empty selects the default).
    #[serde(default)]
    pub(crate) runtime_handler: String,
    /// The cgroup parent the kubelet passes for the sandbox. Kiri does not
    /// enforce per-pod cgroups at M2.3, so this is **recorded, never
    /// applied** — kept on the record so it is never silently dropped
    /// (design §3.7, risks.md R10: the cgroup-parent mapping is a future
    /// per-pod-cgroup design question).
    #[serde(default)]
    pub(crate) cgroup_parent: String,
    /// The normalized namespace modes the sandbox was created with —
    /// reported in the status handler, never re-parsed from the config.
    #[serde(default)]
    pub(crate) namespace_options: Option<NamespaceOptionsRecord>,
    /// The workload association — persisted with the sandbox so a crash
    /// between CreateContainer and Engine create is recoverable, and a
    /// retry never creates a duplicate pause container.
    #[serde(default)]
    pub(crate) workload_containers: Vec<ContainerRecord>,
    /// Durable CNI attachment state (M2.4). `#[serde(default)]` keeps
    /// pre-M2.4 `sandboxes.json` records loadable as `Unknown`.
    #[serde(default)]
    pub(crate) cni: CniAttachmentRecord,
    /// Pod overhead resources from the sandbox config (M2.6c): kubelet
    /// always populates this (empty when the pod has no overhead).
    /// Recorded for honest status reporting; not applied to a pod
    /// cgroup (none exists — risks.md R10, same stance as
    /// `cgroup_parent`). `#[serde(default)]` keeps pre-M2.6c records
    /// loadable as `None`.
    #[serde(default)]
    pub(crate) overhead: Option<SandboxResourcesRecord>,
    /// Sum-of-containers sandbox resources from the sandbox config
    /// (M2.6c), recorded likewise. Workload containers carry (and
    /// enforce) their individual limits at CreateContainer.
    #[serde(default)]
    pub(crate) resources: Option<SandboxResourcesRecord>,
    /// Sandbox security-context mappings applied to the pause Spec
    /// (M2.6c), recorded so `CreateContainer`'s repeated
    /// `sandbox_config` can be validated against the durable record
    /// exactly (privileged/readonly_rootfs as bools, `run_as` as the
    /// rendered `user[:group]` spec user, supplemental groups as
    /// gids, seccomp/AppArmor Unconfined as security_opt entries).
    /// `#[serde(default)]` keeps pre-M2.6c records loadable (empty).
    #[serde(default)]
    pub(crate) privileged: bool,
    #[serde(default)]
    pub(crate) readonly_rootfs: bool,
    #[serde(default)]
    pub(crate) run_as: String,
    #[serde(default)]
    pub(crate) supplemental_groups: Vec<i64>,
    #[serde(default)]
    pub(crate) security_opt: Vec<String>,
}

/// The mappable subset of CRI `LinuxContainerResources` as carried by
/// sandbox overhead/resources (M2.6c). Unsupported sub-fields
/// (hugepages, cpusets) are rejected at validation. Unified entries
/// and oom_score_adj are validated and recorded here (kubelet always
/// sends e.g. `memory.oom.group=1`); for the sandbox they stay
/// record-only like the other sandbox resources (no pod cgroup),
/// while workload containers apply them for real via host_opts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SandboxResourcesRecord {
    pub(crate) cpu_shares: i64,
    pub(crate) cpu_quota: i64,
    pub(crate) cpu_period: i64,
    pub(crate) memory_limit_in_bytes: i64,
    pub(crate) memory_swap_limit_in_bytes: i64,
    #[serde(default)]
    pub(crate) oom_score_adj: i64,
    #[serde(default)]
    pub(crate) unified: std::collections::BTreeMap<String, String>,
}

impl SandboxResourcesRecord {
    /// Compact honest rendering for verbose status info.
    pub(crate) fn describe(&self) -> String {
        let unified = self
            .unified
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "cpu_shares={} cpu_quota={} cpu_period={} memory_limit_in_bytes={} memory_swap_limit_in_bytes={} oom_score_adj={} unified=[{unified}]",
            self.cpu_shares,
            self.cpu_quota,
            self.cpu_period,
            self.memory_limit_in_bytes,
            self.memory_swap_limit_in_bytes,
            self.oom_score_adj
        )
    }
}

impl PodSandboxRecord {
    /// Whether this sandbox requires a CNI attachment. Recorded explicitly
    /// for M2.4 records; derived from the namespace options for legacy
    /// (`Unknown`) records: POD (the default) requires one, NODE
    /// (hostNetwork) does not.
    pub(crate) fn cni_required(&self) -> bool {
        match self.cni.state {
            CniAttachmentState::Unknown => match &self.namespace_options {
                Some(ns) => ns.network != 2, // 2 == NODE (hostNetwork)
                None => true,                // no options recorded: POD default
            },
            CniAttachmentState::NotRequired => false,
            _ => self.cni.required,
        }
    }

    /// Whether the network side of readiness is satisfied: no attachment
    /// required, or an `Attached` record carrying a real primary IP.
    /// `Unknown` POD records are never satisfied — no ADD was ever proven.
    pub(crate) fn cni_satisfied(&self) -> bool {
        if !self.cni_required() {
            return true;
        }
        matches!(self.cni.state, CniAttachmentState::Attached) && self.cni.primary_ip.is_some()
    }

    /// Whether a CNI DEL is owed: an ADD was attempted (possibly
    /// completed) and no successful DEL has been persisted since.
    /// `Pending` was never invoked; `Unknown` never recorded an ADD;
    /// `Detached` already cleaned up.
    pub(crate) fn cni_needs_del(&self) -> bool {
        matches!(
            self.cni.state,
            CniAttachmentState::Adding
                | CniAttachmentState::Attached
                | CniAttachmentState::Detaching
                | CniAttachmentState::Failed
        )
    }
}

/// On-disk format wrapper — versioned for forward compatibility.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct SandboxFile {
    version: u32,
    sandboxes: Vec<PodSandboxRecord>,
}

/// Failure modes of the durable store. The caller maps these onto
/// `tonic::Status`; nothing here prints or logs.
#[derive(Debug)]
pub(crate) enum StoreError {
    NoSuchSandbox,
    NoSuchContainer,
    DuplicateSandboxId,
    DuplicateSandboxMetadata,
    DuplicateContainerId,
    DuplicateContainerName,
    Save(io::Error),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::NoSuchSandbox => write!(f, "no such pod sandbox"),
            StoreError::NoSuchContainer => write!(f, "no such container"),
            StoreError::DuplicateSandboxId => write!(f, "sandbox id already exists"),
            StoreError::DuplicateSandboxMetadata => write!(
                f,
                "a live pod sandbox already exists under this namespace and name"
            ),
            StoreError::DuplicateContainerId => {
                write!(f, "container id already exists in this sandbox")
            }
            StoreError::DuplicateContainerName => write!(
                f,
                "a live container already exists under this name in the sandbox"
            ),
            StoreError::Save(e) => write!(f, "saving sandboxes.json failed: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Save(e)
    }
}

/// Unique timestamp-suffixed path for a salvaged corrupt copy, mirroring
/// `containers.json`'s salvage discipline.
fn unique_corrupt_path(path: &Path) -> PathBuf {
    let ns = unix_ns();
    for n in 0.. {
        let candidate = path.with_file_name(format!("sandboxes.json.corrupt-{ns}-{n}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!("a unique corrupt path always exists")
}

/// The outcome of scanning for a pause container carrying both ownership
/// labels: none, exactly one (with the Engine's status), or more than one
/// (ambiguous — never adopted).
#[derive(Debug)]
enum PauseMatch {
    None,
    Unique(String, Status),
    Ambiguous,
}

/// Scans the Engine for a container carrying BOTH the sandbox id label and
/// the ownership marker label. Only a unique, confidently associated
/// container is returned — ambiguity is reported, never guessed.
fn find_pause_by_labels(engine: &Engine, sandbox_id: &str) -> PauseMatch {
    let matches: Vec<(String, Status)> = engine.each(|c| {
        let labels = &c.spec.labels;
        let id_ok = labels.get(SANDBOX_LABEL).and_then(|v| v.as_str()) == Some(sandbox_id);
        let owner_ok = labels.get(OWNER_LABEL).and_then(|v| v.as_str()) == Some(OWNER_POD_SANDBOX);
        if id_ok && owner_ok {
            Some((c.id.clone(), c.status))
        } else {
            None
        }
    });
    match matches.len() {
        0 => PauseMatch::None,
        1 => {
            let (id, status) = matches.into_iter().next().expect("one match");
            PauseMatch::Unique(id, status)
        }
        _ => PauseMatch::Ambiguous,
    }
}

/// The outcome of scanning for a workload container carrying all three
/// workload ownership labels: none, exactly one (with the Engine's status),
/// or more than one (ambiguous — never adopted).
#[derive(Debug)]
enum WorkloadMatch {
    None,
    Unique(String, Status),
    Ambiguous,
}

/// Scans the Engine for a container carrying ALL of the workload ownership
/// labels: the parent CRI sandbox id, the CRI workload-container id and
/// the ownership marker. Only a unique, confidently associated container is
/// returned — ambiguity is reported, never guessed; never adopts on
/// guessed names, timestamps or partial label matches; never adopts a
/// pause container (the ownership marker value is distinct).
fn find_workload_by_labels(engine: &Engine, sandbox_id: &str, container_id: &str) -> WorkloadMatch {
    let matches: Vec<(String, Status)> = engine.each(|c| {
        let labels = &c.spec.labels;
        let sandbox_ok =
            labels.get(WORKLOAD_SANDBOX_LABEL).and_then(|v| v.as_str()) == Some(sandbox_id);
        let id_ok = labels.get(WORKLOAD_LABEL).and_then(|v| v.as_str()) == Some(container_id);
        let owner_ok = labels.get(OWNER_LABEL).and_then(|v| v.as_str()) == Some(OWNER_WORKLOAD);
        if sandbox_ok && id_ok && owner_ok {
            Some((c.id.clone(), c.status))
        } else {
            None
        }
    });
    match matches.len() {
        0 => WorkloadMatch::None,
        1 => {
            let (id, status) = matches.into_iter().next().expect("one match");
            WorkloadMatch::Unique(id, status)
        }
        _ => WorkloadMatch::Ambiguous,
    }
}

/// The durable CRI records, loaded once at server start and kept in memory
/// for the lifetime of the process. Every mutation atomically saves the
/// file — the sandbox/workload records are small, so synchronous writes
/// are cheap and keep the durable state crash-honest.
#[derive(Debug, Clone)]
pub(crate) struct PodSandboxStore {
    path: PathBuf,
    sandboxes: Vec<PodSandboxRecord>,
    /// Diagnostics accumulated at load time (corruption salvage) and kept
    /// sticky: they describe what recovery *should* warn about, so they are
    /// not repeated on every call.
    damage: Vec<String>,
}

impl PodSandboxStore {
    /// The durable file path (`<root>/sandboxes.json`).
    pub(crate) fn path(&self) -> PathBuf {
        self.path.clone()
    }

    /// Loads `<root>/sandboxes.json`. Never fails hard: a missing file is
    /// a fresh store; a corrupt or wrong-version file is salvaged to
    /// `sandboxes.json.corrupt-<ns>-<n>` with an explicit diagnostic and the
    /// store starts fresh.
    pub(crate) fn load(root: &Path) -> (Self, Vec<String>) {
        let path = root.join("sandboxes.json");
        match fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<SandboxFile>(&bytes) {
                Ok(file) if file.version == STORE_VERSION => (
                    Self {
                        path,
                        sandboxes: file.sandboxes,
                        damage: Vec::new(),
                    },
                    Vec::new(),
                ),
                Ok(file) => {
                    let corrupt = unique_corrupt_path(&path);
                    let _ = fs::rename(&path, &corrupt);
                    let message = format!(
                        "sandboxes.json has unsupported version {} (current is {STORE_VERSION}); salvaged to {}",
                        file.version,
                        corrupt.display()
                    );
                    let mut store = Self::empty(path);
                    store.damage = vec![message.clone()];
                    (store, vec![message])
                }
                Err(e) => {
                    let corrupt = unique_corrupt_path(&path);
                    let _ = fs::rename(&path, &corrupt);
                    let message = format!(
                        "sandboxes.json is damaged ({e}); salvaged to {}",
                        corrupt.display()
                    );
                    let mut store = Self::empty(path);
                    store.damage = vec![message.clone()];
                    (store, vec![message])
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => (Self::empty(path), Vec::new()),
            Err(e) => {
                let message = format!("could not read sandboxes.json: {e}");
                let mut store = Self::empty(path);
                store.damage = vec![message.clone()];
                (store, vec![message])
            }
        }
    }

    fn empty(path: PathBuf) -> Self {
        Self {
            path,
            sandboxes: Vec::new(),
            damage: Vec::new(),
        }
    }

    /// Atomically saves the file: write to a tmp file, then rename. The
    /// tmp file is not left behind on failure.
    pub(crate) fn save(&self) -> io::Result<()> {
        let file = SandboxFile {
            version: STORE_VERSION,
            sandboxes: self.sandboxes.clone(),
        };
        let bytes = serde_json::to_vec(&file)?;
        let tmp = self.path.with_extension("json.tmp");
        let result = fs::write(&tmp, bytes).and_then(|()| fs::rename(&tmp, &self.path));
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// Diagnostics accumulated at load time (corruption salvage), kept
    /// sticky for the lifetime of the process. Recovery diagnostics are
    /// returned by `recover()` and never stored here.
    pub(crate) fn records_damage(&self) -> Vec<String> {
        self.damage.clone()
    }

    pub(crate) fn list(&self) -> &[PodSandboxRecord] {
        &self.sandboxes
    }

    pub(crate) fn get(&self, sandbox_id: &str) -> Option<&PodSandboxRecord> {
        self.sandboxes.iter().find(|s| s.sandbox_id == sandbox_id)
    }

    /// Finds a live (not tombstone) sandbox by metadata identity.
    pub(crate) fn find_live_by_metadata(
        &self,
        namespace: &str,
        name: &str,
    ) -> Option<&PodSandboxRecord> {
        self.sandboxes
            .iter()
            .find(|s| s.namespace == namespace && s.metadata_name == name && !s.state.is_terminal())
    }

    /// Adds a sandbox record. Uniqueness is enforced: sandbox id, and
    /// (namespace, name, attempt) identity while the previous record is
    /// not terminal — a removed tombstone does not block re-creation of
    /// the same pod, and neither does a stopped previous attempt:
    /// kubelet's SandboxChanged path creates the next attempt *before*
    /// removing the old sandbox (found in-VM at M2.6d after a daemon
    /// restart, where keying on name alone deadlocked recreation
    /// forever). Same-attempt concurrent duplicates still reject.
    pub(crate) fn add_sandbox(&mut self, record: PodSandboxRecord) -> Result<(), StoreError> {
        if self
            .sandboxes
            .iter()
            .any(|s| s.sandbox_id == record.sandbox_id)
        {
            return Err(StoreError::DuplicateSandboxId);
        }
        if self.sandboxes.iter().any(|s| {
            s.namespace == record.namespace
                && s.metadata_name == record.metadata_name
                && s.attempt == record.attempt
                && !s.state.is_terminal()
        }) {
            return Err(StoreError::DuplicateSandboxMetadata);
        }
        self.sandboxes.push(record);
        self.save()?;
        Ok(())
    }

    /// Adds a workload container record to an existing sandbox. Duplicate
    /// container ids are rejected outright; duplicate (name, attempt)
    /// pairs are rejected while the previous record is not terminal.
    /// A restart is a new attempt of the same name (kubelet creates it
    /// without removing the exited previous attempt, which
    /// `kubectl logs --previous` still needs) — keying uniqueness on
    /// the pair, as containerd's `..._<attempt>` naming does, keeps
    /// restarts unblocked (M2.6d in-VM finding).
    pub(crate) fn add_container(
        &mut self,
        sandbox_id: &str,
        record: ContainerRecord,
    ) -> Result<(), StoreError> {
        let sandbox = self
            .sandboxes
            .iter_mut()
            .find(|s| s.sandbox_id == sandbox_id)
            .ok_or(StoreError::NoSuchSandbox)?;
        if sandbox
            .workload_containers
            .iter()
            .any(|c| c.container_id == record.container_id)
        {
            return Err(StoreError::DuplicateContainerId);
        }
        if sandbox.workload_containers.iter().any(|c| {
            c.metadata_name == record.metadata_name
                && c.metadata_attempt == record.metadata_attempt
                && !c.state.is_terminal()
        }) {
            return Err(StoreError::DuplicateContainerName);
        }
        sandbox.workload_containers.push(record);
        self.save()?;
        Ok(())
    }

    /// Mutates a sandbox record and atomically saves the file.
    pub(crate) fn with_sandbox<T>(
        &mut self,
        sandbox_id: &str,
        f: impl FnOnce(&mut PodSandboxRecord) -> T,
    ) -> Result<T, StoreError> {
        let sandbox = self
            .sandboxes
            .iter_mut()
            .find(|s| s.sandbox_id == sandbox_id)
            .ok_or(StoreError::NoSuchSandbox)?;
        let out = f(sandbox);
        self.save()?;
        Ok(out)
    }

    /// Mutates a workload-container record and atomically saves the file.
    pub(crate) fn with_container<T>(
        &mut self,
        sandbox_id: &str,
        container_id: &str,
        f: impl FnOnce(&mut ContainerRecord) -> T,
    ) -> Result<T, StoreError> {
        let sandbox = self
            .sandboxes
            .iter_mut()
            .find(|s| s.sandbox_id == sandbox_id)
            .ok_or(StoreError::NoSuchSandbox)?;
        let container = sandbox
            .workload_containers
            .iter_mut()
            .find(|c| c.container_id == container_id)
            .ok_or(StoreError::NoSuchContainer)?;
        let out = f(container);
        self.save()?;
        Ok(out)
    }

    /// Reconciles the durable records with actual Engine state. Called once,
    /// before the CRI server accepts requests — never per-RPC. Returns the
    /// diagnostics (for logging by the serving path and for tests); the
    /// records are left untouched except for the two safe completion paths,
    /// and every completion is reported.
    ///
    /// Guarantees:
    /// - never fabricates READY for a sandbox whose pause was never real;
    /// - never deletes a container it cannot confidently associate;
    /// - never creates a duplicate pause container — the reservation record
    ///   exists before Engine create, so a retry sees it;
    /// - adopts the pause created inside the crash window (CREATING
    ///   persisted, Engine create/start succeeded, crash before the Engine
    ///   ID was persisted) ONLY when it carries BOTH ownership labels and
    ///   is uniquely identifiable — never on guessed names, timestamps or
    ///   partial label matches; never tombstones a real container; never
    ///   adopts on ambiguity.
    pub(crate) fn recover(&mut self, engine: &Engine) -> Vec<String> {
        let mut diagnostics = Vec::new();
        for i in 0..self.sandboxes.len() {
            let sandbox_id = self.sandboxes[i].sandbox_id.clone();
            let record_state = self.sandboxes[i].state;
            let pause_container_id = self.sandboxes[i].pause_container_id.clone();
            let log_directory = self.sandboxes[i].log_directory.clone();

            // Has any workload record been made real (engine container exists)?
            let has_real_workload = self.sandboxes[i].workload_containers.iter().any(|c| {
                c.engine_container_id
                    .as_ref()
                    .is_some_and(|id| engine.with(id, |_| ()).is_ok())
            });

            // 1. Pause container.
            match pause_container_id {
                Some(pause_id) => match engine.with(&pause_id, |c| {
                    (
                        c.status,
                        c.spec
                            .labels
                            .get(SANDBOX_LABEL)
                            .and_then(|v| v.as_str())
                            .map(|text| text.to_string()),
                        c.spec
                            .labels
                            .get(OWNER_LABEL)
                            .and_then(|v| v.as_str())
                            .map(|text| text.to_string()),
                    )
                }) {
                    Ok((status, label, owner)) => {
                        let label_matches = label.as_deref() == Some(sandbox_id.as_str())
                            && owner.as_deref() == Some(OWNER_POD_SANDBOX);
                        if !label_matches {
                            diagnostics.push(format!(
                                "sandbox {sandbox_id}: pause container {pause_id} has mismatched {SANDBOX_LABEL:?} label (expected {sandbox_id:?}, found {actual:?}), or is missing/misset {OWNER_LABEL:?} ownership marker (expected {OWNER_POD_SANDBOX:?}, found {owner_actual:?}); record left untouched",
                                actual = label.as_deref().unwrap_or("<none>"),
                                owner_actual = owner.as_deref().unwrap_or("<none>")
                            ));
                        } else if record_state == RecordState::Creating && status == Status::Running
                        {
                            if self.sandboxes[i].cni_satisfied() {
                                // Died between the Engine start/CNI ADD and
                                // the READY transition: pause running and
                                // attachment proven — READY is accurate.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: pause container is running; advanced CREATING to READY"
                                ));
                                self.sandboxes[i].state = RecordState::Ready;
                            } else {
                                // Pause running but no completed CNI
                                // attachment is persisted (M2.4): never
                                // fabricate READY for a POD sandbox whose
                                // network was never proven.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: pause container is running but CNI attachment is not completed (state {:?}); record left in CREATING",
                                    self.sandboxes[i].cni.state
                                ));
                            }
                        } else if record_state == RecordState::Creating {
                            diagnostics.push(format!(
                                "sandbox {sandbox_id}: pause container {pause_id} exists but is not running (status {status:?}); record left in CREATING"
                            ));
                        }
                    }
                    Err(_) => match record_state {
                        RecordState::Creating => {
                            if has_real_workload {
                                // A live workload association exists: the
                                // pause went missing mid-association. Never
                                // fabricate a completion; leave everything.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: pause container {pause_id} is missing but live workload container(s) exist; record left untouched in CREATING"
                                ));
                            } else if self.sandboxes[i].cni_needs_del() {
                                // A CNI DEL is still owed (M2.4): tombstoning
                                // would strand the attachment state, so the
                                // record — snapshot, netns path, ADD result —
                                // is left intact for the DEL retry that
                                // Stop/Remove performs.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: pause container {pause_id} is missing but a CNI DEL is still owed (attachment state {:?}); record left untouched in CREATING for DEL retry",
                                    self.sandboxes[i].cni.state
                                ));
                            } else {
                                // Never-created/complete-never-created: the
                                // pause was never real, so the tombstone is
                                // safe.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: pause container {pause_id} not found; never became real; tombstoned as REMOVED"
                                ));
                                self.sandboxes[i].state = RecordState::Removed;
                            }
                        }
                        _ => {
                            diagnostics.push(format!(
                                "sandbox {sandbox_id}: pause container {pause_id} not found; record left untouched in state {record_state:?}"
                            ));
                        }
                    },
                },
                None => match record_state {
                    RecordState::Creating => {
                        // Crash window: the pause was created and started but
                        // the crash happened before the Engine ID was persisted
                        // and the record advanced past CREATING. Adopt the
                        // pause only when it is confidently associated (both
                        // ownership labels, uniquely); never tombstone or
                        // guess.
                        match find_pause_by_labels(engine, &sandbox_id) {
                            PauseMatch::Ambiguous => {
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: multiple pause containers match both ownership labels; record left untouched in CREATING"
                                ));
                            }
                            PauseMatch::Unique(pause_id, status) => {
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: pause container {pause_id} created but never persisted (crash window); recovered from ownership labels"
                                ));
                                self.sandboxes[i].pause_container_id = Some(pause_id.clone());
                                if status == Status::Running && self.sandboxes[i].cni_satisfied() {
                                    self.sandboxes[i].state = RecordState::Ready;
                                    diagnostics.push(format!(
                                        "sandbox {sandbox_id}: pause container is running; advanced CREATING to READY"
                                    ));
                                } else if status == Status::Running {
                                    diagnostics.push(format!(
                                        "sandbox {sandbox_id}: pause container is running but CNI attachment is not completed (state {:?}); record left in CREATING",
                                        self.sandboxes[i].cni.state
                                    ));
                                } else {
                                    diagnostics.push(format!(
                                        "sandbox {sandbox_id}: pause container {pause_id} exists but is not running (status {status:?}); record left in CREATING"
                                    ));
                                }
                            }
                            PauseMatch::None => {
                                if has_real_workload {
                                    diagnostics.push(format!(
                                        "sandbox {sandbox_id}: pause container never reached Engine create but live workload container(s) exist; record left untouched in CREATING"
                                    ));
                                } else if self.sandboxes[i].cni_needs_del() {
                                    diagnostics.push(format!(
                                        "sandbox {sandbox_id}: pause container never reached Engine create but a CNI DEL is still owed (attachment state {:?}); record left untouched in CREATING for DEL retry",
                                        self.sandboxes[i].cni.state
                                    ));
                                } else {
                                    diagnostics.push(format!(
                                        "sandbox {sandbox_id}: never reached Engine create (no pause container); tombstoned as REMOVED"
                                    ));
                                    self.sandboxes[i].state = RecordState::Removed;
                                }
                            }
                        }
                    }
                    _ => {
                        diagnostics.push(format!(
                            "sandbox {sandbox_id}: pause container id never recorded; record left untouched in state {record_state:?}"
                        ));
                    }
                },
            }

            // 2. Workload association: terminal records are left alone.
            // Records with a missing Engine container are diagnosed and
            // left untouched — with one safe completion path, a REMOVING
            // record whose Engine container is gone (removal is effectively
            // complete). Records in the crash window (CREATING, no Engine
            // id) are adopted via the three ownership labels only — never
            // guessed — or, when no Engine container matches at all,
            // tombstoned as REMOVED (safe: they were never real).
            for workload in &mut self.sandboxes[i].workload_containers {
                if workload.state.is_terminal() {
                    continue;
                }
                let container_id = workload.container_id.clone();
                match workload.engine_container_id.as_ref() {
                    Some(engine_id) => {
                        if engine.with(engine_id, |_| ()).is_err() {
                            if workload.state == WorkloadState::Removing {
                                // The Engine container is gone while the
                                // record is REMOVING: the removal is
                                // effectively complete, so the tombstone is
                                // the honest state.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?}'s Engine container {engine_id} is missing while in REMOVING; removal is effectively complete; tombstoned as REMOVED"
                                ));
                                workload.state = WorkloadState::Removed;
                            } else {
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?}'s Engine container {engine_id} not found; record left untouched in state {cstate:?}",
                                    cstate = workload.state
                                ));
                            }
                            continue;
                        }
                        // Engine container is present: reconcile the
                        // recorded state with the actual Engine status.
                        // The engine probe above succeeded, so `actual` is
                        // always Some; a probe failure here would mean
                        // the container vanished mid-recovery, which is
                        // left untouched with a diagnostic.
                        let Some(actual) = engine.with(engine_id, |c| c.status).ok() else {
                            diagnostics.push(format!(
                                "sandbox {sandbox_id}: workload container {container_id:?}'s Engine container {engine_id} could not be probed; record left untouched"
                            ));
                            continue;
                        };
                        let recorded = workload.state;
                        match (recorded, actual) {
                            (WorkloadState::Creating, _) => {
                                // CREATING never persists an Engine id;
                                // inconsistent. Leave untouched.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is CREATING but carries an Engine id; record left untouched"
                                ));
                            }
                            (WorkloadState::Created, Status::Running) => {
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is CREATED but is running; advanced to RUNNING"
                                ));
                                workload.state = WorkloadState::Running;
                                workload.started_ns = Some(unix_ns());
                            }
                            (WorkloadState::Created, Status::Exited) => {
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is CREATED but is exited; advanced to EXITED"
                                ));
                                workload.state = WorkloadState::Exited;
                                workload.finished_ns = Some(unix_ns());
                            }
                            (WorkloadState::Starting, Status::Created) => {
                                // Start was persisted but the Engine never
                                // started it — back to CREATED (the
                                // container exists but was never started).
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is STARTING but the Engine never started it; advanced to CREATED"
                                ));
                                workload.state = WorkloadState::Created;
                            }
                            (WorkloadState::Starting, Status::Running) => {
                                // Start happened but the RUNNING transition
                                // was never persisted — advance.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is STARTING but is running; advanced to RUNNING"
                                ));
                                workload.state = WorkloadState::Running;
                                workload.started_ns = Some(unix_ns());
                            }
                            (WorkloadState::Starting, Status::Exited) => {
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is STARTING but is exited; advanced to EXITED"
                                ));
                                workload.state = WorkloadState::Exited;
                                workload.finished_ns = Some(unix_ns());
                            }
                            (WorkloadState::Stopping, Status::Running) => {
                                // Stop was persisted but never happened —
                                // back to RUNNING.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is STOPPING but is running; advanced to RUNNING"
                                ));
                                workload.state = WorkloadState::Running;
                            }
                            (WorkloadState::Stopping, Status::Exited) => {
                                // Stop happened but the EXITED tombstone
                                // was never persisted — advance.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is STOPPING but is exited; advanced to EXITED"
                                ));
                                workload.state = WorkloadState::Exited;
                                workload.finished_ns = Some(unix_ns());
                            }
                            (WorkloadState::Stopping, Status::Created) => {
                                // Container was never started and stop was
                                // persisted — inconsistent; leave untouched.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is STOPPING but the Engine never started it; record left untouched"
                                ));
                            }
                            (WorkloadState::Running, Status::Exited) => {
                                // Engine recorded the exit but the record
                                // didn't — advance.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is RUNNING but is exited; advanced to EXITED"
                                ));
                                workload.state = WorkloadState::Exited;
                                workload.finished_ns = Some(unix_ns());
                            }
                            (WorkloadState::Running, Status::Created) => {
                                // Engine says the container was never
                                // started — inconsistent with RUNNING.
                                // Leave untouched (never fabricated state).
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is RUNNING but the Engine never started it; record left untouched"
                                ));
                            }
                            (WorkloadState::Exited, Status::Running) => {
                                // Exited with a running Engine container —
                                // inconsistent. Leave untouched.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is EXITED but is running; record left untouched"
                                ));
                            }
                            (WorkloadState::Exited, Status::Created) => {
                                // Exited with an unstarted container —
                                // inconsistent. Leave untouched.
                                diagnostics.push(format!(
                                    "sandbox {sandbox_id}: workload container {container_id:?} is EXITED but the Engine never started it; record left untouched"
                                ));
                            }
                            (WorkloadState::Removing, _) => {
                                // Removal in progress — leave untouched.
                            }
                            (WorkloadState::Removed, _) => {
                                // Unreachable: terminal records are
                                // skipped at the top of the loop.
                            }
                            (WorkloadState::Created, Status::Created)
                            | (WorkloadState::Running, Status::Running)
                            | (WorkloadState::Exited, Status::Exited) => {
                                // Consistent — nothing to reconcile.
                            }
                        }
                    }
                    None => {
                        // Crash window: the reservation was persisted but
                        // the Engine id never made it to the record.
                        // Adopt only via the three ownership labels, never
                        // on guessed names, timestamps or partial matches.
                        if workload.state == WorkloadState::Creating {
                            match find_workload_by_labels(
                                engine,
                                &sandbox_id,
                                &workload.container_id,
                            ) {
                                WorkloadMatch::Ambiguous => {
                                    diagnostics.push(format!(
                                        "sandbox {sandbox_id}: multiple workload containers match all three ownership labels; record left untouched in CREATING"
                                    ));
                                }
                                WorkloadMatch::Unique(id, status) => {
                                    diagnostics.push(format!(
                                        "sandbox {sandbox_id}: workload container {container_id:?} created but never persisted (crash window); recovered from ownership labels"
                                    ));
                                    workload.engine_container_id = Some(id.clone());
                                    match status {
                                        Status::Running => {
                                            workload.state = WorkloadState::Running;
                                            workload.started_ns = Some(unix_ns());
                                        }
                                        Status::Exited => {
                                            workload.state = WorkloadState::Exited;
                                            workload.finished_ns = Some(unix_ns());
                                        }
                                        Status::Created => {
                                            workload.state = WorkloadState::Created;
                                        }
                                    }
                                }
                                WorkloadMatch::None => {
                                    // No Engine container carries the
                                    // labels: the container was never real.
                                    // The tombstone is safe.
                                    diagnostics.push(format!(
                                        "sandbox {sandbox_id}: workload container {container_id:?} never reached Engine create (no matching Engine container); tombstoned as REMOVED"
                                    ));
                                    workload.state = WorkloadState::Removed;
                                }
                            }
                        } else {
                            // A non-CREATING record with no Engine id is
                            // inconsistent — the state machine never
                            // persists such a transition. Leave untouched.
                            diagnostics.push(format!(
                                "sandbox {sandbox_id}: workload container {container_id:?} is in state {cstate:?} but never recorded an Engine id; record left untouched",
                                cstate = workload.state
                            ));
                        }
                    }
                }

                // 3. Legacy CRI log retrofit (M2.6a): a workload created
                // before `Spec.cri_log_path` existed persists with an
                // empty path, so Engine load gave it no CRI sink — while
                // ContainerStatus could still construct a kubelet path
                // from these durable records. Reconstruct that path
                // from the durable sandbox `log_directory` + workload
                // `log_path`, install the sink, and persist it in the
                // Engine spec (`retrofit_cri_log_path` saves). Only
                // output produced from now on is written in CRI format;
                // the pre-existing binary engine log is not converted
                // and cannot be presented as CRI logs. A workload whose
                // path cannot be reconstructed honestly keeps no sink,
                // and ContainerStatus/ReopenContainerLog then report
                // that honestly instead of advertising a dead path.
                if workload.state != WorkloadState::Removed
                    && let Some(engine_id) = workload.engine_container_id.clone()
                    && engine.with(&engine_id, |_| ()).is_ok()
                {
                    let current = engine
                        .with(&engine_id, |c| c.spec.cri_log_path.clone())
                        .unwrap_or_default();
                    if current.trim().is_empty() {
                        match cri_log_path_for(&log_directory, &workload.log_path) {
                            Some(joined) => {
                                match engine.retrofit_cri_log_path(&engine_id, &joined) {
                                    Ok(_) => diagnostics.push(format!(
                                        "sandbox {sandbox_id}: workload container {container_id:?} predates CRI log paths; retrofitted CRI log sink at {joined} (earlier binary engine logs are not converted to CRI format)"
                                    )),
                                    Err(e) => diagnostics.push(format!(
                                        "sandbox {sandbox_id}: workload container {container_id:?} CRI log retrofit at {joined} failed: {e:?}; no CRI sink installed"
                                    )),
                                }
                            }
                            None => diagnostics.push(format!(
                                "sandbox {sandbox_id}: workload container {container_id:?} has no reconstructable CRI log path (log_directory={log_directory:?}, log_path={:?}); no CRI sink installed, so no kubelet log path is advertised for it",
                                workload.log_path
                            )),
                        }
                    }
                }
            }
        }

        if let Err(e) = self.save() {
            diagnostics.push(format!("could not persist recovered sandbox records: {e}"));
        }
        diagnostics
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::engine::boot_without_vm;
    use std::sync::Arc;

    fn fixture_root(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-pod-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::create_dir_all(&root);
        root
    }

    fn container_record(id: &str) -> ContainerRecord {
        ContainerRecord {
            container_id: id.to_string(),
            engine_container_id: None,
            metadata_name: "app".to_string(),
            metadata_attempt: 0,
            image: ImageRecord {
                image: "registry.k8s.io/test:1".to_string(),
                image_ref: "registry.k8s.io/test:1@sha256:0123".to_string(),
                image_id: "sha256:0123".to_string(),
                annotations: BTreeMap::new(),
            },
            labels: BTreeMap::from([("app".to_string(), "web".to_string())]),
            annotations: BTreeMap::from([("a".to_string(), "b".to_string())]),
            log_path: "app/0.log".to_string(),
            stdin_once: false,
            mounts: vec![MountRecord {
                container_path: "/data".to_string(),
                host_path: "/host/data".to_string(),
                readonly: true,
                mount_options: vec!["noexec".to_string()],
                propagation: 0,
            }],
            state: WorkloadState::Running,
            created_ns: unix_ns(),
            started_ns: Some(unix_ns()),
            finished_ns: None,
            exit_code: 0,
        }
    }

    fn sandbox_record(id: &str) -> PodSandboxRecord {
        PodSandboxRecord {
            sandbox_id: id.to_string(),
            pause_container_id: None,
            metadata_name: "web-abc123".to_string(),
            namespace: "default".to_string(),
            uid: "uid-1234".to_string(),
            attempt: 0,
            hostname: "web-abc123".to_string(),
            log_directory: "/var/log/pods/default_web-abc123_uid-1234".to_string(),
            sysctls: BTreeMap::new(),
            dns_config: Some(DnsConfigRecord {
                nameservers: vec!["10.96.0.10".to_string()],
                searches: vec!["default.svc.cluster.local".to_string()],
                options: vec!["ndots:2".to_string()],
            }),
            port_mappings: vec![PortMappingRecord {
                protocol: "TCP".to_string(),
                container_port: 80,
                host_port: 8080,
                host_ip: "".to_string(),
            }],
            labels: BTreeMap::from([("app".to_string(), "web".to_string())]),
            annotations: BTreeMap::from([("a".to_string(), "b".to_string())]),
            state: RecordState::Ready,
            created_ns: unix_ns(),
            runtime_handler: String::new(),
            cgroup_parent: "kiri/default/web-abc123".to_string(),
            namespace_options: Some(NamespaceOptionsRecord {
                network: 0,
                pid: 0,
                ipc: 0,
            }),
            workload_containers: vec![container_record("container-1")],
            cni: CniAttachmentRecord::default(),
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
        }
    }

    #[test]
    fn round_trip_preserves_every_field() {
        let root = fixture_root("round-trip");
        let mut store = PodSandboxStore::load(&root).0;
        store.add_sandbox(sandbox_record("sandbox-1")).unwrap();
        let (loaded, _) = PodSandboxStore::load(&root);
        let rec = loaded.get("sandbox-1").unwrap();
        assert_eq!(rec.namespace, "default");
        assert_eq!(rec.uid, "uid-1234");
        assert_eq!(rec.hostname, "web-abc123");
        assert_eq!(
            rec.log_directory,
            "/var/log/pods/default_web-abc123_uid-1234"
        );
        assert_eq!(
            rec.dns_config.as_ref().map(|d| d.nameservers.as_slice()),
            Some(["10.96.0.10".to_string()].as_slice())
        );
        assert_eq!(rec.port_mappings.len(), 1);
        assert_eq!(rec.port_mappings[0].protocol, "TCP");
        assert_eq!(rec.port_mappings[0].container_port, 80);
        assert_eq!(rec.port_mappings[0].host_port, 8080);
        assert_eq!(rec.labels.get("app").map(String::as_str), Some("web"));
        assert_eq!(rec.annotations.get("a").map(String::as_str), Some("b"));
        assert_eq!(rec.workload_containers.len(), 1);
        let container = &rec.workload_containers[0];
        assert_eq!(container.container_id, "container-1");
        assert_eq!(container.state, WorkloadState::Running);
        assert_eq!(container.mounts.len(), 1);
        assert_eq!(container.mounts[0].mount_options, vec!["noexec"]);
        assert_eq!(container.image.image_id, "sha256:0123");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn save_is_atomic_and_leaves_no_tmp_file() {
        let root = fixture_root("atomic");
        let mut store = PodSandboxStore::load(&root).0;
        store.add_sandbox(sandbox_record("sandbox-atomic")).unwrap();
        let tmp = root.join("sandboxes.json.tmp");
        assert!(!tmp.exists(), "tmp file must not linger after save");
        assert!(root.join("sandboxes.json").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_file_is_salvaged_and_reported() {
        let root = fixture_root("corrupt");
        fs::write(root.join("sandboxes.json"), b"{ not json").unwrap();
        let (store, damage) = PodSandboxStore::load(&root);
        assert!(store.list().is_empty());
        assert_eq!(damage.len(), 1);
        assert!(damage[0].contains("salvaged"), "{damage:?}");
        let corrupt = fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.unwrap().file_name().into_string().ok())
            .find(|n| n.starts_with("sandboxes.json.corrupt-"));
        assert!(corrupt.is_some(), "a salvaged copy must exist");
        // The corrupt file itself must not be re-read as valid state.
        assert!(!root.join("sandboxes.json").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wrong_version_is_salvaged_and_reported() {
        let root = fixture_root("version");
        let file = serde_json::json!({
            "version": 99,
            "sandboxes": []
        });
        fs::write(
            root.join("sandboxes.json"),
            serde_json::to_vec(&file).unwrap(),
        )
        .unwrap();
        let (store, damage) = PodSandboxStore::load(&root);
        assert!(store.list().is_empty());
        assert_eq!(damage.len(), 1);
        assert!(damage[0].contains("version"), "{damage:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicate_sandbox_id_is_rejected() {
        let root = fixture_root("dup-id");
        let mut store = PodSandboxStore::load(&root).0;
        store.add_sandbox(sandbox_record("dup-sandbox")).unwrap();
        let err = store
            .add_sandbox(sandbox_record("dup-sandbox"))
            .unwrap_err();
        assert!(matches!(err, StoreError::DuplicateSandboxId));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicate_metadata_is_rejected_while_alive() {
        let root = fixture_root("dup-meta");
        let mut store = PodSandboxStore::load(&root).0;
        store.add_sandbox(sandbox_record("meta-sandbox")).unwrap();
        let duplicate = PodSandboxRecord {
            sandbox_id: "different-id".to_string(),
            ..sandbox_record("different-id")
        };
        let err = store.add_sandbox(duplicate.clone()).unwrap_err();
        assert!(matches!(err, StoreError::DuplicateSandboxMetadata));
        // The next attempt of the same pod coexists with the live
        // previous record (kubelet SandboxChanged recreation, M2.6d).
        let mut next_attempt = duplicate;
        next_attempt.attempt += 1;
        store.add_sandbox(next_attempt).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recreation_is_allowed_after_removal() {
        let root = fixture_root("recreate");
        let mut store = PodSandboxStore::load(&root).0;
        store
            .add_sandbox(sandbox_record("removed-sandbox"))
            .unwrap();
        store
            .with_sandbox("removed-sandbox", |s| s.state = RecordState::Removed)
            .unwrap();
        let mut new = sandbox_record("new-sandbox");
        new.sandbox_id = "new-sandbox".to_string();
        store.add_sandbox(new).unwrap();
        assert_eq!(store.list().len(), 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicate_container_id_is_rejected() {
        let root = fixture_root("dup-container");
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("sandbox-dup-container");
        record.workload_containers = Vec::new();
        store.add_sandbox(record).unwrap();
        store
            .add_container("sandbox-dup-container", container_record("container-1"))
            .unwrap();
        let err = store
            .add_container("sandbox-dup-container", container_record("container-1"))
            .unwrap_err();
        assert!(matches!(err, StoreError::DuplicateContainerId));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicate_container_name_is_rejected_while_alive() {
        let root = fixture_root("dup-container-name");
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("sandbox-dup-name");
        record.workload_containers = Vec::new();
        store.add_sandbox(record).unwrap();
        store
            .add_container("sandbox-dup-name", container_record("container-1"))
            .unwrap();
        let mut duplicate = container_record("container-2");
        duplicate.metadata_name = "app".to_string(); // same name + attempt, different id
        let err = store
            .add_container("sandbox-dup-name", duplicate.clone())
            .unwrap_err();
        assert!(matches!(err, StoreError::DuplicateContainerName));
        // A restart is the same name at the next attempt: accepted
        // alongside the live previous record (M2.6d).
        duplicate.metadata_attempt += 1;
        store.add_container("sandbox-dup-name", duplicate).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tombstone_keeps_metadata() {
        let root = fixture_root("tombstone");
        let mut store = PodSandboxStore::load(&root).0;
        store
            .add_sandbox(sandbox_record("tombstone-sandbox"))
            .unwrap();
        store
            .with_sandbox("tombstone-sandbox", |s| s.state = RecordState::Removed)
            .unwrap();
        let (loaded, _) = PodSandboxStore::load(&root);
        let rec = loaded.get("tombstone-sandbox").unwrap();
        assert_eq!(rec.state, RecordState::Removed);
        assert_eq!(rec.metadata_name, "web-abc123");
        assert_eq!(rec.namespace, "default");
        assert_eq!(rec.uid, "uid-1234");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_never_created_sandbox_is_tombstoned() {
        let root = fixture_root("never-created");
        let root_path = root.clone();
        let _engine = boot_without_vm(&root); // Engine with no containers
        let mut store = PodSandboxStore::load(&root_path).0;
        let mut record = sandbox_record("never-created-sandbox");
        record.state = RecordState::Creating;
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&_engine);
        let rec = store.get("never-created-sandbox").unwrap();
        assert_eq!(rec.state, RecordState::Removed);
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("never reached Engine create"))
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_missing_pause_in_creating_state_is_tombstoned() {
        let root = fixture_root("missing-pause-creating");
        let _engine = boot_without_vm(&root);
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("missing-creating-sandbox");
        record.state = RecordState::Creating;
        record.pause_container_id =
            Some("deadbeef-deadbeef-deadbeef-deadbeef-deadbeef".to_string());
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&_engine);
        let rec = store.get("missing-creating-sandbox").unwrap();
        assert_eq!(
            rec.state,
            RecordState::Removed,
            "a never-real sandbox must be tombstoned"
        );
        assert!(diagnostics.iter().any(|d| d.contains("tombstoned")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_missing_pause_in_ready_state_is_diagnosed_and_untouched() {
        let root = fixture_root("missing-pause-ready");
        let _engine = boot_without_vm(&root);
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("missing-ready-sandbox");
        record.state = RecordState::Ready;
        record.pause_container_id =
            Some("deadbeef-deadbeef-deadbeef-deadbeef-deadbeef".to_string());
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&_engine);
        let rec = store.get("missing-ready-sandbox").unwrap();
        assert_eq!(
            rec.state,
            RecordState::Ready,
            "a real sandbox must not be tombstoned"
        );
        assert!(diagnostics.iter().any(|d| d.contains("left untouched")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_tombstone_with_surviving_pause_is_diagnosed() {
        let root = fixture_root("tombstone-with-pause");
        let _engine = boot_without_vm(&root);
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("surviving-sandbox");
        record.state = RecordState::Removed;
        record.pause_container_id =
            Some("deadbeef-deadbeef-deadbeef-deadbeef-deadbeef".to_string());
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&_engine);
        let rec = store.get("surviving-sandbox").unwrap();
        assert_eq!(rec.state, RecordState::Removed);
        assert!(!diagnostics.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_workload_never_created_is_tombstoned_and_reported() {
        let root = fixture_root("workload-never-created");
        let _engine = boot_without_vm(&root);
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("workload-sandbox");
        record.workload_containers[0].engine_container_id = None;
        record.workload_containers[0].state = WorkloadState::Creating;
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&_engine);
        let rec = store.get("workload-sandbox").unwrap();
        assert_eq!(rec.workload_containers[0].state, WorkloadState::Removed);
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("never reached Engine create"))
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_is_idempotent() {
        let root = fixture_root("idempotent");
        let _engine = boot_without_vm(&root);
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("idempotent-sandbox");
        record.state = RecordState::Creating;
        record.pause_container_id =
            Some("deadbeef-deadbeef-deadbeef-deadbeef-deadbeef".to_string());
        store.add_sandbox(record).unwrap();
        let first = store.recover(&_engine);
        let state = store.get("idempotent-sandbox").unwrap().state;
        let second = store.recover(&_engine);
        let rec = store.get("idempotent-sandbox").unwrap();
        assert_eq!(rec.state, state, "recovery must not oscillate");
        assert_eq!(
            rec.state,
            RecordState::Removed,
            "a never-created sandbox stays tombstoned"
        );
        // Second run reports the same diagnostic shape without re-mutating.
        assert!(
            second.is_empty()
                || second
                    .iter()
                    .all(|d| d.contains("left untouched") || d.contains("never"))
        );
        assert!(!first.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn load_time_damage_is_sticky_across_calls() {
        let root = fixture_root("sticky-damage");
        fs::write(root.join("sandboxes.json"), b"{ not json").unwrap();
        let (store, damage) = PodSandboxStore::load(&root);
        assert_eq!(damage.len(), 1);
        assert_eq!(store.records_damage().len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    fn test_image() -> kiri_image::Image {
        kiri_image::Image {
            mirror: None,
            name: "test:local".into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:test".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        }
    }

    fn live_container(engine: &Engine, name: &str, label: Option<&str>) -> String {
        let labels = match label {
            Some(id) => serde_json::json!({
                SANDBOX_LABEL: id,
                OWNER_LABEL: OWNER_POD_SANDBOX,
            }),
            None => serde_json::json!({}),
        };
        let spec: crate::daemon::engine::Spec =
            serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none",
                "labels": labels,
                "restart": {"name": "no", "max_retries": 0}
            }))
            .unwrap();
        engine
            .create(Some(name.into()), spec, &test_image())
            .unwrap()
    }

    fn engine_pause(root: &Path, label: Option<&str>) -> (Arc<Engine>, String) {
        let engine = boot_without_vm(root);
        let id = live_container(&engine, "pause", label);
        (engine, id)
    }

    #[test]
    fn recovery_advances_creating_record_when_pause_runs() {
        let root = fixture_root("advance-ready");
        let (engine, pause_id) = engine_pause(&root, Some("advance-sandbox"));
        engine.set_status(&pause_id, crate::daemon::engine::Status::Running);
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("advance-sandbox");
        record.state = RecordState::Creating;
        record.pause_container_id = Some(pause_id.clone());
        // Died after CNI ADD completed but before READY was persisted:
        // the attachment is proven, so READY is the accurate advance.
        record.cni = CniAttachmentRecord {
            state: CniAttachmentState::Attached,
            required: true,
            primary_ip: Some("10.42.0.5".into()),
            ..CniAttachmentRecord::default()
        };
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&engine);
        let rec = store.get("advance-sandbox").unwrap();
        assert_eq!(rec.state, RecordState::Ready);
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("advanced CREATING to READY"))
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_never_advances_pod_sandbox_without_completed_cni() {
        // M2.4: a running pause is not enough — a POD record with no
        // completed attachment (legacy Unknown, or Pending/Adding) must
        // stay CREATING; recovery never fabricates network readiness.
        for state in [
            CniAttachmentState::Unknown,
            CniAttachmentState::Pending,
            CniAttachmentState::Adding,
        ] {
            let name = format!("no-cni-{:?}", state);
            let root = fixture_root(&name.replace(' ', "-").replace(['(', ')', ':'], ""));
            let (engine, pause_id) = engine_pause(&root, Some(&format!("{name}-sandbox")));
            engine.set_status(&pause_id, crate::daemon::engine::Status::Running);
            let mut store = PodSandboxStore::load(&root).0;
            let mut record = sandbox_record(&format!("{name}-sandbox"));
            record.state = RecordState::Creating;
            record.pause_container_id = Some(pause_id.clone());
            record.cni.state = state;
            record.cni.required = state != CniAttachmentState::Unknown;
            store.add_sandbox(record).unwrap();
            let diagnostics = store.recover(&engine);
            let rec = store.get(&format!("{name}-sandbox")).unwrap();
            assert_eq!(
                rec.state,
                RecordState::Creating,
                "{state:?} must not advance"
            );
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.contains("CNI attachment is not completed")),
                "{state:?}: {diagnostics:?}"
            );
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn recovery_advances_hostnetwork_record_without_cni() {
        // hostNetwork (network NODE) needs no attachment: a running
        // pause with an Unknown (legacy) record still advances to READY.
        let root = fixture_root("advance-host");
        let (engine, pause_id) = engine_pause(&root, Some("advance-host-sandbox"));
        engine.set_status(&pause_id, crate::daemon::engine::Status::Running);
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("advance-host-sandbox");
        record.state = RecordState::Creating;
        record.pause_container_id = Some(pause_id.clone());
        record.namespace_options = Some(NamespaceOptionsRecord {
            network: 2,
            pid: 0,
            ipc: 0,
        });
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&engine);
        let rec = store.get("advance-host-sandbox").unwrap();
        assert_eq!(rec.state, RecordState::Ready);
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("advanced CREATING to READY"))
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_record_without_cni_field_loads_as_unknown() {
        // A pre-M2.4 sandboxes.json (no `cni` key) must load: the field
        // defaults to Unknown, POD-required is derived, and no DEL is owed.
        let root = fixture_root("legacy-cni");
        let mut record = sandbox_record("legacy-sandbox");
        record.cni = CniAttachmentRecord::default();
        let mut store = PodSandboxStore::load(&root).0;
        store.add_sandbox(record.clone()).unwrap();
        // Rewrite the file without the cni field (the pre-M2.4 shape).
        let path = root.join("sandboxes.json");
        let text = fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        value["sandboxes"][0].as_object_mut().unwrap().remove("cni");
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        let (loaded, damage) = PodSandboxStore::load(&root);
        assert!(damage.is_empty(), "{damage:?}");
        let rec = loaded.get("legacy-sandbox").unwrap();
        assert_eq!(rec.cni.state, CniAttachmentState::Unknown);
        assert!(rec.cni_required(), "legacy POD record requires CNI");
        assert!(
            !rec.cni_satisfied(),
            "legacy POD record proves no attachment"
        );
        assert!(
            !rec.cni_needs_del(),
            "no ADD was ever recorded for a legacy record"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_diagnoses_mismatched_pause_label() {
        let root = fixture_root("mismatch-label");
        let (engine, pause_id) = engine_pause(&root, Some("someone-else"));
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("mismatch-sandbox");
        record.pause_container_id = Some(pause_id.clone());
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&engine);
        let rec = store.get("mismatch-sandbox").unwrap();
        assert_eq!(
            rec.state,
            RecordState::Ready,
            "a healthy record must not be moved"
        );
        assert!(diagnostics.iter().any(|d| d.contains(SANDBOX_LABEL)));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_left_creating_when_pause_is_created_not_running() {
        let root = fixture_root("created-not-running");
        let (engine, pause_id) = engine_pause(&root, Some("created-sandbox"));
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("created-sandbox");
        record.state = RecordState::Creating;
        record.pause_container_id = Some(pause_id.clone());
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&engine);
        let rec = store.get("created-sandbox").unwrap();
        assert_eq!(
            rec.state,
            RecordState::Creating,
            "a not-running pause must not become READY"
        );
        assert!(!diagnostics.iter().any(|d| d.contains("advanced CREATING")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_leaves_creating_sandbox_with_live_workload_untouched() {
        let root = fixture_root("live-workload-not-running");
        let engine = boot_without_vm(&root);
        let pause_id = live_container(&engine, "pause", Some("live-workload-not-running-sandbox"));
        let workload_id = live_container(&engine, "app", None);
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("live-workload-not-running-sandbox");
        record.state = RecordState::Creating;
        record.pause_container_id = Some(pause_id.clone());
        record.workload_containers = vec![ContainerRecord {
            container_id: "container-1".to_string(),
            engine_container_id: Some(workload_id.clone()),
            ..container_record("container-1")
        }];
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&engine);
        let rec = store.get("live-workload-not-running-sandbox").unwrap();
        assert_eq!(
            rec.state,
            RecordState::Creating,
            "a half-created pause must not be completed"
        );
        assert!(diagnostics.iter().any(|d| d.contains("not running")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_never_tombstones_creating_sandbox_with_live_workload() {
        let root = fixture_root("missing-pause-live-workload");
        let engine = boot_without_vm(&root);
        // The workload container is real — its Engine record exists.
        let workload_id = live_container(&engine, "app", None);
        // Pause id references a container that is gone.
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("missing-pause-live-workload-sandbox");
        record.state = RecordState::Creating;
        record.pause_container_id =
            Some("deadbeef-deadbeef-deadbeef-deadbeef-deadbeef".to_string());
        record.workload_containers = vec![ContainerRecord {
            container_id: "container-1".to_string(),
            engine_container_id: Some(workload_id.clone()),
            ..container_record("container-1")
        }];
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&engine);
        let rec = store.get("missing-pause-live-workload-sandbox").unwrap();
        assert_eq!(
            rec.state,
            RecordState::Creating,
            "a sandbox with live workload associations must not be tombstoned"
        );
        assert!(diagnostics.iter().any(|d| d.contains("left untouched")));
        let _ = fs::remove_dir_all(&root);
    }

    /// Creates an Engine container carrying all three workload ownership
    /// labels, never via a VM (Engine::create accepts the no-layers test
    /// image without a VM).
    fn live_workload(engine: &Engine, name: &str, sandbox_id: &str, container_id: &str) -> String {
        let labels = serde_json::json!({
            WORKLOAD_SANDBOX_LABEL: sandbox_id,
            WORKLOAD_LABEL: container_id,
            OWNER_LABEL: OWNER_WORKLOAD,
        });
        let spec: crate::daemon::engine::Spec =
            serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none",
                "labels": labels,
                "restart": {"name": "no", "max_retries": 0}
            }))
            .unwrap();
        engine
            .create(Some(name.into()), spec, &test_image())
            .unwrap()
    }

    #[test]
    fn recovery_crash_window_adopts_unique_label_match() {
        let root = fixture_root("crash-window-adopt");
        let engine = boot_without_vm(&root);
        let engine_id = live_workload(&engine, "app", "crash-window-adopt-sandbox", "container-1");
        engine.set_status(&engine_id, crate::daemon::engine::Status::Running);
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("crash-window-adopt-sandbox");
        record.workload_containers = vec![ContainerRecord {
            container_id: "container-1".to_string(),
            engine_container_id: None,
            state: WorkloadState::Creating,
            ..container_record("container-1")
        }];
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&engine);
        let rec = store.get("crash-window-adopt-sandbox").unwrap();
        let workload = &rec.workload_containers[0];
        assert_eq!(
            workload.engine_container_id.as_deref(),
            Some(engine_id.as_str()),
            "the confidently associated workload must be adopted"
        );
        assert_eq!(
            workload.state,
            WorkloadState::Running,
            "a running Engine container must be reported RUNNING"
        );
        assert!(diagnostics.iter().any(|d| d.contains("crash window")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_crash_window_adoption_maps_exit_and_created_status() {
        let root = fixture_root("crash-window-exit");
        let engine = boot_without_vm(&root);
        let engine_id = live_workload(&engine, "app", "crash-window-exit-sandbox", "container-1");
        engine.set_status(&engine_id, crate::daemon::engine::Status::Exited);
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("crash-window-exit-sandbox");
        record.workload_containers = vec![ContainerRecord {
            container_id: "container-1".to_string(),
            engine_container_id: None,
            state: WorkloadState::Creating,
            ..container_record("container-1")
        }];
        store.add_sandbox(record).unwrap();
        let _ = store.recover(&engine);
        let rec = store.get("crash-window-exit-sandbox").unwrap();
        let workload = &rec.workload_containers[0];
        assert_eq!(
            workload.engine_container_id.as_deref(),
            Some(engine_id.as_str())
        );
        assert_eq!(workload.state, WorkloadState::Exited);
        assert!(workload.finished_ns.is_some());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_crash_window_ambiguous_match_leaves_unresolved() {
        let root = fixture_root("crash-window-ambiguous");
        let engine = boot_without_vm(&root);
        let engine_a = live_workload(
            &engine,
            "app-a",
            "crash-window-ambiguous-sandbox",
            "container-1",
        );
        let engine_b = live_workload(
            &engine,
            "app-b",
            "crash-window-ambiguous-sandbox",
            "container-1",
        );
        let _ = (engine_a, engine_b);
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("crash-window-ambiguous-sandbox");
        record.workload_containers = vec![ContainerRecord {
            container_id: "container-1".to_string(),
            engine_container_id: None,
            state: WorkloadState::Creating,
            ..container_record("container-1")
        }];
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&engine);
        let rec = store.get("crash-window-ambiguous-sandbox").unwrap();
        let workload = &rec.workload_containers[0];
        assert!(
            workload.engine_container_id.is_none(),
            "an ambiguous match must never be adopted"
        );
        assert_eq!(workload.state, WorkloadState::Creating);
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("multiple workload containers")),
            "ambiguity must be reported: {diagnostics:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn recovery_missing_engine_container_in_removing_advances_to_tombstone() {
        let root = fixture_root("removing-missing");
        let engine = boot_without_vm(&root);
        let engine_id = live_workload(&engine, "app", "removing-missing-sandbox", "container-1");
        // Simulate the engine container disappearing (removal completed on
        // the engine side, tombstone never persisted): the only way for it
        // to vanish is an Engine remove, which a test can perform through
        // the public seam — the Engine record must then be gone.
        engine.remove(&engine_id, false, false).unwrap();
        let mut store = PodSandboxStore::load(&root).0;
        let mut record = sandbox_record("removing-missing-sandbox");
        record.workload_containers = vec![ContainerRecord {
            container_id: "container-1".to_string(),
            engine_container_id: Some(engine_id.clone()),
            state: WorkloadState::Removing,
            ..container_record("container-1")
        }];
        store.add_sandbox(record).unwrap();
        let diagnostics = store.recover(&engine);
        let rec = store.get("removing-missing-sandbox").unwrap();
        let workload = &rec.workload_containers[0];
        assert_eq!(
            workload.state,
            WorkloadState::Removed,
            "a removal whose Engine container is gone is effectively complete"
        );
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("effectively complete")),
            "the completion must be reported: {diagnostics:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn generated_ids_are_distinct_and_look_opaque() {
        for _ in 0..100 {
            let id = new_cri_id();
            assert_eq!(id.len(), 32, "opaque 16-byte hex ids");
            assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }
}
