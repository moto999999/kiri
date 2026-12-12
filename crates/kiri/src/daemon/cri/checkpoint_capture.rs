//! Forensic `CheckpointContainer` capture orchestration (M2.15).
//!
//! The daemon half of the capture transaction (the agent half is
//! `kiri-init`'s `linux/checkpoint.rs`): probe CRIU readiness, acquire
//! the M2.14 admission gate, prove eligibility from the gated
//! snapshot + Engine spec + agent preflight facts, run the agent-side
//! CRIU capture (which resumes the original tree before replying),
//! pull the staged payloads chunk-by-chunk into registry staging,
//! build the v1 manifest, and publish through the existing registry.
//!
//! Invariants enforced here:
//! - the gate is acquired before any session fact is evaluated and
//!   held until after publication (RAII drop on every path);
//! - success requires an agent report with `resumed == true` — a
//!   capture whose resumption is unconfirmed is a fatal `Internal`
//!   error, never a reported success;
//! - nothing is published until every staged payload is size- and
//!   SHA-256-verified; failures before commit discard staging and
//!   leave no discoverable artifact;
//! - `parent_synced == false` after the rename is the registry's
//!   committed state (M2.14 reconciliation): the artifact stands and
//!   is never deleted by this layer.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kiri_proto::{
    CheckpointCaptureReportOwned, CheckpointFactsReportOwned, checkpoint_mounts, checkpoint_ns,
    checkpoint_sec, checkpoint_state, checkpoint_stdio, checkpoint_tcp,
};

use super::checkpoint::{
    ArtifactState, CaptureInfo, CaptureMode, CheckpointManifestV2, Checksum, ChecksumAlgorithm,
    CollectionMechanism, ConsistencyPoint, CriuIdentity, CriuImageFile, CriuImageSetV2,
    DestinationLimits, DestinationSpec, EstablishedTcp, FileLockState, FORMAT_VERSION_V2,
    ImageIdentity, LayerIdentity, LogConfigSpec, NamespaceInventory, NamespaceOwnership,
    NamespaceRef, NetworkFacts, NetworkMode, NetworkShape, ParsedManifest, PayloadDescriptor,
    ProcessTreeIdentity, REQUIRED_CRIU_RESTORE_CAPABILITIES, ResourceDescriptor,
    ResourceDisposition, ResourceKind, RestartPolicySpec, RootfsCapabilities, RootfsSnapshot,
    RuntimeIdentityV2, SNAPSHOT_FORMAT_UPPER_TAR_V1, SeccompMode, SecurityContext, StdinIdentity,
    StdinKind, StreamIdentity, StreamKind, StdioIdentity,
};
use super::checkpoint_eligibility::{
    EligibilityFacts, FactBool, LifecycleFact, MountFact, NsOwnershipFact, ProcessOwnershipFact,
    SessionPresence, evaluate,
};
use super::checkpoint_prober::{CriuProbe, CriuProbeError, probe_via_agent};
use super::checkpoint_registry::{CheckpointRegistry, RegistryError};
use crate::daemon::engine::{CheckpointGateError, Engine, Error as EngineError, Spec, random_hex};
use crate::daemon::vmlink::VmLink;
use crate::diag;

/// Why a capture did not produce a published artifact. The `kind`
/// strings are the gRPC-code names the CRI layer maps from (M2.15
/// slice 3); this module stays tonic-free so it is unit-testable with
/// fake agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureError {
    InvalidArgument(String),
    NotFound(String),
    FailedPrecondition(String),
    AlreadyExists(String),
    DeadlineExceeded(String),
    /// Agent link lost or contradictory: resumption may be unconfirmed.
    Unavailable(String),
    Internal(String),
}

impl CaptureError {
    pub fn kind(&self) -> &'static str {
        match self {
            CaptureError::InvalidArgument(_) => "InvalidArgument",
            CaptureError::NotFound(_) => "NotFound",
            CaptureError::FailedPrecondition(_) => "FailedPrecondition",
            CaptureError::AlreadyExists(_) => "AlreadyExists",
            CaptureError::DeadlineExceeded(_) => "DeadlineExceeded",
            CaptureError::Unavailable(_) => "Unavailable",
            CaptureError::Internal(_) => "Internal",
        }
    }
}

impl std::fmt::Display for CaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            CaptureError::InvalidArgument(m)
            | CaptureError::NotFound(m)
            | CaptureError::FailedPrecondition(m)
            | CaptureError::AlreadyExists(m)
            | CaptureError::DeadlineExceeded(m)
            | CaptureError::Unavailable(m)
            | CaptureError::Internal(m) => m,
        };
        write!(f, "{message}")
    }
}

impl std::error::Error for CaptureError {}

/// The agent operations capture needs, behind a trait so tests inject
/// fakes instead of a VM link. Production wraps [`VmLink`].
pub trait CheckpointAgent: Send + Sync {
    fn probe(&self) -> Result<CriuProbe, io::Error>;
    fn facts(&self, engine_id: &str) -> Result<CheckpointFactsReportOwned, io::Error>;
    #[allow(clippy::too_many_arguments)]
    fn capture(
        &self,
        checkpoint_id: &str,
        engine_id: &str,
        root_pid: u32,
        root_starttime: u64,
        timeout: Duration,
        call_timeout: Duration,
    ) -> Result<CheckpointCaptureReportOwned, io::Error>;
    fn file_chunk(
        &self,
        checkpoint_id: &str,
        path: &str,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, io::Error>;
    fn discard(&self, checkpoint_id: &str) -> Result<(), io::Error>;
}

/// Production agent: the VM link to the agent that owns the processes.
pub struct VmCheckpointAgent(pub Arc<VmLink>);

impl CheckpointAgent for VmCheckpointAgent {
    fn probe(&self) -> Result<CriuProbe, io::Error> {
        probe_via_agent(&self.0).map_err(|e| match e {
            CriuProbeError::Agent(io) => io,
        })
    }
    fn facts(&self, engine_id: &str) -> Result<CheckpointFactsReportOwned, io::Error> {
        self.0.checkpoint_facts(engine_id)
    }
    fn capture(
        &self,
        checkpoint_id: &str,
        engine_id: &str,
        root_pid: u32,
        root_starttime: u64,
        timeout: Duration,
        call_timeout: Duration,
    ) -> Result<CheckpointCaptureReportOwned, io::Error> {
        self.0.checkpoint_capture(
            checkpoint_id,
            engine_id,
            root_pid,
            root_starttime,
            timeout,
            call_timeout,
        )
    }
    fn file_chunk(
        &self,
        checkpoint_id: &str,
        path: &str,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, io::Error> {
        self.0.checkpoint_file(checkpoint_id, path, offset, len)
    }
    fn discard(&self, checkpoint_id: &str) -> Result<(), io::Error> {
        self.0.checkpoint_discard(checkpoint_id)
    }
}

/// One resolved capture request (CRI resolution already done by the
/// RPC layer): which container, under the admission gate, with what
/// overall budget.
#[derive(Debug, Clone)]
pub struct CaptureRequest {
    /// CRI id when the container came through CRI, else `None`
    /// (standalone forensic capture by Engine id).
    pub cri_container_id: Option<String>,
    /// Engine key (id or unique prefix) as resolved by the caller;
    /// the gate returns the canonical id.
    pub engine_key: String,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct CaptureOutcome {
    pub checkpoint_id: String,
    pub engine_container_id: String,
    pub criu_file_count: u32,
    pub criu_total_bytes: u64,
}

fn probe_not_ready(probe: &CriuProbe) -> CaptureError {
    CaptureError::FailedPrecondition(format!(
        "CRIU is not ready for checkpoint capture on this host (state {:?}): {}",
        probe.state, probe.detail
    ))
}

fn gate_error(e: CheckpointGateError) -> CaptureError {
    match e {
        CheckpointGateError::NotFound(id) => CaptureError::NotFound(id),
        CheckpointGateError::NotRunning { .. }
        | CheckpointGateError::AlreadyClosed { .. }
        | CheckpointGateError::ActiveActivity { .. } => {
            CaptureError::FailedPrecondition(e.to_string())
        }
        CheckpointGateError::GenerationsExhausted => CaptureError::Internal(e.to_string()),
    }
}

fn ns_fact(code: u8) -> NsOwnershipFact {
    match code {
        checkpoint_ns::OWN => NsOwnershipFact::Own,
        checkpoint_ns::SHARED => NsOwnershipFact::SharedPause,
        checkpoint_ns::HOST => NsOwnershipFact::Host,
        _ => NsOwnershipFact::Unknown,
    }
}

fn manifest_ns(code: u8) -> NamespaceOwnership {
    match code {
        checkpoint_ns::OWN => NamespaceOwnership::Own,
        checkpoint_ns::SHARED => NamespaceOwnership::Shared,
        checkpoint_ns::HOST => NamespaceOwnership::Host,
        _ => NamespaceOwnership::Unknown,
    }
}

fn ns_ref(code: u8) -> NamespaceRef {
    NamespaceRef {
        ownership: manifest_ns(code),
        criu_label: None,
    }
}

fn host_opts_have_devices(spec: &Spec) -> bool {
    let has_entries = |key: &str| {
        spec.host_opts
            .get(key)
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty())
    };
    has_entries("Devices") || has_entries("DeviceRequests")
}

/// Explicit network mode as configured in the Engine spec (G12 fix):
/// the daemon's configured mode is authoritative for the mode fact;
/// the agent's namespace-shape facts are recorded separately and must
/// agree for restore eligibility.
fn network_mode_of(spec: &Spec) -> NetworkMode {
    match spec.network_mode.as_str() {
        "none" => NetworkMode::None,
        "host" => NetworkMode::Host,
        "" | "default" | "bridge" => NetworkMode::Bridge,
        other => match other.strip_prefix("container:") {
            Some(target) => NetworkMode::Container(target.to_string()),
            None => NetworkMode::Custom(other.to_string()),
        },
    }
}

/// File-lock state from CRIU's own verdict plus the agent's
/// stopped-window proof (M2.19 §3.1): a captured `filelocks.img`
/// (CRIU matched a lock to a dumped FD) is `Present` no matter what
/// the proof says — the two evidences must agree on absence, and
/// either one reporting a lock keeps the artifact ineligible.
fn file_lock_state(has_filelocks_img: bool, lock_absence: u8) -> FileLockState {
    if has_filelocks_img {
        FileLockState::Present
    } else if lock_absence == kiri_proto::checkpoint_lock::ABSENT_PROVEN {
        FileLockState::AbsentProven
    } else {
        FileLockState::Unknown
    }
}

fn sampled_stream(kind: u8, inode: u64) -> StreamIdentity {
    let kind = match kind {
        checkpoint_stdio::PIPE => StreamKind::Pipe,
        checkpoint_stdio::DEV_NULL => StreamKind::DevNull,
        checkpoint_stdio::TTY => StreamKind::Tty,
        checkpoint_stdio::ABSENT => StreamKind::Closed,
        checkpoint_stdio::OTHER => StreamKind::Other,
        _ => StreamKind::Unknown,
    };
    StreamIdentity {
        kind,
        pipe_inode: (kind == StreamKind::Pipe && inode != 0).then_some(inode),
    }
}

fn sampled_stdin(kind: u8, inode: u64) -> StdinIdentity {
    let kind = match kind {
        checkpoint_stdio::DEV_NULL => StdinKind::DevNull,
        checkpoint_stdio::ABSENT => StdinKind::Closed,
        checkpoint_stdio::PIPE => StdinKind::Pipe,
        checkpoint_stdio::OTHER => StdinKind::Unsupported,
        _ => StdinKind::Unknown,
    };
    StdinIdentity {
        kind,
        pipe_inode: (kind == StdinKind::Pipe && inode != 0).then_some(inode),
    }
}

/// Builds the eligibility facts from the gated snapshot (sessions,
/// lifecycle, admission), the Engine spec, the agent preflight, and
/// the CRIU probe. Pure aside from those inputs; the evaluator does
/// the policy.
fn build_facts(
    spec: &Spec,
    facts: &CheckpointFactsReportOwned,
    probe: &CriuProbe,
    snapshot: &crate::daemon::engine::CheckpointAdmissionSnapshot,
) -> EligibilityFacts {
    let mut pid_ns = ns_fact(facts.ns_codes[0]);
    if spec.pid_mode == "host" {
        pid_ns = NsOwnershipFact::Host;
    } else if spec.pid_mode.starts_with("container:") {
        pid_ns = NsOwnershipFact::JoinedContainer;
    }
    let mut net_ns = ns_fact(facts.ns_codes[1]);
    if spec.network_mode == "host" {
        net_ns = NsOwnershipFact::Host;
    }
    let tty = spec.tty
        || facts.tty
        || facts.stdin_kind == checkpoint_stdio::TTY
        || facts.stdout_kind == checkpoint_stdio::TTY;
    let init_supervisor =
        spec.init == Some(true) || facts.comm == "kiri-init" || facts.comm == "tini";
    let has_devices = spec.privileged || host_opts_have_devices(spec);

    let mut mounts = Vec::new();
    let etc = checkpoint_mounts::ETC_HOSTNAME
        | checkpoint_mounts::ETC_HOSTS
        | checkpoint_mounts::ETC_RESOLV;
    if facts.mount_flags & etc == etc {
        mounts.push(MountFact::KiriManagedEtc);
    }
    if facts.mount_flags & checkpoint_mounts::RUNTIME_TMPFS != 0 {
        mounts.push(MountFact::RuntimeTmpfs);
    }
    if facts.mount_flags & checkpoint_mounts::BIND != 0
        || !spec.mounts.is_empty()
        || !spec.volumes_from.is_empty()
    {
        mounts.push(MountFact::BindMount);
    }
    if !spec.volumes.is_empty() || !spec.anon_volumes.is_empty() {
        mounts.push(MountFact::VolumeMount);
    }
    if facts.mount_flags & checkpoint_mounts::UNKNOWN != 0 {
        mounts.push(MountFact::UnknownMount);
    }
    let unknown_resource = facts.mount_flags & checkpoint_mounts::UNKNOWN != 0
        || facts.mount_flags & checkpoint_mounts::UPPER_SOCKET != 0
        || facts.mount_flags & checkpoint_mounts::UPPER_MISSING != 0
        || spec.readonly_rootfs;

    let mut facts_eligibility = EligibilityFacts {
        lifecycle: LifecycleFact::Unknown,
        pid_ns,
        net_ns,
        ipc_ns: ns_fact(facts.ns_codes[2]),
        tty: if tty { FactBool::Yes } else { FactBool::No },
        init_supervisor: if init_supervisor {
            FactBool::Yes
        } else {
            FactBool::No
        },
        has_devices: if has_devices {
            FactBool::Yes
        } else {
            FactBool::No
        },
        exec_sessions: SessionPresence::Unknown,
        attach_sessions: SessionPresence::Unknown,
        process_ownership: if facts.exec_count == 0 && facts.state == checkpoint_state::OK {
            ProcessOwnershipFact::Complete
        } else {
            ProcessOwnershipFact::Incomplete
        },
        admission_stable: FactBool::Unknown,
        mounts,
        has_unknown_resource: if unknown_resource {
            FactBool::Yes
        } else {
            FactBool::No
        },
        criu: probe.to_criu_facts(),
        kernel: probe.to_kernel_facts(),
    };
    facts_eligibility.apply_admission_snapshot(snapshot);
    facts_eligibility
}

fn payload_desc(path: &str, size: u64, digest: &str) -> PayloadDescriptor {
    PayloadDescriptor {
        path: path.to_string(),
        size_bytes: size,
        checksum: Checksum {
            algorithm: ChecksumAlgorithm::Sha256,
            digest_hex: digest.to_string(),
        },
    }
}

fn etc_resource(
    id: &str,
    kind: ResourceKind,
    target: &str,
    label: &str,
    path: &str,
    digests: &HashMap<String, (u64, String)>,
) -> Result<ResourceDescriptor, CaptureError> {
    let (size, digest) = digests
        .get(path)
        .ok_or_else(|| CaptureError::Internal(format!("staged payload {path} missing")))?;
    Ok(ResourceDescriptor {
        id: id.to_string(),
        kind,
        required: true,
        disposition: ResourceDisposition::CapturedInArtifact,
        payload: Some(payload_desc(path, *size, digest)),
        mount_target: Some(target.to_string()),
        criu_label: Some(label.to_string()),
    })
}

fn build_resources(
    digests: &HashMap<String, (u64, String)>,
    facts: &CheckpointFactsReportOwned,
) -> Result<Vec<ResourceDescriptor>, CaptureError> {
    let mut resources = vec![
        etc_resource(
            "etc-hostname",
            ResourceKind::EtcHostname,
            "/etc/hostname",
            "hostname",
            "external/etc-hostname",
            digests,
        )?,
        etc_resource(
            "etc-hosts",
            ResourceKind::EtcHosts,
            "/etc/hosts",
            "hosts",
            "external/etc-hosts",
            digests,
        )?,
        etc_resource(
            "etc-resolv-conf",
            ResourceKind::EtcResolvConf,
            "/etc/resolv.conf",
            "resolvconf",
            "external/etc-resolv.conf",
            digests,
        )?,
    ];
    let recreated = |id: &'static str, kind: ResourceKind, required: bool| ResourceDescriptor {
        id: id.to_string(),
        kind,
        required,
        disposition: ResourceDisposition::RecreatedByRuntime,
        payload: None,
        mount_target: None,
        criu_label: None,
    };
    if facts.stdout_kind == checkpoint_stdio::PIPE {
        resources.push(recreated("stdout-pipe", ResourceKind::StdoutPipe, true));
    }
    if facts.stderr_kind == checkpoint_stdio::PIPE {
        resources.push(recreated("stderr-pipe", ResourceKind::StderrPipe, true));
    }
    if facts.stdin_kind == checkpoint_stdio::PIPE {
        resources.push(recreated("stdin-pipe", ResourceKind::StdinPipe, true));
    }
    if facts.mount_flags & checkpoint_mounts::RUNTIME_TMPFS != 0 {
        for (id, target) in [("tmpfs-dev-shm", "/dev/shm"), ("tmpfs-run", "/run")] {
            resources.push(ResourceDescriptor {
                id: id.to_string(),
                kind: ResourceKind::Tmpfs,
                required: false,
                disposition: ResourceDisposition::CapturedByCriu,
                payload: None,
                mount_target: Some(target.to_string()),
                criu_label: None,
            });
        }
    }
    resources.push(ResourceDescriptor {
        id: "namespaces".to_string(),
        kind: ResourceKind::NamespaceReference,
        required: false,
        disposition: ResourceDisposition::CapturedByCriu,
        payload: None,
        mount_target: None,
        criu_label: None,
    });
    resources.push(ResourceDescriptor {
        id: "cgroup-identity".to_string(),
        kind: ResourceKind::CgroupIdentity,
        required: false,
        disposition: ResourceDisposition::RecreatedByRuntime,
        payload: None,
        mount_target: None,
        criu_label: None,
    });
    resources.push(ResourceDescriptor {
        id: "network-state".to_string(),
        kind: ResourceKind::NetworkState,
        required: false,
        disposition: ResourceDisposition::CapturedByCriu,
        payload: None,
        mount_target: None,
        criu_label: None,
    });
    Ok(resources)
}

/// Parses and validates the agent inventory (`path␉size` lines).
fn parse_inventory(lines: &[String]) -> Result<Vec<(String, u64)>, CaptureError> {
    let mut out = Vec::with_capacity(lines.len());
    let mut seen = std::collections::HashSet::new();
    for line in lines {
        let Some((path, size)) = line.split_once('\t') else {
            return Err(CaptureError::Internal(format!(
                "agent inventory line is malformed: {line:?}"
            )));
        };
        super::checkpoint::validate_artifact_relative_path("inventory path", path)
            .map_err(|e| CaptureError::Internal(format!("agent inventory path {path:?}: {e}")))?;
        if !(path.starts_with("criu/")
            || path.starts_with("rootfs/")
            || path.starts_with("external/"))
        {
            return Err(CaptureError::Internal(format!(
                "agent inventory path {path:?} is outside the artifact components"
            )));
        }
        if path == "dump.log" {
            return Err(CaptureError::Internal(
                "agent inventory contains the dump log".to_string(),
            ));
        }
        let size: u64 = size.trim().parse().map_err(|_| {
            CaptureError::Internal(format!("agent inventory size for {path:?} is not a number"))
        })?;
        if !seen.insert(path.to_string()) {
            return Err(CaptureError::Internal(format!(
                "agent inventory duplicates {path:?}"
            )));
        }
        out.push((path.to_string(), size));
    }
    for required in [
        "rootfs/upper.tar",
        "external/etc-hostname",
        "external/etc-hosts",
        "external/etc-resolv.conf",
    ] {
        if !seen.contains(required) {
            return Err(CaptureError::Internal(format!(
                "agent inventory is missing required payload {required}"
            )));
        }
    }
    if !seen.iter().any(|p| p.starts_with("criu/")) {
        return Err(CaptureError::Internal(
            "agent inventory contains no CRIU images".to_string(),
        ));
    }
    Ok(out)
}

pub(crate) fn origin_instance_id(store_root: &Path) -> Result<String, CaptureError> {
    let path = store_root.join("checkpoint-instance-id");
    let valid = |id: &str| {
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    let read_existing = |path: &Path| -> Option<String> {
        let text = std::fs::read_to_string(path).ok()?;
        let id = text.trim();
        valid(id).then(|| id.to_string())
    };
    if let Some(id) = read_existing(&path) {
        return Ok(id);
    }
    let id = random_hex(32);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    match opts.open(&path) {
        Ok(mut file) => {
            use std::io::Write as _;
            file.write_all(id.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .map_err(|e| CaptureError::Internal(format!("writing instance id: {e}")))?;
            file.sync_all()
                .map_err(|e| CaptureError::Internal(format!("syncing instance id: {e}")))?;
            Ok(id)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => read_existing(&path)
            .ok_or_else(|| CaptureError::Internal("instance id file is unreadable".to_string())),
        Err(e) => Err(CaptureError::Internal(format!("creating instance id: {e}"))),
    }
}

fn unix_ns_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn ensure_time(deadline: Instant) -> Result<(), CaptureError> {
    if Instant::now() >= deadline {
        Err(CaptureError::DeadlineExceeded(
            "checkpoint timed out".to_string(),
        ))
    } else {
        Ok(())
    }
}

/// Runs the full daemon-side capture transaction. See the module
/// docs for the invariants; the CRI RPC layer maps
/// [`CaptureError`] to gRPC status codes.
pub fn capture_checkpoint(
    engine: &Engine,
    registry: &Arc<CheckpointRegistry>,
    agent: &dyn CheckpointAgent,
    request: &CaptureRequest,
) -> Result<CaptureOutcome, CaptureError> {
    let deadline = Instant::now() + request.timeout;
    let _awake = engine.hold_awake();

    // Probe first: it describes CRIU on the agent kernel, not the
    // container, so it must not hold the admission gate.
    let probe = agent
        .probe()
        .map_err(|e| CaptureError::Unavailable(format!("CRIU probe via agent failed: {e}")))?;
    if probe.state != super::checkpoint_prober::CriuProbeState::Ready {
        return Err(probe_not_ready(&probe));
    }

    // Admission gate + authoritative snapshot, held across capture and
    // publication. Session facts below come only from this snapshot.
    let (guard, snapshot) = engine
        .acquire_checkpoint_gate(&request.engine_key)
        .map_err(gate_error)?;
    let engine_id = snapshot.container_id.clone();

    let (spec, layers_top_first) =
        engine
            .checkpoint_container_spec(&engine_id)
            .map_err(|e| match e {
                EngineError::NotFound(m) => CaptureError::NotFound(m),
                other => {
                    CaptureError::Internal(format!("reading container spec failed: {other:?}"))
                }
            })?;

    ensure_time(deadline)?;
    let facts = agent.facts(&engine_id).map_err(|e| {
        CaptureError::Unavailable(format!("checkpoint preflight via agent failed: {e}"))
    })?;
    if facts.state == checkpoint_state::NOT_FOUND {
        return Err(CaptureError::NotFound(format!(
            "container {engine_id} has no live process in the agent: {}",
            facts.detail
        )));
    }
    if facts.state != checkpoint_state::OK {
        return Err(CaptureError::Internal(format!(
            "checkpoint preflight failed: {}",
            facts.detail
        )));
    }

    let eligibility = build_facts(&spec, &facts, &probe, &snapshot);
    let outcome = evaluate(&eligibility);
    if let Err(e) = outcome.ensure_eligible() {
        return Err(CaptureError::FailedPrecondition(format!(
            "container {} is not eligible for checkpoint capture: {}",
            &engine_id[..engine_id.len().min(12)],
            e
        )));
    }

    // Agent capture. From here the original tree may be stopped inside
    // the agent; the agent resumes and verifies before it replies.
    let checkpoint_id = format!("ckpt-{}", random_hex(10));
    let agent_timeout = deadline.saturating_duration_since(Instant::now());
    if agent_timeout.is_zero() {
        return Err(CaptureError::DeadlineExceeded(
            "checkpoint timed out before capture".to_string(),
        ));
    }
    // The channel wait exceeds the agent's own bound so its reply
    // (sent after resumption) precedes any transport timeout.
    let call_timeout = agent_timeout + Duration::from_secs(60);
    let report = match agent.capture(
        &checkpoint_id,
        &engine_id,
        facts.root_pid,
        facts.root_starttime,
        agent_timeout,
        call_timeout,
    ) {
        Ok(report) => report,
        Err(e) => {
            let _ = agent.discard(&checkpoint_id);
            return Err(CaptureError::Internal(format!(
                "checkpoint capture via agent failed; agent link lost — \
                 original container resumption is owned by the agent-side \
                 resume watchdog and cannot be confirmed to the daemon: {e}"
            )));
        }
    };
    if !report.resumed {
        let _ = agent.discard(&checkpoint_id);
        return Err(CaptureError::Internal(format!(
            "checkpoint capture failed and original container resumption \
             could not be confirmed (state {}): {}",
            report.state, report.detail
        )));
    }
    if report.state != checkpoint_state::OK {
        let _ = agent.discard(&checkpoint_id);
        return Err(match report.state {
            checkpoint_state::TIMED_OUT => CaptureError::DeadlineExceeded(format!(
                "checkpoint capture timed out: {}",
                report.detail
            )),
            checkpoint_state::IDENTITY_CHANGED => CaptureError::FailedPrecondition(format!(
                "container identity changed before capture: {}",
                report.detail
            )),
            checkpoint_state::NOT_FOUND => CaptureError::NotFound(format!(
                "container process not found in agent: {}",
                report.detail
            )),
            checkpoint_state::CRIU_FAILED => {
                CaptureError::Internal(format!("CRIU dump failed: {}", report.detail))
            }
            checkpoint_state::SNAPSHOT_FAILED => {
                CaptureError::Internal(format!("rootfs snapshot failed: {}", report.detail))
            }
            _ => CaptureError::Internal(format!(
                "checkpoint capture failed (state {}): {}",
                report.state, report.detail
            )),
        });
    }

    // Pull the staged payloads into registry staging, verifying size
    // against the inventory and hashing incrementally. Any failure
    // discards staging; the container was already resumed agent-side.
    let inventory = match parse_inventory(&report.inventory) {
        Ok(v) => v,
        Err(e) => {
            let _ = agent.discard(&checkpoint_id);
            return Err(e);
        }
    };
    let staged = registry
        .begin_publication(&checkpoint_id)
        .map_err(registry_error)?;
    let pull = pull_inventory(agent, &staged, &checkpoint_id, &inventory, deadline);
    let digests = match pull {
        Ok(d) => d,
        Err(e) => {
            let _ = registry.discard_staging(&checkpoint_id);
            let _ = agent.discard(&checkpoint_id);
            return Err(e);
        }
    };
    let (criu_count, criu_total) = digests
        .iter()
        .filter(|(path, _)| path.starts_with("criu/"))
        .fold((0u32, 0u64), |(c, t), (_, (size, _))| (c + 1, t + size));

    // Manifest from daemon-held facts + pull-verified digests. The
    // layer order is image-manifest order: Engine `Container.layers`
    // is top-first, so reverse it (its construction is `image.layers`
    // reversed at create).
    let mut layer_digests: Vec<String> = layers_top_first.clone();
    layer_digests.reverse();
    let diff_ids = engine.store.diff_ids();
    let layers: Vec<LayerIdentity> = layer_digests
        .iter()
        .map(|digest| LayerIdentity {
            digest: digest.clone(),
            diff_id: diff_ids.get(digest),
        })
        .collect();
    let (upper_size, upper_digest) = digests
        .get("rootfs/upper.tar")
        .cloned()
        .ok_or_else(|| CaptureError::Internal("upper.tar missing after pull".to_string()))?;
    let version = probe
        .version
        .ok_or_else(|| CaptureError::Internal("probe reported no CRIU version".to_string()))?;
    let mut capabilities: Vec<String> = Vec::new();
    if probe.external_mounts == FactBool::Yes {
        capabilities.push("external-mounts".to_string());
    }
    if probe.inherit_fd_restore == FactBool::Yes {
        capabilities.push("inherit-fd".to_string());
    }
    if probe.ptrace_collection == FactBool::Yes {
        capabilities.push("ptrace-collection".to_string());
    }
    if probe.freeze_cgroup_collection == FactBool::Yes {
        capabilities.push("freeze-cgroup-collection".to_string());
    }
    let origin_instance_id = match origin_instance_id(engine.store.root()) {
        Ok(id) => id,
        Err(e) => {
            let _ = registry.discard_staging(&checkpoint_id);
            let _ = agent.discard(&checkpoint_id);
            return Err(e);
        }
    };
    // V2 facts. Stdio/security/network-shape/TCP facts come from the
    // agent's stopped-window sample in the capture report (never raw
    // env/argv values in any log or error here); the destination spec
    // and network mode come from the daemon-held Engine spec sampled
    // under the admission gate.
    let sampled_tty = report.sampled_stdin_kind == checkpoint_stdio::TTY
        || report.sampled_stdout_kind == checkpoint_stdio::TTY
        || report.sampled_stderr_kind == checkpoint_stdio::TTY;
    let tty = spec.tty || facts.tty || sampled_tty;
    let mut criu_files: Vec<CriuImageFile> = digests
        .iter()
        .filter(|(path, _)| path.starts_with("criu/"))
        .map(|(path, (size, digest))| CriuImageFile {
            path: path.clone(),
            size_bytes: *size,
            sha256: digest.clone(),
        })
        .collect();
    criu_files.sort_by(|a, b| a.path.cmp(&b.path));
    // File-lock evidence (M2.19 §3.1): a captured filelocks.img
    // proves presence regardless of the agent proof; otherwise the
    // agent's stopped-window absence proof (complete FD inventory ×
    // global /proc/locks) may prove absence. Everything else stays
    // `unknown` — never a guessed absence.
    let file_locks = file_lock_state(
        digests.contains_key("criu/filelocks.img"),
        report.lock_absence,
    );
    let mut argv: Vec<String> = spec.entrypoint.clone();
    argv.extend(spec.cmd.iter().cloned());
    let resources = match build_resources(&digests, &facts) {
        Ok(r) => r,
        Err(e) => {
            let _ = registry.discard_staging(&checkpoint_id);
            let _ = agent.discard(&checkpoint_id);
            return Err(e);
        }
    };
    let mut manifest = CheckpointManifestV2 {
        format_version: FORMAT_VERSION_V2,
        checkpoint_id: checkpoint_id.clone(),
        origin_instance_id,
        container_id: request
            .cri_container_id
            .clone()
            .unwrap_or_else(|| engine_id.clone()),
        engine_container_id: Some(engine_id.clone()),
        cri_container_id: request.cri_container_id.clone(),
        created_at_unix_ns: unix_ns_now(),
        runtime: RuntimeIdentityV2 {
            kiri_version: env!("CARGO_PKG_VERSION").to_string(),
            build_id: format!(
                "kiri-{}-proto{}",
                env!("CARGO_PKG_VERSION"),
                kiri_proto::PROTOCOL
            ),
            capture_agent_protocol: kiri_proto::PROTOCOL,
        },
        criu: CriuIdentity {
            version: version.to_string(),
            build_capabilities: capabilities,
        },
        kernel_release: probe.kernel_release.clone().ok_or_else(|| {
            CaptureError::Internal("probe reported no kernel release".to_string())
        })?,
        architecture: probe
            .architecture
            .clone()
            .ok_or_else(|| CaptureError::Internal("probe reported no architecture".to_string()))?,
        cgroup_mode: super::checkpoint::CgroupMode::V2,
        process_tree: ProcessTreeIdentity {
            root_pid_in_ns: 1,
            host_pid_at_capture: Some(facts.root_pid),
            process_count: Some(report.tree_count),
        },
        namespaces: NamespaceInventory {
            pid: ns_ref(facts.ns_codes[0]),
            net: ns_ref(facts.ns_codes[1]),
            ipc: ns_ref(facts.ns_codes[2]),
            mnt: ns_ref(facts.ns_codes[3]),
            uts: ns_ref(facts.ns_codes[4]),
            cgroup: ns_ref(facts.ns_codes[5]),
            user: ns_ref(facts.ns_codes[6]),
        },
        capture: CaptureInfo {
            mode: CaptureMode::LeaveStopped,
            collection: CollectionMechanism::Ptrace,
            consistency_point: ConsistencyPoint::LeaveStopped,
        },
        image: ImageIdentity {
            image_ref: spec.image.clone(),
            image_id: spec.image_id.clone(),
            layers,
        },
        rootfs: RootfsSnapshot {
            snapshot_format: SNAPSHOT_FORMAT_UPPER_TAR_V1.to_string(),
            upper_archive: payload_desc("rootfs/upper.tar", upper_size, &upper_digest),
            lower_layer_digests: layer_digests,
            capabilities: RootfsCapabilities {
                xattrs: true,
                hardlinks: true,
                sparse: true,
                symlinks: true,
                whiteouts: true,
                numeric_owners: true,
            },
        },
        criu_images: CriuImageSetV2 {
            path: super::checkpoint::CRIU_DIR.to_string(),
            total_size_bytes: criu_total,
            file_count: criu_count,
            files: criu_files,
        },
        resources,
        stdio: StdioIdentity {
            stdin: sampled_stdin(report.sampled_stdin_kind, report.stdin_inode),
            stdout: sampled_stream(report.sampled_stdout_kind, report.stdout_inode),
            stderr: sampled_stream(report.sampled_stderr_kind, report.stderr_inode),
            tty,
        },
        destination_spec: DestinationSpec {
            argv,
            env: spec.env.clone(),
            // Engine records an unset working directory as "" (image
            // default); the destination record carries the effective
            // absolute cwd a restored container would start in.
            cwd: if spec.cwd.is_empty() {
                "/".to_string()
            } else {
                spec.cwd.clone()
            },
            user: spec.user.clone(),
            hostname: spec.hostname.clone(),
            domainname: spec.domainname.clone(),
            limits: DestinationLimits {
                memory_max_bytes: spec.limits.memory_max,
                cpu_quota: spec.limits.cpu_quota,
                cpu_period: spec.limits.cpu_period,
                cpu_weight: spec.limits.cpu_weight,
                pids_max: spec.limits.pids_max,
                shm_size: spec.limits.shm_size,
                memory_swap: spec.limits.memory_swap,
                nano_cpus: spec.limits.nano_cpus,
                cpu_shares: spec.limits.cpu_shares,
            },
            restart_policy: RestartPolicySpec {
                name: spec.restart.name.clone(),
                max_retries: spec.restart.max_retries,
            },
            tty,
            open_stdin: spec.open_stdin,
            privileged: spec.privileged,
            caps: spec.caps,
            cap_add: spec.cap_add.clone(),
            cap_drop: spec.cap_drop.clone(),
            security_opt: spec.security_opt.clone(),
            log_config: LogConfigSpec {
                kind: spec.log_config.kind.clone(),
                config: spec.log_config.config.clone(),
            },
            stop_signal: spec.stop_signal,
            stop_timeout_s: spec.stop_timeout,
            readonly_rootfs: spec.readonly_rootfs,
            pid_mode: spec.pid_mode.clone(),
            init: spec.init,
        },
        security: SecurityContext {
            uid: report.sec_uid,
            gid: report.sec_gid,
            supplementary_gids: report.sec_groups.clone(),
            cap_effective: report.sec_cap_eff,
            cap_permitted: report.sec_cap_prm,
            cap_inheritable: report.sec_cap_inh,
            cap_bounding: report.sec_cap_bnd,
            cap_ambient: report.sec_cap_amb,
            no_new_privs: report.sec_no_new_privs,
            seccomp_mode: report.sec_seccomp_mode.map(|mode| match mode {
                checkpoint_sec::SECCOMP_DISABLED => SeccompMode::Disabled,
                checkpoint_sec::SECCOMP_STRICT => SeccompMode::Strict,
                _ => SeccompMode::Filter,
            }),
            seccomp_filter_count: report.sec_seccomp_filters,
            apparmor_label: report.apparmor_label.clone(),
            selinux_label: report.selinux_label.clone(),
        },
        network: NetworkFacts {
            mode: network_mode_of(&spec),
            shape: NetworkShape {
                netns_ownership: manifest_ns(facts.ns_codes[1]),
                interface_count: report.net_interface_count,
                loopback_only: report.net_loopback_only,
                established_tcp: match report.established_tcp {
                    checkpoint_tcp::PRESENT => EstablishedTcp::Present,
                    checkpoint_tcp::ABSENT_PROVEN => EstablishedTcp::AbsentProven,
                    _ => EstablishedTcp::Unknown,
                },
            },
        },
        file_locks,
        required_criu_restore_capabilities: REQUIRED_CRIU_RESTORE_CAPABILITIES
            .iter()
            .map(|s| s.to_string())
            .collect(),
        eligibility: super::checkpoint::RestoreEligibility {
            policy_version: super::checkpoint::RESTORE_POLICY_VERSION,
            eligible: true,
            reasons: Vec::new(),
        },
        state: ArtifactState::Complete,
    };
    manifest.eligibility = manifest.restore_eligibility();

    let receipt = match staged.commit(ParsedManifest::V2(manifest)) {
        Ok(receipt) => receipt,
        Err(e) => {
            // Commit errors before the rename leave staging intact;
            // discard it so no partial artifact is discoverable. (A
            // `parent_synced == false` outcome is not an error — see
            // the receipt handling below — and never deletes.)
            let _ = registry.discard_staging(&checkpoint_id);
            let _ = agent.discard(&checkpoint_id);
            return Err(match e {
                RegistryError::AlreadyExists(m) => CaptureError::AlreadyExists(m),
                other => CaptureError::Internal(format!("publishing checkpoint failed: {other}")),
            });
        }
    };
    if !receipt.parent_synced {
        diag::warn!(
            "checkpoint published but parent sync failed; artifact is committed",
            checkpoint_id = &checkpoint_id
        );
    }
    if let Err(e) = agent.discard(&checkpoint_id) {
        diag::warn!(
            "agent capture staging discard failed",
            checkpoint_id = &checkpoint_id,
            error = format!("{e}")
        );
    }
    // The gate is released only now: publication succeeded and the
    // original container was verified resumed by the agent.
    drop(guard);
    Ok(CaptureOutcome {
        checkpoint_id,
        engine_container_id: engine_id,
        criu_file_count: criu_count,
        criu_total_bytes: criu_total,
    })
}

fn registry_error(e: RegistryError) -> CaptureError {
    match e {
        RegistryError::AlreadyExists(m) => CaptureError::AlreadyExists(m),
        RegistryError::NotFound(m) => CaptureError::NotFound(m),
        other => CaptureError::Internal(format!("checkpoint registry failed: {other}")),
    }
}

fn pull_inventory(
    agent: &dyn CheckpointAgent,
    staged: &super::checkpoint_registry::StagedPublication,
    checkpoint_id: &str,
    inventory: &[(String, u64)],
    deadline: Instant,
) -> Result<HashMap<String, (u64, String)>, CaptureError> {
    let mut digests: HashMap<String, (u64, String)> = HashMap::new();
    for (path, expected_size) in inventory {
        ensure_time(deadline)?;
        let mut writer = staged.begin_payload_write(path).map_err(registry_error)?;
        let mut offset: u64 = 0;
        loop {
            ensure_time(deadline)?;
            if offset >= *expected_size {
                break;
            }
            let want = (*expected_size - offset).min(60 * 1024) as u32;
            let chunk = agent
                .file_chunk(checkpoint_id, path, offset, want)
                .map_err(|e| {
                    CaptureError::Unavailable(format!("pulling checkpoint file {path}: {e}"))
                })?;
            if chunk.is_empty() {
                break;
            }
            if chunk.len() as u64 > *expected_size - offset {
                return Err(CaptureError::Internal(format!(
                    "agent sent more than the inventory size for {path}"
                )));
            }
            writer.write_chunk(&chunk).map_err(registry_error)?;
            offset += chunk.len() as u64;
        }
        let (counted, digest) = writer.finish().map_err(registry_error)?;
        if counted != *expected_size {
            return Err(CaptureError::Internal(format!(
                "pulled {path} is {counted} bytes, inventory records {expected_size}"
            )));
        }
        digests.insert(path.clone(), (counted, digest));
    }
    Ok(digests)
}

// ---- CRI RPC layer (M2.15 slice 3) -------------------------------------------

/// CRI `timeout` default when the caller sends 0 (cri-api: "timeout of
/// zero means to use the CRI default").
pub(crate) const DEFAULT_CAPTURE_TIMEOUT: Duration = Duration::from_secs(120);
/// Hard bound for one capture operation. Kept below the agent link's
/// 600 s long-call ceiling so the agent's own nearer deadline always
/// produces a reply (with verified resumption) before transport
/// timeouts can disconnect the VM link.
pub(crate) const MAX_CAPTURE_TIMEOUT: Duration = Duration::from_secs(540);

/// Resolves the effective capture budget from the CRI `timeout` field
/// and an optional caller gRPC deadline. Deterministic: negative and
/// over-maximum field values are `InvalidArgument`, never clamped
/// silently.
pub(crate) fn resolve_timeout(
    field_secs: i64,
    grpc_timeout: Option<Duration>,
) -> Result<Duration, CaptureError> {
    if field_secs < 0 {
        return Err(CaptureError::InvalidArgument(format!(
            "timeout must not be negative (got {field_secs})"
        )));
    }
    let field = if field_secs == 0 {
        DEFAULT_CAPTURE_TIMEOUT
    } else {
        Duration::from_secs(field_secs as u64)
    };
    if field > MAX_CAPTURE_TIMEOUT {
        return Err(CaptureError::InvalidArgument(format!(
            "timeout of {field_secs}s exceeds the maximum supported {}s",
            MAX_CAPTURE_TIMEOUT.as_secs()
        )));
    }
    Ok(match grpc_timeout {
        Some(grpc) if grpc < field => grpc,
        _ => field,
    })
}

/// Parses a gRPC `grpc-timeout` header value (`<int><unit>`, units
/// H/M/S/m/u/n per the gRPC wire spec). Tonic 0.14 exposes no
/// server-side deadline getter, so the trait delegate reads the
/// header itself; unparsable values are ignored (no deadline bound).
pub(crate) fn parse_grpc_timeout_header(value: &str) -> Option<Duration> {
    let (digits, unit) = value.split_at(value.len().checked_sub(1)?);
    let amount: u64 = digits.parse().ok()?;
    let nanos = match unit {
        "H" => amount.checked_mul(3_600_000_000_000)?,
        "M" => amount.checked_mul(60_000_000_000)?,
        "S" => amount.checked_mul(1_000_000_000)?,
        "m" => amount.checked_mul(1_000_000)?,
        "u" => amount.checked_mul(1_000)?,
        "n" => amount,
        _ => return None,
    };
    Some(Duration::from_nanos(nanos))
}

/// Validates the CRI `location` export target before any capture work:
/// required, absolute, parent directory exists and is a plain
/// directory (canonicalized, so a symlinked parent cannot redirect
/// the write), plain final filename, and the target must not exist
/// (no-replace: a checkpoint export never overwrites a caller file).
pub(crate) fn validate_export_location(location: &str) -> Result<PathBuf, CaptureError> {
    if location.trim().is_empty() {
        return Err(CaptureError::InvalidArgument(
            "location is required: CheckpointContainer writes the checkpoint archive to this path"
                .to_string(),
        ));
    }
    let path = Path::new(location);
    if !path.is_absolute() {
        return Err(CaptureError::InvalidArgument(format!(
            "location {location:?} must be an absolute path"
        )));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| {
            !n.is_empty()
                && *n != "."
                && *n != ".."
                && n.len() <= 255
                && !n.contains('/')
                && !n.contains('\\')
                && !n.chars().any(|c| c.is_control())
        })
        .ok_or_else(|| {
            CaptureError::InvalidArgument(format!(
                "location {location:?} must end in a plain file name"
            ))
        })?
        .to_string();
    let parent = path.parent().ok_or_else(|| {
        CaptureError::InvalidArgument(format!("location {location:?} has no parent directory"))
    })?;
    let parent_md = parent.symlink_metadata().map_err(|e| {
        CaptureError::InvalidArgument(format!(
            "location parent {} does not exist or is not accessible: {e}",
            parent.display()
        ))
    })?;
    if parent_md.file_type().is_symlink() || !parent_md.is_dir() {
        return Err(CaptureError::InvalidArgument(format!(
            "location parent {} is not a plain directory",
            parent.display()
        )));
    }
    let canonical_parent = parent.canonicalize().map_err(|e| {
        CaptureError::InvalidArgument(format!(
            "location parent {} cannot be resolved: {e}",
            parent.display()
        ))
    })?;
    let target = canonical_parent.join(&file_name);
    if target.symlink_metadata().is_ok() {
        return Err(CaptureError::AlreadyExists(format!(
            "checkpoint location {} already exists; refusing to overwrite",
            target.display()
        )));
    }
    Ok(target)
}

/// Exports a published artifact as a tar archive at `location`
/// (containerd's `CheckpointContainer` shape: a tar of the checkpoint
/// directory, `0600`). Written to a sibling temp file, synced, then
/// hard-linked into place — link failure (`AlreadyExists`) proves the
/// no-replace property against a racing creator. Export is a copy of
/// the validated internal artifact; the registry layout is unchanged.
///
/// The export holds a registry read lease for its whole duration:
/// concurrent deletion/quarantine of the artifact is refused while
/// files are being read, so an export can never tar a half-removed
/// tree. Acquiring the lease also fully validates the artifact.
pub(crate) fn export_artifact(
    registry: &CheckpointRegistry,
    checkpoint_id: &str,
    location: &Path,
    deadline: Instant,
) -> Result<(), CaptureError> {
    ensure_time(deadline).map_err(|_| {
        CaptureError::DeadlineExceeded(
            "checkpoint was published but the export exceeded the timeout".to_string(),
        )
    })?;
    let _lease = registry
        .acquire_lease(checkpoint_id)
        .map_err(registry_error)?;
    let artifact_root = registry.root().join(checkpoint_id);
    export_artifact_leased(&artifact_root, location, deadline)
}

/// The export core: caller must hold the artifact (registry lease or
/// an equivalent guarantee the tree cannot be deleted mid-read).
/// Descriptor-relative and no-follow on Unix (below): enumeration,
/// stat, and open failures all propagate — an archive is never
/// reported complete after silently omitting a file, and symlinks or
/// special files in the artifact refuse the export outright.
pub(crate) fn export_artifact_leased(
    artifact_root: &Path,
    location: &Path,
    deadline: Instant,
) -> Result<(), CaptureError> {
    ensure_time(deadline).map_err(|_| {
        CaptureError::DeadlineExceeded(
            "checkpoint was published but the export exceeded the timeout".to_string(),
        )
    })?;
    let parent = location
        .parent()
        .ok_or_else(|| CaptureError::Internal("export location has no parent".to_string()))?;
    let temp = parent.join(format!(
        ".kiri-checkpoint-export-{}-{}.tmp",
        std::process::id(),
        random_hex(6)
    ));
    let write_tar = |temp: &Path| -> Result<(), CaptureError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(temp)
            .map_err(|e| CaptureError::Internal(format!("export temp create: {e}")))?;
        {
            let mut builder = tar::Builder::new(&mut file);
            builder.follow_symlinks(false);
            append_artifact_tree(artifact_root, &mut builder, deadline)?;
            builder
                .finish()
                .map_err(|e| CaptureError::Internal(format!("export tar finish: {e}")))?;
        }
        file.sync_all()
            .map_err(|e| CaptureError::Internal(format!("export sync: {e}")))
    };
    if let Err(e) = write_tar(&temp) {
        let _ = std::fs::remove_file(&temp);
        return Err(e);
    }
    match std::fs::hard_link(&temp, location) {
        Ok(()) => {
            let _ = std::fs::remove_file(&temp);
            // Parent sync makes the export name durable; failure here
            // is reported (the archive exists and is complete).
            let dir = std::fs::File::open(parent)
                .map_err(|e| CaptureError::Internal(format!("export parent open: {e}")))?;
            dir.sync_all()
                .map_err(|e| CaptureError::Internal(format!("export parent sync: {e}")))?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&temp);
            Err(CaptureError::AlreadyExists(format!(
                "checkpoint location {} already exists; refusing to overwrite",
                location.display()
            )))
        }
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            Err(CaptureError::Internal(format!(
                "export link into place failed: {e}"
            )))
        }
    }
}

/// Appends every regular file of the artifact tree, in deterministic
/// per-directory sorted order.
#[cfg(unix)]
fn append_artifact_tree<W: io::Write>(
    artifact_root: &Path,
    builder: &mut tar::Builder<W>,
    deadline: Instant,
) -> Result<(), CaptureError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(artifact_root)
        .map_err(|e| {
            CaptureError::Internal(format!(
                "export open artifact {}: {e}",
                artifact_root.display()
            ))
        })?;
    append_dir(&root, Path::new(""), builder, deadline)
}

#[cfg(unix)]
fn append_dir<W: io::Write>(
    dir: &std::fs::File,
    rel_dir: &Path,
    builder: &mut tar::Builder<W>,
    deadline: Instant,
) -> Result<(), CaptureError> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStringExt as _;
    let mut names = export_read_dir_names(dir)?;
    names.sort();
    for name in names {
        if name == b"." || name == b".." {
            continue;
        }
        ensure_time(deadline).map_err(|_| {
            CaptureError::DeadlineExceeded("checkpoint export exceeded the timeout".to_string())
        })?;
        let shown = String::from_utf8_lossy(&name).into_owned();
        let child_rel = rel_dir.join(std::ffi::OsString::from_vec(name.clone()));
        let cname = std::ffi::CString::new(name)
            .map_err(|_| CaptureError::Internal(format!("export entry {shown:?} contains NUL")))?;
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
            return Err(CaptureError::Internal(format!(
                "export stat {}: {}",
                child_rel.display(),
                io::Error::last_os_error()
            )));
        }
        let open_child = |flags: libc::c_int| -> Result<std::fs::File, CaptureError> {
            // SAFETY: NUL-terminated name relative to our descriptor.
            let fd = unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags) };
            if fd < 0 {
                return Err(CaptureError::Internal(format!(
                    "export open {}: {}",
                    child_rel.display(),
                    io::Error::last_os_error()
                )));
            }
            // SAFETY: fresh owned descriptor from openat.
            Ok(unsafe { std::fs::File::from_raw_fd(fd) })
        };
        match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                let sub = open_child(
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )?;
                append_dir(&sub, &child_rel, builder, deadline)?;
            }
            libc::S_IFREG => {
                // O_NONBLOCK guards the stat/open race (a swap to a
                // FIFO must never block the export); the opened
                // descriptor is re-verified regular before reading.
                let mut input = open_child(
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )?;
                let opened = input.metadata().map_err(|e| {
                    CaptureError::Internal(format!("export stat {}: {e}", child_rel.display()))
                })?;
                if !opened.is_file() {
                    return Err(CaptureError::Internal(format!(
                        "published artifact entry {} is not a regular file",
                        child_rel.display()
                    )));
                }
                builder.append_file(&child_rel, &mut input).map_err(|e| {
                    CaptureError::Internal(format!("export tar {}: {e}", child_rel.display()))
                })?;
            }
            libc::S_IFLNK => {
                return Err(CaptureError::Internal(format!(
                    "published artifact entry {} is a symlink; refusing to export",
                    child_rel.display()
                )));
            }
            _ => {
                return Err(CaptureError::Internal(format!(
                    "published artifact entry {} is not a regular file",
                    child_rel.display()
                )));
            }
        }
    }
    Ok(())
}

/// Entry names of a pinned directory descriptor via `fdopendir` on a
/// duplicate (the original descriptor stays usable for openat).
/// Any readdir failure (errno set at end-of-stream) propagates.
#[cfg(unix)]
fn export_read_dir_names(dir: &std::fs::File) -> Result<Vec<Vec<u8>>, CaptureError> {
    use std::os::fd::IntoRawFd as _;
    let dup = dir
        .try_clone()
        .map_err(|e| CaptureError::Internal(format!("export scan duplicate descriptor: {e}")))?;
    let fd = dup.into_raw_fd();
    // SAFETY: fdopendir takes ownership of the duplicate descriptor.
    let dirp = unsafe { libc::fdopendir(fd) };
    if dirp.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: still ours on failure; close it.
        unsafe { libc::close(fd) };
        return Err(CaptureError::Internal(format!(
            "export scan fdopendir: {err}"
        )));
    }
    let mut names = Vec::new();
    loop {
        // SAFETY: dirp is a live DIR stream; errno is cleared before
        // each call so a NULL return with errno==0 is end-of-stream.
        unsafe { *libc::__errno_location() = 0 };
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            // SAFETY: DIR stream still owned by us.
            unsafe { libc::closedir(dirp) };
            if errno != 0 {
                return Err(CaptureError::Internal(format!(
                    "export scan readdir: errno {errno}"
                )));
            }
            break;
        }
        // SAFETY: d_name is a NUL-terminated name in the dirent.
        let name = unsafe {
            std::ffi::CStr::from_ptr((*ent).d_name.as_ptr())
                .to_bytes()
                .to_vec()
        };
        names.push(name);
    }
    Ok(names)
}

/// Non-Unix fallback (the CRI tree is Linux-only in production):
/// strict path walk with propagated iterator errors and symlinks
/// refused by metadata. Kept semantically identical to the Unix
/// walk minus descriptor-relative pinning.
#[cfg(not(unix))]
fn append_artifact_tree<W: io::Write>(
    artifact_root: &Path,
    builder: &mut tar::Builder<W>,
    deadline: Instant,
) -> Result<(), CaptureError> {
    let mut entries: Vec<PathBuf> = Vec::new();
    let mut stack = vec![artifact_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let read = std::fs::read_dir(&dir)
            .map_err(|e| CaptureError::Internal(format!("export scan {}: {e}", dir.display())))?;
        for entry in read {
            let entry = entry.map_err(|e| {
                CaptureError::Internal(format!("export scan {}: {e}", dir.display()))
            })?;
            let path = entry.path();
            let md = path.symlink_metadata().map_err(|e| {
                CaptureError::Internal(format!("export scan {}: {e}", path.display()))
            })?;
            if md.file_type().is_symlink() || (!md.is_dir() && !md.is_file()) {
                return Err(CaptureError::Internal(format!(
                    "published artifact entry {} is not a plain file or directory; refusing to export",
                    path.display()
                )));
            } else if md.is_dir() {
                stack.push(path);
            } else {
                entries.push(path);
            }
        }
    }
    entries.sort();
    for path in &entries {
        ensure_time(deadline).map_err(|_| {
            CaptureError::DeadlineExceeded("checkpoint export exceeded the timeout".to_string())
        })?;
        let rel = path
            .strip_prefix(artifact_root)
            .map_err(|_| CaptureError::Internal("export entry escapes artifact".to_string()))?;
        let mut input = std::fs::File::open(path)
            .map_err(|e| CaptureError::Internal(format!("export read {}: {e}", path.display())))?;
        builder
            .append_file(rel, &mut input)
            .map_err(|e| CaptureError::Internal(format!("export tar: {e}")))?;
    }
    Ok(())
}

/// Maps the orchestration error taxonomy to gRPC status codes.
pub(crate) fn capture_to_status(e: CaptureError) -> tonic::Status {
    let message = e.to_string();
    match e.kind() {
        "InvalidArgument" => tonic::Status::invalid_argument(message),
        "NotFound" => tonic::Status::not_found(message),
        "FailedPrecondition" => tonic::Status::failed_precondition(message),
        "AlreadyExists" => tonic::Status::already_exists(message),
        "DeadlineExceeded" => tonic::Status::deadline_exceeded(message),
        "Unavailable" => tonic::Status::unavailable(message),
        _ => tonic::Status::internal(message),
    }
}

impl crate::daemon::cri::runtime::RuntimeServiceImpl {
    /// `CheckpointContainer` (M2.15): forensic capture of one running
    /// container into the Kiri registry, exported as a tar archive at
    /// the caller's `location`. Pod-sandbox checkpointing is not
    /// implemented here: pause-owned pod containers reject at
    /// eligibility (`shared_namespace`) by design until a pod
    /// milestone exists. The admission gate (not the sandbox lock) is
    /// the synchronization domain for the whole capture.
    pub(crate) async fn checkpoint_container(
        &self,
        request: super::generated::runtime_v1::CheckpointContainerRequest,
        grpc_timeout: Option<Duration>,
    ) -> Result<
        tonic::Response<super::generated::runtime_v1::CheckpointContainerResponse>,
        tonic::Status,
    > {
        use super::generated::runtime_v1::CheckpointContainerResponse;
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(tonic::Status::invalid_argument("container_id is required"));
        }
        let timeout = resolve_timeout(request.timeout, grpc_timeout).map_err(capture_to_status)?;
        let location = validate_export_location(&request.location).map_err(capture_to_status)?;
        let deadline = Instant::now() + timeout;

        // Resolve the CRI id through the durable sandbox records. A
        // container with no CRI record is addressed by its Engine id
        // (standalone forensic capture; CRI-created containers always
        // have a record).
        let (cri_container_id, engine_key) = {
            let store = self.pod_store().lock().map_err(|e| {
                tonic::Status::internal(format!("sandbox records lock failed: {e}"))
            })?;
            match super::containers::find_container(&store, &container_id) {
                Ok((_sandbox_id, record)) => match record.engine_container_id {
                    Some(engine_id) => (Some(container_id.clone()), engine_id),
                    None => {
                        return Err(tonic::Status::not_found(format!(
                            "container {container_id} has no engine container yet (still being created)"
                        )));
                    }
                },
                Err(_) => (None, container_id.clone()),
            }
        };

        let engine = self.engine();
        let outcome = tokio::task::spawn_blocking(move || -> Result<CaptureOutcome, CaptureError> {
            // Existence first: an unknown id is NotFound even when no
            // agent is connected to ask.
            engine.checkpoint_container_spec(&engine_key).map_err(|e| match e {
                EngineError::NotFound(m) => CaptureError::NotFound(m),
                other => CaptureError::Internal(format!("reading container failed: {other:?}")),
            })?;
            let registry = Arc::new(
                CheckpointRegistry::open(engine.store.root()).map_err(registry_error)?,
            );
            let link = engine.awake_link().ok_or_else(|| {
                CaptureError::Unavailable(
                    "guest agent is not connected; checkpoint capture needs the agent that owns the container processes"
                        .to_string(),
                )
            })?;
            let agent: Arc<dyn CheckpointAgent> = Arc::new(VmCheckpointAgent(link));
            let request = CaptureRequest {
                cri_container_id,
                engine_key,
                timeout: deadline.saturating_duration_since(Instant::now()),
            };
            let outcome = capture_checkpoint(&engine, &registry, agent.as_ref(), &request)?;
            // The artifact is published and the original verified
            // resumed; the export must still land for RPC success.
            // It runs under a registry lease (inside export_artifact),
            // so the artifact cannot be deleted mid-export.
            export_artifact(&registry, &outcome.checkpoint_id, &location, deadline)
                .map_err(|e| match e {
                    CaptureError::DeadlineExceeded(m) => CaptureError::DeadlineExceeded(format!(
                        "checkpoint {} was published but not exported: {m}",
                        outcome.checkpoint_id
                    )),
                    other => other,
                })?;
            Ok(outcome)
        })
        .await
        .map_err(|e| tonic::Status::internal(format!("checkpoint task failed: {e}")))?;
        let outcome = outcome.map_err(capture_to_status)?;
        diag::info!(
            "CRI container checkpoint captured",
            checkpoint_id = &outcome.checkpoint_id,
            engine_container_id = &outcome.engine_container_id,
            criu_files = outcome.criu_file_count,
            criu_bytes = outcome.criu_total_bytes
        );
        Ok(tonic::Response::new(CheckpointContainerResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::checkpoint::CriuVersion;
    use crate::daemon::cri::checkpoint_prober::CriuProbeState;
    use crate::daemon::engine::Status;
    use kiri_image::store::Image;
    use std::sync::Mutex;

    struct FakeAgent {
        probe: CriuProbe,
        facts: CheckpointFactsReportOwned,
        report: CheckpointCaptureReportOwned,
        files: HashMap<String, Vec<u8>>,
        calls: Mutex<Vec<String>>,
    }

    impl FakeAgent {
        fn called(&self, what: &str) -> bool {
            self.calls.lock().unwrap().iter().any(|c| c == what)
        }
    }

    impl CheckpointAgent for FakeAgent {
        fn probe(&self) -> Result<CriuProbe, io::Error> {
            self.calls.lock().unwrap().push("probe".into());
            Ok(self.probe.clone())
        }
        fn facts(&self, _engine_id: &str) -> Result<CheckpointFactsReportOwned, io::Error> {
            self.calls.lock().unwrap().push("facts".into());
            Ok(self.facts.clone())
        }
        fn capture(
            &self,
            _checkpoint_id: &str,
            _engine_id: &str,
            _root_pid: u32,
            _root_starttime: u64,
            _timeout: Duration,
            _call_timeout: Duration,
        ) -> Result<CheckpointCaptureReportOwned, io::Error> {
            self.calls.lock().unwrap().push("capture".into());
            Ok(self.report.clone())
        }
        fn file_chunk(
            &self,
            _checkpoint_id: &str,
            path: &str,
            offset: u64,
            len: u32,
        ) -> Result<Vec<u8>, io::Error> {
            let data = self.files.get(path).cloned().unwrap_or_default();
            let start = (offset as usize).min(data.len());
            let end = (start + len as usize).min(data.len());
            Ok(data[start..end].to_vec())
        }
        fn discard(&self, _checkpoint_id: &str) -> Result<(), io::Error> {
            self.calls.lock().unwrap().push("discard".into());
            Ok(())
        }
    }

    fn ready_probe() -> CriuProbe {
        CriuProbe {
            state: CriuProbeState::Ready,
            version: Some(CriuVersion {
                major: 4,
                minor: 3,
                patch: 1,
            }),
            check_passed: FactBool::Yes,
            external_mounts: FactBool::Yes,
            inherit_fd_restore: FactBool::Yes,
            ptrace_collection: FactBool::Yes,
            freeze_cgroup_collection: FactBool::Unknown,
            kernel_checkpoint_restore: FactBool::Yes,
            cgroup_v2: FactBool::Yes,
            libnftables: FactBool::Unknown,
            kernel_release: Some("6.8.0-147-generic".to_string()),
            architecture: Some("x86_64".to_string()),
            warnings: Vec::new(),
            detail: "criu check passed".to_string(),
        }
    }

    fn ok_facts() -> CheckpointFactsReportOwned {
        CheckpointFactsReportOwned {
            state: checkpoint_state::OK,
            root_pid: 4242,
            root_starttime: 777,
            root_ppid: 7,
            tree_count: 2,
            exec_count: 0,
            root_state: b'S',
            tty: false,
            ns_codes: [0, 0, 0, 0, 0, 0, 2],
            mount_flags: checkpoint_mounts::RUNTIME_TMPFS
                | checkpoint_mounts::ETC_HOSTNAME
                | checkpoint_mounts::ETC_HOSTS
                | checkpoint_mounts::ETC_RESOLV,
            upper_size: 100,
            upper_files: 3,
            etc_sizes: [6, 20, 22],
            stdin_kind: checkpoint_stdio::DEV_NULL,
            stdout_kind: checkpoint_stdio::PIPE,
            stderr_kind: checkpoint_stdio::PIPE,
            comm: "counter".to_string(),
            detail: "ok".to_string(),
        }
    }

    fn files() -> HashMap<String, Vec<u8>> {
        let mut m = HashMap::new();
        m.insert("criu/core-1.img".to_string(), b"img-one".to_vec());
        m.insert("criu/pstree.img".to_string(), b"img-two".to_vec());
        m.insert("rootfs/upper.tar".to_string(), b"fake-upper-tar".to_vec());
        m.insert("external/etc-hostname".to_string(), b"host1\n".to_vec());
        m.insert(
            "external/etc-hosts".to_string(),
            b"127.0.0.1 localhost\n".to_vec(),
        );
        m.insert(
            "external/etc-resolv.conf".to_string(),
            b"nameserver 127.0.0.53\n".to_vec(),
        );
        m
    }

    fn ok_report(files: &HashMap<String, Vec<u8>>) -> CheckpointCaptureReportOwned {
        let mut inventory: Vec<String> = files
            .iter()
            .map(|(p, b)| format!("{p}\t{}", b.len()))
            .collect();
        inventory.sort();
        CheckpointCaptureReportOwned {
            state: checkpoint_state::OK,
            resumed: true,
            root_pid: 4242,
            root_starttime: 777,
            tree_count: 2,
            criu_file_count: 2,
            criu_total_bytes: 14,
            upper_size: 14,
            upper_files: 3,
            inventory,
            detail: "ok".to_string(),
            sampled_stdin_kind: checkpoint_stdio::DEV_NULL,
            sampled_stdout_kind: checkpoint_stdio::PIPE,
            sampled_stderr_kind: checkpoint_stdio::PIPE,
            stdin_inode: 0,
            stdout_inode: 42_001,
            stderr_inode: 42_002,
            sec_uid: Some(0),
            sec_gid: Some(0),
            sec_groups: Some(vec![0]),
            sec_cap_eff: Some(0x3fff_ffff),
            sec_cap_prm: Some(0x3fff_ffff),
            sec_cap_inh: Some(0),
            sec_cap_bnd: Some(0x3fff_ffff),
            sec_cap_amb: Some(0),
            sec_no_new_privs: Some(true),
            sec_seccomp_mode: Some(checkpoint_sec::SECCOMP_FILTER),
            sec_seccomp_filters: Some(1),
            apparmor_label: Some(String::new()),
            selinux_label: None,
            net_interface_count: Some(1),
            net_loopback_only: Some(true),
            established_tcp: checkpoint_tcp::ABSENT_PROVEN,
            // checkpoint_lock::UNKNOWN: fake performs no lock proof.
            lock_absence: 0,
        }
    }

    fn running_engine(name: &str) -> (Arc<Engine>, String, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("kiri-ckpt-orch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = crate::daemon::engine::boot_without_vm(&dir);
        let image_id = format!("sha256:{}", "a".repeat(64));
        let image = Image {
            mirror: None,
            name: "test:local".into(),
            digest: image_id.clone(),
            index_digest: None,
            config_digest: image_id.clone(),
            // No layers: a non-empty list makes create() unpack blobs
            // via the VM, which a bare test store cannot do. The
            // manifest layer plumbing is covered by manifest unit tests.
            layers: Vec::new(),
            size: 10,
            platform: "linux/amd64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": image_id, "entrypoint": [], "cmd": ["/counter"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        })).unwrap();
        let id = engine.create(Some(name.into()), spec, &image).unwrap();
        engine.set_status(&id, Status::Running);
        (engine, id, dir)
    }

    fn setup(name: &str) -> (Arc<Engine>, String, PathBuf, Arc<CheckpointRegistry>) {
        let (engine, id, dir) = running_engine(name);
        let registry = Arc::new(CheckpointRegistry::open_at(dir.join("checkpoints")).unwrap());
        (engine, id, dir, registry)
    }

    fn request(engine_id: &str) -> CaptureRequest {
        CaptureRequest {
            cri_container_id: None,
            engine_key: engine_id.to_string(),
            timeout: Duration::from_secs(60),
        }
    }

    #[test]
    fn happy_path_publishes_valid_artifact_and_releases_gate() {
        let (engine, id, dir, registry) = setup("happy");
        let files = files();
        let agent = FakeAgent {
            probe: ready_probe(),
            facts: ok_facts(),
            report: ok_report(&files),
            files,
            calls: Mutex::new(Vec::new()),
        };
        let outcome = capture_checkpoint(&engine, &registry, &agent, &request(&id)).unwrap();
        assert_eq!(outcome.engine_container_id, id);
        assert_eq!(outcome.criu_file_count, 2);
        let entry = registry.read(&outcome.checkpoint_id).unwrap();
        let ParsedManifest::V2(m) = &entry.manifest else {
            panic!("new captures must be format v2: {:?}", entry.manifest.format_version());
        };
        assert_eq!(m.engine_container_id.as_deref(), Some(id.as_str()));
        assert_eq!(m.cri_container_id, None);
        assert_eq!(m.capture.mode, CaptureMode::LeaveStopped);
        assert_eq!(m.process_tree.root_pid_in_ns, 1);
        assert_eq!(m.process_tree.host_pid_at_capture, Some(4242));
        assert!(
            m.resources
                .iter()
                .any(|r| r.kind == ResourceKind::StdoutPipe)
        );
        assert!(
            m.resources
                .iter()
                .any(|r| r.kind == ResourceKind::EtcHosts && r.payload.is_some())
        );
        // V2 self-description: sampled stdio inodes, spec, honest
        // file-lock state, and a complete per-file CRIU inventory.
        assert_eq!(m.stdio.stdout.pipe_inode, Some(42_001));
        assert_eq!(m.stdio.stderr.pipe_inode, Some(42_002));
        assert_eq!(m.destination_spec.argv, vec!["/counter".to_string()]);
        assert_eq!(m.file_locks, FileLockState::Unknown);
        assert_eq!(m.network.mode, NetworkMode::None);
        assert_eq!(m.criu_images.files.len(), 2);
        assert!(!m.eligibility.reasons.is_empty(), "unknown file locks alone must keep a real capture restore-ineligible");
        assert!(m.eligibility.reasons.contains(&crate::daemon::cri::checkpoint::RestoreRejectReason::FileLocksUnknown));
        // Gate released after publication.
        let snap = engine.checkpoint_snapshot(&id).unwrap();
        assert_eq!(snap.gate_generation, None, "gate must drop after publish");
        assert!(agent.called("discard"));
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_mode_mapping_is_explicit() {
        // G12: mode comes from the configured spec, never inferred
        // from namespace ownership or interface shape.
        let mut spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["/x"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        })).unwrap();
        assert_eq!(network_mode_of(&spec), NetworkMode::None);
        for (raw, expected) in [
            ("bridge", NetworkMode::Bridge),
            ("default", NetworkMode::Bridge),
            ("", NetworkMode::Bridge),
            ("host", NetworkMode::Host),
            ("container:abc123", NetworkMode::Container("abc123".to_string())),
            ("mynet", NetworkMode::Custom("mynet".to_string())),
        ] {
            spec.network_mode = raw.to_string();
            assert_eq!(network_mode_of(&spec), expected, "mode {raw:?}");
        }
    }

    #[test]
    fn file_lock_state_requires_both_evidences_to_agree_on_absence() {
        use kiri_proto::checkpoint_lock as lk;
        // CRIU matched a lock (image present): Present wins over any
        // agent proof outcome, even a (wrong) absent proof.
        assert_eq!(file_lock_state(true, lk::ABSENT_PROVEN), FileLockState::Present);
        assert_eq!(file_lock_state(true, lk::UNKNOWN), FileLockState::Present);
        // No image + completed agent proof: proven absent.
        assert_eq!(file_lock_state(false, lk::ABSENT_PROVEN), FileLockState::AbsentProven);
        // No image but proof says a lock exists on an inventoried
        // inode, or never ran: unknown (ineligible) — never upgraded
        // to present/absent on incomplete evidence.
        assert_eq!(file_lock_state(false, lk::PRESENT), FileLockState::Unknown);
        assert_eq!(file_lock_state(false, lk::UNKNOWN), FileLockState::Unknown);
        assert_eq!(file_lock_state(false, 99), FileLockState::Unknown);
    }

    #[test]
    fn shared_namespace_rejects_before_capture() {
        let (engine, id, dir, registry) = setup("sharedns");
        let mut facts = ok_facts();
        facts.ns_codes[1] = 1; // net shared (pause-owned)
        let files = files();
        let agent = FakeAgent {
            probe: ready_probe(),
            facts,
            report: ok_report(&files),
            files,
            calls: Mutex::new(Vec::new()),
        };
        let err = capture_checkpoint(&engine, &registry, &agent, &request(&id)).unwrap_err();
        assert_eq!(err.kind(), "FailedPrecondition", "{err}");
        assert!(err.to_string().contains("shared_namespace"), "{err}");
        assert!(
            !agent.called("capture"),
            "ineligible container must never be dumped"
        );
        assert!(registry.list().unwrap().valid.is_empty());
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unresumed_capture_is_fatal_and_publishes_nothing() {
        let (engine, id, dir, registry) = setup("unresumed");
        let files = files();
        let mut report = ok_report(&files);
        report.state = checkpoint_state::RESUME_FAILED;
        report.resumed = false;
        let agent = FakeAgent {
            probe: ready_probe(),
            facts: ok_facts(),
            report,
            files,
            calls: Mutex::new(Vec::new()),
        };
        let err = capture_checkpoint(&engine, &registry, &agent, &request(&id)).unwrap_err();
        assert_eq!(err.kind(), "Internal", "{err}");
        assert!(err.to_string().contains("resumption"), "{err}");
        assert!(registry.list().unwrap().valid.is_empty());
        assert!(registry.recover().unwrap().staging.is_empty());
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn short_pull_discards_staging() {
        let (engine, id, dir, registry) = setup("shortpull");
        let mut files = files();
        // Inventory will claim the full size; the agent serves less.
        let mut report = ok_report(&files);
        report
            .inventory
            .retain(|l| !l.starts_with("rootfs/upper.tar"));
        report.inventory.push("rootfs/upper.tar\t999".to_string());
        files.insert("rootfs/upper.tar".to_string(), b"short".to_vec());
        let agent = FakeAgent {
            probe: ready_probe(),
            facts: ok_facts(),
            report,
            files,
            calls: Mutex::new(Vec::new()),
        };
        let err = capture_checkpoint(&engine, &registry, &agent, &request(&id)).unwrap_err();
        assert_eq!(err.kind(), "Internal", "{err}");
        assert!(registry.list().unwrap().valid.is_empty());
        assert!(
            registry.recover().unwrap().staging.is_empty(),
            "staging must be discarded"
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_container_is_not_found_before_agent_capture() {
        let (engine, _id, dir, registry) = setup("unknown");
        let files = files();
        let agent = FakeAgent {
            probe: ready_probe(),
            facts: ok_facts(),
            report: ok_report(&files),
            files,
            calls: Mutex::new(Vec::new()),
        };
        let err = capture_checkpoint(&engine, &registry, &agent, &request("no-such-container"))
            .unwrap_err();
        assert_eq!(err.kind(), "NotFound", "{err}");
        assert!(!agent.called("capture"));
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeout_resolution_rules() {
        assert_eq!(
            resolve_timeout(0, None).unwrap(),
            Duration::from_secs(120),
            "0 means the CRI default"
        );
        assert_eq!(resolve_timeout(30, None).unwrap(), Duration::from_secs(30));
        assert_eq!(
            resolve_timeout(30, Some(Duration::from_secs(5))).unwrap(),
            Duration::from_secs(5),
            "a tighter gRPC deadline wins"
        );
        assert_eq!(
            resolve_timeout(30, Some(Duration::from_secs(90))).unwrap(),
            Duration::from_secs(30),
            "a looser gRPC deadline does not extend the field timeout"
        );
        assert_eq!(
            resolve_timeout(-1, None).unwrap_err().kind(),
            "InvalidArgument"
        );
        assert_eq!(
            resolve_timeout(541, None).unwrap_err().kind(),
            "InvalidArgument",
            "over-maximum is rejected, never clamped silently"
        );
    }

    #[test]
    fn grpc_timeout_header_parsing() {
        assert_eq!(
            parse_grpc_timeout_header("30S"),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            parse_grpc_timeout_header("2M"),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            parse_grpc_timeout_header("500m"),
            Some(Duration::from_millis(500))
        );
        assert_eq!(parse_grpc_timeout_header("0S"), Some(Duration::ZERO));
        assert_eq!(parse_grpc_timeout_header("bogus"), None);
        assert_eq!(parse_grpc_timeout_header(""), None);
        assert_eq!(parse_grpc_timeout_header("99999999999999999999S"), None);
    }

    fn tempdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kiri-ckpt-export-{name}-{}-{}",
            std::process::id(),
            random_hex(4)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn export_location_validation() {
        let dir = tempdir("validate");
        // Relative, empty, missing parent, symlinked parent: argument errors.
        assert_eq!(
            validate_export_location("out.tar").unwrap_err().kind(),
            "InvalidArgument"
        );
        assert_eq!(
            validate_export_location("").unwrap_err().kind(),
            "InvalidArgument"
        );
        let missing = dir.join("nope/out.tar");
        assert_eq!(
            validate_export_location(missing.to_str().unwrap())
                .unwrap_err()
                .kind(),
            "InvalidArgument"
        );
        let real = dir.join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, dir.join("link")).unwrap();
        let via_link = dir.join("link/out.tar");
        assert_eq!(
            validate_export_location(via_link.to_str().unwrap())
                .unwrap_err()
                .kind(),
            "InvalidArgument"
        );
        // Existing target: AlreadyExists, never overwritten.
        let taken = dir.join("taken.tar");
        std::fs::write(&taken, b"keep me").unwrap();
        assert_eq!(
            validate_export_location(taken.to_str().unwrap())
                .unwrap_err()
                .kind(),
            "AlreadyExists"
        );
        assert_eq!(std::fs::read(&taken).unwrap(), b"keep me");
        // Happy path: canonical parent + plain name.
        let ok = dir.join("out.tar");
        let resolved = validate_export_location(ok.to_str().unwrap()).unwrap();
        assert_eq!(resolved, dir.canonicalize().unwrap().join("out.tar"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_writes_archive_and_never_overwrites() {
        let dir = tempdir("tar");
        let artifact = dir.join("artifact");
        for (rel, bytes) in [
            ("manifest.json", b"{}" as &[u8]),
            ("criu/core-1.img", b"img-one"),
            ("rootfs/upper.tar", b"upper-bytes"),
            ("external/etc-hosts", b"hosts-bytes"),
        ] {
            let path = artifact.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, bytes).unwrap();
        }
        let location = dir.join("checkpoint.tar");
        let deadline = Instant::now() + Duration::from_secs(60);
        export_artifact_leased(&artifact, &location, deadline).unwrap();
        let before = std::fs::read(&location).unwrap();
        let mut names: Vec<String> = Vec::new();
        let mut archive = tar::Archive::new(std::io::Cursor::new(&before));
        for entry in archive.entries().unwrap() {
            names.push(
                entry
                    .unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        names.sort();
        assert_eq!(
            names,
            [
                "criu/core-1.img",
                "external/etc-hosts",
                "manifest.json",
                "rootfs/upper.tar"
            ]
        );
        // Second export to the same location: AlreadyExists, bytes intact.
        let err = export_artifact_leased(&artifact, &location, deadline).unwrap_err();
        assert_eq!(err.kind(), "AlreadyExists", "{err}");
        assert_eq!(std::fs::read(&location).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_refuses_symlink_and_special_and_cleans_temp() {
        let dir = tempdir("unsafe");
        let artifact = dir.join("artifact");
        std::fs::create_dir_all(artifact.join("criu")).unwrap();
        std::fs::write(artifact.join("criu/core-1.img"), b"img").unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);

        // Symlink in the artifact: refused, no location, no temp debris.
        std::os::unix::fs::symlink("/etc/passwd", artifact.join("criu/evil.img")).unwrap();
        let location = dir.join("out.tar");
        let err = export_artifact_leased(&artifact, &location, deadline).unwrap_err();
        assert_eq!(err.kind(), "Internal", "{err}");
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(!location.exists());
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp archive must be cleaned: {leftovers:?}"
        );
        std::fs::remove_file(artifact.join("criu/evil.img")).unwrap();

        // FIFO (special file): refused the same way.
        let cpath =
            std::ffi::CString::new(artifact.join("criu/pipe").as_os_str().as_encoded_bytes())
                .unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o644) }, 0);
        let err = export_artifact_leased(&artifact, &location, deadline).unwrap_err();
        assert_eq!(err.kind(), "Internal", "{err}");
        assert!(!location.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_under_registry_lease_blocks_deletion() {
        let (engine, id, dir, registry) = setup("exportlease");
        let files = files();
        let agent = FakeAgent {
            probe: ready_probe(),
            facts: ok_facts(),
            report: ok_report(&files),
            files,
            calls: Mutex::new(Vec::new()),
        };
        let outcome = capture_checkpoint(&engine, &registry, &agent, &request(&id)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);

        // While a lease is held, deletion is refused — and an export
        // (which takes its own lease) still completes.
        let lease = registry.acquire_lease(&outcome.checkpoint_id).unwrap();
        assert!(matches!(
            registry.delete(&outcome.checkpoint_id),
            Err(RegistryError::Leased(_))
        ));
        let loc = dir.join("leased-export.tar");
        export_artifact(&registry, &outcome.checkpoint_id, &loc, deadline).unwrap();
        assert!(loc.exists());
        drop(lease);

        // After release, deletion works; exporting the gone artifact
        // then fails cleanly with nothing written.
        registry.delete(&outcome.checkpoint_id).unwrap();
        let loc2 = dir.join("gone-export.tar");
        assert!(export_artifact(&registry, &outcome.checkpoint_id, &loc2, deadline).is_err());
        assert!(!loc2.exists());
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn rpc_svc(
        root: &Path,
        engine: Arc<Engine>,
    ) -> crate::daemon::cri::runtime::RuntimeServiceImpl {
        use crate::daemon::cri::config::CriConfig;
        use crate::daemon::cri::pod::PodSandboxStore;
        let config = CriConfig::from_value("").unwrap().with_cni(
            Some(root.join("nope-conf")),
            Some(root.join("nope-bin")),
            Duration::from_secs(5),
        );
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(root).0));
        crate::daemon::cri::runtime::RuntimeServiceImpl::new(engine, config, pod_store, Vec::new())
    }

    fn ckpt_req(
        container: &str,
        location: &str,
        timeout: i64,
    ) -> super::super::generated::runtime_v1::CheckpointContainerRequest {
        super::super::generated::runtime_v1::CheckpointContainerRequest {
            container_id: container.to_string(),
            location: location.to_string(),
            timeout,
        }
    }

    #[tokio::test]
    async fn rpc_rejects_bad_inputs_before_touching_agent() {
        let (engine, id, dir, _registry) = setup("rpc-bad");
        let svc = rpc_svc(&dir, engine.clone());
        let good_loc = dir.join("out.tar").to_string_lossy().into_owned();
        // Empty container id.
        let err = svc
            .checkpoint_container(ckpt_req("   ", &good_loc, 0), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
        // Negative timeout.
        let err = svc
            .checkpoint_container(ckpt_req(&id, &good_loc, -1), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
        // Relative location.
        let err = svc
            .checkpoint_container(ckpt_req(&id, "relative.tar", 0), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
        // Unknown container: NotFound (existence is checked before any
        // agent is needed).
        let err = svc
            .checkpoint_container(ckpt_req("no-such-container", &good_loc, 0), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound, "{err}");
        assert!(!dir.join("out.tar").exists(), "failed RPCs write nothing");
        drop(svc);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rpc_running_container_without_agent_is_unavailable() {
        let (engine, id, dir, _registry) = setup("rpc-noagent");
        let svc = rpc_svc(&dir, engine.clone());
        let loc = dir.join("out.tar").to_string_lossy().into_owned();
        let err = svc
            .checkpoint_container(ckpt_req(&id, &loc, 30), None)
            .await
            .unwrap_err();
        // The bare test engine has no VM link: capture cannot proceed,
        // and that is Unavailable, never a fabricated success.
        assert_eq!(err.code(), tonic::Code::Unavailable, "{err}");
        assert!(!dir.join("out.tar").exists());
        drop(svc);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
