//! Daemon-side restore preparation (M2.19).
//!
//! This is the *preparation* transaction only: it never starts CRIU
//! restore, never adopts a process, and exposes no API. The caller
//! (a future M2.20 restore orchestration; today only tests and the
//! lab harness) asks for one verified v2 artifact to be prepared
//! for a fresh container identity. The daemon:
//!
//! 1. takes an [`ArtifactLease`] on the artifact (held for the whole
//!    time the agent copies/reads artifact content),
//! 2. re-reads the artifact through the registry (which strictly
//!    validates the manifest, including recomputing the persisted
//!    eligibility verdict from recorded facts),
//! 3. rejects v1 with `restore_format_unsupported`, rejects
//!    ineligible artifacts with the recomputed reason codes, and
//!    rejects provenance mismatches — all before any agent work,
//! 4. builds the bounded preparation descriptor (facts only: no
//!    payload bytes, no argv/env, no persisted verdict boolean)
//!    bound to the exact manifest bytes by SHA-256, and
//! 5. asks the agent to prepare, holding the lease until the agent
//!    reports completion (at which point its staged copies are
//!    verified and the lease may drop).
//!
//! On agent failure the daemon asks the agent to discard the
//! attempt (idempotent) and reports degraded state honestly if that
//! cleanup could not be confirmed.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kiri_proto::{
    Limits, RestorePrepareDiscardReportOwned, RestorePrepareFileOwned,
    RestorePreparePayloadOwned, RestorePrepareReportOwned, RestorePrepareRequestOwned,
    checkpoint_lock, checkpoint_sec, checkpoint_tcp, restore_prep,
};

use super::checkpoint::{
    CheckpointManifestV2, CgroupMode, EstablishedTcp, FileLockState, NamespaceOwnership,
    NetworkMode, ParsedManifest, ResourceKind, StdinKind, StreamKind, validate_checkpoint_id,
};
use super::checkpoint_registry::{ArtifactLease, CheckpointRegistry, RegistryError};
use crate::daemon::engine::random_hex;
use crate::daemon::vmlink::VmLink;

/// Bounded preparation time an agent may take (descriptor timeout).
pub const MAX_PREPARE_TIMEOUT_SECS: u64 = 900;
/// Grace beyond the agent timeout for the reply frame itself.
const CALL_GRACE: Duration = Duration::from_secs(60);

/// One preparation request (identity only; all artifact facts are
/// derived by the daemon from the validated manifest).
#[derive(Debug, Clone)]
pub struct PrepareRequest {
    pub checkpoint_id: String,
    pub new_container_id: String,
    pub timeout: Duration,
}

/// Structured preparation failure: stable code + stage + eligibility
/// reason (codes only, never workload values) + degraded flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareError {
    pub code: String,
    pub stage: u8,
    pub reason_code: String,
    pub detail: String,
    pub degraded: bool,
}

impl PrepareError {
    fn new(code: &str, stage: u8, detail: impl Into<String>) -> Self {
        PrepareError {
            code: code.to_string(),
            stage,
            reason_code: String::new(),
            detail: detail.into(),
            degraded: false,
        }
    }
    fn degraded(code: &str, stage: u8, detail: impl Into<String>) -> Self {
        PrepareError {
            code: code.to_string(),
            stage,
            reason_code: String::new(),
            detail: detail.into(),
            degraded: true,
        }
    }
}

impl std::fmt::Display for PrepareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (stage {}): {}{}",
            self.code,
            self.stage,
            self.detail,
            if self.reason_code.is_empty() {
                String::new()
            } else {
                format!(" [{}]", self.reason_code)
            }
        )
    }
}

impl std::error::Error for PrepareError {}

/// The agent operations preparation needs, behind a trait so tests
/// inject fakes instead of a VM link. Production wraps [`VmLink`].
pub trait RestorePrepareAgent: Send + Sync {
    fn prepare(
        &self,
        request: &RestorePrepareRequestOwned,
        call_timeout: Duration,
    ) -> io::Result<RestorePrepareReportOwned>;
    fn discard(
        &self,
        attempt_id: &str,
        call_timeout: Duration,
    ) -> io::Result<RestorePrepareDiscardReportOwned>;
}

/// Production agent: the VM/host link to the agent process.
pub struct VmRestorePrepareAgent(pub Arc<VmLink>);

impl RestorePrepareAgent for VmRestorePrepareAgent {
    fn prepare(
        &self,
        request: &RestorePrepareRequestOwned,
        call_timeout: Duration,
    ) -> io::Result<RestorePrepareReportOwned> {
        self.0.restore_prepare(request, call_timeout)
    }
    fn discard(
        &self,
        attempt_id: &str,
        call_timeout: Duration,
    ) -> io::Result<RestorePrepareDiscardReportOwned> {
        self.0.restore_prepare_discard(attempt_id, call_timeout)
    }
}

/// Agent operation for executing one prepared restore (M2.20).
/// This is the thin daemon→agent call only: no Engine identity
/// publication, persistence, HTTP/CLI/CRI surface is created here
/// (all M2.21). Production wraps [`VmLink`]; tests inject fakes.
pub trait RestoreExecuteAgent: Send + Sync {
    fn execute(
        &self,
        attempt_id: &str,
        timeout_secs: u32,
        call_timeout: Duration,
    ) -> io::Result<kiri_proto::RestoreExecuteReportOwned>;
}

/// Production agent for restore execution: the VM/host link.
pub struct VmRestoreExecuteAgent(pub Arc<VmLink>);

impl RestoreExecuteAgent for VmRestoreExecuteAgent {
    fn execute(
        &self,
        attempt_id: &str,
        timeout_secs: u32,
        call_timeout: Duration,
    ) -> io::Result<kiri_proto::RestoreExecuteReportOwned> {
        self.0.restore_execute(attempt_id, timeout_secs, call_timeout)
    }
}

/// Executes one already-prepared restore attempt in the agent.
/// The attempt must have been produced by
/// [`prepare_checkpoint_restore`] (which held the artifact lease
/// until its staged copies were verified); execution re-verifies
/// nothing about the artifact — it drives the agent's CRIU
/// transaction to adoption or proven cleanup. Bounded by the
/// caller's timeout plus a reply grace.
pub fn execute_prepared_restore(
    agent: &dyn RestoreExecuteAgent,
    attempt_id: &str,
    timeout: Duration,
) -> io::Result<kiri_proto::RestoreExecuteReportOwned> {
    let timeout_secs = timeout.as_secs().clamp(1, 3600) as u32;
    agent.execute(
        attempt_id,
        timeout_secs,
        Duration::from_secs(u64::from(timeout_secs)) + CALL_GRACE,
    )
}

fn ns_code(ownership: NamespaceOwnership) -> u8 {
    match ownership {
        NamespaceOwnership::Own => restore_prep::NS_OWN,
        NamespaceOwnership::Shared => restore_prep::NS_SHARED,
        NamespaceOwnership::Host => restore_prep::NS_HOST,
        NamespaceOwnership::Joined => restore_prep::NS_JOINED,
        NamespaceOwnership::Unknown => restore_prep::NS_UNKNOWN,
    }
}

fn net_mode_code(mode: &NetworkMode) -> u8 {
    match mode {
        NetworkMode::None => restore_prep::NET_NONE,
        NetworkMode::Bridge => restore_prep::NET_BRIDGE,
        NetworkMode::Host => restore_prep::NET_HOST,
        NetworkMode::Container(_) => restore_prep::NET_CONTAINER,
        NetworkMode::Custom(_) => restore_prep::NET_CUSTOM,
    }
}

fn tcp_code(state: EstablishedTcp) -> u8 {
    match state {
        EstablishedTcp::Unknown => checkpoint_tcp::UNKNOWN,
        EstablishedTcp::Present => checkpoint_tcp::PRESENT,
        EstablishedTcp::AbsentProven => checkpoint_tcp::ABSENT_PROVEN,
    }
}

fn lock_code(state: FileLockState) -> u8 {
    match state {
        FileLockState::Unknown => checkpoint_lock::UNKNOWN,
        FileLockState::Present => checkpoint_lock::PRESENT,
        FileLockState::AbsentProven => checkpoint_lock::ABSENT_PROVEN,
    }
}

fn stream_code(kind: StreamKind) -> u8 {
    match kind {
        StreamKind::DevNull => restore_prep::STREAM_DEV_NULL,
        StreamKind::Pipe => restore_prep::STREAM_PIPE,
        StreamKind::Tty => restore_prep::STREAM_TTY,
        StreamKind::Other => restore_prep::STREAM_OTHER,
        StreamKind::Closed => restore_prep::STREAM_CLOSED,
        StreamKind::Unknown => restore_prep::STREAM_UNKNOWN,
    }
}

fn stdin_code(kind: StdinKind) -> u8 {
    match kind {
        StdinKind::DevNull => restore_prep::STREAM_DEV_NULL,
        StdinKind::Closed => restore_prep::STREAM_CLOSED,
        StdinKind::Pipe => restore_prep::STREAM_PIPE,
        StdinKind::Unsupported => restore_prep::STREAM_UNSUPPORTED,
        StdinKind::Unknown => restore_prep::STREAM_UNKNOWN,
    }
}

fn cgroup_mode_str(mode: CgroupMode) -> &'static str {
    match mode {
        CgroupMode::V2 => "v2",
        CgroupMode::V1 => "v1",
        CgroupMode::Hybrid => "hybrid",
        CgroupMode::Unknown => "unknown",
    }
}

/// Presence bits for the 13 security facts, recomputed from the
/// manifest's recorded fields (never from the verdict boolean).
fn sec_present(m: &CheckpointManifestV2) -> u32 {
    let sec = &m.security;
    let mut bits = 0u32;
    if sec.uid.is_some() { bits |= checkpoint_sec::UID; }
    if sec.gid.is_some() { bits |= checkpoint_sec::GID; }
    if sec.supplementary_gids.is_some() { bits |= checkpoint_sec::GROUPS; }
    if sec.cap_effective.is_some() { bits |= checkpoint_sec::CAP_EFF; }
    if sec.cap_permitted.is_some() { bits |= checkpoint_sec::CAP_PRM; }
    if sec.cap_inheritable.is_some() { bits |= checkpoint_sec::CAP_INH; }
    if sec.cap_bounding.is_some() { bits |= checkpoint_sec::CAP_BND; }
    if sec.cap_ambient.is_some() { bits |= checkpoint_sec::CAP_AMB; }
    if sec.no_new_privs.is_some() { bits |= checkpoint_sec::NO_NEW_PRIVS; }
    if sec.seccomp_mode.is_some() { bits |= checkpoint_sec::SECCOMP_MODE; }
    if sec.seccomp_filter_count.is_some() { bits |= checkpoint_sec::SECCOMP_FILTERS; }
    if sec.apparmor_label.is_some() { bits |= checkpoint_sec::APPARMOR; }
    if sec.selinux_label.is_some() { bits |= checkpoint_sec::SELINUX; }
    bits
}

/// Destination limits → the agent's cgroup `Limits`. The manifest
/// stores Engine-spec-shaped values (signed quota/swap sentinels);
/// the agent's limits use 0 = unlimited for quota and `NO_LIMIT`
/// for unlimited swap.
fn proto_limits(m: &CheckpointManifestV2) -> Limits {
    let l = &m.destination_spec.limits;
    Limits {
        memory_max: l.memory_max_bytes,
        cpu_quota: if l.cpu_quota <= 0 { 0 } else { l.cpu_quota as u64 },
        cpu_period: l.cpu_period,
        cpu_weight: l.cpu_weight,
        pids_max: l.pids_max,
        shm_size: l.shm_size,
        swap_max: if l.memory_swap < 0 {
            kiri_proto::NO_LIMIT
        } else {
            l.memory_swap as u64
        },
    }
}

/// The recorded CRIU external label of one managed `/etc`
/// resource ("" when the validated manifest records none; the
/// agent's restore path rejects empty labels fail-closed).
fn ext_label(m: &CheckpointManifestV2, kind: ResourceKind) -> String {
    m.resources
        .iter()
        .find(|r| r.kind == kind)
        .and_then(|r| r.criu_label.clone())
        .unwrap_or_default()
}

/// Builds the bounded descriptor from a validated, eligible v2
/// manifest. Pure: no I/O. Fails only on internal inconsistency
/// (missing `/etc` payloads — structural validation already
/// guarantees exactly one of each).
#[allow(clippy::too_many_arguments)]
fn descriptor_from_manifest(
    m: &CheckpointManifestV2,
    manifest_sha256_hex: &str,
    expected_origin_instance_id: &str,
    new_container_id: &str,
    attempt_id: &str,
    timeout: Duration,
    registry_root: &Path,
) -> Result<RestorePrepareRequestOwned, PrepareError> {
    let etc_of = |kind: ResourceKind| {
        m.resources
            .iter()
            .find(|r| r.kind == kind)
            .and_then(|r| r.payload.as_ref())
            .map(|p| RestorePreparePayloadOwned {
                path: p.path.clone(),
                size_bytes: p.size_bytes,
                sha256_hex: p.checksum.digest_hex.clone(),
            })
            .ok_or_else(|| {
                PrepareError::new(
                    restore_prep::ERR_ARTIFACT_CORRUPT,
                    restore_prep::STAGE_VALIDATE,
                    "mandatory etc payload missing from validated manifest",
                )
            })
    };
    let has = |kind: ResourceKind| m.resources.iter().any(|r| r.kind == kind);
    let mut shape_present = 0u32;
    if m.network.shape.interface_count.is_some() {
        shape_present |= restore_prep::SHAPE_INTERFACE_COUNT;
    }
    if m.network.shape.loopback_only.is_some() {
        shape_present |= restore_prep::SHAPE_LOOPBACK_ONLY;
    }
    Ok(RestorePrepareRequestOwned {
        checkpoint_id: m.checkpoint_id.clone(),
        new_container_id: new_container_id.to_string(),
        attempt_id: attempt_id.to_string(),
        timeout_secs: timeout.as_secs().clamp(1, MAX_PREPARE_TIMEOUT_SECS) as u32,
        registry_root: registry_root.to_string_lossy().into_owned(),
        expected_origin_instance_id: expected_origin_instance_id.to_string(),
        manifest_origin_instance_id: m.origin_instance_id.clone(),
        manifest_sha256_hex: manifest_sha256_hex.to_string(),
        kernel_release: m.kernel_release.clone(),
        architecture: m.architecture.clone(),
        cgroup_mode: cgroup_mode_str(m.cgroup_mode).to_string(),
        criu_version: m.criu.version.clone(),
        format_version: m.format_version,
        ns_pid: ns_code(m.namespaces.pid.ownership),
        ns_net: ns_code(m.namespaces.net.ownership),
        ns_ipc: ns_code(m.namespaces.ipc.ownership),
        net_mode: net_mode_code(&m.network.mode),
        net_shape_ns: ns_code(m.network.shape.netns_ownership),
        shape_present,
        interface_count: m.network.shape.interface_count.unwrap_or(0),
        loopback_only: m.network.shape.loopback_only.unwrap_or(false),
        established_tcp: tcp_code(m.network.shape.established_tcp),
        stdin_kind: stdin_code(m.stdio.stdin.kind),
        stdin_pipe_inode: m.stdio.stdin.pipe_inode.unwrap_or(0),
        stdout_kind: stream_code(m.stdio.stdout.kind),
        stdout_pipe_inode: m.stdio.stdout.pipe_inode.unwrap_or(0),
        stderr_kind: stream_code(m.stdio.stderr.kind),
        stderr_pipe_inode: m.stdio.stderr.pipe_inode.unwrap_or(0),
        tty: m.stdio.tty,
        sec_present: sec_present(m),
        file_locks: lock_code(m.file_locks),
        privileged: m.destination_spec.privileged,
        dest_init: match m.destination_spec.init {
            None => restore_prep::INIT_ABSENT,
            Some(false) => restore_prep::INIT_FALSE,
            Some(true) => restore_prep::INIT_TRUE,
        },
        has_bind_mount: has(ResourceKind::BindMount),
        has_volume: has(ResourceKind::Volume),
        has_device: has(ResourceKind::Device),
        has_init_resource: has(ResourceKind::InitHostFile),
        has_tty_resource: has(ResourceKind::Tty) || has(ResourceKind::DevConsole),
        limits: proto_limits(m),
        criu_files: m
            .criu_images
            .files
            .iter()
            .map(|f| RestorePrepareFileOwned {
                path: f.path.clone(),
                size_bytes: f.size_bytes,
                sha256_hex: f.sha256.clone(),
            })
            .collect(),
        upper: RestorePreparePayloadOwned {
            path: m.rootfs.upper_archive.path.clone(),
            size_bytes: m.rootfs.upper_archive.size_bytes,
            sha256_hex: m.rootfs.upper_archive.checksum.digest_hex.clone(),
        },
        etc: [
            etc_of(ResourceKind::EtcHostname)?,
            etc_of(ResourceKind::EtcHosts)?,
            etc_of(ResourceKind::EtcResolvConf)?,
        ],
        layer_digests: m.image.layers.iter().map(|l| l.digest.clone()).collect(),
        // Protocol 20 (M2.20): recorded security values + external
        // labels + required capabilities, from the validated
        // manifest only (never a live host fact).
        sec_uid: m.security.uid,
        sec_gid: m.security.gid,
        sec_groups: m.security.supplementary_gids.clone(),
        sec_cap_eff: m.security.cap_effective,
        sec_cap_prm: m.security.cap_permitted,
        sec_cap_inh: m.security.cap_inheritable,
        sec_cap_bnd: m.security.cap_bounding,
        sec_cap_amb: m.security.cap_ambient,
        sec_no_new_privs: m.security.no_new_privs,
        sec_seccomp_mode: m.security.seccomp_mode.map(|mode| match mode {
            super::checkpoint::SeccompMode::Disabled => checkpoint_sec::SECCOMP_DISABLED,
            super::checkpoint::SeccompMode::Strict => checkpoint_sec::SECCOMP_STRICT,
            super::checkpoint::SeccompMode::Filter => checkpoint_sec::SECCOMP_FILTER,
        }),
        sec_seccomp_filters: m.security.seccomp_filter_count,
        apparmor_label: m.security.apparmor_label.clone(),
        selinux_label: m.security.selinux_label.clone(),
        ext_labels: [
            ext_label(m, ResourceKind::EtcHostname),
            ext_label(m, ResourceKind::EtcHosts),
            ext_label(m, ResourceKind::EtcResolvConf),
        ],
        required_criu_caps: m.required_criu_restore_capabilities.clone(),
    })
}

/// Runs one preparation transaction. See the module docs. On
/// success the agent holds a prepared (unstarted) state keyed by
/// the report's attempt id and the artifact lease has been dropped
/// because the agent finished reading artifact content. On failure
/// the agent-side state is discarded (best effort, reported
/// degraded when unconfirmable).
pub fn prepare_checkpoint_restore(
    registry: &Arc<CheckpointRegistry>,
    agent: &dyn RestorePrepareAgent,
    host_instance_id: &str,
    request: &PrepareRequest,
) -> Result<RestorePrepareReportOwned, PrepareError> {
    validate_checkpoint_id(&request.checkpoint_id).map_err(|e| {
        PrepareError::new(
            restore_prep::ERR_ARTIFACT_MISSING,
            restore_prep::STAGE_VALIDATE,
            format!("invalid checkpoint id: {e}"),
        )
    })?;
    validate_checkpoint_id(&request.new_container_id).map_err(|e| {
        PrepareError::new(
            restore_prep::ERR_PREPARATION_FAILED,
            restore_prep::STAGE_VALIDATE,
            format!("invalid new container id: {e}"),
        )
    })?;
    if !registry.root().is_absolute() {
        return Err(PrepareError::new(
            restore_prep::ERR_PREPARATION_FAILED,
            restore_prep::STAGE_VALIDATE,
            "registry root is not absolute; refusing to name it to the agent",
        ));
    }
    // The lease spans the agent's whole copy/read interval. It is
    // acquired on the fully validated read (acquire_lease re-reads),
    // and the explicit second read below cannot race deletion: the
    // lease blocks it.
    let _lease: ArtifactLease = registry
        .acquire_lease(&request.checkpoint_id)
        .map_err(|e| match e {
            RegistryError::NotFound(id) => PrepareError::new(
                restore_prep::ERR_ARTIFACT_MISSING,
                restore_prep::STAGE_VALIDATE,
                format!("checkpoint {id} not found"),
            ),
            RegistryError::Corrupt(reason) => PrepareError::new(
                restore_prep::ERR_ARTIFACT_CORRUPT,
                restore_prep::STAGE_VALIDATE,
                format!("checkpoint failed validation: {reason}"),
            ),
            other => PrepareError::new(
                restore_prep::ERR_PREPARATION_FAILED,
                restore_prep::STAGE_VALIDATE,
                format!("acquiring artifact lease failed: {other}"),
            ),
        })?;
    let entry = registry.read(&request.checkpoint_id).map_err(|e| {
        PrepareError::new(
            restore_prep::ERR_ARTIFACT_CORRUPT,
            restore_prep::STAGE_VALIDATE,
            format!("checkpoint failed validation: {e}"),
        )
    })?;
    let m = match &entry.manifest {
        ParsedManifest::V1(_) => {
            return Err(PrepareError::new(
                restore_prep::ERR_FORMAT_UNSUPPORTED,
                restore_prep::STAGE_VALIDATE,
                "format v1 artifacts are not preparation-eligible; restore requires v2",
            ));
        }
        ParsedManifest::V2(m) => m,
    };
    // Recompute eligibility from the recorded facts; never trust the
    // persisted boolean alone (registry validation already required
    // agreement, this is the operative gate for preparation).
    let verdict = m.restore_eligibility();
    if !verdict.eligible {
        let first = verdict
            .reasons
            .first()
            .map(|r| r.code().to_string())
            .unwrap_or_default();
        let mut err = PrepareError::new(
            restore_prep::ERR_INELIGIBLE,
            restore_prep::STAGE_VALIDATE,
            "artifact is not restore-eligible under the initial policy",
        );
        err.reason_code = first;
        return Err(err);
    }
    if m.origin_instance_id != host_instance_id {
        return Err(PrepareError::new(
            restore_prep::ERR_PROVENANCE_MISMATCH,
            restore_prep::STAGE_VALIDATE,
            "artifact origin instance does not match this instance",
        ));
    }
    let attempt_id = format!("attempt-{}", random_hex(12));
    let descriptor = descriptor_from_manifest(
        m,
        &entry.record.manifest_sha256_hex,
        host_instance_id,
        &request.new_container_id,
        &attempt_id,
        request.timeout,
        registry.root(),
    )?;
    let call_timeout = request.timeout + CALL_GRACE;
    let report = match agent.prepare(&descriptor, call_timeout) {
        Ok(report) => report,
        Err(e) => {
            // Link loss or a framing failure: the agent may or may
            // not have rolled back. Ask for discard; if that cannot
            // be confirmed the state is degraded by definition.
            let detail = format!("agent link failed during preparation: {e}");
            return match agent.discard(&attempt_id, CALL_GRACE) {
                Ok(d) if d.ok && !d.degraded => {
                    Err(PrepareError::new(restore_prep::ERR_PREPARATION_FAILED, restore_prep::STAGE_NONE, detail))
                }
                _ => Err(PrepareError::degraded(
                    restore_prep::ERR_PREPARATION_FAILED,
                    restore_prep::STAGE_NONE,
                    detail,
                )),
            };
        }
    };
    if report.ok {
        return Ok(report);
    }
    // Agent-side failure: it already rolled back its transaction;
    // discard is the idempotent confirmation sweep.
    let mut err = PrepareError {
        code: if report.error_code.is_empty() {
            restore_prep::ERR_PREPARATION_FAILED.to_string()
        } else {
            report.error_code.clone()
        },
        stage: report.stage,
        reason_code: report.reason_code.clone(),
        detail: report.detail.clone(),
        degraded: report.degraded,
    };
    match agent.discard(&attempt_id, CALL_GRACE) {
        Ok(d) if d.ok && !d.degraded => {}
        Ok(_) => err.degraded = true,
        Err(_) => err.degraded = true,
    }
    Err(err)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::daemon::cri::checkpoint::*;
    use crate::daemon::cri::checkpoint_registry::StagedPublication;
    use std::collections::HashMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Mutex;

    const UPPER: &[u8] = b"fake-upper-tar-bytes";
    const HOSTNAME: &[u8] = b"testhost\n";
    const HOSTS: &[u8] = b"127.0.0.1 localhost\n";
    const RESOLV: &[u8] = b"nameserver 127.0.0.53\n";
    const CRIU_IMG: &[u8] = b"fake-criu-image-bytes";

    fn payload_of(path: &str, bytes: &[u8]) -> PayloadDescriptor {
        PayloadDescriptor {
            path: path.to_string(),
            size_bytes: bytes.len() as u64,
            checksum: Checksum {
                algorithm: ChecksumAlgorithm::Sha256,
                digest_hex: sha256_hex(bytes),
            },
        }
    }

    fn own_ns() -> NamespaceRef {
        NamespaceRef {
            ownership: NamespaceOwnership::Own,
            criu_label: None,
        }
    }

    fn etc(
        id: &str,
        kind: ResourceKind,
        target: &str,
        path: &str,
        label: &str,
        bytes: &[u8],
    ) -> ResourceDescriptor {
        ResourceDescriptor {
            id: id.to_string(),
            kind,
            required: true,
            disposition: ResourceDisposition::CapturedInArtifact,
            payload: Some(payload_of(path, bytes)),
            mount_target: Some(target.to_string()),
            criu_label: Some(label.to_string()),
        }
    }

    pub(crate) fn base_v1(id: &str) -> CheckpointManifest {
        let layer = format!("sha256:{}", "d".repeat(64));
        CheckpointManifest {
            format_version: FORMAT_VERSION_V1,
            checkpoint_id: id.to_string(),
            origin_instance_id: "instance-test-1".to_string(),
            container_id: "cri-container-1".to_string(),
            engine_container_id: Some("engine-1".to_string()),
            cri_container_id: Some("cri-container-1".to_string()),
            created_at_unix_ns: 1_700_000_000_000_000_000,
            runtime: RuntimeIdentity {
                kiri_version: "0.3.0".to_string(),
                build_id: "test-build-1".to_string(),
                proto_protocol: 17,
            },
            criu: CriuIdentity {
                version: "4.3.1".to_string(),
                build_capabilities: vec!["external-mounts".to_string()],
            },
            kernel_release: "6.8.0-147-generic".to_string(),
            architecture: "x86_64".to_string(),
            cgroup_mode: CgroupMode::V2,
            process_tree: ProcessTreeIdentity {
                root_pid_in_ns: 1,
                host_pid_at_capture: Some(15501),
                process_count: Some(1),
            },
            namespaces: NamespaceInventory {
                pid: own_ns(),
                net: own_ns(),
                ipc: own_ns(),
                mnt: own_ns(),
                uts: own_ns(),
                cgroup: own_ns(),
                user: own_ns(),
            },
            capture: CaptureInfo {
                mode: CaptureMode::LeaveRunning,
                collection: CollectionMechanism::Ptrace,
                consistency_point: ConsistencyPoint::PostDumpSeized,
            },
            image: ImageIdentity {
                image_ref: "localhost/test:v1".to_string(),
                image_id: format!("sha256:{}", "f".repeat(64)),
                layers: vec![LayerIdentity {
                    digest: layer.clone(),
                    diff_id: Some(format!("sha256:{}", "e".repeat(64))),
                }],
            },
            rootfs: RootfsSnapshot {
                snapshot_format: SNAPSHOT_FORMAT_UPPER_TAR_V1.to_string(),
                upper_archive: payload_of("rootfs/upper.tar", UPPER),
                lower_layer_digests: vec![layer],
                capabilities: RootfsCapabilities {
                    xattrs: true,
                    hardlinks: true,
                    sparse: true,
                    symlinks: true,
                    whiteouts: true,
                    numeric_owners: true,
                },
            },
            criu_images: CriuImageSet {
                path: CRIU_DIR.to_string(),
                total_size_bytes: CRIU_IMG.len() as u64,
                file_count: 1,
            },
            resources: vec![
                etc("etc-hostname", ResourceKind::EtcHostname, "/etc/hostname", "external/etc-hostname", "hostname", HOSTNAME),
                etc("etc-hosts", ResourceKind::EtcHosts, "/etc/hosts", "external/etc-hosts", "hosts", HOSTS),
                etc("etc-resolv-conf", ResourceKind::EtcResolvConf, "/etc/resolv.conf", "external/etc-resolv.conf", "resolvconf", RESOLV),
            ],
            state: ArtifactState::Complete,
        }
    }

    pub(crate) fn eligible_v2(id: &str) -> CheckpointManifestV2 {
        let v1 = base_v1(id);
        let mut m = CheckpointManifestV2 {
            format_version: FORMAT_VERSION_V2,
            checkpoint_id: v1.checkpoint_id.clone(),
            origin_instance_id: v1.origin_instance_id.clone(),
            container_id: v1.container_id.clone(),
            engine_container_id: v1.engine_container_id.clone(),
            cri_container_id: v1.cri_container_id.clone(),
            created_at_unix_ns: v1.created_at_unix_ns,
            runtime: RuntimeIdentityV2 {
                kiri_version: v1.runtime.kiri_version.clone(),
                build_id: v1.runtime.build_id.clone(),
                capture_agent_protocol: 17,
            },
            criu: v1.criu.clone(),
            kernel_release: v1.kernel_release.clone(),
            architecture: v1.architecture.clone(),
            cgroup_mode: v1.cgroup_mode,
            process_tree: v1.process_tree.clone(),
            namespaces: v1.namespaces.clone(),
            capture: v1.capture.clone(),
            image: v1.image.clone(),
            rootfs: v1.rootfs.clone(),
            criu_images: CriuImageSetV2 {
                path: CRIU_DIR.to_string(),
                total_size_bytes: CRIU_IMG.len() as u64,
                file_count: 1,
                files: vec![CriuImageFile {
                    path: "criu/core-1.img".to_string(),
                    size_bytes: CRIU_IMG.len() as u64,
                    sha256: sha256_hex(CRIU_IMG),
                }],
            },
            resources: v1.resources.clone(),
            stdio: StdioIdentity {
                stdin: StdinIdentity { kind: StdinKind::DevNull, pipe_inode: None },
                stdout: StreamIdentity { kind: StreamKind::Pipe, pipe_inode: Some(101) },
                stderr: StreamIdentity { kind: StreamKind::Pipe, pipe_inode: Some(102) },
                tty: false,
            },
            destination_spec: DestinationSpec {
                argv: vec!["/bin/true".to_string()],
                env: Vec::new(),
                cwd: "/".to_string(),
                user: String::new(),
                hostname: String::new(),
                domainname: String::new(),
                limits: DestinationLimits {
                    memory_max_bytes: 67_108_864,
                    cpu_quota: -1,
                    cpu_period: 100_000,
                    cpu_weight: 250,
                    pids_max: 64,
                    shm_size: 67_108_864,
                    memory_swap: -1,
                    nano_cpus: 0,
                    cpu_shares: 0,
                },
                restart_policy: RestartPolicySpec { name: "no".to_string(), max_retries: 0 },
                tty: false,
                open_stdin: false,
                privileged: false,
                caps: 0,
                cap_add: Vec::new(),
                cap_drop: Vec::new(),
                security_opt: Vec::new(),
                log_config: LogConfigSpec { kind: "json-file".to_string(), config: Default::default() },
                stop_signal: None,
                stop_timeout_s: None,
                readonly_rootfs: false,
                pid_mode: String::new(),
                init: None,
            },
            security: SecurityContext {
                uid: Some(0),
                gid: Some(0),
                supplementary_gids: Some(vec![0]),
                cap_effective: Some(0),
                cap_permitted: Some(0),
                cap_inheritable: Some(0),
                cap_bounding: Some(0),
                cap_ambient: Some(0),
                no_new_privs: Some(false),
                seccomp_mode: Some(SeccompMode::Disabled),
                seccomp_filter_count: Some(0),
                apparmor_label: Some("kiri-default (enforce)".to_string()),
                selinux_label: Some(String::new()),
            },
            network: NetworkFacts {
                mode: NetworkMode::None,
                shape: NetworkShape {
                    netns_ownership: NamespaceOwnership::Own,
                    interface_count: Some(1),
                    loopback_only: Some(true),
                    established_tcp: EstablishedTcp::AbsentProven,
                },
            },
            file_locks: FileLockState::AbsentProven,
            required_criu_restore_capabilities: REQUIRED_CRIU_RESTORE_CAPABILITIES
                .iter()
                .map(|s| s.to_string())
                .collect(),
            eligibility: RestoreEligibility {
                policy_version: RESTORE_POLICY_VERSION,
                eligible: true,
                reasons: Vec::new(),
            },
            state: ArtifactState::Complete,
        };
        m.eligibility = m.restore_eligibility();
        assert!(m.eligibility.eligible, "{:?}", m.eligibility);
        m
    }

    pub(crate) fn fill(staged: &StagedPublication) {
        staged.write_payload("rootfs/upper.tar", UPPER).unwrap();
        staged.write_payload("external/etc-hostname", HOSTNAME).unwrap();
        staged.write_payload("external/etc-hosts", HOSTS).unwrap();
        staged.write_payload("external/etc-resolv.conf", RESOLV).unwrap();
        let criu = staged.ensure_dir("criu").unwrap();
        fs::write(criu.join("core-1.img"), CRIU_IMG).unwrap();
    }

    pub(crate) fn open_registry(name: &str) -> (PathBuf, Arc<CheckpointRegistry>) {
        let root = std::env::temp_dir().join(format!("kiri-m219-prepare-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let registry = Arc::new(CheckpointRegistry::open_at(root.join("checkpoints")).unwrap());
        (root, registry)
    }

    pub(crate) fn publish_v2(registry: &Arc<CheckpointRegistry>, id: &str, m: CheckpointManifestV2) {
        let staged = registry.begin_publication(id).unwrap();
        fill(&staged);
        staged.commit(ParsedManifest::V2(m)).unwrap();
    }

    struct FakeAgent {
        calls: Mutex<Vec<String>>,
        last: Mutex<Option<RestorePrepareRequestOwned>>,
        report: RestorePrepareReportOwned,
        discard_report: RestorePrepareDiscardReportOwned,
        lease_probe: Option<(Arc<CheckpointRegistry>, String)>,
        lease_count_during: Mutex<Option<usize>>,
        prepare_io_err: bool,
        discard_io_err: bool,
        delete_probe: bool,
        delete_blocked: Mutex<Option<bool>>,
    }

    impl FakeAgent {
        fn new(report: RestorePrepareReportOwned) -> Self {
            FakeAgent {
                calls: Mutex::new(Vec::new()),
                last: Mutex::new(None),
                report,
                discard_report: RestorePrepareDiscardReportOwned {
                    ok: true,
                    error_code: String::new(),
                    detail: String::new(),
                    degraded: false,
                    attempt_id: String::new(),
                },
                lease_probe: None,
                lease_count_during: Mutex::new(None),
                prepare_io_err: false,
                discard_io_err: false,
                delete_probe: false,
                delete_blocked: Mutex::new(None),
            }
        }
        fn called(&self, what: &str) -> bool {
            self.calls.lock().unwrap().iter().any(|c| c == what)
        }
        fn last(&self) -> RestorePrepareRequestOwned {
            self.last.lock().unwrap().clone().unwrap()
        }
    }

    impl RestorePrepareAgent for FakeAgent {
        fn prepare(
            &self,
            request: &RestorePrepareRequestOwned,
            _call_timeout: Duration,
        ) -> io::Result<RestorePrepareReportOwned> {
            self.calls.lock().unwrap().push("prepare".into());
            *self.last.lock().unwrap() = Some(request.clone());
            if let Some((registry, id)) = &self.lease_probe {
                *self.lease_count_during.lock().unwrap() =
                    Some(registry.lease_count(id));
                if self.delete_probe {
                    // Concurrent deletion attempt while the lease is
                    // held (agent still copying): must be refused.
                    let blocked = registry.delete(id).is_err();
                    *self.delete_blocked.lock().unwrap() = Some(blocked);
                }
            }
            if self.prepare_io_err {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "link lost (fake)"));
            }
            Ok(self.report.clone())
        }
        fn discard(
            &self,
            _attempt_id: &str,
            _call_timeout: Duration,
        ) -> io::Result<RestorePrepareDiscardReportOwned> {
            self.calls.lock().unwrap().push("discard".into());
            if self.discard_io_err {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "link lost (fake)"));
            }
            Ok(self.discard_report.clone())
        }
    }

    fn ok_report() -> RestorePrepareReportOwned {
        RestorePrepareReportOwned {
            ok: true,
            error_code: String::new(),
            stage: restore_prep::STAGE_NONE,
            reason_code: String::new(),
            detail: "prepared".into(),
            degraded: false,
            attempt_id: String::new(),
            checkpoint_id: "ckpt-1".into(),
            new_container_id: "new-1".into(),
            criu_files_verified: 1,
            staged_bytes: 100,
            cgroup_name: "restore-attempt-x".into(),
            new_stdout_pipe_inode: 0,
            new_stderr_pipe_inode: 0,
            stdin_kind: restore_prep::STREAM_DEV_NULL,
            cgroup_path: "/sys/fs/cgroup/kiri/restore-attempt-x".into(),
            cgroup_ino: 7,
            cgroup_dev: 8,
        }
    }

    fn request(id: &str) -> PrepareRequest {
        PrepareRequest {
            checkpoint_id: id.to_string(),
            new_container_id: "new-1".to_string(),
            timeout: Duration::from_secs(60),
        }
    }

    #[test]
    fn eligible_v2_prepares_under_lease_with_descriptor() {
        let (_root, registry) = open_registry("eligible");
        publish_v2(&registry, "ckpt-1", eligible_v2("ckpt-1"));
        let mut agent = FakeAgent::new(ok_report());
        agent.lease_probe = Some((registry.clone(), "ckpt-1".into()));
        let out = prepare_checkpoint_restore(
            &registry,
            &agent,
            "instance-test-1",
            &request("ckpt-1"),
        )
        .unwrap();
        assert!(out.ok);
        // Lease held across the agent call, released after.
        assert_eq!(*agent.lease_count_during.lock().unwrap(), Some(1));
        assert_eq!(registry.lease_count("ckpt-1"), 0);
        let d = agent.last();
        assert_eq!(d.checkpoint_id, "ckpt-1");
        assert_eq!(d.new_container_id, "new-1");
        assert!(d.attempt_id.starts_with("attempt-"));
        assert_eq!(d.format_version, 2);
        assert_eq!(d.manifest_origin_instance_id, "instance-test-1");
        assert_eq!(d.expected_origin_instance_id, "instance-test-1");
        assert_eq!(d.manifest_sha256_hex.len(), 64);
        assert_eq!(d.criu_files.len(), 1);
        assert_eq!(d.upper.path, "rootfs/upper.tar");
        assert_eq!(d.etc[0].path, "external/etc-hostname");
        assert_eq!(d.etc[2].path, "external/etc-resolv.conf");
        assert_eq!(d.sec_present, checkpoint_sec::ALL);
        assert_eq!(d.file_locks, checkpoint_lock::ABSENT_PROVEN);
        assert_eq!(d.limits.memory_max, 67_108_864);
        assert_eq!(d.limits.cpu_quota, 0, "-1 sentinel maps to unlimited");
        assert_eq!(d.limits.swap_max, kiri_proto::NO_LIMIT);
        assert_eq!(d.layer_digests.len(), 1);
        assert!(!agent.called("discard"));
        // No secret-bearing spec values ride the descriptor.
        let rendered = format!("{d:?}");
        assert!(!rendered.contains("/bin/true"), "argv must not leak: {rendered}");
    }

    #[test]
    fn ineligible_v2_never_reaches_agent() {
        let (_root, registry) = open_registry("ineligible");
        let mut m = eligible_v2("ckpt-1");
        m.file_locks = FileLockState::Unknown;
        m.eligibility = m.restore_eligibility();
        publish_v2(&registry, "ckpt-1", m);
        let agent = FakeAgent::new(ok_report());
        let err = prepare_checkpoint_restore(
            &registry,
            &agent,
            "instance-test-1",
            &request("ckpt-1"),
        )
        .unwrap_err();
        assert_eq!(err.code, restore_prep::ERR_INELIGIBLE);
        assert_eq!(err.reason_code, "file_locks_unknown");
        assert!(!agent.called("prepare"));
        assert_eq!(registry.lease_count("ckpt-1"), 0);
    }

    #[test]
    fn v1_rejected_with_stable_code() {
        let (_root, registry) = open_registry("v1");
        let staged = registry.begin_publication("ckpt-1").unwrap();
        fill(&staged);
        staged.commit(ParsedManifest::V1(base_v1("ckpt-1"))).unwrap();
        let agent = FakeAgent::new(ok_report());
        let err = prepare_checkpoint_restore(
            &registry,
            &agent,
            "instance-test-1",
            &request("ckpt-1"),
        )
        .unwrap_err();
        assert_eq!(err.code, "restore_format_unsupported");
        assert!(!agent.called("prepare"));
    }

    #[test]
    fn provenance_mismatch_rejected() {
        let (_root, registry) = open_registry("provenance");
        publish_v2(&registry, "ckpt-1", eligible_v2("ckpt-1"));
        let agent = FakeAgent::new(ok_report());
        let err = prepare_checkpoint_restore(
            &registry,
            &agent,
            "a-different-instance",
            &request("ckpt-1"),
        )
        .unwrap_err();
        assert_eq!(err.code, restore_prep::ERR_PROVENANCE_MISMATCH);
        assert!(!agent.called("prepare"));
    }

    #[test]
    fn missing_artifact_rejected() {
        let (_root, registry) = open_registry("missing");
        let agent = FakeAgent::new(ok_report());
        let err = prepare_checkpoint_restore(
            &registry,
            &agent,
            "instance-test-1",
            &request("ckpt-nope"),
        )
        .unwrap_err();
        assert_eq!(err.code, restore_prep::ERR_ARTIFACT_MISSING);
        assert!(!agent.called("prepare"));
    }

    #[test]
    fn agent_failure_discards_and_reports_stage() {
        let (_root, registry) = open_registry("agent-fail");
        publish_v2(&registry, "ckpt-1", eligible_v2("ckpt-1"));
        let mut report = ok_report();
        report.ok = false;
        report.error_code = restore_prep::ERR_ARTIFACT_CORRUPT.into();
        report.stage = restore_prep::STAGE_VERIFY;
        report.detail = "checksum mismatch".into();
        let agent = FakeAgent::new(report);
        let err = prepare_checkpoint_restore(
            &registry,
            &agent,
            "instance-test-1",
            &request("ckpt-1"),
        )
        .unwrap_err();
        assert_eq!(err.code, restore_prep::ERR_ARTIFACT_CORRUPT);
        assert_eq!(err.stage, restore_prep::STAGE_VERIFY);
        assert!(!err.degraded);
        assert!(agent.called("discard"), "daemon must sweep the attempt");
        assert_eq!(registry.lease_count("ckpt-1"), 0);
    }

    #[test]
    fn concurrent_delete_blocked_while_prepare_holds_lease() {
        let (_root, registry) = open_registry("lease-delete");
        publish_v2(&registry, "ckpt-1", eligible_v2("ckpt-1"));
        let mut agent = FakeAgent::new(ok_report());
        agent.lease_probe = Some((registry.clone(), "ckpt-1".into()));
        agent.delete_probe = true;
        prepare_checkpoint_restore(&registry, &agent, "instance-test-1", &request("ckpt-1"))
            .unwrap();
        assert_eq!(*agent.delete_blocked.lock().unwrap(), Some(true));
        // After release, deletion works again.
        registry.delete("ckpt-1").unwrap();
    }

    #[test]
    fn link_loss_during_prepare_discards_or_degrades() {
        let (_root, registry) = open_registry("link-loss");
        publish_v2(&registry, "ckpt-1", eligible_v2("ckpt-1"));
        let mut agent = FakeAgent::new(ok_report());
        agent.prepare_io_err = true;
        let err = prepare_checkpoint_restore(
            &registry, &agent, "instance-test-1", &request("ckpt-1"),
        )
        .unwrap_err();
        assert_eq!(err.code, restore_prep::ERR_PREPARATION_FAILED);
        assert!(!err.degraded, "confirmed discard after link loss: {err}");
        assert!(agent.called("discard"));
        assert_eq!(registry.lease_count("ckpt-1"), 0);

        // Link loss + unconfirmable discard: degraded, never hidden.
        let mut agent = FakeAgent::new(ok_report());
        agent.prepare_io_err = true;
        agent.discard_io_err = true;
        let err = prepare_checkpoint_restore(
            &registry, &agent, "instance-test-1", &request("ckpt-1"),
        )
        .unwrap_err();
        assert!(err.degraded, "unconfirmable cleanup must be degraded: {err}");
    }

    #[test]
    fn degraded_discard_is_reported_not_hidden() {
        let (_root, registry) = open_registry("degraded");
        publish_v2(&registry, "ckpt-1", eligible_v2("ckpt-1"));
        let mut report = ok_report();
        report.ok = false;
        report.error_code = restore_prep::ERR_PREPARATION_FAILED.into();
        report.stage = restore_prep::STAGE_CGROUP;
        let mut agent = FakeAgent::new(report);
        agent.discard_report = RestorePrepareDiscardReportOwned {
            ok: false,
            error_code: restore_prep::ERR_PREPARATION_FAILED.into(),
            detail: "cgroup not empty".into(),
            degraded: true,
            attempt_id: String::new(),
        };
        let err = prepare_checkpoint_restore(
            &registry,
            &agent,
            "instance-test-1",
            &request("ckpt-1"),
        )
        .unwrap_err();
        assert!(err.degraded, "incomplete cleanup must surface: {err}");
        let _ = HashMap::<String, String>::new();
    }
    // ---- disposable-VM client (ignored in normal runs) ------------------
    //
    // Spawns a real agent process (host-process topology over a unix
    // socket in KIRI_AGENT_DIR) and drives the real daemon entry
    // point against it, speaking framed protocol directly instead of
    // VmLink (the lab daemon is stopped while this runs; VmLink
    // mapping itself is unit-covered). Env: KIRI_PREP_STORE
    // (default /var/lib/kiri), KIRI_PREP_CKPT, KIRI_PREP_NEW_ID,
    // KIRI_PREP_MODE=prepare|hold|keep, KIRI_PREP_HOLD_SECS,
    // KIRI_PREP_TIMEOUT_SECS, KIRI_INIT_BIN.
    #[cfg(unix)]
    struct SocketAgent {
        stream: Mutex<std::os::unix::net::UnixStream>,
    }

    #[cfg(unix)]
    fn read_frame(stream: &mut std::os::unix::net::UnixStream) -> io::Result<Vec<u8>> {
        use std::io::Read as _;
        let mut header = [0u8; 4];
        stream.read_exact(&mut header)?;
        let len = u32::from_le_bytes(header) as usize;
        if len == 0 || len > 16 * 1024 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "frame len"));
        }
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body)?;
        let mut frame = Vec::with_capacity(4 + len);
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    #[cfg(unix)]
    impl RestorePrepareAgent for SocketAgent {
        fn prepare(
            &self,
            request: &RestorePrepareRequestOwned,
            _call_timeout: Duration,
        ) -> io::Result<RestorePrepareReportOwned> {
            use std::io::Write as _;
            let mut buf = Vec::new();
            kiri_proto::encode_restore_prepare_request(&mut buf, request);
            let mut stream = self.stream.lock().unwrap();
            stream.write_all(&buf)?;
            let frame = read_frame(&mut stream)?;
            match kiri_proto::decode(&frame) {
                Ok(kiri_proto::Msg::RestorePrepareReport(r)) => Ok(r.to_owned()),
                Ok(other) => Err(io::Error::other(format!("unexpected {other:?}"))),
                Err(e) => Err(io::Error::other(format!("decode: {e:?}"))),
            }
        }
        fn discard(
            &self,
            attempt_id: &str,
            _call_timeout: Duration,
        ) -> io::Result<RestorePrepareDiscardReportOwned> {
            use std::io::Write as _;
            let mut buf = Vec::new();
            kiri_proto::Msg::RestorePrepareDiscard { attempt_id }.encode(&mut buf);
            let mut stream = self.stream.lock().unwrap();
            stream.write_all(&buf)?;
            let frame = read_frame(&mut stream)?;
            match kiri_proto::decode(&frame) {
                Ok(kiri_proto::Msg::RestorePrepareDiscardReport(r)) => Ok(r.to_owned()),
                Ok(other) => Err(io::Error::other(format!("unexpected {other:?}"))),
                Err(e) => Err(io::Error::other(format!("decode: {e:?}"))),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "M2.19 disposable-VM preparation client (see checkpoint-restore-preparation-report.md)"]
    fn restore_prepare_vm_client() {
        use std::io::Write as _;
        use std::time::Instant;
        let store = std::env::var("KIRI_PREP_STORE").unwrap_or_else(|_| "/var/lib/kiri".into());
        let store_path = PathBuf::from(&store);
        let ckpt = std::env::var("KIRI_PREP_CKPT").expect("KIRI_PREP_CKPT is required");
        let new_id = std::env::var("KIRI_PREP_NEW_ID")
            .unwrap_or_else(|_| "m219-restored-1".into());
        let mode = std::env::var("KIRI_PREP_MODE").unwrap_or_else(|_| "prepare".into());
        let hold_secs: u64 = std::env::var("KIRI_PREP_HOLD_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(30);
        let timeout_secs: u64 = std::env::var("KIRI_PREP_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(600);
        let init_bin = std::env::var("KIRI_INIT_BIN")
            .unwrap_or_else(|_| "/opt/m219/bin/kiri-init".into());
        let home = store_path.join("lab-home");
        let _ = fs::create_dir_all(&home);
        let agent_dir = store_path.join("m219-agentdir");
        let _ = fs::remove_dir_all(&agent_dir);
        fs::create_dir_all(&agent_dir).unwrap();
        let listen_path = agent_dir.join(format!("h{}.sock", kiri_proto::HOST_PORT));
        let listener = std::os::unix::net::UnixListener::bind(&listen_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut agent = std::process::Command::new(&init_bin)
            .env("KIRI_AGENT_DIR", &agent_dir)
            .env("KIRI_AGENT_DATA", &store_path)
            .env("KIRI_DATA_DIR", &store_path)
            .env("HOME", &home)
            .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn agent");
        // Accept the agent's dial (bounded).
        let mut stream = {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            panic!("agent did not dial within 60s");
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            }
        };
        stream.set_nonblocking(false).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(900)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
        let hello_frame = read_frame(&mut stream).expect("agent hello");
        match kiri_proto::decode(&hello_frame) {
            Ok(kiri_proto::Msg::Hello(h)) => {
                assert_eq!(h.protocol, kiri_proto::PROTOCOL, "agent protocol");
                println!("AGENT_HELLO protocol={}", h.protocol);
            }
            other => panic!("expected agent Hello, got {other:?}"),
        }
        let registry = Arc::new(CheckpointRegistry::open(&store_path).unwrap());
        let origin = super::super::checkpoint_capture::origin_instance_id(&store_path)
            .expect("origin instance id")
            .to_string();
        let socket_agent = SocketAgent {
            stream: Mutex::new(stream),
        };
        let request = PrepareRequest {
            checkpoint_id: ckpt.clone(),
            new_container_id: new_id.clone(),
            timeout: Duration::from_secs(timeout_secs),
        };
        let result = prepare_checkpoint_restore(&registry, &socket_agent, &origin, &request);
        match result {
            Ok(report) => {
                println!(
                    "PREPARE_OK attempt={} cgroup={} files={} staged={} stdout_inode={} stderr_inode={}",
                    report.attempt_id,
                    report.cgroup_name,
                    report.criu_files_verified,
                    report.staged_bytes,
                    report.new_stdout_pipe_inode,
                    report.new_stderr_pipe_inode
                );
                let _ = std::io::stdout().flush();
                match mode.as_str() {
                    "hold" => {
                        println!("PREPARED_HOLDING");
                        let _ = std::io::stdout().flush();
                        std::thread::sleep(Duration::from_secs(hold_secs));
                        let d = socket_agent
                            .discard(&report.attempt_id, Duration::from_secs(60))
                            .expect("discard after hold");
                        println!("DISCARDED ok={} degraded={}", d.ok, d.degraded);
                    }
                    "keep" => {
                        println!("PREPARED_HOLDING");
                        let _ = std::io::stdout().flush();
                        loop {
                            std::thread::sleep(Duration::from_secs(3600));
                        }
                    }
                    _ => {
                        let d = socket_agent
                            .discard(&report.attempt_id, Duration::from_secs(60))
                            .expect("discard after prepare");
                        println!("DISCARD_OK ok={} degraded={}", d.ok, d.degraded);
                    }
                }
            }
            Err(e) => {
                println!(
                    "PREPARE_ERR code={} stage={} reason={} degraded={} detail={}",
                    e.code, e.stage, e.reason_code, e.degraded, e.detail
                );
                let _ = std::io::stdout().flush();
                if mode != "expect-err" {
                    panic!("preparation failed: {e}");
                }
            }
        }
        let _ = agent.kill();
        let _ = agent.wait();
    }


    // ---- M2.20 disposable-VM execute client (ignored) -------------------
    //
    // Spawns a real agent (host-process topology), prepares via the
    // daemon entry, optionally runs an unrelated container under the
    // SAME agent, then executes the restore and drains agent frames
    // (Output/Exited interleaved with the execute report) with
    // timestamps. Env: KIRI_PREP_STORE, KIRI_PREP_CKPT,
    // KIRI_PREP_NEW_ID, KIRI_INIT_BIN, KIRI_AGENT_LOG (agent stderr
    // file), KIRI_RESTORE_FAULT (passed to the agent),
    // KIRI_EXEC_MODE=success|hold|keep, KIRI_EXEC_EXPECT=ok|err,
    // KIRI_EXEC_GO_FILE, KIRI_EXEC_TIMEOUT_SECS,
    // KIRI_EXEC_UNRELATED=1, KIRI_EXEC_LAYERS (comma digests),
    // KIRI_EXEC_OBSERVE_SECS, KIRI_EXEC_KILL_AFTER=1.

    #[cfg(unix)]
    impl RestoreExecuteAgent for SocketAgent {
        fn execute(
            &self,
            attempt_id: &str,
            timeout_secs: u32,
            _call_timeout: Duration,
        ) -> io::Result<kiri_proto::RestoreExecuteReportOwned> {
            use std::io::Write as _;
            let started = std::time::Instant::now();
            let mut buf = Vec::new();
            kiri_proto::Msg::RestoreExecuteQuery {
                attempt_id,
                timeout_secs,
            }
            .encode(&mut buf);
            let mut stream = self.stream.lock().unwrap();
            stream.write_all(&buf)?;
            stream.flush().unwrap();
            loop {
                let frame = read_frame(&mut stream)?;
                let t = started.elapsed().as_millis();
                match kiri_proto::decode(&frame) {
                    Ok(kiri_proto::Msg::RestoreExecuteReport(r)) => return Ok(r.to_owned()),
                    Ok(kiri_proto::Msg::Output { id, stream: st, data }) => {
                        println!(
                            "FRAME t_ms={t} OUTPUT id={id} stream={st:?} data={}",
                            String::from_utf8_lossy(data).trim_end()
                        );
                    }
                    Ok(kiri_proto::Msg::Exited(e)) => {
                        println!("FRAME t_ms={t} EXITED id={} code={}", e.id, e.code);
                    }
                    Ok(kiri_proto::Msg::Started { id, pid, starting }) => {
                        println!("FRAME t_ms={t} STARTED id={id} pid={pid} starting={starting}");
                    }
                    Ok(other) => {
                        println!("FRAME t_ms={t} OTHER {other:?}");
                    }
                    Err(e) => return Err(io::Error::other(format!("decode: {e:?}"))),
                }
                let _ = { use std::io::Write as _; std::io::stdout().flush() };
            }
        }
    }

    #[cfg(unix)]
    impl SocketAgent {
        fn send_frame(&self, buf: &[u8]) -> io::Result<()> {
            use std::io::Write as _;
            let mut stream = self.stream.lock().unwrap();
            stream.write_all(buf)?;
            stream.flush()
        }

        fn run_unrelated(&self, layers: &[String]) -> io::Result<()> {
            let net = kiri_proto::Net {
                bridge: "",
                ip: [0; 4],
                prefix: 0,
                gateway: [0; 4],
                extra_hosts: &[],
                dns_names: &[],
                opts: &[],
            };
            let mut buf = Vec::new();
            kiri_proto::encode_run(
                &mut buf,
                "m220-other",
                layers,
                &["/workload".to_string()],
                &[] as &[String],
                "/",
                "",
                "m220-other",
                kiri_proto::run_flags::NET_NONE,
                net,
                &[] as &[String],
                &kiri_proto::Limits::default(),
                0,
                &[] as &[String],
                &[],
            );
            self.send_frame(&buf)
        }

        /// Drains frames for `secs`, printing them; returns
        /// (saw_output_for_id, exit_code_for_id).
        fn drain(&self, secs: u64, want_id: &str) -> (bool, Option<i32>) {
            let started = std::time::Instant::now();
            let mut saw = false;
            let mut code = None;
            let mut stream = self.stream.lock().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
            while started.elapsed() < Duration::from_secs(secs) {
                match read_frame(&mut stream) {
                    Ok(frame) => {
                        let t = started.elapsed().as_millis();
                        match kiri_proto::decode(&frame) {
                            Ok(kiri_proto::Msg::Output { id, stream: st, data }) => {
                                if id == want_id {
                                    saw = true;
                                }
                                println!(
                                    "DRAIN t_ms={t} OUTPUT id={id} stream={st:?} data={}",
                                    String::from_utf8_lossy(data).trim_end()
                                );
                            }
                            Ok(kiri_proto::Msg::Exited(e)) => {
                                println!("DRAIN t_ms={t} EXITED id={} code={}", e.id, e.code);
                                if e.id == want_id {
                                    code = Some(e.code);
                                    break;
                                }
                            }
                            Ok(kiri_proto::Msg::Started { id, pid, starting }) => {
                                println!("DRAIN t_ms={t} STARTED id={id} pid={pid} starting={starting}");
                            }
                            Ok(other) => println!("DRAIN t_ms={t} OTHER {other:?}"),
                            Err(e) => {
                                println!("DRAIN decode err {e:?}");
                                break;
                            }
                        }
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut => {}
                    Err(e) => {
                        println!("DRAIN read err {e}");
                        break;
                    }
                }
                let _ = { use std::io::Write as _; std::io::stdout().flush() };
            }
            let _ = stream.set_read_timeout(Some(Duration::from_secs(900)));
            (saw, code)
        }

        fn kill(&self, id: &str, signal: u32) -> io::Result<()> {
            let mut buf = Vec::new();
            kiri_proto::Msg::Kill { id, signal }.encode(&mut buf);
            self.send_frame(&buf)
        }
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "M2.20 disposable-VM restore-execute client (see checkpoint-restore-agent-report.md)"]
    fn restore_execute_vm_client() {
        use std::io::Write as _;
        use std::time::Instant;
        let store = std::env::var("KIRI_PREP_STORE").unwrap_or_else(|_| "/var/lib/kiri".into());
        let store_path = PathBuf::from(&store);
        let ckpt = std::env::var("KIRI_PREP_CKPT").expect("KIRI_PREP_CKPT is required");
        let new_id =
            std::env::var("KIRI_PREP_NEW_ID").unwrap_or_else(|_| "m220-restored-1".into());
        let mode = std::env::var("KIRI_EXEC_MODE").unwrap_or_else(|_| "success".into());
        let expect = std::env::var("KIRI_EXEC_EXPECT").unwrap_or_else(|_| "ok".into());
        let timeout_secs: u64 = std::env::var("KIRI_EXEC_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(180);
        let init_bin =
            std::env::var("KIRI_INIT_BIN").unwrap_or_else(|_| "/opt/m220/bin/kiri-init".into());
        let home = store_path.join("lab-home");
        let _ = fs::create_dir_all(&home);
        let agent_dir = store_path.join("m220-agentdir");
        let _ = fs::remove_dir_all(&agent_dir);
        fs::create_dir_all(&agent_dir).unwrap();
        let listen_path = agent_dir.join(format!("h{}.sock", kiri_proto::HOST_PORT));
        let listener = std::os::unix::net::UnixListener::bind(&listen_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut cmd = std::process::Command::new(&init_bin);
        cmd.env("KIRI_AGENT_DIR", &agent_dir)
            .env("KIRI_AGENT_DATA", &store_path)
            .env("KIRI_DATA_DIR", &store_path)
            .env("HOME", &home)
            .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null());
        if let Ok(fault) = std::env::var("KIRI_RESTORE_FAULT") {
            if !fault.is_empty() {
                cmd.env("KIRI_RESTORE_FAULT", fault);
            }
        }
        if let Ok(log) = std::env::var("KIRI_AGENT_LOG") {
            if let Some(parent) = Path::new(&log).parent() {
                let _ = fs::create_dir_all(parent);
            }
            match fs::File::create(&log) {
                Ok(f) => {
                    cmd.stderr(std::process::Stdio::from(f));
                }
                Err(_) => {}
            }
        }
        let mut agent = cmd.spawn().expect("spawn agent");
        let mut stream = {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            panic!("agent did not dial within 60s");
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            }
        };
        stream.set_nonblocking(false).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(900)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
        let hello_frame = read_frame(&mut stream).expect("agent hello");
        match kiri_proto::decode(&hello_frame) {
            Ok(kiri_proto::Msg::Hello(h)) => {
                assert_eq!(h.protocol, kiri_proto::PROTOCOL, "agent protocol");
                println!("AGENT_HELLO protocol={}", h.protocol);
            }
            other => panic!("expected agent Hello, got {other:?}"),
        }
        let registry = Arc::new(CheckpointRegistry::open(&store_path).unwrap());
        let origin = super::super::checkpoint_capture::origin_instance_id(&store_path)
            .expect("origin instance id")
            .to_string();
        let socket_agent = SocketAgent {
            stream: Mutex::new(stream),
        };
        let request = PrepareRequest {
            checkpoint_id: ckpt.clone(),
            new_container_id: new_id.clone(),
            timeout: Duration::from_secs(timeout_secs),
        };
        let report = prepare_checkpoint_restore(&registry, &socket_agent, &origin, &request)
            .expect("prepare");
        println!(
            "PREPARE_OK attempt={} cgroup={} root_pid=0",
            report.attempt_id, report.cgroup_name
        );
        let _ = { use std::io::Write as _; std::io::stdout().flush() };

        if mode == "hold" {
            println!("PREPARED_HOLDING");
            let _ = { use std::io::Write as _; std::io::stdout().flush() };
            if let Ok(go) = std::env::var("KIRI_EXEC_GO_FILE") {
                let deadline = Instant::now() + Duration::from_secs(900);
                while !Path::new(&go).exists() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(100));
                }
                println!("GO_FILE_SEEN {go}");
            } else {
                let hold: u64 = std::env::var("KIRI_PREP_HOLD_SECS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(30);
                std::thread::sleep(Duration::from_secs(hold));
            }
        }

        if std::env::var("KIRI_EXEC_UNRELATED").as_deref() == Ok("1") {
            let layers: Vec<String> = std::env::var("KIRI_EXEC_LAYERS")
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            socket_agent.run_unrelated(&layers).expect("run unrelated");
            let (saw, _) = socket_agent.drain(3, "m220-other");
            println!("UNRELATED_STARTED saw_output={saw}");
        }

        let exec_result = execute_prepared_restore(
            &socket_agent,
            &report.attempt_id,
            Duration::from_secs(timeout_secs),
        );
        match exec_result {
            Ok(r) => {
                println!(
                    "EXEC_REPORT ok={} code={} stage={} degraded={} root_pid={} root_starttime={} criu_pid={} criu_exit={} helpers={} criu_success={} detail={}",
                    r.ok, r.error_code, r.stage, r.degraded, r.root_pid, r.root_starttime,
                    r.criu_pid, r.criu_exit_code, r.helpers_killed, r.criu_success, r.detail
                );
                if expect == "ok" {
                    assert!(r.ok, "execute failed: {r:?}");
                    println!("EXEC_OK root_pid={} criu_pid={}", r.root_pid, r.criu_pid);
                } else {
                    assert!(!r.ok, "execute unexpectedly ok: {r:?}");
                    println!("EXEC_ERR_EXPECTED stage={} code={}", r.stage, r.error_code);
                }
                let _ = { use std::io::Write as _; std::io::stdout().flush() };
                if r.ok && std::env::var("KIRI_EXEC_OBSERVE_SECS").is_ok() {
                    let observe: u64 = std::env::var("KIRI_EXEC_OBSERVE_SECS")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(6);
                    let (saw, _) = socket_agent.drain(observe, &new_id);
                    println!("RESTORED_OUTPUT saw={saw}");
                }
                if r.ok && std::env::var("KIRI_EXEC_KILL_AFTER").as_deref() == Ok("1") {
                    socket_agent.kill(&new_id, 9).expect("kill restored");
                    let (_, code) = socket_agent.drain(15, &new_id);
                    println!("RESTORED_KILLED code={code:?}");
                }
            }
            Err(e) => {
                println!("EXEC_IO_ERR {e}");
                if mode != "keep" && expect != "err" {
                    panic!("execute io error: {e}");
                }
                println!("AGENT_DIED_OBSERVED");
            }
        }
        let _ = { use std::io::Write as _; std::io::stdout().flush() };
        if std::env::var("KIRI_EXEC_UNRELATED").as_deref() == Ok("1") {
            let _ = socket_agent.kill("m220-other", 9);
            let _ = socket_agent.drain(8, "m220-other");
        }
        let _ = agent.kill();
        let _ = agent.wait();
    }

}
