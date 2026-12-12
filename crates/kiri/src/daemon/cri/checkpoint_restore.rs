//! Daemon-side checkpoint restore orchestration (M2.21).
//!
//! One transaction from a verified format-v2 artifact to a new,
//! independently manageable Engine container identity:
//!
//! ```text
//! token lookup → artifact lease → registry validation → eligibility
//! recomputation → provenance → live host compatibility → image-layer
//! presence → identity reservation (durable) → agent preparation
//! (lease held until its staging is verified) → agent CRIU execution
//! → validated commit → Engine Running publication (durable) → done
//! ```
//!
//! CRIU details stay in the agent (M2.19 preparation + M2.20
//! execution, reached through the existing `checkpoint_prepare`
//! traits and the `VmLink` protocol). This module owns only daemon
//! concerns: the artifact lease, preflight gates, identity/intent
//! persistence (Engine), idempotency by request token, and crash
//! reconciliation. On any failure the transaction ends either in
//! proven cleanup (intent `Failed`, agent state discarded) or in an
//! explicitly retained `Degraded` intent — never in a hidden orphan
//! and never as a silently published container.
//!
//! This is the Kiri-specific standalone container restore API. It
//! creates no CRI container record and no Kubernetes Pod; CRI
//! `RestoreContainer` does not exist in CRI v1 and is not claimed.

use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use kiri_proto::{
    CheckpointFactsReportOwned, RestoreExecuteReportOwned, RestorePrepareDiscardReportOwned,
    RestorePrepareReportOwned, RestorePrepareRequestOwned, checkpoint_state,
};

use super::checkpoint::{
    CheckpointManifestV2, CompatibilityError, CriuVersion, HostCompatibility, ParsedManifest,
};
use super::checkpoint_eligibility::FactBool;
use super::checkpoint_prepare::{
    PrepareRequest, RestoreExecuteAgent, RestorePrepareAgent, execute_prepared_restore,
    prepare_checkpoint_restore,
};
use super::checkpoint_prober::{CriuProbe, CriuProbeState};
use super::checkpoint_recovery::{
    AttemptCgroupOps, AttemptIdentity, RecoveryOutcome, recover_attempt,
};
use super::checkpoint_registry::{CheckpointRegistry, RegistryError};
use crate::daemon::engine::{
    Engine, Error as EngineError, Limits, RestartPolicy, RestoreIntent, RestorePhase, Spec,
    random_hex,
};
use crate::daemon::vmlink::VmLink;

/// Longest caller-supplied restore timeout (also the preparation cap).
pub const MAX_RESTORE_TIMEOUT: Duration = Duration::from_secs(900);
/// Timeout when the caller supplies none.
pub const DEFAULT_RESTORE_TIMEOUT: Duration = Duration::from_secs(300);
/// Grace for agent discard calls after a failure.
const DISCARD_GRACE: Duration = Duration::from_secs(60);

/// One restore request: identity only. The caller cannot supply a
/// destination image, argv/env, mounts, paths or CRIU options — the
/// destination configuration comes from the verified artifact.
#[derive(Debug, Clone)]
pub struct RestoreRequest {
    pub checkpoint_id: String,
    /// Optional new container name (normal Engine rules).
    pub name: Option<String>,
    /// Bounded overall preparation/execution timeout.
    pub timeout: Duration,
    /// Optional idempotency token: retries with the same token
    /// resolve to the original intent/result and can never create a
    /// second restored container.
    pub idempotency_key: Option<String>,
}

/// Successful restore outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    pub container_id: String,
    pub name: String,
    pub checkpoint_id: String,
    /// True when the response was reconciled after a lost agent
    /// reply (the agent had committed; the daemon confirmed via a
    /// facts query instead of executing again).
    pub reconciled: bool,
    /// Agent reported degraded cleanup on an otherwise committed
    /// restore (the container is published and owned; flagged here).
    pub degraded: bool,
}

/// Which HTTP-shaped error kind a restore failure maps to (the API
/// layer translates to `engine::Error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreErrorKind {
    NotFound,
    Conflict,
    BadRequest,
    Forbidden,
    Io,
}

/// Structured restore failure: stable code + safe detail (codes and
/// ids only, never artifact paths or workload values) + the reserved
/// container id when one exists + degraded flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreError {
    pub code: String,
    pub detail: String,
    pub kind: RestoreErrorKind,
    pub container_id: Option<String>,
    pub degraded: bool,
}

impl RestoreError {
    fn new(code: &str, kind: RestoreErrorKind, detail: impl Into<String>) -> Self {
        RestoreError {
            code: code.to_string(),
            detail: detail.into(),
            kind,
            container_id: None,
            degraded: false,
        }
    }
    fn with_container(mut self, id: &str, degraded: bool) -> Self {
        self.container_id = Some(id.to_string());
        self.degraded = degraded;
        self
    }
}

impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for RestoreError {}

/// Maps a stable restore/agent code to its error kind.
fn kind_for_code(code: &str) -> RestoreErrorKind {
    match code {
        "checkpoint_restore_missing" | "restore_artifact_missing" => RestoreErrorKind::NotFound,
        "restore_format_unsupported"
        | "checkpoint_restore_corrupt"
        | "restore_artifact_corrupt"
        | "checkpoint_restore_timeout_invalid" => RestoreErrorKind::BadRequest,
        "checkpoint_restore_disabled" => RestoreErrorKind::Forbidden,
        "checkpoint_restore_ineligible"
        | "restore_ineligible"
        | "checkpoint_restore_provenance_mismatch"
        | "restore_provenance_mismatch"
        | "checkpoint_restore_host_incompatible"
        | "checkpoint_restore_image_layer_missing"
        | "checkpoint_restore_in_progress"
        | "checkpoint_restore_token_conflict"
        | "checkpoint_restore_degraded" => RestoreErrorKind::Conflict,
        _ => RestoreErrorKind::Io,
    }
}

fn err(code: &str, detail: impl Into<String>) -> RestoreError {
    let kind = kind_for_code(code);
    RestoreError::new(code, kind, detail)
}

// ---------------------------------------------------------------------
// Agent/host seams (production wraps VmLink; tests inject fakes)
// ---------------------------------------------------------------------

/// All agent operations a restore needs, behind one trait so tests
/// drive the whole transaction with a fake. Preparation/execution
/// go through the existing M2.19/M2.20 entry points.
pub trait RestoreAgent: Send + Sync {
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
    fn execute(
        &self,
        attempt_id: &str,
        timeout_secs: u32,
        call_timeout: Duration,
    ) -> io::Result<RestoreExecuteReportOwned>;
    /// Live-process facts for a container id (lost-response
    /// reconciliation): a running adopted root reports `OK` + pid.
    fn facts(&self, container_id: &str) -> io::Result<CheckpointFactsReportOwned>;
    /// Whether the agent link is known lost (terminal for this link;
    /// facts/discard cannot succeed through it). Production: the
    /// VmLink reader has published loss. Fakes default to false.
    fn link_lost(&self) -> bool {
        false
    }
}

/// Adapters from the combined trait to the existing thin traits.
struct PrepareAdapter<'a>(&'a dyn RestoreAgent);
struct ExecuteAdapter<'a>(&'a dyn RestoreAgent);

impl RestorePrepareAgent for PrepareAdapter<'_> {
    fn prepare(
        &self,
        request: &RestorePrepareRequestOwned,
        call_timeout: Duration,
    ) -> io::Result<RestorePrepareReportOwned> {
        self.0.prepare(request, call_timeout)
    }
    fn discard(
        &self,
        attempt_id: &str,
        call_timeout: Duration,
    ) -> io::Result<RestorePrepareDiscardReportOwned> {
        self.0.discard(attempt_id, call_timeout)
    }
}

impl RestoreExecuteAgent for ExecuteAdapter<'_> {
    fn execute(
        &self,
        attempt_id: &str,
        timeout_secs: u32,
        call_timeout: Duration,
    ) -> io::Result<RestoreExecuteReportOwned> {
        self.0.execute(attempt_id, timeout_secs, call_timeout)
    }
}

/// Production agent: the VM/host link.
pub struct VmRestoreAgent(pub Arc<VmLink>);

impl RestoreAgent for VmRestoreAgent {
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
    fn execute(
        &self,
        attempt_id: &str,
        timeout_secs: u32,
        call_timeout: Duration,
    ) -> io::Result<RestoreExecuteReportOwned> {
        self.0
            .restore_execute(attempt_id, timeout_secs, call_timeout)
    }
    fn facts(&self, container_id: &str) -> io::Result<CheckpointFactsReportOwned> {
        self.0.checkpoint_facts(container_id)
    }
    fn link_lost(&self) -> bool {
        self.0.is_disconnected()
    }
}

/// Live host-compatibility facts for preflight.
pub trait RestoreHostProbe: Send + Sync {
    fn compatibility(&self, origin_instance_id: &str) -> Result<HostCompatibility, RestoreError>;
}

/// Production probe: one fresh CRIU probe through the agent link.
pub struct VmRestoreHostProbe(pub Arc<VmLink>);

impl RestoreHostProbe for VmRestoreHostProbe {
    fn compatibility(&self, origin_instance_id: &str) -> Result<HostCompatibility, RestoreError> {
        let report = self.0.criu_probe().map_err(|_| {
            err(
                "checkpoint_restore_host_incompatible",
                "host CRIU probe unavailable",
            )
        })?;
        let probe = CriuProbe::from_wire(&report);
        host_compatibility_from_probe(&probe, origin_instance_id)
    }
}

/// Builds [`HostCompatibility`] from one interpreted probe. Only a
/// `Ready` probe qualifies; capabilities are the demonstrated probe
/// facts plus `swrk-restore-sibling`, which the live agent itself
/// implements (re-verified fail-closed by the agent at execute
/// spawn, M2.20 §5 — never taken from the artifact).
fn host_compatibility_from_probe(
    probe: &CriuProbe,
    origin_instance_id: &str,
) -> Result<HostCompatibility, RestoreError> {
    let incompatible = |why: &str| {
        err(
            "checkpoint_restore_host_incompatible",
            format!("host incompatibility: {why}"),
        )
    };
    if probe.state != CriuProbeState::Ready {
        return Err(incompatible("CRIU probe not ready"));
    }
    let version = probe
        .version
        .ok_or_else(|| incompatible("probe reported no CRIU version"))?;
    let kernel_release = probe
        .kernel_release
        .clone()
        .ok_or_else(|| incompatible("probe reported no kernel release"))?;
    let architecture = probe
        .architecture
        .clone()
        .ok_or_else(|| incompatible("probe reported no architecture"))?;
    let mut capabilities = vec!["swrk-restore-sibling".to_string()];
    if probe.external_mounts == FactBool::Yes {
        capabilities.push("external-mounts".to_string());
    }
    if probe.inherit_fd_restore == FactBool::Yes {
        capabilities.push("inherit-fd".to_string());
    }
    Ok(HostCompatibility {
        architecture,
        kernel_release,
        cgroup_mode: if probe.cgroup_v2 == FactBool::Yes {
            super::checkpoint::CgroupMode::V2
        } else {
            super::checkpoint::CgroupMode::Unknown
        },
        criu_version: version,
        criu_check_passed: probe.check_passed == FactBool::Yes,
        proto_protocol: kiri_proto::PROTOCOL,
        criu_restore_capabilities: capabilities,
        origin_instance_id: origin_instance_id.to_string(),
    })
}

// ---------------------------------------------------------------------
// Destination Spec conversion (validated v2 artifact -> Engine Spec)
// ---------------------------------------------------------------------

/// Builds the Engine `Spec` for the restored container from the
/// verified destination spec recorded in the artifact. Pure; the
/// caller has already established eligibility (network `none`, no
/// tty/open-stdin/binds/volumes/devices/init, not privileged), so
/// the fields those shapes would need stay at their defaults.
pub fn spec_from_manifest(m: &CheckpointManifestV2) -> Spec {
    let d = &m.destination_spec;
    let l = &d.limits;
    Spec {
        image: m.image.image_ref.clone(),
        image_id: m.image.image_id.clone(),
        entrypoint: Vec::new(),
        cmd: d.argv.clone(),
        env: d.env.clone(),
        cwd: d.cwd.clone(),
        user: d.user.clone(),
        auto_remove: false,
        network_mode: "none".to_string(),
        labels: serde_json::json!({}),
        tty: false,
        open_stdin: false,
        restart: RestartPolicy {
            name: d.restart_policy.name.clone(),
            max_retries: d.restart_policy.max_retries,
        },
        console_size: None,
        aliases: Vec::new(),
        extra_hosts: Vec::new(),
        ports: Vec::new(),
        exposed: Vec::new(),
        mounts: Vec::new(),
        mount_info: Vec::new(),
        mount_request: serde_json::Value::Null,
        volumes: Vec::new(),
        anon_volumes: Vec::new(),
        privileged: false,
        limits: Limits {
            memory_max: l.memory_max_bytes,
            cpu_quota: l.cpu_quota,
            cpu_period: l.cpu_period,
            cpu_weight: l.cpu_weight,
            pids_max: l.pids_max,
            shm_size: l.shm_size,
            memory_swap: l.memory_swap,
            nano_cpus: l.nano_cpus,
            cpu_shares: l.cpu_shares,
        },
        caps: d.caps,
        cap_add: d.cap_add.clone(),
        cap_drop: d.cap_drop.clone(),
        security_opt: d.security_opt.clone(),
        readonly_rootfs: d.readonly_rootfs,
        hostname: d.hostname.clone(),
        stop_signal: d.stop_signal,
        stop_timeout: d.stop_timeout_s,
        healthcheck: None,
        shell: Vec::new(),
        init: d.init,
        extra_networks: Vec::new(),
        log_config: crate::daemon::logfile::LogConfig {
            kind: d.log_config.kind.clone(),
            config: d.log_config.config.clone(),
        },
        cri_log_path: String::new(),
        ipv4_address: String::new(),
        ipv6_address: String::new(),
        mac_address: String::new(),
        left_all_networks: false,
        dns: Vec::new(),
        dns_search: Vec::new(),
        dns_options: Vec::new(),
        domainname: d.domainname.clone(),
        links: Vec::new(),
        host_opts: serde_json::json!({}),
        volumes_from: Vec::new(),
        pid_mode: d.pid_mode.clone(),
        wsl_distro: None,
        process_label: String::new(),
        mount_label: String::new(),
    }
}

/// Engine `Container.layers` order (top-first) from the manifest's
/// image-order layer list (bottom-first; see capture).
fn layers_top_first(m: &CheckpointManifestV2) -> Vec<String> {
    m.image
        .layers
        .iter()
        .map(|l| l.digest.clone())
        .rev()
        .collect()
}

fn compatibility_label(e: &CompatibilityError) -> &'static str {
    match e {
        CompatibilityError::InvalidManifest(_) => "artifact_invalid",
        CompatibilityError::UnsupportedArchitecture(_) => "unsupported_architecture",
        CompatibilityError::ArchitectureMismatch { .. } => "architecture_mismatch",
        CompatibilityError::KernelMismatch { .. } => "kernel_mismatch",
        CompatibilityError::CgroupModeMismatch { .. } => "cgroup_mode_mismatch",
        CompatibilityError::ManifestCriuBelowSecurityFloor { .. } => {
            "manifest_criu_below_security_floor"
        }
        CompatibilityError::HostCriuBelowSecurityFloor { .. } => "host_criu_below_security_floor",
        CompatibilityError::HostCriuOlderThanManifest { .. } => "host_criu_older_than_manifest",
        CompatibilityError::CriuCheckFailed => "criu_check_failed",
        CompatibilityError::ProtocolMismatch { .. } => "protocol_mismatch",
        CompatibilityError::MissingCriuRestoreCapability { .. } => {
            "missing_criu_restore_capability"
        }
        CompatibilityError::ProvenanceMismatch { .. } => "provenance_mismatch",
    }
}

fn outcome(
    engine: &Engine,
    id: &str,
    checkpoint_id: &str,
    reconciled: bool,
    degraded: bool,
) -> RestoreOutcome {
    RestoreOutcome {
        container_id: id.to_string(),
        name: engine.container_name(id).unwrap_or_default(),
        checkpoint_id: checkpoint_id.to_string(),
        reconciled,
        degraded,
    }
}

/// Marks a reserved intent Failed/Degraded (best-effort persist;
/// the in-memory phase always advances) and builds its error.
fn fail_intent(
    engine: &Engine,
    id: &str,
    attempt_id: &str,
    code: &str,
    detail: impl Into<String>,
    degraded: bool,
) -> RestoreError {
    let phase = if degraded {
        RestorePhase::Degraded
    } else {
        RestorePhase::Failed
    };
    engine.set_restore_phase_best_effort(id, phase, attempt_id, 0, code, degraded);
    err(code, detail.into()).with_container(id, degraded)
}

/// Deterministic transaction-boundary hook (M2.22 §5). Compiled only
/// with `--features restore-fault-hooks` (never a release build): when
/// `KIRI_RESTORE_FAULT_HOOK` names `point`, log an unmistakable marker
/// and park this thread until the test harness kills the process (or
/// `KIRI_RESTORE_FAULT_HOOK_SECS` seconds elapse, for unit tests).
/// This is a test-harness mechanism inside the transaction thread —
/// no HTTP route, no IPC, no production configuration can arm it in
/// an ordinary build (the code does not exist there).
#[cfg(feature = "restore-fault-hooks")]
fn fault_park(point: &str) {
    if std::env::var("KIRI_RESTORE_FAULT_HOOK").ok().as_deref() != Some(point) {
        return;
    }
    eprintln!(
        "kiri-restore-fault-hook: parked at {point} pid={}",
        std::process::id()
    );
    match std::env::var("KIRI_RESTORE_FAULT_HOOK_SECS")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
    {
        Some(secs) => std::thread::sleep(Duration::from_secs_f64(secs.max(0.0))),
        None => loop {
            std::thread::sleep(Duration::from_millis(10));
        },
    }
}

#[cfg(not(feature = "restore-fault-hooks"))]
fn fault_park(_point: &str) {}

/// Daemon-side fallback for agent/guardian loss (M2.22 §4): only
/// when the agent link is known lost (facts/discard cannot succeed
/// through it) and the attempt's cgroup identity was recorded at
/// preparation. Freezes the proven attempt cgroup first (fast),
/// then kills and proves emptiness (`checkpoint_recovery`).
/// Returns true only on `ProvenEmpty` — process termination proven;
/// agent-side staging files remain for the agent-restart sweep, they
/// hold no running workload. Any other outcome keeps the intent
/// Degraded with resources retained, never claimed as cleaned up.
fn daemon_link_loss_fallback(
    agent: &dyn RestoreAgent,
    identity: &AttemptIdentity,
    cgroup_ops: &dyn AttemptCgroupOps,
    container_id: &str,
) -> bool {
    if !agent.link_lost() {
        return false;
    }
    match recover_attempt(
        identity,
        cgroup_ops,
        Duration::from_millis(500),
        Duration::from_millis(25),
    ) {
        RecoveryOutcome::ProvenEmpty { members_seen } => {
            crate::diag::error!(
                "checkpoint restore daemon fallback proved the attempt cgroup empty after agent link loss",
                container = &container_id[..12.min(container_id.len())],
                members_seen = members_seen,
            );
            true
        }
        RecoveryOutcome::IdentityMismatch => {
            crate::diag::error!(
                "checkpoint restore daemon fallback refused: attempt cgroup identity mismatch after agent link loss (resources retained)",
                container = &container_id[..12.min(container_id.len())],
            );
            false
        }
        RecoveryOutcome::Unproven { reason } => {
            crate::diag::error!(
                "checkpoint restore daemon fallback could not prove cleanup after agent link loss (resources retained)",
                container = &container_id[..12.min(container_id.len())],
                reason = reason,
            );
            false
        }
    }
}

/// Runs one full restore transaction. See the module docs for the
/// phase model. `layer_exists` answers whether a manifest layer
/// digest is present in the local trusted image store.
/// `cgroup_ops` is the daemon fallback's cgroupfs seam (real ops in
/// production; only consulted after a proven agent-link loss).
pub fn restore_checkpoint(
    engine: &Engine,
    registry: &Arc<CheckpointRegistry>,
    agent: &dyn RestoreAgent,
    probe: &dyn RestoreHostProbe,
    layer_exists: &dyn Fn(&str) -> bool,
    cgroup_ops: &dyn AttemptCgroupOps,
    request: &RestoreRequest,
) -> Result<RestoreOutcome, RestoreError> {
    if !engine.checkpoint_restore_enabled() {
        return Err(err(
            "checkpoint_restore_disabled",
            "checkpoint restore is disabled on this daemon (enable with KIRI_CHECKPOINT_RESTORE=1 and restart)",
        ));
    }
    if request.timeout.is_zero() || request.timeout > MAX_RESTORE_TIMEOUT {
        return Err(err(
            "checkpoint_restore_timeout_invalid",
            format!(
                "timeout must be between 1s and {}s",
                MAX_RESTORE_TIMEOUT.as_secs()
            ),
        ));
    }
    let token = request
        .idempotency_key
        .as_deref()
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("restore-{}", random_hex(16)));

    // Idempotent retry: resolve to the original intent/result. A
    // lost HTTP response after success therefore returns the same
    // container; it can never start a second restore.
    if let Some((id, intent)) = engine.restore_by_token(&token) {
        if intent.checkpoint_id != request.checkpoint_id {
            return Err(err(
                "checkpoint_restore_token_conflict",
                "idempotency token was already used for a different checkpoint",
            ));
        }
        return match intent.phase {
            RestorePhase::Published => Ok(outcome(
                engine,
                &id,
                &request.checkpoint_id,
                false,
                intent.degraded,
            )),
            RestorePhase::AgentCommitted => {
                match engine.publish_restored_container(&id, intent.root_pid) {
                    Ok(()) => Ok(outcome(engine, &id, &request.checkpoint_id, true, false)),
                    Err(_) => Err(err(
                        "checkpoint_restore_persistence_failed",
                        "publishing the restored container could not be persisted; retry with the same token",
                    )
                    .with_container(&id, true)),
                }
            }
            RestorePhase::Failed | RestorePhase::Degraded => {
                let code = if intent.error_code.is_empty() {
                    "checkpoint_restore_failed"
                } else {
                    intent.error_code.as_str()
                };
                Err(err(code, "this restore request already failed; remove its container record to retry with a new token")
                    .with_container(&id, intent.degraded))
            }
            _ => Err(err(
                "checkpoint_restore_in_progress",
                "a restore with this idempotency token is already in progress",
            )),
        };
    }

    let instance_id =
        super::checkpoint_capture::origin_instance_id(engine.store.root()).map_err(|_| {
            err(
                "checkpoint_restore_provenance_mismatch",
                "host instance identity unavailable",
            )
        })?;

    // Lease first: held until the agent's verified staging copy is
    // complete (preparation returning is that proof) and, in this
    // orchestrator, until publication — deletion stays refused for
    // the whole transaction.
    let _lease = registry
        .acquire_lease(&request.checkpoint_id)
        .map_err(|e| match e {
            RegistryError::NotFound(_) => err(
                "checkpoint_restore_missing",
                format!("checkpoint {} not found", request.checkpoint_id),
            ),
            RegistryError::Corrupt(_) | RegistryError::Manifest(_) => err(
                "checkpoint_restore_corrupt",
                "checkpoint artifact failed validation",
            ),
            RegistryError::InvalidCheckpointId(_) => err(
                "checkpoint_restore_missing",
                format!("checkpoint {} not found", request.checkpoint_id),
            ),
            _ => err(
                "checkpoint_restore_corrupt",
                "checkpoint registry could not validate the artifact",
            ),
        })?;

    let entry = registry.read(&request.checkpoint_id).map_err(|_| {
        err(
            "checkpoint_restore_corrupt",
            "checkpoint artifact failed validation",
        )
    })?;
    let m = match &entry.manifest {
        ParsedManifest::V1(_) => {
            return Err(err(
                "restore_format_unsupported",
                "format v1 checkpoints cannot be restored; restore requires format v2",
            ));
        }
        ParsedManifest::V2(m) => m,
    };
    // Eligibility is recomputed from recorded facts, never the
    // persisted boolean (registry validation already required the
    // two to agree; this is the operative gate).
    let verdict = m.restore_eligibility();
    if !verdict.eligible {
        let reason = verdict
            .reasons
            .first()
            .map(|r| r.code().to_string())
            .unwrap_or_default();
        return Err(err(
            "checkpoint_restore_ineligible",
            format!("checkpoint is not restore-eligible ({reason})"),
        ));
    }
    if m.origin_instance_id != instance_id {
        return Err(err(
            "checkpoint_restore_provenance_mismatch",
            "checkpoint was captured by a different Kiri instance",
        ));
    }
    let host = probe.compatibility(&instance_id)?;
    m.validate_compatibility(&host).map_err(|e| {
        let code = if matches!(e, CompatibilityError::ProvenanceMismatch { .. }) {
            "checkpoint_restore_provenance_mismatch"
        } else {
            "checkpoint_restore_host_incompatible"
        };
        err(
            code,
            format!("host incompatibility: {}", compatibility_label(&e)),
        )
    })?;
    for layer in &m.image.layers {
        if !layer_exists(&layer.digest) {
            return Err(err(
                "checkpoint_restore_image_layer_missing",
                format!(
                    "image layer {} is not present in the local store",
                    layer.digest
                ),
            ));
        }
    }

    fault_park("after-validation");
    // Identity reservation, durable before the agent is contacted.
    let _layer_pin = engine.pin_layers(m.image.layers.iter().map(|l| l.digest.as_str()));
    let intent = RestoreIntent {
        checkpoint_id: m.checkpoint_id.clone(),
        source_engine_container_id: m.engine_container_id.clone(),
        request_token: token,
        attempt_id: String::new(),
        phase: RestorePhase::Reserved,
        error_code: String::new(),
        degraded: false,
        root_pid: 0,
        cgroup_name: String::new(),
        cgroup_path: String::new(),
        cgroup_ino: 0,
        cgroup_dev: 0,
        reserved_unix_ns: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0),
    };
    let id = engine
        .reserve_restore_container(
            request.name.clone(),
            spec_from_manifest(m),
            layers_top_first(m),
            intent,
        )
        .map_err(|e| match e {
            EngineError::BadRequest(msg) => RestoreError::new(
                "checkpoint_restore_name_invalid",
                RestoreErrorKind::BadRequest,
                msg,
            ),
            EngineError::Conflict(msg) => RestoreError::new(
                "checkpoint_restore_name_conflict",
                RestoreErrorKind::Conflict,
                msg,
            ),
            other => RestoreError::new(
                "checkpoint_restore_persistence_failed",
                RestoreErrorKind::Io,
                format!("reserving the restored container failed: {other:?}"),
            ),
        })?;

    fault_park("after-reserved");
    if let Err(e) = engine.set_restore_phase(&id, RestorePhase::Preparing, "", 0, "", false) {
        engine.discard_restore_reservation(&id);
        return Err(RestoreError::new(
            "checkpoint_restore_persistence_failed",
            RestoreErrorKind::Io,
            format!("persisting the restore intent failed: {e:?}"),
        ));
    }

    fault_park("after-preparing");
    // Agent preparation (stages + verifies private copies under the
    // lease; M2.19 transaction, discarding itself on failure).
    let prepare_agent = PrepareAdapter(agent);
    let report = match prepare_checkpoint_restore(
        registry,
        &prepare_agent,
        &instance_id,
        &PrepareRequest {
            checkpoint_id: request.checkpoint_id.clone(),
            new_container_id: id.clone(),
            timeout: request.timeout,
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            let detail = if e.reason_code.is_empty() {
                format!("agent preparation failed ({} stage {})", e.code, e.stage)
            } else {
                format!(
                    "agent preparation failed ({} stage {}: {})",
                    e.code, e.stage, e.reason_code
                )
            };
            return Err(fail_intent(engine, &id, "", &e.code, detail, e.degraded));
        }
    };
    // The destination-cgroup identity is part of the trusted report
    // (M2.22): leaf must be restore-<daemon-generated attempt>, the
    // path must end in that leaf, and the stat identity must be
    // present. Anything else cannot be acted on later, so the
    // preparation is not trusted.
    let cgroup_identity_ok = report.ok
        && report.cgroup_name == format!("restore-{}", report.attempt_id)
        && std::path::Path::new(&report.cgroup_path)
            .file_name()
            .map(|n| n.to_string_lossy() == report.cgroup_name)
            .unwrap_or(false)
        && report.cgroup_ino != 0
        && report.cgroup_dev != 0;
    if !report.ok
        || report.new_container_id != id
        || report.checkpoint_id != request.checkpoint_id
        || !cgroup_identity_ok
    {
        let degraded = !report.ok && report.degraded || report.ok;
        // A success-shaped report for the wrong identity cannot be
        // trusted: discard whatever it staged and report degraded.
        let _ = agent.discard(&report.attempt_id, DISCARD_GRACE);
        return Err(fail_intent(
            engine,
            &id,
            &report.attempt_id,
            "checkpoint_restore_agent_failed",
            "agent preparation report did not match the reservation",
            degraded,
        ));
    }
    let attempt_id = report.attempt_id.clone();
    let attempt_identity = AttemptIdentity {
        attempt_id: attempt_id.clone(),
        cgroup_name: report.cgroup_name.clone(),
        cgroup_path: std::path::PathBuf::from(&report.cgroup_path),
        cgroup_ino: report.cgroup_ino,
        cgroup_dev: report.cgroup_dev,
    };
    // Persist the recovery identity before Restoring: after this
    // point a daemon crash or link loss must still let the
    // supervisor prove the exact destination cgroup.
    if let Err(e) = engine.record_restore_cgroup(
        &id,
        &report.cgroup_name,
        &report.cgroup_path,
        report.cgroup_ino,
        report.cgroup_dev,
    ) {
        let degraded = match agent.discard(&attempt_id, DISCARD_GRACE) {
            Ok(d) => !(d.ok && !d.degraded),
            Err(_) => true,
        };
        return Err(fail_intent(
            engine,
            &id,
            &attempt_id,
            "checkpoint_restore_persistence_failed",
            format!("persisting the restore cgroup identity failed: {e:?}"),
            degraded,
        ));
    }

    fault_park("after-staging");
    if let Err(e) =
        engine.set_restore_phase(&id, RestorePhase::Restoring, &attempt_id, 0, "", false)
    {
        let degraded = match agent.discard(&attempt_id, DISCARD_GRACE) {
            Ok(d) => !(d.ok && !d.degraded),
            Err(_) => true,
        };
        return Err(fail_intent(
            engine,
            &id,
            &attempt_id,
            "checkpoint_restore_persistence_failed",
            format!("persisting the restore intent failed: {e:?}"),
            degraded,
        ));
    }

    fault_park("after-restoring");
    // Agent execution: CRIU restore to adoption (M2.20). The daemon
    // publishes nothing until this commits.
    let execute_agent = ExecuteAdapter(agent);
    let exec = execute_prepared_restore(&execute_agent, &attempt_id, request.timeout);
    match exec {
        Ok(r)
            if r.ok
                && r.new_container_id == id
                && r.checkpoint_id == request.checkpoint_id
                && r.root_pid > 0 =>
        {
            fault_park("after-execute-report");
            match engine.publish_restored_container(&id, r.root_pid) {
                Ok(()) => {
                    fault_park("after-running-persist");
                    Ok(outcome(engine, &id, &request.checkpoint_id, false, r.degraded))
                }
                Err(e) => {
                    // publish_* already reverted the in-memory record
                    // to AgentCommitted; persist that reconciliation
                    // state if the disk allows it now.
                    engine.set_restore_phase_best_effort(
                        &id,
                        RestorePhase::AgentCommitted,
                        &attempt_id,
                        r.root_pid,
                        "checkpoint_restore_persistence_failed",
                        true,
                    );
                    Err(RestoreError::new(
                        "checkpoint_restore_persistence_failed",
                        RestoreErrorKind::Io,
                        format!(
                            "the agent committed the restore but publishing it could not be persisted ({e:?}); retry with the same token"
                        ),
                    )
                    .with_container(&id, true))
                }
            }
        }
        Ok(r) if r.ok => {
            // Success-shaped report for the wrong identity: fail closed.
            let _ = agent.discard(&attempt_id, DISCARD_GRACE);
            Err(fail_intent(
                engine,
                &id,
                &attempt_id,
                "checkpoint_restore_agent_failed",
                "agent restore report did not match the reservation",
                true,
            ))
        }
        Ok(r) => {
            let discard = agent.discard(&attempt_id, DISCARD_GRACE);
            let mut degraded = r.degraded
                || match &discard {
                    Ok(d) => !(d.ok && !d.degraded),
                    Err(_) => true,
                };
            // Discard failed because the link died after the report:
            // the daemon fallback may still prove the attempt's
            // processes gone through its recorded cgroup identity.
            if discard.is_err()
                && daemon_link_loss_fallback(agent, &attempt_identity, cgroup_ops, &id)
            {
                degraded = false;
            }
            let code = if r.error_code.is_empty() {
                "checkpoint_restore_agent_failed"
            } else {
                r.error_code.as_str()
            };
            Err(fail_intent(
                engine,
                &id,
                &attempt_id,
                code,
                format!("agent restore failed (stage {})", r.stage),
                degraded,
            ))
        }
        Err(io_err) => {
            // Lost response / link failure. The agent may have
            // committed: reconcile through a facts query (never by
            // executing again under this token). The commit report
            // can race this error path, so the query retries briefly.
            crate::diag::error!(
                "checkpoint restore execute call failed; reconciling via agent facts",
                container = &id[..12.min(id.len())],
                error_kind = format!("{:?}", io_err.kind()),
                error = io_err.to_string(),
            );
            // Known-lost link (M2.22 §4): facts/discard through this
            // link cannot succeed, and every second spent retrying
            // them is a second an unowned restored tree keeps running
            // if the guardian is also gone. Freeze the proven attempt
            // cgroup first (daemon fallback), then report honestly:
            // processes proven gone (Failed) or unproven (Degraded,
            // resources retained) — never a silent cleanup claim.
            // (Replies are correlation-matched since protocol 21, so
            // the M2.21 FIFO resync retries below are only for the
            // commit-report race, not type mismatches.)
            if agent.link_lost() {
                let proven = daemon_link_loss_fallback(
                    agent,
                    &attempt_identity,
                    cgroup_ops,
                    &id,
                );
                return Err(fail_intent(
                    engine,
                    &id,
                    &attempt_id,
                    "checkpoint_restore_agent_unavailable",
                    "agent link lost during restore; daemon fallback cleanup proof required",
                    !proven,
                ));
            }
            let mut found_pid = 0;
            for attempt in 0..6 {
                match agent.facts(&id) {
                    Ok(facts) if facts.state == checkpoint_state::OK && facts.root_pid > 0 => {
                        found_pid = facts.root_pid;
                        break;
                    }
                    Ok(facts) => {
                        crate::diag::warn!(
                            "checkpoint restore facts reconciliation: no live root yet",
                            container = &id[..12.min(id.len())],
                            attempt = attempt,
                            state = facts.state,
                        );
                    }
                    Err(e) => {
                        crate::diag::warn!(
                            "checkpoint restore facts reconciliation query failed",
                            container = &id[..12.min(id.len())],
                            attempt = attempt,
                            error = e.to_string(),
                        );
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            if found_pid > 0 {
                return match engine.publish_restored_container(&id, found_pid) {
                    Ok(()) => Ok(outcome(engine, &id, &request.checkpoint_id, true, false)),
                    Err(e) => Err(RestoreError::new(
                        "checkpoint_restore_persistence_failed",
                        RestoreErrorKind::Io,
                        format!(
                            "the agent committed the restore but publishing it could not be persisted ({e:?}); retry with the same token"
                        ),
                    )
                    .with_container(&id, true)),
                };
            }
            let code = if io_err.kind() == io::ErrorKind::TimedOut {
                "checkpoint_restore_timeout"
            } else {
                "checkpoint_restore_agent_unavailable"
            };
            let degraded = match agent.discard(&attempt_id, DISCARD_GRACE) {
                Ok(d) => !(d.ok && !d.degraded),
                Err(_) => true,
            };
            if degraded
                && let Ok(facts) = agent.facts(&id)
                && facts.state == checkpoint_state::OK
                && facts.root_pid > 0
            {
                // The discard could not prove cleanup because the
                // agent had in fact committed: publish, never hide.
                return match engine.publish_restored_container(&id, facts.root_pid) {
                    Ok(()) => Ok(outcome(engine, &id, &request.checkpoint_id, true, true)),
                    Err(e) => Err(RestoreError::new(
                        "checkpoint_restore_persistence_failed",
                        RestoreErrorKind::Io,
                        format!(
                            "the agent committed the restore but publishing it could not be persisted ({e:?}); retry with the same token"
                        ),
                    )
                    .with_container(&id, true)),
                };
            }
            Err(fail_intent(
                engine,
                &id,
                &attempt_id,
                code,
                "agent link failed during restore; cleanup confirmation required",
                degraded,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::checkpoint_prepare::tests::{
        base_v1, eligible_v2, fill, open_registry, publish_v2,
    };
    use super::*;
    use crate::daemon::cri::checkpoint::{CheckpointManifestV2, FileLockState};
    use crate::daemon::engine::boot_without_vm;
    use std::sync::Mutex;

    fn compatible_host(instance: &str) -> HostCompatibility {
        HostCompatibility {
            architecture: "x86_64".into(),
            kernel_release: "6.8.0-147-generic".into(),
            cgroup_mode: super::super::checkpoint::CgroupMode::V2,
            criu_version: CriuVersion::parse("4.3.1").unwrap(),
            criu_check_passed: true,
            proto_protocol: kiri_proto::PROTOCOL,
            criu_restore_capabilities: super::super::checkpoint::REQUIRED_CRIU_RESTORE_CAPABILITIES
                .iter()
                .map(|s| s.to_string())
                .collect(),
            origin_instance_id: instance.into(),
        }
    }

    struct FakeProbe(HostCompatibility);
    impl RestoreHostProbe for FakeProbe {
        fn compatibility(
            &self,
            _origin_instance_id: &str,
        ) -> Result<HostCompatibility, RestoreError> {
            Ok(self.0.clone())
        }
    }

    fn facts_report(state: u8, root_pid: u32) -> CheckpointFactsReportOwned {
        CheckpointFactsReportOwned {
            state,
            root_pid,
            root_starttime: 99,
            root_ppid: 1,
            tree_count: 1,
            exec_count: 0,
            root_state: b'S',
            tty: false,
            ns_codes: [0; 7],
            mount_flags: 0,
            upper_size: 0,
            upper_files: 0,
            etc_sizes: [0; 3],
            stdin_kind: 0,
            stdout_kind: 1,
            stderr_kind: 1,
            comm: "workload".into(),
            detail: String::new(),
        }
    }

    struct FakeAgent {
        calls: Mutex<Vec<String>>,
        prepare_report: RestorePrepareReportOwned,
        execute_report: RestoreExecuteReportOwned,
        discard_report: RestorePrepareDiscardReportOwned,
        execute_io_err: bool,
        link_lost_flag: std::sync::atomic::AtomicBool,
        facts: CheckpointFactsReportOwned,
        facts_seq: Mutex<std::collections::VecDeque<CheckpointFactsReportOwned>>,
        lease_probe: Option<(Arc<CheckpointRegistry>, String)>,
        lease_during_prepare: Mutex<Option<usize>>,
        lease_during_execute: Mutex<Option<usize>>,
        phase_at_prepare: Mutex<Option<RestorePhase>>,
        engine_for_phase: Mutex<Option<Arc<Engine>>>,
        sabotage_records: Mutex<Option<std::path::PathBuf>>,
        reserved_id: Mutex<String>,
        execute_delay_ms: std::sync::atomic::AtomicU64,
    }

    impl FakeAgent {
        fn new() -> Self {
            FakeAgent {
                calls: Mutex::new(Vec::new()),
                prepare_report: RestorePrepareReportOwned {
                    ok: true,
                    error_code: String::new(),
                    stage: 0,
                    reason_code: String::new(),
                    detail: "prepared".into(),
                    degraded: false,
                    attempt_id: "attempt-fake-1".into(),
                    checkpoint_id: "ckpt-1".into(),
                    new_container_id: String::new(),
                    criu_files_verified: 1,
                    staged_bytes: 10,
                    cgroup_name: "restore-attempt-fake".into(),
                    new_stdout_pipe_inode: 1,
                    new_stderr_pipe_inode: 2,
                    stdin_kind: 0,
                    cgroup_path: "/sys/fs/cgroup/kiri/restore-attempt-fake-1".into(),
                    cgroup_ino: 11,
                    cgroup_dev: 12,
                },
                execute_report: RestoreExecuteReportOwned {
                    ok: true,
                    error_code: String::new(),
                    stage: 0,
                    detail: "committed".into(),
                    degraded: false,
                    attempt_id: "attempt-fake-1".into(),
                    checkpoint_id: "ckpt-1".into(),
                    new_container_id: String::new(),
                    root_pid: 4242,
                    root_starttime: 77,
                    criu_pid: 4240,
                    criu_exit_code: 0,
                    helpers_killed: 0,
                    criu_success: true,
                },
                discard_report: RestorePrepareDiscardReportOwned {
                    ok: true,
                    error_code: String::new(),
                    detail: String::new(),
                    degraded: false,
                    attempt_id: "attempt-fake-1".into(),
                },
                execute_io_err: false,
                link_lost_flag: std::sync::atomic::AtomicBool::new(false),
                facts: facts_report(checkpoint_state::NOT_FOUND, 0),
                facts_seq: Mutex::new(std::collections::VecDeque::new()),
                lease_probe: None,
                lease_during_prepare: Mutex::new(None),
                lease_during_execute: Mutex::new(None),
                phase_at_prepare: Mutex::new(None),
                engine_for_phase: Mutex::new(None),
                sabotage_records: Mutex::new(None),
                reserved_id: Mutex::new(String::new()),
                execute_delay_ms: std::sync::atomic::AtomicU64::new(0),
            }
        }
        fn called(&self, what: &str) -> bool {
            self.calls.lock().unwrap().iter().any(|c| c == what)
        }
        fn count(&self, what: &str) -> usize {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| *c == what)
                .count()
        }
        fn probe_lease(&self) -> Option<usize> {
            self.lease_probe.as_ref().map(|(r, id)| r.lease_count(id))
        }
    }

    impl RestoreAgent for FakeAgent {
        fn prepare(
            &self,
            request: &RestorePrepareRequestOwned,
            _call_timeout: Duration,
        ) -> io::Result<RestorePrepareReportOwned> {
            self.calls.lock().unwrap().push("prepare".into());
            *self.lease_during_prepare.lock().unwrap() = self.probe_lease();
            if let Some(engine) = self.engine_for_phase.lock().unwrap().as_ref() {
                *self.phase_at_prepare.lock().unwrap() = engine
                    .restore_intent(&request.new_container_id)
                    .map(|i| i.phase);
            }
            *self.reserved_id.lock().unwrap() = request.new_container_id.clone();
            let mut r = self.prepare_report.clone();
            if r.new_container_id.is_empty() {
                r.new_container_id = request.new_container_id.clone();
                r.attempt_id = request.attempt_id.clone();
                r.cgroup_name = format!("restore-{}", request.attempt_id);
                r.cgroup_path = format!("/sys/fs/cgroup/kiri/{}", r.cgroup_name);
            }
            Ok(r)
        }
        fn discard(
            &self,
            _attempt_id: &str,
            _call_timeout: Duration,
        ) -> io::Result<RestorePrepareDiscardReportOwned> {
            self.calls.lock().unwrap().push("discard".into());
            Ok(self.discard_report.clone())
        }
        fn execute(
            &self,
            attempt_id: &str,
            _timeout_secs: u32,
            _call_timeout: Duration,
        ) -> io::Result<RestoreExecuteReportOwned> {
            self.calls.lock().unwrap().push("execute".into());
            *self.lease_during_execute.lock().unwrap() = self.probe_lease();
            let delay = self
                .execute_delay_ms
                .load(std::sync::atomic::Ordering::SeqCst);
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            if let Some(records) = self.sabotage_records.lock().unwrap().as_ref() {
                let _ = std::fs::remove_file(records);
                let _ = std::fs::create_dir(records);
            }
            if self.execute_io_err {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "link lost (fake)",
                ));
            }
            let mut r = self.execute_report.clone();
            r.attempt_id = attempt_id.to_string();
            if r.new_container_id.is_empty() {
                r.new_container_id = self.reserved_id.lock().unwrap().clone();
            }
            Ok(r)
        }
        fn facts(&self, _container_id: &str) -> io::Result<CheckpointFactsReportOwned> {
            self.calls.lock().unwrap().push("facts".into());
            if let Some(next) = self.facts_seq.lock().unwrap().pop_front() {
                return Ok(next);
            }
            Ok(self.facts.clone())
        }
        fn link_lost(&self) -> bool {
            self.link_lost_flag.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// Fake cgroupfs for the daemon fallback: identity/procs/populated
    /// are preset; freeze/kill are recorded.
    struct FakeOps {
        identity: Option<(u64, u64)>,
        procs: Vec<u32>,
        populated: bool,
        frozen: Mutex<bool>,
        kills: Mutex<usize>,
    }

    impl FakeOps {
        /// Matches the FakeAgent report's recorded (dev=12, ino=11),
        /// already empty and unpopulated: proof succeeds at once.
        fn proven_empty() -> Self {
            FakeOps {
                identity: Some((12, 11)),
                procs: Vec::new(),
                populated: false,
                frozen: Mutex::new(false),
                kills: Mutex::new(0),
            }
        }
        /// A recreated directory: identity never matches.
        fn mismatched() -> Self {
            FakeOps {
                identity: Some((12, 999)),
                procs: vec![4242],
                populated: true,
                frozen: Mutex::new(false),
                kills: Mutex::new(0),
            }
        }
    }

    impl AttemptCgroupOps for FakeOps {
        fn identity(&self, _path: &std::path::Path) -> Option<(u64, u64)> {
            self.identity
        }
        fn freeze(&self, _path: &std::path::Path) -> io::Result<()> {
            *self.frozen.lock().unwrap() = true;
            Ok(())
        }
        fn frozen(&self, _path: &std::path::Path) -> Option<bool> {
            Some(*self.frozen.lock().unwrap())
        }
        fn kill(&self, _path: &std::path::Path) -> io::Result<()> {
            *self.kills.lock().unwrap() += 1;
            Ok(())
        }
        fn procs(&self, _path: &std::path::Path) -> io::Result<Vec<u32>> {
            Ok(self.procs.clone())
        }
        fn populated(&self, _path: &std::path::Path) -> Option<bool> {
            Some(self.populated)
        }
        fn proc_identity(&self, _pid: u32) -> Option<(u64, bool)> {
            None
        }
    }

    struct Fixture {
        _root: std::path::PathBuf,
        engine_root: std::path::PathBuf,
        engine: Arc<Engine>,
        registry: Arc<CheckpointRegistry>,
        agent: Arc<FakeAgent>,
    }

    fn fixture(name: &str, m: CheckpointManifestV2) -> Fixture {
        fixture_with(name, m, FakeAgent::new())
    }

    fn fixture_with(name: &str, m: CheckpointManifestV2, mut agent: FakeAgent) -> Fixture {
        let (_reg_root, registry) = open_registry(name);
        let engine_root =
            std::env::temp_dir().join(format!("kiri-m221-restore-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&engine_root);
        std::fs::create_dir_all(&engine_root).unwrap();
        std::fs::write(
            engine_root.join("checkpoint-instance-id"),
            "instance-test-1\n",
        )
        .unwrap();
        let engine = boot_without_vm(&engine_root);
        engine.set_checkpoint_restore_enabled_for_test(true);
        let id = m.checkpoint_id.clone();
        publish_v2(&registry, &id, m);
        agent.lease_probe = Some((registry.clone(), id));
        *agent.engine_for_phase.lock().unwrap() = Some(engine.clone());
        Fixture {
            _root: _reg_root,
            engine_root,
            engine,
            registry,
            agent: Arc::new(agent),
        }
    }

    fn request(ckpt: &str) -> RestoreRequest {
        RestoreRequest {
            checkpoint_id: ckpt.into(),
            name: Some("restored-1".into()),
            timeout: Duration::from_secs(60),
            idempotency_key: Some("token-a".into()),
        }
    }

    fn probe_ok() -> FakeProbe {
        FakeProbe(compatible_host("instance-test-1"))
    }

    fn run(f: &Fixture, req: &RestoreRequest) -> Result<RestoreOutcome, RestoreError> {
        restore_checkpoint(
            &f.engine,
            &f.registry,
            f.agent.as_ref(),
            &probe_ok(),
            &|_| true,
            &FakeOps::proven_empty(),
            req,
        )
    }

    #[test]
    fn spec_conversion_from_destination() {
        let m = eligible_v2("ckpt-1");
        let spec = spec_from_manifest(&m);
        assert_eq!(spec.cmd, vec!["/bin/true"]);
        assert!(spec.entrypoint.is_empty());
        assert_eq!(spec.network_mode, "none");
        assert_eq!(spec.limits.memory_max, 67_108_864);
        assert_eq!(spec.restart.name, "no");
        assert_eq!(spec.image, "localhost/test:v1");
        assert!(spec.mounts.is_empty() && spec.ports.is_empty());
        let top = layers_top_first(&m);
        assert_eq!(top.len(), 1);
    }

    #[test]
    fn missing_checkpoint_never_reaches_agent_or_reservation() {
        let f = fixture("missing", eligible_v2("ckpt-1"));
        let err = run(&f, &request("ckpt-nope")).unwrap_err();
        assert_eq!(err.code, "checkpoint_restore_missing");
        assert_eq!(err.kind, RestoreErrorKind::NotFound);
        assert!(!f.agent.called("prepare"));
        assert!(f.engine.restore_by_token("token-a").is_none());
    }

    #[test]
    fn v1_rejected_before_agent() {
        let f = fixture("v1", eligible_v2("ckpt-1"));
        let staged = f.registry.begin_publication("ckpt-v1").unwrap();
        fill(&staged);
        staged
            .commit(ParsedManifest::V1(base_v1("ckpt-v1")))
            .unwrap();
        let mut req = request("ckpt-v1");
        req.idempotency_key = Some("token-v1".into());
        let err = run(&f, &req).unwrap_err();
        assert_eq!(err.code, "restore_format_unsupported");
        assert!(!f.agent.called("prepare"));
        assert!(f.engine.restore_by_token("token-v1").is_none());
    }

    #[test]
    fn ineligible_and_layer_missing_and_host_mismatch_rejected_pre_agent() {
        // Ineligible (recomputed): no reservation, no agent.
        let mut m = eligible_v2("ckpt-1");
        m.file_locks = FileLockState::Unknown;
        m.eligibility = m.restore_eligibility();
        let f = fixture("inelig", m);
        let err = run(&f, &request("ckpt-1")).unwrap_err();
        assert_eq!(err.code, "checkpoint_restore_ineligible");
        assert!(err.detail.contains("file_locks_unknown"), "{}", err.detail);
        assert!(f.engine.restore_by_token("token-a").is_none());
        assert!(!f.agent.called("prepare"));

        // Layer missing.
        let f = fixture("nolayer", eligible_v2("ckpt-1"));
        let err = restore_checkpoint(
            &f.engine,
            &f.registry,
            f.agent.as_ref(),
            &probe_ok(),
            &|_| false,
            &FakeOps::proven_empty(),
            &request("ckpt-1"),
        )
        .unwrap_err();
        assert_eq!(err.code, "checkpoint_restore_image_layer_missing");
        assert!(!f.agent.called("prepare"));
        assert!(f.engine.restore_by_token("token-a").is_none());

        // Host kernel mismatch.
        let f = fixture("hostmis", eligible_v2("ckpt-1"));
        let mut host = compatible_host("instance-test-1");
        host.kernel_release = "9.9.9-other".into();
        let err = restore_checkpoint(
            &f.engine,
            &f.registry,
            f.agent.as_ref(),
            &FakeProbe(host),
            &|_| true,
            &FakeOps::proven_empty(),
            &request("ckpt-1"),
        )
        .unwrap_err();
        assert_eq!(err.code, "checkpoint_restore_host_incompatible");
        assert!(err.detail.contains("kernel_mismatch"), "{}", err.detail);
        assert!(!f.agent.called("prepare"));
    }

    #[test]
    fn provenance_mismatch_rejected_pre_agent() {
        let f = fixture("prov", eligible_v2("ckpt-1"));
        std::fs::write(
            f.engine_root.join("checkpoint-instance-id"),
            "a-different-instance\n",
        )
        .unwrap();
        let err = run(&f, &request("ckpt-1")).unwrap_err();
        assert_eq!(err.code, "checkpoint_restore_provenance_mismatch");
        assert!(!f.agent.called("prepare"));
    }

    #[test]
    fn timeout_validation_rejects_zero_and_huge() {
        let f = fixture("timeout", eligible_v2("ckpt-1"));
        let mut req = request("ckpt-1");
        req.timeout = Duration::ZERO;
        assert_eq!(
            run(&f, &req).unwrap_err().code,
            "checkpoint_restore_timeout_invalid"
        );
        req.timeout = Duration::from_secs(901);
        assert_eq!(
            run(&f, &req).unwrap_err().code,
            "checkpoint_restore_timeout_invalid"
        );
        assert!(!f.agent.called("prepare"));
    }

    #[test]
    #[test]
    fn same_token_with_a_different_name_returns_the_original_container() {
        // M2.22 §10: token identity is (token, checkpoint), not the
        // requested name. A retry naming a different (even colliding)
        // name returns the original container unchanged — never a
        // second restore, never a rename.
        let f = fixture(&format!("tokname-{}", random_hex(4)), eligible_v2("ckpt-1"));
        let out = run(&f, &request("ckpt-1")).unwrap();
        let mut renamed = request("ckpt-1");
        renamed.name = Some("restored-OTHER".into());
        let again = run(&f, &renamed).unwrap();
        assert_eq!(again.container_id, out.container_id);
        assert_eq!(again.name, "restored-1", "original name retained");
        assert_eq!(f.agent.count("prepare"), 1);
        assert_eq!(f.agent.count("execute"), 1);
        let (_, intent) = f.engine.restore_by_token("token-a").unwrap();
        assert_eq!(intent.checkpoint_id, "ckpt-1");
    }

    #[test]
    fn happy_path_ordering_lease_publish_and_idempotent_retry() {
        let f = fixture("happy", eligible_v2("ckpt-1"));
        let out = run(&f, &request("ckpt-1")).unwrap();
        assert_eq!(out.checkpoint_id, "ckpt-1");
        assert_eq!(out.name, "restored-1");
        assert!(!out.reconciled && !out.degraded);
        assert_ne!(
            out.container_id, "engine-1",
            "fresh identity, never the source id"
        );
        // Required ordering evidence: lease held through preparation
        // and execution, intent already Preparing at prepare time
        // (reservation+persist strictly before agent contact), and
        // the lease released after publication.
        assert_eq!(
            *f.agent.lease_during_prepare.lock().unwrap(),
            Some(2),
            "orchestrator + prepare leases"
        );
        assert_eq!(
            *f.agent.lease_during_execute.lock().unwrap(),
            Some(1),
            "orchestrator lease spans execution"
        );
        assert_eq!(
            *f.agent.phase_at_prepare.lock().unwrap(),
            Some(RestorePhase::Preparing)
        );
        assert_eq!(
            f.registry.lease_count("ckpt-1"),
            0,
            "lease released at the end"
        );
        let intent = f.engine.restore_intent(&out.container_id).unwrap();
        assert_eq!(intent.phase, RestorePhase::Published);
        assert_eq!(intent.root_pid, 4242);
        assert_eq!(
            intent.source_engine_container_id.as_deref(),
            Some("engine-1")
        );
        // Same-token retry resolves to the same container; the agent
        // is not asked to execute again (no duplicate restore).
        let again = run(&f, &request("ckpt-1")).unwrap();
        assert_eq!(again.container_id, out.container_id);
        assert_eq!(f.agent.count("prepare"), 1);
        assert_eq!(f.agent.count("execute"), 1);
    }

    #[test]
    fn name_collision_and_concurrent_reservation() {
        // Sequential: second restore with the occupied name conflicts
        // before any agent work.
        let f = fixture("namecol", eligible_v2("ckpt-1"));
        run(&f, &request("ckpt-1")).unwrap();
        let mut req2 = request("ckpt-1");
        req2.idempotency_key = Some("token-b".into());
        let err = run(&f, &req2).unwrap_err();
        assert_eq!(err.code, "checkpoint_restore_name_conflict");
        assert_eq!(f.agent.count("execute"), 1);
        assert!(f.engine.restore_by_token("token-b").is_none());

        // Concurrent: exactly one reservation wins the name.
        let f = fixture("namerace", eligible_v2("ckpt-1"));
        f.agent
            .execute_delay_ms
            .store(50, std::sync::atomic::Ordering::SeqCst);
        let mut r1 = request("ckpt-1");
        r1.name = Some("race-name".into());
        r1.idempotency_key = Some("race-a".into());
        let mut r2 = request("ckpt-1");
        r2.name = Some("race-name".into());
        r2.idempotency_key = Some("race-b".into());
        let results: Vec<_> = std::thread::scope(|s| {
            let f1 = &f;
            let h1 = s.spawn(move || run(f1, &r1));
            let h2 = s.spawn(move || run(f1, &r2));
            vec![h1.join().unwrap(), h2.join().unwrap()]
        });
        let oks = results.iter().filter(|r| r.is_ok()).count();
        let errs: Vec<&RestoreError> = results.iter().filter_map(|r| r.as_ref().err()).collect();
        assert_eq!(oks, 1, "{results:?}");
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].code, "checkpoint_restore_name_conflict");
        assert_eq!(f.agent.count("execute"), 1, "only the winner executes");
    }

    #[test]
    fn prepare_failure_marks_failed_and_token_retry_replays() {
        let mut agent = FakeAgent::new();
        agent.prepare_report.ok = false;
        agent.prepare_report.error_code = "restore_artifact_corrupt".into();
        agent.prepare_report.stage = 3;
        let f = fixture_with("prepfail", eligible_v2("ckpt-1"), agent);
        let err = run(&f, &request("ckpt-1")).unwrap_err();
        assert_eq!(err.code, "restore_artifact_corrupt");
        assert!(!err.degraded);
        let (id, intent) = f.engine.restore_by_token("token-a").unwrap();
        assert_eq!(intent.phase, RestorePhase::Failed);
        assert_eq!(err.container_id.as_deref(), Some(id.as_str()));
        // Token retry replays the stored failure; prepare is not
        // called again (no second attempt under the same token).
        // (prepare_checkpoint_restore itself discards on failure.)
        let again = run(&f, &request("ckpt-1")).unwrap_err();
        assert_eq!(again.code, "restore_artifact_corrupt");
        assert_eq!(f.agent.count("prepare"), 1);
    }

    #[test]
    fn execute_failure_clean_then_degraded_discard() {
        // Clean: agent rolled back and discard confirms.
        let mut agent = FakeAgent::new();
        agent.execute_report.ok = false;
        agent.execute_report.error_code = "restore_failed".into();
        agent.execute_report.stage = 15;
        let f = fixture_with("execfail", eligible_v2("ckpt-1"), agent);
        let err = run(&f, &request("ckpt-1")).unwrap_err();
        assert_eq!(err.code, "restore_failed");
        assert!(!err.degraded);
        assert!(f.agent.called("discard"));
        let (_, intent) = f.engine.restore_by_token("token-a").unwrap();
        assert_eq!(intent.phase, RestorePhase::Failed);
        let again = run(&f, &request("ckpt-1")).unwrap_err();
        assert_eq!(again.code, "restore_failed");
        assert_eq!(f.agent.count("execute"), 1);

        // Degraded: discard cannot prove cleanup.
        let mut agent = FakeAgent::new();
        agent.execute_report.ok = false;
        agent.execute_report.error_code = "restore_failed".into();
        agent.execute_report.degraded = true;
        agent.discard_report.ok = false;
        agent.discard_report.degraded = true;
        let f = fixture_with("execdeg", eligible_v2("ckpt-1"), agent);
        let err = run(&f, &request("ckpt-1")).unwrap_err();
        assert!(err.degraded);
        let (_, intent) = f.engine.restore_by_token("token-a").unwrap();
        assert_eq!(intent.phase, RestorePhase::Degraded);
        assert!(intent.degraded);
    }

    #[cfg(feature = "restore-fault-hooks")]
    #[test]
    fn fault_park_only_parks_at_the_named_point() {
        // SAFETY: env mutation is confined to this test's unique hook
        // names; other tests' park points never match them, and the
        // variables are removed before returning.
        unsafe {
            // Non-matching point: returns at once even with no SECS bound.
            std::env::set_var("KIRI_RESTORE_FAULT_HOOK", "some-other-point");
            std::env::remove_var("KIRI_RESTORE_FAULT_HOOK_SECS");
            let began = std::time::Instant::now();
            fault_park("after-validation");
            assert!(began.elapsed() < Duration::from_secs(1));
            // Matching point with a small bound: parks, then returns.
            std::env::set_var("KIRI_RESTORE_FAULT_HOOK", "unit-point");
            std::env::set_var("KIRI_RESTORE_FAULT_HOOK_SECS", "0.05");
            let began = std::time::Instant::now();
            fault_park("unit-point");
            assert!(began.elapsed() >= Duration::from_millis(40), "parked for the bound");
            std::env::remove_var("KIRI_RESTORE_FAULT_HOOK");
            std::env::remove_var("KIRI_RESTORE_FAULT_HOOK_SECS");
        }
    }

    #[test]
    fn link_loss_with_proven_cgroup_cleanup_fails_clean_not_degraded() {
        // Agent+guardian gone (link lost): the daemon fallback freezes
        // the recorded attempt cgroup and proves it empty. Intent is
        // Failed (processes gone), never Published, never re-executed.
        let mut agent = FakeAgent::new();
        agent.execute_io_err = true;
        agent
            .link_lost_flag
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let f = fixture_with("linkloss", eligible_v2("ckpt-1"), agent);
        let ops = FakeOps::proven_empty();
        let err = restore_checkpoint(
            &f.engine,
            &f.registry,
            f.agent.as_ref(),
            &probe_ok(),
            &|_| true,
            &ops,
            &request("ckpt-1"),
        )
        .unwrap_err();
        assert_eq!(err.code, "checkpoint_restore_agent_unavailable");
        assert!(!err.degraded, "proven-empty fallback is a clean failure");
        assert_eq!(f.agent.count("execute"), 1, "never re-executed");
        assert!(!f.agent.called("facts"), "known-lost link: no fact retries");
        let (_, intent) = f.engine.restore_by_token("token-a").unwrap();
        assert_eq!(intent.phase, RestorePhase::Failed);
        assert!(*ops.frozen.lock().unwrap(), "attempt cgroup was frozen first");
        assert!(intent.cgroup_ino != 0 && intent.cgroup_dev != 0, "identity was recorded");
    }

    #[test]
    fn link_loss_with_cgroup_identity_mismatch_stays_degraded() {
        // The recorded cgroup path now holds a different directory
        // (recreated): the supervisor refuses to touch it and the
        // intent stays Degraded with resources retained.
        let mut agent = FakeAgent::new();
        agent.execute_io_err = true;
        agent
            .link_lost_flag
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let f = fixture_with("linkloss-mismatch", eligible_v2("ckpt-1"), agent);
        let ops = FakeOps::mismatched();
        let err = restore_checkpoint(
            &f.engine,
            &f.registry,
            f.agent.as_ref(),
            &probe_ok(),
            &|_| true,
            &ops,
            &request("ckpt-1"),
        )
        .unwrap_err();
        assert!(err.degraded, "unproven cleanup must stay degraded");
        let (_, intent) = f.engine.restore_by_token("token-a").unwrap();
        assert_eq!(intent.phase, RestorePhase::Degraded);
        assert!(intent.degraded);
        assert!(!*ops.frozen.lock().unwrap(), "a foreign cgroup is never frozen");
        assert_eq!(*ops.kills.lock().unwrap(), 0, "a foreign cgroup is never killed");
    }

    #[test]
    fn lost_execute_response_reconciles_via_facts() {
        // Agent committed but the reply was lost: facts show the
        // adopted root, so the daemon publishes without re-executing.
        let mut agent = FakeAgent::new();
        agent.execute_io_err = true;
        agent.facts = facts_report(checkpoint_state::OK, 555);
        let f = fixture_with("lostresp", eligible_v2("ckpt-1"), agent);
        let out = run(&f, &request("ckpt-1")).unwrap();
        assert!(out.reconciled);
        assert_eq!(f.agent.count("execute"), 1);
        assert!(f.agent.called("facts"));
        let intent = f.engine.restore_intent(&out.container_id).unwrap();
        assert_eq!(intent.phase, RestorePhase::Published);
        assert_eq!(intent.root_pid, 555);

        // No process in the agent and discard confirms: clean failure.
        let mut agent = FakeAgent::new();
        agent.execute_io_err = true;
        agent.facts = facts_report(checkpoint_state::NOT_FOUND, 0);
        let f = fixture_with("lostresp2", eligible_v2("ckpt-1"), agent);
        let err = run(&f, &request("ckpt-1")).unwrap_err();
        assert_eq!(err.code, "checkpoint_restore_agent_unavailable");
        assert!(!err.degraded);
        assert_eq!(
            f.engine
                .restore_intent(err.container_id.as_ref().unwrap())
                .unwrap()
                .phase,
            RestorePhase::Failed
        );

        // Discard unconfirmable: degraded, retained.
        let mut agent = FakeAgent::new();
        agent.execute_io_err = true;
        agent.facts = facts_report(checkpoint_state::NOT_FOUND, 0);
        agent.discard_report.ok = false;
        agent.discard_report.degraded = true;
        let f = fixture_with("lostresp3", eligible_v2("ckpt-1"), agent);
        let err = run(&f, &request("ckpt-1")).unwrap_err();
        assert!(err.degraded);
        assert_eq!(
            f.engine
                .restore_intent(err.container_id.as_ref().unwrap())
                .unwrap()
                .phase,
            RestorePhase::Degraded
        );
    }

    #[test]
    fn lost_response_reconciles_when_facts_arrive_late() {
        // The execute reply is lost and the first facts queries race
        // the commit; a later query finds the adopted root.
        let mut agent = FakeAgent::new();
        agent.execute_io_err = true;
        agent
            .facts_seq
            .lock()
            .unwrap()
            .push_back(facts_report(checkpoint_state::NOT_FOUND, 0));
        agent
            .facts_seq
            .lock()
            .unwrap()
            .push_back(facts_report(checkpoint_state::OK, 556));
        let f = fixture_with("lostlate", eligible_v2("ckpt-1"), agent);
        let out = run(&f, &request("ckpt-1")).unwrap();
        assert!(out.reconciled);
        assert_eq!(f.agent.count("execute"), 1);
        assert_eq!(
            f.engine.restore_intent(&out.container_id).unwrap().root_pid,
            556
        );
    }

    #[test]
    fn persistence_failure_after_commit_retries_by_token() {
        let f = fixture("commitpersist", eligible_v2("ckpt-1"));
        let records = f.engine_root.join("containers.json");
        *f.agent.sabotage_records.lock().unwrap() = Some(records.clone());
        let err = run(&f, &request("ckpt-1")).unwrap_err();
        assert_eq!(err.code, "checkpoint_restore_persistence_failed");
        assert!(err.degraded);
        let id = err.container_id.clone().unwrap();
        let intent = f.engine.restore_intent(&id).unwrap();
        assert_eq!(
            intent.phase,
            RestorePhase::AgentCommitted,
            "committed in agent, not yet published"
        );
        assert_eq!(intent.root_pid, 4242);
        // Heal and retry with the same token: publishes, no re-execute.
        std::fs::remove_dir(&records).unwrap();
        let out = run(&f, &request("ckpt-1")).unwrap();
        assert_eq!(out.container_id, id);
        assert_eq!(f.agent.count("execute"), 1);
        assert_eq!(
            f.engine.restore_intent(&id).unwrap().phase,
            RestorePhase::Published
        );
    }

    #[test]
    fn same_token_different_checkpoint_conflicts() {
        let f = fixture("tokconf", eligible_v2("ckpt-1"));
        publish_v2(&f.registry, "ckpt-2", eligible_v2("ckpt-2"));
        run(&f, &request("ckpt-1")).unwrap();
        let mut req = request("ckpt-2");
        req.name = Some("other-name".into());
        let err = run(&f, &req).unwrap_err();
        assert_eq!(err.code, "checkpoint_restore_token_conflict");
        assert_eq!(f.agent.count("execute"), 1);
    }

    #[test]
    fn disabled_gate_refuses_before_anything() {
        let f = fixture("disabled", eligible_v2("ckpt-1"));
        f.engine.set_checkpoint_restore_enabled_for_test(false);
        assert!(!f.engine.checkpoint_restore_enabled());
        let err = run(&f, &request("ckpt-1")).unwrap_err();
        assert_eq!(err.code, "checkpoint_restore_disabled");
        assert_eq!(err.kind, RestoreErrorKind::Forbidden);
        assert!(!f.agent.called("prepare"));
        assert!(f.engine.restore_by_token("token-a").is_none());
    }
}
