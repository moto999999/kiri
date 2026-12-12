//! Checkpoint eligibility: a conservative, pure evaluator over typed
//! facts (M2.13 foundation).
//!
//! Design: `docs/native-cri/checkpoint-artifact-format.md` §6. This
//! module performs no I/O, invokes no CRIU, and reads no Engine/agent
//! state. A future adapter must translate runtime state into
//! [`EligibilityFacts`] under the admission gate described below; until
//! such an adapter and gate exist, **no real container can honestly be
//! evaluated eligible** — and the evaluator is built so that this is the
//! outcome, not an accident.
//!
//! Why so strict about sessions: M2.12 proved CRIU silently excludes an
//! active exec process while exiting 0, so a successful dump is not
//! evidence of a complete tree. Eligibility is the only defence, and a
//! snapshot answer is worthless if a new exec/attach can be admitted
//! between the check and the freeze. The required mechanism — a
//! per-container admission gate held under the same locks that admit
//! sessions, sampled-then-frozen — is specified in spec §6.3, modelled
//! here by [`EligibilityFacts::admission_stable`] plus tri-state session
//! presence, and *implemented* in M2.14 (`Engine::acquire_checkpoint_gate`
//! in `daemon/engine.rs`, whose snapshot is applied via
//! [`EligibilityFacts::apply_admission_snapshot`]). Recon at M2.13 HEAD
//! found no gate and no Docker-attach count, so both facts were
//! `Unknown` for any adapter then; since M2.14 the gate + per-container
//! attach permits supply them. Agent-side process ownership and CRIU
//! probing (M2.14's prober) remain separate facts a capture adapter
//! must still establish before any container is honestly eligible.

use std::fmt;

use super::checkpoint::{CriuVersion, SUPPORTED_ARCHITECTURES};
use crate::daemon::engine::CheckpointAdmissionSnapshot;

/// A fact that can be affirmatively yes, affirmatively no, or simply
/// not established. `Unknown` is never treated as yes anywhere in this
/// module: that is what "fail closed" means for typed facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactBool {
    Yes,
    No,
    Unknown,
}

/// Session presence for one container, as established by an adapter
/// operating under the admission gate (spec §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPresence {
    /// Observed running. Unconditional rejection in v1.
    Present,
    /// Proven absent *and* admission closed, so the answer stays true
    /// until capture begins. The only eligible value.
    AbsentProven,
    /// Absence cannot be proven (no accessor, no gate, disagreeing
    /// sources). Rejected as incomplete ownership evidence.
    Unknown,
}

/// Lifecycle as observable by an adapter. Only `Running` is eligible;
/// every other value — including `Unknown` — is rejected upstream
/// (`unsupported_lifecycle_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleFact {
    Running,
    Created,
    Exited,
    Paused,
    Restarting,
    Starting,
    Stopping,
    Unknown,
}

/// Namespace ownership for one of the PID/network/IPC namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NsOwnershipFact {
    /// Solely owned by this container. The only eligible value.
    Own,
    /// Owned, but created shareable so other containers may join it:
    /// sole ownership is unproven, so v1 treats it as shared.
    OwnShareable,
    /// Owned by the pod pause container (normal CRI pod shape).
    SharedPause,
    /// Joined from another container (`container:` modes).
    JoinedContainer,
    /// The host namespace.
    Host,
    /// Ownership not established.
    Unknown,
}

/// One mount/resource shape an adapter observed on the container.
/// User-specified tmpfs mounts are reported as `UnknownMount` by a v1
/// adapter (only runtime-created tmpfs is `RuntimeTmpfs`); the
/// evaluator itself only sees these typed kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountFact {
    /// Kiri-managed `/etc/{hostname,hosts,resolv.conf}` binds (§4.2).
    KiriManagedEtc,
    /// Tmpfs the runtime creates for every container (`/dev/shm`,
    /// `/run`, …); CRIU captures its contents. See spec §6.2.
    RuntimeTmpfs,
    BindMount,
    VolumeMount,
    /// Anything unrecognized. Rejected; never inferred safe.
    UnknownMount,
}

/// Whether the adapter could account for every process in the
/// container's namespaces (Engine exec records *and* agent `procs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessOwnershipFact {
    Complete,
    Incomplete,
    /// Ownership sources unavailable or disagreeing.
    Unknown,
}

/// CRIU facts, probed separately from the version string (spec §6.4).
/// M2.13 fills none of these; a future prober must run `criu check` and
/// detect each capability explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriuFacts {
    /// Detected CRIU version, if any.
    pub version: Option<CriuVersion>,
    /// `criu check` passes.
    pub check_passed: FactBool,
    /// Default collection (ptrace seize) is available.
    pub ptrace_collection: FactBool,
    /// `--freeze-cgroup` collection is available.
    pub freeze_cgroup_collection: FactBool,
    /// External mount mappings are supported by this build.
    pub external_mounts: FactBool,
    /// `--inherit-fd` restore wiring is supported by this build.
    pub inherit_fd_restore: FactBool,
}

/// Kernel/host facts (spec §6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelFacts {
    /// `uname -r`, when established.
    pub release: Option<String>,
    /// Machine architecture, when established.
    pub architecture: Option<String>,
    /// `CONFIG_CHECKPOINT_RESTORE` (via `criu check` or equivalent).
    pub checkpoint_restore: FactBool,
    /// A cgroup v2 hierarchy is in use.
    pub cgroup_v2: FactBool,
}

/// Everything the evaluator may know about one container. Every field
/// is an explicit fact with an explicit unknown state; there are no
/// defaults that smuggle in an assumption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibilityFacts {
    pub lifecycle: LifecycleFact,
    pub pid_ns: NsOwnershipFact,
    pub net_ns: NsOwnershipFact,
    pub ipc_ns: NsOwnershipFact,
    /// Runs on a TTY/PTY. Spec `tty`, agent PTY master.
    pub tty: FactBool,
    /// PID 1 is the `--init` supervisor, not the workload.
    pub init_supervisor: FactBool,
    /// Devices/GPU are attached.
    pub has_devices: FactBool,
    /// Exec sessions on this container.
    pub exec_sessions: SessionPresence,
    /// Attach sessions (Docker unbounded and CRI bounded combined at
    /// the adapter) on this container.
    pub attach_sessions: SessionPresence,
    /// All processes in the container's namespaces accounted for.
    pub process_ownership: ProcessOwnershipFact,
    /// Session/lifecycle admission is gated for the whole
    /// check→freeze window (spec §6.3). `Yes` only under a real gate.
    pub admission_stable: FactBool,
    /// Mount/resource shapes observed on the container.
    pub mounts: Vec<MountFact>,
    /// The adapter saw a resource it cannot classify into `MountFact`.
    pub has_unknown_resource: FactBool,
    pub criu: CriuFacts,
    pub kernel: KernelFacts,
}

impl EligibilityFacts {
    /// Fills the session/lifecycle/admission facts from an
    /// authoritative Engine admission snapshot (M2.14) — the only
    /// honest source for these three facts. Callers must acquire
    /// [`CheckpointAdmissionGuard`](crate::daemon::engine::CheckpointAdmissionGuard)
    /// first and pass the snapshot returned *with* the guard: only
    /// then is absence proven (`AbsentProven` + `admission_stable =
    /// Yes`). A bare snapshot of a quiet container proves nothing
    /// (a session could be admitted the instant after it was taken),
    /// so its zero counts map to `Unknown`, never to absence.
    ///
    /// This deliberately does **not** set `process_ownership`: the
    /// snapshot covers Engine exec/attach records only, and the
    /// agent-side `procs` cross-check (spec §6.3) remains the
    /// caller's separate duty. Fabricated `active_exec = false`
    /// style inputs have no place here: there is no parameter to
    /// supply them through.
    pub fn apply_admission_snapshot(&mut self, snapshot: &CheckpointAdmissionSnapshot) {
        self.lifecycle = match (snapshot.status.as_str(), snapshot.paused) {
            ("running", false) => LifecycleFact::Running,
            ("running", true) => LifecycleFact::Paused,
            ("created", _) => LifecycleFact::Created,
            ("exited", _) => LifecycleFact::Exited,
            _ => LifecycleFact::Unknown,
        };
        // Absence is proven per kind: the gate is closed and that
        // kind's count is zero (`session_presence` checks the count
        // first), so an active attach does not make a zero exec
        // count "unknown" — the evaluator still rejects overall.
        let gated = snapshot.gate_generation.is_some();
        self.exec_sessions = session_presence(snapshot.active_exec, gated);
        self.attach_sessions = session_presence(snapshot.active_attach, gated);
        self.admission_stable = if snapshot.gate_generation.is_some() {
            FactBool::Yes
        } else {
            FactBool::No
        };
    }
}

/// Maps one activity count from a snapshot to tri-state presence:
/// observed activity is `Present`; proven absence (gated snapshot,
/// zero count) is `AbsentProven`; anything else is `Unknown`.
fn session_presence(active: usize, proven_absent: bool) -> SessionPresence {
    if active > 0 {
        SessionPresence::Present
    } else if proven_absent {
        SessionPresence::AbsentProven
    } else {
        SessionPresence::Unknown
    }
}

/// One explicit, stable rejection reason. `code()` is the durable
/// machine-readable form for later API/error mapping; variants are
/// never collapsed into a generic "not eligible" (spec §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RejectReason {
    UnsupportedLifecycleState,
    ActiveExecSession,
    ActiveAttachSession,
    /// Exec/attach absence unprovable, process ownership incomplete or
    /// unknown, or admission not stable. Failing closed on missing
    /// evidence is reported here, distinctly from observed sessions.
    IncompleteProcessOwnership,
    SharedNamespace,
    HostNamespace,
    UnknownNamespaceOwnership,
    UnsupportedTty,
    UnsupportedInitSupervisor,
    UnsupportedBindMount,
    UnsupportedVolume,
    UnsupportedDevice,
    UnsupportedExternalResource,
    UnsupportedCriuVersion,
    CriuFeatureUnavailable,
    KernelPrerequisitesUnavailable,
    UnsupportedArchitecture,
    /// A fact needed for a safe decision is `Unknown` (tty/init/device
    /// presence, kernel release, unknown-resource probe), or otherwise
    /// the supplied runtime metadata does not establish safety.
    InvalidRuntimeMetadata,
}

impl RejectReason {
    /// Stable snake_case code (spec §6.1). Renaming a code is a breaking
    /// change for whoever maps these to API errors.
    pub fn code(self) -> &'static str {
        match self {
            RejectReason::UnsupportedLifecycleState => "unsupported_lifecycle_state",
            RejectReason::ActiveExecSession => "active_exec_session",
            RejectReason::ActiveAttachSession => "active_attach_session",
            RejectReason::IncompleteProcessOwnership => "incomplete_process_ownership",
            RejectReason::SharedNamespace => "shared_namespace",
            RejectReason::HostNamespace => "host_namespace",
            RejectReason::UnknownNamespaceOwnership => "unknown_namespace_ownership",
            RejectReason::UnsupportedTty => "unsupported_tty",
            RejectReason::UnsupportedInitSupervisor => "unsupported_init_supervisor",
            RejectReason::UnsupportedBindMount => "unsupported_bind_mount",
            RejectReason::UnsupportedVolume => "unsupported_volume",
            RejectReason::UnsupportedDevice => "unsupported_device",
            RejectReason::UnsupportedExternalResource => "unsupported_external_resource",
            RejectReason::UnsupportedCriuVersion => "unsupported_criu_version",
            RejectReason::CriuFeatureUnavailable => "criu_feature_unavailable",
            RejectReason::KernelPrerequisitesUnavailable => "kernel_prerequisites_unavailable",
            RejectReason::UnsupportedArchitecture => "unsupported_architecture",
            RejectReason::InvalidRuntimeMetadata => "invalid_runtime_metadata",
        }
    }
}

/// The outcome of [`evaluate`]: eligible iff `reasons` is empty, and
/// every applicable reason is present (fixed evaluation order,
/// duplicates collapsed) so combinations are reported in full.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibilityOutcome {
    pub reasons: Vec<RejectReason>,
}

impl EligibilityOutcome {
    pub fn is_eligible(&self) -> bool {
        self.reasons.is_empty()
    }

    /// `Ok(())` when eligible, else the full typed rejection set.
    pub fn ensure_eligible(&self) -> Result<(), EligibilityError> {
        if self.reasons.is_empty() {
            Ok(())
        } else {
            Err(EligibilityError {
                reasons: self.reasons.clone(),
            })
        }
    }

    /// Stable reason codes, in evaluation order.
    pub fn codes(&self) -> Vec<&'static str> {
        self.reasons.iter().map(|r| r.code()).collect()
    }
}

/// Typed rejection carrying every applicable reason (spec §6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibilityError {
    pub reasons: Vec<RejectReason>,
}

impl fmt::Display for EligibilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let codes: Vec<&str> = self.reasons.iter().map(|r| r.code()).collect();
        write!(
            f,
            "container is not eligible for checkpointing: {}",
            codes.join(", ")
        )
    }
}

impl std::error::Error for EligibilityError {}

/// Evaluates the v1 policy (spec §6.2) over `facts`. Pure: the same
/// facts always produce the same outcome, in the same reason order.
pub fn evaluate(facts: &EligibilityFacts) -> EligibilityOutcome {
    let mut reasons: Vec<RejectReason> = Vec::new();
    let mut reject = |reason: RejectReason| {
        if !reasons.contains(&reason) {
            reasons.push(reason);
        }
    };

    // Lifecycle: only a running container may be captured. Paused is
    // rejected too — the capture owns the freeze window itself.
    if facts.lifecycle != LifecycleFact::Running {
        reject(RejectReason::UnsupportedLifecycleState);
    }

    // Namespaces: v1 is the standalone own-namespace shape (M2.12).
    // Pause-owned (normal CRI pod) net/IPC therefore reject here.
    for ownership in [facts.pid_ns, facts.net_ns, facts.ipc_ns] {
        match ownership {
            NsOwnershipFact::Own => {}
            NsOwnershipFact::OwnShareable
            | NsOwnershipFact::SharedPause
            | NsOwnershipFact::JoinedContainer => {
                reject(RejectReason::SharedNamespace);
            }
            NsOwnershipFact::Host => reject(RejectReason::HostNamespace),
            NsOwnershipFact::Unknown => reject(RejectReason::UnknownNamespaceOwnership),
        }
    }

    // TTY / init / devices: known-present rejects with its own reason;
    // unknown presence is invalid metadata (fail closed).
    match facts.tty {
        FactBool::Yes => reject(RejectReason::UnsupportedTty),
        FactBool::Unknown => reject(RejectReason::InvalidRuntimeMetadata),
        FactBool::No => {}
    }
    match facts.init_supervisor {
        FactBool::Yes => reject(RejectReason::UnsupportedInitSupervisor),
        FactBool::Unknown => reject(RejectReason::InvalidRuntimeMetadata),
        FactBool::No => {}
    }
    match facts.has_devices {
        FactBool::Yes => reject(RejectReason::UnsupportedDevice),
        FactBool::Unknown => reject(RejectReason::InvalidRuntimeMetadata),
        FactBool::No => {}
    }

    // Sessions and ownership (spec §6.3). Observed sessions reject with
    // their own reasons; unprovable absence rejects as incomplete
    // ownership evidence — never silently treated as absent.
    match facts.exec_sessions {
        SessionPresence::Present => reject(RejectReason::ActiveExecSession),
        SessionPresence::Unknown => reject(RejectReason::IncompleteProcessOwnership),
        SessionPresence::AbsentProven => {}
    }
    match facts.attach_sessions {
        SessionPresence::Present => reject(RejectReason::ActiveAttachSession),
        SessionPresence::Unknown => reject(RejectReason::IncompleteProcessOwnership),
        SessionPresence::AbsentProven => {}
    }
    if facts.process_ownership != ProcessOwnershipFact::Complete {
        reject(RejectReason::IncompleteProcessOwnership);
    }
    if facts.admission_stable != FactBool::Yes {
        reject(RejectReason::IncompleteProcessOwnership);
    }

    // Mounts and unknown resources.
    for mount in &facts.mounts {
        match mount {
            MountFact::KiriManagedEtc | MountFact::RuntimeTmpfs => {}
            MountFact::BindMount => reject(RejectReason::UnsupportedBindMount),
            MountFact::VolumeMount => reject(RejectReason::UnsupportedVolume),
            MountFact::UnknownMount => reject(RejectReason::UnsupportedExternalResource),
        }
    }
    match facts.has_unknown_resource {
        FactBool::Yes => reject(RejectReason::UnsupportedExternalResource),
        FactBool::Unknown => reject(RejectReason::InvalidRuntimeMetadata),
        FactBool::No => {}
    }

    // CRIU: version floor first, then capabilities as separate facts.
    // A missing version cannot clear the floor.
    let version_ok = facts.criu.version.is_some_and(|v| v.meets_security_floor());
    if !version_ok {
        reject(RejectReason::UnsupportedCriuVersion);
    }
    let collection_ok = facts.criu.ptrace_collection == FactBool::Yes
        || facts.criu.freeze_cgroup_collection == FactBool::Yes;
    if facts.criu.check_passed != FactBool::Yes
        || facts.criu.external_mounts != FactBool::Yes
        || facts.criu.inherit_fd_restore != FactBool::Yes
        || !collection_ok
    {
        reject(RejectReason::CriuFeatureUnavailable);
    }

    // Kernel prerequisites and architecture (spec §6.4).
    if facts.kernel.checkpoint_restore != FactBool::Yes || facts.kernel.cgroup_v2 != FactBool::Yes {
        reject(RejectReason::KernelPrerequisitesUnavailable);
    }
    match &facts.kernel.architecture {
        Some(arch) if SUPPORTED_ARCHITECTURES.contains(&arch.as_str()) => {}
        _ => reject(RejectReason::UnsupportedArchitecture),
    }
    match &facts.kernel.release {
        Some(release) if !release.trim().is_empty() => {}
        _ => reject(RejectReason::InvalidRuntimeMetadata),
    }

    EligibilityOutcome { reasons }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The synthetic *gated* shape: everything the future adapter must
    /// prove under the admission gate (spec §6.3). No current adapter
    /// can honestly produce this — see `unproven_facts_fail_closed`.
    fn eligible_facts() -> EligibilityFacts {
        EligibilityFacts {
            lifecycle: LifecycleFact::Running,
            pid_ns: NsOwnershipFact::Own,
            net_ns: NsOwnershipFact::Own,
            ipc_ns: NsOwnershipFact::Own,
            tty: FactBool::No,
            init_supervisor: FactBool::No,
            has_devices: FactBool::No,
            exec_sessions: SessionPresence::AbsentProven,
            attach_sessions: SessionPresence::AbsentProven,
            process_ownership: ProcessOwnershipFact::Complete,
            admission_stable: FactBool::Yes,
            mounts: vec![
                MountFact::KiriManagedEtc,
                MountFact::KiriManagedEtc,
                MountFact::KiriManagedEtc,
                MountFact::RuntimeTmpfs,
            ],
            has_unknown_resource: FactBool::No,
            criu: CriuFacts {
                version: Some(CriuVersion {
                    major: 4,
                    minor: 3,
                    patch: 1,
                }),
                check_passed: FactBool::Yes,
                ptrace_collection: FactBool::Yes,
                freeze_cgroup_collection: FactBool::Yes,
                external_mounts: FactBool::Yes,
                inherit_fd_restore: FactBool::Yes,
            },
            kernel: KernelFacts {
                release: Some("6.8.0-147-generic".to_string()),
                architecture: Some("x86_64".to_string()),
                checkpoint_restore: FactBool::Yes,
                cgroup_v2: FactBool::Yes,
            },
        }
    }

    fn codes(facts: &EligibilityFacts) -> Vec<&'static str> {
        evaluate(facts).codes()
    }

    #[test]
    fn standalone_gated_shape_is_eligible() {
        let outcome = evaluate(&eligible_facts());
        assert!(outcome.is_eligible(), "{outcome:?}");
        assert!(outcome.reasons.is_empty());
        outcome.ensure_eligible().unwrap();
        // Newer CRIU and either collection mechanism alone also pass.
        let mut facts = eligible_facts();
        facts.criu.version = Some(CriuVersion {
            major: 5,
            minor: 1,
            patch: 0,
        });
        facts.criu.ptrace_collection = FactBool::No;
        assert!(evaluate(&facts).is_eligible());
        let mut facts = eligible_facts();
        facts.criu.freeze_cgroup_collection = FactBool::No;
        assert!(evaluate(&facts).is_eligible());
        let mut facts = eligible_facts();
        facts.kernel.architecture = Some("aarch64".to_string());
        assert!(evaluate(&facts).is_eligible());
    }

    fn snapshot(gate: Option<u64>, exec: usize, attach: usize) -> CheckpointAdmissionSnapshot {
        CheckpointAdmissionSnapshot {
            container_id: "eng-gated".into(),
            status: crate::daemon::engine::Status::Running,
            paused: false,
            active_exec: exec,
            created_execs: 0,
            active_attach: attach,
            gate_generation: gate,
        }
    }

    #[test]
    fn gated_snapshot_from_the_engine_gate_proves_absence() {
        // The M2.14 flow: guard acquired, snapshot taken with it.
        // Session absence + admission stability are proven by the
        // gate, never by caller-supplied booleans.
        let mut facts = eligible_facts();
        facts.exec_sessions = SessionPresence::Unknown;
        facts.attach_sessions = SessionPresence::Unknown;
        facts.admission_stable = FactBool::Unknown;
        facts.apply_admission_snapshot(&snapshot(Some(7), 0, 0));
        assert_eq!(facts.exec_sessions, SessionPresence::AbsentProven);
        assert_eq!(facts.attach_sessions, SessionPresence::AbsentProven);
        assert_eq!(facts.admission_stable, FactBool::Yes);
        assert!(evaluate(&facts).is_eligible(), "{:?}", evaluate(&facts));

        // The same quiet counts without a held guard prove nothing:
        // a bare snapshot remains fail-closed.
        let mut facts = eligible_facts();
        facts.apply_admission_snapshot(&snapshot(None, 0, 0));
        assert_eq!(facts.exec_sessions, SessionPresence::Unknown);
        assert_eq!(facts.attach_sessions, SessionPresence::Unknown);
        assert_eq!(facts.admission_stable, FactBool::No);
        assert_eq!(codes(&facts), vec!["incomplete_process_ownership"]);

        // Observed activity under a snapshot rejects by kind.
        let mut facts = eligible_facts();
        facts.apply_admission_snapshot(&snapshot(Some(9), 1, 0));
        assert_eq!(codes(&facts), vec!["active_exec_session"]);
        let mut facts = eligible_facts();
        facts.apply_admission_snapshot(&snapshot(Some(9), 0, 2));
        assert_eq!(codes(&facts), vec!["active_attach_session"]);

        // Lifecycle comes from the snapshot too: an exited container
        // is not Running whatever the caller hoped.
        let mut facts = eligible_facts();
        let mut exited = snapshot(Some(3), 0, 0);
        exited.status = crate::daemon::engine::Status::Exited;
        facts.apply_admission_snapshot(&exited);
        assert_eq!(facts.lifecycle, LifecycleFact::Exited);
        assert_eq!(codes(&facts), vec!["unsupported_lifecycle_state"]);
    }

    #[test]
    fn unproven_facts_fail_closed() {
        // What any adapter built on today's Engine/agent would report:
        // counts are momentary snapshots, Docker attach absence is
        // unprovable from outside, and no admission gate exists.
        let mut facts = eligible_facts();
        facts.admission_stable = FactBool::Unknown;
        facts.attach_sessions = SessionPresence::Unknown;
        let outcome = evaluate(&facts);
        assert!(!outcome.is_eligible());
        assert_eq!(outcome.codes(), vec!["incomplete_process_ownership"]);
        // ensure_eligible carries the typed set, not a generic message.
        let err = outcome.ensure_eligible().unwrap_err();
        assert_eq!(err.reasons, vec![RejectReason::IncompleteProcessOwnership]);
        assert!(
            err.to_string().contains("incomplete_process_ownership"),
            "{err}"
        );
    }

    #[test]
    fn lifecycle_states_other_than_running_are_rejected() {
        for lifecycle in [
            LifecycleFact::Created,
            LifecycleFact::Exited,
            LifecycleFact::Paused,
            LifecycleFact::Restarting,
            LifecycleFact::Starting,
            LifecycleFact::Stopping,
            LifecycleFact::Unknown,
        ] {
            let mut facts = eligible_facts();
            facts.lifecycle = lifecycle;
            assert_eq!(
                codes(&facts),
                vec!["unsupported_lifecycle_state"],
                "{lifecycle:?}"
            );
        }
    }

    #[test]
    fn namespace_ownership_rules() {
        let cases = [
            (NsOwnershipFact::SharedPause, "shared_namespace"),
            (NsOwnershipFact::JoinedContainer, "shared_namespace"),
            (NsOwnershipFact::OwnShareable, "shared_namespace"),
            (NsOwnershipFact::Host, "host_namespace"),
            (NsOwnershipFact::Unknown, "unknown_namespace_ownership"),
        ];
        for (ownership, code) in cases {
            for slot in 0..3 {
                let mut facts = eligible_facts();
                match slot {
                    0 => facts.pid_ns = ownership,
                    1 => facts.net_ns = ownership,
                    _ => facts.ipc_ns = ownership,
                }
                assert_eq!(codes(&facts), vec![code], "{ownership:?} slot {slot}");
            }
        }
        // The normal CRI pod shape (pause-owned net/IPC) rejects shared.
        let mut facts = eligible_facts();
        facts.net_ns = NsOwnershipFact::SharedPause;
        facts.ipc_ns = NsOwnershipFact::SharedPause;
        assert_eq!(codes(&facts), vec!["shared_namespace"]);
    }

    #[test]
    fn tty_init_and_devices_reject_with_their_own_reasons() {
        let mut facts = eligible_facts();
        facts.tty = FactBool::Yes;
        assert_eq!(codes(&facts), vec!["unsupported_tty"]);
        let mut facts = eligible_facts();
        facts.init_supervisor = FactBool::Yes;
        assert_eq!(codes(&facts), vec!["unsupported_init_supervisor"]);
        let mut facts = eligible_facts();
        facts.has_devices = FactBool::Yes;
        assert_eq!(codes(&facts), vec!["unsupported_device"]);
        // Unknown presence is invalid metadata, not a pass.
        for slot in 0..3 {
            let mut facts = eligible_facts();
            match slot {
                0 => facts.tty = FactBool::Unknown,
                1 => facts.init_supervisor = FactBool::Unknown,
                _ => facts.has_devices = FactBool::Unknown,
            }
            assert_eq!(
                codes(&facts),
                vec!["invalid_runtime_metadata"],
                "slot {slot}"
            );
        }
    }

    #[test]
    fn active_sessions_reject_and_unproven_absence_fails_closed() {
        let mut facts = eligible_facts();
        facts.exec_sessions = SessionPresence::Present;
        assert_eq!(codes(&facts), vec!["active_exec_session"]);
        let mut facts = eligible_facts();
        facts.attach_sessions = SessionPresence::Present;
        assert_eq!(codes(&facts), vec!["active_attach_session"]);

        // Unknown is *not* reported as an active session — it is
        // incomplete ownership evidence, and still ineligible.
        let mut facts = eligible_facts();
        facts.exec_sessions = SessionPresence::Unknown;
        assert_eq!(codes(&facts), vec!["incomplete_process_ownership"]);
        let mut facts = eligible_facts();
        facts.attach_sessions = SessionPresence::Unknown;
        assert_eq!(codes(&facts), vec!["incomplete_process_ownership"]);

        for ownership in [
            ProcessOwnershipFact::Incomplete,
            ProcessOwnershipFact::Unknown,
        ] {
            let mut facts = eligible_facts();
            facts.process_ownership = ownership;
            assert_eq!(
                codes(&facts),
                vec!["incomplete_process_ownership"],
                "{ownership:?}"
            );
        }
        for admission in [FactBool::No, FactBool::Unknown] {
            let mut facts = eligible_facts();
            facts.admission_stable = admission;
            assert_eq!(codes(&facts), vec!["incomplete_process_ownership"]);
        }
    }

    #[test]
    fn mounts_and_unknown_resources_reject() {
        let cases = [
            (MountFact::BindMount, "unsupported_bind_mount"),
            (MountFact::VolumeMount, "unsupported_volume"),
            (MountFact::UnknownMount, "unsupported_external_resource"),
        ];
        for (mount, code) in cases {
            let mut facts = eligible_facts();
            facts.mounts.push(mount);
            assert_eq!(codes(&facts), vec![code], "{mount:?}");
        }
        let mut facts = eligible_facts();
        facts.has_unknown_resource = FactBool::Yes;
        assert_eq!(codes(&facts), vec!["unsupported_external_resource"]);
        let mut facts = eligible_facts();
        facts.has_unknown_resource = FactBool::Unknown;
        assert_eq!(codes(&facts), vec!["invalid_runtime_metadata"]);
    }

    #[test]
    fn criu_version_floor_and_capabilities_are_separate_checks() {
        let mut facts = eligible_facts();
        facts.criu.version = None;
        assert_eq!(codes(&facts), vec!["unsupported_criu_version"]);
        for version in [
            CriuVersion {
                major: 4,
                minor: 3,
                patch: 0,
            },
            CriuVersion {
                major: 4,
                minor: 2,
                patch: 9,
            },
            CriuVersion {
                major: 3,
                minor: 19,
                patch: 0,
            },
        ] {
            let mut facts = eligible_facts();
            facts.criu.version = Some(version);
            assert_eq!(codes(&facts), vec!["unsupported_criu_version"], "{version}");
        }
        // Each capability independently: failing or unknown check,
        // external mounts, inherit-fd, or both collection mechanisms.
        let mutations: Vec<fn(&mut CriuFacts)> = vec![
            |c: &mut CriuFacts| c.check_passed = FactBool::Unknown,
            |c: &mut CriuFacts| c.check_passed = FactBool::No,
            |c: &mut CriuFacts| c.external_mounts = FactBool::No,
            |c: &mut CriuFacts| c.inherit_fd_restore = FactBool::Unknown,
            |c: &mut CriuFacts| {
                c.ptrace_collection = FactBool::No;
                c.freeze_cgroup_collection = FactBool::No;
            },
            |c: &mut CriuFacts| {
                c.ptrace_collection = FactBool::Unknown;
                c.freeze_cgroup_collection = FactBool::Unknown;
            },
        ];
        for mutate in mutations {
            let mut facts = eligible_facts();
            mutate(&mut facts.criu);
            assert_eq!(codes(&facts), vec!["criu_feature_unavailable"]);
        }
        // The floor is the named constant, so a future raise moves both
        // the constant and this expectation deliberately.
        assert_eq!(CriuVersion::MINIMUM_SUPPORTED.to_string(), "4.3.1");
    }

    #[test]
    fn kernel_prerequisites_and_architecture() {
        let mut facts = eligible_facts();
        facts.kernel.checkpoint_restore = FactBool::Unknown;
        assert_eq!(codes(&facts), vec!["kernel_prerequisites_unavailable"]);
        let mut facts = eligible_facts();
        facts.kernel.cgroup_v2 = FactBool::No;
        assert_eq!(codes(&facts), vec!["kernel_prerequisites_unavailable"]);
        for arch in [None, Some("riscv64".to_string()), Some(String::new())] {
            let mut facts = eligible_facts();
            facts.kernel.architecture = arch;
            assert_eq!(codes(&facts), vec!["unsupported_architecture"]);
        }
        for release in [None, Some(String::new()), Some("   ".to_string())] {
            let mut facts = eligible_facts();
            facts.kernel.release = release;
            assert_eq!(codes(&facts), vec!["invalid_runtime_metadata"]);
        }
    }

    #[test]
    fn multiple_independent_reasons_are_all_reported_in_order() {
        let mut facts = eligible_facts();
        facts.lifecycle = LifecycleFact::Exited;
        facts.tty = FactBool::Yes;
        facts.exec_sessions = SessionPresence::Present;
        facts.mounts.push(MountFact::BindMount);
        facts.criu.version = Some(CriuVersion {
            major: 4,
            minor: 0,
            patch: 0,
        });
        let outcome = evaluate(&facts);
        assert!(!outcome.is_eligible());
        assert_eq!(
            outcome.codes(),
            vec![
                "unsupported_lifecycle_state",
                "unsupported_tty",
                "active_exec_session",
                "unsupported_bind_mount",
                "unsupported_criu_version",
            ]
        );
        let err = outcome.ensure_eligible().unwrap_err();
        assert_eq!(err.reasons.len(), 5);
        for reason in &err.reasons {
            assert!(err.to_string().contains(reason.code()), "{err}");
        }
    }

    #[test]
    fn repeated_facts_collapse_to_one_reason_each() {
        let mut facts = eligible_facts();
        facts.mounts = vec![
            MountFact::BindMount,
            MountFact::BindMount,
            MountFact::UnknownMount,
            MountFact::UnknownMount,
        ];
        facts.has_unknown_resource = FactBool::Yes;
        facts.net_ns = NsOwnershipFact::SharedPause;
        facts.ipc_ns = NsOwnershipFact::SharedPause;
        assert_eq!(
            codes(&facts),
            vec![
                "shared_namespace",
                "unsupported_bind_mount",
                "unsupported_external_resource"
            ]
        );
    }

    #[test]
    fn reason_codes_are_stable() {
        let expected = [
            (
                RejectReason::UnsupportedLifecycleState,
                "unsupported_lifecycle_state",
            ),
            (RejectReason::ActiveExecSession, "active_exec_session"),
            (RejectReason::ActiveAttachSession, "active_attach_session"),
            (
                RejectReason::IncompleteProcessOwnership,
                "incomplete_process_ownership",
            ),
            (RejectReason::SharedNamespace, "shared_namespace"),
            (RejectReason::HostNamespace, "host_namespace"),
            (
                RejectReason::UnknownNamespaceOwnership,
                "unknown_namespace_ownership",
            ),
            (RejectReason::UnsupportedTty, "unsupported_tty"),
            (
                RejectReason::UnsupportedInitSupervisor,
                "unsupported_init_supervisor",
            ),
            (RejectReason::UnsupportedBindMount, "unsupported_bind_mount"),
            (RejectReason::UnsupportedVolume, "unsupported_volume"),
            (RejectReason::UnsupportedDevice, "unsupported_device"),
            (
                RejectReason::UnsupportedExternalResource,
                "unsupported_external_resource",
            ),
            (
                RejectReason::UnsupportedCriuVersion,
                "unsupported_criu_version",
            ),
            (
                RejectReason::CriuFeatureUnavailable,
                "criu_feature_unavailable",
            ),
            (
                RejectReason::KernelPrerequisitesUnavailable,
                "kernel_prerequisites_unavailable",
            ),
            (
                RejectReason::UnsupportedArchitecture,
                "unsupported_architecture",
            ),
            (
                RejectReason::InvalidRuntimeMetadata,
                "invalid_runtime_metadata",
            ),
        ];
        for (reason, code) in expected {
            assert_eq!(reason.code(), code);
        }
    }
}
