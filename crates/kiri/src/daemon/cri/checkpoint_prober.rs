//! CRIU capability prober: host-side interpretation (M2.14).
//!
//! The probe itself runs in the agent (`crates/kiri-init/src/linux/
//! criu.rs`) — in the Linux guest, or as a Linux host process beside
//! this daemon — because that kernel owns the container processes.
//! This module owns what the *host* decides from the agent's
//! structured facts:
//!
//! - the CRIU security floor, via the single M2.13 constant
//!   [`CriuVersion::MINIMUM_SUPPORTED`] (4.3.1) — there is no second
//!   hardcoded floor anywhere;
//! - the required-capability policy of spec §6.4 (check passed,
//!   external mounts, inherit-fd, at least one collection mechanism);
//! - the mapping into the eligibility evaluator's [`CriuFacts`] and
//!   [`KernelFacts`] (see `checkpoint_eligibility.rs`), so a future
//!   capture adapter fills those facts from this probe and nothing
//!   else.
//!
//! Version alone never proves kernel support, and a passing
//! `criu check` never proves every optional feature: a missing
//! libnftables build flag (M2.12's warning) is carried as an unknown
//! optional capability plus a warning, and decides readiness only
//! through the required-capability policy above. Results are never
//! cached by this module — [`probe_via_agent`] asks afresh each time.

use std::fmt;

use kiri_proto::criu_probe_flags as wire_flags;
use kiri_proto::criu_probe_state as wire_state;

use super::checkpoint::CriuVersion;
use super::checkpoint_eligibility::{CriuFacts, FactBool, KernelFacts};
use crate::daemon::vmlink::VmLink;

/// The host's final classification of one probe. `Ready` is granted
/// only when the version clears the security floor *and* `criu
/// check` passed *and* every required capability was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CriuProbeState {
    Ready,
    NotInstalled,
    VersionTooOld,
    KernelCheckFailed,
    CapabilityMissing,
    PermissionDenied,
    TimedOut,
    InvalidOutput,
    ExecutionError,
    UnsupportedPlatform,
    /// An agent state code this build does not know. Kept distinct
    /// so a newer agent's answer is never silently read as ready.
    UnknownCode(u8),
}

impl CriuProbeState {
    /// Stable machine-readable name for diagnostics/future API mapping.
    pub fn code(self) -> &'static str {
        match self {
            CriuProbeState::Ready => "ready",
            CriuProbeState::NotInstalled => "not_installed",
            CriuProbeState::VersionTooOld => "version_too_old",
            CriuProbeState::KernelCheckFailed => "kernel_check_failed",
            CriuProbeState::CapabilityMissing => "capability_missing",
            CriuProbeState::PermissionDenied => "permission_denied",
            CriuProbeState::TimedOut => "timed_out",
            CriuProbeState::InvalidOutput => "invalid_output",
            CriuProbeState::ExecutionError => "execution_error",
            CriuProbeState::UnsupportedPlatform => "unsupported_platform",
            CriuProbeState::UnknownCode(_) => "unknown",
        }
    }

    pub fn is_ready(self) -> bool {
        matches!(self, CriuProbeState::Ready)
    }
}

/// One interpreted CRIU probe, in eligibility terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriuProbe {
    pub state: CriuProbeState,
    pub version: Option<CriuVersion>,
    pub check_passed: FactBool,
    pub external_mounts: FactBool,
    pub inherit_fd_restore: FactBool,
    pub ptrace_collection: FactBool,
    pub freeze_cgroup_collection: FactBool,
    pub kernel_checkpoint_restore: FactBool,
    pub cgroup_v2: FactBool,
    /// Optional build feature. Absence of evidence is `Unknown`,
    /// never support: a build without libnftables must not be
    /// reported as network-lock capable.
    pub libnftables: FactBool,
    pub kernel_release: Option<String>,
    pub architecture: Option<String>,
    /// Bounded, sanitised warning lines from the probe commands.
    pub warnings: Vec<String>,
    pub detail: String,
}

impl CriuProbe {
    /// Interprets one agent report. The agent's classification is
    /// honoured for hard failures (absent binary, timeouts, invalid
    /// output, permission, kernel check); a provisional `Ready` is
    /// re-judged here against the floor and the required-capability
    /// policy, because those constants live on the host.
    pub fn from_wire(report: &kiri_proto::CriuProbeReportOwned) -> Self {
        let flag = |bit: u32| {
            if report.flags & bit != 0 {
                FactBool::Yes
            } else {
                FactBool::Unknown
            }
        };
        let version = report.has_version.then_some(CriuVersion {
            major: report.version[0],
            minor: report.version[1],
            patch: report.version[2],
        });
        let probe = CriuProbe {
            state: CriuProbeState::ExecutionError,
            version,
            check_passed: flag(wire_flags::CHECK_PASSED),
            external_mounts: flag(wire_flags::EXTERNAL_MOUNTS),
            inherit_fd_restore: flag(wire_flags::INHERIT_FD),
            ptrace_collection: flag(wire_flags::PTRACE_COLLECTION),
            freeze_cgroup_collection: flag(wire_flags::FREEZE_CGROUP_COLLECTION),
            kernel_checkpoint_restore: flag(wire_flags::KERNEL_CHECKPOINT_RESTORE),
            cgroup_v2: flag(wire_flags::CGROUP_V2),
            libnftables: flag(wire_flags::LIBNFTABLES),
            kernel_release: (!report.kernel_release.trim().is_empty())
                .then(|| report.kernel_release.clone()),
            architecture: (!report.architecture.trim().is_empty())
                .then(|| report.architecture.clone()),
            warnings: report.warnings.clone(),
            detail: report.detail.clone(),
        };
        let state = match report.state {
            wire_state::NOT_INSTALLED => CriuProbeState::NotInstalled,
            wire_state::VERSION_TOO_OLD => CriuProbeState::VersionTooOld,
            wire_state::KERNEL_CHECK_FAILED => CriuProbeState::KernelCheckFailed,
            wire_state::PERMISSION_DENIED => CriuProbeState::PermissionDenied,
            wire_state::TIMED_OUT => CriuProbeState::TimedOut,
            wire_state::INVALID_OUTPUT => CriuProbeState::InvalidOutput,
            wire_state::EXECUTION_ERROR => CriuProbeState::ExecutionError,
            wire_state::UNSUPPORTED_PLATFORM => CriuProbeState::UnsupportedPlatform,
            wire_state::READY | wire_state::CAPABILITY_MISSING => probe.judge_readiness(),
            other => CriuProbeState::UnknownCode(other),
        };
        CriuProbe { state, ..probe }
    }

    /// An honest "no probe was possible here" result: every fact
    /// unknown, state `UnsupportedPlatform`. Used where no agent
    /// request can be made at all (there is no such production path
    /// in M2.14 — the agent always answers — this constructor keeps
    /// future callers from fabricating a result).
    pub fn unavailable(detail: impl Into<String>) -> Self {
        CriuProbe {
            state: CriuProbeState::UnsupportedPlatform,
            version: None,
            check_passed: FactBool::Unknown,
            external_mounts: FactBool::Unknown,
            inherit_fd_restore: FactBool::Unknown,
            ptrace_collection: FactBool::Unknown,
            freeze_cgroup_collection: FactBool::Unknown,
            kernel_checkpoint_restore: FactBool::Unknown,
            cgroup_v2: FactBool::Unknown,
            libnftables: FactBool::Unknown,
            kernel_release: None,
            architecture: None,
            warnings: Vec::new(),
            detail: detail.into(),
        }
    }

    /// Applies the host floor + required-capability policy to a
    /// provisionally-ready report.
    fn judge_readiness(&self) -> CriuProbeState {
        let Some(version) = self.version else {
            return CriuProbeState::InvalidOutput;
        };
        if !version.meets_security_floor() {
            return CriuProbeState::VersionTooOld;
        }
        if self.check_passed != FactBool::Yes {
            return CriuProbeState::KernelCheckFailed;
        }
        let collection = self.ptrace_collection == FactBool::Yes
            || self.freeze_cgroup_collection == FactBool::Yes;
        if self.external_mounts != FactBool::Yes
            || self.inherit_fd_restore != FactBool::Yes
            || !collection
        {
            return CriuProbeState::CapabilityMissing;
        }
        CriuProbeState::Ready
    }

    /// Eligibility CRIU facts, exactly as probed.
    pub fn to_criu_facts(&self) -> CriuFacts {
        CriuFacts {
            version: self.version,
            check_passed: self.check_passed,
            ptrace_collection: self.ptrace_collection,
            freeze_cgroup_collection: self.freeze_cgroup_collection,
            external_mounts: self.external_mounts,
            inherit_fd_restore: self.inherit_fd_restore,
        }
    }

    /// Eligibility kernel facts, exactly as probed.
    pub fn to_kernel_facts(&self) -> KernelFacts {
        KernelFacts {
            release: self.kernel_release.clone(),
            architecture: self.architecture.clone(),
            checkpoint_restore: self.kernel_checkpoint_restore,
            cgroup_v2: self.cgroup_v2,
        }
    }
}

/// Why a probe could not be obtained at all (as opposed to a probe
/// that ran and classified): the agent link failed.
#[derive(Debug)]
pub enum CriuProbeError {
    Agent(std::io::Error),
}

impl fmt::Display for CriuProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CriuProbeError::Agent(e) => write!(f, "CRIU probe via agent failed: {e}"),
        }
    }
}

impl std::error::Error for CriuProbeError {}

impl From<std::io::Error> for CriuProbeError {
    fn from(e: std::io::Error) -> Self {
        CriuProbeError::Agent(e)
    }
}

/// Runs one fresh probe through the agent link. Never cached: the
/// answer describes the agent kernel *now*, and readiness can
/// change with provisioning between calls. Blocking (the VmLink
/// call is a synchronous long call); callers on async executors
/// must invoke it from `spawn_blocking`, as the CRI layer does for
/// its other Engine work.
pub fn probe_via_agent(vm: &VmLink) -> Result<CriuProbe, CriuProbeError> {
    let report = vm.criu_probe()?;
    Ok(CriuProbe::from_wire(&report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_proto::{criu_probe_flags as f, criu_probe_state as s};

    fn wire(
        state_code: u8,
        version: [u32; 3],
        has_version: bool,
        flags: u32,
    ) -> kiri_proto::CriuProbeReportOwned {
        kiri_proto::CriuProbeReportOwned {
            state: state_code,
            version,
            has_version,
            flags,
            kernel_release: "6.8.0-147-generic".to_string(),
            architecture: "x86_64".to_string(),
            warnings: Vec::new(),
            detail: String::new(),
        }
    }

    const ALL_REQUIRED: u32 = f::CHECK_PASSED
        | f::KERNEL_CHECKPOINT_RESTORE
        | f::EXTERNAL_MOUNTS
        | f::INHERIT_FD
        | f::PTRACE_COLLECTION
        | f::CGROUP_V2;

    #[test]
    fn ready_requires_floor_check_and_required_capabilities() {
        let probe = CriuProbe::from_wire(&wire(s::READY, [4, 3, 1], true, ALL_REQUIRED));
        assert_eq!(probe.state, CriuProbeState::Ready);
        assert!(probe.state.is_ready());
        assert_eq!(probe.version, Some(CriuVersion::MINIMUM_SUPPORTED));
        let facts = probe.to_criu_facts();
        assert_eq!(facts.check_passed, FactBool::Yes);
        assert_eq!(facts.external_mounts, FactBool::Yes);
        assert_eq!(facts.inherit_fd_restore, FactBool::Yes);
        let kernel = probe.to_kernel_facts();
        assert_eq!(kernel.checkpoint_restore, FactBool::Yes);
        assert_eq!(kernel.cgroup_v2, FactBool::Yes);
        assert_eq!(kernel.release.as_deref(), Some("6.8.0-147-generic"));
        assert_eq!(kernel.architecture.as_deref(), Some("x86_64"));

        // Freeze-cgroup alone also satisfies the collection policy.
        let freeze_only = CriuProbe::from_wire(&wire(
            s::READY,
            [5, 0, 0],
            true,
            (ALL_REQUIRED & !f::PTRACE_COLLECTION) | f::FREEZE_CGROUP_COLLECTION,
        ));
        assert_eq!(freeze_only.state, CriuProbeState::Ready);

        // Below the floor: downgraded host-side even if the agent
        // provisionally said ready. The floor is the one constant.
        let old = CriuProbe::from_wire(&wire(s::READY, [4, 3, 0], true, ALL_REQUIRED));
        assert_eq!(old.state, CriuProbeState::VersionTooOld);
        assert_eq!(old.state.code(), "version_too_old");
        assert!(!old.state.is_ready());

        // Missing required capability (inherit-fd) is its own state,
        // with the fact honestly Unknown — never Yes.
        let missing = CriuProbe::from_wire(&wire(
            s::READY,
            [4, 3, 1],
            true,
            ALL_REQUIRED & !f::INHERIT_FD,
        ));
        assert_eq!(missing.state, CriuProbeState::CapabilityMissing);
        assert_eq!(
            missing.to_criu_facts().inherit_fd_restore,
            FactBool::Unknown
        );

        // No established collection mechanism at all.
        let no_collection = CriuProbe::from_wire(&wire(
            s::READY,
            [4, 3, 1],
            true,
            ALL_REQUIRED & !f::PTRACE_COLLECTION & !f::FREEZE_CGROUP_COLLECTION,
        ));
        assert_eq!(no_collection.state, CriuProbeState::CapabilityMissing);

        // Check not passed under a provisional ready is a kernel failure.
        let no_check = CriuProbe::from_wire(&wire(
            s::READY,
            [4, 3, 1],
            true,
            ALL_REQUIRED & !f::CHECK_PASSED,
        ));
        assert_eq!(no_check.state, CriuProbeState::KernelCheckFailed);

        // No version triple at all cannot be read as ready.
        let no_version = CriuProbe::from_wire(&wire(s::READY, [0, 0, 0], false, ALL_REQUIRED));
        assert_eq!(no_version.state, CriuProbeState::InvalidOutput);
    }

    #[test]
    fn agent_hard_failures_pass_through_distinctly() {
        let cases = [
            (s::NOT_INSTALLED, CriuProbeState::NotInstalled),
            (s::KERNEL_CHECK_FAILED, CriuProbeState::KernelCheckFailed),
            (s::PERMISSION_DENIED, CriuProbeState::PermissionDenied),
            (s::TIMED_OUT, CriuProbeState::TimedOut),
            (s::INVALID_OUTPUT, CriuProbeState::InvalidOutput),
            (s::EXECUTION_ERROR, CriuProbeState::ExecutionError),
            (s::UNSUPPORTED_PLATFORM, CriuProbeState::UnsupportedPlatform),
        ];
        for (code, expected) in cases {
            let probe = CriuProbe::from_wire(&wire(code, [0, 0, 0], false, 0));
            assert_eq!(probe.state, expected, "wire code {code}");
            assert!(!probe.state.is_ready());
        }
        // An unknown future code is preserved, never read as ready.
        let future = CriuProbe::from_wire(&wire(200, [9, 9, 9], true, ALL_REQUIRED));
        assert_eq!(future.state, CriuProbeState::UnknownCode(200));
    }

    #[test]
    fn libnftables_absence_is_unknown_optional_not_readiness() {
        let mut report = wire(s::READY, [4, 3, 1], true, ALL_REQUIRED);
        report.warnings = vec!["CRIU was built without libnftables support".to_string()];
        let probe = CriuProbe::from_wire(&report);
        // Required policy is met, so the probe is Ready for the
        // checkpoint features M2.15 needs first — but the optional
        // network-lock feature stays Unknown and the warning is
        // carried, never laundered into support.
        assert_eq!(probe.state, CriuProbeState::Ready);
        assert_eq!(probe.libnftables, FactBool::Unknown);
        assert!(probe.warnings[0].contains("libnftables"));
    }

    #[test]
    fn unavailable_probe_is_fail_closed_everywhere() {
        let probe = CriuProbe::unavailable("no agent wired");
        assert_eq!(probe.state, CriuProbeState::UnsupportedPlatform);
        assert_eq!(probe.check_passed, FactBool::Unknown);
        assert_eq!(probe.version, None);
        assert_eq!(
            probe.to_kernel_facts().checkpoint_restore,
            FactBool::Unknown
        );
    }
}
