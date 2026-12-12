//! Restore guardian foundation (M2.19 §9) — slice-5 stub.
//!
//! The real guardian (child process, clone3-only gated spawn,
//! SIGSTOP-first fast-stop seam, arm/prepare/abort/disarm lifecycle)
//! lands in the next slice. Until then production arming fails
//! closed with `restore_unsupported_host` rather than pretending a
//! guardian exists: preparation must never report success without a
//! guardian that can own the future restore spawn on agent loss.

use std::io;
use std::path::Path;

use kiri_proto::restore_prep;

use super::restore_prepare::{GuardianHandle, GuardianOps};

/// argv[1] sentinel selecting guardian-child mode in `linux::main`.
pub const GUARDIAN_ARGV: &str = "restore-guardian";
/// argv[1] sentinel for the isolated clone3-gate selftest (VM/lab).
pub const GUARDIAN_SELFTEST_ARGV: &str = "restore-guardian-selftest";

/// Production guardian spawner (stub until slice 6).
pub struct RealGuardianOps;

impl GuardianOps for RealGuardianOps {
    fn arm(
        &self,
        _attempt_id: &str,
        _cgroup_path: &Path,
    ) -> Result<Box<dyn GuardianHandle>, (String, String)> {
        Err((
            restore_prep::ERR_UNSUPPORTED_HOST.to_string(),
            "restore guardian foundation not yet wired (slice 6)".to_string(),
        ))
    }
}

/// Guardian child entry (replaced by the real lifecycle in slice 6).
pub fn entry() -> ! {
    std::process::exit(3);
}

/// Isolated clone3-gate selftest entry (real probe in slice 6).
pub fn selftest_entry() -> ! {
    std::process::exit(3);
}
