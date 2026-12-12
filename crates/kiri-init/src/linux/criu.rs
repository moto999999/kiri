//! Bounded, read-only CRIU capability prober (M2.14).
//!
//! This runs in the agent — inside the VM guest, or as a Linux host
//! process beside the daemon — because that is the kernel that owns
//! the container processes CRIU would dump. Probing from the daemon
//! host (e.g. macOS) would interrogate the wrong kernel. The daemon
//! asks with `kiri_proto::Msg::CriuProbeQuery` and applies the
//! version floor and required-capability policy to the structured
//! facts returned here; this module classifies what it actually ran
//! and nothing else.
//!
//! Safety properties: direct `Command` execution only (no shell, no
//! user-controlled arguments — every argv is a fixed literal);
//! trusted executable resolution (root-owned, non-group/world-writable
//! directories only); sanitised environment (`env_clear` + a fixed
//! `PATH`/`LC_ALL`); per-command timeout with kill + reap; stdout and
//! stderr each bounded at [`ProbeConfig::max_output`] bytes (excess
//! is drained and discarded, flagged truncated, never allocated).
//! The probe runs only `--version`, `check`, and `dump`/`restore
//! --help` — never a dump or restore.

use std::io::{self, Read};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use kiri_proto::{
    CriuProbeReportOwned, MAX_CRIU_PROBE_WARNINGS, criu_probe_flags as flags,
    criu_probe_state as state,
};

/// Trusted CRIU locations, searched in order. `/usr/local/sbin`
/// first: the M2.12 guest build installed there, and distro packages
/// are known to ship vulnerable versions the floor exists to refuse.
const TRUSTED_PATHS: &[&str] = &[
    "/usr/local/sbin/criu",
    "/usr/local/bin/criu",
    "/usr/sbin/criu",
    "/usr/bin/criu",
    "/sbin/criu",
    "/bin/criu",
];

/// Default per-command timeout and output bound.
#[derive(Debug, Clone, Copy)]
pub struct ProbeConfig {
    pub command_timeout: Duration,
    pub max_output: usize,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        ProbeConfig {
            command_timeout: Duration::from_secs(10),
            max_output: 64 * 1024,
        }
    }
}

/// One finished probe command, with output already bounded.
#[derive(Debug, Clone)]
pub struct CommandOutcome {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub output_truncated: bool,
}

impl CommandOutcome {
    /// stdout+stderr as lossy text (probe output is ASCII; anything
    /// else is data the parser will reject, never UB).
    fn combined(&self) -> String {
        let mut text = String::from_utf8_lossy(&self.stdout).into_owned();
        text.push('\n');
        text.push_str(&String::from_utf8_lossy(&self.stderr));
        text
    }
}

/// Why a probe command could not run at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunFailure {
    NotFound,
    PermissionDenied,
    Other(String),
}

/// The command seam: production uses [`SystemProbeRunner`]; tests
/// inject canned outcomes and assert interpretation without ever
/// executing a real binary.
pub trait ProbeRunner: Send + Sync {
    fn run(
        &self,
        program: &Path,
        args: &[&str],
        timeout: Duration,
        max_output: usize,
    ) -> Result<CommandOutcome, RunFailure>;

    /// Runs a command like [`ProbeRunner::run`], invoking `notify`
    /// with the live child *immediately after spawn* (before any
    /// waiting). Checkpoint capture uses this to register the CRIU
    /// subprocess identity with the resume watchdog at creation —
    /// there is no spawn→notify window in which the watchdog would
    /// not know the pid — and to fail closed (the callback may kill
    /// the child) if that registration cannot be acked. The default
    /// implementation behaves exactly like `run` (fakes).
    fn run_with_notify(
        &self,
        program: &Path,
        args: &[&str],
        timeout: Duration,
        max_output: usize,
        notify: &mut dyn FnMut(&mut std::process::Child),
    ) -> Result<CommandOutcome, RunFailure> {
        let _ = notify;
        self.run(program, args, timeout, max_output)
    }
}

/// Production runner: `std::process::Command`, no shell, sanitised
/// environment, poll-bounded draining of both pipes, kill + reap on
/// timeout. Single-threaded polling: a grandchild holding a pipe
/// open cannot wedge it (reads stop at a bounded drain after exit).
#[derive(Debug, Default)]
pub struct SystemProbeRunner;

fn spawn_sanitized(program: &Path, args: &[&str]) -> Result<std::process::Child, RunFailure> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.spawn().map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => RunFailure::NotFound,
        io::ErrorKind::PermissionDenied => RunFailure::PermissionDenied,
        _ => RunFailure::Other(e.to_string()),
    })
}

impl ProbeRunner for SystemProbeRunner {
    fn run(
        &self,
        program: &Path,
        args: &[&str],
        timeout: Duration,
        max_output: usize,
    ) -> Result<CommandOutcome, RunFailure> {
        let mut child = spawn_sanitized(program, args)?;
        run_bounded(&mut child, timeout, max_output)
    }

    fn run_with_notify(
        &self,
        program: &Path,
        args: &[&str],
        timeout: Duration,
        max_output: usize,
        notify: &mut dyn FnMut(&mut std::process::Child),
    ) -> Result<CommandOutcome, RunFailure> {
        let mut child = spawn_sanitized(program, args)?;
        notify(&mut child);
        run_bounded(&mut child, timeout, max_output)
    }
}

fn set_nonblocking(fd: std::os::fd::RawFd) {
    // SAFETY: `fd` is an owned pipe read end of our child.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

/// Appends up to the bound; returns true when more arrived than fits.
fn append_bounded(stored: &mut Vec<u8>, chunk: &[u8], max: usize, truncated: &mut bool) {
    if stored.len() >= max {
        if !chunk.is_empty() {
            *truncated = true;
        }
        return;
    }
    let take = chunk.len().min(max - stored.len());
    stored.extend_from_slice(&chunk[..take]);
    if take < chunk.len() {
        *truncated = true;
    }
}

fn run_bounded(
    child: &mut std::process::Child,
    timeout: Duration,
    max_output: usize,
) -> Result<CommandOutcome, RunFailure> {
    use std::os::fd::AsRawFd as _;
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    set_nonblocking(stdout.as_raw_fd());
    set_nonblocking(stderr.as_raw_fd());
    let mut out_buf: Vec<u8> = Vec::new();
    let mut err_buf: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut timed_out = false;
    let mut exit_code: Option<i32> = None;
    // Separate from `exit_code`: a signal-killed child has code
    // `None`, and conflating the two would spin the loop (each
    // cached `try_wait` re-arming the drain deadline) until the
    // grandchild holding the pipe exits on its own.
    let mut exited = false;
    let deadline = Instant::now() + timeout;
    let mut open = [true, true];
    let mut drain_deadline: Option<Instant> = None;
    loop {
        if !exited {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exited = true;
                    exit_code = status.code().or_else(|| status.signal().map(|s| -s));
                    drain_deadline = Some(Instant::now() + Duration::from_millis(200));
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        let _ = child.kill();
                        // Always reaped, even on timeout.
                        exited = true;
                        match child.wait() {
                            Ok(status) => {
                                exit_code = status.code().or_else(|| status.signal().map(|s| -s))
                            }
                            Err(_) => exit_code = None,
                        }
                        drain_deadline = Some(Instant::now() + Duration::from_millis(200));
                    }
                }
                Err(e) => return Err(RunFailure::Other(e.to_string())),
            }
        }
        // Pipe EOF alone never ends the wait: a child may close its
        // stdio early and keep running (GNU tar writing `--file`
        // does exactly that), and the post-loop safety kill would
        // then murder a healthy command (observed live in the M2.15
        // VM: tar SIGKILLed at ~10 ms while writing its archive).
        // EOF ends the *drain* only after exit is observed; the
        // deadline above still bounds a child that closed its pipes
        // and runs forever.
        if exited && !open[0] && !open[1] {
            break;
        }
        if let Some(d) = drain_deadline
            && Instant::now() >= d
        {
            break;
        }
        if !open[0] && !open[1] {
            std::thread::sleep(Duration::from_millis(2));
            continue;
        }
        // Poll whichever pipes are still open, briefly.
        let mut fds = [
            libc::pollfd {
                fd: if open[0] { stdout.as_raw_fd() } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if open[1] { stderr.as_raw_fd() } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` is a valid pollfd array for this call.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, 10) };
        if ready <= 0 {
            continue;
        }
        let mut chunk = [0u8; 8192];
        let files: [&mut dyn Read; 2] = [&mut stdout, &mut stderr];
        for (slot, file) in files.into_iter().enumerate() {
            if fds[slot].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
                continue;
            }
            loop {
                match file.read(&mut chunk) {
                    Ok(0) => {
                        open[slot] = false;
                        break;
                    }
                    Ok(n) => {
                        if slot == 0 {
                            append_bounded(&mut out_buf, &chunk[..n], max_output, &mut truncated);
                        } else {
                            append_bounded(&mut err_buf, &chunk[..n], max_output, &mut truncated);
                        }
                        if n < chunk.len() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        open[slot] = false;
                        break;
                    }
                }
            }
        }
    }
    // Reap if the loop broke via drain deadline before noticing exit.
    if !exited {
        match child.try_wait() {
            Ok(Some(status)) => exit_code = status.code().or_else(|| status.signal().map(|s| -s)),
            Ok(None) => {
                let _ = child.kill();
                if let Ok(status) = child.wait() {
                    exit_code = status.code().or_else(|| status.signal().map(|s| -s));
                }
            }
            Err(_) => {}
        }
    }
    Ok(CommandOutcome {
        exit_code,
        stdout: out_buf,
        stderr: err_buf,
        timed_out,
        output_truncated: truncated,
    })
}

// ---- trusted resolution -------------------------------------------------------

/// Resolves the CRIU executable from [`TRUSTED_PATHS`]: the
/// candidate (following a symlink if present) must be a regular,
/// executable file whose *resolved* parent directory is owned by
/// root (uid 0) and not group/world-writable. Anything else is not
/// trusted — the agent is PID 1/root and must never execute a binary
/// a less privileged writer could have planted.
pub fn resolve_trusted() -> Option<PathBuf> {
    TRUSTED_PATHS.iter().find_map(|p| trusted_at(Path::new(p)))
}

/// Trusted GNU tar locations for the checkpoint upperdir snapshot
/// (same root-owned-directory rule as CRIU; the snapshot tool is part
/// of the capture trusted computing base).
const TRUSTED_TAR_PATHS: &[&str] = &["/bin/tar", "/usr/bin/tar", "/usr/local/bin/tar"];

pub fn resolve_trusted_tar() -> Option<PathBuf> {
    TRUSTED_TAR_PATHS
        .iter()
        .find_map(|p| trusted_at(Path::new(p)))
}

fn trusted_at(candidate: &Path) -> Option<PathBuf> {
    let resolved = fs_canonical(candidate)?;
    let md = std::fs::metadata(&resolved).ok()?;
    if !md.is_file() || md.mode() & 0o111 == 0 {
        return None;
    }
    let parent = resolved.parent()?;
    let parent_md = std::fs::metadata(parent).ok()?;
    if parent_md.uid() != 0 || parent_md.mode() & 0o022 != 0 {
        return None;
    }
    Some(resolved)
}

fn fs_canonical(path: &Path) -> Option<PathBuf> {
    // `canonicalize` is a resolution aid here, not a security
    // boundary: trust is re-established from the resolved parent's
    // ownership/mode and the file's own metadata above.
    path.canonicalize().ok()
}

// ---- interpretation -------------------------------------------------------------

/// Sanitises one output line for a report: control characters become
/// spaces, the result is trimmed and truncated at a char boundary.
fn sanitize_line(text: &str, max_chars: usize) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max_chars).collect()
    }
}

/// Extracts warning-looking lines from probe output (bounded count/length).
fn warning_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("warn") || lower.contains("without") {
            let clean = sanitize_line(line, 256);
            if !clean.is_empty() && !out.contains(&clean) {
                out.push(clean);
            }
            if out.len() >= MAX_CRIU_PROBE_WARNINGS {
                break;
            }
        }
    }
    out
}

/// First meaningful (non-empty) line of output, sanitised — used as detail.
fn first_detail(text: &str) -> String {
    for line in text.lines() {
        let clean = sanitize_line(line, 256);
        if !clean.is_empty() {
            return clean;
        }
    }
    String::new()
}

/// Parses a CRIU version triple from `--version` output. Accepts the
/// real shapes (`Version: 4.3.1`, `Version: 4.3.1 "CRIURBO"`) and,
/// failing a labelled line, the first `N.N.N` triple anywhere.
/// Each component is 1–4 digits; anything else is not a version.
pub fn parse_version(text: &str) -> Option<[u32; 3]> {
    // Prefer the labelled form so a stray triple elsewhere in the
    // output cannot masquerade as the version.
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(at) = lower.find("version:")
            && let Some(v) = scan_triple(&line[at + "version:".len()..])
        {
            return Some(v);
        }
    }
    scan_triple(text)
}

fn scan_triple(text: &str) -> Option<[u32; 3]> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && let Some(triple) = parse_triple_at(text, i)
        {
            return Some(triple);
        }
        i += 1;
    }
    None
}

/// Parses exactly `digit{1,4} '.' digit{1,4} '.' digit{1,4}` at `start`.
fn parse_triple_at(text: &str, start: usize) -> Option<[u32; 3]> {
    let mut parts = [0u32; 3];
    let mut rest = &text[start..];
    for (idx, part) in parts.iter_mut().enumerate() {
        let digits: usize = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 || digits > 4 {
            return None;
        }
        *part = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        if idx < 2 {
            if !rest.starts_with('.') {
                return None;
            }
            rest = &rest[1..];
        }
    }
    Some(parts)
}

/// Kernel facts from the agent's own kernel.
fn kernel_facts() -> (String, String, bool) {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| sanitize_line(s.trim(), 128))
        .unwrap_or_default();
    let cgroup_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").is_file();
    (release, std::env::consts::ARCH.to_string(), cgroup_v2)
}

/// Runs the full probe against `executable` with an injected runner.
/// Classification is provisional for the version floor (the host
/// owns it); every other state is decided by what ran here.
pub fn probe_with<R: ProbeRunner>(
    runner: &R,
    executable: &Path,
    config: &ProbeConfig,
) -> CriuProbeReportOwned {
    let (kernel_release, architecture, cgroup_v2) = kernel_facts();
    let mut report = CriuProbeReportOwned {
        state: state::EXECUTION_ERROR,
        version: [0, 0, 0],
        has_version: false,
        flags: 0,
        kernel_release,
        architecture,
        warnings: Vec::new(),
        detail: String::new(),
    };
    if cgroup_v2 {
        report.flags |= flags::CGROUP_V2;
    }
    let run =
        |args: &[&str]| runner.run(executable, args, config.command_timeout, config.max_output);

    // 1. Version.
    let version_out = match run(&["--version"]) {
        Ok(out) => out,
        Err(RunFailure::NotFound) => {
            report.state = state::NOT_INSTALLED;
            report.detail = format!("no executable CRIU at {}", executable.display());
            return report;
        }
        Err(RunFailure::PermissionDenied) => {
            report.state = state::PERMISSION_DENIED;
            report.detail = "CRIU executable is not executable".to_string();
            return report;
        }
        Err(RunFailure::Other(why)) => {
            report.state = state::EXECUTION_ERROR;
            report.detail = sanitize_line(&why, 256);
            return report;
        }
    };
    if version_out.timed_out {
        report.state = state::TIMED_OUT;
        report.detail = "criu --version exceeded its timeout".to_string();
        return report;
    }
    if version_out.exit_code != Some(0) {
        report.state = state::EXECUTION_ERROR;
        report.detail = first_detail(&version_out.combined());
        return report;
    }
    let Some(version) = parse_version(&version_out.combined()) else {
        report.state = state::INVALID_OUTPUT;
        report.detail = "criu --version output carries no version triple".to_string();
        return report;
    };
    report.version = version;
    report.has_version = true;
    if version_out.output_truncated {
        report
            .warnings
            .push("criu --version output exceeded the probe bound".to_string());
    }

    // 2. Kernel check.
    let check_out = match run(&["check"]) {
        Ok(out) => out,
        Err(RunFailure::NotFound) => {
            report.state = state::NOT_INSTALLED;
            return report;
        }
        Err(RunFailure::PermissionDenied) => {
            report.state = state::PERMISSION_DENIED;
            return report;
        }
        Err(RunFailure::Other(why)) => {
            report.state = state::EXECUTION_ERROR;
            report.detail = sanitize_line(&why, 256);
            return report;
        }
    };
    let check_text = check_out.combined();
    report.warnings.extend(warning_lines(&check_text));
    if check_out.timed_out {
        report.state = state::TIMED_OUT;
        report.detail = "criu check exceeded its timeout".to_string();
        return report;
    }
    if check_out.exit_code != Some(0) || !check_text.contains("Looks good") {
        if check_text
            .to_ascii_lowercase()
            .contains("permission denied")
            || check_text
                .to_ascii_lowercase()
                .contains("operation not permitted")
        {
            report.state = state::PERMISSION_DENIED;
        } else {
            report.state = state::KERNEL_CHECK_FAILED;
        }
        report.detail = first_detail(&check_text);
        return report;
    }
    report.flags |= flags::CHECK_PASSED | flags::KERNEL_CHECKPOINT_RESTORE;
    // Optional build feature: recorded when the output affirmatively
    // says the build has it; a "built without libnftables" warning
    // (M2.12) is preserved above and sets nothing. Absence here is
    // "unknown", never readiness for network-lock features.
    let lower = check_text.to_ascii_lowercase();
    if lower.contains("libnftables") && !lower.contains("without libnftables") {
        report.flags |= flags::LIBNFTABLES;
    }

    // 3. Advertised capabilities from --help (data only; no dump/restore).
    let dump_out = run(&["dump", "--help"]);
    match &dump_out {
        Ok(out) if !out.timed_out && out.exit_code == Some(0) => {
            let text = out.combined();
            report.flags |= flags::PTRACE_COLLECTION;
            if text.contains("--external") {
                report.flags |= flags::EXTERNAL_MOUNTS;
            }
            if text.contains("--freeze-cgroup") {
                report.flags |= flags::FREEZE_CGROUP_COLLECTION;
            }
        }
        Ok(out) => {
            report.warnings.push(sanitize_line(
                "criu dump --help did not complete cleanly; dump capabilities unknown",
                256,
            ));
            let _ = out;
        }
        Err(_) => {
            report.warnings.push(sanitize_line(
                "criu dump --help could not run; dump capabilities unknown",
                256,
            ));
        }
    }
    match run(&["restore", "--help"]) {
        Ok(out) if !out.timed_out && out.exit_code == Some(0) => {
            if out.combined().contains("--inherit-fd") {
                report.flags |= flags::INHERIT_FD;
            } else {
                report
                    .warnings
                    .push("criu restore --help does not advertise --inherit-fd".to_string());
            }
        }
        _ => {
            report.warnings.push(
                "criu restore --help did not confirm --inherit-fd; inherit-fd unknown".to_string(),
            );
        }
    }
    report.warnings.retain(|w| !w.is_empty());
    report.warnings.truncate(MAX_CRIU_PROBE_WARNINGS);
    report.state = state::READY;
    report.detail = "criu check passed".to_string();
    report
}

/// The production probe: trusted resolution, then the real runner.
/// No trusted executable is `NOT_INSTALLED` — never a PATH lookup.
pub fn probe() -> CriuProbeReportOwned {
    let (kernel_release, architecture, cgroup_v2) = kernel_facts();
    let Some(executable) = resolve_trusted() else {
        let mut report = CriuProbeReportOwned {
            state: state::NOT_INSTALLED,
            version: [0, 0, 0],
            has_version: false,
            flags: 0,
            kernel_release,
            architecture,
            warnings: Vec::new(),
            detail: "no trusted CRIU executable (root-owned trusted path) found".to_string(),
        };
        if cgroup_v2 {
            report.flags |= flags::CGROUP_V2;
        }
        return report;
    };
    probe_with(&SystemProbeRunner, &executable, &ProbeConfig::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeRunner {
        by_args: Mutex<HashMap<String, Result<CommandOutcome, RunFailure>>>,
    }

    impl FakeRunner {
        fn on(&self, args: &str, outcome: CommandOutcome) {
            self.by_args
                .lock()
                .unwrap()
                .insert(args.to_string(), Ok(outcome));
        }
        fn on_err(&self, args: &str, err: RunFailure) {
            self.by_args
                .lock()
                .unwrap()
                .insert(args.to_string(), Err(err));
        }
    }

    impl ProbeRunner for FakeRunner {
        fn run(
            &self,
            _program: &Path,
            args: &[&str],
            _timeout: Duration,
            _max_output: usize,
        ) -> Result<CommandOutcome, RunFailure> {
            let key = args.join(" ");
            self.by_args
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .unwrap_or_else(|| Err(RunFailure::Other(format!("no fake outcome for {key:?}"))))
        }
    }

    fn outcome(stdout: &str, stderr: &str, code: i32) -> CommandOutcome {
        CommandOutcome {
            exit_code: Some(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            timed_out: false,
            output_truncated: false,
        }
    }

    fn happy_runner() -> FakeRunner {
        let fake = FakeRunner::default();
        fake.on("--version", outcome("Version: 4.3.1\n", "", 0));
        fake.on(
            "check",
            outcome(
                "Looks good.\nWarn (criu): CRiu was built without libnftables support\n",
                "",
                0,
            ),
        );
        fake.on(
            "dump --help",
            outcome(
                "Usage: criu dump ... --external mnt[x]:y --freeze-cgroup /path --leave-running\n",
                "",
                0,
            ),
        );
        fake.on(
            "restore --help",
            outcome("Usage: criu restore ... --inherit-fd fd[x]:y\n", "", 0),
        );
        fake
    }

    fn probe_fake(fake: &FakeRunner) -> CriuProbeReportOwned {
        probe_with(fake, Path::new("/fake/criu"), &ProbeConfig::default())
    }

    #[test]
    fn version_parsing_accepts_real_shapes_and_rejects_junk() {
        assert_eq!(parse_version("Version: 4.3.1"), Some([4, 3, 1]));
        assert_eq!(
            parse_version("Version: 4.3.1 \"CRIURBO\"\n"),
            Some([4, 3, 1])
        );
        assert_eq!(parse_version("criu 4.10.0 (something)"), Some([4, 10, 0]));
        assert_eq!(parse_version("Version: 4.3"), None);
        assert_eq!(parse_version("Version: four.point.one"), None);
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("no numbers at all"), None);
        // A labelled line wins over an earlier stray triple.
        assert_eq!(
            parse_version("build 9.9.9\nVersion: 3.2.1\n"),
            Some([3, 2, 1])
        );
    }

    #[test]
    fn happy_path_ready_with_libnftables_warning_preserved() {
        let report = probe_fake(&happy_runner());
        assert_eq!(report.state, state::READY);
        assert_eq!(report.version, [4, 3, 1]);
        assert!(report.has_version);
        for flag in [
            flags::CHECK_PASSED,
            flags::KERNEL_CHECKPOINT_RESTORE,
            flags::EXTERNAL_MOUNTS,
            flags::INHERIT_FD,
            flags::PTRACE_COLLECTION,
            flags::FREEZE_CGROUP_COLLECTION,
        ] {
            assert_ne!(report.flags & flag, 0, "flag {flag}");
        }
        // The libnftables warning is data, not readiness: the flag
        // stays absent and the warning is carried verbatim-ish.
        assert_eq!(report.flags & flags::LIBNFTABLES, 0);
        assert!(
            report.warnings.iter().any(|w| w.contains("libnftables")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn old_version_is_reported_for_the_host_floor_to_judge() {
        let fake = happy_runner();
        fake.on("--version", outcome("Version: 4.0.1\n", "", 0));
        let report = probe_fake(&fake);
        // The agent does not own the floor: it reports the triple
        // and its provisional classification; the daemon downgrades.
        assert_eq!(report.version, [4, 0, 1]);
        assert_eq!(report.state, state::READY);
    }

    #[test]
    fn missing_and_unexecutable_and_timeout_classify_distinctly() {
        let fake = FakeRunner::default();
        fake.on_err("--version", RunFailure::NotFound);
        assert_eq!(probe_fake(&fake).state, state::NOT_INSTALLED);

        let fake = FakeRunner::default();
        fake.on_err("--version", RunFailure::PermissionDenied);
        assert_eq!(probe_fake(&fake).state, state::PERMISSION_DENIED);

        let fake = FakeRunner::default();
        fake.on(
            "--version",
            CommandOutcome {
                exit_code: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: true,
                output_truncated: false,
            },
        );
        assert_eq!(probe_fake(&fake).state, state::TIMED_OUT);
    }

    #[test]
    fn unparseable_version_and_nonzero_version_are_distinct() {
        let fake = FakeRunner::default();
        fake.on("--version", outcome("hello sailor\n", "", 0));
        assert_eq!(probe_fake(&fake).state, state::INVALID_OUTPUT);

        let fake = FakeRunner::default();
        fake.on("--version", outcome("", "boom\n", 1));
        let report = probe_fake(&fake);
        assert_eq!(report.state, state::EXECUTION_ERROR);
        assert_eq!(report.detail, "boom");
    }

    #[test]
    fn check_failure_permission_and_missing_capabilities() {
        // Kernel check failure.
        let fake = happy_runner();
        fake.on(
            "check",
            outcome("", "Error: checkpoint_restore is not supported\n", 1),
        );
        let report = probe_fake(&fake);
        assert_eq!(report.state, state::KERNEL_CHECK_FAILED);
        assert_eq!(report.flags & flags::CHECK_PASSED, 0);

        // Permission flavour of a check failure.
        let fake = happy_runner();
        fake.on("check", outcome("", "permission denied\n", 1));
        assert_eq!(probe_fake(&fake).state, state::PERMISSION_DENIED);

        // Check passes but --inherit-fd is not advertised: the flag
        // stays absent (the host will call it CapabilityMissing).
        let fake = happy_runner();
        fake.on(
            "restore --help",
            outcome("Usage: criu restore ... (no fd options)\n", "", 0),
        );
        let report = probe_fake(&fake);
        assert_eq!(report.flags & flags::INHERIT_FD, 0);
        assert!(report.warnings.iter().any(|w| w.contains("--inherit-fd")));

        // Malformed (empty) check output with exit 0 is not a pass:
        // "Looks good" is required evidence, not assumed.
        let fake = happy_runner();
        fake.on("check", outcome("", "", 0));
        assert_eq!(probe_fake(&fake).state, state::KERNEL_CHECK_FAILED);
    }

    #[test]
    fn trusted_resolution_refuses_untrusted_and_nonexecutable_paths() {
        let dir = std::env::temp_dir().join(format!("kiri-criu-probe-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let candidate = dir.join("criu");
        std::fs::write(&candidate, b"#!/bin/sh\necho fake\n").unwrap();
        // Executable but in a user-owned temp dir: never trusted.
        std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(trusted_at(&candidate).is_none());
        // Non-executable at a trusted-looking path is also refused.
        let plain = dir.join("criu-plain");
        std::fs::write(&plain, b"data").unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(trusted_at(&plain).is_none());
        // Absent is absent.
        assert!(trusted_at(Path::new("/nonexistent/criu")).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_fake_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn real_runner_is_bounded_timed_and_shell_free() {
        let dir =
            std::env::temp_dir().join(format!("kiri-criu-runner-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let runner = SystemProbeRunner;

        // Basic execution + argv passed literally (no shell): the
        // metacharacter argument must arrive as data, not execute.
        let marker = dir.join("pwned");
        let echoer = write_fake_script(
            &dir,
            "criu echo",
            "#!/bin/sh\nprintf 'args:%s|%s\\n' \"$1\" \"$2\"\nprintf 'PATH=%s\\n' \"$PATH\"\nprintf 'HOME=%s\\n' \"${HOME:-unset}\"\n",
        );
        let out = runner
            .run(
                &echoer,
                &["--version", &format!("$(touch {})", marker.display())],
                Duration::from_secs(5),
                4096,
            )
            .unwrap();
        assert_eq!(out.exit_code, Some(0));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("$(touch"), "argv must pass literally: {text}");
        assert!(!marker.exists(), "no shell may interpret the argument");
        assert!(
            text.contains("PATH=/usr/local/sbin:"),
            "environment is sanitised to the fixed PATH: {text}"
        );
        assert!(
            text.contains("HOME=unset"),
            "parent environment must not leak: {text}"
        );

        // Timeout: killed and reaped promptly, bounded wall time.
        let sleeper = write_fake_script(&dir, "criu-sleep", "#!/bin/sh\nsleep 30\n");
        let started = Instant::now();
        let out = runner
            .run(&sleeper, &["check"], Duration::from_millis(200), 4096)
            .unwrap();
        assert!(out.timed_out);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "timeout path must reap promptly, took {:?}",
            started.elapsed()
        );

        // Output bound: excess is drained/discarded, never stored.
        let loud = write_fake_script(
            &dir,
            "criu-loud",
            "#!/bin/sh\ndd if=/dev/zero bs=1024 count=200 2>/dev/null | tr '\\0' 'x'\n",
        );
        let out = runner
            .run(&loud, &["--version"], Duration::from_secs(5), 4096)
            .unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(
            out.stdout.len() <= 4096,
            "stored stdout bounded: {}",
            out.stdout.len()
        );
        assert!(out.output_truncated);

        // A child that closes its stdio early and keeps working must
        // NOT be killed at pipe EOF (GNU tar --file does this; the
        // M2.15 VM run lost snapshots to exactly that SIGKILL).
        let early_close = write_fake_script(
            &dir,
            "tar-early-close",
            "#!/bin/sh\nexec >/dev/null 2>&1\nsleep 1\nprintf done > \"$1\"\n",
        );
        let done_flag = dir.join("tar-done");
        let out = runner
            .run(
                &early_close,
                &[done_flag.to_str().unwrap()],
                Duration::from_secs(10),
                4096,
            )
            .unwrap();
        assert_eq!(out.exit_code, Some(0), "early-close child must finish");
        assert!(done_flag.exists(), "child must live past its stdio close");

        // Missing executable is the typed NotFound failure.
        let missing = dir.join("no-such-criu");
        assert!(matches!(
            runner.run(&missing, &["--version"], Duration::from_secs(1), 1024),
            Err(RunFailure::NotFound)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_with_notify_invokes_callback_at_spawn_with_live_child() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir =
            std::env::temp_dir().join(format!("kiri-criu-notify-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sleeper = write_fake_script(&dir, "criu-sleep", "#!/bin/sh\nsleep 30\n");
        let runner = SystemProbeRunner;
        let calls = AtomicUsize::new(0);
        let seen_pid = std::sync::Mutex::new(0i32);
        let seen_starttime = std::sync::Mutex::new(0u64);
        let out = runner
            .run_with_notify(
                &sleeper,
                &["dump"],
                Duration::from_secs(10),
                4096,
                &mut |child| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let pid = child.id() as i32;
                    *seen_pid.lock().unwrap() = pid;
                    // The child is live at notify time (identity readable).
                    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
                    let rest = text.rsplit_once(") ").unwrap().1;
                    let fields: Vec<&str> = rest.split(' ').collect();
                    *seen_starttime.lock().unwrap() = fields[19].parse().unwrap();
                    // Simulate the capture closure's fail-closed kill.
                    let _ = child.kill();
                },
            )
            .unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "notify runs once, at spawn"
        );
        assert!(*seen_pid.lock().unwrap() > 0);
        assert!(*seen_starttime.lock().unwrap() > 0);
        assert_eq!(out.exit_code, Some(-9), "killed child reports signal exit");
        assert!(!out.timed_out);

        // Spawn failure: callback never runs.
        let calls2 = AtomicUsize::new(0);
        let missing = dir.join("no-such-criu");
        assert!(matches!(
            runner.run_with_notify(
                &missing,
                &["dump"],
                Duration::from_secs(1),
                1024,
                &mut |_| {
                    calls2.fetch_add(1, Ordering::SeqCst);
                },
            ),
            Err(RunFailure::NotFound)
        ));
        assert_eq!(calls2.load(Ordering::SeqCst), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
