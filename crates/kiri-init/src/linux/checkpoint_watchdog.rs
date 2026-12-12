//! Independent checkpoint-resume watchdog (M2.15.1 Deliverable B).
//!
//! The failure this eliminates: the agent is SIGKILLed during the
//! CRIU `--leave-stopped` window, leaving the original workload
//! stopped forever (M2.15's documented fatal residual). The watchdog
//! is a dedicated, narrowly-scoped helper — the same `kiri-init`
//! binary re-exec'd with the `checkpoint-resume-watchdog` argv — that:
//!
//! * is spawned by the agent and confirms readiness (`READY`) *before*
//!   CRIU may stop anything; no ready watchdog ⇒ no dump;
//! * pins the container root identity (pid + starttime + agent ppid)
//!   and validates it at arm time;
//! * **spawns and owns CRIU itself** (M2.15.2): the agent sends a
//!   bounded `LAUNCH` request, the watchdog derives the exact argv
//!   from the `HELLO`-pinned identity, resolves the trusted
//!   executable itself, spawns the child, pidfd-pins and
//!   starttime-validates it before reporting `CRIU_STARTED`, and
//!   supervises it to a positively-confirmed exit. There is no
//!   spawn→notify window: the tracking process is the spawner, so
//!   agent death at any point leaves CRIU already supervised;
//! * monitors a private socketpair channel: agent death closes it
//!   (EOF), a lost/failed `DISARM` ack fails the capture, and an
//!   overall deadline bounds the armed lifetime;
//! * on agent loss: runs the explicit CRIU termination barrier
//!   ([`Termination`]): every tracked CRIU process and helper is
//!   pidfd-pinned, frozen, SIGKILLed and positively confirmed gone
//!   — plus a fresh complete discovery proving no related process
//!   remains — *before* the shared
//!   [`super::procfs::resume_tree`] protocol touches the tree. An
//!   unconfirmed termination never resumes anything: the watchdog
//!   stays alive, fail-closed, retrying (see the M2.15.2 report).
//!
//! Independence: the watchdog is `setsid()` (own session/process
//! group) before exec, inherits no agent descriptors except the
//! socketpair (all others are closed at exec / by the entry fd
//! sweep), and is reparented to init/the nearest subreaper when the
//! agent dies. It stays in the agent's cgroup: under the production
//! systemd unit (`KillMode=mixed`) that cgroup is only swept at
//! *unit* stop — when the daemon and containers are going down
//! anyway — while an agent-only SIGKILL leaves the unit (and thus
//! the watchdog) alive. Proven in the disposable VM under a real
//! `KillMode=mixed` unit (`lab/m2151-checkpoint-safety/`); see
//! `docs/native-cri/checkpoint-capture-safety-report.md`.
//!
//! Topology limit (fail closed): in the VM-guest mode the agent
//! *is* PID 1. The kernel panics when PID 1 exits, the running
//! image has no re-exec path (`/init` is unlinked after pivot), and
//! no descendant can outlive it — an independent guardian cannot be
//! established there, so capture is refused in that topology
//! instead of pretending otherwise. Host-process mode (daemon
//! spawns the agent as a child) is where independence holds.

use std::io::{self, Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::procfs::{
    ProcError, ProcSource, RealProcSource, ResumeOptions, TaskInfo, ensure_pidfd_support,
    resume_tree,
};

/// argv[1] sentinel selecting watchdog mode in `linux::main`.
pub const WATCHDOG_ARGV: &str = "checkpoint-resume-watchdog";
/// Hard cap on the armed lifetime (capture max 540 s + grace).
const MAX_ARM_SECS: u64 = 900;
/// Recovery attempt bound after agent loss.
const RECOVERY_BUDGET: Duration = Duration::from_secs(30);
/// Agent-side READY handshake bound.
const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounds on a `LAUNCH` request the watchdog will accept.
const MAX_LAUNCH_TIMEOUT_SECS: u64 = 900;
const MAX_LAUNCH_OUTPUT: usize = 256 * 1024;
/// Pause between termination-barrier attempts in recovery.
const BARRIER_POLL: Duration = Duration::from_millis(50);

/// The one CRIU argv this watchdog will ever run for a capture,
/// derived from the `HELLO`-pinned root/images-dir plus fixed
/// literals. Both the agent client (validation) and the watchdog
/// (construction) use this single definition so they cannot drift.
pub fn expected_criu_args(root_pid: i32, images_dir: &std::path::Path) -> Vec<String> {
    let stage = images_dir.parent().unwrap_or(images_dir);
    vec![
        "dump".into(),
        "--tree".into(),
        root_pid.to_string(),
        "--images-dir".into(),
        images_dir.to_string_lossy().into_owned(),
        "--leave-stopped".into(),
        "--file-locks".into(),
        "--external".into(),
        "mnt[/etc/hostname]:hostname".into(),
        "--external".into(),
        "mnt[/etc/hosts]:hosts".into(),
        "--external".into(),
        "mnt[/etc/resolv.conf]:resolvconf".into(),
        "--work-dir".into(),
        stage.to_string_lossy().into_owned(),
        "-o".into(),
        stage.join("dump.log").to_string_lossy().into_owned(),
        "-v2".into(),
    ]
}

/// What the agent asks a watchdog to guard.
#[derive(Debug, Clone)]
pub struct WatchdogRequest {
    pub checkpoint_id: String,
    pub root_pid: i32,
    pub root_starttime: u64,
    pub images_dir: PathBuf,
    /// Armed lifetime; agent passes capture timeout + grace.
    pub arm_for: Duration,
}

/// One supervised CRIU launch request (agent side). `program` and
/// `args` are the *expected* trusted invocation built by the agent;
/// the production client validates them against the argv it derives
/// from the `HELLO`-pinned identity before sending anything, and
/// the watchdog derives its argv itself — an agent-supplied argv is
/// never executed as-is. Fakes in tests consume `program`/`args`
/// directly.
#[derive(Debug, Clone)]
pub struct CriuLaunchRequest {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub timeout: Duration,
    pub max_output: usize,
}

/// The positively-confirmed outcome of one supervised CRIU run.
#[derive(Debug, Clone)]
#[allow(dead_code)] // pid/starttime are provenance for callers/tests
pub struct CriuLaunchOutcome {
    pub pid: i32,
    pub starttime: u64,
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub output_truncated: bool,
}

/// An armed watchdog handle (agent side). One per capture.
pub trait ResumeWatchdog: Send {
    /// Asks the watchdog to spawn, pin, supervise and reap CRIU,
    /// returning only after CRIU's exit (and every helper's) is
    /// positively confirmed and its bounded output delivered. An
    /// error means supervision failed (watchdog refusal, channel
    /// loss): the agent must fail the capture closed and resume
    /// the tree itself.
    fn launch_criu(&self, req: &CriuLaunchRequest) -> Result<CriuLaunchOutcome, String>;
    /// Records the agent's verified-resumption completion. The
    /// watchdog acks only in a terminal CRIU state; `DISARM` is
    /// refused until this has been recorded.
    fn resumed_verified(&self) -> Result<(), String>;
    /// Disarms after verified resumption. Only an explicit ack
    /// counts; a lost ack is an error (see [`WatchdogClient`]).
    fn disarm(&self) -> Result<(), String>;
    /// Leaves the watchdog armed to its deadline (used when the
    /// agent could not verify resumption itself: the watchdog's
    /// deadline recovery remains the safety net). The agent keeps
    /// no handle; a reaper thread holds the channel until the
    /// watchdog exits so EOF does not fire early.
    fn abandon(&self);
}

/// Creates watchdogs. Production: [`RealWatchdogSpawner`]; tests
/// inject fakes (spawn failure, lost acks).
pub trait WatchdogSpawner: Send + Sync {
    fn spawn_watchdog(&self, req: &WatchdogRequest) -> Result<Box<dyn ResumeWatchdog>, String>;
}

/// Production spawner: re-execs this binary as the watchdog.
pub struct RealWatchdogSpawner;

fn random_token() -> Result<String, String> {
    use std::io::Read as _;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| format!("watchdog token entropy: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Minimal line channel over a `UnixStream` with poll timeouts.
/// Lines are short ASCII protocol tokens; a partial line at EOF is
/// treated as a lost peer, never as a command.
struct LineChan {
    stream: UnixStream,
    pending: Vec<u8>,
    eof: bool,
}

#[derive(Debug)]
enum LineRead {
    Line(String),
    Eof,
    Timeout,
    Io(String),
}

impl LineChan {
    fn new(stream: UnixStream) -> Self {
        LineChan {
            stream,
            pending: Vec::new(),
            eof: false,
        }
    }

    fn write_line(&mut self, line: &str) -> io::Result<()> {
        debug_assert!(!line.contains('\n'));
        self.stream.write_all(line.as_bytes())?;
        self.stream.write_all(b"\n")?;
        self.stream.flush()
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes)?;
        self.stream.flush()
    }

    /// Reads exactly `n` raw bytes (the CRIU_DONE output frames),
    /// consuming any bytes already buffered past the header line
    /// first. `Err(LineRead)` mirrors `read_line` outcomes.
    fn read_exact_vec(&mut self, n: usize, timeout: Duration) -> Result<Vec<u8>, LineRead> {
        use std::os::fd::AsRawFd as _;
        let deadline = Instant::now() + timeout;
        let mut out: Vec<u8> = Vec::with_capacity(n);
        if n == 0 {
            return Ok(out);
        }
        let from_pending = n.min(self.pending.len());
        out.extend_from_slice(&self.pending[..from_pending]);
        self.pending.drain(..from_pending);
        while out.len() < n {
            if self.eof {
                return Err(LineRead::Eof);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(LineRead::Timeout);
            }
            let millis = remaining.as_millis().min(i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd: self.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid pollfd for our stream.
            let ready = unsafe { libc::poll(&mut pfd, 1, millis) };
            if ready == 0 {
                return Err(LineRead::Timeout);
            }
            if ready < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(LineRead::Io(format!("poll: {e}")));
            }
            let mut buf = vec![0u8; (n - out.len()).min(16384)];
            match self.stream.read(&mut buf) {
                Ok(0) => {
                    self.eof = true;
                    return Err(LineRead::Eof);
                }
                Ok(m) => out.extend_from_slice(&buf[..m]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(LineRead::Io(format!("read: {e}"))),
            }
        }
        Ok(out)
    }

    fn read_line(&mut self, timeout: Duration) -> LineRead {
        use std::os::fd::AsRawFd as _;
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(at) = self.pending.iter().position(|b| *b == b'\n') {
                let raw: Vec<u8> = self.pending.drain(..=at).collect();
                let text = &raw[..raw.len() - 1];
                return match std::str::from_utf8(text) {
                    Ok(s) => LineRead::Line(s.to_string()),
                    Err(_) => LineRead::Io("non-UTF-8 protocol line".into()),
                };
            }
            if self.eof {
                return LineRead::Eof;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let millis = remaining.as_millis().min(i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd: self.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid pollfd for our stream.
            let ready = unsafe { libc::poll(&mut pfd, 1, millis) };
            if ready == 0 {
                return LineRead::Timeout;
            }
            if ready < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return LineRead::Io(format!("poll: {e}"));
            }
            if pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
                continue;
            }
            let mut buf = [0u8; 4096];
            match self.stream.read(&mut buf) {
                Ok(0) => {
                    self.eof = true;
                    return LineRead::Eof;
                }
                Ok(n) => self.pending.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return LineRead::Timeout;
                    }
                    continue;
                }
                Err(e) => return LineRead::Io(format!("read: {e}")),
            }
        }
    }

    fn close(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// Agent-side watchdog client. `disarm` success requires the
/// watchdog's explicit ack *and* its exit (reaped); any failure
/// kills and reaps the child (the agent is alive and the tree was
/// already verified running, so killing the helper is safe then).
pub struct WatchdogClient {
    token: String,
    chan: Mutex<Option<LineChan>>,
    child: Mutex<Option<Child>>,
    /// The only argv this client will ask the watchdog to run.
    expected_args: Vec<String>,
}

fn wait_reap(child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return false,
        }
    }
}

impl WatchdogClient {
    pub fn spawn(req: &WatchdogRequest) -> Result<Self, String> {
        // Topology gate (see module docs): only host-process mode
        // can establish an independent guardian.
        if !super::transport::is_host_process() || std::process::id() == 1 {
            return Err(
                "resume watchdog unavailable in the VM-guest PID 1 topology: the agent is \
                 PID 1, so no descendant can outlive it; checkpoint capture is refused \
                 in this topology"
                    .to_string(),
            );
        }
        if req.root_pid <= 1 || req.root_starttime == 0 {
            return Err("invalid root identity for watchdog".to_string());
        }
        if req.images_dir.to_str().is_none() {
            return Err("images dir is not UTF-8".to_string());
        }
        let arm_secs = req.arm_for.as_secs().clamp(1, MAX_ARM_SECS);
        let exe =
            std::env::current_exe().map_err(|e| format!("watchdog executable resolution: {e}"))?;
        {
            use std::os::unix::fs::PermissionsExt as _;
            let md = std::fs::metadata(&exe)
                .map_err(|e| format!("watchdog executable {}: {e}", exe.display()))?;
            if !md.is_file() || md.permissions().mode() & 0o111 == 0 {
                return Err(format!(
                    "watchdog executable {} is not a regular executable file",
                    exe.display()
                ));
            }
        }
        let token = random_token()?;
        // Private authenticated channel: an inherited socketpair.
        // No filesystem socket exists for anyone else to connect to;
        // possession of the inherited end plus the random token is
        // the authentication.
        let mut fds = [0; 2];
        // SAFETY: plain socketpair into a valid fd array.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(format!(
                "watchdog channel socketpair: {}",
                io::Error::last_os_error()
            ));
        }
        use std::os::fd::FromRawFd as _;
        // SAFETY: fresh descriptors from socketpair.
        let agent_end = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
        let watch_end = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
        let mut cmd = Command::new(&exe);
        cmd.arg(WATCHDOG_ARGV)
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        // stderr inherited: watchdog diagnostics go to the agent's
        // console/journal (sanitized lines only, never payloads).
        {
            use std::os::unix::process::CommandExt as _;
            // SAFETY (pre_exec): only async-signal-safe calls —
            // setsid, dup2, fcntl, close — on scalars and our own fd.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setsid() < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    use std::os::fd::AsRawFd as _;
                    let raw = watch_end.as_raw_fd();
                    if raw != 3 {
                        if libc::dup2(raw, 3) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        libc::close(raw);
                    }
                    // Clear CLOEXEC so fd 3 survives exec.
                    let flags = libc::fcntl(3, libc::F_GETFD, 0);
                    if flags >= 0 {
                        libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                    Ok(())
                });
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("watchdog spawn {}: {e}", exe.display()))?;
        drop(cmd); // closes the parent copy of the watch end
        // The parent's copy of the watch end closed with `cmd`.
        let mut chan = LineChan::new(UnixStream::from(agent_end));
        let _ = chan.stream.set_write_timeout(Some(Duration::from_secs(5)));
        let hello = format!(
            "HELLO {token} {} {} {} {} {} {}",
            req.checkpoint_id,
            req.root_pid,
            req.root_starttime,
            std::process::id(),
            arm_secs,
            req.images_dir.to_string_lossy()
        );
        let ready = (|| -> Result<String, String> {
            chan.write_line(&hello)
                .map_err(|e| format!("watchdog HELLO write: {e}"))?;
            match chan.read_line(READY_TIMEOUT) {
                LineRead::Line(line) => Ok(line),
                LineRead::Eof => Err("watchdog closed the channel during handshake".into()),
                LineRead::Timeout => Err("watchdog handshake timed out".into()),
                LineRead::Io(e) => Err(format!("watchdog handshake read: {e}")),
            }
        })();
        match ready {
            Ok(line) if line == format!("READY {token}") => Ok(WatchdogClient {
                token,
                chan: Mutex::new(Some(chan)),
                child: Mutex::new(Some(child)),
                expected_args: expected_criu_args(req.root_pid, &req.images_dir),
            }),
            Ok(line) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(format!("watchdog handshake refused: {}", sanitize(&line)))
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(e)
            }
        }
    }

    fn chan(&self) -> std::sync::MutexGuard<'_, Option<LineChan>> {
        self.chan.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn sanitize(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cleaned[..cleaned.floor_char_boundary(300)].to_string()
}

impl ResumeWatchdog for WatchdogClient {
    fn launch_criu(&self, req: &CriuLaunchRequest) -> Result<CriuLaunchOutcome, String> {
        // Agent-side validation: never ask the watchdog to run
        // anything but the single expected invocation against the
        // trusted executable. (The watchdog re-derives both itself;
        // this is defence in depth, and a mismatch fails closed
        // before CRIU can exist.)
        if req.args != self.expected_args {
            return Err("launch request does not match the pinned CRIU argv".into());
        }
        match super::criu::resolve_trusted() {
            Some(trusted) if req.program == trusted => {}
            Some(_) => {
                return Err("launch program is not the trusted CRIU executable".into());
            }
            None => {
                return Err("no trusted CRIU executable for supervised launch".into());
            }
        }
        let timeout_secs = req.timeout.as_secs().max(1);
        if timeout_secs > MAX_LAUNCH_TIMEOUT_SECS || req.max_output > MAX_LAUNCH_OUTPUT {
            return Err("launch request exceeds watchdog bounds".into());
        }
        let mut guard = self.chan();
        let chan = guard
            .as_mut()
            .ok_or_else(|| "watchdog channel already closed".to_string())?;
        chan.write_line(&format!(
            "LAUNCH {} {timeout_secs} {}",
            self.token, req.max_output
        ))
        .map_err(|e| format!("watchdog LAUNCH write: {e}"))?;
        // Overall bound: CRIU timeout (enforced watchdog-side) plus
        // grace for spawn-to-exit confirmation and output transfer.
        let overall = req.timeout + Duration::from_secs(30);
        let deadline = Instant::now() + overall;
        let mut started: Option<(i32, u64)> = None;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("supervised CRIU launch timed out waiting for the watchdog".into());
            }
            let line = match chan.read_line(remaining) {
                LineRead::Line(l) => Ok(l),
                LineRead::Eof => Err("watchdog died during supervised CRIU run".into()),
                LineRead::Timeout => Err("watchdog CRIU outcome timed out".into()),
                LineRead::Io(e) => Err(format!("watchdog CRIU outcome read: {e}")),
            }?;
            let fields: Vec<&str> = line.split_whitespace().collect();
            match fields.first().copied() {
                Some("CRIU_STARTED") if fields.len() == 4 && fields[1] == self.token => {
                    let pid: i32 = fields[2].parse().map_err(|_| "bad CRIU_STARTED pid")?;
                    let start: u64 = fields[3].parse().map_err(|_| "bad CRIU_STARTED start")?;
                    if pid <= 1 || start == 0 {
                        return Err("watchdog reported an invalid CRIU identity".into());
                    }
                    started = Some((pid, start));
                }
                Some("CRIU_DONE") if fields.len() == 7 && fields[1] == self.token => {
                    let parse = |i: usize| -> Result<i64, String> {
                        fields[i]
                            .parse()
                            .map_err(|_| "bad CRIU_DONE field".to_string())
                    };
                    let exit_code: Option<i32> = if fields[2] == "none" {
                        None
                    } else {
                        Some(parse(2)? as i32)
                    };
                    let timed_out = parse(3)? != 0;
                    let truncated = parse(4)? != 0;
                    let out_len = parse(5)
                        .and_then(|v| usize::try_from(v).map_err(|_| "bad out_len".to_string()))?;
                    let err_len = parse(6)
                        .and_then(|v| usize::try_from(v).map_err(|_| "bad err_len".to_string()))?;
                    let frame_deadline = deadline.saturating_duration_since(Instant::now());
                    let stdout = chan
                        .read_exact_vec(out_len, frame_deadline)
                        .map_err(|r| format!("CRIU stdout frame: {r:?}"))?;
                    let frame_deadline = deadline.saturating_duration_since(Instant::now());
                    let stderr = chan
                        .read_exact_vec(err_len, frame_deadline)
                        .map_err(|r| format!("CRIU stderr frame: {r:?}"))?;
                    let (pid, start) = started.unwrap_or((0, 0));
                    return Ok(CriuLaunchOutcome {
                        pid,
                        starttime: start,
                        exit_code,
                        stdout,
                        stderr,
                        timed_out,
                        output_truncated: truncated,
                    });
                }
                Some("ERR") => {
                    return Err(format!(
                        "watchdog refused supervised CRIU launch: {}",
                        sanitize(&line)
                    ));
                }
                _ => {
                    return Err(format!(
                        "unexpected watchdog message during CRIU run: {}",
                        sanitize(&line)
                    ));
                }
            }
        }
    }

    fn resumed_verified(&self) -> Result<(), String> {
        let mut guard = self.chan();
        let chan = guard
            .as_mut()
            .ok_or_else(|| "watchdog channel already closed".to_string())?;
        chan.write_line(&format!("RESUMED {}", self.token))
            .map_err(|e| format!("watchdog RESUMED write: {e}"))?;
        match chan.read_line(Duration::from_secs(5)) {
            LineRead::Line(line) if line == format!("RESUMED_OK {}", self.token) => Ok(()),
            LineRead::Line(line) => Err(format!("watchdog RESUMED refused: {}", sanitize(&line))),
            LineRead::Eof => Err("watchdog died during RESUMED".into()),
            LineRead::Timeout => Err("watchdog RESUMED timed out".into()),
            LineRead::Io(e) => Err(format!("watchdog RESUMED read: {e}")),
        }
    }

    fn disarm(&self) -> Result<(), String> {
        let taken = self.chan().take();
        let Some(mut chan) = taken else {
            return Err("watchdog channel already closed".into());
        };
        let result = (|| -> Result<(), String> {
            chan.write_line(&format!("DISARM {}", self.token))
                .map_err(|e| format!("watchdog DISARM write: {e}"))?;
            match chan.read_line(Duration::from_secs(5)) {
                LineRead::Line(line) if line == format!("DISARMED {}", self.token) => Ok(()),
                LineRead::Line(line) => {
                    Err(format!("watchdog DISARM refused: {}", sanitize(&line)))
                }
                LineRead::Eof => Err("watchdog died during DISARM (ack lost)".into()),
                LineRead::Timeout => Err("watchdog DISARM timed out (ack lost)".into()),
                LineRead::Io(e) => Err(format!("watchdog DISARM read: {e}")),
            }
        })();
        chan.close();
        drop(chan);
        // Reap (or kill+reap) the child either way: after a verified
        // resume the agent no longer needs the guardian.
        if let Some(mut child) = self.child.lock().unwrap_or_else(|e| e.into_inner()).take() {
            wait_reap(&mut child, Duration::from_secs(3));
        }
        result
    }

    fn abandon(&self) {
        let chan = self.chan().take();
        let child = self.child.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut child) = child {
            // Hold the channel open from a reaper thread: closing it
            // now would (correctly) look like agent death and trigger
            // immediate recovery, but the deadline safety net is the
            // intended path here — the agent keeps serving others.
            std::thread::Builder::new()
                .name("kiri-ckpt-watchdog-reaper".into())
                .spawn(move || {
                    let _ = child.wait();
                    drop(chan);
                })
                .ok();
        }
    }
}

impl Drop for WatchdogClient {
    fn drop(&mut self) {
        // Backstop only: capture() always disarms or abandons
        // explicitly. A forgotten client must not strand a guardian.
        if let Ok(mut slot) = self.child.try_lock()
            && let Some(mut child) = slot.take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl WatchdogSpawner for RealWatchdogSpawner {
    fn spawn_watchdog(&self, req: &WatchdogRequest) -> Result<Box<dyn ResumeWatchdog>, String> {
        Ok(Box::new(WatchdogClient::spawn(req)?))
    }
}

// ---- watchdog side -------------------------------------------------------------

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Lifecycle state of the one supervised CRIU operation (M2.15.2).
/// Transitions are validated by [`CriuState::can_transition`];
/// `Exited` is terminal, `Failed` is terminal unless a process was
/// actually spawned (barrier retries may still reconcile it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CriuState {
    NotStarted,
    Starting,
    Running,
    Stopping,
    Exited,
    Unknown,
    Failed,
}

impl CriuState {
    fn can_transition(self, to: CriuState) -> bool {
        use CriuState::*;
        matches!(
            (self, to),
            (NotStarted, Starting)
                | (NotStarted, Stopping)
                | (NotStarted, Exited)
                | (NotStarted, Failed)
                | (Starting, Running)
                | (Starting, Stopping)
                | (Starting, Exited)
                | (Starting, Unknown)
                | (Starting, Failed)
                | (Running, Stopping)
                | (Running, Exited)
                | (Running, Unknown)
                | (Running, Failed)
                | (Stopping, Stopping)
                | (Stopping, Exited)
                | (Stopping, Unknown)
                | (Stopping, Failed)
                | (Unknown, Running)
                | (Unknown, Stopping)
                | (Unknown, Exited)
                | (Unknown, Failed)
                | (Failed, Stopping)
                | (Failed, Exited)
        )
    }
}

/// One termination-attempt verdict. Only `Stopped` and
/// `AlreadyExited` permit resumption; every other variant is an
/// explicit refusal the caller must not interpret as success.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Termination {
    /// Every relevant process positively confirmed terminated.
    Stopped,
    /// Every relevant process positively established already gone
    /// (never spawned, or spawned and already exited).
    AlreadyExited,
    /// Termination requested but exit not yet confirmed.
    Pending(String),
    /// Identity or enumeration insufficient to establish the state.
    Unknown(String),
    /// An unrecoverable-class error (e.g. `EPERM`/`ENOSYS` on
    /// signal): still not success, barrier must not proceed.
    Failed(String),
}

impl Termination {
    fn permits_resume(&self) -> bool {
        matches!(self, Termination::Stopped | Termination::AlreadyExited)
    }

    fn severity(&self) -> u8 {
        match self {
            Termination::Failed(_) => 3,
            Termination::Unknown(_) => 2,
            Termination::Pending(_) => 1,
            _ => 0,
        }
    }

    fn merge(worst: &mut Option<Termination>, candidate: Termination) {
        let replace = match worst {
            None => true,
            Some(current) => candidate.severity() > current.severity(),
        };
        if replace {
            *worst = Some(candidate);
        }
    }
}

/// One tracked task incarnation: pid + starttime identity plus the
/// pidfd retained for the whole termination decision (never dropped
/// before the decision completes).
struct Tracked<S: ProcSource> {
    pid: i32,
    starttime: u64,
    handle: Option<S::PidFd>,
    /// Positively proven gone (pidfd exited, incarnation changed,
    /// or — for the watchdog's own child — reaped).
    gone: bool,
    kill_sent: bool,
}

/// Supervision bookkeeping for the single CRIU operation.
struct Supervision<S: ProcSource> {
    state: CriuState,
    main: Option<Tracked<S>>,
    helpers: Vec<Tracked<S>>,
    ever_spawned: bool,
    /// True only in the real watchdog process (child-subreaper):
    /// orphans reparent to us and are discoverable as direct
    /// children. False in-process (test threads share a process
    /// whose other children are not ours to adopt).
    subreaper: bool,
}

impl<S: ProcSource> Supervision<S> {
    fn new(subreaper: bool) -> Self {
        Supervision {
            state: CriuState::NotStarted,
            main: None,
            helpers: Vec::new(),
            ever_spawned: false,
            subreaper,
        }
    }

    fn transition(&mut self, to: CriuState) -> Result<(), String> {
        if self.state.can_transition(to) {
            self.state = to;
            Ok(())
        } else {
            Err(format!(
                "illegal CRIU state transition {:?} -> {:?}",
                self.state, to
            ))
        }
    }

    #[allow(dead_code)]
    fn tracked_count(&self) -> usize {
        self.helpers.len() + usize::from(self.main.is_some())
    }
}

fn classify_open_error(pid: i32, e: &ProcError) -> Termination {
    match e {
        // Gone or never-bound: reconcile on the next discovery.
        ProcError::Vanished => Termination::Pending(format!(
            "pidfd open for {pid} reported vanished; reconciling"
        )),
        ProcError::Permission(why) => {
            Termination::Unknown(format!("pidfd open for {pid} denied ({why})"))
        }
        ProcError::Unsupported(why) => {
            Termination::Failed(format!("pidfd open for {pid} unsupported ({why})"))
        }
        other => Termination::Unknown(format!("pidfd open for {pid} failed ({other})")),
    }
}

fn classify_signal_error(pid: i32, op: &str, e: &ProcError) -> Termination {
    match e {
        ProcError::Vanished => {
            Termination::Pending(format!("{op} for {pid} reported vanished; confirming exit"))
        }
        ProcError::Permission(why) => Termination::Failed(format!("{op} for {pid} failed ({why})")),
        ProcError::Unsupported(why) => {
            Termination::Failed(format!("{op} for {pid} unsupported ({why})"))
        }
        other => Termination::Unknown(format!("{op} for {pid} failed ({other})")),
    }
}

/// True when the tracked incarnation is positively gone via its
/// pidfd. Marks `gone` on observation.
fn refresh_gone<S: ProcSource>(src: &S, t: &mut Tracked<S>) -> bool {
    if t.gone {
        return true;
    }
    if let Some(handle) = &t.handle
        && src.pidfd_exited(handle)
    {
        t.gone = true;
        return true;
    }
    false
}

/// Acquires (once) the pidfd for a tracked process and validates
/// the incarnation against the recorded starttime while holding
/// the handle. A starttime mismatch means the handle binds a
/// *different* incarnation (pid reused before the open): the
/// original is gone, the new process is never signalled through
/// this tracked entry.
fn acquire_handle<S: ProcSource>(src: &S, t: &mut Tracked<S>) -> Result<(), Termination> {
    if refresh_gone(src, t) || t.handle.is_some() {
        return Ok(());
    }
    match src.open_pidfd(t.pid) {
        Ok(handle) => {
            // Validate while holding the handle.
            match src.process_stat(t.pid) {
                Ok(now) if t.starttime == 0 || now.starttime == t.starttime => {
                    if t.starttime == 0 {
                        t.starttime = now.starttime;
                    }
                    let exited = src.pidfd_exited(&handle);
                    t.handle = Some(handle);
                    if exited {
                        t.gone = true;
                    }
                    Ok(())
                }
                Ok(_) => {
                    // Wrong incarnation behind this handle: drop
                    // it (never signal through it) and record the
                    // original as gone — pid reuse requires the
                    // original's exit.
                    t.gone = true;
                    Ok(())
                }
                Err(ProcError::Vanished) => {
                    t.handle = Some(handle);
                    if refresh_gone(src, t) {
                        Ok(())
                    } else {
                        Err(Termination::Pending(format!(
                            "process {} vanished before identity validation; confirming via pidfd",
                            t.pid
                        )))
                    }
                }
                Err(e) => {
                    // Handle held but identity unprovable: never
                    // signal through it this attempt.
                    t.handle = Some(handle);
                    Err(classify_open_error(t.pid, &e))
                }
            }
        }
        Err(ProcError::Vanished) => {
            // No task exists at this pid right now. If the stat
            // agrees (vanished, or a different incarnation now
            // owns the pid), the recorded incarnation is
            // positively gone: a live task cannot disappear from
            // both lookups and later reappear, and pid reuse
            // requires the original's exit. Any other stat outcome
            // is reconciled next attempt, never signalled blind.
            match src.process_stat(t.pid) {
                Err(ProcError::Vanished) => {
                    t.gone = true;
                    Ok(())
                }
                Ok(now) if now.starttime != t.starttime && t.starttime != 0 => {
                    t.gone = true;
                    Ok(())
                }
                _ => Err(Termination::Pending(format!(
                    "pidfd open for {} vanished but identity not yet reconciled",
                    t.pid
                ))),
            }
        }
        Err(e) => Err(classify_open_error(t.pid, &e)),
    }
}

/// Identity revalidation immediately before signalling: the stat
/// must still name the tracked incarnation. Returns false (with a
/// classified refusal) when signalling would be unsafe/incomplete.
fn validated_alive<S: ProcSource>(src: &S, t: &mut Tracked<S>) -> Result<bool, Termination> {
    if refresh_gone(src, t) {
        return Ok(false);
    }
    if t.handle.is_none() {
        acquire_handle(src, t)?;
        if t.gone {
            return Ok(false);
        }
    }
    match src.process_stat(t.pid) {
        Ok(now) if t.starttime == 0 || now.starttime == t.starttime => {
            if t.starttime == 0 {
                t.starttime = now.starttime;
            }
            Ok(!refresh_gone(src, t))
        }
        Ok(_) => {
            // Incarnation changed under our pidfd: the tracked
            // process is gone; never signal the new one. With a
            // handle it began (at open) as the tracked incarnation
            // only if the pidfd was acquired before reuse — the
            // pidfd-exited proof decides; without exit proof stay
            // Pending this attempt.
            if refresh_gone(src, t) {
                Ok(false)
            } else if t.handle.is_none() {
                t.gone = true;
                Ok(false)
            } else {
                Err(Termination::Pending(format!(
                    "process {} incarnation changed; awaiting pidfd exit proof",
                    t.pid
                )))
            }
        }
        Err(ProcError::Vanished) => {
            if refresh_gone(src, t) {
                Ok(false)
            } else {
                Err(Termination::Pending(format!(
                    "process {} vanished during validation; confirming via pidfd",
                    t.pid
                )))
            }
        }
        Err(e) => Err(classify_open_error(t.pid, &e)),
    }
}

/// SIGSTOP (freeze) one tracked process through its validated
/// pidfd. Used on the main process first so it cannot spawn unseen
/// helpers while the related set is enumerated.
fn freeze_tracked<S: ProcSource>(src: &S, t: &mut Tracked<S>) -> Result<(), Termination> {
    if !validated_alive(src, t)? {
        return Ok(());
    }
    let handle = t
        .handle
        .as_ref()
        .expect("validated_alive ensures a handle or Err");
    match src.send_signal(handle, libc::SIGSTOP) {
        Ok(()) => Ok(()),
        Err(ProcError::Vanished) => {
            if refresh_gone(src, t) {
                Ok(())
            } else {
                Err(Termination::Pending(format!(
                    "freeze of {} reported vanished; confirming exit",
                    t.pid
                )))
            }
        }
        Err(e) => Err(classify_signal_error(t.pid, "SIGSTOP", &e)),
    }
}

/// SIGKILL one tracked process through its validated pidfd,
/// checking the result. A failure is returned, never swallowed.
fn kill_tracked<S: ProcSource>(src: &S, t: &mut Tracked<S>) -> Result<(), Termination> {
    if !validated_alive(src, t)? {
        return Ok(());
    }
    let handle = t
        .handle
        .as_ref()
        .expect("validated_alive ensures a handle or Err");
    match src.send_signal(handle, libc::SIGKILL) {
        Ok(()) => {
            t.kill_sent = true;
            Ok(())
        }
        Err(ProcError::Vanished) => {
            t.kill_sent = true;
            if refresh_gone(src, t) {
                Ok(())
            } else {
                Err(Termination::Pending(format!(
                    "SIGKILL of {} reported vanished; confirming exit",
                    t.pid
                )))
            }
        }
        Err(e) => Err(classify_signal_error(t.pid, "SIGKILL", &e)),
    }
}

/// Complete enumeration of every process related to the tracked
/// CRIU operation: the tracked seeds, all their descendants, and
/// (subreaper mode only) direct children of the watchdog plus
/// their descendants. **Fail-closed**: any listing error, duplicate
/// pid, or non-`Vanished` stat failure is `Err` (incomplete) — a
/// missing/incomplete enumeration can never be read as "no related
/// process". A pid that vanished between listing and stat is
/// skipped only because it demonstrably no longer exists.
fn discover_related<S: ProcSource>(
    src: &S,
    seeds: &[(i32, u64)],
    self_pid: i32,
    subreaper: bool,
) -> Result<Vec<(i32, u64)>, String> {
    let pids = src
        .list_pids()
        .map_err(|e| format!("incomplete enumeration: {e}"))?;
    let mut by_pid: std::collections::BTreeMap<i32, TaskInfo> = Default::default();
    let mut seen: std::collections::HashSet<i32> = Default::default();
    for pid in pids {
        if pid <= 0 {
            continue;
        }
        if !seen.insert(pid) {
            return Err(format!("incomplete enumeration: duplicate pid {pid}"));
        }
        match src.process_stat(pid) {
            Ok(info) => {
                if info.pid != pid {
                    return Err(format!(
                        "incomplete inspection: stat for {pid} names {}",
                        info.pid
                    ));
                }
                by_pid.insert(pid, info);
            }
            Err(ProcError::Vanished) => continue,
            Err(e) => {
                return Err(format!("incomplete inspection of pid {pid}: {e}"));
            }
        }
    }
    let mut children: std::collections::HashMap<i32, Vec<i32>> = Default::default();
    for info in by_pid.values() {
        children.entry(info.ppid).or_default().push(info.pid);
    }
    // Incarnation-aware seeding: a seed expands only if the
    // process currently at that pid *is* the tracked incarnation
    // (starttime match; 0 = unknown yet). A reused pid therefore
    // never inherits a dead process's related set. Descendants
    // are admitted by ppid ancestry from an admitted process.
    let mut related: std::collections::HashSet<i32> = Default::default();
    let mut stack: Vec<i32> = Vec::new();
    for &(pid, start) in seeds {
        if pid == self_pid {
            continue;
        }
        if let Some(info) = by_pid.get(&pid)
            && (start == 0 || info.starttime == start)
        {
            stack.push(pid);
        }
    }
    if subreaper && self_pid > 1 {
        stack.push(self_pid);
    }
    while let Some(pid) = stack.pop() {
        if pid == self_pid {
            if let Some(kids) = children.get(&pid) {
                stack.extend(kids.iter().copied());
            }
            continue;
        }
        if !related.insert(pid) {
            continue;
        }
        if let Some(kids) = children.get(&pid) {
            stack.extend(kids.iter().copied());
        }
    }
    related.remove(&self_pid);
    let mut out: Vec<(i32, u64)> = related
        .iter()
        .filter_map(|pid| by_pid.get(pid).map(|t| (*pid, t.starttime)))
        .collect();
    out.sort_unstable();
    Ok(out)
}

/// One termination attempt (no sleeping, no state beyond `sup`):
/// freeze main, acquire/validate every tracked pidfd, freeze+kill
/// helpers and main, poll exit proof, then a fresh complete
/// discovery. Success requires *all* tracked processes proven gone
/// **and** an empty fresh discovery.
fn stop_attempt<S: ProcSource>(sup: &mut Supervision<S>, src: &S, self_pid: i32) -> Termination {
    if !sup.ever_spawned {
        // The watchdog itself never created a CRIU process for
        // this capture (state NotStarted, or spawn refused before
        // any child existed): absence is proven by our own
        // supervision record, not by a /proc scan.
        return Termination::AlreadyExited;
    }
    if sup.state == CriuState::Exited {
        return Termination::Stopped;
    }
    if let Err(e) = sup.transition(CriuState::Stopping) {
        return Termination::Failed(e);
    }
    let mut worst: Option<Termination> = None;

    // 1. Freeze the main process so it cannot spawn unseen helpers.
    if let Some(main) = &mut sup.main
        && let Err(e) = freeze_tracked(src, main)
    {
        Termination::merge(&mut worst, e);
    }
    // 2. Acquire/validate handles for every tracked process.
    if let Some(main) = &mut sup.main
        && let Err(e) = acquire_handle(src, main)
    {
        Termination::merge(&mut worst, e);
    }
    for helper in &mut sup.helpers {
        if let Err(e) = acquire_handle(src, helper) {
            Termination::merge(&mut worst, e);
        }
    }
    // 3. Pre-kill discovery: track every related process found
    //    *before* signalling, so helpers are frozen+killed in this
    //    same attempt. Incomplete discovery is Unknown (merged),
    //    never read as absence; known processes are still killed.
    merge_discovery(sup, src, self_pid, &mut worst, false);
    for helper in &mut sup.helpers {
        if let Err(e) = acquire_handle(src, helper) {
            Termination::merge(&mut worst, e);
        }
    }
    // 4. Freeze helpers, then SIGKILL every live tracked process.
    for helper in &mut sup.helpers {
        if let Err(e) = freeze_tracked(src, helper) {
            Termination::merge(&mut worst, e);
        }
    }
    for helper in &mut sup.helpers {
        if let Err(e) = kill_tracked(src, helper) {
            Termination::merge(&mut worst, e);
        }
    }
    if let Some(main) = &mut sup.main
        && let Err(e) = kill_tracked(src, main)
    {
        Termination::merge(&mut worst, e);
    }
    // 5. Poll exit proof for every tracked process.
    let mut any_kill_sent = false;
    if let Some(main) = &mut sup.main {
        any_kill_sent |= main.kill_sent;
        refresh_gone(src, main);
    }
    for helper in &mut sup.helpers {
        any_kill_sent |= helper.kill_sent;
        refresh_gone(src, helper);
    }
    // 6. End-of-attempt discovery: anything spawned/killed-into
    //    view during this attempt must be tracked and required
    //    gone before success.
    merge_discovery(sup, src, self_pid, &mut worst, true);
    let mut any_alive = false;
    if let Some(main) = &sup.main {
        any_alive |= !main.gone;
    }
    any_alive |= sup.helpers.iter().any(|h| !h.gone);
    if any_alive && worst.is_none() {
        Termination::merge(
            &mut worst,
            Termination::Pending("tracked CRIU process(es) not yet confirmed exited".into()),
        );
    }
    if let Some(out) = worst {
        // Permanent-class errors move the machine to Failed; the
        // barrier still retries from there and may reconcile.
        if matches!(out, Termination::Failed(_)) {
            let _ = sup.transition(CriuState::Failed);
        }
        return out;
    }
    // All tracked gone and both discoveries complete: proven.
    let _ = sup.transition(CriuState::Exited);
    if any_kill_sent {
        Termination::Stopped
    } else {
        Termination::AlreadyExited
    }
}

/// One complete related-process discovery merged into tracking:
/// new incarnations become tracked helpers (Pending), a tracked
/// pid now naming a different incarnation marks the original
/// gone, and a still-listed tracked incarnation un-marks a
/// premature `gone`. Incomplete discovery merges `Unknown`.
fn merge_discovery<S: ProcSource>(
    sup: &mut Supervision<S>,
    src: &S,
    self_pid: i32,
    worst: &mut Option<Termination>,
    new_entries_pending: bool,
) {
    let mut seeds: Vec<(i32, u64)> = Vec::new();
    if let Some(main) = &sup.main {
        seeds.push((main.pid, main.starttime));
    }
    seeds.extend(sup.helpers.iter().map(|h| (h.pid, h.starttime)));
    let found = match discover_related(src, &seeds, self_pid, sup.subreaper) {
        Err(why) => {
            Termination::merge(worst, Termination::Unknown(why));
            return;
        }
        Ok(found) => found,
    };
    let mut new_entries: Vec<(i32, u64)> = Vec::new();
    for &(pid, start) in &found {
        let known = sup
            .main
            .as_ref()
            .is_some_and(|m| m.pid == pid && (m.starttime == 0 || m.starttime == start))
            || sup
                .helpers
                .iter()
                .any(|h| h.pid == pid && (h.starttime == 0 || h.starttime == start));
        if known {
            continue;
        }
        // Same pid, different incarnation present in the related
        // set (e.g. an orphan reusing a tracked helper's pid):
        // the tracked original is gone; the new incarnation is
        // tracked on its own identity below.
        if let Some(main) = &mut sup.main
            && main.pid == pid
            && !main.gone
            && (main.handle.is_none() || refresh_gone(src, main))
        {
            main.gone = true;
        }
        for helper in &mut sup.helpers {
            if helper.pid == pid
                && !helper.gone
                && (helper.handle.is_none() || refresh_gone(src, helper))
            {
                helper.gone = true;
            }
        }
        new_entries.push((pid, start));
    }
    // A tracked process discovery still lists with its recorded
    // starttime but which we marked gone is a contradiction:
    // un-mark and stay pending.
    for &(pid, start) in &found {
        if let Some(main) = &mut sup.main
            && main.pid == pid
            && main.starttime == start
            && main.gone
            && !refresh_gone(src, main)
        {
            main.gone = false;
        }
        for helper in &mut sup.helpers {
            if helper.pid == pid && helper.starttime == start && helper.gone {
                helper.gone = false;
            }
        }
    }
    for (pid, start) in new_entries {
        sup.helpers.push(Tracked {
            pid,
            starttime: start,
            handle: None,
            gone: false,
            kill_sent: false,
        });
        if new_entries_pending {
            Termination::merge(
                worst,
                Termination::Pending(format!(
                    "discovered related process {pid} starttime {start}"
                )),
            );
        }
    }
}

/// The termination barrier proper: attempts until positively
/// confirmed, or `max_attempts` (tests). `between` runs after each
/// failed attempt (real recovery: reap our child + sleep; tests:
/// script the next process state). Never returns a permitting
/// verdict except `Stopped`/`AlreadyExited`.
#[allow(dead_code)] // used by deterministic tests; recover() uses the same loop inline to reap
fn termination_barrier<S: ProcSource>(
    sup: &mut Supervision<S>,
    src: &S,
    self_pid: i32,
    max_attempts: Option<usize>,
    between: &mut dyn FnMut(&mut Supervision<S>),
) -> Termination {
    let mut attempts = 0usize;
    loop {
        let out = stop_attempt(sup, src, self_pid);
        if out.permits_resume() {
            return out;
        }
        attempts += 1;
        if max_attempts.is_some_and(|m| attempts >= m) {
            return out;
        }
        between(sup);
    }
}

struct Armed {
    token: String,
    checkpoint_id: String,
    root_pid: i32,
    root_starttime: u64,
    agent_pid: i32,
    images_dir: PathBuf,
    deadline: Instant,
    resumed_verified: bool,
}

/// Real-process supervision state (watchdog side, production): the
/// generic [`Supervision`] plus the `Child` and its pipes.
struct RealSup {
    sup: Supervision<RealProcSource>,
    child: Option<Child>,
    child_status: Option<std::process::ExitStatus>,
    stdout_pipe: Option<std::process::ChildStdout>,
    stderr_pipe: Option<std::process::ChildStderr>,
    out_buf: Vec<u8>,
    err_buf: Vec<u8>,
    truncated: bool,
    timed_out: bool,
    exit_code: Option<i32>,
    exited: bool,
    drain_deadline: Option<Instant>,
    pipes_open: [bool; 2],
}

impl RealSup {
    fn new(subreaper: bool) -> Self {
        RealSup {
            sup: Supervision::new(subreaper),
            child: None,
            child_status: None,
            stdout_pipe: None,
            stderr_pipe: None,
            out_buf: Vec::new(),
            err_buf: Vec::new(),
            truncated: false,
            timed_out: false,
            exit_code: None,
            exited: false,
            drain_deadline: None,
            pipes_open: [true, true],
        }
    }

    /// Reaps the CRIU child (our own) and any tracked helpers that
    /// were reparented to us (subreaper mode), recording positive
    /// exit proof. Called between barrier attempts.
    fn reap(&mut self) {
        if let Some(child) = &mut self.child
            && !self.exited
        {
            match child.try_wait() {
                Ok(Some(status)) => {
                    use std::os::unix::process::ExitStatusExt as _;
                    self.exited = true;
                    self.child_status = Some(status);
                    self.exit_code = status.code().or_else(|| status.signal().map(|s| -s));
                    self.drain_deadline = Some(Instant::now() + Duration::from_millis(200));
                    if let Some(main) = &mut self.sup.main {
                        main.gone = true;
                    }
                }
                Ok(None) => {}
                Err(_) => {}
            }
        }
        if self.sup.subreaper {
            let helper_pids: Vec<i32> = self.sup.helpers.iter().map(|h| h.pid).collect();
            for pid in helper_pids {
                // SAFETY: plain waitpid on a tracked pid; ECHILD
                // (not our child) is ignored — pidfd proof stands.
                let mut status = 0;
                let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if r == pid {
                    for helper in &mut self.sup.helpers {
                        if helper.pid == pid {
                            helper.gone = true;
                        }
                    }
                }
            }
        }
    }

    fn drain_pipes(&mut self, max_output: usize) {
        use std::io::Read as _;
        let mut chunk = [0u8; 8192];
        if self.pipes_open[0] {
            if let Some(pipe) = &mut self.stdout_pipe {
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) => {
                            self.pipes_open[0] = false;
                            break;
                        }
                        Ok(n) => {
                            let (buf, trunc) = (&mut self.out_buf, &mut self.truncated);
                            super::criu::append_bounded(buf, &chunk[..n], max_output, trunc);
                            if n < chunk.len() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            self.pipes_open[0] = false;
                            break;
                        }
                    }
                }
            } else {
                self.pipes_open[0] = false;
            }
        }
        if self.pipes_open[1] {
            if let Some(pipe) = &mut self.stderr_pipe {
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) => {
                            self.pipes_open[1] = false;
                            break;
                        }
                        Ok(n) => {
                            let (buf, trunc) = (&mut self.err_buf, &mut self.truncated);
                            super::criu::append_bounded(buf, &chunk[..n], max_output, trunc);
                            if n < chunk.len() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            self.pipes_open[1] = false;
                            break;
                        }
                    }
                }
            } else {
                self.pipes_open[1] = false;
            }
        }
    }
}

/// Watchdog process entry (argv selected): takes fd 3, closes every
/// other inherited descriptor, becomes a child subreaper (so CRIU
/// orphans reparent to us, stays discoverable), and runs the
/// protocol loop. Diverges.
pub fn entry() -> ! {
    use std::os::fd::FromRawFd as _;
    // SAFETY: fd 3 is the socketpair end the agent passed us; the
    // agent guarantees it is open and ours.
    let stream = unsafe { UnixStream::from_raw_fd(3) };
    close_other_fds();
    // Child-subreaper: orphaned CRIU helpers reparent to this
    // process instead of PID 1, so they remain our direct children
    // and discovery can find them after their parent dies. Without
    // it we cannot prove helper absence after main exit — refuse
    // to arm rather than pretend otherwise.
    // SAFETY: plain scalar prctl.
    let r = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1usize, 0, 0, 0) };
    if r != 0 {
        eprintln!(
            "kiri-checkpoint-watchdog: cannot set child-subreaper ({})",
            io::Error::last_os_error()
        );
        std::process::exit(2);
    }
    let code = watchdog_main_with(stream, None, true);
    std::process::exit(code)
}

fn close_other_fds() {
    // SAFETY: close_range is plain scalar syscalls.
    let r = unsafe { libc::syscall(libc::SYS_close_range, 4usize, u32::MAX as usize, 0usize) };
    if r != 0 {
        for fd in 4..1024 {
            // SAFETY: closing possibly-closed fds is harmless.
            unsafe { libc::close(fd) };
        }
    }
}

#[allow(dead_code)] // test-only shorthand for watchdog_main_with
fn watchdog_main(stream: UnixStream) -> i32 {
    watchdog_main_with(stream, None, false)
}

/// Outcome of the supervised-run loop.
enum RunEnd {
    Done,
    AgentLost(String),
}

fn watchdog_main_with(
    stream: UnixStream,
    program_override: Option<PathBuf>,
    subreaper: bool,
) -> i32 {
    let mut chan = LineChan::new(stream);
    let hello_line = match chan.read_line(Duration::from_secs(10)) {
        LineRead::Line(l) => l,
        LineRead::Eof => {
            eprintln!("kiri-checkpoint-watchdog: agent vanished before HELLO");
            return 2;
        }
        LineRead::Timeout => {
            eprintln!("kiri-checkpoint-watchdog: HELLO timed out");
            return 2;
        }
        LineRead::Io(e) => {
            eprintln!("kiri-checkpoint-watchdog: HELLO read failed: {e}");
            return 2;
        }
    };
    let mut armed = match arm(&hello_line, &mut chan) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let _ = chan.write_line(&format!("READY {}", armed.token));
    let src = RealProcSource;
    let self_pid = std::process::id() as i32;
    let mut rs = RealSup::new(subreaper);
    loop {
        if Instant::now() >= armed.deadline {
            return recover(&armed, &mut rs, "armed deadline exceeded");
        }
        match chan.read_line(Duration::from_millis(100)) {
            LineRead::Timeout => continue,
            LineRead::Eof => return recover(&armed, &mut rs, "agent channel closed (agent gone)"),
            LineRead::Io(e) => {
                return recover(&armed, &mut rs, &format!("agent channel error: {e}"));
            }
            LineRead::Line(line) => {
                let fields: Vec<&str> = line.split_whitespace().collect();
                match fields.first().copied() {
                    Some("LAUNCH") if fields.len() == 4 && fields[1] == armed.token => {
                        let parsed = (|| -> Option<(u64, usize)> {
                            let secs: u64 = fields[2].parse().ok()?;
                            let max_out: usize = fields[3].parse().ok()?;
                            ((1..=MAX_LAUNCH_TIMEOUT_SECS).contains(&secs)
                                && max_out <= MAX_LAUNCH_OUTPUT)
                                .then_some((secs, max_out))
                        })();
                        match parsed {
                            None => {
                                let _ = chan.write_line("ERR invalid-launch-request");
                            }
                            Some((secs, max_out)) => {
                                match handle_launch(
                                    &mut chan,
                                    &armed,
                                    &mut rs,
                                    &src,
                                    self_pid,
                                    program_override.clone(),
                                    secs,
                                    max_out,
                                ) {
                                    LaunchResult::Done => continue,
                                    LaunchResult::Refused => continue,
                                    LaunchResult::Recover(reason) => {
                                        return recover(&armed, &mut rs, &reason);
                                    }
                                }
                            }
                        }
                    }
                    Some("RESUMED") if fields.len() == 2 && fields[1] == armed.token => {
                        match terminal_check(&armed, &rs, &src, self_pid) {
                            Ok(()) => {
                                armed.resumed_verified = true;
                                let _ = chan.write_line(&format!("RESUMED_OK {}", armed.token));
                            }
                            Err(why) => {
                                eprintln!("kiri-checkpoint-watchdog: RESUMED refused: {why}");
                                let _ = chan.write_line(&format!("ERR resumed-refused:{why}"));
                            }
                        }
                    }
                    Some("DISARM") if fields.len() == 2 && fields[1] == armed.token => {
                        if !armed.resumed_verified {
                            eprintln!(
                                "kiri-checkpoint-watchdog: DISARM refused: agent resumption not yet verified"
                            );
                            let _ = chan.write_line("ERR disarm-refused:not-resumed");
                            continue;
                        }
                        match terminal_check(&armed, &rs, &src, self_pid) {
                            Ok(()) => {
                                let _ = chan.write_line(&format!("DISARMED {}", armed.token));
                                eprintln!(
                                    "kiri-checkpoint-watchdog: checkpoint {} disarmed (root {} verified resumed by agent, CRIU terminal)",
                                    armed.checkpoint_id, armed.root_pid
                                );
                                return 0;
                            }
                            Err(why) => {
                                eprintln!("kiri-checkpoint-watchdog: DISARM refused: {why}");
                                let _ = chan.write_line(&format!("ERR disarm-refused:{why}"));
                            }
                        }
                    }
                    _ => {
                        eprintln!(
                            "kiri-checkpoint-watchdog: ignoring unknown command: {}",
                            sanitize(&line)
                        );
                    }
                }
            }
        }
    }
}

/// DISARM/RESUMED gate: CRIU in a terminal proven state and a
/// fresh complete discovery finds no related process.
fn terminal_check(
    _armed: &Armed,
    rs: &RealSup,
    src: &RealProcSource,
    self_pid: i32,
) -> Result<(), String> {
    let sup = &rs.sup;
    match sup.state {
        CriuState::NotStarted => {}
        CriuState::Exited => {}
        CriuState::Failed if !sup.ever_spawned => {}
        other => {
            return Err(format!("criu-not-terminal:{other:?}"));
        }
    }
    let mut seeds: Vec<(i32, u64)> = Vec::new();
    if let Some(main) = &sup.main {
        seeds.push((main.pid, main.starttime));
    }
    seeds.extend(sup.helpers.iter().map(|h| (h.pid, h.starttime)));
    let related = discover_related(src, &seeds, self_pid, sup.subreaper)?;
    if !related.is_empty() {
        return Err(format!("criu-related-present:{}", related.len()));
    }
    Ok(())
}

enum LaunchResult {
    Done,
    Refused,
    Recover(String),
}

/// Applies one validated `LAUNCH`: derive argv, resolve trusted
/// program, spawn, pidfd-pin + starttime-validate, report
/// `CRIU_STARTED`, supervise to confirmed exit, deliver
/// `CRIU_DONE` + bounded output frames.
#[allow(clippy::too_many_arguments)]
fn handle_launch(
    chan: &mut LineChan,
    armed: &Armed,
    rs: &mut RealSup,
    src: &RealProcSource,
    self_pid: i32,
    program_override: Option<PathBuf>,
    timeout_secs: u64,
    max_output: usize,
) -> LaunchResult {
    if rs.sup.state != CriuState::NotStarted {
        let _ = chan.write_line("ERR duplicate-launch");
        eprintln!("kiri-checkpoint-watchdog: refusing duplicate LAUNCH");
        return LaunchResult::Refused;
    }
    let _ = rs.sup.transition(CriuState::Starting);
    let Some(program) = program_override.or_else(super::criu::resolve_trusted) else {
        let _ = rs.sup.transition(CriuState::Failed);
        let _ = chan.write_line("ERR no-trusted-criu");
        eprintln!("kiri-checkpoint-watchdog: no trusted CRIU executable; launch refused");
        return LaunchResult::Refused;
    };
    let args = expected_criu_args(armed.root_pid, &armed.images_dir);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut child = match super::criu::spawn_sanitized(&program, &arg_refs) {
        Ok(c) => c,
        Err(e) => {
            let _ = rs.sup.transition(CriuState::Failed);
            let _ = chan.write_line("ERR criu-spawn-failed");
            eprintln!("kiri-checkpoint-watchdog: CRIU spawn failed: {e:?}");
            return LaunchResult::Refused;
        }
    };
    rs.sup.ever_spawned = true;
    let pid = child.id() as i32;
    {
        use std::os::fd::AsRawFd as _;
        if let Some(out) = child.stdout.take() {
            super::criu::set_nonblocking(out.as_raw_fd());
            rs.stdout_pipe = Some(out);
        }
        if let Some(err) = child.stderr.take() {
            super::criu::set_nonblocking(err.as_raw_fd());
            rs.stderr_pipe = Some(err);
        }
    }
    rs.child = Some(child);
    let mut tracked = Tracked {
        pid,
        starttime: 0,
        handle: None,
        gone: false,
        kill_sent: false,
    };
    // Pin identity immediately: pidfd + starttime, while holding
    // the handle. From here the watchdog owns CRIU regardless of
    // the agent's fate.
    let mut fast_exited = false;
    if let Ok(handle) = src.open_pidfd(pid) {
        match src.process_stat(pid) {
            Ok(now) => {
                tracked.starttime = now.starttime;
                tracked.handle = Some(handle);
                if src.pidfd_exited(tracked.handle.as_ref().unwrap()) || now.state == b'Z' {
                    fast_exited = true;
                }
            }
            Err(_) => {
                tracked.handle = Some(handle);
            }
        }
    }
    rs.sup.main = Some(tracked);
    if fast_exited {
        rs.reap();
    }
    let (state_ok, started_start) = {
        let main = rs.sup.main.as_ref().unwrap();
        (main.starttime > 0 && main.handle.is_some(), main.starttime)
    };
    if state_ok {
        let _ = rs.sup.transition(CriuState::Running);
        let _ = chan.write_line(&format!(
            "CRIU_STARTED {} {pid} {started_start}",
            armed.token
        ));
    } else {
        let _ = rs.sup.transition(CriuState::Unknown);
        eprintln!(
            "kiri-checkpoint-watchdog: CRIU pid {pid} identity not yet pinnable at spawn; supervising unpinned"
        );
    }
    match supervise_run(
        chan,
        armed,
        rs,
        src,
        self_pid,
        Duration::from_secs(timeout_secs),
        max_output,
    ) {
        RunEnd::AgentLost(why) => LaunchResult::Recover(why),
        RunEnd::Done => {
            let exit_field = match rs.exit_code {
                Some(code) => code.to_string(),
                None => "none".to_string(),
            };
            let header = format!(
                "CRIU_DONE {} {} {} {} {} {}",
                armed.token,
                exit_field,
                u8::from(rs.timed_out),
                u8::from(rs.truncated),
                rs.out_buf.len(),
                rs.err_buf.len()
            );
            let stdout = std::mem::take(&mut rs.out_buf);
            let stderr = std::mem::take(&mut rs.err_buf);
            if chan.write_line(&header).is_err()
                || chan.write_bytes(&stdout).is_err()
                || chan.write_bytes(&stderr).is_err()
            {
                return LaunchResult::Recover("agent lost during CRIU_DONE delivery".into());
            }
            LaunchResult::Done
        }
    }
}

/// Supervises the spawned CRIU: polls the control channel, pipes
/// and child exit; on timeout SIGKILLs via the retained pidfd; on
/// child exit confirms termination of *all* related processes
/// (helpers included) before returning `Done`.
fn supervise_run(
    chan: &mut LineChan,
    armed: &Armed,
    rs: &mut RealSup,
    src: &RealProcSource,
    self_pid: i32,
    timeout: Duration,
    max_output: usize,
) -> RunEnd {
    let criu_deadline = Instant::now() + timeout;
    let mut kill_sent_for_timeout = false;
    loop {
        // Agent-loss / armed-deadline detection comes first each
        // slice so a dead agent is noticed within ~10 ms even if
        // CRIU is healthy.
        match chan.read_line(Duration::from_millis(10)) {
            LineRead::Line(line) => {
                eprintln!(
                    "kiri-checkpoint-watchdog: ignoring message during CRIU run: {}",
                    sanitize(&line)
                );
            }
            LineRead::Eof => return RunEnd::AgentLost("agent channel closed during CRIU".into()),
            LineRead::Io(e) => {
                return RunEnd::AgentLost(format!("agent channel error during CRIU: {e}"));
            }
            LineRead::Timeout => {}
        }
        if Instant::now() >= armed.deadline {
            return RunEnd::AgentLost("armed deadline exceeded during CRIU".into());
        }
        rs.reap();
        rs.drain_pipes(max_output);
        if !rs.exited && Instant::now() >= criu_deadline && !kill_sent_for_timeout {
            kill_sent_for_timeout = true;
            rs.timed_out = true;
            if let Some(main) = &mut rs.sup.main {
                let _ = acquire_handle(src, main);
                match kill_tracked(src, main) {
                    Ok(()) => eprintln!(
                        "kiri-checkpoint-watchdog: CRIU pid {} SIGKILL sent on timeout",
                        main.pid
                    ),
                    Err(e) => {
                        eprintln!("kiri-checkpoint-watchdog: CRIU timeout SIGKILL failed: {e:?}")
                    }
                }
            }
        }
        if rs.exited {
            let pipes_done = !rs.pipes_open[0] && !rs.pipes_open[1];
            let drained = rs.drain_deadline.is_some_and(|d| Instant::now() >= d);
            if pipes_done || drained {
                break;
            }
        }
    }
    // Child exited: confirm every related process is gone before
    // reporting completion. Agent loss here still routes to
    // recovery (which continues the same barrier).
    loop {
        rs.reap();
        match stop_attempt(&mut rs.sup, src, self_pid) {
            t if t.permits_resume() => return RunEnd::Done,
            other => {
                match chan.read_line(Duration::from_millis(10)) {
                    LineRead::Line(line) => {
                        eprintln!(
                            "kiri-checkpoint-watchdog: ignoring message during CRIU confirmation: {}",
                            sanitize(&line)
                        );
                    }
                    LineRead::Eof => {
                        return RunEnd::AgentLost(
                            "agent channel closed during CRIU confirmation".into(),
                        );
                    }
                    LineRead::Io(e) => {
                        return RunEnd::AgentLost(format!(
                            "agent channel error during CRIU confirmation: {e}"
                        ));
                    }
                    LineRead::Timeout => {}
                }
                if Instant::now() >= armed.deadline {
                    return RunEnd::AgentLost(
                        "armed deadline exceeded during CRIU confirmation".into(),
                    );
                }
                eprintln!(
                    "kiri-checkpoint-watchdog: CRIU termination unconfirmed ({other:?}); retrying"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Validates HELLO, pins the root, proves pidfd support, and replies
/// ERR (returning 2) or arms (returning the state; READY is sent by
/// the caller).
fn arm(line: &str, chan: &mut LineChan) -> Result<Armed, i32> {
    let reply_err = |chan: &mut LineChan, why: &str| -> i32 {
        eprintln!("kiri-checkpoint-watchdog: refusing to arm: {why}");
        let _ = chan.write_line(&format!("ERR {why}"));
        2
    };
    // HELLO <token> <checkpoint_id> <root_pid> <root_starttime>
    //       <agent_pid> <arm_secs> <images_dir>
    // images_dir may contain no whitespace (validated below by
    // shape); splitn keeps it whole if the producer ever sends one.
    let mut it = line.splitn(8, ' ');
    let fields: Vec<&str> = it.by_ref().collect();
    if fields.len() != 8 || fields[0] != "HELLO" {
        return Err(reply_err(chan, "malformed-hello"));
    }
    let (token, checkpoint_id) = (fields[1], fields[2]);
    if !valid_token(token) {
        return Err(reply_err(chan, "invalid-token"));
    }
    if !super::checkpoint::valid_checkpoint_id(checkpoint_id) {
        return Err(reply_err(chan, "invalid-checkpoint-id"));
    }
    let parse = |s: &str| s.parse::<i64>().unwrap_or(-1);
    let root_pid = parse(fields[3]);
    let root_starttime = parse(fields[4]);
    let agent_pid = parse(fields[5]);
    let arm_secs = parse(fields[6]);
    let images_dir = PathBuf::from(fields[7]);
    if root_pid <= 1 || root_starttime <= 0 || agent_pid <= 1 {
        return Err(reply_err(chan, "invalid-identity"));
    }
    if !(1..=MAX_ARM_SECS as i64).contains(&arm_secs) {
        return Err(reply_err(chan, "invalid-arm-duration"));
    }
    let stage_name = format!("stage-{checkpoint_id}");
    let shape_ok = images_dir.is_absolute()
        && images_dir.file_name().is_some_and(|n| n == "criu")
        && images_dir
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|n| n == stage_name.as_str())
        && !fields[7].contains(char::is_whitespace);
    if !shape_ok {
        return Err(reply_err(chan, "invalid-images-dir"));
    }
    let src = RealProcSource;
    if let Err(e) = ensure_pidfd_support(&src) {
        return Err(reply_err(chan, &format!("unsupported-pidfd:{e}")));
    }
    match src.process_stat(root_pid as i32) {
        Ok(t) if t.starttime == root_starttime as u64 && t.ppid == agent_pid as i32 => {}
        Ok(t) => {
            return Err(reply_err(
                chan,
                &format!(
                    "root-identity-mismatch observed_start={} ppid={}",
                    t.starttime, t.ppid
                ),
            ));
        }
        Err(e) => return Err(reply_err(chan, &format!("root-uninspectable:{e}"))),
    }
    Ok(Armed {
        token: token.to_string(),
        checkpoint_id: checkpoint_id.to_string(),
        root_pid: root_pid as i32,
        root_starttime: root_starttime as u64,
        agent_pid: agent_pid as i32,
        images_dir,
        deadline: Instant::now() + Duration::from_secs(arm_secs as u64),
        resumed_verified: false,
    })
}

/// Agent-loss recovery: the termination barrier runs to positive
/// confirmation first — no timeout, no "proceed with caution" —
/// and only then may `resume_tree` touch the tree. If termination
/// cannot be confirmed the watchdog stays alive and fail-closed,
/// retaining every pidfd and retrying; it never resumes an
/// unproven tree and never exits 0 in that state.
fn recover(armed: &Armed, rs: &mut RealSup, reason: &str) -> i32 {
    eprintln!(
        "kiri-checkpoint-watchdog: agent lost for checkpoint {} ({}); terminating CRIU before any resumption (root {} starttime {} agent pid {})",
        armed.checkpoint_id, reason, armed.root_pid, armed.root_starttime, armed.agent_pid
    );
    let src = RealProcSource;
    let self_pid = std::process::id() as i32;
    // Manual barrier loop (the closure-free form lets `between`
    // reap our real child while `stop_attempt` borrows `rs.sup`).
    let mut attempts: u64 = 0;
    let term = loop {
        let out = stop_attempt(&mut rs.sup, &src, self_pid);
        if out.permits_resume() {
            break out;
        }
        attempts += 1;
        rs.reap();
        if attempts % 20 == 1 {
            eprintln!(
                "kiri-checkpoint-watchdog: CRIU termination still unconfirmed (attempt {attempts}, {out:?}); tree remains stopped, watchdog remains armed and fail-closed"
            );
        }
        std::thread::sleep(BARRIER_POLL);
    };
    eprintln!(
        "kiri-checkpoint-watchdog: checkpoint {} CRIU termination confirmed ({term:?}); resuming original tree",
        armed.checkpoint_id
    );
    let recover_deadline = Instant::now() + RECOVERY_BUDGET;
    loop {
        let out = resume_tree(
            armed.root_pid,
            armed.root_starttime,
            &src,
            &ResumeOptions::default(),
        );
        if out.resumed {
            eprintln!(
                "kiri-checkpoint-watchdog: checkpoint {} recovered: {}",
                armed.checkpoint_id, out.detail
            );
            return 0;
        }
        if Instant::now() >= recover_deadline {
            eprintln!(
                "kiri-checkpoint-watchdog: checkpoint {} recovery FAILED: {}",
                armed.checkpoint_id, out.detail
            );
            return 1;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream as TestStream;

    #[test]
    fn hello_validation_pins_shape() {
        let line =
            "HELLO tok-1 ckpt-abc 4242 777 99 300 /run/kiri/checkpoint-capture/stage-ckpt-abc/criu";
        let (a, b) = TestStream::pair().unwrap();
        let mut chan = LineChan::new(b);
        let _ = a;
        // Root 4242 does not exist here: arm must refuse (ERR), not panic.
        match arm(line, &mut chan) {
            Ok(_) => panic!("nonexistent root must not arm"),
            Err(code) => assert_eq!(code, 2),
        }
    }

    #[test]
    fn hello_rejects_bad_shapes() {
        let bad_lines = [
            "HELLO tok ckpt-abc 4242 777 99 300 /elsewhere/criu", // wrong parent name
            "HELLO tok ckpt-abc 4242 777 99 300 relative/stage-ckpt-abc/criu", // not absolute
            "HELLO tok ckpt-abc 4242 777 99 999999 /x/stage-ckpt-abc/criu", // arm too long
            "HELLO tok ../evil 4242 777 99 300 /x/stage-evil/criu", // bad checkpoint id
            "HELLO tok ckpt-abc 1 777 99 300 /x/stage-ckpt-abc/criu", // pid 1 root
            "GARBAGE",
        ];
        for line in bad_lines {
            let (a, b) = TestStream::pair().unwrap();
            let mut chan = LineChan::new(b);
            drop(a);
            assert!(arm(line, &mut chan).is_err(), "must refuse: {line}");
        }
    }

    #[test]
    fn expected_criu_argv_is_exactly_the_pinned_invocation() {
        let images = PathBuf::from("/data/stage-ckpt-1/criu");
        let argv = expected_criu_args(42, &images);
        assert_eq!(
            argv,
            [
                "dump",
                "--tree",
                "42",
                "--images-dir",
                "/data/stage-ckpt-1/criu",
                "--leave-stopped",
                "--file-locks",
                "--external",
                "mnt[/etc/hostname]:hostname",
                "--external",
                "mnt[/etc/hosts]:hosts",
                "--external",
                "mnt[/etc/resolv.conf]:resolvconf",
                "--work-dir",
                "/data/stage-ckpt-1",
                "-o",
                "/data/stage-ckpt-1/dump.log",
                "-v2",
            ]
        );
        // A different root/images pair changes exactly those slots.
        let other = expected_criu_args(7, PathBuf::from("/x/stage-c2/criu").as_path());
        assert_eq!(other[2], "7");
        assert_eq!(other[4], "/x/stage-c2/criu");
        assert_eq!(other[14], "/x/stage-c2");
    }

    #[test]
    fn line_channel_roundtrip_and_eof() {
        let (mut a, b) = TestStream::pair().unwrap();
        let mut chan = LineChan::new(b);
        a.write_all(b"HELLO x\nCRIU 1 2\n").unwrap();
        assert!(
            matches!(chan.read_line(Duration::from_secs(1)), LineRead::Line(ref s) if s == "HELLO x")
        );
        assert!(
            matches!(chan.read_line(Duration::from_secs(1)), LineRead::Line(ref s) if s == "CRIU 1 2")
        );
        assert!(matches!(
            chan.read_line(Duration::from_millis(50)),
            LineRead::Timeout
        ));
        drop(a);
        assert!(matches!(
            chan.read_line(Duration::from_secs(1)),
            LineRead::Eof
        ));
    }

    #[test]
    fn watchdog_recovers_stopped_tree_on_agent_loss_in_process() {
        // Real sleep child, group-stopped; the watchdog (in a thread
        // of this test process) gets HELLO, then the agent end drops:
        // recovery must SIGCONT the child (same identity) and exit 0.
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let cleanup = |pid: i32| {
            // SAFETY: test-owned child.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                let mut status = 0;
                libc::waitpid(pid, &mut status, 0);
            }
        };
        let src = RealProcSource;
        let start = src.process_stat(pid).unwrap().starttime;
        let me = std::process::id() as i32;
        // SAFETY: test-owned child.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
        std::thread::sleep(Duration::from_millis(100));

        let (agent_end, watch_end) = TestStream::pair().unwrap();
        let mut agent = LineChan::new(agent_end);
        let handle = std::thread::spawn(move || watchdog_main(watch_end));
        agent
            .write_line(&format!(
                "HELLO testtok ckpt-test1 {pid} {start} {me} 60 /tmp/stage-ckpt-test1/criu"
            ))
            .unwrap();
        match agent.read_line(Duration::from_secs(5)) {
            LineRead::Line(l) => assert_eq!(l, "READY testtok"),
            _ => panic!("watchdog did not arm"),
        }
        // Agent dies: channel closes without DISARM.
        drop(agent);
        let code = handle.join().unwrap();
        assert_eq!(code, 0, "watchdog must report successful recovery");
        let now = src.process_stat(pid).unwrap();
        assert_eq!(now.starttime, start);
        assert_ne!(now.state, b'T');
        assert_ne!(now.state, b't');
        cleanup(pid);
    }

    #[test]
    fn watchdog_disarm_exits_without_signalling_in_process() {
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let src = RealProcSource;
        let start = src.process_stat(pid).unwrap().starttime;
        let me = std::process::id() as i32;
        // SAFETY: test-owned child.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
        std::thread::sleep(Duration::from_millis(50));
        let (agent_end, watch_end) = TestStream::pair().unwrap();
        let mut agent = LineChan::new(agent_end);
        let handle = std::thread::spawn(move || watchdog_main(watch_end));
        agent
            .write_line(&format!(
                "HELLO testtok2 ckpt-test2 {pid} {start} {me} 60 /tmp/stage-ckpt-test2/criu"
            ))
            .unwrap();
        match agent.read_line(Duration::from_secs(5)) {
            LineRead::Line(l) => assert_eq!(l, "READY testtok2"),
            _ => panic!("watchdog did not arm"),
        }
        agent.write_line("DISARM wrong-token").unwrap();
        // DISARM before the verified-resumption record is refused
        // and the watchdog stays armed (unknown-command path for
        // the wrong token, explicit refusal for the right one).
        agent.write_line("DISARM testtok2").unwrap();
        match agent.read_line(Duration::from_secs(5)) {
            LineRead::Line(l) => {
                assert!(l.starts_with("ERR"), "pre-RESUMED DISARM must refuse: {l}")
            }
            other => panic!("expected DISARM refusal, got {other:?}"),
        }
        agent.write_line("RESUMED testtok2").unwrap();
        match agent.read_line(Duration::from_secs(5)) {
            LineRead::Line(l) => assert_eq!(l, "RESUMED_OK testtok2"),
            other => panic!("expected RESUMED_OK, got {other:?}"),
        }
        agent.write_line("DISARM testtok2").unwrap();
        match agent.read_line(Duration::from_secs(5)) {
            LineRead::Line(l) => assert_eq!(l, "DISARMED testtok2"),
            _ => panic!("no DISARMED ack"),
        }
        let code = handle.join().unwrap();
        assert_eq!(code, 0);
        // Disarmed watchdog must NOT have resumed the tree.
        assert_eq!(src.process_stat(pid).unwrap().state, b'T');
        // SAFETY: test-owned child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
        }
    }
    // ---- deterministic termination-barrier tests (M2.15.2) -------------------
    //
    // A scripted `ProcSource`: process table, per-pid queued errors for
    // pidfd-open / stat / list, signal event log, and pidfd exit proof
    // keyed by (pid, starttime) exactly like the kernel. Tests flip
    // process state between barrier attempts — no sleeps, no host /proc.

    use crate::linux::procfs::ThreadInfo;
    use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
    use std::sync::{Arc, Mutex as StdMutex};

    #[derive(Default)]
    struct FakeState {
        procs: BTreeMap<i32, TaskInfo>,
        exited: HashSet<(i32, u64)>,
        events: Vec<String>,
        open_errors: HashMap<i32, VecDeque<ProcError>>,
        stat_errors: HashMap<i32, VecDeque<ProcError>>,
        signal_errors: HashMap<(i32, i32), VecDeque<ProcError>>,
        list_error: Option<ProcError>,
        exit_on_kill: bool,
    }

    struct FakeFd {
        pid: i32,
        starttime: u64,
        st: Arc<StdMutex<FakeState>>,
    }

    struct FakeProc {
        st: Arc<StdMutex<FakeState>>,
    }

    impl FakeProc {
        fn new() -> Self {
            FakeProc {
                st: Arc::new(StdMutex::new(FakeState::default())),
            }
        }
        fn add(&self, pid: i32, ppid: i32, starttime: u64) {
            self.add_state(pid, ppid, starttime, b'S');
        }
        fn add_state(&self, pid: i32, ppid: i32, starttime: u64, state: u8) {
            self.st.lock().unwrap().procs.insert(
                pid,
                TaskInfo {
                    pid,
                    ppid,
                    starttime,
                    state,
                },
            );
        }
        /// The process exits and is reaped: gone from the table,
        /// pidfd-readable forever after, keyed to its incarnation.
        fn mark_exited(&self, pid: i32) {
            let mut st = self.st.lock().unwrap();
            if let Some(info) = st.procs.remove(&pid) {
                st.exited.insert((pid, info.starttime));
            }
        }
        fn set_ppids(&self, pid: i32, ppid: i32) {
            let mut st = self.st.lock().unwrap();
            if let Some(info) = st.procs.get_mut(&pid) {
                info.ppid = ppid;
            }
        }
        fn events(&self) -> Vec<String> {
            self.st.lock().unwrap().events.clone()
        }
        fn fail_open(&self, pid: i32, e: ProcError) {
            self.st
                .lock()
                .unwrap()
                .open_errors
                .entry(pid)
                .or_default()
                .push_back(e);
        }
        fn fail_stat(&self, pid: i32, e: ProcError) {
            self.st
                .lock()
                .unwrap()
                .stat_errors
                .entry(pid)
                .or_default()
                .push_back(e);
        }
        fn fail_signal(&self, pid: i32, sig: i32, e: ProcError) {
            self.st
                .lock()
                .unwrap()
                .signal_errors
                .entry((pid, sig))
                .or_default()
                .push_back(e);
        }
        fn fail_list(&self, e: ProcError) {
            self.st.lock().unwrap().list_error = Some(e);
        }
        fn set_exit_on_kill(&self, v: bool) {
            self.st.lock().unwrap().exit_on_kill = v;
        }
    }

    impl ProcSource for FakeProc {
        fn list_pids(&self) -> Result<Vec<i32>, ProcError> {
            let mut st = self.st.lock().unwrap();
            if let Some(e) = st.list_error.take() {
                return Err(e);
            }
            Ok(st.procs.keys().copied().collect())
        }
        fn process_stat(&self, pid: i32) -> Result<TaskInfo, ProcError> {
            let mut st = self.st.lock().unwrap();
            if let Some(q) = st.stat_errors.get_mut(&pid)
                && let Some(e) = q.pop_front()
            {
                return Err(e);
            }
            st.procs.get(&pid).copied().ok_or(ProcError::Vanished)
        }
        fn thread_stats(&self, pid: i32) -> Result<Vec<ThreadInfo>, ProcError> {
            let info = self.process_stat(pid)?;
            Ok(vec![ThreadInfo {
                tgid: pid,
                tid: pid,
                starttime: info.starttime,
                state: info.state,
            }])
        }
        fn thread_stat(&self, pid: i32, tid: i32) -> Result<ThreadInfo, ProcError> {
            let info = self.process_stat(tid)?;
            Ok(ThreadInfo {
                tgid: pid,
                tid: info.pid,
                starttime: info.starttime,
                state: info.state,
            })
        }
        type PidFd = FakeFd;
        fn open_pidfd(&self, tid: i32) -> Result<FakeFd, ProcError> {
            let mut st = self.st.lock().unwrap();
            if let Some(q) = st.open_errors.get_mut(&tid)
                && let Some(e) = q.pop_front()
            {
                return Err(e);
            }
            let info = st.procs.get(&tid).ok_or(ProcError::Vanished)?;
            Ok(FakeFd {
                pid: tid,
                starttime: info.starttime,
                st: self.st.clone(),
            })
        }
        fn pidfd_tid(&self, fd: &FakeFd) -> i32 {
            fd.pid
        }
        fn send_signal(&self, fd: &FakeFd, sig: i32) -> Result<(), ProcError> {
            let mut st = self.st.lock().unwrap();
            st.events.push(format!("signal:{sig}:{}", fd.pid));
            if let Some(q) = st.signal_errors.get_mut(&(fd.pid, sig))
                && let Some(e) = q.pop_front()
            {
                return Err(e);
            }
            if sig == libc::SIGKILL && st.exit_on_kill {
                st.exited.insert((fd.pid, fd.starttime));
                st.procs.remove(&fd.pid);
            }
            Ok(())
        }
        fn pidfd_exited(&self, fd: &FakeFd) -> bool {
            self.st
                .lock()
                .unwrap()
                .exited
                .contains(&(fd.pid, fd.starttime))
        }
    }

    const SELF_PID: i32 = 9000;

    fn sup_with_main(
        src: &FakeProc,
        pid: i32,
        starttime: u64,
        subreaper: bool,
    ) -> Supervision<FakeProc> {
        let handle = src.open_pidfd(pid).ok();
        let mut sup = Supervision::new(subreaper);
        sup.state = CriuState::Running;
        sup.ever_spawned = true;
        sup.main = Some(Tracked {
            pid,
            starttime,
            handle,
            gone: false,
            kill_sent: false,
        });
        sup
    }

    #[test]
    fn criu_state_transitions_are_validated() {
        use CriuState::*;
        for (from, to) in [
            (NotStarted, Starting),
            (Starting, Running),
            (Running, Stopping),
            (Stopping, Exited),
            (Unknown, Stopping),
            (Failed, Exited),
        ] {
            assert!(from.can_transition(to), "{from:?} -> {to:?} must be legal");
        }
        for (from, to) in [
            (NotStarted, Running),
            (Exited, Stopping),
            (Exited, Running),
            (NotStarted, Unknown),
        ] {
            assert!(
                !from.can_transition(to),
                "{from:?} -> {to:?} must be illegal"
            );
        }
        let mut sup = Supervision::<FakeProc>::new(false);
        assert!(sup.transition(CriuState::Running).is_err());
        assert_eq!(
            sup.state,
            CriuState::NotStarted,
            "illegal transition must not move state"
        );
    }

    #[test]
    fn never_started_is_already_exited_without_any_scan() {
        let src = FakeProc::new();
        src.fail_list(ProcError::Io("enumeration down".into()));
        let mut sup = Supervision::<FakeProc>::new(false);
        let out = stop_attempt(&mut sup, &src, SELF_PID);
        assert_eq!(out, Termination::AlreadyExited);
        assert!(out.permits_resume());
        // Spawn-refused (Failed, nothing ever spawned) is the same proof.
        let mut sup2 = Supervision::<FakeProc>::new(false);
        sup2.state = CriuState::Failed;
        assert_eq!(
            stop_attempt(&mut sup2, &src, SELF_PID),
            Termination::AlreadyExited
        );
    }

    #[test]
    fn already_exited_main_needs_no_signal() {
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        let mut sup = sup_with_main(&src, 100, 500, false);
        src.mark_exited(100);
        let out = stop_attempt(&mut sup, &src, SELF_PID);
        assert_eq!(out, Termination::AlreadyExited);
        assert!(
            src.events().iter().all(|e| !e.contains("9:")),
            "no SIGKILL may be sent to an exited process: {:?}",
            src.events()
        );
    }

    #[test]
    fn active_main_is_killed_and_exit_confirmed_before_success() {
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        let mut sup = sup_with_main(&src, 100, 500, false);
        let first = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(
            !first.permits_resume(),
            "alive CRIU must not permit resume: {first:?}"
        );
        assert!(
            src.events().iter().any(|e| e == "signal:19:100"),
            "main must be frozen first: {:?}",
            src.events()
        );
        assert!(
            src.events().iter().any(|e| e == "signal:9:100"),
            "main must be SIGKILLed via pidfd: {:?}",
            src.events()
        );
        src.mark_exited(100);
        let second = stop_attempt(&mut sup, &src, SELF_PID);
        assert_eq!(second, Termination::Stopped);
        assert_eq!(sup.state, CriuState::Exited);
    }

    #[test]
    fn sigkill_esrch_is_reconciled_via_pidfd_not_assumed() {
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        let mut sup = sup_with_main(&src, 100, 500, false);
        src.fail_signal(100, libc::SIGKILL, ProcError::Vanished);
        let first = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(
            !first.permits_resume(),
            "ESRCH alone proves nothing: {first:?}"
        );
        src.mark_exited(100);
        assert_eq!(stop_attempt(&mut sup, &src, SELF_PID), Termination::Stopped);
    }

    #[test]
    fn sigkill_eperm_never_permits_resume() {
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        let mut sup = sup_with_main(&src, 100, 500, false);
        for _ in 0..4 {
            src.fail_signal(100, libc::SIGKILL, ProcError::Permission("denied".into()));
        }
        let out = termination_barrier(&mut sup, &src, SELF_PID, Some(3), &mut |_| {});
        assert!(
            !out.permits_resume(),
            "EPERM must never read as terminated: {out:?}"
        );
        assert!(matches!(out, Termination::Failed(_)), "got {out:?}");
        assert_eq!(sup.state, CriuState::Failed);
    }

    #[test]
    fn pidfd_open_vanished_reconciles_to_gone_only_with_stat_agreement() {
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        let mut sup = Supervision::new(false);
        sup.state = CriuState::Running;
        sup.ever_spawned = true;
        sup.main = Some(Tracked {
            pid: 100,
            starttime: 500,
            handle: None,
            gone: false,
            kill_sent: false,
        });
        for _ in 0..4 {
            src.fail_open(100, ProcError::Vanished);
        }
        // Process still present with matching identity: the open
        // failure is reconciled next attempt, never success, and
        // nothing is signalled.
        let first = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(!first.permits_resume(), "{first:?}");
        assert!(
            src.events().is_empty(),
            "no signal without a handle: {:?}",
            src.events()
        );
        // Now it truly exits (absent from stat + open): gone proof.
        src.mark_exited(100);
        let second = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(second.permits_resume(), "{second:?}");
    }

    #[test]
    fn pidfd_open_permission_is_unknown_then_recovers() {
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        let mut sup = Supervision::new(false);
        sup.state = CriuState::Running;
        sup.ever_spawned = true;
        sup.main = Some(Tracked {
            pid: 100,
            starttime: 500,
            handle: None,
            gone: false,
            kill_sent: false,
        });
        src.set_exit_on_kill(true);
        src.fail_open(100, ProcError::Permission("denied".into()));
        let first = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(matches!(first, Termination::Unknown(_)), "{first:?}");
        assert!(!first.permits_resume());
        let second = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(second.permits_resume(), "{second:?}");
    }

    #[test]
    fn pid_reuse_is_never_signalled() {
        let src = FakeProc::new();
        // Tracked incarnation was starttime 500; pid 100 now belongs
        // to an unrelated process started at 777.
        src.add(100, SELF_PID, 777);
        let mut sup = Supervision::new(false);
        sup.state = CriuState::Running;
        sup.ever_spawned = true;
        sup.main = Some(Tracked {
            pid: 100,
            starttime: 500,
            handle: None,
            gone: false,
            kill_sent: false,
        });
        let out = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(
            out.permits_resume(),
            "original incarnation is gone: {out:?}"
        );
        assert!(
            src.events().is_empty(),
            "the reused pid must never be signalled: {:?}",
            src.events()
        );
        assert!(src.process_stat(100).is_ok(), "unrelated process untouched");
    }

    #[test]
    fn zombie_main_counts_exited_without_kill() {
        let src = FakeProc::new();
        src.add_state(100, SELF_PID, 500, b'Z');
        let mut sup = sup_with_main(&src, 100, 500, false);
        // pidfd reports readable for a zombie (exited, unreaped).
        src.st.lock().unwrap().exited.insert((100, 500));
        let out = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(out.permits_resume(), "{out:?}");
        assert!(
            src.events().is_empty(),
            "zombie needs no SIGKILL: {:?}",
            src.events()
        );
    }

    #[test]
    fn helper_is_tracked_killed_and_required() {
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        src.add(101, 100, 501);
        let mut sup = sup_with_main(&src, 100, 500, false);
        let first = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(!first.permits_resume(), "{first:?}");
        assert!(
            src.events().iter().any(|e| e == "signal:9:101"),
            "helper must be SIGKILLed too: {:?}",
            src.events()
        );
        assert_eq!(sup.tracked_count(), 2, "helper discovered into tracking");
        // Main exits; helper (now orphaned to the watchdog pid in
        // subreaper mode) remains: still no success.
        src.mark_exited(100);
        src.set_ppids(101, SELF_PID);
        let mut sup_sub = sup;
        sup_sub.subreaper = true;
        let second = stop_attempt(&mut sup_sub, &src, SELF_PID);
        assert!(
            !second.permits_resume(),
            "lingering helper blocks: {second:?}"
        );
        src.mark_exited(101);
        let third = stop_attempt(&mut sup_sub, &src, SELF_PID);
        assert_eq!(third, Termination::Stopped);
    }

    #[test]
    fn incomplete_enumeration_is_unknown_never_absent() {
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        src.set_exit_on_kill(true);
        let mut sup = sup_with_main(&src, 100, 500, false);
        src.fail_list(ProcError::Io("torn listing".into()));
        let first = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(matches!(first, Termination::Unknown(_)), "{first:?}");
        assert!(
            !first.permits_resume(),
            "incomplete scan must not prove absence"
        );
        let second = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(
            second.permits_resume(),
            "complete scan after kills: {second:?}"
        );
    }

    #[test]
    fn uninspectable_related_process_is_unknown_then_recovers() {
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        src.add(101, 100, 501);
        let mut sup = sup_with_main(&src, 100, 500, false);
        src.fail_stat(101, ProcError::Permission("denied".into()));
        src.fail_stat(101, ProcError::Permission("denied".into()));
        let first = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(!first.permits_resume(), "{first:?}");
        src.set_exit_on_kill(true);
        let out = termination_barrier(&mut sup, &src, SELF_PID, Some(4), &mut |_| {});
        assert!(out.permits_resume(), "after inspection recovers: {out:?}");
    }

    #[test]
    fn malformed_identity_is_unknown_not_gone() {
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        let mut sup = sup_with_main(&src, 100, 500, false);
        src.fail_stat(100, ProcError::Malformed("garbage".into()));
        src.fail_stat(100, ProcError::Malformed("garbage".into()));
        let first = stop_attempt(&mut sup, &src, SELF_PID);
        assert!(matches!(first, Termination::Unknown(_)), "{first:?}");
        assert!(!first.permits_resume());
    }

    #[test]
    fn duplicate_recovery_attempts_signal_nothing_new() {
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        src.set_exit_on_kill(true);
        let mut sup = sup_with_main(&src, 100, 500, false);
        assert_eq!(stop_attempt(&mut sup, &src, SELF_PID), Termination::Stopped);
        let events_after_first: Vec<String> = src.events();
        for _ in 0..3 {
            assert_eq!(stop_attempt(&mut sup, &src, SELF_PID), Termination::Stopped);
        }
        assert_eq!(
            src.events(),
            events_after_first,
            "duplicate recovery must be inert"
        );
    }

    #[test]
    fn barrier_never_permits_resume_before_confirmed_exit() {
        // Explicit ordering proof: the event log must show the
        // SIGKILL, then the confirmed exit, and only then may the
        // caller-side "resume" marker appear. With EPERM the
        // resume marker must never appear at all.
        let src = FakeProc::new();
        src.add(100, SELF_PID, 500);
        let mut sup = sup_with_main(&src, 100, 500, false);
        let mut resumed = false;
        let mut flips = 0;
        let out = termination_barrier(&mut sup, &src, SELF_PID, Some(5), &mut |_| {
            flips += 1;
            if flips == 2 {
                src.mark_exited(100);
                src.st
                    .lock()
                    .unwrap()
                    .events
                    .push("confirmed-exited".into());
            }
        });
        if out.permits_resume() {
            resumed = true;
            src.st.lock().unwrap().events.push("resume-tree".into());
        }
        assert!(resumed);
        let events = src.events();
        let pos = |needle: &str| events.iter().position(|e| e == needle).unwrap();
        assert!(pos("signal:9:100") < pos("confirmed-exited"), "{events:?}");
        assert!(pos("confirmed-exited") < pos("resume-tree"), "{events:?}");

        // Failure path: resume is unreachable.
        let src2 = FakeProc::new();
        src2.add(100, SELF_PID, 500);
        let mut sup2 = sup_with_main(&src2, 100, 500, false);
        for _ in 0..6 {
            src2.fail_signal(100, libc::SIGKILL, ProcError::Permission("no".into()));
        }
        let out2 = termination_barrier(&mut sup2, &src2, SELF_PID, Some(3), &mut |_| {});
        let mut resumed2 = false;
        if out2.permits_resume() {
            resumed2 = true;
        }
        assert!(!resumed2, "failed stop must never produce resumed=true");
        assert!(!matches!(
            out2,
            Termination::Stopped | Termination::AlreadyExited
        ));
    }

    // ---- in-process supervision (real child processes) ------------------------

    fn write_fake_criu(name: &str, body: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kiri-watchdog-sup-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("criu");
        std::fs::write(&path, body).unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    fn arm_watchdog(agent: &mut LineChan, token: &str, ckpt: &str, pid: i32, start: u64, me: i32) {
        agent
            .write_line(&format!(
                "HELLO {token} {ckpt} {pid} {start} {me} 60 /tmp/stage-{ckpt}/criu"
            ))
            .unwrap();
        match agent.read_line(Duration::from_secs(5)) {
            LineRead::Line(l) => assert_eq!(l, format!("READY {token}")),
            other => panic!("watchdog did not arm: {other:?}"),
        }
    }

    fn read_until_done(agent: &mut LineChan, token: &str) -> (i32, String) {
        loop {
            match agent.read_line(Duration::from_secs(10)) {
                LineRead::Line(l) if l.starts_with("CRIU_STARTED") => {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    return (f[2].parse().unwrap(), String::new());
                }
                LineRead::Line(l) if l.starts_with("CRIU_DONE") => {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    assert_eq!(f[1], token);
                    return (0, l);
                }
                other => panic!("expected STARTED/DONE, got {other:?}"),
            }
        }
    }

    #[test]
    fn watchdog_owns_criu_when_agent_dies_during_run() {
        // Fake CRIU = a sleeper script. Agent launches it via the
        // watchdog, then dies (channel drop) while it runs: the
        // watchdog (spawner+owner) must pin, kill and confirm it,
        // then resume the stopped tree, same identity, exit 0.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let src = RealProcSource;
        let start = src.process_stat(pid).unwrap().starttime;
        let me = std::process::id() as i32;
        // SAFETY: test-owned child.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
        std::thread::sleep(Duration::from_millis(50));
        let script = write_fake_criu("owner", "#!/bin/sh\nsleep 30\n");
        let (agent_end, watch_end) = TestStream::pair().unwrap();
        let mut agent = LineChan::new(agent_end);
        let handle = std::thread::spawn(move || watchdog_main_with(watch_end, Some(script), false));
        arm_watchdog(&mut agent, "owntok", "ckpt-own1", pid, start, me);
        agent.write_line("LAUNCH owntok 30 4096").unwrap();
        let (criu_pid, _) = read_until_done(&mut agent, "owntok");
        assert!(criu_pid > 1, "watchdog must report the pinned CRIU pid");
        assert!(
            RealProcSource.process_stat(criu_pid).is_ok(),
            "fake CRIU running"
        );
        drop(agent);
        let code = handle.join().unwrap();
        assert_eq!(code, 0);
        assert!(
            RealProcSource.process_stat(criu_pid).is_err(),
            "fake CRIU must be gone before recovery completes"
        );
        let now = src.process_stat(pid).unwrap();
        assert_eq!(now.starttime, start);
        assert_ne!(now.state, b'T');
        // SAFETY: test-owned child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
        }
        let _ = child.wait();
    }

    #[test]
    fn watchdog_recovers_when_agent_dies_after_criu_exit_before_disarm() {
        // CRIU exits 0 normally (DONE delivered), agent dies before
        // RESUMED/DISARM: recovery is the idempotent barrier +
        // resume, exit 0, tree untouched identity.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let src = RealProcSource;
        let start = src.process_stat(pid).unwrap().starttime;
        let me = std::process::id() as i32;
        // SAFETY: test-owned child.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
        std::thread::sleep(Duration::from_millis(50));
        let script = write_fake_criu("fast", "#!/bin/sh\nexit 0\n");
        let (agent_end, watch_end) = TestStream::pair().unwrap();
        let mut agent = LineChan::new(agent_end);
        let handle = std::thread::spawn(move || watchdog_main_with(watch_end, Some(script), false));
        arm_watchdog(&mut agent, "fasttok", "ckpt-fast1", pid, start, me);
        agent.write_line("LAUNCH fasttok 30 4096").unwrap();
        // Consume STARTED (if emitted) then DONE.
        let mut done = String::new();
        loop {
            match agent.read_line(Duration::from_secs(10)) {
                LineRead::Line(l) if l.starts_with("CRIU_DONE") => {
                    done = l;
                    break;
                }
                LineRead::Line(l) if l.starts_with("CRIU_STARTED") => continue,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(done.contains(" 0 "), "exit 0 expected: {done}");
        drop(agent);
        let code = handle.join().unwrap();
        assert_eq!(code, 0);
        let now = src.process_stat(pid).unwrap();
        assert_eq!(now.starttime, start);
        assert_ne!(now.state, b'T');
        // SAFETY: test-owned child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
        }
        let _ = child.wait();
    }

    #[test]
    fn watchdog_refuses_disarm_and_duplicate_launch_while_active() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let src = RealProcSource;
        let start = src.process_stat(pid).unwrap().starttime;
        let me = std::process::id() as i32;
        let script = write_fake_criu("dup", "#!/bin/sh\nsleep 30\n");
        let (agent_end, watch_end) = TestStream::pair().unwrap();
        let mut agent = LineChan::new(agent_end);
        let handle = std::thread::spawn(move || watchdog_main_with(watch_end, Some(script), false));
        arm_watchdog(&mut agent, "duptok", "ckpt-dup1", pid, start, me);
        agent.write_line("LAUNCH duptok 30 4096").unwrap();
        let (criu_pid, _) = read_until_done(&mut agent, "duptok");
        // DISARM/RESUMED while CRIU runs must not produce DISARMED.
        agent.write_line("DISARM duptok").unwrap();
        agent.write_line("RESUMED duptok").unwrap();
        match agent.read_line(Duration::from_millis(400)) {
            LineRead::Timeout => {}
            other => panic!("DISARM while CRIU active must not ack, got {other:?}"),
        }
        // End the fake CRIU externally (test-owned grandchild tree:
        // the script's sleep is its child; kill the script pid).
        // SAFETY: pid reported by the watchdog for our fake script.
        unsafe { libc::kill(criu_pid, libc::SIGKILL) };
        let mut done = String::new();
        loop {
            match agent.read_line(Duration::from_secs(10)) {
                LineRead::Line(l) if l.starts_with("CRIU_DONE") => {
                    done = l;
                    break;
                }
                LineRead::Line(l) => continue,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(done.starts_with("CRIU_DONE duptok"), "{done}");
        // Duplicate LAUNCH is refused; the pre-run DISARM/RESUMED
        // were consumed-and-ignored during the run, so a fresh
        // RESUMED+DISARM is required and sufficient.
        agent.write_line("LAUNCH duptok 30 4096").unwrap();
        match agent.read_line(Duration::from_secs(5)) {
            LineRead::Line(l) => assert!(l.starts_with("ERR"), "duplicate launch: {l}"),
            other => panic!("expected ERR, got {other:?}"),
        }
        agent.write_line("RESUMED duptok").unwrap();
        match agent.read_line(Duration::from_secs(5)) {
            LineRead::Line(l) => assert_eq!(l, "RESUMED_OK duptok"),
            other => panic!("{other:?}"),
        }
        agent.write_line("DISARM duptok").unwrap();
        match agent.read_line(Duration::from_secs(5)) {
            LineRead::Line(l) => assert_eq!(l, "DISARMED duptok"),
            other => panic!("{other:?}"),
        }
        assert_eq!(handle.join().unwrap(), 0);
        // SAFETY: test-owned child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
        }
        let _ = child.wait();
    }

    #[test]
    fn watchdog_spawn_failure_is_terminal_and_disarmable() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let src = RealProcSource;
        let start = src.process_stat(pid).unwrap().starttime;
        let me = std::process::id() as i32;
        let missing = PathBuf::from("/nonexistent/definitely-no-criu-here");
        let (agent_end, watch_end) = TestStream::pair().unwrap();
        let mut agent = LineChan::new(agent_end);
        let handle =
            std::thread::spawn(move || watchdog_main_with(watch_end, Some(missing), false));
        arm_watchdog(&mut agent, "failtok", "ckpt-fail1", pid, start, me);
        agent.write_line("LAUNCH failtok 30 4096").unwrap();
        match agent.read_line(Duration::from_secs(5)) {
            LineRead::Line(l) => {
                assert!(l.starts_with("ERR"), "spawn failure must refuse: {l}")
            }
            other => panic!("{other:?}"),
        }
        // No process was ever spawned: RESUMED + DISARM succeed.
        agent.write_line("RESUMED failtok").unwrap();
        assert!(matches!(
            agent.read_line(Duration::from_secs(5)),
            LineRead::Line(ref l) if l == "RESUMED_OK failtok"
        ));
        agent.write_line("DISARM failtok").unwrap();
        assert!(matches!(
            agent.read_line(Duration::from_secs(5)),
            LineRead::Line(ref l) if l == "DISARMED failtok"
        ));
        assert_eq!(handle.join().unwrap(), 0);
        // SAFETY: test-owned child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
        }
        let _ = child.wait();
    }
    #[test]
    fn watchdog_spawn_refuses_non_host_topology() {
        // The VM-guest PID 1 gate: without KIRI_AGENT_DIR the agent
        // is not a host process and no independent guardian can
        // outlive it — spawn must refuse before anything else.
        let prev = std::env::var_os("KIRI_AGENT_DIR");
        // SAFETY: test-local env mutation, restored below; the
        // topology check reads it at call time.
        unsafe { std::env::remove_var("KIRI_AGENT_DIR") };
        let req = WatchdogRequest {
            checkpoint_id: "ckpt-topo".into(),
            root_pid: 4242,
            root_starttime: 777,
            images_dir: PathBuf::from("/tmp/stage-ckpt-topo/criu"),
            arm_for: Duration::from_secs(60),
        };
        let result = WatchdogClient::spawn(&req);
        // SAFETY: restore the environment exactly as found.
        unsafe {
            match &prev {
                Some(v) => std::env::set_var("KIRI_AGENT_DIR", v),
                None => std::env::remove_var("KIRI_AGENT_DIR"),
            }
        }
        let err = result.err().expect("non-host topology must refuse spawn");
        assert!(err.contains("PID 1 topology"), "got: {err}");
    }
}
