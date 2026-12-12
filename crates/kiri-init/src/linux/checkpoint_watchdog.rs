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
//! * learns the CRIU subprocess identity the moment it spawns
//!   (`CRIU` message, acked) so a recovery can stop a still-running
//!   dump before touching the tree;
//! * monitors a private socketpair channel: agent death closes it
//!   (EOF), a lost/failed `DISARM` ack fails the capture, and an
//!   overall deadline bounds the armed lifetime;
//! * on agent loss: stops/awaits CRIU (pidfd SIGKILL, identity
//!   validated; cmdline-scan fallback for the spawn→notify window),
//!   takes a fresh census, and resumes the original tree with the
//!   same [`super::procfs::resume_tree`] protocol the agent uses —
//!   then exits and never publishes anything.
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
    ProcSource as _, RealProcSource, ResumeOptions, ensure_pidfd_support, resume_tree,
};

/// argv[1] sentinel selecting watchdog mode in `linux::main`.
pub const WATCHDOG_ARGV: &str = "checkpoint-resume-watchdog";
/// Hard cap on the armed lifetime (capture max 540 s + grace).
const MAX_ARM_SECS: u64 = 900;
/// Recovery attempt bound after agent loss.
const RECOVERY_BUDGET: Duration = Duration::from_secs(30);
/// Agent-side READY handshake bound.
const READY_TIMEOUT: Duration = Duration::from_secs(10);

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

/// An armed watchdog handle (agent side). One per capture.
pub trait ResumeWatchdog: Send {
    /// Records the CRIU subprocess identity; acked by the watchdog.
    /// An error means the watchdog is gone/misbehaving and the agent
    /// must stop CRIU and fail closed.
    fn notify_criu(&self, pid: i32, starttime: u64) -> Result<(), String>;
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
                    if unsafe { libc::setsid() } < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    use std::os::fd::AsRawFd as _;
                    let raw = watch_end.as_raw_fd();
                    if raw != 3 {
                        if unsafe { libc::dup2(raw, 3) } < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        unsafe { libc::close(raw) };
                    }
                    // Clear CLOEXEC so fd 3 survives exec.
                    let flags = unsafe { libc::fcntl(3, libc::F_GETFD, 0) };
                    if flags >= 0 {
                        unsafe { libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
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
    fn notify_criu(&self, pid: i32, starttime: u64) -> Result<(), String> {
        let mut guard = self.chan();
        let chan = guard
            .as_mut()
            .ok_or_else(|| "watchdog channel already closed".to_string())?;
        chan.write_line(&format!("CRIU {pid} {starttime}"))
            .map_err(|e| format!("watchdog CRIU notify write: {e}"))?;
        match chan.read_line(Duration::from_secs(2)) {
            LineRead::Line(line) if line == format!("CRIU_OK {}", self.token) => Ok(()),
            LineRead::Line(line) => {
                Err(format!("watchdog CRIU notify refused: {}", sanitize(&line)))
            }
            LineRead::Eof => Err("watchdog died during CRIU notify".into()),
            LineRead::Timeout => Err("watchdog CRIU notify timed out".into()),
            LineRead::Io(e) => Err(format!("watchdog CRIU notify read: {e}")),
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

struct Armed {
    token: String,
    checkpoint_id: String,
    root_pid: i32,
    root_starttime: u64,
    agent_pid: i32,
    images_dir: PathBuf,
    deadline: Instant,
    criu: Option<(i32, u64)>,
}

/// Watchdog process entry (argv selected): takes fd 3, closes every
/// other inherited descriptor, and runs the protocol loop. Diverges.
pub fn entry() -> ! {
    use std::os::fd::FromRawFd as _;
    // SAFETY: fd 3 is the socketpair end the agent passed us; the
    // agent guarantees it is open and ours.
    let stream = unsafe { UnixStream::from_raw_fd(3) };
    close_other_fds();
    let code = watchdog_main(stream);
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

fn watchdog_main(stream: UnixStream) -> i32 {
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
    let armed = match arm(&hello_line, &mut chan) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let _ = chan.write_line(&format!("READY {}", armed.token));
    let mut armed = armed;
    loop {
        if Instant::now() >= armed.deadline {
            return recover(&armed, "armed deadline exceeded");
        }
        match chan.read_line(Duration::from_millis(100)) {
            LineRead::Timeout => continue,
            LineRead::Eof => return recover(&armed, "agent channel closed (agent gone)"),
            LineRead::Io(e) => return recover(&armed, &format!("agent channel error: {e}")),
            LineRead::Line(line) => {
                let fields: Vec<&str> = line.split_whitespace().collect();
                match fields.first().copied() {
                    Some("CRIU") if fields.len() == 3 => {
                        let parsed = (|| -> Option<(i32, u64)> {
                            let pid: i32 = fields[1].parse().ok()?;
                            let start: u64 = fields[2].parse().ok()?;
                            (pid > 1 && start > 0).then_some((pid, start))
                        })();
                        match parsed {
                            Some((pid, start)) => {
                                armed.criu = Some((pid, start));
                                if chan
                                    .write_line(&format!("CRIU_OK {}", armed.token))
                                    .is_err()
                                {
                                    return recover(&armed, "agent lost during CRIU ack");
                                }
                            }
                            None => {
                                eprintln!(
                                    "kiri-checkpoint-watchdog: refusing malformed CRIU identity"
                                );
                                let _ = chan.write_line("ERR invalid-criu-identity");
                            }
                        }
                    }
                    Some("DISARM") if fields.len() == 2 && fields[1] == armed.token => {
                        let _ = chan.write_line(&format!("DISARMED {}", armed.token));
                        eprintln!(
                            "kiri-checkpoint-watchdog: checkpoint {} disarmed (root {} verified resumed by agent)",
                            armed.checkpoint_id, armed.root_pid
                        );
                        return 0;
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
        criu: None,
    })
}

/// Agent-loss recovery: stop CRIU first (it must not be able to
/// change the tree after we resume it), then resume + verify the
/// original tree. Returns the process exit code (0 = recovered).
fn recover(armed: &Armed, reason: &str) -> i32 {
    eprintln!(
        "kiri-checkpoint-watchdog: agent lost for checkpoint {} ({}); recovering root {} starttime {}",
        armed.checkpoint_id, reason, armed.root_pid, armed.root_starttime
    );
    let src = RealProcSource;
    stop_criu(armed, &src);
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

/// Identity-bound CRIU termination. Candidates: the notified
/// identity (agent-acked), else — for the spawn→notify window — a
/// `/proc` scan for a process whose executable is the trusted CRIU
/// (or named `criu`) and whose cmdline carries *this* capture's
/// exact `--images-dir`. Every candidate is pidfd-opened,
/// starttime-validated, and SIGKILLed through the pidfd; exit is
/// awaited on the pidfd before recovery proceeds.
fn stop_criu(armed: &Armed, src: &RealProcSource) {
    let mut candidates: Vec<(i32, u64)> = Vec::new();
    if let Some(pair) = armed.criu {
        candidates.push(pair);
    } else if let Ok(found) = scan_criu_candidates(armed, src) {
        candidates.extend(found);
    }
    for (pid, starttime) in candidates {
        let handle = match src.open_pidfd(pid) {
            Ok(h) => h,
            Err(e) => {
                eprintln!(
                    "kiri-checkpoint-watchdog: CRIU pid {pid} pidfd open failed ({e}); treating as gone"
                );
                continue;
            }
        };
        // Validate identity while holding the pidfd; never signal a
        // mismatched (reused) pid.
        match src.process_stat(pid) {
            Ok(now) if now.starttime == starttime => {}
            Ok(now) => {
                eprintln!(
                    "kiri-checkpoint-watchdog: CRIU pid {pid} identity changed (start {} != {starttime}); not signalling",
                    now.starttime
                );
                continue;
            }
            Err(e) => {
                eprintln!(
                    "kiri-checkpoint-watchdog: CRIU pid {pid} uninspectable ({e}); not signalling"
                );
                continue;
            }
        }
        if src.pidfd_exited(&handle) {
            eprintln!("kiri-checkpoint-watchdog: CRIU pid {pid} already exited");
            continue;
        }
        match src.send_signal(&handle, libc::SIGKILL) {
            Ok(()) => eprintln!("kiri-checkpoint-watchdog: SIGKILL sent to CRIU pid {pid}"),
            Err(e) => eprintln!("kiri-checkpoint-watchdog: SIGKILL to CRIU pid {pid} failed: {e}"),
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !src.pidfd_exited(&handle) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        if src.pidfd_exited(&handle) {
            eprintln!("kiri-checkpoint-watchdog: CRIU pid {pid} confirmed exited");
        } else {
            eprintln!(
                "kiri-checkpoint-watchdog: CRIU pid {pid} still not exited after SIGKILL; recovery proceeds with caution"
            );
        }
    }
}

/// Finds CRIU processes for *this* capture by exact images-dir in
/// cmdline. Pure matching lives in [`criu_cmdline_matches`] (tested);
/// this adds the executable and stat evidence.
fn scan_criu_candidates(armed: &Armed, src: &RealProcSource) -> Result<Vec<(i32, u64)>, String> {
    let trusted = super::criu::resolve_trusted();
    let mut out = Vec::new();
    for pid in src.list_pids().map_err(|e| e.to_string())? {
        if pid <= 1 {
            continue;
        }
        let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
            continue;
        };
        let exe_ok = match &trusted {
            Some(path) => exe == *path,
            None => exe.file_name().is_some_and(|n| n == "criu"),
        };
        if !exe_ok {
            continue;
        }
        let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let args: Vec<Vec<u8>> = cmdline
            .split(|b| *b == 0)
            .filter(|a| !a.is_empty())
            .map(|a| a.to_vec())
            .collect();
        if !criu_cmdline_matches(&args, &armed.images_dir) {
            continue;
        }
        if let Ok(t) = src.process_stat(pid) {
            out.push((pid, t.starttime));
        }
    }
    Ok(out)
}

/// True when `args` (argv, NUL-split) contains the exact consecutive
/// pair `--images-dir <images_dir>` (byte comparison).
fn criu_cmdline_matches(args: &[Vec<u8>], images_dir: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let want = images_dir.as_os_str().as_bytes();
    args.windows(2)
        .any(|w| w[0] == b"--images-dir" && w[1] == want)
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
    fn cmdline_matching_is_exact() {
        let images = PathBuf::from("/data/stage-ckpt-1/criu");
        let argv: Vec<Vec<u8>> = [
            "criu",
            "dump",
            "--images-dir",
            "/data/stage-ckpt-1/criu",
            "--tree",
            "42",
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        assert!(criu_cmdline_matches(&argv, &images));
        let other = PathBuf::from("/data/stage-ckpt-1/criu2");
        assert!(!criu_cmdline_matches(&argv, &other));
        let split: Vec<Vec<u8>> = ["--images-dir=/data/stage-ckpt-1/criu"]
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        assert!(!criu_cmdline_matches(&split, &images));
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
}
