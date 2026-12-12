//! Restore guardian foundation (M2.19 §9).
//!
//! The guardian is a child of the agent (same binary re-exec'd with
//! the `restore-guardian` argv, no setsid: it lives in the agent's
//! session/cgroup so a unit stop sweeps it with the agent, while an
//! agent-only death leaves it alive to recover). A private
//! socketpair (fd 3, token-authenticated like the capture watchdog)
//! is established *before* any spawn it owns.
//!
//! Lifecycle foundation implemented here (no CRIU anywhere):
//!
//! * `ARM attempt cgroup`: the guardian opens the fresh destination
//!   cgroup (an agent-generated trusted path) and holds its fd;
//! * `PREPARE`: the guardian clones an inert launcher through
//!   `clone3(CLONE_PARENT | CLONE_PIDFD | CLONE_INTO_CGROUP |
//!   CLONE_NEWNS, exit_signal=0)` — the exact M2.17-tested creation
//!   candidate. The child blocks on a gate pipe; the guardian stores
//!   the kernel-supplied pidfd *before* releasing the gate, so no
//!   target code can run untracked. clone3-only: there is no
//!   clone(2) fallback (it cannot deliver a pidfd), so any refusal
//!   fails closed;
//! * `ABORT`: pidfd `SIGSTOP` first (the C3 fast-stop seam — the
//!   very first action, before any logging or allocation-heavy
//!   work), then `SIGKILL` via pidfd, confirmed via the pidfd;
//! * `DISARM`: abort-if-gated, reply, exit. The agent reaps (or, if
//!   its generic loop already reaped the guardian, verifies exit
//!   via the pidfd it pinned at spawn).
//!
//! Agent loss (control EOF) runs the same SIGSTOP-first abort as
//! its first action. The gated child in this milestone is inert
//! (it blocks on the gate, then exits 42 if ever released); M2.20
//! replaces the post-gate launcher body with `exec(criu swrk …)`
//! and owns the C1 two-stage barrier — none of that is here.

use std::fs::{self, File};
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::io::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use kiri_proto::restore_prep;

use super::restore_prepare::{GuardianHandle, GuardianOps};
use super::sys::CloneArgs;

/// argv[1] sentinel selecting guardian-child mode in `linux::main`.
pub const GUARDIAN_ARGV: &str = "restore-guardian";
/// argv[1] sentinel for the isolated clone3-gate selftest (VM/lab):
/// `restore-guardian-selftest <dest-cgroup-dir>`.
pub const GUARDIAN_SELFTEST_ARGV: &str = "restore-guardian-selftest";

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const EXIT_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------- pidfd

fn pidfd_open(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall, pid is a live child we just spawned.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// SIGSTOP via pidfd. This is the C3 fast-stop seam: callers must
/// invoke it as the *first* action on agent-loss detection, before
/// logging, allocation-heavy work, or any channel traffic.
pub fn fast_stop_pidfd(pidfd: i32) -> io::Result<()> {
    // SAFETY: pidfd_send_signal on a descriptor we own.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd,
            libc::SIGSTOP,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn signal_pidfd(pidfd: i32, signal: i32) -> io::Result<()> {
    // SAFETY: as above.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// True once the pidfd becomes readable (target exited). Does not
/// reap: a CLONE_PARENT child is reaped by its real parent (the
/// agent), never by the guardian.
pub fn pidfd_exited(pidfd: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd: pidfd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: valid pollfd for our descriptor.
    let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
    ret > 0 && pfd.revents & (libc::POLLIN | libc::POLLHUP) != 0
}

fn confirm_exited(pidfd: i32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if pidfd_exited(pidfd) {
            return true;
        }
        if Instant::now() >= deadline {
            return pidfd_exited(pidfd);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

// ------------------------------------------------------- gated clone3

/// A gated inert child plus the guardian's ownership of it.
pub struct GatedChild {
    pub pid: i32,
    pidfd: OwnedFd,
    // Held so the gate stays closed until abort: dropping it (or
    // writing to it) is the release M2.20 performs post-pidfd.
    #[allow(dead_code)]
    gate_write: Option<OwnedFd>,
}

impl GatedChild {
    /// SIGSTOP via pidfd — the fast-stop-first action.
    pub fn fast_stop(&self) {
        let _ = fast_stop_pidfd(self.pidfd.as_raw_fd());
    }

    /// Abort: SIGSTOP first, then SIGKILL via pidfd, confirmed.
    pub fn abort(&self) -> Result<(), String> {
        self.fast_stop();
        signal_pidfd(self.pidfd.as_raw_fd(), libc::SIGKILL)
            .map_err(|e| format!("pidfd SIGKILL: {e}"))?;
        if confirm_exited(self.pidfd.as_raw_fd(), EXIT_CONFIRM_TIMEOUT) {
            Ok(())
        } else {
            Err("gated child did not confirm exit via pidfd".into())
        }
    }
}

/// Clones the inert gated launcher with clone3 only (no fallback).
///
/// Flags are exactly the M2.17-tested candidate:
/// `CLONE_PARENT | CLONE_PIDFD | CLONE_INTO_CGROUP | CLONE_NEWNS`
/// with `exit_signal = 0` (CLONE_PARENT forbids a nonzero exit
/// signal). The child blocks reading one byte from the gate pipe;
/// the parent keeps the write end and the kernel-stored pidfd, so
/// ownership precedes any target execution by construction.
///
/// # Safety
/// The caller (guardian) must be single-threaded, as with fork:
/// the child continues on a copy of this thread. The child branch
/// performs only raw reads and `_exit`.
pub fn clone3_only_gated(cgroup_fd: i32) -> Result<GatedChild, String> {
    let mut gate = [0i32; 2];
    // SAFETY: pipe2 writes two fresh descriptors.
    if unsafe { libc::pipe2(gate.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("gate pipe: {}", io::Error::last_os_error()));
    }
    let (gate_read, gate_write) = (gate[0], gate[1]);
    let mut pidfd_slot: i32 = -1;
    let args = CloneArgs {
        flags: (libc::CLONE_PARENT | libc::CLONE_PIDFD | libc::CLONE_NEWNS) as u64
            | super::sys::CLONE_INTO_CGROUP,
        pidfd: &mut pidfd_slot as *mut i32 as u64,
        exit_signal: 0,
        cgroup: cgroup_fd as u64,
        ..Default::default()
    };
    // SAFETY: `args` is a valid clone_args for its size; single-
    // threaded caller. clone3-only: ENOSYS/EPERM here is a hard
    // failure, never a clone(2) fallback (no pidfd there).
    let ret = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &args as *const CloneArgs,
            std::mem::size_of::<CloneArgs>(),
        )
    };
    if ret == 0 {
        // ---- child branch: gated inert launcher (never returns).
        // Close the write end so release is observable, block on the
        // gate, then exit with the distinctive inert code. No alloc.
        // SAFETY: plain syscalls on our own descriptors.
        unsafe {
            libc::close(gate_write);
            let mut byte = [0u8; 1];
            let _ = libc::read(gate_read, byte.as_mut_ptr().cast(), 1);
            libc::_exit(42);
        }
    }
    // Parent branch.
    // SAFETY: gate_read is ours; the child holds its own copy.
    unsafe { libc::close(gate_read) };
    if ret < 0 {
        // SAFETY: we still own gate_write.
        unsafe { libc::close(gate_write) };
        return Err(format!("clone3 gated spawn refused: {}", io::Error::last_os_error()));
    }
    let pid = ret as i32;
    if pidfd_slot < 0 {
        // A clone that returns a pid but no pidfd breaks the
        // ownership invariant: kill the just-cloned child by the
        // pid clone3 itself returned (still gated, cannot have
        // been reused) and fail closed.
        // SAFETY: SIGKILL to our just-created gated child.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        // SAFETY: we still own gate_write.
        unsafe { libc::close(gate_write) };
        return Err("clone3 returned no pidfd; gated child killed, refusing".into());
    }
    let pidfd = {
        // SAFETY: kernel-stored fresh pidfd descriptor.
        unsafe { OwnedFd::from_raw_fd(pidfd_slot) }
    };
    let gate_write = {
        // SAFETY: fresh pipe descriptor from pipe2 above.
        unsafe { OwnedFd::from_raw_fd(gate_write) }
    };
    Ok(GatedChild {
        pid,
        pidfd,
        gate_write: Some(gate_write),
    })
}

// ------------------------------------------------------------- child

fn close_other_fds() {
    // SAFETY: close_range is a plain scalar syscall.
    let r = unsafe { libc::syscall(libc::SYS_close_range, 4usize, u32::MAX as usize, 0usize) };
    if r != 0 {
        for fd in 4..1024 {
            // SAFETY: closing possibly-closed fds is harmless.
            unsafe { libc::close(fd) };
        }
    }
}

/// Guardian child entry: fd 3 is the control socketpair end.
pub fn entry() -> ! {
    // SAFETY: fd 3 is the socketpair end the agent passed us.
    let stream = unsafe { UnixStream::from_raw_fd(3) };
    close_other_fds();
    let code = guardian_main(stream);
    std::process::exit(code);
}

struct GuardianState {
    cgroup_fd: OwnedFd,
    gated: Option<GatedChild>,
}

/// The guardian command loop (also driven in-process by tests over a
/// socketpair). Returns the process exit code.
pub fn guardian_main(stream: UnixStream) -> i32 {
    let read_half = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return 2,
    };
    let mut reader = BufReader::new(read_half);
    let mut writer = stream;
    let mut state: Option<GuardianState> = None;
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => {
                // Agent lost (EOF/error): SIGSTOP via pidfd is the
                // FIRST action — before any logging or reply.
                if let Some(st) = &state
                    && let Some(child) = &st.gated
                {
                    child.fast_stop();
                    let _ = child.abort();
                }
                return 1;
            }
            Ok(_) => {}
        }
        let line = line.trim_end();
        let mut parts = line.splitn(4, ' ');
        let cmd = parts.next().unwrap_or("");
        let reply: String = match cmd {
            "ARM" => {
                match (parts.next(), parts.next(), parts.next()) {
                    (Some(token), Some(_attempt), Some(path)) => {
                        if state.is_some() {
                            "ERR already armed".to_string()
                        } else {
                            match File::open(path) {
                                Ok(f) if f.metadata().map(|m| m.is_dir()).unwrap_or(false) => {
                                    state = Some(GuardianState {
                                        cgroup_fd: OwnedFd::from(f),
                                        gated: None,
                                    });
                                    format!("ARMED {token}")
                                }
                                Ok(_) => "ERR cgroup path is not a directory".to_string(),
                                Err(e) => format!("ERR cgroup open: {e}"),
                            }
                        }
                    }
                    _ => "ERR malformed ARM".to_string(),
                }
            }
            "PREPARE" => match state.as_mut() {
                None => "ERR not armed".to_string(),
                Some(st) => {
                    if st.gated.is_some() {
                        "ERR gate already prepared".to_string()
                    } else {
                        match clone3_only_gated(st.cgroup_fd.as_raw_fd()) {
                            Ok(child) => {
                                let pid = child.pid;
                                st.gated = Some(child);
                                format!("GATE_READY {pid}")
                            }
                            Err(e) => format!("ERR {e}"),
                        }
                    }
                }
            },
            "ABORT" => {
                if let Some(st) = state.as_mut()
                    && let Some(child) = st.gated.take()
                {
                    // Fast-stop first inside abort(), before replies.
                    match child.abort() {
                        Ok(()) => "ABORTED".to_string(),
                        Err(e) => format!("ERR abort: {e}"),
                    }
                } else {
                    "ABORTED".to_string()
                }
            }
            "DISARM" => {
                if let Some(st) = state.as_mut()
                    && let Some(child) = st.gated.take()
                {
                    let _ = child.abort();
                }
                let _ = writer.write_all(b"BYE\n");
                let _ = writer.flush();
                return 0;
            }
            _ => "ERR unknown command".to_string(),
        };
        if writer.write_all(reply.as_bytes()).is_err()
            || writer.write_all(b"\n").is_err()
            || writer.flush().is_err()
        {
            // Peer vanished mid-reply: same fast-stop-first rule.
            if let Some(st) = &state
                && let Some(child) = &st.gated
            {
                child.fast_stop();
                let _ = child.abort();
            }
            return 1;
        }
    }
}

// ------------------------------------------------------------ client

/// Agent-side guardian handle.
pub struct GuardianClient {
    stream: Option<UnixStream>,
    child_pid: i32,
    pidfd: OwnedFd,
    /// Pid of the gated CLONE_PARENT child (reaped by us, the agent,
    /// after abort: until reaped it lingers as a zombie in the
    /// destination cgroup and blocks its removal).
    gated_pid: Option<i32>,
    #[allow(dead_code)]
    attempt_id: String,
    gate_prepared: bool,
    disarmed: bool,
}

impl GuardianClient {
    fn roundtrip(&mut self, line: &str) -> Result<String, String> {
        let stream = self.stream.as_mut().ok_or("guardian channel closed")?;
        stream
            .write_all(line.as_bytes())
            .and_then(|_| stream.write_all(b"\n"))
            .and_then(|_| stream.flush())
            .map_err(|e| format!("guardian write: {e}"))?;
        let mut buf = String::new();
        // Bounded read: set_read_timeout was applied at spawn; use a
        // BufReader-free single read_line via read_until on a clone
        // is overkill — read byte-wise is wrong for pipes; use the
        // stream's read with a small accumulator instead.
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(0) => return Err("guardian closed the channel".into()),
                Ok(_) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    buf.push(byte[0] as char);
                    if buf.len() > 512 {
                        return Err("guardian reply overlong".into());
                    }
                }
                Err(e) => return Err(format!("guardian read: {e}")),
            }
        }
        Ok(buf)
    }

    fn wait_guardian_exit(&self) -> Result<(), String> {
        let deadline = Instant::now() + EXIT_CONFIRM_TIMEOUT;
        loop {
            // The guardian is our direct (non-CLONE_PARENT) child:
            // reap it ourselves. ECHILD means the agent loop's
            // generic reap already took it — pidfd exit is then the
            // proof, which is exactly why we pin it at spawn.
            let mut status: libc::c_int = 0;
            // SAFETY: waitpid on our own child pid.
            let ret = unsafe { libc::waitpid(self.child_pid, &mut status, libc::WNOHANG) };
            if ret > 0 {
                return Ok(());
            }
            if ret < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ECHILD) {
                    if pidfd_exited(self.pidfd.as_raw_fd()) {
                        return Ok(());
                    }
                } else {
                    return Err(format!("waiting guardian: {e}"));
                }
            }
            if pidfd_exited(self.pidfd.as_raw_fd()) {
                // Exited but not yet reaped by us; one blocking-ish
                // reap attempt above raced — accept pidfd proof.
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("guardian did not exit after DISARM".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl GuardianHandle for GuardianClient {
    fn prepare_gate(&mut self) -> Result<(), String> {
        GuardianClient::prepare_gate_impl(self)
    }

    fn abort(&mut self) -> Result<(), String> {
        if self.disarmed {
            return Ok(());
        }
        if self.stream.is_some() {
            let result = match self.roundtrip("ABORT") {
                Ok(r) if r == "ABORTED" => {
                    self.gate_prepared = false;
                    Ok(())
                }
                Ok(r) => Err(format!("guardian abort refused: {r}")),
                Err(e) => Err(e),
            };
            // Reap regardless of reply shape: a SIGKILLed gated
            // child is a zombie of ours until now.
            self.reap_gated();
            result
        } else {
            Ok(())
        }
    }

    fn disarm(&mut self) -> Result<(), String> {
        if self.disarmed {
            return Ok(());
        }
        self.disarmed = true;
        self.reap_gated();
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.write_all(b"DISARM\n");
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
        match self.wait_guardian_exit() {
            Ok(()) => Ok(()),
            Err(e) => {
                // Last resort: SIGKILL the guardian via its pidfd
                // (identity-safe), then confirm once more.
                let _ = signal_pidfd(self.pidfd.as_raw_fd(), libc::SIGKILL);
                self.wait_guardian_exit().map_err(|_| e)
            }
        }
    }
}

impl Drop for GuardianClient {
    fn drop(&mut self) {
        if !self.disarmed {
            // Best effort: tell the guardian to disarm; dropping the
            // stream also gives it EOF, whose first action is the
            // pidfd SIGSTOP fast-stop. Never block long here.
            if let Some(mut stream) = self.stream.take() {
                let _ = stream.write_all(b"DISARM\n");
                let _ = stream.flush();
            }
            self.disarmed = true;
        }
    }
}

fn random_token() -> Result<String, String> {
    let mut bytes = [0u8; 8];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| format!("guardian token entropy: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Production guardian spawner: re-execs this binary as the guardian.
pub struct RealGuardianOps;

impl RealGuardianOps {
    fn spawn_guardian(
        attempt_id: &str,
        cgroup_path: &Path,
    ) -> Result<GuardianClient, (String, String)> {
        let unsupported = |detail: String| (restore_prep::ERR_UNSUPPORTED_HOST.to_string(), detail);
        let exe = std::env::current_exe()
            .map_err(|e| unsupported(format!("guardian executable: {e}")))?;
        if !exe.is_file() {
            return Err(unsupported(format!(
                "guardian executable {} is not a regular file",
                exe.display()
            )));
        }
        let token = random_token().map_err(unsupported)?;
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
            return Err(unsupported(format!(
                "guardian channel socketpair: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: fresh descriptors.
        let agent_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let guardian_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg(GUARDIAN_ARGV)
            .env_clear()
            .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null());
        {
            use std::os::unix::process::CommandExt as _;
            // SAFETY (pre_exec): only async-signal-safe calls —
            // dup2/fcntl/close on scalars and our own fd (same shape
            // as the capture watchdog spawner; no setsid here).
            unsafe {
                cmd.pre_exec(move || {
                    let raw = guardian_end.as_raw_fd();
                    if raw != 3 {
                        if libc::dup2(raw, 3) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        libc::close(raw);
                    }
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
            .map_err(|e| unsupported(format!("guardian spawn {}: {e}", exe.display())))?;
        drop(cmd);
        let child_pid = child.id() as i32;
        let pidfd = pidfd_open(child_pid).map_err(|e| {
            let _ = child.kill();
            let _ = child.wait();
            unsupported(format!("pinning guardian pidfd: {e}"))
        })?;
        let stream = UnixStream::from(agent_end);
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        let mut client = GuardianClient {
            stream: Some(stream),
            child_pid,
            pidfd,
            gated_pid: None,
            attempt_id: attempt_id.to_string(),
            gate_prepared: false,
            disarmed: false,
        };
        let arm = format!("ARM {token} {attempt_id} {}", cgroup_path.display());
        match client.roundtrip(&arm) {
            Ok(r) if r == format!("ARMED {token}") => Ok(client),
            Ok(r) => {
                let _ = client.disarm();
                Err(unsupported(format!("guardian ARM refused: {r}")))
            }
            Err(e) => {
                let _ = client.disarm();
                Err(unsupported(format!("guardian ARM handshake: {e}")))
            }
        }
    }
}

impl GuardianOps for RealGuardianOps {
    fn arm(
        &self,
        attempt_id: &str,
        cgroup_path: &Path,
    ) -> Result<Box<dyn GuardianHandle>, (String, String)> {
        // Arm only (handshake + cgroup fd). The preparation
        // transaction then calls prepare_gate() to prove the
        // clone3 gate now — a host that cannot clone3 with a pidfd
        // fails preparation closed, not restore time (C4).
        let client = Self::spawn_guardian(attempt_id, cgroup_path)?;
        Ok(Box::new(client))
    }
}

impl GuardianClient {
    /// Reaps the gated CLONE_PARENT child (our own child by
    /// construction). Called after guardian ABORTED: the guardian
    /// confirmed exit via pidfd, but the zombie remains ours to
    /// reap — and keeps the destination cgroup populated until we
    /// do. ECHILD (the loop's generic reap beat us) is success.
    fn reap_gated(&mut self) {
        let Some(pid) = self.gated_pid.take() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut status: libc::c_int = 0;
            // SAFETY: waitpid on our gated child.
            let ret = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if ret > 0 || ret < 0 {
                return;
            }
            if Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn prepare_gate_impl(&mut self) -> Result<(), String> {
        if self.gate_prepared {
            return Ok(());
        }
        match self.roundtrip("PREPARE") {
            Ok(r) if r.starts_with("GATE_READY ") => {
                self.gated_pid = r
                    .strip_prefix("GATE_READY ")
                    .and_then(|s| s.trim().parse::<i32>().ok());
                self.gate_prepared = true;
                Ok(())
            }
            Ok(r) => Err(format!("guardian PREPARE refused: {r}")),
            Err(e) => Err(e),
        }
    }
}

// ------------------------------------------------------------ selftest

fn proc_field(pid: i32, field: &str) -> Option<String> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm may contain spaces/parens; fields after the last ')'.
    let rest = text.rsplit_once(") ")?.1;
    let mut it = rest.split_whitespace();
    // rest[0] is field 3 (state); ppid is field 4.
    let _state = it.next()?;
    match field {
        "ppid" => it.next().map(str::to_string),
        _ => None,
    }
}

/// Isolated clone3-gate selftest (no agent, no CRIU): clones the
/// gated inert child into `cgroup_dir`, proves pidfd ownership
/// precedes gate release, parentage and cgroup placement, then
/// fast-stops and kills it via the pidfd. Returns report lines.
pub fn run_selftest(cgroup_dir: &Path) -> Result<Vec<String>, String> {
    let cgroup_file = File::open(cgroup_dir).map_err(|e| format!("opening cgroup dir: {e}"))?;
    if !cgroup_file
        .metadata()
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err("cgroup path is not a directory".into());
    }
    let child = clone3_only_gated(cgroup_file.as_raw_fd())?;
    let mut lines = vec![
        format!("SELFTEST_GATED_PID {}", child.pid),
        "SELFTEST_PIDFD_BEFORE_GATE 1".to_string(),
    ];
    // While gated (before any release): parentage + placement proof.
    // CLONE_PARENT makes the gated child a *sibling* of the guardian:
    // its ppid is the guardian's parent (the agent in production;
    // this selftest process's parent when run standalone), or the
    // guardian itself when it runs as PID 1.
    let me = std::process::id() as i32;
    let want_ppid = if me == 1 {
        1
    } else {
        // SAFETY: plain syscall.
        unsafe { libc::getppid() }
    };
    let ppid_ok = proc_field(child.pid, "ppid")
        .and_then(|s| s.parse::<i32>().ok())
        .map(|ppid| ppid == want_ppid)
        .unwrap_or(false);
    lines.push(format!("SELFTEST_PPID_OK {}", u8::from(ppid_ok)));
    let want_rel = cgroup_dir
        .strip_prefix("/sys/fs/cgroup")
        .map(|r| format!("/{}", r.to_string_lossy()))
        .unwrap_or_else(|_| cgroup_dir.to_string_lossy().into_owned());
    let cgroup_ok = fs::read_to_string(format!("/proc/{}/cgroup", child.pid))
        .map(|text| {
            text.lines().any(|l| {
                l.rsplit_once("::").map(|(_, p)| p == want_rel).unwrap_or(false)
            })
        })
        .unwrap_or(false);
    lines.push(format!("SELFTEST_CGROUP_OK {}", u8::from(cgroup_ok)));
    let alive_while_gated = !pidfd_exited(child.pidfd.as_raw_fd());
    lines.push(format!(
        "SELFTEST_ALIVE_WHILE_GATED {}",
        u8::from(alive_while_gated)
    ));
    child.abort().map_err(|e| format!("selftest abort: {e}"))?;
    lines.push("SELFTEST_FASTSTOP_KILL_OK 1".to_string());
    if ppid_ok && cgroup_ok && alive_while_gated {
        lines.push("SELFTEST_OK".to_string());
        Ok(lines)
    } else {
        Err(format!("selftest proof incomplete: {}", lines.join(" ")))
    }
}

/// Selftest entry: `restore-guardian-selftest <cgroup-dir>`.
pub fn selftest_entry() -> ! {
    let mut args = std::env::args_os();
    let _ = args.next();
    let _ = args.next();
    let Some(dir) = args.next() else {
        eprintln!("SELFTEST_USAGE restore-guardian-selftest <cgroup-dir>");
        std::process::exit(2);
    };
    if args.next().is_some() {
        eprintln!("SELFTEST_USAGE restore-guardian-selftest <cgroup-dir>");
        std::process::exit(2);
    }
    match run_selftest(Path::new(&dir)) {
        Ok(lines) => {
            for line in &lines {
                println!("{line}");
            }
            std::process::exit(0);
        }
        Err(e) => {
            eprintln!("SELFTEST_FAIL {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn pidfd_exit_observation_on_real_child() {
        // A normal short-lived child: pidfd must report exit, and
        // waitpid reaps it (proves the observation primitive the
        // guardian confirmations rely on).
        let mut child = std::process::Command::new("/bin/true")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn true");
        let pidfd = pidfd_open(child.id() as i32).expect("pidfd_open");
        let _ = child.wait();
        assert!(confirm_exited(pidfd.as_raw_fd(), Duration::from_secs(2)));
    }

    #[test]
    fn fast_stop_is_real_sigstop() {
        // Spawn a child that signals readiness then sleeps; SIGSTOP
        // via pidfd must freeze it (state T), SIGKILL must end it.
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let pid = child.id() as i32;
        let pidfd = pidfd_open(pid).expect("pidfd_open");
        fast_stop_pidfd(pidfd.as_raw_fd()).expect("fast stop");
        let mut state = String::new();
        for _ in 0..100 {
            if let Ok(s) = fs::read_to_string(format!("/proc/{pid}/stat"))
                && let Some(rest) = s.rsplit_once(") ")
            {
                state = rest.1.split_whitespace().next().unwrap_or("").to_string();
                if state == "T" {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(state, "T", "pidfd SIGSTOP must freeze the child");
        signal_pidfd(pidfd.as_raw_fd(), libc::SIGKILL).expect("kill");
        let _ = child.wait();
        assert!(confirm_exited(pidfd.as_raw_fd(), Duration::from_secs(2)));
    }

    #[test]
    fn gated_spawn_fails_closed_without_clone3() {
        // On this dev host (unprivileged, temp dir is not cgroupfs)
        // clone3 into the cgroup must fail closed with an error —
        // never a silent clone(2) fallback child. In a privileged
        // cgroupfs context it may succeed; then the full shape is
        // proven and cleaned up via pidfd.
        let dir = std::env::temp_dir().join(format!("kiri-m219-gate-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let cgroup_file = File::open(&dir).unwrap();
        match clone3_only_gated(cgroup_file.as_raw_fd()) {
            Ok(child) => {
                assert!(child.pid > 0);
                let ppid = proc_field(child.pid, "ppid")
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(-1);
                let me = std::process::id() as i32;
                let want = if me == 1 { 1 } else { unsafe { libc::getppid() } };
                assert_eq!(ppid, want, "CLONE_PARENT makes the gated child a sibling");
                assert!(!pidfd_exited(child.pidfd.as_raw_fd()), "gated child alive");
                child.abort().expect("abort gated child via pidfd");
                assert!(pidfd_exited(child.pidfd.as_raw_fd()));
            }
            Err(e) => {
                // Fail-closed is the required outcome here; the VM
                // selftest proves the success shape under root.
                assert!(!e.is_empty());
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guardian_protocol_over_socketpair() {
        // Drive the real guardian loop in-process over a socketpair:
        // ARM succeeds against a temp cgroup dir; PREPARE must be
        // either GATE_READY (privileged cgroupfs) or a clean ERR
        // (fail-closed, no fallback); ABORT/DISARM stay well-formed.
        let mut fds = [0; 2];
        // SAFETY: plain socketpair.
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        // SAFETY: fresh descriptors.
        let agent_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let guardian_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let handle = std::thread::spawn(move || {
            guardian_main(UnixStream::from(guardian_end))
        });
        let mut stream = UnixStream::from(agent_end);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let roundtrip = |stream: &mut UnixStream, line: &str| -> String {
            stream.write_all(line.as_bytes()).unwrap();
            stream.write_all(b"\n").unwrap();
            stream.flush().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut out = String::new();
            reader.read_line(&mut out).unwrap();
            out.trim().to_string()
        };
        let dir = std::env::temp_dir().join(format!("kiri-m219-guardian-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let r = roundtrip(&mut stream, &format!("ARM tok123 attempt-t {}", dir.display()));
        assert_eq!(r, "ARMED tok123");
        let r = roundtrip(&mut stream, "PREPARE");
        assert!(
            r.starts_with("GATE_READY ") || r.starts_with("ERR "),
            "PREPARE must gate or fail closed, got {r:?}"
        );
        let r = roundtrip(&mut stream, "ABORT");
        assert_eq!(r, "ABORTED");
        let r = roundtrip(&mut stream, "DISARM");
        assert_eq!(r, "BYE");
        let code = handle.join().expect("guardian thread");
        assert_eq!(code, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn selftest_on_non_cgroup_dir_fails_closed() {
        let dir = std::env::temp_dir().join(format!("kiri-m219-selftest-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        // Not a cgroupfs directory: clone3 must refuse (EINVAL) and
        // the selftest must report failure, never a false pass.
        // (Privileged cgroupfs success is proven in the VM.)
        match run_selftest(&dir) {
            Err(_) => {}
            Ok(lines) => {
                // If the host somehow accepts it (real cgroupfs),
                // the full proof lines must be present.
                assert!(lines.iter().any(|l| l == "SELFTEST_OK"), "{lines:?}");
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
