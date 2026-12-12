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
//!
//! M2.20 extension: `SPAWNCRIU` performs the production spawn —
//! the guardian receives the fresh pipe write ends (SCM_RIGHTS),
//! builds the RPC socketpair (client end to the agent *before*
//! clone), clone3s the gated CRIU launcher (same flags), reports
//! `(criu_pid, starttime)` to the agent, and only writes the gate
//! byte when the agent replies `RELEASE` (the agent registers
//! the pending exit first — C2). After the gate the launcher
//! makes `/` rprivate in its own mount namespace, optionally
//! forks a cgroup-escaping helper (test hook), chdirs to the
//! staging workdir, wires stdio (`/dev/null`, a log file), closes
//! everything except the inherit fds (11/12) and the RPC server
//! fd (45), and execs `criu swrk 45`.
//!
//! `ABORT` and agent-loss EOF then run the C3/C6 recovery in the
//! guardian: **pidfd SIGSTOP of CRIU is the literal first action**
//! (before any logging), then destination freeze, complete-census
//! discovery (destination members + CRIU subtree), pidfd-verified
//! kills, `cgroup.kill`, and fresh-census empty proof
//! (`restore_census::kill_and_prove`). The guardian stays alive
//! while the proof is inconclusive. `DISARMROOT` is the success
//! counterpart: kill only CRIU helpers outside the adopted root
//! tree and prove the tree clean before exiting.

use std::fs::{self, File};
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::io::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use kiri_proto::restore_prep;

use super::restore_census;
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

/// A gated child plus the guardian's ownership of it.
pub struct GatedChild {
    pub pid: i32,
    pidfd: OwnedFd,
    // Held so the gate stays closed until release: writing one
    // byte is the release (performed only after the pidfd is
    // stored and, for CRIU, the agent registered the pending exit).
    gate_write: OwnedFd,
}

impl GatedChild {
    /// SIGSTOP via pidfd — the fast-stop-first action.
    pub fn fast_stop(&self) {
        let _ = fast_stop_pidfd(self.pidfd.as_raw_fd());
    }

    pub fn pidfd_raw(&self) -> i32 {
        self.pidfd.as_raw_fd()
    }

    /// Releases the gate: the child proceeds past its gate read.
    pub fn release(&self) -> Result<(), String> {
        // SAFETY: one byte to our own pipe write end.
        let r = unsafe { libc::write(self.gate_write.as_raw_fd(), b"G".as_ptr().cast(), 1) };
        if r != 1 {
            return Err(format!("gate release: {}", io::Error::last_os_error()));
        }
        Ok(())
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
        gate_write,
    })
}

/// CRIU launcher parameters, pre-built as C strings in the parent
/// before clone3 (the child branch must not allocate).
pub struct CriuLauncher {
    criu_path: std::ffi::CString,
    workdir: std::ffi::CString,
    /// `<workdir>/criu-helper`: pid+starttime record the forked
    /// helper writes (agent kills it by identity at commit).
    helper_file: std::ffi::CString,
    /// Root cgroup `cgroup.procs` path for the test helper escape.
    root_procs: std::ffi::CString,
    helper: bool,
}

/// Clones the gated CRIU launcher with clone3 only (no fallback).
///
/// Fixed inherited descriptors in the child (set up by the caller
/// before this call, all non-CLOEXEC): 11/12 = fresh pipe write
/// ends for CRIU `inherit_fd`, 45 = RPC socketpair server end,
/// 48 = stdio log file. The child blocks on the gate pipe first;
/// after release it makes `/` rprivate, optionally forks the
/// escaping test helper, chdirs to `workdir`, wires stdio
/// (0=/dev/null, 1/2=48), closes everything except 0/1/2/11/12/45,
/// and execs `criu swrk 45` with argv[0]="criu".
///
/// # Safety
/// Single-threaded caller as with fork; the child branch performs
/// only raw syscalls and `_exit`/`execv`.
pub fn clone3_only_criu(cgroup_fd: i32, launcher: &CriuLauncher) -> Result<GatedChild, String> {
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
    // SAFETY: valid clone_args; single-threaded caller; clone3-only.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &args as *const CloneArgs,
            std::mem::size_of::<CloneArgs>(),
        )
    };
    if ret == 0 {
        // ---- child branch: gated CRIU launcher (never returns).
        // SAFETY: plain syscalls on our own descriptors; no alloc.
        unsafe {
            libc::close(gate_write);
            // Private propagation in this mount-namespace copy, so
            // CRIU's mounts never leak into the agent's namespace.
            let root = b"/\0".as_ptr().cast();
            if libc::mount(
                std::ptr::null(),
                root,
                std::ptr::null(),
                (libc::MS_REC | libc::MS_PRIVATE) as _,
                std::ptr::null(),
            ) != 0
            {
                libc::_exit(43);
            }
            let mut byte = [0u8; 1];
            if libc::read(gate_read, byte.as_mut_ptr().cast(), 1) != 1 {
                libc::_exit(44);
            }
            if launcher.helper {
                let h = libc::fork();
                if h == 0 {
                    // Record our identity first (pid + starttime
                    // for the agent's targeted kill after CRIU
                    // exits and we are reparented to the agent).
                    {
                        let hf = libc::open(launcher.helper_file.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, 0o644);
                        if hf >= 0 {
                            let mut buf = [0u8; 1024];
                            let sf = libc::open(b"/proc/self/stat\0".as_ptr().cast(), libc::O_RDONLY);
                            let mut start: u64 = 0;
                            if sf >= 0 {
                                let n = libc::read(sf, buf.as_mut_ptr().cast(), buf.len());
                                libc::close(sf);
                                if n > 0 {
                                    let text = &buf[..n as usize];
                                    // after last ") ": field 22 = token 19 (0-based post-comm)
                                    let mut i = text.len();
                                    while i > 2 && !(text[i - 2] == b')' && text[i - 1] == b' ') { i -= 1; }
                                    let mut idx = 0usize;
                                    let mut pos = i;
                                    while pos < text.len() && idx <= 19 {
                                        while pos < text.len() && text[pos] == b' ' { pos += 1; }
                                        let ts = pos;
                                        while pos < text.len() && text[pos] != b' ' { pos += 1; }
                                        if idx == 19 {
                                            let mut v: u64 = 0;
                                            for &c in &text[ts..pos] {
                                                if c.is_ascii_digit() { v = v * 10 + (c - b'0') as u64; }
                                            }
                                            start = v;
                                        }
                                        idx += 1;
                                    }
                                }
                            }
                            let mut msg = [0u8; 48];
                            let mut n = 0usize;
                            let mut put_num = |v: u64, msg: &mut [u8; 48], n: &mut usize| {
                                let mut digits = [0u8; 20];
                                let mut di = digits.len();
                                let mut x = v;
                                if x == 0 { di -= 1; digits[di] = b'0'; }
                                while x > 0 { di -= 1; digits[di] = b'0' + (x % 10) as u8; x /= 10; }
                                for d in &digits[di..] { msg[*n] = *d; *n += 1; }
                            };
                            put_num(libc::getpid() as u64, &mut msg, &mut n);
                            msg[n] = b' '; n += 1;
                            put_num(start, &mut msg, &mut n);
                            msg[n] = b'\n'; n += 1;
                            let _ = libc::write(hf, msg.as_ptr().cast(), n);
                            libc::close(hf);
                        }
                    }
                    // Test helper: escape the destination cgroup to
                    // the root cgroup, then sleep forever (the
                    // census/kill proof must find and kill it).
                    let f = libc::open(launcher.root_procs.as_ptr(), libc::O_WRONLY);
                    if f >= 0 {
                        let mut msg = [0u8; 16];
                        let pid = libc::getpid();
                        let mut n = 0usize;
                        let mut v = pid as u32;
                        // decimal pid + newline, no std formatting
                        let mut digits = [0u8; 10];
                        let mut di = digits.len();
                        if v == 0 {
                            di -= 1;
                            digits[di] = b'0';
                        }
                        while v > 0 {
                            di -= 1;
                            digits[di] = b'0' + (v % 10) as u8;
                            v /= 10;
                        }
                        for d in &digits[di..] {
                            msg[n] = *d;
                            n += 1;
                        }
                        msg[n] = b'\n';
                        n += 1;
                        let _ = libc::write(f, msg.as_ptr().cast(), n);
                        libc::close(f);
                    }
                    loop {
                        let ts = libc::timespec { tv_sec: 3600, tv_nsec: 0 };
                        libc::nanosleep(&ts, std::ptr::null_mut());
                    }
                }
                // Parent (launcher) continues to exec CRIU.
            }
            if libc::chdir(launcher.workdir.as_ptr()) != 0 {
                libc::_exit(45);
            }
            let dn = libc::open(b"/dev/null\0".as_ptr().cast(), libc::O_RDONLY);
            if dn >= 0 {
                libc::dup2(dn, 0);
                if dn > 2 {
                    libc::close(dn);
                }
            }
            libc::dup2(48, 1);
            libc::dup2(48, 2);
            // Close everything except stdio + 11/12 (inherit) + 45 (RPC).
            libc::close_range(3, 10, 0);
            libc::close_range(13, 44, 0);
            libc::close_range(46, u32::MAX, 0);
            let argv0 = b"criu\0".as_ptr().cast();
            let argv1 = b"swrk\0".as_ptr().cast();
            let argv2 = b"45\0".as_ptr().cast();
            let argv: [*const libc::c_char; 4] = [argv0, argv1, argv2, std::ptr::null()];
            libc::execv(launcher.criu_path.as_ptr(), argv.as_ptr());
            libc::_exit(127);
        }
    }
    // Parent branch.
    // SAFETY: gate_read is ours; the child holds its own copy.
    unsafe { libc::close(gate_read) };
    if ret < 0 {
        // SAFETY: we still own gate_write.
        unsafe { libc::close(gate_write) };
        return Err(format!("clone3 CRIU spawn refused: {}", io::Error::last_os_error()));
    }
    let pid = ret as i32;
    if pidfd_slot < 0 {
        // SAFETY: SIGKILL to our just-created gated child.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        // SAFETY: we still own gate_write.
        unsafe { libc::close(gate_write) };
        return Err("clone3 returned no pidfd for CRIU; gated child killed, refusing".into());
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
        gate_write,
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
    cgroup_path: std::path::PathBuf,
    cgroup_root: std::path::PathBuf,
    gated: Option<GatedChild>,
    /// The spawned CRIU process (also the gated child until it
    /// execs; kept separately once released).
    criu: Option<CriuSpawn>,
    /// Released CRIU launcher (its GatedChild) after gate release.
    criu_gate: Option<GatedChild>,
}

#[derive(Clone, Copy)]
struct CriuSpawn {
    pid: i32,
    starttime: u64,
}

/// Byte-wise line read (messages are tiny; byte-wise reads keep
/// SCM_RIGHTS message boundaries exact — no buffered over-read).
fn read_line_bytes(stream: &mut UnixStream, buf: &mut Vec<u8>) -> io::Result<usize> {
    let mut total = 0usize;
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => return Ok(total),
            Ok(_) => {
                total += 1;
                if byte[0] == b'\n' {
                    return Ok(total);
                }
                buf.push(byte[0]);
                if buf.len() > 1024 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "guardian line too long"));
                }
            }
            Err(e) => return Err(e),
        }
    }
}

fn write_line(stream: &mut UnixStream, line: &str) -> io::Result<()> {
    stream.write_all(line.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()
}

/// Sends one message with SCM_RIGHTS fds attached.
fn send_fds(stream: &UnixStream, payload: &[u8], fds: &[i32]) -> io::Result<()> {
    use std::mem::{size_of, zeroed};
    // SAFETY: msghdr/iovec/cmsg built over caller-owned buffers.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let mut cms_space = vec![0u8; libc::CMSG_SPACE((fds.len() * size_of::<i32>()) as u32) as usize];
        if !fds.is_empty() {
            msg.msg_control = cms_space.as_mut_ptr().cast();
            msg.msg_controllen = cms_space.len();
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN((fds.len() * size_of::<i32>()) as u32) as usize;
            let data = libc::CMSG_DATA(cmsg) as *mut i32;
            for (i, fd) in fds.iter().enumerate() {
                *data.add(i) = *fd;
            }
            msg.msg_controllen = (*cmsg).cmsg_len;
        }
        let r = libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL);
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Receives one message, returning its payload text (without a
/// trailing newline) and any passed fds.
fn recv_fds(stream: &UnixStream, max_fds: usize) -> io::Result<(String, Vec<OwnedFd>)> {
    use std::mem::{size_of, zeroed};
    // SAFETY: buffers sized for the bounded payload/control.
    unsafe {
        let mut buf = [0u8; 256];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let mut control = vec![0u8; libc::CMSG_SPACE((max_fds * size_of::<i32>()) as u32) as usize];
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len();
        let n = libc::recvmsg(stream.as_raw_fd(), &mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "guardian peer EOF"));
        }
        let payload = String::from_utf8_lossy(&buf[..n as usize]).trim_end_matches('\n').to_string();
        let mut fds = Vec::new();
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg) as *const i32;
                let count = ((*cmsg).cmsg_len - libc::CMSG_LEN(0) as usize) / size_of::<i32>();
                for i in 0..count {
                    // SAFETY: fresh descriptor from the kernel.
                    fds.push(OwnedFd::from_raw_fd(*data.add(i)));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        Ok((payload, fds))
    }
}

/// Clears FD_CLOEXEC on one of our descriptors (inheritable across
/// the launcher's exec).
fn set_inheritable(fd: i32) {
    // SAFETY: fcntl on our own descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD, 0);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        }
    }
}

/// Dup2 `src` onto fixed `dst` (via a high temp first when src is
/// itself low), clear CLOEXEC, drop src. Used to park the CRIU
/// launcher's fixed descriptors 11/12/45/48 without clobbering.
fn park_fd(src: OwnedFd, dst: i32) -> Result<(), String> {
    let raw = src.as_raw_fd();
    // SAFETY: dup2 on our own descriptors.
    unsafe {
        let tmp = libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 64);
        if tmp < 0 {
            return Err(format!("parking fd: {}", io::Error::last_os_error()));
        }
        if libc::dup2(tmp, dst) < 0 {
            libc::close(tmp);
            return Err(format!("parking fd onto {dst}: {}", io::Error::last_os_error()));
        }
        libc::close(tmp);
    }
    drop(src);
    set_inheritable(dst);
    Ok(())
}

/// Process starttime from /proc.
fn starttime_of(pid: i32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = text.rsplit_once(") ")?.1;
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// The C3 recovery sequence after the SIGSTOP fast-stop:
/// freeze destination, then the census kill proof. Returns
/// `(proven, killed_count)`. Logging happens only here — after
/// the first SIGSTOP syscall by construction at the call sites.
fn recovery_kill(st: &GuardianState) -> (bool, usize) {
    let criu = st.criu.map(|c| (c.pid, c.starttime));
    let _ = restore_census::freeze(&st.cgroup_path, true);
    let proof = restore_census::kill_and_prove(
        &st.cgroup_path,
        &st.cgroup_root,
        criu,
        None,
        Duration::from_secs(120),
    );
    (proof.proven, proof.killed)
}

/// Success-path helper cleanup: kill CRIU helpers outside the
/// adopted root tree and prove the tree clean.
fn helper_cleanup(st: &GuardianState, root: (i32, u64)) -> (bool, usize) {
    let criu = st.criu.map(|c| (c.pid, c.starttime));
    let proof = restore_census::kill_and_prove(
        &st.cgroup_path,
        &st.cgroup_root,
        criu,
        Some(root),
        Duration::from_secs(60),
    );
    (proof.proven, proof.killed)
}

/// The guardian command loop (also driven in-process by tests over a
/// socketpair). Returns the process exit code.
pub fn guardian_main(mut stream: UnixStream) -> i32 {
    let mut state: Option<GuardianState> = None;
    let mut line: Vec<u8> = Vec::with_capacity(256);
    loop {
        line.clear();
        let n = match read_line_bytes(&mut stream, &mut line) {
            Ok(0) | Err(_) => {
                // Agent lost (EOF/error). C3: the pidfd SIGSTOP is
                // the FIRST action — no logging, no allocation-heavy
                // work before it (the match arms above only read).
                if let Some(st) = &state {
                    if let Some(gate) = &st.criu_gate {
                        gate.fast_stop();
                    }
                    if let Some(child) = &st.gated {
                        child.fast_stop();
                    }
                }
                if let Some(st) = &state {
                    let (proven, killed) = recovery_kill(st);
                    eprintln!(
                        "kiri-init guardian: agent lost; recovery proven={proven} killed={killed}"
                    );
                    if !proven {
                        // Stay alive and keep retrying while the
                        // outcome is inconclusive (bounded by the
                        // unit stop, KillMode=mixed sweeps us).
                        loop {
                            let (p2, k2) = recovery_kill(st);
                            eprintln!(
                                "kiri-init guardian: recovery retry proven={p2} killed={k2}"
                            );
                            if p2 {
                                break;
                            }
                            std::thread::sleep(Duration::from_secs(5));
                        }
                    }
                }
                return 1;
            }
            Ok(n) => n,
        };
        let _ = n;
        let text = String::from_utf8_lossy(&line).trim_end().to_string();
        let mut parts = text.splitn(5, ' ');
        let cmd = parts.next().unwrap_or("").to_string();
        // SPAWNCRIU is multi-message (fds + ACK + RELEASE); handled
        // on its own path before the single-reply matches.
        if cmd == "SPAWNCRIU" {
            let (criu_path, workdir, helper) = (
                parts.next().unwrap_or(""),
                parts.next().unwrap_or(""),
                parts.next().unwrap_or("0"),
            );
            let (criu_path, workdir, helper) = (
                criu_path.to_string(),
                workdir.to_string(),
                helper == "1",
            );
            let reply = spawn_criu_cmd(&mut stream, &mut state, &criu_path, &workdir, helper);
            match reply {
                SpawnReply::Continue => continue,
                SpawnReply::Err(e) => {
                    if write_line(&mut stream, &format!("ERR {e}")).is_err() {
                        return 1;
                }
                    continue;
                }
                SpawnReply::PeerGone => {
                    if let Some(st) = &state {
                        if let Some(gate) = &st.criu_gate {
                            gate.fast_stop();
                        }
                        if let Some(child) = &st.gated {
                            child.fast_stop();
                        }
                        let (proven, killed) = recovery_kill(st);
                        eprintln!(
                            "kiri-init guardian: peer gone during spawn; proven={proven} killed={killed}"
                        );
                    }
                    return 1;
                }
            }
        }
        let mut parts = text.splitn(5, ' ');
        let _ = parts.next();
        let mut exit_after_reply = false;
        let reply: String = match cmd.as_str() {
            "ARM" => {
                match (parts.next(), parts.next(), parts.next(), parts.next()) {
                    (Some(token), Some(_attempt), Some(path), root) => {
                        if state.is_some() {
                            "ERR already armed".to_string()
                        } else {
                            match File::open(path) {
                                Ok(f) if f.metadata().map(|m| m.is_dir()).unwrap_or(false) => {
                                    let root = root
                                        .map(str::to_string)
                                        .unwrap_or_else(|| "/sys/fs/cgroup".to_string());
                                    state = Some(GuardianState {
                                        cgroup_fd: OwnedFd::from(f),
                                        cgroup_path: std::path::PathBuf::from(path),
                                        cgroup_root: std::path::PathBuf::from(root),
                                        gated: None,
                                        criu: None,
                                        criu_gate: None,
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
                    if st.gated.is_some() || st.criu_gate.is_some() {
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
            "ABORT" => match state.as_mut() {
                None => "ABORTED 0 1".to_string(),
                Some(st) => {
                    // C3: SIGSTOP via the CRIU pidfd FIRST (before
                    // freeze/census/logging/reply).
                    if let Some(gate) = &st.criu_gate {
                        gate.fast_stop();
                    }
                    if st.criu.is_some() {
                        let (proven, killed) = recovery_kill(st);
                        format!("ABORTED {killed} {}", u8::from(proven))
                    } else if let Some(child) = st.gated.take() {
                        // Fast-stop first inside abort(), before replies.
                        match child.abort() {
                            Ok(()) => "ABORTED 0 1".to_string(),
                            Err(e) => format!("ERR abort: {e}"),
                        }
                    } else {
                        "ABORTED 0 1".to_string()
                    }
                }
            },
            "DISARMROOT" => {
                let root_pid = parts.next().and_then(|s| s.parse::<i32>().ok());
                let root_start = parts.next().and_then(|s| s.parse::<u64>().ok());
                match (state.as_mut(), root_pid, root_start) {
                    (Some(st), Some(rp), Some(rs)) => {
                        if let Some(gate) = &st.criu_gate {
                            gate.fast_stop();
                        }
                        let (proven, killed) = helper_cleanup(st, (rp, rs));
                        if proven {
                            // Exit after the reply WITHOUT the EOF
                            // recovery path: the adopted tree is
                            // the agent's now (DISARMROOT success).
                            exit_after_reply = true;
                            format!("READY {killed}")
                        } else {
                            format!("ERR helper cleanup unproven: killed={killed}")
                        }
                    }
                    _ => "ERR malformed DISARMROOT".to_string(),
                }
            }
            "DISARM" => {
                if let Some(st) = state.as_mut() {
                    if st.criu.is_some() {
                        if let Some(gate) = &st.criu_gate {
                            gate.fast_stop();
                        }
                        let _ = recovery_kill(st);
                    } else if let Some(child) = st.gated.take() {
                        let _ = child.abort();
                    }
                }
                let _ = write_line(&mut stream, "BYE");
                return 0;
            }
            _ => "ERR unknown command".to_string(),
        };
        let write_ok = write_line(&mut stream, &reply).is_ok();
        if exit_after_reply && write_ok {
            return 0;
        }
        if !write_ok {
            // Peer vanished mid-reply: same fast-stop-first rule.
            if let Some(st) = &state {
                if let Some(gate) = &st.criu_gate {
                    gate.fast_stop();
                }
                if let Some(child) = &st.gated {
                    child.fast_stop();
                }
            }
            return 1;
        }
    }
}

enum SpawnReply {
    /// Spawn succeeded; already replied CRIUSTARTED.
    Continue,
    Err(String),
    PeerGone,
}

/// Handles one `SPAWNCRIU` command: receives the inherit fds,
/// sends the agent the RPC client end, waits for ACKRPC, clone3s
/// the gated CRIU launcher, reports CRIUPID, waits for RELEASE,
/// writes the gate byte, replies CRIUSTARTED.
fn spawn_criu_cmd(
    stream: &mut UnixStream,
    state: &mut Option<GuardianState>,
    criu_path: &str,
    workdir: &str,
    helper: bool,
) -> SpawnReply {
    let st = match state.as_mut() {
        Some(s) => s,
        None => return SpawnReply::Err("not armed".into()),
    };
    if st.criu.is_some() || st.criu_gate.is_some() {
        return SpawnReply::Err("gate already prepared".into());
    }
    // M2.19 preparation leaves the inert proof child gated in the
    // destination cgroup. The CRIU spawn replaces it: abort it now
    // (SIGSTOP-first via its pidfd; the agent's generic reaper
    // collects the zombie — SIGCHLD wakes the loop, and barriers
    // also skip zombies, so no census can confuse it).
    if let Some(inert) = st.gated.take() {
        if let Err(e) = inert.abort() {
            return SpawnReply::Err(format!("aborting inert proof child: {e}"));
        }
    }
    // 1. Inherit fds (fresh pipe write ends) from the agent.
    let (_payload, fds) = match recv_fds(stream, 2) {
        Ok(x) => x,
        Err(_) => return SpawnReply::PeerGone,
    };
    if fds.len() != 2 {
        return SpawnReply::Err(format!("expected 2 inherit fds, got {}", fds.len()));
    }
    // 2. RPC socketpair; server end parked on fd 45 for the child,
    //    client end to the agent BEFORE clone.
    let mut pair = [0; 2];
    // SAFETY: socketpair into a valid array.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    } != 0
    {
        return SpawnReply::Err(format!("rpc socketpair: {}", io::Error::last_os_error()));
    }
    // SAFETY: fresh descriptors.
    let rpc_client = unsafe { OwnedFd::from_raw_fd(pair[0]) };
    let rpc_server = unsafe { OwnedFd::from_raw_fd(pair[1]) };
    if let Err(e) = park_fd(rpc_server, 45) {
        return SpawnReply::Err(format!("parking rpc server: {e}"));
    }
    // Inherit pipe write ends parked on 11/12 (order: stdout,
    // stderr — the agent's CRIU request maps fd 11->stdout key,
    // 12->stderr key).
    let mut fds = fds;
    if let Err(e) = park_fd(fds.remove(0), 11) {
        return SpawnReply::Err(format!("parking stdout write end: {e}"));
    }
    if let Err(e) = park_fd(fds.remove(0), 12) {
        return SpawnReply::Err(format!("parking stderr write end: {e}"));
    }
    if send_fds(stream, b"RPCFD\n", &[rpc_client.as_raw_fd()]).is_err() {
        return SpawnReply::PeerGone;
    }
    drop(rpc_client);
    // 3. ACKRPC: the agent holds the RPC client end.
    let mut ack: Vec<u8> = Vec::new();
    match read_line_bytes(stream, &mut ack) {
        Ok(0) | Err(_) => return SpawnReply::PeerGone,
        Ok(_) => {}
    }
    if String::from_utf8_lossy(&ack).trim_end() != "ACKRPC" {
        return SpawnReply::Err("expected ACKRPC".into());
    }
    // 4. Stdio log file on fd 48 (CRIU stdout/stderr land here;
    //    the structured CRIU log is its own file via the request).
    let log_path = format!("{workdir}/criu-stdio.log");
    let log_file = match fs::OpenOptions::new().write(true).create(true).append(true).open(&log_path) {
        Ok(f) => f,
        Err(e) => return SpawnReply::Err(format!("criu stdio log: {e}")),
    };
    if let Err(e) = park_fd(log_file.into(), 48) {
        return SpawnReply::Err(format!("parking stdio log: {e}"));
    }
    // 5. clone3 the gated CRIU launcher (clone3-only, C4).
    let launcher = CriuLauncher {
        criu_path: match std::ffi::CString::new(criu_path) {
            Ok(c) => c,
            Err(_) => return SpawnReply::Err("criu path contains NUL".into()),
        },
        workdir: match std::ffi::CString::new(workdir) {
            Ok(c) => c,
            Err(_) => return SpawnReply::Err("workdir contains NUL".into()),
        },
        root_procs: std::ffi::CString::new("/sys/fs/cgroup/cgroup.procs").unwrap(),
        helper_file: match std::ffi::CString::new(format!("{workdir}/criu-helper")) {
            Ok(c) => c,
            Err(_) => return SpawnReply::Err("helper file path contains NUL".into()),
        },
        helper,
    };
    let child = match clone3_only_criu(st.cgroup_fd.as_raw_fd(), &launcher) {
        Ok(c) => c,
        Err(e) => return SpawnReply::Err(e),
    };
    let pid = child.pid;
    let starttime = match starttime_of(pid) {
        Some(s) => s,
        None => {
            let _ = child.abort();
            return SpawnReply::Err("CRIU child vanished before starttime read".into());
        }
    };
    st.criu = Some(CriuSpawn { pid, starttime });
    st.criu_gate = Some(child);
    // 6. Report identity; the agent registers the pending exit
    //    (C2) BEFORE we release the gate.
    if write_line(stream, &format!("CRIUPID {pid} {starttime}")).is_err() {
        return SpawnReply::PeerGone;
    }
    let mut rel: Vec<u8> = Vec::new();
    match read_line_bytes(stream, &mut rel) {
        Ok(0) | Err(_) => return SpawnReply::PeerGone,
        Ok(_) => {}
    }
    if String::from_utf8_lossy(&rel).trim_end() != "RELEASE" {
        return SpawnReply::Err("expected RELEASE".into());
    }
    if let Err(e) = st.criu_gate.as_ref().unwrap().release() {
        return SpawnReply::Err(e);
    }
    if write_line(stream, &format!("CRIUSTARTED {pid}")).is_err() {
        return SpawnReply::PeerGone;
    }
    SpawnReply::Continue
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
    /// CRIU pid/starttime once spawned; the exit is owned by the
    /// agent's PendingExits table (C2) until the restore machine
    /// consumes it — `reap_gated` must not waitpid it before then.
    criu_identity: Option<(i32, u64)>,
    criu_exit_consumed: bool,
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
        self.abort_counted().map(|_| ())
    }

    fn abort_counted(&mut self) -> Result<u32, String> {
        if self.disarmed {
            return Ok(0);
        }
        if self.stream.is_some() {
            let result = match self.roundtrip("ABORT") {
                Ok(r) if r.starts_with("ABORTED ") => {
                    let mut it = r.split_whitespace();
                    let _ = it.next();
                    let killed: u32 = it.next().and_then(|n| n.parse().ok()).unwrap_or(0);
                    let proven = it.next().map(|p| p == "1").unwrap_or(false);
                    self.gate_prepared = false;
                    if proven {
                        Ok(killed)
                    } else {
                        Err(format!("guardian ABORT unproven (killed={killed})"))
                    }
                }
                Ok(r) if r == "ABORTED" => {
                    self.gate_prepared = false;
                    Ok(0)
                }
                Ok(r) => Err(format!("guardian abort refused: {r}")),
                Err(e) => Err(e),
            };
            // Reap the inert gated child regardless of reply shape.
            // A spawned CRIU child is NOT reaped here: its exit is
            // owned by the agent's PendingExits (C2) until the
            // restore machine consumes it (see `reap_gated`).
            if self.criu_identity.is_none() {
                self.reap_gated();
            }
            result
        } else {
            Ok(0)
        }
    }

    fn spawn_criu(
        &mut self,
        criu_path: &str,
        workdir: &Path,
        helper: bool,
        inherit: (OwnedFd, OwnedFd),
    ) -> Result<(i32, u64, UnixStream), String> {
        GuardianClient::spawn_criu_impl(self, criu_path, workdir, helper, inherit)
    }

    fn release_gate(&mut self) -> Result<(), String> {
        let r = self.roundtrip("RELEASE")?;
        if r.starts_with("CRIUSTARTED") {
            Ok(())
        } else {
            Err(format!("guardian RELEASE refused: {r}"))
        }
    }

    fn disarm_success(&mut self, root_pid: i32, root_starttime: u64) -> Result<u32, String> {
        if self.disarmed {
            return Ok(0);
        }
        self.disarmed = true;
        let line = format!("DISARMROOT {root_pid} {root_starttime}");
        let killed = match self.roundtrip(&line) {
            Ok(r) if r.starts_with("READY ") => {
                r.strip_prefix("READY ")
                    .and_then(|n| n.trim().parse::<u32>().ok())
                    .unwrap_or(0)
            }
            Ok(r) => return Err(format!("guardian DISARMROOT refused: {r}")),
            Err(e) => return Err(e),
        };
        // The guardian exits after READY; drop our end and confirm.
        self.stream.take();
        self.wait_guardian_exit()
            .map_err(|e| format!("guardian did not exit after DISARMROOT: {e}"))?;
        Ok(killed)
    }

    fn note_criu_exit_consumed(&mut self) {
        self.criu_exit_consumed = true;
    }

    fn guardian_pid(&self) -> i32 {
        self.child_pid
    }

    fn guardian_pidfd_raw(&self) -> i32 {
        self.pidfd.as_raw_fd()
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
        cgroup_root: &Path,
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
            criu_identity: None,
            criu_exit_consumed: false,
        };
        let arm = format!(
            "ARM {token} {attempt_id} {} {}",
            cgroup_path.display(),
            cgroup_root.display()
        );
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
        cgroup_root: &Path,
    ) -> Result<Box<dyn GuardianHandle>, (String, String)> {
        // Arm only (handshake + cgroup fd). The preparation
        // transaction then calls prepare_gate() to prove the
        // clone3 gate now — a host that cannot clone3 with a pidfd
        // fails preparation closed, not restore time (C4).
        let client = Self::spawn_guardian(attempt_id, cgroup_path, cgroup_root)?;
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
        // A spawned CRIU child's exit belongs to the agent's
        // PendingExits until the restore machine consumes it;
        // waitpid-ing it here would steal the recorded outcome.
        if self.criu_identity.is_some() && !self.criu_exit_consumed {
            return;
        }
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

    /// Marks the CRIU exit consumed by the restore machine (C2
    /// take), allowing `reap_gated` to clear any zombie afterwards.
    pub fn note_criu_exit_consumed(&mut self) {
        self.criu_exit_consumed = true;
    }

    pub fn criu_identity(&self) -> Option<(i32, u64)> {
        self.criu_identity
    }

    fn spawn_criu_impl(
        &mut self,
        criu_path: &str,
        workdir: &Path,
        helper: bool,
        inherit: (OwnedFd, OwnedFd),
    ) -> Result<(i32, u64, UnixStream), String> {
        if self.criu_identity.is_some() {
            return Err("CRIU already spawned for this guardian".into());
        }
        let stream = self.stream.as_mut().ok_or("guardian channel closed")?;
        let line = format!(
            "SPAWNCRIU {criu_path} {} {}",
            workdir.display(),
            u8::from(helper)
        );
        stream
            .write_all(line.as_bytes())
            .and_then(|_| stream.write_all(b"\n"))
            .and_then(|_| stream.flush())
            .map_err(|e| format!("guardian SPAWNCRIU write: {e}"))?;
        send_fds(stream, b"INHERITFDS\n", &[inherit.0.as_raw_fd(), inherit.1.as_raw_fd()])
            .map_err(|e| format!("guardian inherit-fd send: {e}"))?;
        let (_payload, fds) = recv_fds(stream, 1).map_err(|e| format!("guardian RPC-fd receive: {e}"))?;
        if fds.len() != 1 {
            return Err(format!("expected 1 RPC fd from guardian, got {}", fds.len()));
        }
        let rpc = UnixStream::from(fds.into_iter().next().unwrap());
        stream
            .write_all(b"ACKRPC\n")
            .and_then(|_| stream.flush())
            .map_err(|e| format!("guardian ACKRPC write: {e}"))?;
        let reply = self.read_reply_line()?;
        let mut it = reply.split_whitespace();
        if it.next() != Some("CRIUPID") {
            return Err(format!("guardian spawn refused: {reply}"));
        }
        let pid: i32 = it.next().and_then(|v| v.parse().ok()).ok_or("CRIUPID missing pid")?;
        let starttime: u64 = it
            .next()
            .and_then(|v| v.parse().ok())
            .ok_or("CRIUPID missing starttime")?;
        self.criu_identity = Some((pid, starttime));
        self.gated_pid = Some(pid);
        self.gate_prepared = true;
        Ok((pid, starttime, rpc))
    }

    fn read_reply_line(&mut self) -> Result<String, String> {
        let stream = self.stream.as_mut().ok_or("guardian channel closed")?;
        let mut buf = Vec::with_capacity(128);
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(0) => return Err("guardian closed the channel".into()),
                Ok(_) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    buf.push(byte[0]);
                    if buf.len() > 512 {
                        return Err("guardian reply overlong".into());
                    }
                }
                Err(e) => return Err(format!("guardian read: {e}")),
            }
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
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

    #[test]
    fn fd_transfer_roundtrip_over_socketpair() {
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
        let a = unsafe { UnixStream::from_raw_fd(fds[0]) };
        let b = unsafe { UnixStream::from_raw_fd(fds[1]) };
        let (r, w) = {
            let mut pipe = [0i32; 2];
            assert_eq!(unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            // SAFETY: fresh descriptors.
            (
                unsafe { OwnedFd::from_raw_fd(pipe[0]) },
                unsafe { OwnedFd::from_raw_fd(pipe[1]) },
            )
        };
        send_fds(&a, b"HELLO\n", &[w.as_raw_fd()]).unwrap();
        let (payload, got) = recv_fds(&b, 1).unwrap();
        assert_eq!(payload, "HELLO");
        assert_eq!(got.len(), 1, "exactly one fd transferred");
        let got = got.into_iter().next().unwrap();
        // The received fd is the same pipe write end: writing via
        // it reaches the read end we kept.
        // SAFETY: write to our transferred pipe fd.
        assert_eq!(unsafe { libc::write(got.as_raw_fd(), b"x".as_ptr().cast(), 1) }, 1);
        let mut buf = [0u8; 1];
        // SAFETY: read from our pipe read end.
        assert_eq!(unsafe { libc::read(r.as_raw_fd(), buf.as_mut_ptr().cast(), 1) }, 1);
        assert_eq!(buf, [b'x']);
    }

    #[test]
    fn spawn_criu_transfers_rpc_fd_before_clone3() {
        // Real guardian child (re-exec of this test binary is NOT the
        // agent binary, so drive spawn_guardian via env override is
        // unavailable; instead exercise send_fds/recv_fds in the exact
        // production order over a stream socketpair: line, fd msg,
        // fd msg back — the sequence spawn_criu_impl performs.
        let mut fds = [0; 2];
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
        let a = unsafe { UnixStream::from_raw_fd(fds[0]) };
        let b = unsafe { UnixStream::from_raw_fd(fds[1]) };
        let mut mkpipe = || {
            let mut pipe = [0i32; 2];
            assert_eq!(unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            // SAFETY: fresh descriptors.
            unsafe { OwnedFd::from_raw_fd(pipe[1]) }
        };
        let w1 = mkpipe();
        let w2 = mkpipe();
        // Agent side: line then fd message (like spawn_criu_impl).
        use std::io::Write as _;
        let mut a2 = a.try_clone().unwrap();
        let w1raw = w1.as_raw_fd();
        let w2raw = w2.as_raw_fd();
        a2.write_all(b"SPAWNCRIU /bin/true /tmp 0\n").unwrap();
        send_fds(&a2, b"INHERITFDS\n", &[w1raw, w2raw]).unwrap();
        // Guardian side: byte-wise line read must not over-read the fd message.
        let mut b2 = b.try_clone().unwrap();
        let mut line: Vec<u8> = Vec::new();
        let n = read_line_bytes(&mut b2, &mut line).unwrap();
        assert!(n > 0);
        assert_eq!(String::from_utf8_lossy(&line), "SPAWNCRIU /bin/true /tmp 0");
        let (payload, got) = recv_fds(&b2, 2).unwrap();
        assert_eq!(payload, "INHERITFDS");
        assert_eq!(got.len(), 2, "guardian must receive both inherit fds");
        // Guardian side: send RPC fd back.
        let rpc = mkpipe();
        send_fds(&b2, b"RPCFD\n", &[rpc.as_raw_fd()]).unwrap();
        // Agent side: receive it (this is the production failure point).
        let (payload2, got2) = recv_fds(&a2, 1).unwrap();
        assert_eq!(payload2, "RPCFD");
        assert_eq!(got2.len(), 1, "agent must receive the RPC fd");
    }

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
        assert!(r.starts_with("ABORTED"), "counted abort reply, got {r:?}");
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
