//! Black-box tests of the real `kiri-init checkpoint-resume-watchdog`
//! process (M2.15.1): drives the compiled binary over its inherited
//! socketpair exactly as the agent does, including agent death
//! (channel close) during the stopped window. These prove process
//! independence (own session via setsid at spawn), identity pinning,
//! recovery SIGCONT through the real pidfd protocol, and clean
//! disarm — no CRIU involved (the VM harness covers real CRIU).

#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// (state, starttime, session) from `/proc/<pid>/stat`: post-comm
/// indices — state 0, ppid 1, pgrp 2, session 3, … starttime 19.
/// (Session post-comm index is 3.)
fn stat_row(pid: i32) -> (u8, u64, i32) {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let rest = text.rsplit_once(") ").unwrap().1;
    let f: Vec<&str> = rest.split(' ').collect();
    (
        f[0].as_bytes()[0],
        f[19].parse().unwrap(),
        f[3].parse().unwrap(),
    )
}

/// Spawns the real watchdog binary with one socketpair end on fd 3,
/// setsid (mirroring `WatchdogClient::spawn`). Returns the child and
/// the agent end (reader/writer halves of the same stream).
fn spawn_watchdog() -> (Child, UnixStream, BufReader<UnixStream>) {
    let (agent_end, watch_end) = UnixStream::pair().unwrap();
    agent_end
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let raw = watch_end.as_raw_fd();
    let exe = env!("CARGO_BIN_EXE_kiri-init");
    let mut cmd = Command::new(exe);
    cmd.arg("checkpoint-resume-watchdog")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    // SAFETY (test): async-signal-safe setsid/dup2/close in pre_exec.
    unsafe {
        cmd.pre_exec(move || {
            if unsafe { libc::setsid() } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if raw != 3 {
                if unsafe { libc::dup2(raw, 3) } < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                unsafe { libc::close(raw) };
                let flags = unsafe { libc::fcntl(3, libc::F_GETFD, 0) };
                if flags >= 0 {
                    unsafe { libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
                }
            }
            Ok(())
        });
    }
    let child = cmd.spawn().unwrap();
    drop(watch_end);
    let writer = agent_end.try_clone().unwrap();
    let reader = BufReader::new(agent_end);
    (child, writer, reader)
}

fn read_line(reader: &mut BufReader<UnixStream>) -> String {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("watchdog line");
    assert!(n > 0, "watchdog closed channel unexpectedly");
    line.trim_end_matches('\n').to_string()
}

fn wait_exit(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().unwrap() {
            Some(status) => return Some(status),
            None => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn stopped_sleep() -> (Child, i32, u64) {
    let child = Command::new("sleep").arg("30").spawn().unwrap();
    let pid = child.id() as i32;
    let (_, start, _) = stat_row(pid);
    // SAFETY: test-owned child.
    unsafe { libc::kill(pid, libc::SIGSTOP) };
    std::thread::sleep(Duration::from_millis(50));
    (child, pid, start)
}

fn hello(w: &mut UnixStream, token: &str, ckpt: &str, pid: i32, start: u64, agent: i32) {
    writeln!(
        w,
        "HELLO {token} {ckpt} {pid} {start} {agent} 60 /tmp/stage-{ckpt}/criu"
    )
    .unwrap();
    w.flush().unwrap();
}

#[test]
fn watchdog_process_recovers_tree_when_agent_channel_dies() {
    let (mut sleep, pid, start) = stopped_sleep();
    let me = std::process::id() as i32;
    assert_eq!(stat_row(pid).0, b'T');
    let (mut wd, mut agent, mut reader) = spawn_watchdog();
    let wd_pid = wd.id() as i32;
    // Independence at spawn: own session (setsid), session leader.
    let (_, _, wd_session) = stat_row(wd_pid);
    let (_, _, my_session) = stat_row(me);
    assert_eq!(wd_session, wd_pid, "watchdog must be a session leader");
    assert_ne!(
        wd_session, my_session,
        "watchdog must not share the agent session"
    );

    hello(&mut agent, "bblackbox1", "ckpt-blackbox1", pid, start, me);
    assert_eq!(read_line(&mut reader), "READY bblackbox1");

    // Agent death: both halves of the agent end close, no DISARM.
    drop(agent);
    drop(reader);
    let status =
        wait_exit(&mut wd, Duration::from_secs(15)).expect("watchdog must exit after recovery");
    assert!(status.success(), "watchdog recovery exit: {status}");
    // Same process identity, no longer stopped.
    let (state, now_start, _) = stat_row(pid);
    assert_eq!(now_start, start);
    assert_ne!(state, b'T');
    assert_ne!(state, b't');
    let _ = sleep.kill();
    let _ = sleep.wait();
}

#[test]
fn watchdog_process_disarms_cleanly_without_signalling() {
    let (mut sleep, pid, start) = stopped_sleep();
    let me = std::process::id() as i32;
    let (mut wd, mut agent, mut reader) = spawn_watchdog();
    hello(&mut agent, "bblackbox2", "ckpt-blackbox2", pid, start, me);
    assert_eq!(read_line(&mut reader), "READY bblackbox2");
    // DISARM without the verified-resumption record is refused.
    writeln!(agent, "DISARM bblackbox2").unwrap();
    agent.flush().unwrap();
    let refusal = read_line(&mut reader);
    assert!(refusal.starts_with("ERR"), "got: {refusal}");
    writeln!(agent, "RESUMED bblackbox2").unwrap();
    agent.flush().unwrap();
    assert_eq!(read_line(&mut reader), "RESUMED_OK bblackbox2");
    writeln!(agent, "DISARM bblackbox2").unwrap();
    agent.flush().unwrap();
    assert_eq!(read_line(&mut reader), "DISARMED bblackbox2");
    let status =
        wait_exit(&mut wd, Duration::from_secs(10)).expect("watchdog must exit after DISARM");
    assert!(status.success(), "{status}");
    // Disarmed: the stopped tree was left exactly as stopped.
    assert_eq!(stat_row(pid).0, b'T');
    // SAFETY: test-owned child.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        let mut st = 0;
        libc::waitpid(pid, &mut st, 0);
    }
    let _ = sleep.wait();
}

#[test]
fn watchdog_process_refuses_wrong_root_identity() {
    let (mut sleep, pid, start) = stopped_sleep();
    let me = std::process::id() as i32;
    let (mut wd, mut agent, mut reader) = spawn_watchdog();
    // Wrong starttime: arm must refuse (ERR) and exit nonzero —
    // a watchdog that cannot pin identity must never arm.
    hello(
        &mut agent,
        "bblackbox3",
        "ckpt-blackbox3",
        pid,
        start + 999,
        me,
    );
    let reply = read_line(&mut reader);
    assert!(reply.starts_with("ERR"), "expected refusal, got: {reply}");
    let status = wait_exit(&mut wd, Duration::from_secs(10)).expect("watchdog exits");
    assert!(!status.success(), "{status}");
    assert_eq!(stat_row(pid).0, b'T');
    // SAFETY: test-owned child.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        let mut st = 0;
        libc::waitpid(pid, &mut st, 0);
    }
    let _ = sleep.wait();
}

#[test]
fn watchdog_process_recovers_when_agent_dies_after_resumed_before_disarm() {
    // RESUMED is recorded, then the agent vanishes without DISARM:
    // the watchdog must still recover (resume_tree is idempotent)
    // and exit successfully — never strand the stopped tree.
    let (mut sleep, pid, start) = stopped_sleep();
    let me = std::process::id() as i32;
    let (mut wd, mut agent, mut reader) = spawn_watchdog();
    hello(&mut agent, "bblackbox4", "ckpt-blackbox4", pid, start, me);
    assert_eq!(read_line(&mut reader), "READY bblackbox4");
    writeln!(agent, "RESUMED bblackbox4").unwrap();
    agent.flush().unwrap();
    assert_eq!(read_line(&mut reader), "RESUMED_OK bblackbox4");
    drop(agent);
    drop(reader);
    let status =
        wait_exit(&mut wd, Duration::from_secs(15)).expect("watchdog must exit after recovery");
    assert!(status.success(), "watchdog recovery exit: {status}");
    let (state, now_start, _) = stat_row(pid);
    assert_eq!(now_start, start);
    assert_ne!(state, b'T');
    assert_ne!(state, b't');
    let _ = sleep.kill();
    let _ = sleep.wait();
}
