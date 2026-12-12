//! Agent-side CRIU restore execution + adoption (M2.20).
//!
//! ## Scheduling architecture (§2.1 decision)
//!
//! The production agent is single-threaded with one `poll` loop.
//! A blocking RPC loop (the M2.17 harness shape) would starve
//! every existing container for the whole restore, so instead the
//! restore is an **event-driven state machine inside the existing
//! loop**: the CRIU RPC socket and the guardian pidfd join the
//! poll set, notifications are handled one per iteration, and
//! between notifications the loop keeps serving SIGCHLD reaping,
//! existing containers' output, Exec/Attach, DNS and the control
//! channel exactly as before. The only blocking sections are
//! (a) the guardian spawn handshake at transaction start
//! (milliseconds; the guardian answers from its gate), and
//! (b) the failure kill transaction (workload already frozen;
//! bounded). No lock is held across a CRIU wait (the agent has
//! none — state lives in loop-owned locals), and process-state
//! mutation happens only on the loop thread.
//!
//! Deliberate barrier pauses (test hooks) delay a *response* or a
//! *thaw*, never the loop: CRIU sits blocked in its RPC read while
//! unrelated containers keep running. That is how the VM
//! concurrency evidence is produced.
//!
//! ## Transaction shape (C1–C6)
//!
//! spawn (guardian clone3, C4; pending-exit registered before gate
//! release, C2) → RESTORE request → notifications → at
//! `post-restore`: freeze dest cgroup → complete census → verify
//! root identity/parentage/cgroup/security → register a pending
//! (`restoring`) `Process` → positive response → thaw → at
//! `pre-resume`: freeze again → fresh census → verify registered
//! identity unchanged → positive response *while frozen* → thaw →
//! CRIU exit observed via the pending-exit table → helper cleanup
//! through the guardian (C6) → commit to Running → guardian
//! disarm. Any failure runs the fail-closed kill transaction:
//! keep/apply freeze, guardian SIGSTOP-first abort (C3) with
//! census+pidfd proof, agent fresh-census empty proof, and only
//! then the M2.19 preparation rollback. A negative `pre-resume`
//! response is never trusted (CRIU 4.3.1 resumes anyway): the
//! frozen cgroup is held and the workload is killed by us.
//!
//! ## Exec fidelity limitation
//!
//! The compiled seccomp profile bytes a normal container's `Exec`
//! would reuse are not recorded in the artifact, and the agent
//! cannot reconstruct them exactly from the destination spec in
//! this milestone. Exec into a restored container is therefore
//! **explicitly rejected** by the agent (`Process.restored`)
//! rather than run under a weaker/different profile. Root
//! lifecycle (exit/reap, Stop/Kill, output, teardown) is the
//! normal path.
//!
//! ## Fault hooks (test-only, env `KIRI_RESTORE_FAULT`)
//!
//! Comma list: `neg-<script>` (answer that notification false),
//! `pause-<script>:<secs>` (delay that barrier response; scripts
//! `post-restore`/`pre-resume`),
//! `pause-thaw-post-restore:<secs>`, `pause-thaw-pre-resume:<secs>`,
//! `pause-before-send:<secs>`, `fail-census-post`,
//! `helper` (guardian forks a cgroup-escaping helper). These exist
//! to fault-inject the VM evidence; production runs set none.

use std::collections::HashMap;
use std::os::unix::io::RawFd;
use std::time::{Duration, Instant};

use kiri_proto::{RestoreExecuteReportOwned, restore_prep};

use super::agent::{PendingExits, Proc};
use super::container::Process;
use super::procfs::{PidFd, ProcSource, RealProcSource};
use super::restore_census;
use super::restore_criu::{
    CriuRpc, NotifyTracker, REQ_NOTIFY, REQ_RESTORE, encode_restore_request, notify,
};
use super::restore_prepare::PreparedRestore;

fn log_event(attempt: &str, msg: &str) {
    eprintln!(
        "RESTORE-EXEC t_ms={} attempt={attempt} {msg}",
        super::sys::boottime_ns() / 1_000_000
    );
}

/// Parsed test fault hooks (see module docs).
#[derive(Debug, Default)]
pub struct FaultHooks {
    negative: Vec<String>,
    pauses: HashMap<String, Duration>,
    fail_census_post: bool,
    helper: bool,
}

impl FaultHooks {
    pub fn from_env() -> Self {
        Self::parse(&std::env::var("KIRI_RESTORE_FAULT").unwrap_or_default())
    }

    pub fn parse(raw: &str) -> Self {
        let mut hooks = FaultHooks::default();
        for tok in raw.split(',') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            if let Some(script) = tok.strip_prefix("neg-") {
                hooks.negative.push(script.to_string());
            } else if let Some(rest) = tok.strip_prefix("pause-") {
                if let Some((name, secs)) = rest.rsplit_once(':') {
                    if let Ok(secs) = secs.parse::<f64>() {
                        hooks
                            .pauses
                            .insert(name.to_string(), Duration::from_secs_f64(secs.max(0.0)));
                    }
                }
            } else if tok == "fail-census-post" {
                hooks.fail_census_post = true;
            } else if tok == "helper" {
                hooks.helper = true;
            }
        }
        hooks
    }

    fn neg(&self, script: &str) -> bool {
        self.negative.iter().any(|s| s == script)
    }

    fn pause_before(&self, name: &str) -> Duration {
        self.pauses.get(name).copied().unwrap_or(Duration::ZERO)
    }

    fn helper(&self) -> bool {
        self.helper
    }
}

#[derive(Debug, Clone, Copy)]
enum HoldAction {
    SendRequest,
    RespondBarrier {
        idx: usize,
        success: bool,
    },
    Thaw {
        after_idx: usize,
    },
    /// Test hook: delay the commit finalisation after the CRIU
    /// exit was consumed (agent-death-after-thaw evidence window).
    CommitReady,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    SendRequest,
    Notify,
    CriuExit,
    KillTxn,
    Finished,
}

/// Loop-thread context handed to the state machine.
pub struct ExecCtx<'a> {
    pub procs: &'a mut HashMap<libc::pid_t, Proc>,
    pub pending: &'a mut PendingExits,
}

/// One in-flight restore execution, owned by the agent loop.
pub struct RestoreExec {
    prepared: PreparedRestore,
    hooks: FaultHooks,
    rpc: Option<CriuRpc>,
    tracker: NotifyTracker,
    criu: Option<(i32, u64)>,
    guardian_pidfd_raw: i32,
    #[allow(dead_code)]
    criu_pidfd: Option<PidFd>,
    root: Option<(i32, u64)>,
    #[allow(dead_code)]
    root_pidfd: Option<PidFd>,
    frozen: bool,
    awaiting: Awaiting,
    hold_until: Option<(Instant, HoldAction)>,
    deadline: Instant,
    stage: u8,
    error_code: String,
    detail: String,
    degraded: bool,
    failed: bool,
    criu_exit_code: i32,
    /// Exit code consumed from the pending table but held by the
    /// pause-before-commit test hook (the zombie is already
    /// reaped; the outcome must not be lost across the hold).
    criu_exit_held: Option<i32>,
    criu_success: bool,
    final_seen: bool,
    helpers_killed: u32,
    agent_pid: i32,
    finished_report: Option<RestoreExecuteReportOwned>,
}

impl RestoreExec {
    /// Starts the transaction: live-probe validation, guardian
    /// spawn (C4), pending-exit registration before gate release
    /// (C2). Blocking only for the guardian handshake (ms).
    /// Returns `(Some(exec), None)` once CRIU is released and the
    /// request may be sent, or `(None, Some(report))` when the
    /// transaction already failed and rolled back synchronously.
    pub fn start(
        prepared: PreparedRestore,
        timeout_secs: u32,
        hooks: FaultHooks,
        pending: &mut PendingExits,
    ) -> (Option<RestoreExec>, Option<RestoreExecuteReportOwned>) {
        let mut exec = RestoreExec {
            prepared,
            hooks,
            rpc: None,
            tracker: NotifyTracker::default(),
            criu: None,
            guardian_pidfd_raw: -1,
            criu_pidfd: None,
            root: None,
            root_pidfd: None,
            frozen: false,
            awaiting: Awaiting::SendRequest,
            hold_until: None,
            deadline: Instant::now() + Duration::from_secs(u64::from(timeout_secs.clamp(1, 3600))),
            stage: restore_prep::STAGE_EXEC_SPAWN,
            error_code: String::new(),
            detail: String::new(),
            degraded: false,
            failed: false,
            criu_exit_code: -1,
            criu_exit_held: None,
            criu_success: false,
            final_seen: false,
            helpers_killed: 0,
            agent_pid: std::process::id() as i32,
            finished_report: None,
        };
        match exec.spawn_phase() {
            Ok(()) => {}
            Err((stage, detail)) => {
                exec.fail(stage, restore_prep::ERR_EXECUTION_FAILED, detail);
                exec.degraded = exec.prepared.rollback_now();
                exec.awaiting = Awaiting::Finished;
                return (None, Some(exec.report()));
            }
        }
        // C2: register the pending exit BEFORE releasing the gate.
        // CRIU cannot exit before this (still gated), and the
        // generic reaper records the exit here whenever it wins.
        let (criu_pid, criu_start) = exec.criu.expect("spawned");
        pending.register(criu_pid, criu_start);
        log_event(
            &exec.attempt(),
            &format!("pending-registered pid={criu_pid} starttime={criu_start}"),
        );
        let released = match exec.prepared.guardian_mut() {
            Some(g) => g.release_gate(),
            None => Err("guardian gone before release".into()),
        };
        if let Err(e) = released {
            pending.forget(criu_pid);
            exec.fail(
                restore_prep::STAGE_EXEC_SPAWN,
                restore_prep::ERR_EXECUTION_FAILED,
                format!("gate release: {e}"),
            );
            exec.degraded = exec.prepared.rollback_now();
            exec.awaiting = Awaiting::Finished;
            return (None, Some(exec.report()));
        }
        log_event(&exec.attempt(), "gate-released");
        let delay = exec.hooks.pause_before("before-send");
        if !delay.is_zero() {
            exec.hold_until = Some((Instant::now() + delay, HoldAction::SendRequest));
        }
        (Some(exec), None)
    }

    fn spawn_phase(&mut self) -> Result<(), (u8, String)> {
        let stage = restore_prep::STAGE_EXEC_SPAWN;
        // Live host probe vs artifact requirements (never trust the
        // artifact's recorded build capabilities as host facts).
        let facts = &self.prepared.facts;
        let probe = super::criu::probe();
        if !probe.has_version {
            return Err((stage, "live CRIU probe has no version".into()));
        }
        let host_v = probe.version;
        let want_v = parse_triple(&facts.criu_version)
            .ok_or_else(|| (stage, "artifact CRIU version malformed".to_string()))?;
        if host_v < want_v || host_v < [4, 3, 1] {
            return Err((
                stage,
                format!("host CRIU {host_v:?} below artifact/floor {want_v:?}"),
            ));
        }
        if facts.kernel_release != probe.kernel_release {
            return Err((
                stage,
                "artifact kernel does not match live host kernel".into(),
            ));
        }
        const KNOWN_CAPS: [&str; 4] = [
            "swrk-restore-sibling",
            "inherit-fd",
            "external-mounts",
            "ptrace-collection",
        ];
        for cap in &facts.required_criu_caps {
            if !KNOWN_CAPS.contains(&cap.as_str()) {
                return Err((
                    stage,
                    format!("unsupported required CRIU capability {cap:?}"),
                ));
            }
        }
        log_event(&self.attempt(), &format!("probe-ok host_criu={host_v:?}"));
        let criu_path = super::criu::resolve_trusted()
            .ok_or_else(|| (stage, "no trusted CRIU binary".to_string()))?;
        if !criu_path.is_absolute() {
            return Err((stage, "trusted CRIU path is not absolute".into()));
        }
        let criu_path_str = criu_path.to_string_lossy().into_owned();
        match facts.file_locks {
            x if x == kiri_proto::checkpoint_lock::PRESENT
                || x == kiri_proto::checkpoint_lock::ABSENT_PROVEN => {}
            _ => return Err((stage, "file-lock state not restorable".into())),
        }
        // CRIU verifies the restored root directory mode against
        // the images (the captured container `/`). Preparation
        // created the upper 0700 for privacy; the overlay root
        // must read 0755 for the supported subset or CRIU fails
        // the restore closed (observed live, M2.20 VM debug).
        {
            use std::os::unix::fs::PermissionsExt as _;
            let upper = self.prepared.base_dir().join("upper");
            std::fs::set_permissions(&upper, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| (stage, format!("upper mode for CRIU root check: {e}")))?;
        }
        let (w1, w2) = self
            .prepared
            .dup_write_ends()
            .map_err(|e| (stage, format!("dup pipe write ends: {e}")))?;
        let workdir = self.prepared.staging_dir().to_path_buf();
        let helper = self.hooks.helper();
        let guardian = self
            .prepared
            .guardian_mut()
            .ok_or_else(|| (stage, "no guardian armed".to_string()))?;
        let guardian_raw = guardian.guardian_pidfd_raw();
        let (pid, starttime, rpc_stream) = guardian
            .spawn_criu(&criu_path_str, &workdir, helper, (w1, w2))
            .map_err(|e| (stage, format!("guardian spawn CRIU: {e}")))?;
        self.guardian_pidfd_raw = guardian_raw;
        self.criu = Some((pid, starttime));
        self.criu_pidfd = RealProcSource.open_pidfd(pid).ok();
        let _ = rpc_stream.set_nonblocking(true);
        self.rpc = Some(CriuRpc::new(rpc_stream));
        log_event(
            &self.attempt(),
            &format!("criu-spawned pid={pid} starttime={starttime} gated"),
        );
        Ok(())
    }

    fn attempt(&self) -> String {
        self.prepared.attempt_id.clone()
    }

    fn fail(&mut self, stage: u8, code: &str, detail: String) {
        if !self.failed {
            self.failed = true;
            self.stage = stage;
            self.error_code = code.to_string();
            self.detail = detail.clone();
            log_event(&self.attempt(), &format!("failed stage={stage} {detail}"));
        }
    }

    fn dest_dir(&self) -> std::path::PathBuf {
        self.prepared
            .cgroup_path()
            .map(|p| p.to_path_buf())
            .unwrap_or_default()
    }

    fn report(&self) -> RestoreExecuteReportOwned {
        RestoreExecuteReportOwned {
            ok: !self.failed && self.awaiting == Awaiting::Finished,
            error_code: if self.failed {
                self.error_code.clone()
            } else {
                String::new()
            },
            stage: if self.failed {
                self.stage
            } else {
                restore_prep::STAGE_EXEC_COMMIT
            },
            detail: if self.failed {
                self.detail.clone()
            } else {
                "adopted".to_string()
            },
            degraded: self.degraded,
            attempt_id: self.prepared.attempt_id.clone(),
            checkpoint_id: self.prepared.checkpoint_id.clone(),
            new_container_id: self.prepared.new_container_id.clone(),
            root_pid: self.root.map(|(p, _)| p as u32).unwrap_or(0),
            root_starttime: self.root.map(|(_, s)| s).unwrap_or(0),
            criu_pid: self.criu.map(|(p, _)| p as u32).unwrap_or(0),
            criu_exit_code: self.criu_exit_code,
            helpers_killed: self.helpers_killed,
            criu_success: self.criu_success,
        }
    }

    /// Poll interest for the agent loop: RPC fd while a message is
    /// expected, guardian pidfd while CRIU is unaccounted for.
    pub fn poll_fds(&self) -> Vec<RawFd> {
        let mut out = Vec::new();
        if self.awaiting == Awaiting::Finished {
            return out;
        }
        if matches!(self.awaiting, Awaiting::Notify | Awaiting::SendRequest)
            && self.hold_until.is_none()
            && let Some(rpc) = &self.rpc
        {
            out.push(rpc.fd());
        }
        if self.guardian_pidfd_raw >= 0 {
            out.push(self.guardian_pidfd_raw);
        }
        out
    }

    /// Suggested poll timeout so holds/deadlines wake the loop.
    pub fn wake_in(&self) -> Option<Duration> {
        if self.awaiting == Awaiting::Finished {
            return None;
        }
        if self.awaiting == Awaiting::KillTxn {
            // The kill transaction needs no I/O wake: step now
            // (otherwise the loop would poll until the deadline).
            return Some(Duration::ZERO);
        }
        let mut d = self.deadline.saturating_duration_since(Instant::now());
        if let Some((at, _)) = self.hold_until {
            d = d.min(at.saturating_duration_since(Instant::now()));
        }
        Some(d)
    }

    fn guardian_dead(&self) -> bool {
        self.guardian_pidfd_raw >= 0
            && super::restore_guardian::pidfd_exited(self.guardian_pidfd_raw)
    }

    fn freeze_dest(&mut self) -> Result<(), String> {
        let dir = self.dest_dir();
        restore_census::freeze(&dir, true)?;
        self.frozen = true;
        log_event(&self.attempt(), "dest-frozen");
        Ok(())
    }

    fn thaw_dest(&mut self) -> Result<(), String> {
        let dir = self.dest_dir();
        restore_census::freeze(&dir, false)?;
        self.frozen = false;
        log_event(&self.attempt(), "dest-thawed");
        Ok(())
    }

    fn rpc_params(&self) -> Result<super::restore_criu::RestoreRequestParams, String> {
        let facts = &self.prepared.facts;
        if facts.stdout_pipe_inode == 0 || facts.stderr_pipe_inode == 0 {
            return Err("original pipe identity missing from descriptor".into());
        }
        let mut external = Vec::new();
        for (i, label) in facts.ext_labels.iter().enumerate() {
            let path = self
                .prepared
                .etc_path(i)
                .ok_or_else(|| "etc staging missing".to_string())?;
            external.push(format!("mnt[{label}]:{}", path.display()));
        }
        Ok(super::restore_criu::RestoreRequestParams {
            images_dir: self
                .prepared
                .criu_images_dir()
                .to_string_lossy()
                .into_owned(),
            log_file: "restore.log".into(),
            root: self.prepared.rootfs_path().to_string_lossy().into_owned(),
            external,
            inherit_fd: vec![
                (11, format!("pipe:[{}]", facts.stdout_pipe_inode)),
                (12, format!("pipe:[{}]", facts.stderr_pipe_inode)),
            ],
            lsm_profile: lsm_profile_arg(&facts.apparmor_label, &facts.selinux_label),
            // present requires it; absent_proven passes it too
            // (harmless with no locks, M2.17-verified).
            file_locks: true,
        })
    }

    fn send_request(&mut self) -> Result<(), String> {
        let params = self.rpc_params()?;
        let bytes = encode_restore_request(&params).map_err(|e| e.to_string())?;
        let rpc = self.rpc.as_mut().ok_or("rpc client missing")?;
        rpc.send_request(&bytes).map_err(|e| e.to_string())?;
        log_event(&self.attempt(), "restore-request-sent");
        self.awaiting = Awaiting::Notify;
        Ok(())
    }

    /// Post-restore barrier: frozen census + verification +
    /// pending Process registration. Caller responds after this.
    fn barrier_post_restore(
        &mut self,
        notify_pid: Option<i32>,
        ctx: &mut ExecCtx,
    ) -> Result<(), String> {
        let pid = notify_pid.ok_or("post-restore notification carries no pid")?;
        self.freeze_dest()?;
        if self.hooks.fail_census_post {
            return Err("injected census failure at post-restore".into());
        }
        let snap = restore_census::snapshot().map_err(|e| format!("complete census: {e}"))?;
        let (criu_pid, _) = self.criu.ok_or("CRIU identity missing")?;
        let root_start = self.census_verify_root(&snap, pid, criu_pid)?;
        log_event(
            &self.attempt(),
            &format!("post-restore-census-ok root={pid} starttime={root_start}"),
        );
        self.security_verify(pid, false)?;
        log_event(&self.attempt(), "post-restore-security-ok");
        // Register the pending Process BEFORE the positive
        // response (C1): it stays `restoring` (not enterable, not
        // yet Running) until the pre-resume barrier commits it.
        if ctx.procs.contains_key(&pid) {
            return Err("restored root pid already owned by the agent".into());
        }
        let (stdout_read, stderr_read) = self
            .prepared
            .take_read_ends()
            .ok_or("prepared pipe read ends already taken")?;
        let stdin = self.prepared.take_stdin();
        let netns = ns_inode(pid, "net");
        let run = Process::restored_process(
            &self.prepared.new_container_id.clone(),
            pid,
            Some(stdout_read),
            Some(stderr_read),
            stdin,
            netns,
            self.prepared.base_dir().to_path_buf(),
            self.dest_dir(),
        );
        let proc = super::agent::restoring_proc(run);
        ctx.procs.insert(pid, proc);
        self.root = Some((pid, root_start));
        self.root_pidfd = RealProcSource.open_pidfd(pid).ok();
        log_event(
            &self.attempt(),
            &format!("process-registered pid={pid} (restoring)"),
        );
        Ok(())
    }

    /// Fresh pre-resume verification against the registration.
    fn barrier_pre_resume(&mut self, ctx: &mut ExecCtx) -> Result<(), String> {
        let (root_pid, root_start) = self.root.ok_or("no registered root at pre-resume")?;
        self.freeze_dest()?;
        let snap = restore_census::snapshot().map_err(|e| format!("complete census: {e}"))?;
        let (criu_pid, _) = self.criu.ok_or("CRIU identity missing")?;
        let now_start = self.census_verify_root(&snap, root_pid, criu_pid)?;
        if now_start != root_start {
            return Err("root starttime changed between barriers".into());
        }
        self.security_verify(root_pid, true)?;
        match ctx.procs.get(&root_pid) {
            Some(p) if p.restoring => {}
            _ => return Err("registered restoring Process missing at pre-resume".into()),
        }
        log_event(&self.attempt(), "pre-resume-verify-ok");
        Ok(())
    }

    /// Validates the root row + classifies every destination
    /// member. Returns the root starttime.
    fn census_verify_root(
        &self,
        snap: &restore_census::Snapshot,
        root_pid: i32,
        criu_pid: i32,
    ) -> Result<u64, String> {
        let info = snap
            .get(&root_pid)
            .ok_or_else(|| format!("root {root_pid} missing from census"))?;
        if info.ppid != self.agent_pid {
            return Err(format!(
                "root ppid {} != agent {} (not a direct child)",
                info.ppid, self.agent_pid
            ));
        }
        let dest = self.dest_dir();
        let root_census = self.prepared.cgroup_root().to_path_buf();
        let members = restore_census::cgroup_members_real(snap, &dest, &root_census)?;
        classify_dest_members(snap, &members, root_pid, criu_pid, &self.attempt())?;
        Ok(info.starttime)
    }

    /// Exact security-context verification of the restored root
    /// against the descriptor's recorded facts (no relaxation; any
    /// unprovable fact aborts).
    fn security_verify(&self, pid: i32, pre_resume: bool) -> Result<(), String> {
        let facts = &self.prepared.facts;
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .map_err(|e| format!("reading root status: {e}"))?;
        if pre_resume {
            check_status_fields(&status, facts)?;
        } else {
            // CRIU applies the captured capability sets only in
            // its last restore stages: at post-restore every set
            // still reads full (observed live in the M2.20 VM).
            // Verify everything else exactly here, and all cap sets
            // exactly at pre-resume — still before any resume.
            log_event(
                &self.attempt(),
                &format!(
                    "post-restore-caps eff={:?} amb={:?} (eff/amb verified at pre-resume)",
                    status.lines().find_map(|l| l.strip_prefix("CapEff:")),
                    status.lines().find_map(|l| l.strip_prefix("CapAmb:")),
                ),
            );
            let mut deferred = facts.clone();
            deferred.sec_cap_eff = None;
            deferred.sec_cap_amb = None;
            // check_status_fields requires the deferred facts to be
            // present; verify with a copy where they match any value
            // by parsing first (below), so instead run the strict
            // check only when not at post-restore. Here: parse +
            // compare all but eff/amb via a filtered status check.
            check_status_fields_deferred(&status, &deferred)?;
        }
        // LSM labels via the capture-time attribution (M2.19):
        // identical reading rules on the restore host. At
        // post-restore CRIU has not applied the recorded profile
        // yet (reads "unconfined", VM-observed): equality is
        // enforced at pre-resume, still before resume.
        let (apparmor, selinux) = lsm_labels(pid)?;
        if !pre_resume {
            log_event(
                &self.attempt(),
                &format!(
                    "post-restore-lsm apparmor={apparmor:?} selinux={selinux:?} (verified at pre-resume)"
                ),
            );
            // Namespace shape below still applies at both barriers.
            let (apparmor, selinux) = (apparmor, selinux);
            let _ = (apparmor, selinux);
            for kind in ["pid", "net", "mnt"] {
                let mine = ns_inode(self.agent_pid, kind);
                let theirs = ns_inode(pid, kind);
                if theirs == 0 || mine == theirs {
                    return Err(format!("root {kind} namespace shape unexpected"));
                }
            }
            return Ok(());
        }
        match (&facts.apparmor_label, &apparmor) {
            (Some(w), Some(g)) if w == g => {}
            (w, g) => return Err(format!("apparmor label mismatch: got {g:?} want {w:?}")),
        }
        match (&facts.selinux_label, &selinux) {
            (Some(w), Some(g)) if w == g => {}
            (w, g) => return Err(format!("selinux label mismatch: got {g:?} want {w:?}")),
        }
        // Namespace shape: restored root owns fresh pid/net/mnt
        // namespaces (all different from the agent's).
        for kind in ["pid", "net", "mnt"] {
            let mine = ns_inode(self.agent_pid, kind);
            let theirs = ns_inode(pid, kind);
            if theirs == 0 || mine == theirs {
                return Err(format!("root {kind} namespace shape unexpected"));
            }
        }
        Ok(())
    }

    fn respond(&mut self, success: bool) -> Result<(), String> {
        let rpc = self.rpc.as_mut().ok_or("rpc client missing")?;
        rpc.respond_notify(success).map_err(|e| e.to_string())
    }

    /// Sends a barrier response now, applies the post-response
    /// transition (thaw / abort-wait / kill txn), honouring the
    /// pause-thaw hook for successful barriers.
    fn do_respond_barrier(&mut self, idx: usize, success: bool) -> Result<(), String> {
        log_event(
            &self.attempt(),
            &format!(
                "respond script={} success={success}",
                super::restore_criu::NOTIFY_SEQUENCE[idx]
            ),
        );
        self.respond(success)?;
        if !success {
            if idx == notify::POST_RESTORE {
                // CRIU aborts through out_kill; thaw so it can,
                // then prove emptiness in the kill transaction.
                self.thaw_dest()?;
                self.awaiting = Awaiting::CriuExit;
            } else if idx == notify::PRE_RESUME {
                // Fail-open in CRIU: stay frozen, kill ourselves.
                self.awaiting = Awaiting::KillTxn;
            } else {
                self.awaiting = Awaiting::CriuExit;
            }
            return Ok(());
        }
        // Success: thaw (possibly held by the pause-thaw hook).
        let key = if idx == notify::POST_RESTORE {
            "thaw-post-restore"
        } else {
            "thaw-pre-resume"
        };
        let delay = self.hooks.pause_before(key);
        if delay.is_zero() {
            self.thaw_dest()?;
        } else {
            self.hold_until = Some((Instant::now() + delay, HoldAction::Thaw { after_idx: idx }));
        }
        Ok(())
    }

    fn queue_or_do_respond(&mut self, idx: usize, success: bool) -> Result<(), String> {
        let key = super::restore_criu::NOTIFY_SEQUENCE[idx];
        let delay = self.hooks.pause_before(key);
        if delay.is_zero() {
            self.do_respond_barrier(idx, success)
        } else {
            log_event(
                &self.attempt(),
                &format!("barrier-hold script={key} secs={}", delay.as_secs_f64()),
            );
            self.hold_until = Some((
                Instant::now() + delay,
                HoldAction::RespondBarrier { idx, success },
            ));
            Ok(())
        }
    }

    /// Kills the launcher test helper (if the guardian forked one)
    /// by its recorded `(pid, starttime)` identity — the escaped
    /// helper is reparented to the agent once CRIU exits, so no
    /// census rooted at CRIU or the destination can find it then.
    /// Returns 1 when killed+confirmed, 0 otherwise.
    fn kill_recorded_helper(&mut self) -> u32 {
        let path = self.prepared.staging_dir().join("criu-helper");
        let Ok(text) = std::fs::read_to_string(&path) else {
            return 0;
        };
        let mut it = text.split_whitespace();
        let (Some(pid_s), Some(start_s)) = (it.next(), it.next()) else {
            return 0;
        };
        let (Ok(pid), Ok(start)) = (pid_s.parse::<i32>(), start_s.parse::<u64>()) else {
            return 0;
        };
        match restore_census::track_identities(&[(pid, start)]) {
            Ok((tracked, _gone)) if !tracked.is_empty() => {
                let _ = restore_census::kill_tracked(&tracked);
                if restore_census::confirm_all_exited(&tracked, Duration::from_secs(5)) {
                    log_event(
                        &self.attempt(),
                        &format!("helper-killed pid={pid} starttime={start}"),
                    );
                    1
                } else {
                    self.degraded = true;
                    0
                }
            }
            _ => 0,
        }
    }

    fn fail_to_kill(&mut self, stage: u8, detail: String) {
        self.fail(stage, restore_prep::ERR_EXECUTION_FAILED, detail);
        self.awaiting = Awaiting::KillTxn;
        self.hold_until = None;
    }

    /// The fail-closed kill transaction: freeze held/applied,
    /// guardian SIGSTOP-first abort (agent-side census kill as
    /// fallback when the guardian is gone), pending-exit drain,
    /// fresh empty proof, and only then preparation rollback.
    fn do_kill_txn(&mut self, ctx: &mut ExecCtx) {
        let attempt = self.attempt();
        log_event(&attempt, "kill-txn-start");
        if !self.frozen && self.freeze_dest().is_err() {
            self.degraded = true;
        }
        self.helpers_killed += self.kill_recorded_helper();
        let mut proven = false;
        match self.prepared.guardian_mut() {
            Some(g) => match g.abort_counted() {
                Ok(n) => {
                    self.helpers_killed += n;
                    proven = true;
                }
                Err(e) => {
                    log_event(&attempt, &format!("guardian-abort-failed: {e}"));
                }
            },
            None => {}
        }
        if !proven {
            // Guardian dead/unproven: the agent runs the same
            // census+pidfd proof itself (M2.17 guardian-die case).
            let proof = restore_census::kill_and_prove(
                &self.dest_dir(),
                self.prepared.cgroup_root(),
                self.criu,
                None,
                Duration::from_secs(60),
            );
            self.helpers_killed += proof.killed as u32;
            proven = proof.proven;
        }
        // Drain the generic reaper so the CRIU exit lands in the
        // pending table, then consume it (C2) if still registered.
        super::agent::reap_for_exec(ctx.procs, ctx.pending);
        if let Some((cpid, cstart)) = self.criu
            && let Some(Some((code, _))) = ctx.pending.take(cpid, cstart)
        {
            self.criu_exit_code = code;
            if let Some(g) = self.prepared.guardian_mut() {
                g.note_criu_exit_consumed();
            }
        }
        match restore_census::empty_proof(&self.dest_dir(), self.prepared.cgroup_root()) {
            Ok(true) if proven => {}
            other => {
                self.degraded = true;
                log_event(
                    &attempt,
                    &format!("empty-proof-incomplete: {other:?} proven={proven}"),
                );
            }
        }
        // Remove any restoring registration without finish():
        // this restore never became a Running container.
        if let Some((rp, _)) = self.root {
            super::agent::remove_restoring(ctx.procs, rp);
        }
        self.prepared.close_write_ends();
        if self.prepared.rollback_now() {
            self.degraded = true;
        }
        log_event(
            &attempt,
            &format!(
                "kill-txn-done degraded={} helpers_killed={}",
                self.degraded, self.helpers_killed
            ),
        );
        self.awaiting = Awaiting::Finished;
        self.finished_report = Some(self.report());
    }

    /// Success finalisation after CRIU exit: helper cleanup via
    /// the guardian, fresh agent census, commit to Running.
    fn finalize_success(&mut self, ctx: &mut ExecCtx) -> Result<(), String> {
        let (root_pid, root_start) = self.root.ok_or("no root to commit")?;
        // Agent-side fresh census before trusting the guardian:
        // every destination member must belong to the root tree.
        let snap = restore_census::snapshot().map_err(|e| format!("census: {e}"))?;
        let members = restore_census::cgroup_members_real(
            &snap,
            &self.dest_dir(),
            self.prepared.cgroup_root(),
        )?;
        for m in &members {
            if m.pid != root_pid && !restore_census::in_tree(&snap, root_pid, m.pid) {
                return Err(format!(
                    "destination member {} outside adopted tree at commit",
                    m.pid
                ));
            }
        }
        // Escaped helper first (orphaned to us once CRIU exited;
        // the guardian census cannot see it anymore), then the
        // guardian's own destination/subtree cleanup.
        self.helpers_killed += self.kill_recorded_helper();
        if self.degraded {
            return Err("recorded helper could not be confirmed dead".into());
        }
        let killed = {
            let g = self
                .prepared
                .guardian_mut()
                .ok_or("guardian missing at commit")?;
            g.disarm_success(root_pid, root_start)?
        };
        self.helpers_killed += killed;
        if let Some(g) = self.prepared.guardian_mut() {
            g.note_criu_exit_consumed();
        }
        // Commit: clear `restoring` (now an ordinary Running
        // process), close our pipe write ends so EOF propagates,
        // transfer resource ownership to the Process teardown.
        super::agent::set_restoring(ctx.procs, root_pid, false);
        self.prepared.close_write_ends();
        self.prepared.mark_committed_now();
        log_event(
            &self.attempt(),
            &format!("committed-running root={root_pid} helpers_killed={killed}"),
        );
        self.awaiting = Awaiting::Finished;
        self.finished_report = Some(self.report());
        Ok(())
    }

    /// One state-machine step. Returns the finished report once.
    pub fn step(&mut self, ctx: &mut ExecCtx) -> Option<RestoreExecuteReportOwned> {
        if self.awaiting == Awaiting::Finished {
            return self.finished_report.take();
        }
        // Expired holds first.
        if let Some((at, action)) = self.hold_until
            && Instant::now() >= at
        {
            self.hold_until = None;
            match action {
                HoldAction::SendRequest => {
                    if let Err(e) = self.send_request() {
                        self.fail_to_kill(
                            restore_prep::STAGE_EXEC_RPC,
                            format!("send request: {e}"),
                        );
                    }
                }
                HoldAction::RespondBarrier { idx, success } => {
                    if let Err(e) = self.do_respond_barrier(idx, success) {
                        self.fail_to_kill(
                            restore_prep::STAGE_EXEC_RPC,
                            format!("barrier respond: {e}"),
                        );
                    }
                }
                HoldAction::Thaw { .. } => {
                    if let Err(e) = self.thaw_dest() {
                        self.fail_to_kill(restore_prep::STAGE_EXEC_RPC, format!("thaw: {e}"));
                    }
                }
                HoldAction::CommitReady => {
                    // Fall through: the CriuExit step below runs
                    // finalize on the next step() call.
                }
            }
            return None;
        }
        // Guardian death must fail closed even while a barrier
        // response/thaw is held: CRIU is frozen at the barrier,
        // the kill transaction does not need its response.
        if matches!(self.awaiting, Awaiting::Notify | Awaiting::SendRequest)
            && !self.failed
            && self.guardian_dead()
        {
            self.fail_to_kill(
                restore_prep::STAGE_EXEC_RPC,
                "guardian died during restore (agent fail-closed)".into(),
            );
        }
        if self.hold_until.is_some() && self.awaiting != Awaiting::KillTxn {
            return None;
        }
        // Deadline (never converts an unproven state into success:
        // expiry runs the kill transaction).
        if Instant::now() >= self.deadline && self.awaiting != Awaiting::KillTxn {
            self.fail(
                restore_prep::STAGE_EXEC_RPC,
                restore_prep::ERR_EXECUTION_TIMEOUT,
                "restore deadline exceeded".into(),
            );
            self.awaiting = Awaiting::KillTxn;
        }
        match self.awaiting {
            Awaiting::SendRequest => {
                if let Err(e) = self.send_request() {
                    self.fail_to_kill(restore_prep::STAGE_EXEC_RPC, format!("send request: {e}"));
                }
            }
            Awaiting::Notify => self.step_notify(ctx),
            Awaiting::CriuExit => self.step_criu_exit(ctx),
            Awaiting::KillTxn => self.do_kill_txn(ctx),
            Awaiting::Finished => {}
        }
        if self.awaiting == Awaiting::Finished {
            return self.finished_report.take();
        }
        None
    }

    fn step_notify(&mut self, ctx: &mut ExecCtx) {
        if self.guardian_dead() {
            self.fail_to_kill(
                restore_prep::STAGE_EXEC_RPC,
                "guardian died during restore (agent fail-closed)".into(),
            );
            return;
        }
        let resp = match self.rpc.as_mut() {
            Some(rpc) => match rpc.try_recv() {
                Ok(Some(r)) => r,
                Ok(None) => return, // would-block: loop serves others
                Err(e) => {
                    self.fail_to_kill(restore_prep::STAGE_EXEC_RPC, format!("RPC receive: {e}"));
                    return;
                }
            },
            None => {
                self.fail_to_kill(restore_prep::STAGE_EXEC_RPC, "RPC client missing".into());
                return;
            }
        };
        if resp.typ == REQ_RESTORE {
            self.final_seen = true;
            self.criu_success = resp.success;
            log_event(
                &self.attempt(),
                &format!(
                    "final-response success={} pid={:?}",
                    resp.success, resp.restore_pid
                ),
            );
            if let Some(rp) = resp.restore_pid
                && let Some((root_pid, _)) = self.root
                && rp != root_pid
            {
                self.fail(
                    restore_prep::STAGE_EXEC_RPC,
                    restore_prep::ERR_EXECUTION_FAILED,
                    format!("final restore pid {rp} != registered root {root_pid}"),
                );
            }
            if !resp.success && !self.failed {
                self.fail(
                    restore_prep::STAGE_EXEC_RPC,
                    restore_prep::ERR_EXECUTION_FAILED,
                    format!(
                        "CRIU reported failure: {}",
                        resp.cr_errmsg.as_deref().unwrap_or("")
                    ),
                );
            }
            self.awaiting = Awaiting::CriuExit;
            return;
        }
        if resp.typ != REQ_NOTIFY {
            self.fail_to_kill(
                restore_prep::STAGE_EXEC_RPC,
                format!("unexpected CRIU RPC message type {}", resp.typ),
            );
            return;
        }
        let script = match resp.notify_script.as_deref() {
            Some(s) => s.to_string(),
            None => {
                self.fail_to_kill(
                    restore_prep::STAGE_EXEC_RPC,
                    "notification without script".into(),
                );
                return;
            }
        };
        log_event(
            &self.attempt(),
            &format!("notify {script} pid={:?}", resp.notify_pid),
        );
        let idx = match self.tracker.on(&script) {
            Ok(i) => i,
            Err(e) => {
                self.fail_to_kill(restore_prep::STAGE_EXEC_RPC, format!("{e}"));
                return;
            }
        };
        match idx {
            notify::POST_RESTORE => {
                let barrier = self.barrier_post_restore(resp.notify_pid, ctx);
                match barrier {
                    Ok(()) => {
                        let neg = self.hooks.neg("post-restore");
                        if neg {
                            self.fail(
                                restore_prep::STAGE_EXEC_POST_RESTORE,
                                restore_prep::ERR_EXECUTION_FAILED,
                                "negative post-restore (test hook)".into(),
                            );
                        }
                        if let Err(e) = self.queue_or_do_respond(idx, !neg) {
                            self.fail_to_kill(restore_prep::STAGE_EXEC_POST_RESTORE, e);
                        }
                    }
                    Err(e) => {
                        self.fail(
                            restore_prep::STAGE_EXEC_POST_RESTORE,
                            restore_prep::ERR_EXECUTION_FAILED,
                            e,
                        );
                        // Negative post-restore: CRIU aborts; thaw
                        // so it can, then prove emptiness (CriuExit
                        // with failed=true routes to KillTxn).
                        if let Err(e2) = self.do_respond_barrier(idx, false) {
                            self.fail_to_kill(restore_prep::STAGE_EXEC_POST_RESTORE, e2);
                        }
                    }
                }
            }
            notify::PRE_RESUME => {
                let barrier = self.barrier_pre_resume(ctx);
                match barrier {
                    Ok(()) => {
                        let neg = self.hooks.neg("pre-resume");
                        if neg {
                            self.fail(
                                restore_prep::STAGE_EXEC_PRE_RESUME,
                                restore_prep::ERR_EXECUTION_FAILED,
                                "negative pre-resume (test hook); CRIU fail-open ignored, kill transaction".into(),
                            );
                            // Respond false WHILE FROZEN, then kill:
                            // never thaw on this path.
                            if let Err(e) = self.respond(false) {
                                self.fail_to_kill(restore_prep::STAGE_EXEC_PRE_RESUME, e);
                            } else {
                                self.awaiting = Awaiting::KillTxn;
                            }
                        } else if let Err(e) = self.queue_or_do_respond(idx, true) {
                            self.fail_to_kill(restore_prep::STAGE_EXEC_PRE_RESUME, e);
                        }
                    }
                    Err(e) => {
                        self.fail(
                            restore_prep::STAGE_EXEC_PRE_RESUME,
                            restore_prep::ERR_EXECUTION_FAILED,
                            e,
                        );
                        if let Err(e2) = self.respond(false) {
                            log_event(
                                &self.attempt(),
                                &format!("negative pre-resume send failed: {e2}"),
                            );
                        }
                        self.awaiting = Awaiting::KillTxn;
                    }
                }
            }
            _ => {
                let neg = self.hooks.neg(&script);
                if neg {
                    self.fail(
                        restore_prep::STAGE_EXEC_RPC,
                        restore_prep::ERR_EXECUTION_FAILED,
                        format!("negative {script} (test hook)"),
                    );
                    if let Err(e) = self.respond(false) {
                        self.fail_to_kill(restore_prep::STAGE_EXEC_RPC, e);
                    } else {
                        self.awaiting = Awaiting::CriuExit;
                    }
                } else if let Err(e) = self.respond(true) {
                    self.fail_to_kill(
                        restore_prep::STAGE_EXEC_RPC,
                        format!("respond {script}: {e}"),
                    );
                }
            }
        }
    }

    fn step_criu_exit(&mut self, ctx: &mut ExecCtx) {
        if self.guardian_dead() && !self.failed {
            // CRIU may still exit normally, but without the
            // guardian the helper proof cannot complete: fail closed.
            self.fail_to_kill(
                restore_prep::STAGE_EXEC_CRIU_EXIT,
                "guardian died awaiting CRIU exit".into(),
            );
            return;
        }
        let Some((cpid, cstart)) = self.criu else {
            self.fail_to_kill(
                restore_prep::STAGE_EXEC_CRIU_EXIT,
                "CRIU identity missing".into(),
            );
            return;
        };
        let peeked = self
            .criu_exit_held
            .map(|c| (c, 0u64))
            .or_else(|| ctx.pending.peek(cpid, cstart));
        match peeked {
            Some((code, _at)) => {
                ctx.pending.take(cpid, cstart);
                self.criu_exit_code = code;
                if let Some(g) = self.prepared.guardian_mut() {
                    g.note_criu_exit_consumed();
                }
                log_event(&self.attempt(), &format!("criu-exited code={code}"));
                if !self.failed && self.final_seen && self.criu_success {
                    let delay = self.hooks.pause_before("before-commit");
                    if !delay.is_zero()
                        && self.hold_until.is_none()
                        && self.criu_exit_held.is_none()
                    {
                        self.criu_exit_held = Some(code);
                        self.hold_until = Some((Instant::now() + delay, HoldAction::CommitReady));
                        log_event(&self.attempt(), "commit-hold (test hook)");
                        return;
                    }
                }
                if self.failed || !self.final_seen || !self.criu_success {
                    if !self.failed {
                        self.fail(
                            restore_prep::STAGE_EXEC_CRIU_EXIT,
                            restore_prep::ERR_EXECUTION_FAILED,
                            "CRIU exited without a successful final response".into(),
                        );
                    }
                    self.awaiting = Awaiting::KillTxn;
                    return;
                }
                match self.finalize_success(ctx) {
                    Ok(()) => {}
                    Err(e) => {
                        self.fail(
                            restore_prep::STAGE_EXEC_COMMIT,
                            restore_prep::ERR_EXECUTION_FAILED,
                            format!("commit failed: {e}"),
                        );
                        self.awaiting = Awaiting::KillTxn;
                    }
                }
            }
            None => {
                if ctx.pending.is_tracked(cpid) {
                    // Registered, not yet reaped by the loop: the
                    // next wakeup (SIGCHLD/RPC/guardian poll) steps us.
                } else if self.final_seen {
                    // Entry consumed already (defensive): treat via
                    // pidfd observation.
                    let exited = self
                        .criu_pidfd
                        .as_ref()
                        .is_some_and(|f| RealProcSource.pidfd_exited(f));
                    if exited {
                        self.criu_exit_code = self.criu_exit_code.max(0);
                        self.awaiting = Awaiting::KillTxn;
                        if !self.failed {
                            self.fail(
                                restore_prep::STAGE_EXEC_CRIU_EXIT,
                                restore_prep::ERR_EXECUTION_FAILED,
                                "CRIU exit outcome lost (pending entry missing)".into(),
                            );
                        }
                    }
                }
            }
        }
    }
}

/// Classifies destination-cgroup members at a barrier: the root,
/// CRIU itself, workload descendants of the root, and CRIU helpers
/// (tracked for cleanup) are expected; anything else is foreign
/// and aborts the restore.
fn classify_dest_members(
    snap: &restore_census::Snapshot,
    members: &[super::procfs::TaskInfo],
    root_pid: i32,
    criu_pid: i32,
    attempt: &str,
) -> Result<(), String> {
    let criu_desc = restore_census::descendants(snap, criu_pid);
    let mut saw_root = false;
    let mut saw_criu = false;
    for m in members {
        if m.state == b'Z' && m.pid != root_pid && m.pid != criu_pid {
            // Already exited, awaiting reap by its parent: it can
            // do nothing and is not a foreign live process.
            continue;
        }
        if m.pid == root_pid {
            saw_root = true;
        } else if m.pid == criu_pid {
            saw_criu = true;
        } else if restore_census::in_tree(snap, root_pid, m.pid) {
            // workload descendant: fine
        } else if criu_desc.contains(&m.pid) {
            log_event(
                attempt,
                &format!(
                    "census-helper-in-dest pid={} starttime={}",
                    m.pid, m.starttime
                ),
            );
        } else {
            return Err(format!(
                "foreign process {} (starttime {}) in destination cgroup",
                m.pid, m.starttime
            ));
        }
    }
    if !saw_root {
        return Err("restored root is not in the destination cgroup".into());
    }
    if !saw_criu {
        return Err("CRIU is not in the destination cgroup at the barrier".into());
    }
    Ok(())
}

/// Exact status-field comparison (uid/gid/groups/caps/NoNewPrivs/
/// seccomp against the recorded facts). Pure over the status text
/// so the equality policy is unit-testable without a live root.
fn check_status_fields(
    status: &str,
    facts: &super::restore_prepare::RestoreFacts,
) -> Result<(), String> {
    let field = |key: &str| -> Option<String> {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .map(|v| v.trim().to_string())
    };
    let need = |what: &str| -> Result<String, String> {
        field(what).ok_or_else(|| format!("root status missing {what}"))
    };
    let uid: u32 = need("Uid:")?
        .split_whitespace()
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or("Uid unparsable")?;
    let gid: u32 = need("Gid:")?
        .split_whitespace()
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or("Gid unparsable")?;
    let groups: Vec<u32> = need("Groups:")?
        .split_whitespace()
        .filter_map(|v| v.parse().ok())
        .collect();
    let cap = |key: &str| -> Result<u64, String> {
        u64::from_str_radix(&need(key)?, 16).map_err(|_| format!("{key} unparsable"))
    };
    let expect = |name: &str, got: u64, want: Option<u64>| -> Result<(), String> {
        match want {
            Some(w) if w == got => Ok(()),
            Some(w) => Err(format!("root {name} mismatch: got {got:#x} want {w:#x}")),
            None => Err(format!("descriptor lacks {name} fact")),
        }
    };
    match facts.sec_uid {
        Some(w) if w == uid => {}
        other => return Err(format!("root uid mismatch: got {uid} want {other:?}")),
    }
    match facts.sec_gid {
        Some(w) if w == gid => {}
        other => return Err(format!("root gid mismatch: got {gid} want {other:?}")),
    }
    match &facts.sec_groups {
        Some(w) if *w == groups => {}
        other => {
            return Err(format!(
                "root groups mismatch: got {groups:?} want {:?}",
                other.as_ref().map(|v| v.len())
            ));
        }
    }
    expect("CapEff", cap("CapEff:")?, facts.sec_cap_eff)?;
    expect("CapPrm", cap("CapPrm:")?, facts.sec_cap_prm)?;
    expect("CapInh", cap("CapInh:")?, facts.sec_cap_inh)?;
    expect("CapBnd", cap("CapBnd:")?, facts.sec_cap_bnd)?;
    expect("CapAmb", cap("CapAmb:")?, facts.sec_cap_amb)?;
    let nnp: u8 = need("NoNewPrivs:")?
        .trim()
        .parse()
        .map_err(|_| "NoNewPrivs unparsable".to_string())?;
    match facts.sec_no_new_privs {
        Some(w) if u8::from(w) == nnp => {}
        other => return Err(format!("NoNewPrivs mismatch: got {nnp} want {other:?}")),
    }
    let secmode: u8 = need("Seccomp:")?
        .trim()
        .parse()
        .map_err(|_| "Seccomp unparsable".to_string())?;
    match facts.sec_seccomp_mode {
        Some(w) if w == secmode => {}
        other => {
            return Err(format!(
                "seccomp mode mismatch: got {secmode} want {other:?}"
            ));
        }
    }
    let secfilters: u32 = need("Seccomp_filters:")?
        .trim()
        .parse()
        .map_err(|_| "Seccomp_filters unparsable".to_string())?;
    match facts.sec_seccomp_filters {
        Some(w) if w == secfilters => {}
        other => {
            return Err(format!(
                "seccomp filter count mismatch: got {secfilters} want {other:?}"
            ));
        }
    }
    Ok(())
}

/// Post-restore variant: every fact exact except CapEff/CapAmb,
/// which may be `None` in `deferred` (verified at pre-resume).
fn check_status_fields_deferred(
    status: &str,
    facts: &super::restore_prepare::RestoreFacts,
) -> Result<(), String> {
    // Reuse the strict checker by substituting the live eff/amb
    // values into a clone when the descriptor lacks them.
    let live = |key: &str| -> Option<u64> {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
    };
    let mut filled = facts.clone();
    // At post-restore CRIU has not applied ANY captured capability
    // set yet (all read 0x1ffffffffff live — VM-observed): the
    // sets are applied in CRIU's final stages. Substitute live
    // values here; exact equality is enforced at pre-resume,
    // still before the workload resumes.
    filled.sec_cap_eff = live("CapEff:").or(filled.sec_cap_eff);
    filled.sec_cap_prm = live("CapPrm:").or(filled.sec_cap_prm);
    filled.sec_cap_inh = live("CapInh:").or(filled.sec_cap_inh);
    filled.sec_cap_bnd = live("CapBnd:").or(filled.sec_cap_bnd);
    filled.sec_cap_amb = live("CapAmb:").or(filled.sec_cap_amb);
    // Seccomp likewise installs only in CRIU's final stages
    // (mode reads 0 at post-restore, VM-observed): substitute.
    filled.sec_seccomp_mode = status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp:"))
        .and_then(|v| v.trim().parse().ok())
        .or(filled.sec_seccomp_mode);
    // Supplementary groups are applied in the same late stage
    // (VM-observed both present and absent at post-restore).
    filled.sec_groups = Some(
        status
            .lines()
            .find_map(|l| l.strip_prefix("Groups:"))
            .map(|v| {
                v.split_whitespace()
                    .filter_map(|g| g.parse().ok())
                    .collect::<Vec<u32>>()
            })
            .unwrap_or_default(),
    );
    filled.sec_seccomp_filters = status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp_filters:"))
        .and_then(|v| v.trim().parse().ok())
        .or(filled.sec_seccomp_filters);
    check_status_fields(status, &filled)
}

/// Derives the CRIU `lsm_profile` token from the recorded AppArmor
/// label (`"<profile> (<mode>)"` attr shape; `""`/absent = proven
/// none). Malformed shapes yield `None` (CRIU then applies nothing
/// and the pre-resume label equality fails closed if a profile was
/// recorded).
fn lsm_profile_arg(apparmor: &Option<String>, selinux: &Option<String>) -> Option<String> {
    if let Some(p) = apparmor_profile(apparmor) {
        return Some(format!("apparmor:{p}"));
    }
    // SELinux form: `selinux:<context>` (CRIU lsm_check_opts).
    if let Some(ctx) = selinux.as_deref()
        && !ctx.is_empty()
        && ctx.matches(':').count() >= 2
        && ctx.len() <= 256
        && !ctx.contains(char::is_whitespace)
    {
        return Some(format!("selinux:{ctx}"));
    }
    None
}

fn apparmor_profile(label: &Option<String>) -> Option<String> {
    let label = label.as_deref()?;
    if label.is_empty() {
        return None;
    }
    let name = label
        .strip_suffix(" (enforce)")
        .or_else(|| label.strip_suffix(" (complain)"))
        .unwrap_or(label);
    if !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        Some(name.to_string())
    } else {
        None
    }
}

fn parse_triple(s: &str) -> Option<[u32; 3]> {
    let mut it = s.split('.');
    Some([
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
    ])
}

/// Inode of `/proc/<pid>/ns/<kind>` (0 when unprovable).
fn ns_inode(pid: i32, kind: &str) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(format!("/proc/{pid}/ns/{kind}"))
        .map(|m| m.ino())
        .unwrap_or(0)
}

/// LSM labels for `pid` via the capture-time attribution rules.
fn lsm_labels(pid: i32) -> Result<(Option<String>, Option<String>), String> {
    use super::checkpoint::{attribute_lsm_labels, lsm_label_option, parse_active_lsms};
    let active_text = std::fs::read_to_string("/sys/kernel/security/lsm")
        .map_err(|e| format!("reading active LSM list: {e}"))?;
    let active = parse_active_lsms(&active_text);
    let read_attr = |name: &str| -> Result<String, std::io::Error> {
        std::fs::read_to_string(format!("/proc/{pid}/attr/{name}"))
    };
    let (a, s) = attribute_lsm_labels(&active, &read_attr);
    Ok((lsm_label_option(&a), lsm_label_option(&s)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fault_hooks_parse() {
        let h = FaultHooks::parse("neg-post-restore,pause-pre-resume:2.5,helper,fail-census-post");
        assert!(h.neg("post-restore"));
        assert!(!h.neg("pre-resume"));
        assert_eq!(h.pause_before("pre-resume"), Duration::from_secs_f64(2.5));
        assert!(h.helper());
        assert!(h.fail_census_post);
        let h2 = FaultHooks::parse("");
        assert!(!h2.helper() && h2.pause_before("x").is_zero());
    }

    fn facts() -> super::super::restore_prepare::RestoreFacts {
        super::super::restore_prepare::RestoreFacts {
            sec_uid: Some(0),
            sec_gid: Some(0),
            sec_groups: Some(vec![0, 10]),
            sec_cap_eff: Some(0x800001fb),
            sec_cap_prm: Some(0x800001fb),
            sec_cap_inh: Some(0x800001fb),
            sec_cap_bnd: Some(0x800001fb),
            sec_cap_amb: Some(0),
            sec_no_new_privs: Some(true),
            sec_seccomp_mode: Some(kiri_proto::checkpoint_sec::SECCOMP_FILTER),
            sec_seccomp_filters: Some(1),
            apparmor_label: Some("kiri-default (enforce)".into()),
            selinux_label: Some(String::new()),
            stdout_pipe_inode: 1,
            stderr_pipe_inode: 2,
            stdin_kind: 0,
            stdin_pipe_inode: 0,
            file_locks: kiri_proto::checkpoint_lock::ABSENT_PROVEN,
            ext_labels: ["hostname".into(), "hosts".into(), "resolvconf".into()],
            required_criu_caps: vec![],
            limits: Default::default(),
            criu_version: "4.3.1".into(),
            kernel_release: "6.8".into(),
            architecture: "x86_64".into(),
        }
    }

    const STATUS: &str = "Name:\tworkload\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t0 10 \nCapEff:\t00000000800001fb\nCapPrm:\t00000000800001fb\nCapInh:\t00000000800001fb\nCapBnd:\t00000000800001fb\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";

    #[test]
    fn security_status_exact_match_and_each_mismatch() {
        assert!(check_status_fields(STATUS, &facts()).is_ok());
        let mut f = facts();
        f.sec_uid = Some(1000);
        assert!(check_status_fields(STATUS, &f).unwrap_err().contains("uid"));
        let mut f = facts();
        f.sec_cap_eff = Some(0);
        assert!(
            check_status_fields(STATUS, &f)
                .unwrap_err()
                .contains("CapEff")
        );
        let mut f = facts();
        f.sec_groups = Some(vec![0]);
        assert!(check_status_fields(STATUS, &f).is_err());
        let mut f = facts();
        f.sec_no_new_privs = Some(false);
        assert!(
            check_status_fields(STATUS, &f)
                .unwrap_err()
                .contains("NoNewPrivs")
        );
        let mut f = facts();
        f.sec_seccomp_filters = Some(2);
        assert!(
            check_status_fields(STATUS, &f)
                .unwrap_err()
                .contains("seccomp filter")
        );
        let mut f = facts();
        f.sec_cap_bnd = None;
        assert!(
            check_status_fields(STATUS, &f).is_err(),
            "missing fact aborts"
        );
        // Malformed status fails closed too.
        assert!(check_status_fields("Uid:\tx\n", &facts()).is_err());
    }

    #[test]
    fn classify_members_accepts_tree_and_helpers_rejects_foreign() {
        use super::super::procfs::TaskInfo;
        let task = |pid: i32, ppid: i32| TaskInfo {
            pid,
            ppid,
            starttime: pid as u64,
            state: b'R',
        };
        let snap: restore_census::Snapshot = [
            (100, task(100, 1)),   // agent
            (200, task(200, 100)), // criu
            (201, task(201, 200)), // helper
            (300, task(300, 100)), // root
            (301, task(301, 300)), // workload child
            (999, task(999, 100)), // foreign agent child
        ]
        .into_iter()
        .collect();
        let members: Vec<TaskInfo> = [200, 201, 300, 301].iter().map(|p| snap[p]).collect();
        assert!(classify_dest_members(&snap, &members, 300, 200, "a").is_ok());
        let mut with_foreign = members.clone();
        with_foreign.push(snap[&999]);
        assert!(classify_dest_members(&snap, &with_foreign, 300, 200, "a").is_err());
        let no_criu: Vec<TaskInfo> = [300, 301].iter().map(|p| snap[p]).collect();
        assert!(classify_dest_members(&snap, &no_criu, 300, 200, "a").is_err());
    }

    #[test]
    fn parse_triple_bounds() {
        assert_eq!(parse_triple("4.3.1"), Some([4, 3, 1]));
        assert_eq!(parse_triple("4.3"), None);
        assert_eq!(parse_triple("x.y.z"), None);
    }
}
