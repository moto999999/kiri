# M2.15.2 — Watchdog recovery correctness and CRIU termination barrier: report

**Status:** complete for the Linux host-process topology. CRIU is
spawned, pidfd-pinned and supervised by the watchdog itself; a
fail-closed termination barrier (explicit state machine, exit
positively confirmed for CRIU *and* all related processes) gates
every resumption. VM-guest PID 1 topology still refuses capture
by design. Forensic capture only: no restore (M2.16 unstarted).

## 1. Starting point

- Repo `kiri` (subdirectory of the workspace), branch
  `kiri-cri/docker-compatibility-fixes`, starting HEAD
  `2119bd38fbf598d151abee4bc008e098aabcc359` (M2.15.1), verified
  in sync with `fork/kiri-cri/docker-compatibility-fixes` (0 ahead /
  0 behind) by direct `git ls-remote` + fetch comparison.
- Worktree at start: only the two protected user-owned modifications,
  verified byte-identical: `crates/kiri/src/daemon/mod.rs`
  `ca7f07953360…`, `xtask/src/main.rs` `d80f51a0f1ba…`, combined
  protected diff `0f36a1f7f37c…`. Never edited/staged/formatted for
  this milestone.
- Reports read in full: M2.15.1 safety report, M2.15 capture report,
  artifact format. Source inspected (not comment-trusted):
  `checkpoint_watchdog.rs`, `procfs.rs`, `checkpoint.rs`, `criu.rs`
  (`ProbeRunner`, `run_with_notify`, `run_bounded`), `agent.rs`
  capture dispatch, daemon capture/registry, `kiri.service`.

## 2. The M2.15.1 bugs (verified in source at starting HEAD)

1. `stop_criu()` returned `()` and failed open in four places:
   pidfd-open failure logged "treating as gone"; identity/stat
   failure logged and the candidate skipped; SIGKILL failure logged
   and ignored; still-alive-after-5s logged "recovery proceeds with
   caution". `recover()` then unconditionally ran `resume_tree()`.
2. Spawn→notification race: `SystemProbeRunner::run_with_notify`
   spawns CRIU and *then* invokes the notify callback (agent →
   watchdog RPC, ack awaited). Between `Command::spawn()` and the
   ack, CRIU exists, can run, and the agent can be SIGKILLed. The
   fallback `/proc` scan silently skipped `exe`/`cmdline`/`stat`
   read failures, and its caller ignored a failed scan, so a failed
   or incomplete scan was indistinguishable from "no CRIU".
3. Main-process exit was treated as sufficient: no descendant or
   helper tracking existed in the watchdog, so a CRIU helper that
   outlived its parent would not block (or even be noticed by)
   resumption.

## 3. Architecture (recorded before implementation)

**The watchdog spawns and owns CRIU.** Agent-side notification of a
CRIU identity created by the agent cannot close the race — any
handshake after `spawn()` has a window where the child runs untracked
if the agent dies. The only actor that can know CRIU's identity
before it can act is its spawner, so the spawner and tracker become
the same process: the watchdog.

- Protocol over the existing private socketpair gains a `LAUNCH`
  request (token, bounded timeout, bounded output size) replacing
  `CRIU` notification. The watchdog derives the CRIU argv itself
  from the identity pinned at `HELLO` (root pid, images-dir) plus
  fixed literals, resolves the trusted executable itself
  (`criu::resolve_trusted()`), and sends the agent arbitrary
  program/argument values never. Agent-supplied launch requests are
  validated agent-side against the same expected argv, and watchdog
  side by construction (the watchdog never reads an argv off the
  wire).
- Immediately after `Command::spawn()` the watchdog opens a pidfd
  for the child, validates its starttime, retains the pidfd for the
  child's whole supervised lifetime, and only then reports
  `CRIU_STARTED`. If the agent dies at any point — before `LAUNCH`,
  during spawn, after `CRIU_STARTED`, during output delivery — the
  watchdog already owns the child and its pidfd. There is no
  interval in which CRIU can manipulate the workload untracked.
- While CRIU runs, the watchdog polls (10 ms slices): the control
  channel (agent death / armed deadline are noticed promptly),
  CRIU's stdout/stderr pipes (bounded exactly like
  `run_bounded`), and child exit. Timeout kills go through the
  retained pidfd. No `kill(pid)` fallback anywhere.
- The real watchdog process sets `PR_SET_CHILD_SUBREAPER`, so
  helpers orphaned by a dying CRIU reparent to the watchdog instead
  of PID 1, keeping them discoverable as its direct children.
  Related-process discovery = CRIU main + all descendants of tracked
  processes + (subreaper mode) direct children of the watchdog,
  enumerated completely or not at all (§4).
- Outcome delivery: `CRIU_DONE <token> <exit> <timed_out>
  <truncated> <out_len> <err_len>` followed by the exact raw
  stdout/stderr bytes (bounded, lengths in the header). Diagnostic
  privacy/limits of the old runner are preserved (same caps, same
  sanitised first-line detail in the agent).

### Termination barrier and state machine

Every capture supervises CRIU through an explicit state machine
`NotStarted → Starting → Running → Stopping → Exited`, with
`Unknown` (identity/enumeration insufficient) and `Failed`
(unrecoverable error, e.g. spawn failure or unsupported pidfd)
reachable from the non-terminal states. Transitions are validated
in code and unit-tested; illegal transitions are refused loudly.

Termination attempts are single steps (deterministic, sleep-free,
injectable via the existing `ProcSource` seam): freeze the tracked
main process (SIGSTOP via pidfd), discover+track every related
process completely (any enumeration/stat failure other than a
genuinely vanished pid makes the attempt `Unknown`, never success),
pidfd-open and starttime-validate each tracked process while
holding its pidfd, SIGSTOP then SIGKILL each live tracked process
through its pidfd checking every result, and count a process gone
only on pidfd-exited, incarnation change proven by starttime
mismatch, or (for the watchdog's own child) a `waitpid` reap.
An attempt returns `Stopped`/`AlreadyExited` only when every
tracked process is proven gone **and** a fresh complete discovery
finds no related process. `Pending`/`Unknown`/`Failed` never permit
resumption: `recover()` loops the barrier (retaining all pidfds,
diagnostics per attempt, no arbitrary deadline that resumes
anyway) and only then takes a fresh census and runs the shared
`resume_tree()`. If the barrier never confirms, the watchdog stays
alive holding the workload stopped — a loud, documented degraded
failure, never a claimed recovery; systemd unit stop
(`KillMode=mixed`) is the external bound that eventually kills the
watchdog with the unit (see final report §residual risks).

### Normal-path DISARM gate

`DISARM` is accepted only after (a) the agent's explicit verified
`RESUMED` message ( sent only after its own `resume_tree`
verification) and (b) CRIU in a terminal proven state
(`NotStarted`/`Exited`/spawn-`Failed` with no process) with a
complete empty related-process discovery. Otherwise the watchdog
replies `ERR` and stays armed; a lost ack remains a capture
failure, as in M2.15.1. The VM-guest PID 1 topology gate is
unchanged.

### CRIU helpers — ownership audit conclusion

CRIU 4.3.1 `dump` is a single principal process that ptrace-seizes
the tree; it may fork short-lived helpers for collection activity,
and a helper that outlives a killed parent would reparent. The
design above does not assume helper absence: descendants are
tracked before any kill (main frozen first so the set cannot grow
unseen from it), orphans are recaptured via subreaper parenting,
and resumption waits for *all* of them. A VM scenario with a
wrapper CRIU that forks a lingering helper exercises this with the
real binary (§7 evidence in the final report).

## 4. Implementation slices (actual)

| Commit | Subject |
|---|---|
| `5d151a5` | `docs(checkpoint): record watchdog termination-barrier design` — §2/§3 of this report, recorded before implementation |
| `8b87d9a` | `fix(checkpoint): close CRIU launch registration race` — watchdog-owned CRIU launch (`LAUNCH`/`CRIU_STARTED`/`CRIU_DONE`), explicit `CriuState` machine, `Termination` barrier replacing fail-open `stop_criu`, incarnation-aware related-process discovery, `RESUMED` DISARM gate, `run_with_notify`/`CRIU` notification removed |
| `a9add6a` | `test(checkpoint): verify watchdog termination barriers` — deterministic scripted-`ProcSource` matrix, in-process supervision tests, black-box additions (caught and fixed a pid-reuse adoption bug in discovery seeding: seeds are now (pid,starttime) incarnations) |
| `ed6b5b1` | `fix(checkpoint): clippy-clean supervised launch path` |
| `a19eb3c` | `fix(checkpoint): clippy single-match in CRIU pinning` |
| `e3a4f45` | `test(checkpoint): pin VM-guest PID 1 watchdog refusal` |
| *(this commit)* | `docs(checkpoint): document watchdog recovery guarantees` — this report completed + M2.15.1 cross-reference |

The suggested commit sequence was adapted: the state-machine/barrier
model and the launch-race fix landed together in `8b87d9a` because
the barrier's inputs (a watchdog-owned, pidfd-pinned CRIU) only exist
once the watchdog spawns CRIU; an intermediate commit keeping
agent-side spawn + notification would have preserved the race it was
meant to close.

## 5. Results

### 5.1 Local test evidence (host, fake/injected seams — no CRIU on CachyOS)

All commands run in the repo at final HEAD `e3a4f45` (+ this docs
commit); protected files re-verified unchanged at commit time
(`ca7f0795…` / `d80f51a0…` / combined diff `0f36a1f7…`).

| Command | Result |
|---|---|
| `cargo test -p kiri-init --bin kiri-init checkpoint` | **41 passed** (capture ×6 incl. launch-failure fail-closed, watchdog unit ×14 incl. barrier matrix + in-process supervision, scan/inventory ×5, hello/argv/channel) |
| `cargo test -p kiri-init --bin kiri-init procfs` | **25 passed** (unchanged census/resume protocol) |
| `cargo test -p kiri-init --test checkpoint_watchdog` | **4 passed** (real watchdog binary: session independence, agent-death recovery, agent-death-after-RESUMED recovery, clean gated disarm, wrong-identity refusal) |
| `cargo test -p kiri-init criu` | **15 passed** (probe + bounded runner; `run_with_notify` test removed with the API) |
| `cargo test -p kiri-proto` | **38 passed** (+1 doc/other binary 0) |
| `cargo test -p kiri --bin kiri checkpoint` | **69 passed, 1 ignored** (VM client) |
| `cargo test -p kiri --bin kiri daemon::cri` | **385 passed, 1 ignored** |
| `cargo check -p kiri` | clean (77 pre-existing warnings in untouched code) |
| `cargo clippy -p kiri --bin kiri --tests` | no warnings in new/changed code (pre-existing warnings in untouched files, e.g. `checkpoint_registry.rs`) |
| `cargo clippy -p kiri-init --bin kiri-init --tests` | no warnings in changed production code |
| `cargo test -p kiri-init` (full) | **440 passed, 40–41 failed, 1 ignored** across runs: the 40 are exactly the documented environmental baseline (`linux::dns` ×14 privileged-bind, `linux::layers` ×26 chown, on this non-root host). One intermittent extra failure observed on some runs — `procfs::real_proc_source_reads_this_process` (a thread of the test process vanishing mid-listing under parallel churn) — passes filtered and on rerun; it is in the pre-existing test, not in changed code, and no checkpoint-area test fails in any run. |

Deterministic barrier matrix (`stop_attempt`/`termination_barrier`
over a scripted `ProcSource`, pidfd exit keyed by (pid,starttime),
no sleeps): never-started and spawn-failed ⇒ `AlreadyExited`
without any scan; already-exited/zombie main ⇒ success with no
signal; active main ⇒ SIGSTOP then SIGKILL via pidfd, `Pending`
until pidfd exit proof; SIGKILL `ESRCH` reconciled via pidfd (not
assumed); SIGKILL `EPERM` ⇒ `Failed` forever, never permits;
pidfd-open `Vanished` reconciled only with stat agreement,
`Permission` ⇒ `Unknown` then recovery; pid reuse (tracked
starttime ≠ live starttime) ⇒ original gone and **no signal ever
sent to the reused pid**; helper tracked, killed, and required
gone — including after main exit + orphaning to the watchdog;
incomplete enumeration and uninspectable/malformed identity ⇒
`Unknown`, never success; duplicate recovery attempts signal
nothing new; and an event-log ordering proof that
`signal:9 → confirmed-exited → resume-tree` is the only permitted
order, with resume unreachable on the EPERM path. In-process
real-child tests prove the protocol-level edges: agent death
during a supervised run (watchdog kills its fake CRIU, resumes
tree same identity), agent death after CRIU exit before DISARM,
DISARM/RESUMED and duplicate-`LAUNCH` refusal while CRIU is
active, spawn-failure terminality, and the PID 1 topology refusal
(gate unit test). These are fake/injected-environment tests; the
real-binary tests are the 4 black-box ones above; real CRIU and
real systemd evidence is §5.2. No independent CI verification is
claimed (none was reported by GitHub for these commits).

### 5.2 Disposable-VM evidence (real CRIU 4.3.1, real systemd)

Harness `lab/m2152-watchdog-correctness/` (host orchestrator +
guest script adapted from M2.15.1; fresh overlay bootstrapped for
the run, Ubuntu 24.04, kernel `6.8.0-147-generic`, guest CRIU
4.3.1 from source, HEAD `--profile fast` binaries in-guest,
host-process topology, synthetic ticking workload with a 512 MiB
upperdir file widening the stopped window). **Final run:
`RESULT_OK`, guest exit 0** (logs + evidence tar in
`lab/m2152-watchdog-correctness/logs/`; the guest log file is
named `guest-02-run2151.log` — a cosmetic leftover of the adapted
harness filename, content is this run's).

- **Normal capture regression:** `CKPT_OK`, manifest
  `ckpt-38a9101162f92543a2bb` with 36 CRIU images, captured
  `state.txt=13` == pre-capture value while the live file ran to
  59, `bigfile.bin` in the captured upper.tar at 536 870 912
  bytes, root identity unchanged and running after. Exactly the
  M2.15.1 happy path, through the watchdog-launched CRIU.
- **Agent SIGKILL while CRIU running / stopped window:** two
  covering passes (`snapshot-tar` pre=10→72, `criu-running`
  pre=10→73; each: watchdog sighted alive after the kill, same
  root pid+starttime, running and progressing, CRIU gone,
  watchdog exited, artifact count unchanged, daemon client got
  `Internal … resumption is owned by the agent-side resume
  watchdog …`). A third attempt (`stopped-idle`) met every
  recovery criterion (same/running/progressed/watchdog-gone/
  CRIU-gone, artifacts 2→2) but was flagged FAIL by the harness
  because its early-alive sighting poll missed the watchdog
  (recovery completed before the poll) — reported here as a
  harness-sighting miss, not a recovery failure; the
  `stopped-idle` state is the same recovered state as the
  passing `snapshot-tar` passes.
- **Spawn-to-registration race (deterministic):** a wrapper
  installed at the trusted CRIU path touches a marker file
  (rendezvous, not polling) and sleeps *before* exec'ing real
  CRIU, only for real dumps. Killing the agent at the marker
  produced: `wrapper_ppid=20962 watchdog_pid=20962
  WRAPPER_PARENT_IS_WATCHDOG=YES` — the process the watchdog
  spawned was already its child before real CRIU could start.
  After the kill: wrapper gone, no real dump ever ran
  (`real_dump_running=none`), root same starttime (16358) and
  running, artifacts 3→3, no watchdog left. By construction
  (watchdog = spawner = pidfd holder from the first instruction
  after spawn) there is no untracked window left to hit.
- **CRIU helper:** a second wrapper forks a heartbeat helper
  (child of the CRIU pid) then execs the real dump. At the kill
  the chain was sighted intact: `watchdog=21124 →
  wrapper/CRIU=21125 → helper=21126`. After SIGKILLing the
  agent: helper confirmed gone at t=…53.85, workload progress
  (state ≥ pre+2) at t=…54.06 — helper death preceded resumed
  progress by ~209 ms in-guest; root identity unchanged,
  artifacts 3→3, no watchdog left. This proves descendant
  tracking against the real binary+wrapper; a SIGKILL-proof
  delay (D-state) cannot be induced safely with real processes,
  so the alive-across-attempts/`Pending` semantics are proven
  by the deterministic scripted tests in §5.1 instead.
- **Real systemd supervision:** daemon as transient
  `kiri-m2151.service` (`KillMode=mixed`, `Delegate=yes`,
  production shape). At the kill: watchdog cgroup
  `0::/system.slice/kiri-m2151.service/kiri-host`, watchdog own
  session, agent SIGKILLed, then `MainPID=20326 KillMode=mixed
  SubState=running` (unit + daemon untouched), watchdog
  recovered the tree (10→72, same identity) and exited. **PASS.**
- **Regressions:** bind-mount ⇒ `FailedPrecondition …
  unsupported_bind_mount`, workload kept running (9→19);
  established-TCP ⇒ `Internal` dump failure, resumed (9→19),
  no export; destination collision ⇒ `AlreadyExists`, existing
  file untouched. VM-guest PID 1 topology: gate unchanged and
  unit-pinned (`watchdog_spawn_refuses_non_host_topology`);
  the disposable-VM topology is host-process by design, as in
  M2.15/M2.15.1, so PID 1 refusal is not VM-exercised (see
  residual risks). No watchdog was left behind after any
  successful capture or recovery (`pgrep` clean in every
  scenario's final checks).

### 5.3 Semantics recap (final)

- **Launch:** agent `LAUNCH` (bounded) → watchdog derives argv
  from HELLO-pinned identity + trusted-exe resolution → spawn →
  pidfd + starttime pinned and retained → `CRIU_STARTED` →
  supervised run (channel/deadline/pipe polling, pidfd timeout
  kill) → helpers confirmed gone → `CRIU_DONE` + bounded frames.
  Agent death at any point: watchdog already owns CRIU.
- **Barrier:** `stop_attempt` freezes main, tracks *all* related
  processes (incarnation-aware discovery; subreaper orphans
  included in the real process), SIGSTOP+SIGKILLs each via its
  own pidfd checking every result, and succeeds only on
  all-gone + fresh complete empty discovery. `ESRCH`/`ENOENT`
  reconcile via pidfd+stat identity; `EPERM`/`EACCES` ⇒
  `Failed`; `ENOSYS`/`EINVAL` ⇒ `Failed` (unsupported); anything
  else ⇒ `Unknown`/`Pending`. No numeric-`kill()` fallback
  exists in the watchdog (the pre-M2.15.2 `child.kill()` notify
  path is gone with `run_with_notify`).
- **Unconfirmed termination:** `recover()` keeps attempting
  (50 ms cadence, pidfds retained, diagnostic every 20 attempts),
  the tree stays stopped, the watchdog stays alive and never
  exits 0. There is deliberately no deadline that resumes
  anyway. The external bound is systemd: `KillMode=mixed` unit
  stop SIGTERMs the daemon then SIGKILLs remaining cgroup
  members including the watchdog — at unit stop the containers
  are being torn down regardless, so a still-unconfirmed
  watchdog is killed with the unit having never resumed
  anything (loud degraded failure, journal diagnostics, never
  a false recovery).
- **DISARM:** requires the agent's `RESUMED` record (sent only
  after its verified `resume_tree`) *and* a terminal CRIU state
  with complete empty discovery; otherwise `ERR` and the
  watchdog stays armed. Lost ack = capture failure, tree
  verified running (unchanged from M2.15.1).

## 6. Residual risks and limitations

- **Unkillable-process bound:** a CRIU/helper stuck in
  uninterruptible sleep (D-state) or otherwise never exiting
  keeps the watchdog in the barrier loop indefinitely (until
  unit stop / admin kill of the watchdog). The workload stays
  stopped; this is fail-closed by design and logged, but it is
  an availability loss an operator must resolve externally.
  No automatic give-up-and-resume was added (that would be the
  bug this milestone removes).
- **Helper discovery relies on complete enumeration + subreaper
  reparenting.** A helper that doubles-forks *and* whose
  intermediate exits before the freeze could reparent to the
  watchdog (captured) — but a helper that somehow escaped the
  watchdog's descendant reparenting (e.g. it was reparented
  before the watchdog set the subreaper attribute, impossible
  in the real entry order) would evade discovery. Enumeration
  failures fail closed (retry), so the failure mode is
  availability, not unsafe resume.
- **SIGSTOP freeze semantics:** freezing the main CRIU via
  pidfd while it ptrace-seizes the tree was exercised in-VM
  (helper + race scenarios ran the real barrier). A CRIU build
  whose helpers respond unexpectedly to a stopped parent is
  mitigated by the same barrier (all tracked processes get
  SIGSTOP+SIGKILL and exit proof is per-pidfd).
- **PID 1 topology** remains refused (unchanged); evidence is
  the gate code + unit pin, not a VM PID-1 run (the harness
  topology is host-process, as in M2.15/M2.15.1).
- **Termination-delay in-VM** is covered by scripted tests +
  the helper-ordering VM scenario; a real D-state process was
  not induced (unsafe/unavailable in the harness).
- The one intermittent full-suite failure
  (`real_proc_source_reads_this_process`, §5.1) is a
  pre-existing racy test under parallel churn; untouched here.
- **Explicit non-claims:** no restore, no `RestorePod` /
  `CheckpointPod`, no VM-guest PID 1 checkpointing, no format
  change, no admission-gate change, no census/pidfd-resume
  rewrite (the M2.15.1 `resume_tree` protocol is reused as-is
  behind the barrier). M2.16 restore remains unstarted.
