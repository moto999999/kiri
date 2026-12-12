# M2.15.2 — Watchdog recovery correctness and CRIU termination barrier: report

**Status:** in progress (design recorded first, per brief §4; results
sections appended as implementation slices land).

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

## 4. Implementation slices (planned)

1. `refactor(checkpoint): model supervised CRIU lifecycle` —
   state machine, tracked-process termination barrier over the
   `ProcSource` seam, fail-closed discovery, deterministic tests.
2. `fix(checkpoint): close CRIU launch registration race` —
   watchdog launches CRIU; agent `launch_criu` client; capture
   rewiring; `run_with_notify`/`CRIU` notification removed.
3. `test(checkpoint): verify watchdog termination barriers` —
   scripted failure matrix (pidfd/SIGKILL-ESRCH/EPERM, alive past
   timeouts, pid reuse, incomplete enumeration, helpers,
   duplicate recovery) + black-box binary tests.
4. `test(checkpoint): validate recovery under systemd supervision`
   — disposable-VM evidence (lab harness outside the repo).
5. `docs(checkpoint): document watchdog recovery guarantees` —
   this report completed + M2.15.1 cross-reference.

## 5. Results

_(filled in as slices land)_
