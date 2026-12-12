# M2.15.1 — Checkpoint capture safety hardening: report

**Status:** complete for the Linux host-process topology; the
VM-guest PID 1 topology refuses capture by design (see §3.4).
Forensic capture only: no restore, no pod checkpointing, no format
change. This milestone hardens the M2.15 capture path so it fails
closed when process enumeration, signalling, artifact traversal,
or agent supervision becomes unreliable — it does not add features.

## 1. Starting point and commits

- Repo `/home/juanr/Proyectos/kiri-cri/kiri`, branch
  `kiri-cri/docker-compatibility-fixes`, starting HEAD
  `922096d755273975a5dad66a6f965d29177a1846` (M2.15 completion;
  verified locally with `git log`/`git status`, remote `fork`
  unchanged — nothing was fetched or pushed).
- Protected user files verified byte-identical throughout (never
  edited/staged/formatted): `crates/kiri/src/daemon/mod.rs`
  `ca7f0795…`, `xtask/src/main.rs` `d80f51a0…`, combined protected
  diff `0f36a1f7…`.
- Reports read in full: M2.15 capture report + artifact format
  (in-repo), M2.14 runtime-foundation report, M2.12 restore PoC.
  Source traced end-to-end (agent supervision, capture, registry,
  export) before any change.

| Commit | Subject |
|---|---|
| `7694ed1` | `fix(checkpoint): make process census fail closed` — classified, fallible census behind an injectable procfs seam |
| `d28b23e` | `fix(checkpoint): use pidfds for verified process resumption` — shared `resume_tree` protocol |
| `5044044` | `fix(checkpoint): reject incomplete artifact traversal` — fd-relative scan/inventory/export + registry lease |
| `5ba8078` | `feat(checkpoint): add independent resume watchdog` — watchdog process, protocol, capture integration, topology gate |
| `1bb965f` | `test(checkpoint): verify crash recovery in disposable VM` — VM evidence run (harness in `lab/`, outside the repo) + build-log warning cleanup |
| *(docs slice)* | `docs(checkpoint): document capture safety guarantees` — this report + M2.15 cross-references (this commit) |

Lab harness/evidence lives outside the repo at
`lab/m2151-checkpoint-safety/` (same pattern as M2.12/M2.15);
no lab files are committed.

## 2. What M2.15 proved, what M2.15.1 newly proves, what remains

- **M2.15 proved** (and this milestone does not re-litigate):
  real CRIU 4.3.1 forensic capture of a standalone container
  through the CRI RPC — leave-stopped consistency point, upperdir
  snapshot provably at the stopped value, registry publication,
  no-replace tar export, bind/TCP failure shapes resuming the
  original. **M2.15 did not prove** resumption reliability: its
  census was best-effort, signalling was numeric-pid with a
  starttime recheck, agent death in the stopped window was a
  documented fatal residual, and three filesystem walks silently
  skipped entries (`flatten()`).
- **M2.15.1 newly proves**: complete-or-fail process census
  (processes *and* threads) behind a test seam; pidfd-bound
  signalling with per-identity verification accounting; an
  independent watchdog that is armed before CRIU can stop the
  tree and that recovers the original workload after the agent
  is SIGKILLed mid-capture (host-process topology, disposable-VM
  evidence in §8); fail-closed scan/inventory/export with a
  registry lease held across export.
- **Remains unproven**: everything about restore (M2.16, not
  started here). The VM-guest PID 1 topology refuses capture
  (§3.4) — that is a deliberate availability trade for a provable
  safety property, recorded as a blocker with evidence, per the
  milestone's no-partial-claims rule.

## 3. Deliverable B — independent resume watchdog

### 3.1 Supervision model (investigated first)

Two production topologies exist, determined by
`transport::is_host_process()` (`KIRI_AGENT_DIR` set):

- **Linux host-process mode**: the daemon (`crates/kiri-vmm/src/
  process.rs::Vm::start`) spawns `kiri-init` as a root child
  process on the host kernel. In the packaged systemd unit
  (`packaging/linux/kiri.service`) daemon+agent+containers share
  the service cgroup, `KillMode=mixed`, `Delegate=yes`. Killing
  only the agent leaves the unit active: systemd does not sweep
  the cgroup of a still-active unit. A supervisor-imposed sweep
  happens only at unit stop (mixed: SIGTERM to the daemon, then
  the cgroup is finished) — at which point the containers are
  being torn down anyway and recovery is moot. Agent graceful
  exit sweeps containers (`agent::leave` → `container::sweep`);
  SIGKILL bypasses it, which is exactly the recovery case.
- **VM guest mode**: `kiri-init` is PID 1 of the guest
  (initramfs `/init`). The kernel panics when PID 1 exits; the
  running image is unlinked after pivot (`/init` removed in
  `leave_initramfs`), so re-exec of a helper is not even
  available; SIGKILL to PID 1 is ignored by the kernel without a
  handler. No descendant can outlive it.

### 3.2 Architecture (chosen, and why)

`crates/kiri-init/src/linux/checkpoint_watchdog.rs`. The watchdog
is the same `kiri-init` binary re-exec'd with argv
`checkpoint-resume-watchdog` (dispatched in `linux::main` before
any init/agent setup), spawned by the agent via `Command` with:

- `setsid()` in `pre_exec` (own session/process group — a
  signal to the agent's group cannot reach it by construction);
- a private **socketpair** whose far end is dup2'd to fd 3
  (CLOEXEC cleared only there); no filesystem socket exists, and
  every other inherited descriptor is closed at exec (CLOEXEC)
  and again by the entry fd sweep (`close_range(4, …)`);
- sanitised environment; stderr inherited (diagnostics only —
  bounded, sanitised lines, never checkpoint payloads).

Re-exec (rather than fork-from-agent) was chosen because the
agent is multithreaded and a forked child inheriting Rust/malloc
locks is a deadlock risk; `Command` spawn is the codebase's safe
primitive and the binary beside the agent is already trusted
(it is the running image).

It deliberately does **not** move cgroups: in host-process mode
the service cgroup is only swept at unit stop (see §3.1), and
escaping it would create a stale armed process outside the
unit's lifecycle for no recoverable benefit. Its ability to act
is bounded three ways regardless: the pidfd-pinned root identity
(a reused pid is never signalled), the armed deadline, and the
requirement to re-verify the tree before exiting.

### 3.3 Protocol

Line protocol over the socketpair (bounded, validated; unknown
lines are ignored and logged sanitised):

| Direction | Message | Meaning |
|---|---|---|
| agent → watchdog | `HELLO <token> <ckpt-id> <root-pid> <root-start> <agent-pid> <arm-secs> <images-dir>` | identity pin + deadline (≤900 s) + images-dir shape (`stage-<id>/criu`) |
| watchdog → agent | `READY <token>` / `ERR …` | armed after pidfd self-probe + root stat/ppid validation |
| agent → watchdog | `CRIU <pid> <starttime>` | CRIU identity, sent from the runner spawn-notify callback |
| watchdog → agent | `CRIU_OK <token>` / `ERR …` | ack (or refusal ⇒ agent kills CRIU and fails closed) |
| agent → watchdog | `DISARM <token>` | only after verified resumption |
| watchdog → agent | `DISARMED <token>` | ack, then watchdog exits 0 |

Ordering guarantees (all enforced in `capture()`):

1. No `READY` ⇒ no CRIU. Spawn/handshake failure returns
   `INTERNAL` before anything is stopped (`resumed=true`).
2. CRIU identity is registered at spawn: `SystemProbeRunner::
   run_with_notify` invokes the callback with the live child
   before waiting; the callback notifies + awaits ack. On any
   notify failure it SIGKILLs CRIU through its validated pidfd
   (falling back to the `Child` handle only if pidfd validation
   itself failed) and the capture fails closed after resuming.
3. Resumption is verified (`resume_tree`, §4) — with bounded
   idempotent retries — **then** DISARM is sent and its ack
   required. A lost ack fails the capture (`INTERNAL`, tree
   verified running, nothing published).
4. If resumption cannot be verified, the agent does **not**
   disarm: it abandons the handle (a reaper thread holds the
   channel so EOF does not fire early) and the watchdog remains
   armed to its deadline as the safety net.

### 3.4 Recovery sequence and the PID 1 topology gate

On EOF (agent death), channel error, or deadline expiry while
armed, the watchdog (`recover()`):

1. **Stops CRIU first** (`stop_criu`): the notified pidfd
   identity, or — for the microseconds between CRIU spawn and
   the acked notify — a `/proc` scan for a trusted-exe process
   whose cmdline carries *this* capture's exact
   `--images-dir <stage>/criu` pair. Candidates are
   pidfd-opened, starttime-validated, SIGKILLed via
   `pidfd_send_signal`, and their exit is awaited on the pidfd
   (5 s). Only then can nothing change the tree under the
   recovery. (Killing by Child handle is never used here: the
   watchdog is not CRIU's parent after agent death.)
2. Takes a fresh census and runs the shared `resume_tree`
   protocol, retrying within a 30 s budget.
3. Exits 0/1 with a sanitised diagnostic line. It creates no
   files and publishes nothing; the daemon transaction that
   owned the capture fails on link loss with an error stating
   resumption is watchdog-owned and daemon-unconfirmed.

**VM-guest PID 1 topology: capture refused.** `WatchdogClient::
spawn` returns an explicit unsupported-topology error when not
in host-process mode (or pid==1), and `capture()` fails before
CRIU with `INTERNAL` + detail. Evidence for impossibility is
§3.1 (kernel PID 1 semantics + unlinked image). This is the
milestone's one deliberate availability reduction versus M2.15,
taken under the brief's rule: *guard the topology you cannot
prove safe rather than advertising a non-independent helper.*
All other checkpoint behaviour is unchanged there (preflight,
probe, eligibility all still work; only the dump is refused).

### 3.5 Failure matrix (agent SIGKILL, verified in §8)

|Kill point|Watchdog state|Recovery evidence required|
|---|---|---|
|after arm, before CRIU spawn|armed, no CRIU|tree never stopped; watchdog exits at EOF with nothing to resume|
|immediately after CRIU spawn|CRIU notified (or scan fallback)|CRIU pidfd-killed before tree touched; tree running|
|while CRIU running|CRIU notified|same; identity + same root starttime; workload advances|
|after `--leave-stopped`, during upper snapshot|CRIU exited|fresh census SIGCONT; captured staging never published|
|during `/etc` copy / before SIGCONT|same|same|
|during SIGCONT|same (duplicate SIGCONT harmless, pidfd-bound)|verified running|
|after resumption, before DISARM|armed, tree running|recovery SIGCONT is a no-op duplicate; verified running; exit 0|
|during DISARM|stream order decides: DISARM bytes precede EOF, so disarm wins; partial line ⇒ recovery|never a false success (agent already reports failure on daemon side)|

Normal-path duplicate SIGCONT is harmless by construction (the
protocol signals only threads observed stopped, through
validated pidfds, and re-verifies).

## 4. Deliverable A — census and pidfd resumption

`crates/kiri-init/src/linux/procfs.rs` (new). `ProcSource` seam:
`list_pids` (iterator errors propagate; non-process entries
skipped by shape), `process_stat`, `thread_stats`, pidfd ops.
`ProcError` classification: `Vanished` (ENOENT/ESRCH — the only
benign outcome, and only outside the proven tree), `Permission`,
`Malformed`, `Unsupported`, `Io`. `CensusError` adds
`RootMissing`, `Duplicate`, `Dangling`, `Cycle`, `Inconsistent`.

`census_tree(root)`:
- global scan (duplicates rejected); permission/malformed/IO
  failures abort — no partial census ever returns;
- ppid graph validated acyclic (a cycle proves torn reads);
- root must be present; ancestor walks validated per member;
- **dangling recheck**: a present process still reporting a
  vanished parent after an immediate re-read (i.e. not the
  benign reparent-by-exiting-parent race, which the recheck
  distinguishes by the changed ppid) proves a possible missing
  member ⇒ census rejected. In the stopped tree this is exact
  (members cannot exit); on running trees `census_with_retries`
  bounds the race and still fails closed;
- every member's threads are enumerated strictly (any failure,
  including a thread vanishing mid-listing, fails the census);
  the leader thread must exist with matching starttime.

**PID 1 / thread semantics (kernel-proven by test).**
`pidfd_open(non-leader tid)` fails (`ENOENT`): pidfds bind
thread-group leaders only. Signalling is therefore per-process
through the leader pidfd; verification remains per-thread. A
group stop (the `--leave-stopped` end state) clears for the
whole group on leader SIGCONT — proven in
`multithreaded_process_resumes_all_threads` (real python
workload: SIGSTOP group, leader-only SIGCONT wakes all threads,
then the full protocol). Per-task `t` (ptrace) stops do not
survive their tracer's death/detach, and the protocol's
per-thread verification would catch any residue regardless.

`resume_tree(root, pinned_start, src, opts)` — shared by agent
and watchdog:
1. complete census (bounded retries); root identity must match
   the pin or nothing is signalled;
2. pidfd + starttime revalidation (while holding the handle —
   a pid reused between census and open is detected and never
   signalled) for every leader needing signalling (+ root);
3. `pidfd_send_signal(SIGCONT)` per stopped process, every
   result checked (`ESRCH` ⇒ lost-before-resume, never success;
   other errors counted);
4. polling verification against complete global scans judged
   by pinned (pid,starttime) identity (post-resume reparenting
   is expected): every original process/thread must be
   present-running or proven exited after a successful SIGCONT
   via its pidfd poll; new *stopped* descendants of the root
   keep verification open; the root must be present, unchanged,
   and running. Absence of stopped tasks alone is never success.
5. `ResumeOutcome` accounting (original / threads /
   already-running / signalled tasks covered / confirmed /
   exited-after / signal failures / unverified / root health)
   flows into the capture detail. `resumed` requires zero
   unverified, zero signal failures, healthy root.

Capability gate: `ensure_pidfd_support` (open+close own pidfd)
runs in `capture()` before staging/CRIU; `Unsupported` refuses
capture on pre-5.6-class kernels with no `kill()` fallback.
The requirement is isolated to checkpoint capture; nothing else
in Kiri depends on pidfds.

Preflight uses the classified root stat (`Vanished` ⇒
`NOT_FOUND`, anything else ⇒ `INTERNAL`) and
`census_with_retries` (running-tree races retry; persistent
incompleteness ⇒ `INTERNAL`). Capture's identity pin likewise
distinguishes vanished (`resumed=true`, nothing was stopped by
us) from uninspectable (`resumed=false`).

## 5. Deliverable C — fail-closed filesystem enumeration

**Agent `scan_upper`** (descriptor-relative): root opened
`O_DIRECTORY|O_NOFOLLOW`; names listed from the pinned fd via
`/proc/self/fd/<fd>`; every entry `fstatat(AT_SYMLINK_NOFOLLOW)`
from the pinned fd; subdirs `openat(O_NOFOLLOW)` recursively.
Every enumeration/stat/open error is `Err` (preflight ⇒
`INTERNAL`, capture ⇒ `SNAPSHOT_FAILED`). Symlinks are counted
but never followed/traversed (tar archives them as links —
preserved); sockets flagged (complete scan, caller rejects);
missing upperdir stays `exists=false`. Scan and tar both run
in the stopped window; the scan's fd-pinning removes the
swap-the-directory race the old path walk had.

**Agent `inventory`** (authoritative staging description):
same fd-relative walk. Rules: top level must be exactly
`criu/`, `rootfs/`, `external/` plus tolerated CRIU diagnostics
`dump.log`/`stats-dump` (regular files only) — unknown entries
previously *skipped* now reject. Symlinks/specials anywhere
reject; non-UTF-8 names reject (no lossy replacement);
components must satisfy the chunk API's plain-`[A-Za-z0-9._-]`
rule (depth ≤8) so every inventoried file is pullable;
`rootfs/upper.tar` and ≥1 CRIU image required; sorted output.

**Chunk pull** (`read_file_chunk`): unchanged confinement plus
post-open descriptor re-verification (`O_NOFOLLOW|O_CLOEXEC`
open, then `fstat` must be a regular file).

**Daemon `export_artifact`**: acquires a registry
`ArtifactLease` (validates the artifact; deletion/quarantine
refused while leased) and holds it across the whole export.
Unix walk is descriptor-relative single-phase
(`fdopendir`/`fstatat`/`openat O_NOFOLLOW|O_NONBLOCK`, opened
descriptor re-verified regular) streaming straight into tar —
no scan-then-reopen TOCTOU window, no `flatten()`. Symlinks/
specials refuse; every traversal error propagates; temp
cleanup on failure; no-replace hardlink + parent sync
unchanged. Export failure after publication preserves the
internal artifact and never exposes a partial target (the
existing RPC contract is unchanged; only its implementation
now leases). A non-Unix fallback walk keeps the strict
error semantics (the CRI tree is Linux-only in production).

## 6. Transaction integration (§6 of the brief)

Order now: gate+snapshot → eligibility → pidfd capability →
staging → **watchdog spawn + READY** → CRIU under spawn-notify
supervision → upper snapshot + `/etc` copy (stopped) → resume
verified (bounded retries) → **DISARM ack** → inventory →
pull → manifest → publish (gate held) → export under lease →
RPC success. Invariants: watchdog recovery never publishes
(the daemon transaction dies with the link); a lost disarm ack
never succeeds; a failed normal resume is never hidden (the
watchdog stays armed, the report is `RESUME_FAILED`, and the
daemon treats `resumed=false` as fatal); registry publication
failure leaves the verified-running workload alone; export
failure preserves the published artifact with no partial
target. The M2.14 gate design is untouched (no second lock).

## 7. Tests (local)

| Command | Result |
|---|---|
| `cargo test -p kiri-init --bin kiri-init checkpoint` | 20 passed (capture ×6, scan/inventory ×5, watchdog capture-integration ×3, watchdog unit ×6) |
| `cargo test -p kiri-init --bin kiri-init procfs` | 25 passed (census failures, dangling/cycle/duplicate, resume matrix incl. pid-reuse/partial/stopped/exit-after/new-descendant/idempotent, real multithreaded kernel test) |
| `cargo test -p kiri-init --test checkpoint_watchdog` | 3 passed (real binary: session independence, recovery on channel death, clean disarm, wrong-identity refusal) |
| `cargo test -p kiri-init criu` | 11 passed (incl. spawn-notify callback test) |
| `cargo test -p kiri-proto` | 38 passed |
| `cargo test -p kiri --bin kiri checkpoint` | 69 passed, 1 ignored (VM client) — incl. export lease/symlink/temp-cleanup tests |
| `cargo test -p kiri --bin kiri daemon::cri` | 385 passed, 1 ignored |
| `cargo check -p kiri` | clean (pre-existing warnings only) |
| `cargo clippy -p kiri --bin kiri --tests` | no warnings in new/changed code |

Known environmental failures unchanged: full
`cargo test -p kiri-init` = 421 passed, **40 failed** — exactly
the pre-existing `linux::dns` (14, privileged bind denied) and
`linux::layers` (26, chown denied) failures on this non-root
host, identical to the M2.14 baseline. No checkpoint-area test
fails. Nothing was run on the host kernel beyond fake
runners/scripts and test-owned sleeps (no CRIU on CachyOS).

## 8. Disposable-VM evidence

Harness: `lab/m2151-checkpoint-safety/` (`run-m2151.sh` +
`scripts/guest-02-run2151.sh`, reusing the M2.12/M2.15 guest CRIU
4.3.1 build and the 1a-netns QEMU harness; fresh 32 GiB overlay
per run, Ubuntu 24.04, kernel `6.8.0-147-generic`). HEAD binaries
built `--profile fast` on the host and installed in-guest
(`/opt/m215/bin`), daemon+agent inside the guest in
host-process mode (the topology §3 proves). Workload: the M2.15
two-process ticking counter (state persisted per tick to the
upperdir), plus a 512 MiB `bigfile.bin` written into the upper
before capture to widen the stopped window. Final run:
**`RESULT_OK`, runner exit 0** (logs in
`lab/m2151-checkpoint-safety/logs/`; four harness iterations
preceded it — SCP flag, lazy agent boot sequencing, probe-vs-dump
CRIU detection, and post-kill sampling cadence — each diagnosed
from guest evidence, none touching product code).

**Normal capture (regression):** checkpoint `ckpt-65452bbcb4203
b7b49ad`, 36 CRIU images, manifest `complete`/`leave_stopped`;
captured `state.txt=16` equals the pre-capture value while the
live file ran to 104 — the snapshot is the stopped-window image;
`bigfile.bin` present in the captured upper.tar at exactly
536 870 912 bytes; exporter tar complete; root identity
unchanged and running afterwards. Exactly one new registry
artifact.

**Agent SIGKILL, CRIU-running window (try1):** kill fired on
the dump cmdline (`criu dump --tree 14151 …`) with the watchdog
armed — evidence snapshot moments later (dump already finished,
tar running):

```text
agent_pid=14139 watchdog_pid=14220 root_pid=14151 root_start=9256 pre_state=15
  14139 14093 13884 13884 S  kiri-init  /opt/m215/bin/kiri-init
  14151 14139 14151 14151 Ts workload   /workload
  14220 14139 14220 14220 Ss kiri-init  /opt/m215/bin/kiri-init checkpoint-resume-watchdog
watchdog cgroup: 0::/user.slice/user-1000.slice/session-11.scope
```

After `kill -9 14139`: watchdog sighted alive in tight
post-kill polling, root same starttime and running, `state.txt`
15 → 81 within the verification window, CRIU dump confirmed
gone, watchdog exited, artifact count unchanged, client got
`Internal … resumption is owned by the agent-side resume
watchdog …: the VM stopped`. **PASS.**

**Agent SIGKILL, snapshot-tar window:** two further passes —
nohup (`try2`, state 12 → 78) and under systemd (below).

**Systemd production shape:** daemon run as a transient
`kiri-m2151.service` (`KillMode=mixed`, `Delegate=yes`, matching
`packaging/linux/kiri.service`). At the kill:
watchdog cgroup `0::/system.slice/kiri-m2151.service/kiri-host`,
watchdog own session (`SID=PGID=pid`), agent SIGKILLed, then
`systemctl show` = `MainPID=15222 KillMode=mixed SubState=
running` (unit and daemon untouched), watchdog recovered the
tree (state 11 → 76, same identity, watchdog then exited).
**PASS** — this is the real-supervision proof §3.1 requires:
an agent-only SIGKILL leaves the mixed unit active and the
watchdog alive inside its cgroup; only unit stop sweeps it.

**Regressions:** bind-mount container =
`FailedPrecondition … unsupported_bind_mount`, kept running
(10 → 20); established-TCP container = `Internal` dump failure,
resumed (9 → 19), no export; destination collision =
`AlreadyExists` with the existing file's hash unchanged.

**Not VM-hit:** the post-CRIU/no-tar `stopped-idle` and
post-resume/pre-disarm windows are milliseconds wide and were
not reliably hittable by polling (attempts cycled all four
targets; the two fatal-required classes passed on the first
targeted attempts). Those stages are covered by the in-process
and black-box unit tests (§7: recovery on channel EOF with the
tree stopped in snapshot phase, disarm-without-signalling,
wrong-identity refusal) plus the snapshot-tar VM passes, which
are the same recovery state (CRIU finished, tree stopped,
watchdog armed) with a tar subprocess additionally present.
The reparented-to-PID-1 sighting was not sampled in-guest
(recovery completes faster than the poll cadence); survival is
proven by alive-after-kill sightings plus the recovery effects
themselves and the at-kill process evidence above.

## 9. Limitations and residual risks

- **VM-guest PID 1 topology refuses capture** (§3.4). macOS-host
  daemon + guest agent therefore cannot checkpoint until/unless
  the guest stops making the agent PID 1 (or a supervisor below
  PID 1 exists). This is documented, not silent.
- **Leaf-process external SIGKILL during the stopped window** is
  undetectable in principle by any `/proc` census (a stopped
  leaf killed externally leaves no dangling evidence; the same
  applies to CRIU's own freeze). The protocol still never
  reports success for a root/ancestor loss, and an external
  actor able to SIGKILL stopped tasks already has the
  capability to kill the tree outright.
- **Watchdog deadline recovery latency**: if the *agent* (alive)
  fails resumption, the watchdog recovers only at its deadline
  (capture timeout + 120 s grace, ≤900 s). The agent retries
  first; the deadline path is the net, not the norm.
- Threads have no pidfds; per-thread proof is census-based
  verification after leader signalling (§4). A hypothetical
  per-thread ptrace-stop surviving CRIU detach would be caught
  as unresolved (fail-closed), at the cost of a failed capture.
- Snapshot cost at realistic upperdir sizes remains unproven
  (carried from M2.12/M2.15; the VM workload upper is widened
  to 512 MiB for window timing, not a scale proof).
- No restore claim of any kind; M2.16 is untouched by design.

> **M2.15.2 cross-reference (later milestone, factual):** the
> watchdog recovery protocol described in §3.4/§3.5 above was
> hardened after an independent source review found that
> `stop_criu()` failed open (pidfd-open/stat/SIGKILL failures and
> the still-alive-after-5s case all proceeded to `resume_tree`),
> that the spawn→notify window left CRIU untracked if the agent
> died, and that CRIU helpers were not tracked. M2.15.2
> (`checkpoint-watchdog-correctness-report.md`) makes the watchdog
> spawn/pidfd-pin/supervise CRIU itself and gates every resumption
> on an explicit termination barrier. The M2.15.1 results and VM
> evidence below are preserved as the historical record of what
> was proven then; they are not retroactively claimed to have
> tested the M2.15.2 termination guarantees.
