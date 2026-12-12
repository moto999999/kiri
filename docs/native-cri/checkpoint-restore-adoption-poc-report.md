# M2.17 — Restore adoption PoC and format-v2 contract gate: report

**Status: CONDITIONAL GO** for the redesigned adoption architecture in
§1.3. The literal M2.16 §3.4 / task §5 design (rely on CRIU's pre-resume
notification response as the fail-closed barrier) is **NO-GO**: CRIU
4.3.1 logs a negative pre-resume response and resumes the workload
anyway (Verified in the PoC + upstream source). With the mandatory
redesigns C1–C6 (§1.3) every §12 exit criterion is met in the
disposable VM. No product code was changed; this milestone is a
hard architecture gate only.

Claim labels used throughout: **[PoC]** verified in this PoC's VM runs,
**[Kiri source]** verified in source at `feaa18c`, **​[Existing evidence]**
M2.12/M2.15/M2.15.2 reports/VM evidence, **​[Upstream]** CRIU 4.3.1
source/docs, **​[Inference]**, **​[Unverified]**.

## 1. Executive conclusion

### 1.1 Gate table (§12 exit criteria)

| # | Criterion | Result | Evidence |
|---|---|---|---|
| 1 | CRIU parentage + guardian pidfd from creation | **PASS** [PoC] | clone poc + every harness run: `CRIU_PIDFD_ACQUIRED` (ppid=agent) precedes `GATE_RELEASED` and `LAUNCHER_STARTED`; pidfd stored by kernel in clone3 (§4) |
| 2 | Restored root is direct child of agent | **PASS** [PoC] | census at pre-resume + post-restore: root `ppid == agent pid` in happy, two-stage, helper and real runs (e.g. real-happy root 14871 ppid 14865) |
| 3 | CRIU + helpers in destination cgroup or tracked equivalently | **PASS** [PoC] | CRIU pid in dest cgroup at every census; synthetic helpers tracked via CRIU-descendant census even after cgroup escape (§7) |
| 4 | Pre-resume notification allows freeze + census + register before execution | **PASS** [PoC] | freeze `frozen 1` in ~0.1 ms at pre-resume; complete census + `Proc`-equivalent registration built before positive response (§6) |
| 5 | Workload does not advance during frozen window | **PASS** [PoC] | 2.5 s holds: state file and pipe bytes unchanged in every scenario; counters empty during hold, advancing after thaw |
| 6 | Negative notification aborts restore, no survivors | **FAIL as specified for pre-resume; PASS under redesign C1** [PoC] | pre-resume negative: CRIU final `success=true`, workload advanced 4→13 (**fail-open proven**). Post-restore negative: CRIU aborts (`success=false`), tasks killed by CRIU, empty proof. Pre-resume negative with freeze held + kill: no execution, empty proof (§5.3) |
| 7 | Agent death → guardian cleanup + verified empty cgroup | **PASS** [PoC] | 4 agent-death scenarios + systemd agentdie: recovery 6–15 ms, `populated 0` + complete-census empty proof. Caveat: death *before* freeze at pre-resume receipt permits ≤1 tick with a Python-speed guardian; C fast-stop wins 5/5 (§8, C3) |
| 8 | Guardian death (agent alive) → agent fail-closed | **PASS** [PoC] | guardian-die-preresume: agent detects EOF, sends negative, keeps freeze, kills cgroup itself, empty proof |
| 9 | Real M2.15 artifact restored with continuity + new pipes | **PASS** [PoC] | fresh M2.15 capture (36 images) restored by harness: state 23 at freeze, counters 24…38 through fresh pipes, root fd1=`pipe:[34209]` (original was `pipe:[31277]`), fd0=`/dev/null` (§9) |
| 10 | Normal systemd topology passes | **PASS** [PoC] | `KillMode=mixed` units (supervisor MainPID → agent → guardian): happy + agent-death recovery; unit stop leaves nothing (§10) |

### 1.2 What was disproven

1. **CRIU pre-resume negative is fail-open in 4.3.1** [PoC][Upstream]:
   `cr-restore.c` logs `Pre-resume script ret code` and continues to
   `finalize_restore_detach()` (resume). Observed live: final RPC
   `success=true` with `cr_errmsg="RPC client reported script error"`,
   counters advanced 4→13 after the negative response.
2. **"CLONE_PARENT child generates no SIGCHLD"** (task §3.1 assumption)
   is false on kernel 6.8.0-147: signalfd delivered SIGCHLD for the
   CLONE_PARENT child, and the production-style generic
   `waitpid(-1, WNOHANG)` reaped it with the correct status [PoC].
   Design must not assume silence (§4.3).
3. **A reused destination cgroup poisons new clones**: after
   freeze+`cgroup.kill` cycles, a child cloned into the same cgroup
   (even after thaw, `frozen 0`) was SIGKILLed ~0.3 ms after clone3,
   before execve, by no traced syscall; `rmdir`+recreate of the same
   path fixed it instantly [PoC]. Production creates a fresh cgroup
   per container by design; restore must allocate a fresh destination
   cgroup per attempt and never reuse one (C5).

### 1.3 Mandatory redesign conditions (C1–C6)

- **C1 — Two-stage barrier, CRIU-enforced abort at post-restore.**
  Freeze + census + register at **post-restore** (negative there makes
  CRIU itself abort: `goto out_kill`, final `success=false` [PoC]
  [Upstream]), thaw, then freeze + re-census at pre-resume. A negative
  at pre-resume must be treated as an agent-enforced kill transaction:
  keep the cgroup frozen, kill it, verify empty, and ignore CRIU's
  misleading success response. Never rely on pre-resume negative alone.
- **C2 — Agent reaper must preserve the CRIU exit.** The existing
  generic reap loop (`waitpid(-1, WNOHANG)`, discard on map-miss
  [Kiri source]) *will* reap the CLONE_PARENT CRIU child and lose its
  status on the floor. Restore code needs a pending-exits record keyed
  by (pid, starttime) or a dedicated `waitid(P_PIDFD, WNOWAIT)` +
  `waitpid(__WALL)` path; both proven workable here (§4.3).
- **C3 — Guardian recovery first action is pidfd SIGSTOP, in native
  code, before any logging.** Agent death at pre-resume receipt:
  Python guardian lost the race by exactly one tick in 9/9 trials; the
  C fast-stop sidecar won 5/5 (state unchanged) [PoC]. The Rust
  watchdog must SIGSTOP via the retained pidfd as its first action on
  agent-loss detection, then freeze, then kill (§8).
- **C4 — clone3-only restore spawn.** The clone(2) fallback cannot
  provide a pidfd (no field) [Kiri source][PoC]; a restore spawn that
  falls back must fail closed. `CLONE_PARENT` requires the *caller*
  (guardian) not be PID 1 [Upstream][PoC invalid-combo EINVAL for
  exit_signal≠0]; guardian is the agent's child in both topologies.
- **C5 — Fresh destination cgroup per restore attempt** (§1.2.3).
- **C6 — Helper tracking beyond the cgroup.** Containment is
  cooperative (a root helper escaped to `/` in our test). Census must
  include the CRIU process subtree, track helpers by (pid,starttime)
  pidfds, and kill strays individually — `cgroup.kill` would also
  kill the adopted tree (§7).

With C1–C6 accepted as design requirements, the architecture is a GO
for a format-v2 + restore implementation milestone. Without C1/C3 it
is a NO-GO.

## 2. Source-to-harness mapping

Inspected at `feaa18c` [Kiri source]: `kiri-init/src/linux/{agent.rs,
container.rs, sys.rs, cgroup.rs, procfs.rs, checkpoint.rs,
checkpoint_watchdog.rs, criu.rs}`, daemon CRI checkpoint modules,
`kiri-proto`, M2.12 PoC scripts/logs, M2.15/M2.15.1/M2.15.2 reports and
guest scripts. (No M2.16 report exists in the repo; §3.4 was taken
from the task text.)

| Production primitive [Kiri source] | Harness emulation | What it cannot prove |
|---|---|---|
| `agent::serve_loop`: signalfd(SIGCHLD blocked), `reap()` = `waitpid(-1, WNOHANG)` loop discarding map-misses, `procs: HashMap<pid, Proc>` | Python agent: same loop shape (generic reap recording every pid/status/class), `registration` dict as `Proc` equivalent | Real agent integration (pending-exit table, `finish()`/teardown interplay, exec admission) — C2 is required precisely because the harness records what production discards |
| `container::spawn`: clone3 `CloneArgs{flags: INTO_CGROUP\|NEWNS\|…, exit_signal=SIGCHLD, cgroup=fd}`, pre-exec child setup, `cgroup_ready` gate pipe on clone2 fallback | Guardian clone3 + C pre-exec launcher + gate pipe (release only after pidfd stored) | Rust child-branch code between clone and exec; production gate is the `cgroup_ready`/root_ready pipes, not a pidfd gate (C4 adds this requirement) |
| `sys::clone3` + clone2 fallback (`clone_flags` drops pidfd/cgroup/>32-bit flags) | clone3-only path; clone2 tested separately in poc | Fallback behaviour on kernels/seccomp blocking clone3 (must fail closed for restore, C4) |
| `cgroup::freeze` (write `cgroup.freeze`, poll `cgroup.events`), `container::kill_cgroup` (`cgroup.kill`, poll `populated 0`, fallback freeze+kill each) | Same writes/polls, plus independent complete-census empty proof | Production teardown ordering (`container::teardown`), limits application |
| `procfs::census_tree` complete fail-closed census; pidfd open/send via `ProcSource` | Python complete `/proc` census (errors recorded, vanished listed), pidfd syscalls via ctypes | Thread-level census fidelity of the Rust implementation (harness counts processes; threads via task listing not asserted) |
| M2.15.2 watchdog: watchdog spawns CRIU itself (`Command::spawn` → pidfd pin → `CRIU_STARTED`), subreaper, termination barrier (freeze main via pidfd, track all, SIGKILL via pidfds, empty discovery), `DISARM` gate | Guardian spawns CRIU via clone3 (CLONE_PARENT) instead of as its own child — the §3 design delta under test; barrier = SIGSTOP-first + freeze + pidfd SIGKILL + `cgroup.kill` + empty proof; DISARM gate identical in shape | The real watchdog's barrier state machine under D-state helpers (scripted tests already cover [Existing evidence]); a *sibling* CRIU cannot be reaped by the guardian (§4) so the real integration needs C2 |
| Capture: watchdog-derived dump argv (`expected_criu_args`: `--leave-stopped --file-locks --external mnt[/etc/hostname]:hostname …`), upper tar snapshot while stopped, etc payloads, inventory | Real capture reused unchanged for the real-artifact phase (same binaries/client as M2.15.2) | Capture-side changes needed for v2 (§11) are not implemented here |
| CRIU probe/trusted path (`resolve_trusted`, floor 4.3.1 [Kiri source]) | Guest-built CRIU 4.3.1 at `/usr/local/sbin/criu` (same trusted path) | Host distro CRIU packaging |

## 3. Guardian/CRIU spawn ownership (§3.1 primary candidate, tested first)

### 3.1 Model tested [PoC]

```
agent (pid A)
 ├── guardian (fork child of agent; control SEQPACKET socketpair)
 │     └── clone3(CLONE_PARENT|CLONE_PIDFD|CLONE_INTO_CGROUP|CLONE_NEWNS,
 │                exit_signal=0, cgroup=<dest fd>)
 │            └── C launcher (mount --make-rprivate /, gate read,
 │                LAUNCHER_STARTED line) -> exec criu swrk <fd45>
 │     └── fast_stop sidecar (C): polls ctrl HUP, pidfd SIGSTOP (§8)
 └── restored root (CRIU rst_sibling => sibling of CRIU => child of A)
```

Sequence per restore (timestamps are wall-clock in every scenario log):
ARM/HELLO → agent creates fresh pipes → `SPAWN` + SCM_RIGHTS(pipe write
ends) → guardian creates gate/log pipes + RPC socketpair, sends RPC
client end to agent (`RPC_FD_SENT_TO_AGENT`) → agent ACKs
(`RPC_ACK_RCVD` in guardian) → guardian `CLONE3_ABOUT_TO_CALL`
(flags `0x200029000` = PARENT|PIDFD|NEWNS|INTO_CGROUP) →
`CRIU_PIDFD_ACQUIRED` (delta ~1 ms, `criu_ppid_at_acquire == agent`,
`criu_cgroup_at_acquire == dest`) → `GATE_RELEASED` →
`LAUNCHER_STARTED mode=criu pid=… ppid=<agent> cgroup=0::/m217/<dest>`
→ `CRIU_STARTED` to agent → agent sends RPC RESTORE.

The launcher gate is load-bearing evidence, not decoration: the
launcher blocks on the gate until the guardian has stored the pidfd,
so *no target code can execute before the guardian owns the pidfd* —
the same shape as production's pre-exec `cgroup_ready` gate
[Kiri source]. CRIU therefore cannot act untracked at any instant,
including agent SIGKILL between clone and exec (guardian kills via
pidfd; launcher is still gated or already CRIU, both pidfd-owned).

Clone2 fallback note: production `sys::clone3` falls back to clone(2)
dropping the pidfd field [Kiri source]. The poc proved clone2 can
preserve CLONE_PARENT parentage but *cannot* deliver a pidfd
[PoC], so restore spawn must require clone3 success (C4).

### 3.2 Alternatives (§3.2)

Not needed: the primary candidate passed every ownership test.
For the record, the rejected alternative remains rejected: agent
spawns CRIU then guardian pins it via notification/`/proc` scan — a
spawn-to-registration window exists by construction [Kiri source:
M2.15.2 report §2]. The inert-launcher-gate alternative is subsumed
by the tested gate. A permanent restore-only supervisor as parent of
the restored root was not considered further because the direct-child
requirement held (§4).

## 4. Parentage, pidfd and reaping

### 4.1 clone3 semantics [PoC] (clone-poc.log, all PASS)

- Child `ppid == agent` (not guardian) at gated state and after exec;
  guardian pid is its sibling.
- pidfd present at clone return, before gate release:
  `pidfd-at-clone-before-gate|PASS` with the fd transferred to the
  agent only as independent evidence (the guardian retains its own).
- `CLONE_INTO_CGROUP` placement is atomic: while the launcher is
  still gated (no user code run), `/proc/<child>/cgroup` already reads
  the destination *(cgroup-atomic-gated|PASS)*. No pre-exec cgroup
  move is needed — answering task §3.1's question directly.
- `CLONE_NEWNS`: child mount namespace differs from agent's; a tmpfs
  marker mounted by the agent before clone is visible in the child's
  mountinfo (copy semantics), and the launcher's `MS_REC|MS_PRIVATE`
  keeps CRIU's mounts out of the agent's namespace [PoC]. Production
  implication: prepare mounts (rootfs overlay, etc staging) in the
  agent namespace *before* the guardian clones, then privatise in the
  launcher — exactly the M2.12 `unshare --mount --propagation private`
  arrangement [Existing evidence], now inside the clone child.
- Invalid combination `CLONE_PARENT` + `exit_signal=SIGCHLD` →
  `EINVAL` (22) [PoC], matching clone(2) rules [Upstream].
- Orphan test: launcher forks a grandchild then exits; grandchild
  reparents to the **agent** (subreaper ancestor), never to the
  guardian (sibling) [PoC] — see §7 for helper consequences.

### 4.2 Who reaps what [PoC]

- Guardian `waitpid(criu_pid)` → `ChildProcessError ECHILD (10)`
  always (recorded in every recovery: `guardian_reap_attempt`).
  The guardian proves death via its pidfd (`CRIU_PIDFD_EXITED`),
  never via wait.
- Agent reaps CRIU (its real child via CLONE_PARENT): generic
  `waitpid(-1, WNOHANG)` matched it in the poc (exit 7) and in
  harness runs (`criu_reap.by = generic-WNOHANG`, code 0 on success,
  1 on CRIU abort, 137 when SIGKILLed) [PoC]. `waitid(P_PIDFD,
  WNOWAIT)` also worked in the poc (si_pid/si_status correct) and
  left the zombie for a subsequent `waitpid(__WALL)` [PoC].
- Zombie lifetime: child remains `state=Z, ppid=agent` until the
  agent reaps (§4.3); pidfd becomes readable at exit *before* reap,
  so guardian confirmation does not depend on agent reaping.

### 4.3 The SIGCHLD surprise [PoC]

With `exit_signal=0`, a signalfd in the agent still received
`SIGCHLD` for the CLONE_PARENT child (control child also delivered,
proving the signalfd path). The task text's "does not generate the
ordinary SIGCHLD notification" does not hold on 6.8.0-147. Design
consequence (C2): the production agent's signalfd loop will wake for
CRIU exit and its generic reap will consume it — usually *before*
the restore path looks. Current production `reap()` discards
map-miss pids [Kiri source], which would silently drop the CRIU
status. Not fatal (guardian pidfd + RPC final response carry the
outcome) but the restore implementation must record pending exits
or use the `__WALL`/`P_PIDFD` path deliberately — and must not be
written assuming no SIGCHLD arrives. **[Unverified]** on other
kernels; the 6.8 behaviour is what production Linux hosts run.

## 5. CRIU RPC restore and the pre-resume barrier

### 5.1 Transport and request [PoC][Upstream]

CRIU 4.3.1 service handling: the standalone `criu service` rejects
`rst_sibling` and `inherit_fd` ("not allowed in standalone service"
[Upstream `cr-service.c`]); the **swrk** worker (`criu swrk <fd>`,
used by libcriu) accepts both. The agent is the RPC client (socketpair
client end received from the guardian before CRIU exists, §3.1);
CRIU is spawned with the server end as fd 45. Request actually sent
(logged in every run, `RPC_RESTORE_REQUEST`):
`type=RESTORE, opts.images_dir=<abs>, images_dir_fd=-1 (required
proto2 field), log_level=4, log_file=restore.log, notify_scripts=true,
rst_sibling=true, manage_cgroups_mode=IGNORE(0), root=<prepared
rootfs>, file_locks=true, external=[mnt[hostname]:…, mnt[hosts]:…,
mnt[resolvconf]:…], inherit_fd=[{fd:11,key:"pipe:[<orig1>]"},
{fd:12,key:"pipe:[<orig2>"]}]` (generated from the 4.3.1
`rpc.proto`, sha256 `b257d62a…` in evidence). `file_locks=true`
matches capture (`--file-locks` [Kiri source]); the real artifact in
§9 contained **no** `filelocks.img`, and restore succeeded with the
option set — including the option when no locks exist is harmless
[PoC]. (v2 records lock presence explicitly, §11.)

### 5.2 Observed notify sequence [PoC]

```
pre-restore (no pid) → setup-namespaces (pid=root) →
post-setup-namespaces → post-restore (pid=root) → network-unlock →
pre-resume (no pid) → [agent freezes] → post-resume → RESTORE resp
```

`CriuNotify.pid` is set only for setup-namespaces/post-restore in
4.3.1 (`send_criu_rpc_script` [Upstream]) — confirmed live. At
pre-resume the agent therefore identifies the root from the frozen
census (exactly one dest-cgroup process with `ppid == agent`, ≠ CRIU
pid) and cross-checks it against the post-restore pid [PoC]. This is
authoritative for the same reason production census is: complete
enumeration or fail (§7).

### 5.3 Negative responses: the core finding [PoC][Upstream]

- **pre-restore / setup-namespaces / post-restore**: negative →
  `run_scripts` returns error → restore aborts (`goto out_kill`;
  CRIU SIGKILLs restored tasks itself). Final resp `success=false`.
  Post-restore-negative scenario: PASS, empty proof, CRIU exit 1.
- **pre-resume**: negative → `pr_err("Pre-resume script ret code")`
  and execution continues to resume (`cr-restore.c` 4.3.1, lines
  2345–2356 [Upstream]). Live proof (`negative-nofreeze`): final
  `success=true` with `cr_errmsg="RPC client reported script
  error"`, counters 4…13 after the negative. **The pre-resume
  notification is a rendezvous, not an enforcement point.**
- **pre-resume + freeze held + kill** (`negative-freeze-kill`):
  agent freezes, censuses, sends negative, keeps the cgroup frozen,
  `cgroup.kill`s (CRIU included) and verifies empty: no execution,
  no survivors [PoC]. This is C1's second stage.
- **CLI action-script hook** has identical `run_scripts` semantics
  [Upstream], so the M2.16 concern about the CLI hook applies
  equally to RPC pre-resume; RPC is still required because
  `rst_sibling`/`inherit_fd` are swrk-only [Upstream].

### 5.4 Freeze deadlock test [PoC]

CRIU is inside the destination cgroup and blocked in `recv` awaiting
the notify response when the agent freezes the cgroup. `frozen 1`
arrived in ~0.1 ms (ptrace-stopped tasks count as frozen on this
kernel); the agent then censused, registered, sent the positive
response (buffered in the socket while CRIU is frozen), and thawed —
CRIU woke, read the response, and completed. **No deadlock** in
either ordering (freeze-while-blocked and send-while-frozen), in
happy, two-stage, real and systemd runs.

## 6. Freeze-window non-execution evidence [PoC]

Every scenario's `FREEZE_PROOF` (2.5 s hold ≥ the required 2 s):
`state_at_freeze == state_after_hold` (synth `3`, real `23`),
`output_bytes_during_hold == 0`, tree pid/starttime set unchanged,
census identical after hold. After thaw, counters resume from the
dump value +1 (synth 4…, real 24…) through the *new* pipes and the
agent reaps the root on termination (SIGKILL via starttime-verified
pidfd, code 137 recorded by generic reap).

## 7. Cgroup and helper containment [PoC]

- CRIU's own cgroup is the destination (`criu_cgroup_at_acquire`,
  census `criu_in_dest=true` in every registration); restored root
  and descendants are in the destination cgroup; the guardian and
  agent remain in the session/unit cgroup (`HELLO_GUARDIAN.cgroup`).
- With `manage_cgroups_mode=IGNORE` CRIU does not move restored tasks
  back to their recorded cgroups; they stay where they were forked
  (the destination) — observed in every census.
- Real CRIU restore helpers (restorer/compel children) were inside
  the destination cgroup in all censuses (`criu_descendants=[]`
  normally: helpers are short-lived or are the restorer whose
  children *are* the restored tree). No real-CRIU helper escaped in
  any run.
- Synthetic launcher helpers (forked pre-exec by the launcher, so
  their ppid is the CRIU pid): `helper-cleanup` — helper found in
  dest cgroup at census, orphaned to PID 1 when CRIU exited
  (`helper_ppid_now=1`; the guardian's subreaper does **not** capture
  a sibling's orphan, §4.1), killed via its census pidfd
  (starttime-verified, res 0), workload unaffected.
  `helper-escape` — helper moved itself to the root cgroup (`/`)
  before exec; dest census missed it (`helpers_in_dest=[]`) but the
  CRIU-subtree census found it (`criu_descendants=[pid]`), and the
  same pidfd kill worked. **Containment is cooperative, not
  enforced**: a root helper can leave the cgroup; only census +
  pidfd tracking (C6) closes the hole, and only for helpers that
  were observed at census time. A helper forked *and* orphaned
  *and* escaped before the first census would evade even that —
  mitigated in practice because the freeze census happens while
  CRIU (their ancestor) is still alive and blocked at the barrier,
  so the subtree is intact and enumerable. [Inference for the
  pre-census-double-fork case; Unverified]
- Empty-cgroup proof used everywhere: `cgroup.events populated=0`
  **and** `cgroup.procs` empty **and** complete-census has no pid
  with the destination cgroup, with zero census errors. The harnesses
  never cleaned up a rootfs/cgroup before this proof. (Dest cgroups
  end `frozen 1` after recoveries by design; the harness `rmdir`s
  and recreates per run, C5.)

## 8. Failure-injection matrix (§7 rows)

| Failure point | Result [PoC] |
|---|---|
| Before guardian armed | No CRIU can exist: clone happens only inside the guardian after ARM+ACK handshake; agent death pre-spawn → guardian exits not-armed, nothing spawned (code path; SPAWN_ABORT observed in development runs) |
| Immediately before CRIU creation | `RPC_ACK_RCVD` precedes `CLONE3_ABOUT_TO_CALL` in every guardian log; no window |
| Immediately after CRIU creation | pidfd acquired + gated before any target code (§3.1) |
| During CRIU startup | `criu-kill-midrestore` PASS (guardian pidfd SIGKILL at setup-namespaces; RPC EOF; empty proof) |
| During image restore | Same + agent-death recoveries below |
| Immediately before pre-resume notification | No dedicated scenario; mechanism proven at neighbouring points (SIGSTOP-first recovery). **[Unverified as a distinct row]** |
| While notification handled | `agent-die-preresume-after-freeze` PASS (state unchanged, empty proof) |
| While cgroup frozen | PASS: guardian SIGSTOP/freeze/kill on frozen tree, state unchanged |
| After positive, before thaw | `agent-die-after-positive-before-thaw` PASS (state unchanged; CRIU killed frozen, never resumed tasks) |
| Immediately after thaw | `agent-die-after-thaw` PASS with note: workload executed 1 tick post-thaw (it was already registered/adopted), then guardian terminated it (no DISARM received) and proved empty. Fail-closed, not silent adoption |
| CRIU exits while guardian active | Happy paths: pidfd exit event, agent generic reap (code 0), DISARM accepted only then |
| Guardian dies, agent lives | `guardian-die-preresume` PASS: agent detects ctrl EOF + reap, sends negative, keeps freeze, kills cgroup itself, reaps CRIU (137), empty proof |
| Agent dies, guardian lives | 4 scenarios PASS (below) |
| Helper survives CRIU | `helper-cleanup` / `helper-escape` PASS (pidfd kill, verified gone, workload unaffected) |

Agent-death-at-pre-resume-receipt (before freeze) is the subtlest row
and deserves its own paragraph. CRIU, seeing RPC EOF, proceeds
through its fail-open path and detaches the tasks; the parent
workload's next write is effectively immediate on detach. The Python
guardian (poll → JSON log with fsync → pidfd SIGSTOP) lost this race
by exactly one tick in 9/9 development trials (state 3→4, child
unticked, no survivor). The C fast-stop sidecar (poll HUP → pidfd
SIGSTOP as first action) won 5/5 (state stays 3) [PoC]. In the final
fresh run (C sidecar active) the scenario passes. Production
consequence is C3: the Rust watchdog's agent-loss path must SIGSTOP
via pidfd before any logging or allocation-heavy work; even if it
loses, the bound is one tick of an about-to-be-killed tree, never an
unmanaged survivor — but the strict "no execution before
registration" invariant then depends on guardian wake latency, which
is why C3 is a condition, not a nicety.

**Simultaneous agent+guardian loss.** If both are SIGKILLed while the
service stays active, the destination tree (frozen or, after thaw,
running) has no live authority: nobody freezes, kills, or registers
it. It remains contained in its cgroup but unmanaged until unit stop
(`KillMode=mixed` then SIGKILLs the whole unit cgroup, including the
destination cgroup as a descendant in the production topology
[Kiri source: daemon unit `Delegate=yes` shape, M2.15.2 evidence])
or an administrator intervenes. No process-supervision model
available here closes this without a third survivor; the systemd
unit-stop path is the documented external bound, exactly as in
M2.15.2's watchdog analysis [Existing evidence]. The daemon (still
alive as agent's parent in production) can detect agent death from
the link loss and at minimum freeze the destination cgroup — noted
as a production hardening option, **[Unverified]** in this harness
(supervisor in §10 logs and waits; it does not freeze).

## 9. Real M2.15 artifact round-trip [PoC]

Fresh in-VM capture with the unchanged M2.15.2 binaries/client
(host-process topology): container `m217counter:v1` (workload2.c,
parent+child tickers), capture `ckpt-345913669675d6d4cf56`, 36 CRIU
images (130 695 bytes), `leave_stopped`/`ptrace`, own pid/net/ipc/
mnt/uts/cgroup namespaces, etc×3 payloads, **no `filelocks.img`**
despite `--file-locks` (also true of M2.15 artifacts [Existing
evidence]). Manifest is v1 (`proto_protocol=17`; full summary in
`lab/m217-restore-adoption-poc/evidence/real-manifest-summary.json`).

Harness restore of that artifact (prepared overlay from
`rootfs/upper.tar` + the original lower layer read from the still-
running original container's mountinfo; etc payloads staged from
`external/`; original pipe inodes 31277/31278 read experimentally
from the original's `/proc/<pid>/fd` — the M2.12 method
[Existing evidence] — and mapped to fresh pipes 34209/34210 via
`inherit_fd`):

- freeze proof at pre-resume: state.txt `23` before/during/after
  2.5 s hold; census: root (in-ns pid 1) ppid=agent, tree 2 processes,
  all in dest cgroup; fd0=`/dev/null` (closed-stdin shape preserved),
  fd1/fd2 = new pipes.
- after thaw: counters 24…38 on both tickers through the new pipes
  (continuity from dump value 23), root reaped on termination.
- `real-negative-freeze-kill` and `real-agentdie-preresume` also PASS
  on the real artifact (state/file unchanged, empty proofs).

Sufficient-from-v1 properties (experimental use only): images +
upper.tar + etc payloads + lower-layer digest (layer content itself
resolved from the live daemon store on the same VM), pipe inodes
from the still-running original consistent with image records, and
the manifest's aggregate census. Values that had to be obtained
outside the manifest: pipe identities (no v1 field), lower-layer
location (digest only), and the rootfs mount arrangement (rebuilt
from mountinfo). This is **not** a claim that Kiri supports
restoring v1 artifacts in product (§11 keeps the v1 reject policy);
it proves the images are restorable by this arrangement, which is
what the v2 contract must make self-describing.

## 10. Real systemd topology [PoC]

Disposable-VM units (`KillMode=mixed`, `Delegate=yes`, supervisor =
MainPID → agent → guardian; destination cgroup under the unit
tree's `/sys/fs/cgroup/m217/…`):

- `kiri-m217-happy`: MainPID 15101 running during restore; happy
  adoption PASS; after supervisor exit the unit is inactive/dead and
  no harness process remains.
- `kiri-m217-agentdie`: agent self-SIGKILLs at pre-resume under
  freeze; supervisor reaps it (status 9), observes guardian alive
  (`guardian_pid` from agent result), guardian recovers in ~12 ms
  (SIGSTOP res 0, empty proof), supervisor exits only after the
  guardian is gone; unit stop leaves nothing (`left_harness=none`,
  dest `populated 0`).

What this does not prove: integration into the real `kiri-init`
agent (its event loop is single-threaded — during a restore the
agent would block in the RPC loop exactly as the harness agent does,
but production must also keep reaping other containers, DNS, etc.;
that scheduling is M2.18's problem, §12).

## 11. Artifact format-v2 contract (proposal)

Grounded in §5–§9: v1 was sufficient for an *experimental* restore
only because the original container, daemon store and `/proc` were
still around to supply what the manifest lacks. A product restore
must reject anything it cannot derive from the artifact + trusted
runtime state. Fields below are the **minimum** v2 additions/changes;
everything not listed stays as v1 (ids, origin, kernel/arch/cgroup,
image/layers, namespaces inventory, rootfs snapshot+capabilities,
state). Types: `u32/i64/u64` = JSON numbers (bounds as v1),
`hex64` = bare lowercase sha256 hex, `enum` = closed string set
(unknown ⇒ reject), `list[X]` bounded as v1 pattern.

| Field | Type | Authoritative source | Provenance | Security-sensitive | Required? Absence ⇒ |
|---|---|---|---|---|---|
| `stdio.stdout_pipe.inode` / `stdio.stderr_pipe.inode` | `u64` | Agent at capture: `/proc/<root>/fd/{1,2}` link + `stat` inode, cross-checked against CRIU image pipe id when decodable by trusted tooling | capture | Yes — become CRIU `inherit_fd` keys | **Required** for each non-TTY pipe stream; reject. (v1 `stdout_pipe`/`stderr_pipe` resources carry no identity [Kiri source] — the experimental decoder in §9 replaced this) |
| `stdio.stdin` | `enum{dev_null, pipe, closed}` + `inode:u64?` | Agent fd0 kind at capture (facts `stdin_kind` exists [Kiri source]) | capture | Yes | Required; reject. `dev_null` ⇒ restore opens `/dev/null` trusted path, no inherit. `pipe` ⇒ inode required + runtime-created pipe. Any other kind ⇒ reject at capture eligibility |
| `stdio.tty` | `bool` (must be false) | Agent facts + spec | capture | Yes | Required `false`; `true` ⇒ reject at capture *and* restore |
| `spec.argv` | `list[string]` | Engine `Spec` (entrypoint+cmd merged as the agent received them) [Kiri source] | capture (daemon-held spec wins; agent may cross-check argv[0]/comm) | No (workload already running; not re-exec'd) | Required for provenance/diagnosis; restore must **not** re-exec from it [Inference]. Absence ⇒ reject (v2 capture always has it) |
| `spec.env` | `list[string]` (`K=V`) | Engine `Spec.env` | capture | Sensitive (may contain secrets — store 0600 as all payloads; never log) | Required; reject if absent. Not used to construct the restored env (CRIU restores it) |
| `spec.cwd` | `string` (abs, `/`-rooted) | Engine `Spec.cwd` | capture | No | Required; reject if absent/relative |
| `spec.user` | `string` (as configured; `""`=root default per Docker) + `resolved_uid`, `resolved_gid`, `supplementary_gids:list[u32]` | Engine spec + agent `/proc/<root>/status` Uid/Gid/Groups at capture | capture (agent-resolved wins) | Yes | Required resolved ids; reject absence. Restore cross-checks CRIU-restored creds against these |
| `spec.hostname`, `spec.domainname` | `string` | Engine spec (`hostname`, domainname if present) + etc-hostname payload | capture | No | Optional → default from etc payload / short id. Absence ⇒ safe default (payload) |
| `spec.network_mode` | `enum{none, bridge, host, container:<id>, custom}` **explicit** | Engine `Spec.network_mode` + agent net-ns ownership proof | capture | Yes | Required; reject absence. `host`/`container:` ⇒ reject unless a future milestone proves shared-ns restore (v1 eligibility rejected these [Kiri source]) |
| `spec.network_shape` | object `{netns_ownership, interfaces:u32, has_ipv4, has_ipv6, has_lo_only}` | Agent census at capture | capture | Yes | Required (ownership part); reject absence. `none` must be distinguishable from “no addresses but bridged” — §9's containers are `none` with loopback only |
| `security.uid/gid` | see `spec.user` resolved | | | | |
| `security.cap_effective/permitted/inheritable/bounding` | `u64` each (bitmask, cap bit n = bit n) | Agent `/proc/<root>/status` Cap* at capture | capture | **Yes** | Required all four; reject absence. Restore verifies restored CapEff ⊆ captured permitted; mismatch ⇒ kill, don't adopt |
| `security.no_new_privs` | `bool` | Agent `status.NoNewPrivs` | capture | Yes | Required; reject absence |
| `security.seccomp_mode` | `enum{disabled, filter, strict}` + `seccomp_filter_count:u32` | Agent `status.Seccomp/Seccomp_filters` (CRIU `seccomp.img` already in images [PoC]) | capture | Yes | Required; reject absence. Restore must not *add* filters (CRIU restores the captured one) |
| `security.apparmor_label`, `security.selinux_label` | `string` (bounded, `""`=none) | Agent `/proc/<root>/attr/current` best-effort decode | capture | Yes | Required fields; empty string allowed (= unconfined/none at capture). Absence ⇒ reject |
| `spec.limits` | object `{memory_max_bytes, cpu_quota_us, cpu_period_us, cpu_weight, pids_max}` (0=unlimited per Kiri convention) | Engine `Spec.limits` [Kiri source] | capture (daemon) | No | Required; absence ⇒ reject. Restore applies to the fresh dest cgroup *before* thaw |
| `spec.restart_policy`, `spec.log_config` | respective Engine types (bounded strings) | Engine `Spec` | capture | No | Required for adoption bookkeeping (daemon must know whether/how to restart a restored container); reject absence |
| `spec.stop_signal`, `spec.stop_timeout_s` | `u32?`, `i64?` | Engine `Spec` | capture | No | Optional → defaults SIGTERM/10 s as today |
| `capture.file_locks` | `enum{present, absent_proven, unknown}` | **Provenance problem in v1**: `--file-locks` was passed but presence is unprovable from the manifest [Kiri source][PoC: v1 artifact had no `filelocks.img`] | capture | Yes | Required; `unknown` ⇒ restore **rejects** (v2 capture must prove it: agent-side lock scan is future work — until then v2 capture either proves absent or records present; `unknown` is the fail-closed value). If `present`, restore passes `file_locks=true` |
| `capture.external_resources` | reuse v1 `resources[]` (etc×3 stay `captured_in_artifact` with mandated targets [Kiri source]) | capture | capture | Yes (targets) | As v1; mount targets are container-internal constants, never host paths |
| `criu_images.files[]` | `list{path (rel, no symlink), size_bytes:u64, sha256:hex64}` | Registry staging hash per file (daemon already hashes during pull [Kiri source]) | capture→registry | Yes (integrity) | **Required, non-empty**; reject absence/mismatch. Replaces v1 aggregate count+size (`criu_images.file_count/total_size_bytes` stay for compatibility but are no longer sufficient) |
| `compat.kernel_release`, `compat.architecture`, `compat.cgroup_mode`, `compat.criu_version` | as v1 fields (promote to a `compat` object or keep top-level) | probe/capture facts | capture | No | Required; restore-time checks unchanged (exact kernel string, arch equality, cgroup v2, CRIU ≥ capture and ≥ floor 4.3.1 [Kiri source]) |
| `compat.criu_build_capabilities` | `list[enum token]` from **probe**, not self-report | Agent prober | capture | Yes | Required tokens for restore: `swrk-restore-sibling`, `inherit-fd`, `external-mounts`, `ptrace-collection`…; restore requires the *host* probe to offer them |
| `compat.restore_supported` | `bool` + `restore_reject_reasons:list[string]` | Capture-time eligibility verdict (the full M2.13/M2.14 evaluator output, not just pass/fail) | capture | Yes | Required; restore rejects when false or reasons non-empty |
| `provenance.origin_instance_id` | as v1 | daemon instance id | capture | Yes | Required; **trusted only same-instance in v2.0** (restore on a different instance ⇒ reject, as v1 compatibility already does [Kiri source]). Cross-instance restore needs a signature scheme — out of scope, noted |
| `provenance.capture_agent_protocol` | rename of `runtime.proto_protocol` | `kiri_proto::PROTOCOL` at capture [Kiri source] | capture | No | Required, but **informational only** (see below) |

**Compatibility negotiation replacing proto equality** [Kiri source:
`validate_compatibility` currently requires
`manifest.runtime.proto_protocol == host.proto_protocol`]: that
conflates *capture-time wire protocol* with *restore capability*.
v2 replaces it with: (a) `format_version` gate (v1 ⇒
`restore_format_unsupported` at restore, still readable/exportable);
(b) host CRIU probe caps ⊇ `compat.criu_build_capabilities`
required tokens; (c) kernel/arch/cgroup equality as today;
(d) a restore-capability handshake at the agent protocol layer in
the restore implementation milestone (daemon asks agent “can you
restore format 2 with caps X?” — answer from the agent's own probe,
never from the manifest). `capture_agent_protocol` is kept for
diagnosis/forensics only and must never again be compared for
equality against the current `PROTOCOL`.

**Trust rules (unchanged from v1, restated [Kiri source]):** artifact
data never authorizes host mounts, devices or paths — rootfs is
rebuilt from layer digests + upper payload, externals from payloads
to mandated targets, CRIU options are derived by the agent from
validated fields + live probe. Checksums are integrity, not
authenticity; same-instance provenance is the v2.0 trust anchor.

**v1 policy (explicit):** format 1 remains readable and exportable
exactly as today; Kiri *restore* of a v1 artifact returns the stable
error **`restore_format_unsupported`** before any CRIU invocation.
(This PoC's experimental v1 restore used lab-only decoding and does
not change that policy.)

## 12. Remaining unverified assumptions and limitations

- **Production agent integration** [Unverified]: single-threaded loop
  scheduling during a multi-second RPC restore, interaction with
  `finish()`/teardown/DNS, exec admission during restore, and the
  C2 pending-exit design are all unimplemented. The harness agent
  blocks in the RPC loop by design.
- **Pre-resume-death race in Rust** [Inference]: C sidecar won 5/5,
  Python lost 9/9; Rust watchdog wake latency is expected to match
  C within an order of magnitude, but the exact bound vs CRIU's
  finalize path is **[Unverified]** until implemented and measured.
- **SIGCHLD-on-CLONE_PARENT** [PoC on 6.8; Unverified elsewhere].
- **Poisoned reused cgroup** [PoC on 6.8.0-147]: mechanism inside
  the kernel freezer/cgroup code not isolated; treated operationally
  (fresh cgroup per attempt, C5). Whether it reproduces on other
  kernels **[Unverified]**.
- **Helpers forked-and-escaped before first census** [Unverified]
  (§7). Real CRIU helpers behaved; adversarial helpers are out of
  model (workload is already root-capable code when running).
- **Simultaneous agent+guardian loss** (§8): bounded only by unit
  stop. Daemon-side freeze-on-link-loss noted, **[Unverified]**.
- **VM-guest PID 1 topology**: guardian is the agent's child, so
  CLONE_PARENT's init restriction does not bite the guardian; but
  the whole watchdog design still refuses VM-guest PID 1 capture
  [Kiri source] and restore inherits that refusal. Not exercised.
- **Scope exclusions honoured**: no TTY/open-stdin/binds/volumes/
  devices/`--init`/established-TCP/file-lock-*present* restore
  (the v1 workload has none; `file_locks=true` with no locks is the
  only lock-adjacent evidence), no pod/shared-namespace restore,
  no cross-kernel/host portability.
- **Python harness guardian** is slower than the Rust watchdog by
  design of the experiment; ALL guardian-timing conclusions for
  production rely on the C sidecar data point + C3, not on Python
  timings.

## 13. Recommendation for M2.18

**Proceed to M2.18 as a format-v2 capture-contract milestone**
(manifest v2 types + capture recording §11 fields + per-file CRIU
checksums + eligibility verdict persistence + `proto_protocol`
demotion), gated on recording C1–C6 as design requirements in the
M2.18 design doc. Do not implement product restore in M2.18 until
v2 artifacts can be captured; the restore runtime milestone that
follows must implement, in order: (1) guardian clone3 spawn with
gate + clone3-only fail-closed (C4), (2) agent pending-exit reaping
(C2), (3) two-stage post-restore/pre-resume barrier with
freeze-held kill semantics (C1), (4) SIGSTOP-first guardian recovery
(C3), (5) fresh dest cgroup + helper census tracking (C5/C6),
(6) `restore_format_unsupported` for v1. If C1 or C3 is rejected in
design review, restore remains **NO-GO** and M2.18 should be
capture-hardening only.

## Appendix A — Reproduction

Everything ran in the disposable lab VM (QEMU/KVM, Ubuntu 24.04
cloud image, kernel `6.8.0-147-generic`, guest-built CRIU 4.3.1
`criu check` OK; host never ran CRIU). From the repo:

```bash
KIRI_LAB_APPROVED=1 M217_FRESH=1 ./lab/m217-restore-adoption-poc/run-m217.sh
# phases: M217_PHASES="clone synth real systemd" (default: all)
# dev iteration on a kept VM: KEEP_VM=1 + M217_SKIP_CRIU_BUILD=1
```

Final fresh run: `RESULT_OK`, exit 0 (19/19 scenarios: 18 PASS +
`negative-nofreeze = EXPECTED_FAILOPEN_OBSERVED`). Curated evidence
in `lab/m217-restore-adoption-poc/evidence/` (summary, clone-poc
log, guest logs, real manifest summary, per-image sha256 list,
rpc.proto sha256); full per-scenario logs/results are in the run's
`logs/guest-evidence.tar` (git-ignored, regenerable). Commits:
`7fabdfc` harness, `af4de34` synth fixes + C fast-stop,
`f312069` judge fix, `6b29477` fresh-teardown + fd logging, plus
this report commit.

## Appendix B — Notable development findings (harness bugs, fixed)

These cost iterations and are recorded so M2.18 doesn't rediscover
them: guardian `dup2` onto low fixed fds clobbering the RPC client
socket (fd 11 collision — send SCM_RIGHTS *before* low dup2s, temp
fds at high numbers); Python `socket.SEQPACKET` attribute name is
`SOCK_SEQPACKET`; signalfd `ssi_pid` offset is 12; generated
protobuf names are lowercase (`criu_req`) with bare enum constants;
proto2 `images_dir_fd` is required even when using the string path;
guest `mount --bind` over `/` silently no-ops (synth dump uses
`pivot_root` + static helpers); pid-ns init must be session leader
inside its namespace for CRIU dump; the old root's binaries cannot
exec after pivot (missing loader) — static helpers required.
