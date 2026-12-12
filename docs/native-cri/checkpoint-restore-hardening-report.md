# M2.22 — Checkpoint Restore Hardening and Release Readiness: report

**Status: DONE. The initial standalone restore feature (M2.17–M2.21)
is hardened and ready, with one precisely-bounded condition: the
daemon-side link-loss fallback proves cleanup only where the daemon
shares a kernel with the agent (host-process mode); in VM mode the
same simultaneous agent+guardian loss remains bounded by guest-init
death / unit supervision, and the intent stays `Degraded` rather
than claiming a cleanup it cannot prove (§3).**

**Decision: CONDITIONAL GO** for the initial standalone restore
feature, the condition being that VM-mode boundary. Every other
M2.22 exit criterion is met with unit and disposable-VM evidence:
typed correlation (§1), cross-instance registry leases (§2),
deterministic pre-commit crash matrix (§4), randomized C3 trials
(§5), restored lifecycle (§6), Exec decision (§7), API/idempotency
(§8), perf (§9).

Claim labels: **[source]** code at this HEAD, **[tests]** unit tests,
**[VM]** disposable-VM run `lab/m222-restore-hardening/` (final run
`RESULT_OK`, 114 PASS checks), **[design]**, **[unverified]**.

Commits: `2d5e555` typed VmLink correlation (protocol 21) ·
`834d045` store-keyed shared registry leases · `3f3e8e1` daemon
link-loss recovery supervisor (+ protocol 22 cgroup identity) ·
`8e0ab8e` deterministic fault hooks (`restore-fault-hooks`) ·
`df8edd0` restored lifecycle cgroup resolution · `4504bc6` VM lab ·
this report.

## 1. Typed VmLink correlation (protocol 21)

**[source][tests][VM]** Every frame carries a `u64` correlation
`request_id` after `kind` (`crates/kiri-proto`, `HEADER` 6→14,
`PROTOCOL` 20→21; strict `Hello` handshake unchanged — a pre-21
agent is refused, never misread positionally). The daemon `Channel`
keeps a pending table keyed by id: ids monotonic from 1, never
reused on a link, exhaustion fails closed before sending. The
single reader delivers a reply only to its id's slot; unknown,
duplicate, stale (timed-out async) and uncorrelated (id 0) replies
are dropped explicitly. Unsolicited events keep id 0 and are never
routed as replies. The agent stamps each synchronous reply at its
single dispatch write site, and stamps the two asynchronous replies
with stored ids: the restore-execute report and each queued `Usage`
answer (`Usage` moved from its bespoke slot protocol to an ordinary
correlated async call).

Timeout policy splits by shape: inline-loop requests still tear the
link down on timeout (#948 restart recovery preserved); asynchronous
requests (restore execute, `Usage`) abandon only their own slot —
the late reply is dropped as stale, the link and other callers stay
correct.

Evidence **[tests]**: `out_of_order_replies_reach_only_their_own_callers`
reproduces the M2.21 FIFO shape and proves isolation; plus
stale-after-timeout, unknown/duplicate/uncorrelated,
malformed-to-own-caller, disconnect-drains-all, exhaustion, and
event-interleave tests. **[VM]** Q1: during a restore held 6 s at
pre-resume, 8/8 concurrent Stats and pings answered 200 and the
restore completed 201 — a Stats reply can no longer reach the
restore caller, and the stranded-report facts resync is gone.

## 2. Registry lease consistency across instances

**[source][tests]** Audit: lease counts were per-instance and the
`.lock` flock covered only delete/commit sections, never lease
lifetime — a lease via the Engine's registry did not block deletion
via a per-call capture registry (reproduced pre-fix). Fix: lease
tables are process-global keyed by canonical registry root, and
`acquire_lease` registers under the registry decision lock after
re-confirming the artifact is committed, closing the
acquire-vs-delete race. Cross-instance and concurrent-delete tests
pass; the protected `daemon/mod.rs` was not touched (fix lives in
`checkpoint_registry.rs`).

## 3. Daemon-side agent/guardian-loss recovery

**[source][tests][VM]** Protocol 22 appends the agent-reported
destination cgroup identity (path + stat dev/ino) to
`RestorePrepareReport`; the daemon validates it (leaf ==
`restore-<attempt>`, present identity), persists it in the intent,
and on known link loss during execution runs the supervisor:
verify identity → snapshot members → freeze first → grace for a
surviving guardian → `cgroup.kill` on the verified cgroup only →
cleanup claimed only on fresh proof (`populated=0`, empty procs,
snapshot pids gone by starttime). Mismatch/unproven ⇒ `Degraded`,
resources retained. No path is ever derived from the artifact or a
caller.

**[VM]** Q4 (agent+guardian SIGKILLed at the pre-resume hold, daemon
alive in-guest): destination procs `[26664 26667 26695]`→0 after
the kill, restore answered 500 `checkpoint_restore_agent_unavailable`,
intent `failed` (proven empty by the daemon fallback), zero
workload survivors.

**Boundary:** where the daemon does not share the agent's kernel
(VM mode on a macOS/Linux host), the recorded guest cgroup identity
cannot resolve on the host, verification fails closed, and the
intent stays `Degraded` — no cleanup is claimed. There the outer
boundaries are guest-init death (the agent is PID 1; its death
takes the guest down) and unit supervision, as recorded since
M2.20. Escaped-helper residual is unchanged from the agent census
(a helper that left the cgroup before the first snapshot with no
recorded identity is outside the proof).

## 4. Deterministic fault injection and crash matrix

**[source][tests][VM]** `restore-fault-hooks` feature (never in
release builds; the code does not exist otherwise, no HTTP/IPC
arming): daemon parks at `after-validation`, `after-reserved`,
`after-preparing`, `after-staging`, `after-restoring`,
`after-execute-report`, `after-running-persist` when
`KIRI_RESTORE_FAULT_HOOK` names the point, logging
`kiri-restore-fault-hook: parked at <point> pid=<n>`. Agent:
feature-gated timed staging pause plus the M2.20 executor barrier
pauses.

**[VM]** Q3 killed the daemon (SIGKILL) parked at each point and
restarted it. Every point: marker observed, phase stable at the
boundary, zero survivors, ≤1 intent per token. Reconciliation:
`after-validation` → no intent, token retry succeeds fresh (201);
`after-reserved`…`after-execute-report` → retry replays
`checkpoint_restore_daemon_restarted` failure (Degraded), never a
second execute; `after-running-persist` → Published survives as
Exited(255) semantics, retry returns the same container (201,
status exited). Two script defects were found and fixed during
lab iteration (log-buffered marker detection; token-state hygiene
across kept-VM reruns) — the product invariants held in every run,
including the failing-script runs (92 PASS first run).

## 5. Randomized C3 stress

**[VM]** Q5: seed 222222, 10 trials, agent SIGKILL at 244–1718 ms
offsets during a 2 s pre-resume hold. All 10: http 500, intent
`failed`, 0 survivors, destination cgroups empty; curl completion
within 1 s poll granularity of the kill. This is empirical
characterisation, not a race-free bound; the invariant (no Running
without verified ownership, no cleanup before proof) held in all
trials, at barrier points and at random offsets alike.

## 6. Restored-container lifecycle

**[source][tests][VM]** Audit found `Freeze`/`Update`/`StatsQuery`/
`TopQuery` resolving `<cgroup-root>/<container-id>` — nonexistent
for restored containers (leaf is `restore-<attempt>`): pause
failed on a missing directory; stats/top read defaults. Resolution
now uses the teardown cgroup recorded at adoption. **[VM]** Q2:
pause froze the counter (37→37 over 1.2 s), unpause resumed (→43),
stats returned 200 with real cpu/memory from the destination
cgroup, top listed the workload, kill-while-paused exited cleanly,
logs readable throughout. Attach output rides the same by-id
routing; stdin was captured closed/`/dev/null`, so attach input
remains unsupported (unchanged). Wait-after-kill and log continuity
were re-proven in-package (M2.21 P3/P6 still green in the suite
history; Q2 re-exercises logs).

## 7. Exec seccomp-profile fidelity decision

**Decision: keep the explicit rejection.** The compiled program is
a function of (profile JSON, caps, arch, kernel) in
`seccomp::compile_for_kernel`, with the JSON either the caller's
inline `seccomp=` value or the daemon build's embedded default and
the kernel the daemon's `VM_KERNEL` constant. The v2 artifact
records `security_opt` strings and caps but no profile bytes, hash,
or compiler/kernel identity, so exact reconstruction across daemon
versions cannot be proven. Enabling Exec on a reconstructed
profile risks silently broadening a restored container's policy.
Both layers keep refusing with the stable message (daemon
`exec_create` unit-tested; agent `Process.restored`). Revisit only
with a hash-pinned profile identity or stored canonical bytes in a
future format — not justified for the initial subset.

## 8. API and idempotency hardening

**[source][tests][VM]** Unchanged contract re-verified: default-off
gate parsed once at boot, unix socket only, container/WSL caller
refusals, unknown body fields refused by name, timeout bounds,
token conflict across checkpoint ids (`same_token_different_checkpoint_conflicts`),
token-with-different-name returning the original container
(new test), lost-response reconciliation without FIFO dependence,
concurrent duplicate → 409, corrupt → 400 before any process
creation (VM Q7 after the lab-script fix), cross-checkpoint token
reuse in-guest → 409 (Q7). No path/env/security leakage in errors
(codes and stages only, as M2.21).

## 9. Performance and resource accounting

**[VM]** Q6 (guest-local, fast profile, fault-hooks build):

| Artifact | Bytes | Restore wall |
|---|---|---|
| small (counter workload) | 177,461 | 0.198 s |
| big (48 MiB upper) | 50,640,293 | 1.132 s |

Staging copies the artifact privately in the agent and the overlay
upper extraction scales with upper size; after cleanup no populated
attempt cgroup remained and checkpoints du returned to the two
retained artifacts (50,809,582 B total). No integrity check was
relaxed for speed. Treat the absolute seconds as lab-machine
characterisation, not a promise.

## 10. Supported surface (final)

| Operation | Restored container |
|---|---|
| inspect / list | supported |
| logs | supported, continuity proven |
| wait / kill / stop / remove | supported |
| pause / unpause | supported (destination cgroup) |
| stats / top | supported (destination cgroup) |
| attach output | supported; attach stdin **not** supported (captured closed) |
| exec | **rejected by design** (§7) |
| daemon restart | Exited(255); restart policy fresh-starts from Spec, never re-restores |
| agent+guardian loss, daemon alive | daemon fallback proof (shared-kernel); Degraded retained (VM mode) |

Explicit non-goals unchanged: CRI/Pod restore, shared-namespace or
pause-container restore, TTY/open-stdin, binds/volumes/devices/
`--init`, established TCP, present file locks, cross-host/kernel
portability, import/migration, CLI/UI.

## 11. Test evidence summary

- `kiri-proto`: 40 passed (+1 layertar_go).
- `kiri` bin: **1501 passed**, 11 ignored (M2.21 baseline 1480;
  +21 net new across correlation/registry/recovery/hooks tests).
- `kiri-init`: 492 passed; 40 failed — all pre-existing
  host-environment failures (DNS bind EPERM etc.), zero in
  agent/restore/checkpoint/container/cgroup modules (M2.20's 41
  documented pre-existing failures, same set modulo environment).
- Disposable VM: `lab/m222-restore-hardening/` final run
  **RESULT_OK, 114 PASS** (Q0–Q7 in §1–§9). Evidence under
  `evidence/` (evidence.txt, fault-matrix.txt, stress.txt,
  perf.txt, summaries, daemon + guest-console logs). Two earlier
  lab runs (92 PASS, then 108 PASS with script-only failures) are
  described in §4; product invariants held in all runs.
- Protected files byte-identical at every checkpoint
  (`ca7f0795…`, `d80f51a0…`, combined diff `0f36a1f7…`); CRIU ran
  only in the disposable guest; host daemon untouched (teardown
  verified its PID alive); no push.

## 12. Remaining limitations

1. VM-mode simultaneous agent+guardian loss: bounded by guest-init
   death / unit supervision; daemon fallback cannot prove cleanup
   from the host and keeps `Degraded` (§3). This is the release
   condition.
2. Escaped-helper residual identical to the agent census.
3. Exec rejected until profile identity is stored (§7).
4. Randomized C3 evidence is empirical (§5).

## 13. Release recommendation

**CONDITIONAL GO** for the initial standalone restore feature.
Conditions: (1) operators in VM mode must treat simultaneous
agent+guardian loss as a Degraded-intent/unit-supervision event,
not a daemon-proven cleanup; (2) Exec remains unsupported for
restored containers. No other M2.22 exit criterion is outstanding:
correlation is correct under out-of-order delivery (FIFO failure
reproduced pre-fix in unit form and impossible post-fix),
cross-instance leases proven, pre-commit branches exercised
deterministically in a VM, no failure path produced a duplicate
restore or unowned workload across the matrix, stress, and
lifecycle phases, idempotency survives daemon restart, and the
supported surface above is the contract to publish.
