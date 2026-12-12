# M2.20 — CRIU Restore Execution and Native Agent Adoption: report

**Status: DONE as an agent-internal milestone. The production
`kiri-init` agent — not a harness — now executes a real CRIU 4.3.1
restore of an eligible format-v2 checkpoint, adopts the restored
root as a normal agent-owned `Process` before it can execute, and
manages it through the existing lifecycle (output, kill, exit/reap,
teardown).** No daemon restore orchestration, Engine identity
publication, HTTP/CLI/CRI surface, or Pod restore exists (M2.21).

**Decision: CONDITIONAL GO for M2.21**, with the conditions in §13.
All C1–C6 conditions are implemented in the production agent and
proven in a disposable VM against a real artifact (§§6–11). The
remaining conditions are about what M2.20 deliberately does not do
(daemon publication, Exec fidelity, simultaneous agent+guardian
loss bound), none of which weakens C1–C6 for the agent-internal path.

Claim labels: **[source]** code at this HEAD, **[tests]** unit tests,
**[VM]** disposable-VM run `lab/m220-restore-agent/` (final run
`RESULT_OK`), **[CRIU 4.3.1]** verified upstream behavior,
**[design]**, **[unverified]**.

## 1. Starting state and Git verification

- Branch `kiri-cri/docker-compatibility-fixes`; M2.19 tip verified as
  exact starting HEAD `88c7901a697b0b9d92f28f4eba95dbd89f1f020b`
  (M2.19 report commit), ancestry from `cb8b2b5` intact, remote fork
  tip `cb8b2b5` (15 ahead at start — now 27 ahead of `cb8b2b5`).
- Protected files byte-identical throughout (`ca7f0795…`,
  `d80f51a0…`); combined pre-existing diff `0f36a1f7…` verified
  unchanged at every checkpoint and at the end (the only modified
  files at HEAD are those two, untouched).
- No push. No workspace-wide fmt (rustfmt applied only to the two
  new modules after review; pre-existing files keep their layout).
- CRIU ran only inside the disposable VM. No production daemon /
  N100 / socket / cluster touched (host daemon PID verified alive
  and untouched through all runs).

Commits (M2.20 slices): `1aef2b8` C2 pending exits ·
`d547608` protocol 20 + descriptor values · `7cc07fc` CRIU RPC
client + FSM · `8642ae7` guardian spawn + census kill proof ·
`fdf0bb7` executor + adoption + scheduling/security ·
`b4bf8bc` VM client + lab · `7bd487f`, `4e8a973`, `4349256` VM-debug
fixes · lab/report commits. Suggested PR split for review: slices
1–2 (C2 + protocol), 3–4 (RPC + guardian/census), 5–6 (executor),
7+report (lab/evidence) — each is independently reviewable.

## 2. Agent scheduling architecture (§2.1)

**[design][source][VM]** The restore is an **event-driven state
machine inside the existing single-threaded `serve_loop`** — no
worker thread, no locks. The CRIU RPC socket and the guardian pidfd
join the loop's poll set (`RestoreExec::poll_fds`); each wakeup runs
at most one `step()` (one notification, one hold expiry, or one
kill/commit transaction). Between steps the loop serves SIGCHLD
reaping, other containers' output, Exec/Attach, DNS and the control
channel unchanged. Only two sections block:

1. the guardian spawn handshake at transaction start
   (clone3 + fd transfers, milliseconds), and
2. the failure kill transaction (workload already frozen; the
   bounded `kill_and_prove` deadline governs).

Test hooks that "pause" a barrier delay the *response/thaw*, never
the loop — CRIU sits in its RPC read with the destination frozen
while everything else progresses. VM proof (S1): with the restore
paused 6 s at pre-resume, the unrelated container emitted 57 output
frames in that window and a concurrent tick/exit path stayed
correct; the agent answered the execute client only at commit.

Alternatives rejected: a blocking RPC loop (starves the agent —
exactly the unproven M2.17 gap), and a worker thread (would need
serialized `procs` admission through the loop anyway, plus a second
owner for the pending-exit table; the event loop already owns both).

## 3. C2 — pending CRIU child-exit tracking

**[source][tests][VM]** `PendingExits` (agent.rs): the guardian
reports `(criu_pid, starttime)` right after clone3 returns and its
pidfd is stored; the agent registers it **before** the RELEASE that
opens the launcher gate. The generic `waitpid(-1, WNOHANG)` reaper
records the exit into the table instead of discarding it on a
`procs`-map miss; the restore machine consumes it exactly once via
`take(pid, starttime)`. Ordinary container/Exec exits keep their
existing path; unknown exits are counted (`unknown_exits`), never
confused with a pending child; a consumed entry cannot leak into a
later pid-reuse registration (unit tests cover exit-before-handler,
concurrent ordinary exits, kill-signal exits, pid-reuse after
consumption, first-record-wins). VM evidence: agent log lines 3–4
(`pending-registered` before `gate-released`) and CRIU exit code 0/1
observed through the table in every scenario, including when the
generic reaper ran first (the normal case).

## 4. CRIU spawn: clone3-only gate and parentage (C4)

**[source][tests][VM]** The guardian (`SPAWNCRIU`) receives the
fresh pipe write ends over SCM_RIGHTS, parks them on fds 11/12,
builds the RPC socketpair (server parked on fd 45, client end sent
to the agent *before* clone), then clone3s with exactly
`CLONE_PARENT|CLONE_PIDFD|CLONE_INTO_CGROUP|CLONE_NEWNS`,
`exit_signal=0` — no clone(2) fallback anywhere (a pidfd-less clone
kills the gated child and fails closed). The child blocks on the
gate pipe; the guardian sends `CRIUPID <pid> <starttime>`; the agent
registers the pending exit; only then does `RELEASE` open the gate.
After the gate the launcher makes `/` rprivate in its new mount
namespace, chdirs to the staging dir, wires stdio (`/dev/null`,
stdio log file), closes everything except 0/1/2/11/12/45, and
execs `criu swrk 45`. One integration fix found by the VM: M2.19
preparation leaves an *inert* proof child gated; SPAWNCRIU now
aborts it SIGSTOP-first before cloning CRIU (the agent reaps the
zombie; barrier census skips zombies).

VM S1 evidence: CRIU pid 14154 and restored root 14157 both direct
children of agent 14077 during the frozen hold; destination cgroup
procs = `14154 14157 14187` (CRIU, root, workload child);
`SELFTEST_OK` for the underlying gate primitive unchanged.

## 5. CRIU 4.3.1 RPC request and notification sequence

**[source][tests][VM][CRIU 4.3.1]** `restore_criu.rs` — bounded
hand-rolled proto2 for the exact 4.3.1 `rpc.proto` (sha-verified
against upstream): `RESTORE` with required `images_dir_fd=-1`,
`images_dir=<staged criu dir>`, `log_level=4`, `log_file=restore.log`,
`notify_scripts=true`, `root=<prepared rootfs>`, `rst_sibling=true`,
`manage_cgroups_mode=IGNORE(0)`, `file_locks=true`,
`external=[mnt[hostname]:<staged>, mnt[hosts]:<staged>,
mnt[resolvconf]:<staged>]` (labels from the validated descriptor,
paths agent-chosen), `inherit_fd=[{11, pipe:[<orig stdout inode>]},
{12, pipe:[<orig stderr inode>]}]`, and `lsm_profile=apparmor:<name>`
derived from the recorded label (CRIU's `lsm:<profile>` argument
form; `selinux:<ctx>` likewise). Responses are capped at 64 KiB,
unknown fields skipped by wire type, missing required fields and
malformed messages rejected. The strict FSM enforces
`pre-restore → setup-namespaces → post-setup-namespaces →
post-restore → network-unlock → pre-resume → post-resume → final`;
duplicates/reorder/unknown/timeout/EOF all fail closed. Scripted-peer
unit tests cover the full sequence, encoding goldens, malformed
inputs and EOF.

Two request facts the VM debug rounds established, both now in
code: the prepared overlay upper must carry mode 0755 (M2.19 creates
it 0700; CRIU verifies the root dir mode against the images and the
executor chmods before the request — fail-closed if that cannot be
done), and `lsm_profile` must be in `lsm:profile` form.

Live-capability validation: at spawn the agent runs its trusted
CRIU probe and requires version ≥ artifact version and ≥ 4.3.1,
exact kernel match, and every artifact-required capability token to
be in the implemented set (`swrk-restore-sibling`, `inherit-fd`,
`external-mounts`, `ptrace-collection`); unknown tokens fail closed.
Capture-observed build capabilities are never treated as host facts.

## 6. C1 — two-stage barrier

**[source][tests][VM]** Exact ordering implemented in
`restore_exec.rs`:

- `post-restore` (carries root pid): freeze destination → complete
  census → verify root (ppid == agent, destination membership,
  member classification) → exact security check (uid/gid/groups*
  initially; see §8 for the staged-application deferrals) →
  construct + insert the pending `Process` (`restoring=true`: not
  enterable, not finishable, invisible to lifecycle queries) →
  positive response → thaw.
- `pre-resume` (no pid): freeze again → fresh complete census →
  verify registered `(pid, starttime)` unchanged, classification
  and **full** security equality (all cap sets, groups, seccomp,
  LSM, namespace shape) → positive response **while frozen** →
  thaw → CRIU final → CRIU exit consumed from the pending table →
  helper cleanup → commit (`restoring=false`, write ends closed,
  prepared record committed) → report.

Failures: at post-restore a negative response is sent (CRIU aborts
via `out_kill`), the cgroup is thawed so CRIU can act, and the kill
transaction then proves emptiness before any resource release. At
pre-resume **any** verification failure (or a test-hook negative):
the cgroup stays frozen, a negative is sent but never trusted
(CRIU 4.3.1 resumes anyway — demonstrated live in M2.17 and again
here via the kill transaction), and the workload is killed by the
guardian/agent proof below. The final CRIU `success` flag is
recorded but never authoritative after a pre-resume failure
(S3 asserts the rejected outcome regardless of the flag).

VM: S1 frozen-hold state `19 == 19` after 3 s (no execution),
counters resume `20…57` after thaw through the new pipes
(orig stdout inode 29795 → fresh pipe 29755), root reaped code 137
after Kill, normal teardown (rootfs unmounted, destination cgroup
removed). S2 (negative post-restore) and S3 (negative pre-resume)
both reject with stages 14/15, no survivors, base + cgroup rolled
back only after the empty proof.

## 7. C3 — SIGSTOP-first guardian recovery

**[source][tests][VM]** On agent-loss EOF the guardian's literal
first action is `pidfd_send_signal(criu_pidfd, SIGSTOP)` — before
any logging or allocation-heavy work (the read loop's EOF arm calls
it before `recovery_kill` and before the first `eprintln`). Then:
destination freeze → complete-census discovery (destination members
∪ CRIU subtree) → pidfd-verified SIGKILLs → `cgroup.kill` →
fresh-census empty proof (`populated 0`, `cgroup.procs` empty, no
member in a complete scan, CRIU subtree gone — a zombie CRIU counts
as gone since it cannot act and its descendants reparented at exit).
The guardian stays alive retrying while unproven.

VM evidence (agent SIGKILL at four points, state continuity read
from the restored upper throughout):

| Scenario | Point | Result |
|---|---|---|
| S4 | after CRIU spawn, before request send | recovery proven, dest empty |
| S5 | pre-resume hold, frozen | state `19 == 19` across death, dest `populated 0` |
| S6 | after positive pre-resume, before thaw | state unchanged, dest empty |
| S7 | after thaw / CRIU exit, commit held | dest empty, no survivor |
| S11 | systemd `KillMode=mixed` unit, pre-resume hold | recovery proven under unit; unit stop leaves nothing |

Timing: guardian recovery completes in well under a second in all
scenarios (script polls guardian disappearance at 100 ms granularity;
state file is byte-identical before/after in S5/S6). The strict
"no execution before registration" bound at the pre-resume receipt
race depends on guardian wake latency as in M2.17; the Rust guardian
SIGSTOPs from its blocking read with no intervening work, and S5/S6
show zero ticks across agent death in this run. Repeated-trial
statistics beyond these deterministic barrier-point injections are
**[unverified]** (the injection points are log-synchronized, not
randomized mid-syscall).

## 8. Security verification and Exec fidelity

**[source][tests][VM]** Before adoption the agent verifies the
restored root against the descriptor's recorded facts (protocol 20
carries the values, not just the presence mask): uid, gid, groups,
CapEff/Prm/Inh/Bnd/Amb, NoNewPrivs, seccomp mode + filter count,
AppArmor/SELinux labels (capture-time attribution rules reused),
and pid/net/mnt namespace ownership vs the agent's, plus destination
membership of every task. Exact equality, no relaxation; unprovable
facts abort.

One VM-established subtlety, documented in code: CRIU applies
capability sets, supplementary groups, seccomp and the LSM profile
only in its final restore stages — at `post-restore` they still read
full/unconfined (CapEff `0x1ffffffffff`, seccomp mode 0, label
`unconfined`, groups sometimes empty). Those facts are therefore
verified **exactly at pre-resume** (still strictly before resume),
while uid/gid/NoNewPrivs and identity/census checks run at both
barriers. Pre-resume strict verification passed in S1.

**Exec limitation (explicit):** the compiled seccomp profile bytes
a normal container's Exec reuses are not in the artifact and cannot
be reconstructed exactly from the destination spec in this
milestone. Exec into a restored container is **rejected** by the
agent with a precise error (`Process.restored`); root lifecycle
(exit/reap, Kill, output, teardown, Remove) is the normal path and
is VM-proven. Reconstructing the profile deterministically is a
later-milestone item; silently running a different profile is not
an option.

## 9. C5/C6 — fresh cgroups and helper tracking

**[source][tests][VM]** C5 is inherited from M2.19 (fresh
`restore-<attempt>` cgroup per attempt, limits applied before any
process exists) and re-proven: S10's failed attempt and its retry
used distinct cgroup names. Cleanup anywhere is gated on the
complete empty proof (fresh census + `populated 0` + empty
`cgroup.procs`); unprovable cgroups are left and reported degraded.

C6: helpers are found by complete census as CRIU-subtree descendants
(anywhere, including escaped from the destination cgroup), pinned
by `(pid, starttime)` pidfds, killed through the pidfd, and
re-censused until empty. The restored root is a sibling of CRIU
(`rst_sibling`), never classified as a helper. On the success path
the guardian's `DISARMROOT` kills only helpers outside the adopted
tree and proves the tree clean before exiting; one boundary the VM
forced us to close explicitly: a helper that *escapes and is
orphaned to the agent* when CRIU exits is invisible to both
CRIU-subtree and destination censuses — the launcher now records
the helper's `(pid, starttime)` identity file and the agent kills
it by that identity at commit (S9: `helpers_killed=1`, restore
succeeds, no survivor). Documented residual boundary: a helper that
double-forks, escapes and orphans *before the first frozen census*
with no identity record is outside this proof (same boundary as
M2.17 §7); within the supported subset the freeze census at
post-restore happens while CRIU is alive and blocked, so the
subtree is intact and enumerable.

## 10. Failure model

**[source][VM]** Every failure (clone3 refusal, spawn/RPC failure,
malformed/unexpected notifications, negative at any script, freeze
or census failure, parentage/cgroup/security mismatch, guardian
death, agent death via guardian, timeout, corrupt staging) funnels
into one transaction: freeze/keep frozen → guardian SIGSTOP-first
abort (agent-side census kill as fallback when the guardian is
gone) → pending-exit drain/take → fresh complete empty proof →
only then M2.19 reverse-order rollback. Incomplete proof reports
`degraded=true`, keeps resources, and never resolves to success.
VM matrix: S2/S3 negatives, S4–S7 agent deaths, S8 guardian death
(agent fail-closed in ~0.2 s once detected during the hold — the
deadline-driven detection gap found and fixed in round 2), S10
corrupt staged image (CRIU error → same transaction), S11 systemd.

## 11. Unit tests

- `kiri-proto`: 39 passed (protocol-20 descriptor round-trip +
  bounds, execute exchange round-trip).
- `kiri`: 1460 passed, 11 ignored (daemon descriptor fill from
  manifest incl. security values/labels/caps, execute wrapper,
  prep regressions intact).
- `kiri-init`: 489 passed; 41 pre-existing environment failures on
  this unprivileged host (layer unpack, DNS bind EPERM, device
  tests — zero in agent/restore/checkpoint/container/cgroup/procfs
  modules; documented in M2.19 as pre-existing). New coverage:
  C2 pending-exit table (5 tests), RPC codec + scripted peer +
  FSM order/duplicates (8), census classification + membership +
  descendants (4), fd transfer (1), guardian protocol (updated),
  security status equality per-field (1), barrier member
  classification (1), fault-hook parsing (1).

## 12. Explicitly not implemented (M2.21 and later)

Daemon `restore_checkpoint` orchestration beyond the thin internal
execute call; Engine container identity creation/publication and
any `containers.json` persistence; `/kiri/checkpoints/{id}/restore`;
CLI/Docker/CRI restore APIs; `RestorePod`/`CheckpointPod` and all
Kubernetes integration; shared-namespace/pause restore; VM-guest
PID-1 restore; cross-host/kernel portability; TTY, open stdin,
bind mounts, volumes, devices, `--init`, established TCP,
file-lock-present restore; Exec into restored containers (§8);
daemon-side freeze-on-agent-loss hardening for simultaneous
agent+guardian loss (bounded today by unit stop / administrator,
as in M2.17 §8).

## 13. Decision

**CONDITIONAL GO for M2.21.** Exit criteria met with production-code
evidence: real eligible artifact restored by the production agent
in a disposable VM; root is a direct child of the agent; guardian
owns CRIU's pidfd from creation; C1–C6 implemented and tested
(C2 through the generic reaper, C3 SIGSTOP-first with zero ticks
across agent death at four barrier points, C1 both-negative paths
leaving no survivors, C6 including the escaped-orphan helper);
adoption registers a normal `Process` before execution; unrelated
containers remain serviceable during a paused restore; security
equality verified before resume; normal exit/kill/teardown proven;
no public restore surface exists.

Conditions for M2.21: (1) daemon orchestration must preserve the
agent-internal transaction boundaries proven here (no Engine
publication before the agent's commit report; degraded cleanup
surfaces, never hidden); (2) decide Exec profile reconstruction or
keep the explicit rejection; (3) repeated-trial C3 statistics under
randomized kill points if a stronger race bound is claimed;
(4) simultaneous agent+guardian loss remains bounded only by unit
stop — daemon-side freeze-on-link-loss is the known hardening.

## Appendix — verification at HEAD

Protected files byte-identical (`ca7f0795…`, `d80f51a0…`, combined
diff `0f36a1f7…`); worktree carries only those two pre-existing
modifications besides committed M2.20 work; VM evidence under
`lab/m220-restore-agent/evidence/` (final fresh run `RESULT_OK`,
guest kernel 6.8.0-147, CRIU 4.3.1 built in-guest; host ran no CRIU);
no push.

## Appendix — M2.22 hardening addendum

See `checkpoint-restore-hardening-report.md`. Agent-side changes:
protocol 21 stamps every synchronous reply with its request's
correlation id (and the async restore-execute/Usage replies with
their stored ids); protocol 22 reports the destination cgroup's
path + stat identity at preparation for the daemon fallback;
`Freeze`/`Update`/`StatsQuery`/`TopQuery` resolve the process's
recorded destination cgroup instead of `<root>/<id>`; a
feature-gated timed staging pause supports the deterministic
fault matrix. Repeated randomized C3 trials (seeded) and the
agent+guardian-loss daemon-fallback case are VM-proven in
`lab/m222-restore-hardening/`; the simultaneous-loss boundary in
VM mode remains guest-init/unit supervision, as recorded here.
