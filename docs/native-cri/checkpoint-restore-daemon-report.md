# M2.21 — Checkpoint Restore: Daemon Orchestration and Engine Integration: report

**Status: DONE. An authorized local caller can now restore an eligible
format-v2 checkpoint through the Kiri-specific administrative API
(`POST /kiri/checkpoints/{checkpoint_id}/restore`, disabled by
default) and receive a new, independently manageable Engine container
identity: fresh Engine ID and name reserved and persisted before the
agent runs, Running published only after the M2.20 agent's validated
commit, and the container then managed through the normal
inspect/list/logs/wait/kill/stop/remove paths. Exec into a restored
container remains explicitly rejected. No CRI `RestoreContainer`, no
Pod restore and no Kubernetes surface was implemented (CRI v1 has no
such RPC).**

**Decision: GO**, with the recorded limitations in §12 (VmLink FIFO
reply matching under the agent's async execute, Exec profile
reconstruction, simultaneous agent+guardian loss bound) carried as
M2.22 hardening candidates, none of which weakens an exit criterion.

Claim labels: **[source]** code at this HEAD, **[tests]** unit tests,
**[VM]** disposable-VM run `lab/m221-restore-daemon/` (final run
`RESULT_OK`, 53 PASS checks), **[design]**, **[unverified]**.

## 1. Starting state and Git verification

- Branch `kiri-cri/docker-compatibility-fixes`; starting HEAD
  `5db7c654691fc6e8554ccc7ef0f9ab97004f1356` (M2.20 report commit),
  exactly 13 commits after the M2.19 tip
  `88c7901a697b0b9d92f28f4eba95dbd89f1f020b` (ancestry verified),
  even with `fork/kiri-cri/docker-compatibility-fixes` (0 ahead /
  0 behind) at the start.
- Protected user-owned files byte-identical at start, at every
  checkpoint and at the end: `crates/kiri/src/daemon/mod.rs`
  SHA-256 `ca7f0795…`, `xtask/src/main.rs` SHA-256 `d80f51a0…`,
  combined pre-existing diff `0f36a1f7…`. The only pre-existing
  worktree changes at start and end are those two files, untouched.
- No push. No workspace-wide fmt (rustfmt applied only to the new
  `checkpoint_restore.rs` module). CRIU ran only inside the
  disposable VM. No production daemon/socket/cluster touched (the
  lab daemon is the guest's own, on its guest-local socket).

Commits (M2.21 slices): `2759ea2` Engine restore-intent/identity
(slice 1) · `dbc53c6` daemon orchestrator (slice 2) · `d23da35`
administrative API + opt-in gate (slice 4; publication is slice 1's
`publish_restored_container`, slice 3) · `1464438` disposable-VM lab
+ lost-response hardening (slices 5–6) · this report. Crash
consistency (slice 5) is distributed across slices 1–2 by design:
the intent model makes reconciliation a load-time transition, so a
separate slice would have been artificial.

## 2. Source-to-operation map (pre-implementation audit)

Existing functions reused as-is; new integration is marked ◆.

| Operation | Reused | New ◆ |
|---|---|---|
| Artifact lease/validation | `CheckpointRegistry::acquire_lease/read` (strict manifest+payload validation, verdict consistency) | orchestrator lease spans the whole transaction |
| Eligibility | `CheckpointManifestV2::restore_eligibility` recomputed; persisted boolean never trusted | — |
| Provenance/host compat | `origin_instance_id`, `validate_compatibility`, live `CriuProbe` via `probe_via_agent` data | `VmRestoreHostProbe` builds `HostCompatibility` from one fresh probe |
| Agent prepare | M2.19 `prepare_checkpoint_restore` (descriptor, staged-copy verification, internal discard) | adapter to combined `RestoreAgent` trait |
| Agent execute | M2.20 `execute_prepared_restore` / `VmLink::restore_execute` | identity checks on the report |
| Lost-response query | `VmLink::checkpoint_facts` (agent `checkpoint_view` + preflight) | retrying reconciliation loop |
| Identity/name | `random_hex`, `valid_container_name`, `name_in_use`, `names::random` | ◆ `Engine::reserve_restore_container` |
| Persistence | `containers.json` via `Saved/SavedRef`, `jsonfile::replace` | ◆ `save_checked` (Durable::Now, fallible) shared by `save` |
| Publication | `take_early`-style `start` emission, `health_start`, `on_event` output routing by id | ◆ `publish_restored_container` (no `vm.run`) |
| Lifecycle | `stop/kill/remove/wait/inspect/list/logs` unchanged | guards: unpublished-intent start refusal, restored Exec refusal, remove-time attempt discard |
| Daemon restart | `load()` was-running → Exited(255), `comes_back` policy | intent reconciliation to Degraded; unpublished excluded from `comes_back` |

## 3. API contract and security gate

`POST /kiri/checkpoints/{checkpoint_id}/restore` on the existing
daemon unix socket (no new listener) **[source][VM]**:

- Body (narrow; unknown fields refused by name with 400):
  `{"name"?: string|null, "timeout_secs"?: uint|null,
  "idempotency_key"?: string|null}`. `Idempotency-Key` header is
  accepted as a fallback. Defaults: generated name, 300 s timeout
  (valid range 1–900 s). No image/argv/env/mount/path/CRIUk options
  can be supplied — any such key is a 400.
- Success: `201 {"Id", "Name", "CheckpointId", "Status", "Restored":
  true, "Degraded": bool, "Limitations": ["exec into a restored
  container is not supported yet: …"]}`. `Status` is the container's
  actual status word (relevant on idempotent retries after exit).
- Errors keep stable codes in the message
  (`checkpoint restore failed (<code>): <detail>`) mapped onto the
  existing statuses: missing → 404; format/corrupt/invalid-name →
  400; ineligible (with reason code)/provenance/host-incompatible/
  layer-missing/name-conflict/in-progress/token-conflict → 409;
  disabled → 403; agent/persistence/timeout → 500. Details carry
  codes, ids and stages only — never artifact paths, env values or
  security-context values **[source][tests]**.
- Gate **[source][VM]**: `KIRI_CHECKPOINT_RESTORE=1` (or `true`),
  parsed **once** in `Engine::boot` (the same pattern as
  `KIRI_NO_BALLOON` / `KIRI_CRI_SANDBOX_IMAGE`), default off. While
  off the endpoint answers 403 before any VM/agent work and boots
  nothing. Enabling requires restarting the daemon with the variable
  set; there is no runtime toggle and no UI/CLI in this milestone.
- Authorization **[source][tests]**: the generic `/kiri/*` boundary
  applies — `Caller::Container` connections are refused for every
  non-GET `/kiri/*` route (`container_may`), integrated WSL distros
  get a host-administration 403 from the handler. No middleware is
  bypassed; storage-move refusal applies as for other writes.

## 4. Engine identity and persistence model

- Every restore allocates a **fresh** Engine id (`random_hex(32)` via
  the normal allocator path) and a collision-checked name (normal
  `name_in_use` Conflict and-generated names via `names::random`).
  The source checkpoint id, original Engine/CRI ids, cgroup paths
  and mount cookies are never reused **[source][tests][VM]**.
- The reserved record is a normal `Container` (Created) plus a new
  durable `restore` intent in `containers.json` (`Saved.restore`):
  `checkpoint_id`, `source_engine_container_id`, `request_token`,
  `attempt_id`, `phase`, `error_code`, `degraded`, `root_pid`,
  `reserved_unix_ns` — codes/ids only. No second database, no
  serialized fds/pidfds/handles **[source]**.
- `save_checked` (Durable::Now: file + directory synced before
  returning) gates every phase transition; ordinary `save()` keeps
  its `Durable::Later` behavior through the shared `persist` path.
  A failed reservation persist rolls the in-memory record back
  before any agent contact **[source][tests]**.
- Destination `Spec` is built purely from the validated manifest's
  `DestinationSpec` (`spec_from_manifest`): argv→`cmd` (entrypoint
  merged at capture), env/cwd/user/hostname, limits, restart policy,
  caps/security-opt, log config, stop signal/timeout. Eligibility
  guarantees `network_mode="none"`, no tty/stdin/binds/volumes/
  devices/init, so those stay default. `layers` are the manifest
  digests in Engine top-first order **[source][tests]**.
- Provenance stays in the durable record and the API response; it
  is intentionally not injected into inspect output or labels.

## 5. Agent orchestration and lease lifecycle

`daemon/cri/checkpoint_restore.rs::restore_checkpoint` is the single
orchestrator. Order **[source][tests][VM]**:

1. Gate + timeout validation; token lookup (idempotency, §7).
2. **Registry lease acquired** (orchestrator lease) and held until
   after publication; `prepare_checkpoint_restore` takes its own
   nested lease for the staging interval and drops it when the
   agent's staged copies are verified — the orchestrator lease is
   the outer guarantee that deletion stays refused throughout.
3. Registry re-read (strict validation) → v2 required → eligibility
   **recomputed** → provenance vs this instance → live
   `HostCompatibility` (fresh agent CRIU probe: kernel/arch/cgroup
   equality, CRIU floor, check passed, required capabilities;
   `swrk-restore-sibling` is the live agent's implemented set,
   re-verified fail-closed by the agent at execute spawn) →
   every manifest layer present in the trusted local store
   (stored image layer or blob on disk). All before reservation.
4. Identity reservation + durable `Reserved`, then durable
   `Preparing`, then M2.19 preparation (agent stages private,
   verified copies; failure discards and maps by agent code).
5. Durable `Restoring{attempt_id}`, then M2.20 execution. The
   report's checkpoint/container/root-pid identity is validated;
   only then `publish_restored_container`.
6. Publication sets Running + adopted root pid + `live`, persists
   durably, emits `start`, starts health. On persist failure the
   in-memory record reverts to Created/`AgentCommitted` (agent
   still owns the Process) for token retry.
7. Lease released on return (all paths).

Required ordering proven in tests: lease during prepare+execute
and released after; intent already `Preparing` when the agent is
first contacted; no reservation exists after preflight failures
**[tests]**.

## 6. Transaction state machine

Phases (persisted): `reserved → preparing → restoring →
published | failed | degraded`, plus transient `agent_committed`
(persisted only when Running publication itself fails).

| Phase | Durable? | Owner | Rollback / retry |
|---|---|---|---|
| reserved | yes (save_checked) | daemon | pre-agent persist failure → record dropped; retry safe |
| preparing | yes | agent (staging) | prepare failure → agent discard; intent Failed/Degraded; token retry replays stored result |
| restoring | yes (+attempt_id) | agent/guardian | execute failure → discard sweep merges degraded; lost reply → facts reconciliation (§7), never re-execute |
| agent_committed | best-effort | agent Process | publish retry by token; daemon death → Degraded at load |
| published | yes (with Running) | agent Process + daemon record | normal lifecycle; token retry returns same id |
| failed | yes | — | terminal; remove record to retry with a new token |
| degraded | yes | retained resources | terminal-visible; remove attempts agent discard first |

Client disconnect mid-request changes nothing: the handler thread
runs the transaction to a phase boundary regardless of the HTTP
client **[design]** (no cancellation hook is wired to the socket).

## 7. Daemon/agent crash reconciliation

Authoritative facts **[source]**: during `preparing/restoring` the
agent+guardian own cleanup (link EOF → guardian SIGSTOP-first kill
proof, M2.20 C3; a committed Process does not survive agent exit —
host-process `leave()` stops containers, VM agent exit powers the
guest down). The daemon owns only the intent record. `load()`
reconciles any in-flight intent found at boot to `degraded` and
never re-runs a restore **[tests]**.

| # | Crash point | Reconciliation | Evidence |
|---|---|---|---|
| 1 | before reservation | nothing exists; retry is a fresh request | [tests] |
| 2 | after reservation, before agent | load → Degraded (`daemon_restarted`); start refused; remove discards (no attempt yet) | [tests] |
| 3 | during staging | agent sees EOF, rolls back staging; load → Degraded | [tests] phase logic; [VM] agent-death branch timing-limited (below) |
| 4 | during CRIU restore | guardian SIGSTOP-first recovery (M2.20); daemon load → Degraded | [tests] + M2.20 [VM] |
| 5 | after agent commit, before reply | facts query finds adopted root → publish (never re-execute) | [tests]; **[VM] actually occurred** (see below) |
| 6 | reply lost in transit | same facts path; token retry resolves to intent | [tests][VM] |
| 7 | reply ok, Running persist fails | revert to `agent_committed`; token retry publishes | [tests] (sabotaged records) |
| 8 | after Running persist | normal was-running → Exited(255) at next boot | [tests][VM] |
| 9 | agent dies during restore | execute io-error → facts/discard → Failed or Degraded; no Running publication | [tests]; [VM] attempts landed post-commit (201) — invariant held both ways |
| 10 | guardian dies | agent fail-closed (M2.20): execute failure stage, discard sweep merges degraded | [tests]; [VM] P15: 500 `restore_execution_failed` stage 12, degraded, 0 survivors |
| 11 | daemon restarts, restored Running | Exited(255); policy may fresh-start from Spec (never re-restore) | [tests][VM] P11/P12 |
| 12 | client retries after timeout | token → Published returns same id; in-flight → 409; Failed/Degraded replays stored code; AgentCommitted republishes | [tests][VM] P8/P16 |

**VmLink FIFO finding [VM].** During the VM runs the execute reply
was twice displaced: the agent answers execute only at commit but
keeps serving other calls meanwhile (event-driven loop), while
VmLink matches replies positionally. A CPU-meter `Stats` reply was
delivered to the execute call (`expected RestoreExecuteReport, got
Stats(...)`), and the stranded execute report was then consumed by
the first reconciliation facts call. The facts-retry loop (now 6
attempts) absorbs the resync and publishes from facts — in the final
VM run P11 recovered exactly this way and passed. Unrelated calls
concurrent with a restore may likewise fail once with a type
mismatch and then resync. Typed reply matching in VmLink is the
proper fix and is recorded for M2.22 (§12); it was not attempted
here because it touches every call site (broad, unrelated risk).

**Timing honesty [VM].** The restore transaction completes in
~200 ms for the lab workload, so the scripted agent/daemon kills
landed after commit in P14/P16 (201 recorded; post-kill invariants —
no Running-without-agent after restart, no unmanaged survivor, token
resolving to the single intent — held and were asserted). The
pre-commit branches are unit-proven with fakes (deterministic), and
guardian death did land mid-restore in P15. Simultaneous
agent+guardian loss remains bounded only by supervisor/unit stop
(M2.20 §13 condition 4); no freeze-on-link-loss hardening was added.

## 8. Normal Engine lifecycle integration

Once Published, the container is a normal Engine record whose
process is the agent's adopted `Process` (keyed by the new id, so
output/events route by id from reservation onward) **[source][VM]**:

- inspect/list: Running with the adopted root pid, distinct per
  restore; two restores of one checkpoint coexist with distinct
  ids/pids **[VM]** P2/P4.
- logs: continuity proven — restored upper `state.txt` and log
  counters continue from the capture-time value and advance
  **[VM]** P3.
- wait: returns 137 after kill **[VM]** P6. kill/stop/remove:
  normal paths **[VM]** P5–P7. Events: `create` at reservation,
  `start` only after durable Running publication **[tests]**.
- **Exec**: rejected at `exec_create` (covers Docker exec, CRI
  remote-command and internal capture execs) with Conflict
  `exec into restored container …: original seccomp profile cannot
  be reconstructed exactly from the checkpoint artifact`; no
  session is created. The agent's `Process.restored` guard remains
  the second layer **[source][tests][VM]** P4 (409) and a normal
  container's exec still returns 201 in the same run.
- Attach: output subscription works through the same by-id output
  routing (the restored Process publishes to fresh pipes; stdin was
  captured as `/dev/null`/closed, so attach input goes to that
  captured stdin and is not a supported control channel)
  **[source][design]**; `docker logs` is the proven path.
  Pause/unpause is not specially gated or VM-proven
  **[unverified]**.
- Stats/top use the agent's per-container cgroup, which for a
  restored container is its destination cgroup; not specifically
  exercised **[unverified]**.

## 9. Restart semantics

- Daemon restart: was-Running restored → Exited(255) like any
  container; it is **never** re-restored from the checkpoint
  **[VM]** P11.
- Restart policy `always`/`unless-stopped`: a Published restored
  container fresh-starts from its recorded Spec (a new process from
  the image on the container's writable layer — for a restored
  container that layer is the restored upper, so application state
  files persist but execution state does not) **[VM]** P12 (fresh
  start + logs). Unpublished intents are excluded from
  `comes_back` and from `start` entirely **[tests]**.
- VM loss/recovery follows the normal `recover_after_vm_loss`
  rules for Published containers **[source]**.

## 10. Registry and artifact lifecycle

- Orchestrator lease blocks `delete` for the whole transaction
  (unit: lease count ≥1 during prepare and execute, 0 after;
  concurrent-delete refusal inherited from M2.19 tests on the same
  registry) **[tests]**. Distinct concurrent restores of one
  artifact are supported (distinct attempts/ids; concurrent name
  reservation has exactly one winner) **[tests]**.
- Restore never mutates the artifact: VM tree hash identical
  before/after every restore (P17), and the artifact stays
  listable/exportable by the existing paths **[VM]**. Failed
  restores never delete/quarantine it; corruption fails at
  validation (400) before reservation or agent contact in the
  corrupt-payload VM case **[VM]** P17, and in unit tests for
  malformed/v1/ineligible/provenance/host/layer rejections
  **[tests]** (each asserting no agent contact and no reservation).

## 11. Test evidence

- Unit (fake agent/probe/layers over a real Engine + registry):
  16 orchestrator tests + 4 Engine intent tests + 1 API handler
  test — ordering proof, all rejection codes, prepare/execute
  failure clean+degraded, lost-response late-facts reconciliation,
  persistence-failure-after-commit token retry, token conflict,
  disabled gate, concurrent reservation **[tests]**.
- Full package: `cargo test -p kiri --bin kiri` → **1480 passed,
  11 ignored** (M2.20 baseline 1460; +20 net new). `kiri-proto`
  unchanged-green. No regressions in engine/prepare/registry/CRI
  suites **[tests]**.
- Disposable VM (`lab/m221-restore-daemon/`, fresh overlay, CRIU
  4.3.1 built in-guest, kernel as in guest env log): **RESULT_OK,
  53 PASS**. Phases: P0 eligible capture; P1 disabled 403; P2 201 +
  fresh identity + agent-owned root (ppid=agent) + original intact;
  P3 logs/continuity; P4 coexistence + Exec 409 + normal exec 201;
  P5 stop/fresh-start; P6 wait 137; P7 remove; P8 token retry same
  id/status; P9 duplicate-name 409; P10 missing 404; P11 daemon
  restart policy-no (Exited, manual fresh start; includes the
  recovered FIFO lost-response at restore#3); P12 policy-always
  fresh start; P13 ineligible bridge 409; P14 agent death ×3
  (post-commit branch, invariants held); P15 guardian death
  mid-restore (500 degraded, no survivor); P16 daemon death
  (post-publish branch, token resolves to single intent, no
  survivor); P17 artifact hash unchanged, then corrupt → 400.
  Evidence under `lab/m221-restore-daemon/evidence/`
  (evidence.txt, summaries, daemon + guest-console logs) **[VM]**.

## 12. Limitations and remaining M2.22 hardening

Explicit non-goals honored: no CRI RestoreContainer/CheckpointPod/
RestorePod, no Pod/shared-namespace restore, no cross-host/kernel
portability, no TTY/stdin/binds/volumes/devices/`--init`/TCP
restore (all eligibility-rejected before reservation), no Exec
profile reconstruction, no CLI/UI, no broad Engine refactor.

Recorded limitations / follow-ups:

1. **VmLink FIFO vs async execute** (§7): transient wrong-type
   errors on calls concurrent with a restore; typed reply matching
   is the M2.22 fix.
2. Exec into restored containers stays rejected until the exact
   compiled seccomp profile can be reconstructed or stored.
3. Simultaneous agent+guardian loss is bounded by supervisor/unit
   stop only; daemon-side freeze-on-link-loss remains open
   (M2.20 condition). Repeated-trial C3 statistics under randomized
   kill points likewise remain **[unverified]** beyond M2.20's
   deterministic points.
4. Pause/stats/top on restored containers are not VM-proven.
5. Mid-transaction (pre-commit) agent/daemon kills are unit-proven
   but were timing-limited in the VM; a fault-hook endpoint for the
   production daemon would make them deterministic (test-only
   routes exist for builds, deliberately not used here).
6. `daemon/mod.rs` still opens capture registries per-call; the
   restore path uses the Engine's single shared registry (leases
   are per-instance). Unifying capture onto the shared instance
   belongs with the mod.rs owner's next change.

## 13. Decision

All §15 exit criteria are met and evidenced: gated local API,
fail-closed preflight with recomputed eligibility, lease held
until staging verified (and through publication), fresh durable
identity before execution, M2.20 agent invoked through the existing
protocol, no Running publication before validated agent commit
(+ durable persist), lost responses/retries cannot duplicate,
restart/recovery semantics defined and VM-tested, normal
lifecycle verified, Exec explicitly rejected, failures leave no
unowned workload (Failed proven-clean or Degraded retained),
a real eligible artifact restored through the actual daemon API in
a disposable VM with the original container and artifact intact,
and no Kubernetes/CRI restore surface claimed or built.
**GO for M2.22** (hardening items above; not started here).

## 14. Suggested PR split and review sequence

1. `2759ea2` Engine intent/identity + durable save + guards
   (review first: persistence and lifecycle invariants).
2. `dbc53c6` Orchestrator (review: lease/preflight ordering,
   reconciliation branches, fake-agent tests).
3. `d23da35` HTTP endpoint + gate (review: narrow body, caller
   boundary, error mapping).
4. `1464438` VM lab + evidence (review last: guest script phases
   vs this report §11; the VmLink FIFO note in §7).
5. This report + artifact-format pointer.

Each slice compiles and passes its focused tests independently;
slices 1–2 are safe to merge ahead of the endpoint (no surface is
exposed until slice 3's route exists, and the gate ships off).

## 15. M2.22 hardening addendum

See `checkpoint-restore-hardening-report.md` (final). Resolution of
the §12 items: (1) VmLink FIFO — fixed at the transport layer by
protocol-21 typed correlation; the resync loop in §7 is no longer
load-bearing. (2) Exec profile — investigated, still rejected by
design (hardening report §7). (3) Simultaneous agent+guardian loss
— daemon-side fallback supervisor added (protocol-22 cgroup
identity, freeze-first, proof-gated cleanup); proven in a
disposable VM in shared-kernel mode, fail-closed Degraded in VM
mode. (4) Pause/stats/top — agent cgroup resolution fixed and
VM-proven. (5) Deterministic fault hooks (`restore-fault-hooks`
feature) + full pre-commit crash matrix in `lab/m222-restore-hardening/`
(RESULT_OK, 114 checks). (6) Registry leases are now store-keyed
across instances; capture per-call registries share the Engine's
lease table. M2.22 decision: CONDITIONAL GO (VM-mode fallback
boundary is the condition).
