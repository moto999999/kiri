# M2.15 — Native CRI checkpoint capture (`CheckpointContainer`): report

**Status:** in progress (design recorded first, per brief §1; sections are
filled as slices land). This milestone implements forensic capture only:
no restore, no pod checkpointing, no cross-host portability claim.

## 1. Starting point (verified 2026-12-12)

- Repo `/home/juanr/Proyectos/kiri-cri/kiri`, branch
  `kiri-cri/docker-compatibility-fixes`, HEAD
  `3f210b55a84cab4e1be39024cb973a0ff53af2c4` (M2.14 tip; remote `fork`
  unchanged — verified by `git log`/`git status`, no fetch performed).
- Worktree: only the two protected user files modified, hashes verified:
  `crates/kiri/src/daemon/mod.rs` `ca7f0795…`, `xtask/src/main.rs`
  `d80f51a0…`, combined diff `0f36a1f7…`. Untouched throughout.
- Reports read in full: M2.11 feasibility, M2.12 PoC
  (`checkpoint-restore-poc.md`), M2.13 design report + in-repo artifact
  format spec (`docs/native-cri/checkpoint-artifact-format.md`), M2.14
  runtime foundation report. Source traced: CRI service
  (`runtime.rs`/`server.rs`/`containers.rs`), Engine admission gate +
  snapshot (`engine.rs`), eligibility/registry/prober, agent loop +
  container spawn/etc handling, `kiri-proto` framing, `VmLink`.

Key evidence carried forward: CRIU 4.3.1 minimum (security floor);
etc×3 external mounts required for dump; upperdir consistency points are
the post-dump seized window and `--leave-stopped` (M2.12 §6/§9); CRIU
silently excludes active exec processes on a successful dump (M2.12 §11)
— the M2.14 admission gate plus an agent-side ownership proof are the
defence; pod-shaped CRI containers are pause-owned (net/IPC) and remain
ineligible in v1 (spec §6.2).

## 2. Capture transaction design (recorded before implementation)

### 2.1 CRI contract (verified against containerd CRI + cri-api)

`CheckpointContainerRequest{container_id, location, timeout}` (cri-api
v1, generated code `runtime.v1.rs:2468`): `location` is the file path of
the checkpoint **tar archive** written by the runtime (containerd:
`os.OpenFile(location, O_RDWR|O_CREATE, 0600)` then streams a tar of the
checkpoint dir; crictl `--export=<path>`; kubelet forensic checkpointing
generates the path). `timeout` is seconds; 0 = runtime default.
containerd checkpoints leave-running and only running containers.

Kiri's safer contract (this milestone): `location` is required,
absolute, parent directory must already exist; the final component must
not exist (no-replace — we never overwrite/truncate a caller path);
export is a tar of the validated internal artifact, written `0600` via a
temp file + atomic no-replace link. Empty/relative location and
pre-existing targets are `InvalidArgument`/`AlreadyExists`, validated
before capture starts. Timeout: `<0` invalid; `0` → 120 s default;
`>540 s` invalid (bounded below the 600 s agent long-call ceiling; the
agent enforces its own nearer deadline so a reply always precedes a
channel timeout). A caller gRPC deadline, when tighter, wins.

### 2.2 Transaction stages

1. **Resolve**: CRI id → pod-store `ContainerRecord.engine_container_id`
   (+ sandbox); if no CRI record, the id is used as an Engine key
   (standalone forensic containers created outside CRI). Unknown →
   `NotFound`. `hold_awake` taken.
2. **Probe** (before gate; describes CRIU, not the container):
   `probe_via_agent` → floor + capability policy (M2.14). Not `Ready`
   → `FailedPrecondition`.
3. **Gate**: `Engine::acquire_checkpoint_gate` — authoritative snapshot
   in the same `State`-lock section; held until after publication.
   Errors map `NotFound→NotFound`, `NotRunning/AlreadyClosed/
   ActiveActivity→FailedPrecondition`. While held, Exec/Attach/lifecycle
   for this container are refused by existing M2.14 checks.
4. **Agent preflight** (typed proto query, agent = kernel that owns the
   processes): root pid/starttime/ppid/comm/state, tree census count,
   agent exec count for the container, namespace-inode ownership per
   namespace (root vs agent-self vs other container roots), mountinfo
   classification (binds, runtime tmpfs, etc×3 presence, unknown
   mounts), upperdir pre-scan (exists, size, socket rejection), etc
   sizes, stdio kinds, TTY. Read-only; stops nothing.
5. **Eligibility**: `EligibilityFacts` = gated snapshot
   (`apply_admission_snapshot`) + Engine spec facts (tty, init,
   privileged/devices, mounts, volumes, pid_mode, readonly) + agent
   preflight facts (namespaces, mounts, process ownership) + probe
   facts. Existing pure evaluator, unchanged. Any reason →
   `FailedPrecondition` listing stable codes. Gate drops (RAII);
   nothing was stopped.
6. **Agent capture** (one long proto call; agent loop is busy inline —
   the M2.14 probe precedent — bounded by the negotiated timeout):
   a. Re-verify root identity (pid + `/proc` starttime + ppid == agent)
      and agent exec count == 0; mismatch → fail before touching tasks.
   b. CRIU dump `--tree <root> --leave-stopped --file-locks` +
      `mnt[/etc/hostname]:hostname`, `mnt[/etc/hosts]:hosts`,
      `mnt[/etc/resolv.conf]:resolvconf` externals, shell-free trusted
      binary, bounded output, kill+reap on timeout. Established TCP
      without `--tcp-established` fails the dump closed (no network
      lock is claimed in v1).
   c. **While leave-stopped** (tasks in `T`, tracer detached — the
      M2.12 §9 leave-stopped consistency point): snapshot upperdir
      (GNU tar `--acls --xattrs --sparse --numeric-owner --sort=name`,
      after a no-follow pre-scan that rejects sockets; missing upper
      (read-only rejected earlier, so this is defensive) → empty tar),
      copy the three `/run/kiri/<engine-id>` etc payloads `0600`,
      inventory `criu/` (regular files only: relpath + size).
   d. **Resume on every path**: post-dump census (stable while stopped),
      verify root pid+starttime, verify every task's ppid chain reaches
      the root, `SIGCONT` each census pid, poll until no task remains
      in `T`/`t` and the root is verified running with unchanged
      starttime. The agent never replies `resumed=false` silently:
      that state is a fatal daemon error (§2.3).
   e. Report: state code, resumed flag, tree count, criu census,
      upper size, inventory lines. Files stay in agent-local staging
      (`<agent-root>/checkpoint-capture/<id>/`, `0700`) for pull.
7. **Pull + stage**: daemon streams each inventory file in ≤60 KiB
   proto chunks into registry staging (new streaming writer, §4),
   verifying size against inventory and hashing incrementally.
   Deadline checked between chunks. Failure → discard staging
   (registry + agent), error; container already resumed in 6d.
8. **Manifest + publish**: build the v1 manifest from daemon-held facts
   (digests recomputed during pull; CRIU census counted from staged
   writes), `StagedPublication::commit` (existing verify + sync +
   `renameat2` no-replace). `parent_synced=false` is reconciled by the
   registry rules: committed, never deleted (§2.3).
9. **Export**: gate dropped; tar the published artifact to `location`
   (temp + hardlink no-replace + parent sync). Export failure returns
   an error but the published artifact stands (documented).
10. Success only when: agent reported verified resume, artifact
    committed, and export written.

### 2.3 Failure and resumption analysis

- **CRIU failure/timeout/killed**: runner kills + reaps CRIU
  (M2.14 `run_bounded` semantics); tasks may be ptrace-seized during the
  attempt — CRIU death detaches tracees in the kernel, and the agent
  additionally runs the verified SIGCONT path if any census task is in
  `T`/`t`. Report carries `resumed`; daemon still checks it.
- **Snapshot/tar failure**: tasks remain leave-stopped; agent resumes
  (6d) and reports snapshot failure with `resumed=true`. No artifact.
- **Agent death during the stopped window**: the residual fatal path.
  Leave-stopped tasks would remain stopped (tracer already detached, so
  no kernel auto-resume exists). The daemon observes link loss, drops
  the gate, and returns `Internal` stating resumption is unconfirmed —
  it never claims success or health. Mitigations available (detached
  resume watchdog re-exec) are deferred with this analysis recorded;
  a CRIU `--leave-running` + post-dump-hook design was rejected
  because hook-failure semantics in 4.3.1 and snapshot completeness
  verification are weaker than the agent-controlled window, and
  M2.12's hook was only proven for a near-empty upper.
- **Daemon death / client disconnect**: agent capture always runs to
  its own bounded completion including resume (6d) before replying;
  the reply may go unread, but tasks are resumed agent-side. Registry
  staging debris is classified by `recover()` and discarded explicitly.
- **Publication failure after rename** (`parent_synced=false`): artifact
  is committed per registry rules; RPC still succeeds (published +
  resumed are both true), durability warning logged. Never deleted.
- **PID reuse**: every signal is preceded by pid+starttime verification
  against a census taken while the tree is stopped (or, pre-dump,
  against the preflight identity the daemon pinned). The agent never
  signals a pid whose starttime differs.
- **Concurrent second checkpoint**: gate `AlreadyClosed` →
  `FailedPrecondition`; no second capture starts.

### 2.4 Resource inventory reconciliation (17 kinds)

Captured: etc×3 (payloads). `stdout_pipe`/`stderr_pipe` (+`stdin_pipe`
when a pipe) recreated_by_runtime (pipe identities recorded by CRIU in
images; FD adoption is a restore concern, not claimed here). `tmpfs`
(runtime `/dev/shm`, `/run`) captured_by_criu. `namespace_reference`,
`network_state` captured_by_criu (inventory entries; ownership proven
by agent inode comparison). `cgroup_identity` recreated_by_runtime.
Rejected before capture (eligibility/spec facts): `tty`, `dev_console`,
`bind_mount`, `volume`, `device`, `init_host_file` (`--init`). Absent:
`file_lock` — no separate entry; `--file-locks` is passed so CRIU
captures locks in `filelocks.img` when present (M2.12 §11 PASS), and
the map cannot prove lock absence/presence per-kind in v1 (documented
deviation from spec §4.3's "represented, rejected", which the M2.13
evaluator also does not model as a fact).

### 2.5 Agent/daemon protocol (protocol 17)

New bounded messages (kinds 92–98): facts query/report, capture
query/report (inventory as bounded `path\tsize` lines), file chunk
query/data (pull model over the existing synchronous channel; ≤60 KiB
per chunk), discard (→`Ack`). Checkpoint images never enter the report
frames; payload bytes move only via the chunk pull, each file
size-checked against the inventory and SHA-256-verified at staging and
again by the registry at commit.

### 2.6 What is deliberately not claimed

Restore compatibility of any kind; pod-sandbox checkpointing (pause-
owned namespaces reject); TTY/`--init`/bind/volume/device containers
(reject); established-TCP preservation (dump fails closed); cross-host
or cross-kernel portability (manifest compatibility rules unchanged);
cryptographic authenticity (checksums are integrity only, M2.13 §8).

## 3. Implementation slices

_(filled as commits land)_
