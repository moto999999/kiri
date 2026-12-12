# M2.15 — Native CRI checkpoint capture (`CheckpointContainer`): report

**Status:** complete. Capture transaction design was recorded in §2 before
implementation (per brief §1) and kept current; §§3–13 record what landed.
Forensic capture only: no restore, no pod checkpointing, no cross-host
portability claim.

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

## 3. Implementation slices (final)

Branch `kiri-cri/docker-compatibility-fixes`, starting HEAD `3f210b5`,
final HEAD `ce43a10` (4 local commits, nothing pushed; `fork` tip still
`c2d92c2`). Protected files verified byte-identical at start, before
every commit, and at the end (`ca7f0795…` / `d80f51a0…` / combined diff
`0f36a1f7…`); the worktree carries only those two pre-existing
modifications.

| Commit | Subject |
|---|---|
| `c09ea92` | `feat(checkpoint): add agent-side forensic capture (proto 17)` — protocol 17 messages, agent capture/preflight/file/discard, VmLink methods, design record (§2 above), proto-17 fixtures |
| `2906035` | `feat(checkpoint): add daemon capture orchestration and registry streaming` — gate-first transaction, eligibility adapter, manifest build, registry streaming writer, Engine spec accessor |
| `0e7279b` | `feat(cri): implement CheckpointContainer with no-replace tar export` — CRI handler, timeout/location semantics, gRPC mapping, `Unimplemented` pins moved to `CheckpointPod` |
| `ce43a10` | `fix(checkpoint): VM-evidence fixes for mount classification and runner EOF` — three bugs found only by real VM capture (below), each with a regression test; ignored in-VM RPC client test |

## 4. End-to-end call graph

```text
kubelet/crictl ──gRPC CheckpointContainer{container_id, location, timeout}
  → runtime.rs delegate (parses grpc-timeout header)
  → checkpoint_capture::RuntimeServiceImpl::checkpoint_container
      validate ids/timeout/location (fail before any work)
      resolve CRI id → Engine id via pod store (find_container);
        no CRI record → Engine key (standalone forensic containers)
      spawn_blocking:
        Engine::checkpoint_container_spec (NotFound precheck)
        CheckpointRegistry::open(<store>/checkpoints)
        Engine::awake_link → VmCheckpointAgent(VmLink)
        capture_checkpoint()
          probe_via_agent → agent `criu check` etc. (M2.14 prober)
          Engine::acquire_checkpoint_gate → (guard, snapshot)
          Engine::checkpoint_container_spec (under gate)
          agent CheckpointFactsQuery → preflight (read-only)
          evaluate(EligibilityFacts from snapshot+spec+preflight+probe)
          agent CheckpointCaptureQuery (long call, bounded):
              identity re-verify (pid+starttime+ppid, exec_count==0)
              criu dump --leave-stopped --file-locks --external mnt[etc×3]
              snapshot upper (tar) + copy etc payloads   [tasks stopped]
              ensure_resumed: census → starttime-verified SIGCONT → poll
              inventory report (no payload bytes)
          pull each inventory file (≤60 KiB proto chunks) → registry
              staging via PayloadWriter (size + SHA-256 verified)
          build v1 manifest → StagedPublication::commit
              (verify → syncs → renameat2 no-replace → parent syncs)
          agent CheckpointDiscard (best effort)
          drop gate
        export_artifact(): tar published artifact → temp 0600 in the
          target parent → sync → hard-link to `location` → parent sync
  ← CheckpointContainerResponse (only now)
```

## 5. Process-ownership proof and gate lifetime

Two independent proofs, both required:

- **Daemon (Engine)**: the M2.14 gate snapshot taken in the same
  `State`-lock section that closes admission proves zero active
  Exec/Attach (`AbsentProven` only via `apply_admission_snapshot`).
  Pending CRI tokens hold no lease and cannot activate under the gate
  (M2.14 §6, unchanged). The guard is held from eligibility until
  after publication; every exit path drops it (RAII, tested by M2.14
  panic-unwind tests, unchanged).
- **Agent**: `checkpoint_view` is built from the agent's `procs` map —
  the container root is the entry with `container == None`; execs are
  entries with `container == Some(engine_id)`. Preflight requires the
  root live and reports the live exec count; capture re-verifies
  `exec_count == 0`, root pid + `/proc` starttime equality with the
  preflight pin, and `ppid == agent pid` before CRIU runs. Tree census
  (ppid BFS from `/proc/*/stat`) accounts every descendant; resume
  re-verifies pid+starttime per task immediately before SIGCONT and
  the root's identity after. Namespace ownership is proven by inode
  comparison (root vs agent-self vs every other container root), not
  by spec claims.

## 6. CRIU strategy and consistency

Selected: **default ptrace collection + `--leave-stopped`**, per
M2.12: both collection mechanisms dumped successfully (§6 of the PoC),
and the leave-stopped window (`dumpC`, §9) puts the tree in `T` with
the tracer detached — a consistency window the *agent* controls end to
end, unlike the post-dump action hook whose failure semantics (does
CRIU still unfreeze? is the snapshot provably complete?) were not
established by the PoC and whose snapshot must be verified from
outside the hook anyway. Resume uses the documented `pstree_cont.py`
procedure reimplemented as verified SIGCONT (PoC §9 inspected the
script; we do not ship or invoke it).

Exact dump argv (trusted `/usr/local/sbin/criu` class resolution,
shell-free, env-sanitised, kill+reap on timeout):
`dump --tree <host_pid> --images-dir <stage>/criu --leave-stopped
--file-locks --external mnt[/etc/hostname]:hostname
--external mnt[/etc/hosts]:hosts --external mnt[/etc/resolv.conf]:resolvconf
--work-dir <stage> -o <stage>/dump.log -v2`.
No `--tcp-established` (an established TCP socket fails the dump
closed rather than producing an unlocked, possibly inconsistent
image — proven in-VM, §11), no `--freeze-cgroup` (ptrace collection
was sufficient and simplest; the manifest records `ptrace`).

Upperdir consistency: pre-scan (no-follow, socket-rejecting) →
GNU tar `--acls --xattrs --sparse --numeric-owner --sort=name -C upper .`
while stopped → etc payloads copied from `/run/kiri/<id>/` while
stopped, `0600`, `O_NOFOLLOW`. Capabilities recorded in the manifest
(`xattrs/hardlinks/sparse/symlinks/whiteouts/numeric_owners: true`)
are exactly what those flags preserve; whiteouts are char-device
0:0 entries tar carries verbatim.

## 7. Resource kinds: captured, rejected, recorded

| Kind | M2.15 behaviour |
|---|---|
| `etc_hostname`, `etc_hosts`, `etc_resolv_conf` | Captured payloads (`external/etc-*`), required, CRIU labels `hostname`/`hosts`/`resolvconf`; copied from the agent runtime dir at the consistency point (trusted Kiri mapping, never image-derived) |
| `stdout_pipe`, `stderr_pipe` | `recreated_by_runtime`, required (pipe identities are inside CRIU images; FD adoption is a restore concern) |
| `stdin_pipe` | Same, only when fd 0 is a pipe; `/dev/null` → absent |
| `tty`, `dev_console` | Rejected at eligibility (`unsupported_tty`) |
| `bind_mount`, `volume` | Rejected (`unsupported_bind_mount` / `unsupported_volume`) from spec + agent mountinfo |
| `device` | Rejected (privileged or spec-listed devices) |
| `init_host_file` (`--init`) | Rejected (`unsupported_init_supervisor`: spec flag or supervisor comm) |
| `tmpfs` | Runtime `/dev/shm` + `/run` recorded `captured_by_criu` (contents in CRIU tmpfs images; user tmpfs classifies unknown → rejected) |
| `namespace_reference`, `network_state` | `captured_by_criu` inventory entries |
| `cgroup_identity` | `recreated_by_runtime` entry |
| `file_lock` | No entry; `--file-locks` passed so CRIU captures locks when present (PoC PASS). Deviation from spec §4.3's "represented, rejected": the evaluator has no file-lock fact and presence is not agent-provable in v1 (§13) |

Pod (pause-owned) containers reject via agent inode sharing
(`shared_namespace`); host namespaces via inode equality with the
agent (`host_namespace`); unknown ownership fails closed.

## 8. Artifact, permissions, validation

Internal layout is exactly the M2.13/M2.14 contract (registry root
`<store>/checkpoints`, staging `.staging/<id>`, dirs `0700`, files
`0600`, manifest `state=complete`, CRIU census = count+total bytes of
the `criu/` tree as staged). Publication is the existing
verify→sync→`renameat2(RENAME_NOREPLACE)`→parent-sync sequence;
`parent_synced=false` leaves the committed artifact in place (never
deleted) and is still RPC success (published + resumed both true),
with a `diag::warn`. Corrupt artifacts are never auto-removed
(registry scan behaviour unchanged). The export tar (containerd's
shape) contains `manifest.json`, `criu/*`, `rootfs/upper.tar`,
`external/etc-*` at `0600`, linked no-replace into the validated
`location`. Checksums are integrity only — no authenticity claim
(M2.13 §8.1, unchanged).

`origin_instance_id` is a persisted per-installation id
(`<store>/checkpoint-instance-id`, `0600`, create-new race-safe);
`build_id` is `kiri-<version>-proto<PROTOCOL>` (the capture-milestone
decision the spec deferred).

## 9. Timeout, cancellation, agent loss, resume failure

- `timeout` field: `<0` or `>540 s` → `InvalidArgument` (never
  clamped); `0` → 120 s default; a tighter caller gRPC deadline
  (`grpc-timeout` header, parsed by the delegate) wins.
- The agent enforces its own nearer deadline for dump+snapshot and
  then *always* runs the resume path before replying; the channel
  wait is that bound + 60 s so a reply precedes any transport
  timeout (the 600 s long-call ceiling can never fire first).
- Client disconnect / daemon death mid-capture: the agent-side
  capture still runs to its bounded completion including resume
  (its result may go unread); daemon-side staging debris is
  classified by `recover()` and discarded explicitly.
- **Agent death during the stopped window** remains the one fatal
  residual (§2.3): tasks stay stopped, the daemon observes link
  loss and returns `Internal` ("resumption is unconfirmed"), never
  success. No watchdog process in v1; recorded as future hardening.
  *(M2.15.1 superseded this for the Linux host-process topology:
  an independent resume watchdog now recovers the tree on agent
  death, and capture is refused in the VM-guest PID 1 topology
  where no guardian can outlive PID 1. See
  `checkpoint-capture-safety-report.md` §2. This section remains
  the accurate record of M2.15 as built and tested.)*
- Resume verification failure (agent-side): report
  `RESUME_FAILED` + `resumed=false` → daemon `Internal` fatal,
  staging discarded agent-side, artifact never published.
- CRIU subprocess timeout/signals: runner kills + reaps on timeout;
  signal deaths are reported as negative exit codes (M2.15 fix);
  CRIU death mid-dump detaches tracees in-kernel and the agent's
  ensure-resumed SIGCONT path runs regardless (fake-runner tests and
  the in-VM TCP case both cover resume-after-failure).

## 10. Tests executed (local, CachyOS host)

All commands run in `/home/juanr/Proyectos/kiri-cri/kiri`; no CRIU ran
on the host (fake runners/scripts only), no host containers touched.

| Command | Result (observed) |
|---|---|
| `cargo test -p kiri-proto` | 38 passed (incl. new checkpoint exchange round-trips + bounds) |
| `cargo test -p kiri-init checkpoint` | 6 passed (happy/resume, dump-failure resume, socket snapshot failure, identity mismatch never runs CRIU, mount classification fixture, preflight) |
| `cargo test -p kiri-init criu` | 9 passed (incl. new early-close-stdio regression: child closing stdout/stderr then working must finish, not be SIGKILLed at pipe EOF) |
| `cargo test -p kiri --bin kiri checkpoint` | 67 passed, 1 ignored (the in-VM client) — manifest/registry/eligibility/prober/capture suites |
| `cargo test -p kiri --bin kiri daemon::cri::server` | 8 passed, 1 ignored (VM client); pins now drive `CheckpointPod` |
| `cargo test -p kiri --bin kiri daemon::cri` | 383 passed (run after slice 3) |
| `cargo clippy -p kiri --bin kiri --tests` | no warnings in new/changed checkpoint code (3 found and fixed) |
| `cargo check -p kiri` | clean (pre-existing warnings only) |

Coverage against brief §7: eligibility states incl. shared/pid-mode
overrides; active exec/attach rejection (M2.14 gate, unchanged, plus
agent exec_count cross-check); admission races (M2.14 barrier tests,
unchanged); PID reuse (identity pin + per-signal starttime
re-verification; fake identity-mismatch test); CRIU missing/old/
check-failed (prober suites, M2.14); dump success/failure/timeout/
signal/output-bound/child-reaping (runner suites + fakes); hook
failure — N/A by design (no CRIU action hook is used); upper snapshot
success/socket/symlink-escape-by-construction (no-follow walks);
external mapping (etc×3 trusted path, bind rejection); manifest
strict validation + census/hash/size violations (M2.13/M2.14 suites,
unchanged); registry collision/no-replace/parent-sync reconciliation
(M2.14 suites, unchanged); failure-before-publication leaves nothing
(short-pull test: staging discarded, `recover()` empty);
concurrent checkpoint → gate `AlreadyClosed` (M2.14 typed error +
orchestration mapping); location validation/collision/timeout
(slice-3 unit tests); resume-on-every-path (fake dump failure,
socket failure) and never-success-without-resume (unresumed-fatal
test).

## 11. Disposable-VM evidence (real capture)

Harness: `lab/1a-netns` QEMU/KVM (Ubuntu 24.04, kernel
`6.8.0-147-generic`, fresh 32 GiB overlay per run), runner/driver in
`lab/m215-checkpoint/` (`run-m215.sh`, `scripts/guest-01-criu-build.sh`
= M2.12's guest-only CRIU 4.3.1 build, `scripts/guest-02-run.sh`,
`scripts/workload.c`). Guest CRIU: `4.3.1` from source, `criu check`
passes (libnftables warning retained). Kiri: HEAD binaries
(`--profile fast`) copied in; daemon + agent *inside* the guest
(Linux host-process mode — the supported v1 topology, §13).

Workload: two processes (parent+child) ticking every 200 ms, each
persisting its count with `fsync` to `/state.txt` / `/child.txt` in
the writable layer and printing `counter=<n>` to stdout — any
kill/stop/mutation-during-snapshot is directly observable.

Final fresh-overlay run (`run-m215.sh`, exit 0, `RESULT_OK`):

```text
M215: pre: counter=14 state.txt=14
CKPT_OK
M215: post: counter=29 state.txt=29 child.txt=29
MANIFEST_OK ckpt-e2260e0f8f3570fd9f18 criu_files= 36
M215: captured: state.txt=14 child.txt=14 (pre=14 post=29/post_child=29)
CAPTURE_STATE_OK
CKPT_ERR FailedPrecondition …: unsupported_bind_mount        (bind container; kept running 9→18)
CKPT_ERR Internal CRIU dump failed: …                        (established-TCP container; resumed 9→19)
CKPT_ERR AlreadyExists checkpoint location /tmp/m215/checkpoint.tar already exists
RESULT_OK
```

Captured `state.txt=14` equals the stopped-window value while the
live file advanced to 29 — the snapshot is provably the
consistency-point image, not a later copy. The exported tar holds
`manifest.json` (state `complete`, CRIU `4.3.1`, own pid/net/ipc/mnt/
uts/cgroup namespaces, user `host`, `leave_stopped`/`ptrace`,
36 CRIU images incl. `pstree.img`, `seccomp.img`, tmpfs images),
`rootfs/upper.tar` (20 480 bytes), and the three `external/etc-*`
payloads; the registry copy scans valid. The original container was
verified `State: S`, `TracerPid: 0`, same host pid, counter advancing
after capture. **No restore was attempted and none is claimed.**

Three real bugs were found by these runs and fixed in `ce43a10`
(each first reproduced in-VM, then unit-tested):
mountinfo bind-source field misread (every real container flagged
unknown); CRIU `stats-dump` leaking into the inventory; and
`run_bounded` SIGKILLing GNU tar for closing its stdio early while
writing `--file` (diagnosed live under `strace`: tar `exit_group(0)`
once the runner stopped killing it at pipe EOF).

## 12. Limitations and explicit non-claims

- **No restore.** A published artifact proves capture + integrity
  only (§5.1 of the spec: census is count+size, no tree digest, no
  signatures). CRIU dump success alone never implied restorability.
- **No pod checkpointing.** `CheckpointPod`/`RestorePod` remain
  `Unimplemented`; normal CRI pod workloads (pause-owned net/IPC)
  reject `shared_namespace` by design. Kubelet forensic checkpointing
  of pod containers will therefore fail honestly until a pod
  milestone; the supported caller today is a standalone
  (own-namespace) container reached by CRI id (recorded) or Engine id.
- **Topology**: capture requires the daemon↔agent link (VM guest or
  Linux host-process agent). The daemon never runs CRIU on its own
  kernel. Payload transfer is the bounded chunk pull (§2.5); there
  is no shared-filesystem assumption.
- TTY, `--init`, binds, volumes, devices, user tmpfs, read-only
  rootfs, established TCP: rejected or fail-closed as documented in
  §7/§9. Privileged containers reject via the devices fact.
- Agent-loop inline capture: like the M2.14 probe, capture blocks
  the single-threaded agent loop for its duration (bounded by the
  negotiated timeout); output/exit processing resumes after.
- Snapshot cost at realistic upperdir sizes remains unproven
  (M2.12's caveat carried forward; the VM workload upper is small).
  The 540 s bound caps the whole operation regardless.
- Agent-death-during-stopped-window residual (§9): explicit fatal
  error, never silent success; a resume watchdog is future work.
  *(Addressed for host-process mode by M2.15.1; see the cross-ref
  in §9.)*

## 13. Deviations from the plan

- **D1 — `file_lock` inventory**: no `file_lock` resource entry is
  emitted (spec §4.3 said "represented, rejected"; the M2.13
  evaluator models no such fact). `--file-locks` is passed, so locks
  are captured by CRIU when present; absence/presence is not
  agent-provable in v1. Documented in §7.
- **D2 — Engine-id addressing**: a `container_id` with no CRI record
  is accepted as an Engine key. Without this, no v1-eligible
  container could be addressed at all (every CRI-created container
  is pause-owned and rejects), making the milestone untestable
  through the real RPC. CRI-recorded containers keep their CRI id
  in the manifest (`cri_container_id`); standalone captures record
  `cri_container_id: null`.
- **D3 — `location` is required**: containerd tolerates/truncates;
  Kiri rejects empty/relative/existing locations up front
  (`InvalidArgument`/`AlreadyExists`) per the brief's
  never-overwrite rule. Internal registry publication happens
  before export; an export failure returns an error while the
  published artifact stands (registry reconciliation rules).
- **D4 — VM topology**: the disposable-VM proof runs daemon+agent
  inside the guest (host-process mode, as in M2.12), which is the
  topology where CRI-on-Linux production runs. A macOS-host daemon
  with a guest agent uses the same agent capture + chunk pull (no
  shared-filesystem assumption was introduced), but that specific
  deployment was not exercised in this milestone.
- **D5 — runner bugfix scope**: `run_bounded` EOF semantics and
  signal reporting (`crates/kiri-init/src/linux/criu.rs`) changed
  for all probe/capture commands after the VM runs proved the old
  behaviour could SIGKILL a healthy tar. Probe behaviour is
  otherwise unchanged (suites green).
- No essential invariant was weakened to force completion; the one
  unmet-by-design item (agent-death resumption guarantee) is an
  explicit, documented fatal path (§9), not a silent approximation.
  No blockers remain for the capture milestone as scoped.

