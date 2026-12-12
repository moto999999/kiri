# M2.19 — Agent Restore Preparation and Eligibility Readiness: report

**Status: DONE as a preparation milestone. No restore is executed** —
no CRIU restore/RPC, no process adoption, no Engine restore API, no
daemon restore orchestration, no restore endpoint or CLI. The
production agent can now stage, verify, and prepare a verified v2
artifact (rootfs overlay, fresh cgroup, stdio pipes, guardian armed
behind its clone3 gate) for a future M2.20 restore, and — for the
first time — a genuinely restore-eligible artifact exists.

**Decision (§13): CONDITIONAL GO for M2.20**, subject to the M2.17
C1–C6 conditions being implemented there as specified (C1 two-stage
barrier, C2 pending-exit reaping, C3 SIGSTOP-first guardian recovery
proven under fault injection with a real CRIU child, C4 clone3-only
spawn, C5 fresh cgroup, C6 helper tracking). The §15 gate is met: the
agent preparation path is stable and tested, and at least one real
v2 artifact from the supported workload shape satisfies the initial
eligibility policy with `eligible=true, reasons=[]` (§3, §11).

Starting state verified before work: branch
`kiri-cri/docker-compatibility-fixes`, HEAD
`cb8b2b5fb69bca557f533218363de38444573c33` (M2.18 tip), ancestry and
remote in sync, protected files `daemon/mod.rs` (`ca7f0795…`) and
`xtask/src/main.rs` (`d80f51a0…`) byte-identical throughout, combined
pre-existing diff `0f36a1f7…` unchanged at every checkpoint and at
the end. No push. No workspace formatting. No CRIU on the dev host;
CRIU ran only inside the disposable VM.

Claim labels: **[source]** code at this HEAD, **[tests]** unit tests,
**[VM]** disposable-VM run `lab/m219-restore-preparation/` (final run
`RESULT_OK`), **[design]** decided here, **[unverified]** still open.

## 1. Commits

`018fde2` TCP/LSM facts · `d33d31e` protocol 19 · `2d59369`
file-lock proof · `35edd2b` daemon preparation entry · `5ef987a`
agent preparation transaction · `16d037d` guardian foundation ·
`f2a682d` fault tests + VM harness · VM-finding fixes `f72e25f`,
`480fdb3` (+ lab script fixes) · this report.

## 2. Eligibility-readiness gate (§3) — results

| Fact | Proven? | Implementation result | Consequence |
|---|---|---|---|
| File-lock absence | **Yes, by combined proof** (agent inventory × global `/proc/locks` in the stopped window, corroborated by CRIU's own verdict) | `absent_proven` emitted only when the proof completed clean *and* no `filelocks.img` exists; a present image always wins as `present`; every incomplete path stays `unknown` | Lock-free supported workloads are eligible; locked workloads stay ineligible. §3.1 |
| Established TCP absence | **Yes** | Family-classified sampling: parsed-empty table = proven none; tcp6+if_inet6 both `ENOENT` = IPv6 genuinely unavailable = proven none; permission/I/O/oversize/malformed = `unknown`; present dominates. **Root cause of the M2.18 unknown was a parser bug**: tcp6 headers spell the field `remote_address`, the parser required `rem_address` | `--network none` artifacts record `absent_proven` and are eligible. §3.2 |
| LSM label applicability | **Yes, for the eligibility question** | Active-LSM list read from `/sys/kernel/security/lsm` (authoritative); not-enabled LSM = proven-none `Some("")` per the schema's now-explicit definition; active-but-unreadable/unattributable = `None` | AppArmor-host captures are security-complete (`security_complete=true` in VM). No format change. §3.3 |

### 3.1 File-lock absence proof **[source][tests][VM][design]**

CRIU 4.3.1 source (`criu/file-lock.c` at v4.3.1) settles what CRIU
alone can and cannot prove:

- `dump_file_locks` iterates locks matched to dumped FDs. A POSIX
  lock with no matched dumped owner is a hard dump error
  ("Unresolved lock found"); an unmatched flock/OFD/lease lock is
  **silently skipped** (`continue`). So no `filelocks.img` after a
  successful `--file-locks` dump proves: no lock was *matched* to a
  dumped FD — for flock/OFD that matching is by (dev,inode) plus a
  live `flock`/`F_OFD_SETLK` probe on the parasite-held FD, which is
  sound for locks held through dumped descriptions but is one
  heuristic layer (device-encoding mismatches, e.g. btrfs, are
  special-cased in CRIU precisely because naive matching can miss).
- The VM matrix (§11) additionally showed dumps succeed with an
  *external* POSIX/flock holder on the same inode and with a fully
  unrelated external POSIX lock: CRIU's collected list is evidently
  scoped to dumped files in 4.3.1, so external locks neither break
  the dump nor appear in the image.

The M2.19 proof therefore does not rely on CRIU matching. In the
stopped window (tree seized by the leave-stopped dump; tasks cannot
close FDs or release locks — POSIX locks release on close of *any*
FD of the file by the owner process, flock/OFD on close of the
description, both impossible while stopped) the agent:

1. takes a **complete census** of the tree (any census failure →
   unknown) and stats **every FD of every process** to
   `(major, minor, inode)` (any enumeration/stat failure, or the
   65 536-FD bound, → incomplete);
2. reads the **complete global `/proc/locks`** (≤16 MiB bound;
   any read/parse error → unknown). The kernel iterates this table
   under `file_rwsem`, a consistent snapshot;
3. claims absence iff no lock entry of **any class** (POSIX, FLOCK,
   OFDLCK, leases — all counted) on **any holder** matches an
   inventoried inode. An external holder on a shared inode is
   conservatively *present*, never skipped by pid.

The daemon then requires agreement: `filelocks.img` present →
`present` regardless; proof absent + no image → `absent_proven`;
anything else → `unknown`.

Residuals, stated plainly: device-encoding divergence (btrfs) can
make the *agent's* inode match miss, but then CRIU's own btrfs-aware
matching is the layer that produces the image, and a present image
wins — a false absence needs both layers to miss the same lock;
locks on inodes no tree process has open at sampling are not part
of the dumped state (a passed-FD lock whose description left the
tree before capture is outside the dumped tree by construction and
outside the supported subset's channels); NFS lock dev encodings
are inode-matched conservatively (any match = present). Locks
acquired by outsiders on shared inodes *after* the dump cannot
falsify the claim (the dumped state is the dump instant).

VM evidence (§11): lock-free container → `absent_proven`, eligible;
flock/POSIX/OFD/flock-on-directory in overlay upper → all `present`
with `filelocks.img` (30–36 images, hashes verified); standalone
matrix: every held-lock mode produces the image, external-holder
and unrelated-lock modes produce none with `rc=0` — exactly the
semantics the combined proof assumes.

### 3.2 TCPv6 **[source][tests][VM]**

`established_tcp_state` classifies per family through an injected
reader: table parsed + header valid (`local_address` +
`rem_address` **or** `remote_address`) → established/none;
tcp6 `ENOENT` **and** `if_inet6` `ENOENT` → IPv6 genuinely
unavailable (kernel produces both absences only when the IPv6 stack
is absent for the namespace; no IPv6 socket can exist) → proven
none; tcp6 `ENOENT` with if_inet6 present → unknown; every
permission/I/O/oversize/malformed case → unknown; IPv4 missing →
unknown. Unit tests cover every combination.

VM root cause of the M2.18 `established_tcp_unknown`: the container
netns *has* a tcp6 table (header-only, 1 line) and an `if_inet6`
with `lo` — the M2.18 parser rejected the header spelling. With the
fix, the lock-free capture records `absent_proven` and the
bridged capture still records its other ineligibility reasons.

### 3.3 LSM attribution **[source][tests][VM][design]**

No label-string heuristic decides applicability any more. The agent
reads `/sys/kernel/security/lsm` (comma-separated active LSMs;
malformed → both unknown; empty list → proven none active) and:

- LSM not in the list → proven not-enabled;
- LSM active → label from its attr file, preferring
  `/proc/<pid>/attr/<lsm>/current` when present, else the shared
  `attr/current` attributed to the sole active candidate, or by
  SELinux-context shape when both AppArmor and SELinux are active
  (the unattributed other stays unknown — one shared file cannot
  prove two labels);
- unreadable/malformed/ambiguous → unknown for that LSM only.

Schema: **no format-version change.** `Some("")` already meant
"known none" in the v2 schema; M2.19 makes that definition explicit
in `checkpoint.rs` docs and `checkpoint-artifact-format.md` §2.8:
`Some("")` = proven none (active-and-unconfined **or** proven
not-enabled via the kernel list); `None` = unknown, unchanged.
Existing artifacts keep their exact meaning and readability;
pre-M2.19 `None` artifacts remain ineligible. A future v3 could
distinguish unconfined from not-enabled if restore-time exact
LSM-state equality ever needs it — eligibility needs only
proven-vs-unknown, and conflating the two proven states is safe
(both mean no label constrains the process). VM (AppArmor host):
`apparmor_label="kiri-default (enforce)"`, `selinux_label=""`,
`security_complete=true`.

## 4. Protocol (§4) **[source][tests]**

Protocol 18 → **19** (exact-match negotiation unchanged; kinds
99+ were unused). All payloads bounded, timeouts caller-bounded via
`VmLink::call_timeout`:

| Kind | Direction | Content |
|---|---|---|
| 99 `RestorePrepareQuery` | daemon → agent | Descriptor (below) |
| 100 `RestorePrepareReport` | agent → daemon | ok, stable `error_code`, `stage`, eligibility `reason_code`, degraded flag, attempt/checkpoint/container ids, files verified, staged bytes, cgroup name, new pipe inodes, stdin kind |
| 101 `RestorePrepareDiscard` | daemon → agent | `attempt_id` |
| 102 `RestorePrepareDiscardReport` | agent → daemon | ok, error_code, detail, degraded, attempt_id |

Also protocol 19 appends `lock_absence` (checkpoint_lock tri-state)
to `CheckpointCaptureReport`.

The descriptor is **facts only**: ids, timeout, registry root,
expected + manifest origin ids, `manifest_sha256_hex`, kernel/arch/
cgroup/CRIU version, namespace/net/stdio/security-presence/lock
facts, resource-posture flags, limits, CRIU inventory lines
(`path␉size␉sha256hex`, ≤4096), upper + 3 `/etc` payload descriptors,
layer digests (≤64). No payload bytes, no argv/env/log values, no
persisted eligibility boolean. Decoding enforces every bound
(counts, string lengths, hash shapes, code ranges, inventory line
grammar). Stable error codes: `restore_format_unsupported`,
`restore_artifact_missing`, `restore_artifact_corrupt`,
`restore_provenance_mismatch`, `restore_ineligible`,
`restore_image_mismatch`, `restore_unsupported_host`,
`restore_preparation_failed`, with transaction stages 0–11.

**Design deviation, recorded:** §4 sketches the request as
id+timeout with the agent re-reading the manifest itself. The agent
(`kiri-init`) has no manifest types or JSON parser guest-side, and
the daemon registry root differs from agent paths in the default
Linux layout — so the daemon (which alone strictly validates the
manifest under the lease) sends the extracted facts plus the exact
manifest SHA-256 and registry root. The agent verifies that hash
against `manifest.json` on disk before trusting any fact, then
recomputes eligibility and re-verifies every payload itself (§5).
The daemon is the agent's only client and already trusted for run
specs; nothing artifact-supplied ever reaches the agent unvalidated
by the daemon's strict parser (hash-bound) or unverified by the
agent's own checksums.

## 5. Agent staging and verification (§5) **[source][tests][VM]**

`restore_prepare::prepare` (agent): validate descriptor shape;
resolve the artifact only under the canonical registry root
(direct-child containment, non-symlink artifact dir); stream-hash
`manifest.json` (≤1 MiB) and compare to the descriptor binding
(mismatch = corrupt); recompute eligibility from descriptor facts
(daemon-identical order/reasons; persisted boolean never sent);
origin equality; enumerate `criu/` fd-relatively and require exact
set equality with the inventory (extra/missing/symlink/special =
corrupt); copy every payload (CRIU images, upper, etc×3)
fd-relative no-follow into a fresh `0700` per-attempt staging tree,
hashing while copying and **re-hashing the staged copies**;
verify every layer digest present in the local layer store
(`layers::present`, `.done`-marked). VM: preparation of the real
36-image artifact staged 151 377 bytes and verified all files.

## 6. Rootfs preparation (§6) **[source][tests][VM]**

Fresh base `<agent-root>/containers/<new-id>` (must not pre-exist);
staged `upper.tar` re-verified then extracted by the new fd-relative
extractor (`restore_extract.rs`): component-validated paths,
`openat(O_NOFOLLOW)` directory chains, `O_EXCL|O_NOFOLLOW` files,
hardlinks only to already-extracted in-tree regulars, symlink
entries created never followed (symlink-dir traversal attempts fail
ELOOP), char 0:0 preserved as overlay whiteout, all other devices
rejected, FIFOs preserved, modes/owners/xattrs (`SCHILY.xattr.*`
pax)/times applied (directories deferred deepest-first), sparse
zero-runs seeked into holes, entry/byte bounds enforced, POSIX-ACL
pax (`SCHILY.acl.*`) **rejected unsupported** rather than silently
dropped. Plain-upper marker applied (`mark_plain_upper`), overlay
acquired through the existing `roots::acquire_opts_labeled` (VM
mountinfo shows `redirect_dir=nofollow` overlay on the fresh upper).
The three `/etc` payloads are staged into `/run/kiri/<new-id>/`
(`hostname|hosts|resolv.conf`, `0600`, hash-checked) — no bind
mounts are made: per the M2.17 design those are CRIU-restored
state, mapped in M2.20 from these trusted paths. No normal-mount
setup is layered onto the CRIU images.

## 7. Cgroup and stdio (§7–§8) **[source][tests][VM]**

Fresh `restore-<attempt-id>` cgroup per attempt (never reused;
recorded `0700`-created staging persists its name for startup
cleanup), dirfd held, manifest limits applied via the existing
`cgroup::apply_limits` before any process exists there (VM:
`memory.max`/`cpu.max` readable in the prepared cgroup). No device
policy is prepared: the eligible subset has no devices.
Removal requires the complete empty proof (`cgroup.procs` empty +
`populated 0` + complete global scan finds no member; incomplete
discovery refuses). Stdio: two fresh `pipe2(O_CLOEXEC)` pairs held
by the agent (read+write ends owned in the prepared record; new
pipe inodes reported), stdin `dev_null` → trusted
`/dev/null` (`O_NOFOLLOW|O_NOCTTY|O_CLOEXEC`), `closed` → no fd;
TTY/open stdin never reach here (eligibility). VM hold inspection:
agent held 6 pipe fds, cgroup held exactly the gated inert child.

## 8. Guardian foundation (§9) **[source][tests][VM]**

`restore_guardian.rs`: guardian child of the agent (re-exec,
token socketpair on fd 3 established before any spawn; no setsid —
unit stop sweeps it, agent-only SIGKILL leaves it to recover via
EOF). `ARM` opens and holds the destination cgroup fd; `PREPARE`
clones the inert launcher via raw `clone3` with exactly
`CLONE_PARENT|CLONE_PIDFD|CLONE_INTO_CGROUP|CLONE_NEWNS`,
`exit_signal=0`, storing the kernel pidfd **before** the gate pipe
is released — no clone(2) fallback anywhere (a pidfd-less clone
result kills the just-cloned gated child and errors). `ABORT`:
pidfd SIGSTOP first, then SIGKILL, confirmed via pidfd, then the
agent reaps the gated zombie (VM finding: until reaped it keeps the
cgroup populated). `DISARM`: abort-if-gated, exit, reaped or
pidfd-verified. Agent-loss EOF runs the same SIGSTOP-first action
as its first step (the C3 seam), before any logging.

VM evidence: ps tree during hold shows agent → guardian →
gated child with `ppid == agent`, gated child the sole
`cgroup.procs` member; selftest on a real cgroupfs dir prints
`SELFTEST_PIDFD_BEFORE_GATE 1`, `PPID_OK`, `CGROUP_OK`,
`ALIVE_WHILE_GATED`, `FASTSTOP_KILL_OK`, `SELFTEST_OK`.
**Not proven:** C3's race bound with a real CRIU child at
pre-resume (there is no CRIU child in M2.19), C1's barrier, C2's
pending-exit handling, C6 helper tracking — all M2.20, §12.

## 9. Transaction (§10) **[source][tests][VM]**

Resources tracked explicitly in `Tx`/`PreparedRestore`: staging
tree, base/upper/rootfs mount (existing `roots` release path),
etc staging, destination cgroup + fd, pipe fds, guardian handle +
gated child, on-disk attempt record (written before any mount, for
startup cleanup). Failure anywhere rolls back in reverse order
(guardian abort+disarm → pipes close → cgroup only on proof →
mount release → etc → base → staging); degraded is reported when a
step cannot complete. Discard is idempotent (unknown attempt =
clean report; double rollback is a no-op — every field is taken).
Daemon side holds the `ArtifactLease` across the whole agent
call and sweep-discards failed attempts, surfacing degraded
cleanup. Startup cleanup (`cleanup_stale_restore`) removes
recorded attempts (unmount, proof-gated cgroup removal, trees) and
proof-sweeps orphan `restore-attempt-*` cgroups whose records are
gone; unprovable cgroups are left and logged, never forced.

VM fault evidence: SIGKILL during hold → next agent's startup
cleanup removes base/staging/cgroup (verified absent); SIGKILL
during the 256 MiB copy (hit at 1.8 MiB staged) → client errors,
retry preparation succeeds, no staging/base leaks. Unit tests
cover every stage fail-point, extraction ENOSPC/xattr faults,
traversal/symlink/hardlink attacks, tampered manifest/payloads,
extra/missing/symlinked CRIU files, descriptor rejections with
stable codes, mount/guardian failures, fresh-cgroup-on-retry,
lease-blocks-delete during prepare, and link-loss degradation.

## 10. Unit tests

- `kiri-proto`: 39 passed (+1 layertar) — prep round-trips and
  decode bounds (excess files, bad hashes/codes refused).
- `kiri` checkpoint modules: 89 passed, 2 ignored (the VM clients)
  — manifest/registry/capture regressions intact; daemon prepare
  (eligible under lease with probe-verified lease count during the
  call, ineligible/v1/provenance/missing rejections, agent-failure
  sweep, degraded discard, concurrent-delete blocked, link-loss).
- `kiri-init` checkpoint+restore: 66 passed — TCP/LSM/lock facts,
  extractor attacks/faults/whiteout, preparation happy path +
  every fail-point rollback, CLOEXEC pipes, cgroup proof,
  guardian pidfd/protocol/selftest-fail-closed, stale cleanup.
- Full `kiri-init` suite on this unprivileged dev host has
  pre-existing environment failures unrelated to M2.19 (DNS bind
  `EPERM`, device-node tests needing root); untouched modules,
  not introduced here. **[unverified]** there; they are not claimed
  green.

## 11. Disposable-VM evidence (`lab/m219-restore-preparation/`)

Fresh run `RESULT_OK` (Ubuntu 24.04 guest, kernel
6.8.0-147-generic, guest-built CRIU 4.3.1; host ran no CRIU).
Curated evidence in `evidence/` (manifest summaries, lock matrix,
prep inspection, guardian selftest, full guest log in `logs/`).

| # | Required evidence | Result |
|---|---|---|
| 1 | v2 capture of supported `--network none` workload | PASS `ckpt-0795aaaa939018f5c12f`, 36 images |
| 2 | Genuinely restore-eligible artifact | **PASS `eligible=true, reasons=[]`** — `file_locks=absent_proven`, `established_tcp=absent_proven`, security complete |
| 3 | Locked overlays never absent | PASS flock/posix/ofd/flockdir → `present` + `filelocks.img` |
| 4 | Standalone lock matrix | PASS all modes (see §3.1) |
| 5 | Agent preparation path + rootfs | PASS overlay mounted, upper extracted, `/etc` staged hash-equal |
| 6 | Cgroup + limits, fresh on retry | PASS (`memory.max=max` per manifest 0 limits; names differ per attempt) |
| 7 | Pipes prepared, no restored process | PASS hold inspection: pipes held by agent, cgroup.procs = gated inert child only, no `criu` process |
| 8 | Guardian selftest | PASS `SELFTEST_OK` |
| 9 | Agent SIGKILL during hold / during copy | PASS startup cleanup, retry succeeds, no leaks |
| 10 | Watchdog regression | PASS `WATCHDOG_REGRESSION_OK pre=10 post=48` |
| 11 | No restore executed | PASS no live `criu` process at any inspection; `swrk` absent |

A VM preparation run is not evidence that restore works; no CRIU
restore ran anywhere in this milestone.

## 12. Explicitly unimplemented (M2.20 owns these)

CRIU restore execution and the `swrk` RPC client; RESTORE request;
pre-restore/post-restore/pre-resume notifications; the C1 two-stage
barrier; C2 pending-exit reaping for CLONE_PARENT CRIU children;
restored-process census/adoption and `Process` construction; C3
SIGSTOP-first recovery *proven* against a real CRIU child (seam +
inert-child abort are implemented; the race bound is not);
C6 helper-process recovery beyond the guardian's gated child;
daemon `restore_checkpoint` orchestration, Engine restore
identity/persistence, `/kiri/checkpoints/{id}/restore`,
Docker/CRI restore representation; pod/shared-namespace and
VM-guest restore. Also deferred: POSIX ACL reproduction in the
extractor (rejected today), per-LSM attr files on kernels that
offer them are supported opportunistically, and cross-instance
artifacts (provenance remains same-instance).

## 13. Decision

**CONDITIONAL GO for M2.20.** Both §15 gates are met with evidence:
(1) the production agent preparation path is stable, lease-held,
re-verifying, transactionally rolled back, and VM-proven including
kill-during-hold/copy cleanup; (2) a real v2 artifact from the
supported workload shape is restore-eligible under the unchanged
policy (`eligible=true`) — not a synthetic fixture. Conditions:
M2.20 must implement C1–C6 exactly as specified in M2.17 (this
milestone proves only the C4/C5-shaped seams: clone3-only gated
spawn with pidfd-before-release, and fresh cgroup per attempt) and
must fault-inject C3 against a real CRIU child before claiming it.
If C1 or C3 cannot be proven in the production agent, restore
remains NO-GO regardless of this preparation layer.

## Appendix — verification at HEAD

Protected files byte-identical (`ca7f0795…`, `d80f51a0…`, combined
diff `0f36a1f7…`); only M2.19 files changed since `cb8b2b5`
(19 files + this report/evidence); no production daemon/N100/socket/
cluster touched (host daemon PID untouched through the VM runs);
no CRIU restore on the development host; no push.
