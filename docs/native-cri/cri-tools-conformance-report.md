# M2.23 — Kiri CRI conformance validation with Kubernetes cri-tools: report

**Status: DONE. Official `critest v1.37.0` was run unfiltered and
serially against Kiri's native CRI v1 endpoint in a fresh disposable
Ubuntu VM, first on the unmodified M2.22 code (baseline), again after
focused fixes (intermediate), and finally on a fresh VM overlay built
from the final M2.23 HEAD.**

**Decision: CONDITIONAL PASS.** Final run: **142 named specs — 102
passed, 5 failed, 35 skipped, 0 pending.** The five failures are
precisely bounded and documented in §10: two metrics-provider specs
(descriptors for metrics Kiri does not sample), one bidirectional
mount-propagation spec (container→host direction), and two seccomp
specs that assert `Seccomp: 0` in `/proc/self/status` for unconfined
containers (Kiri always installs its vsock/io_uring host-boundary
filter, so the mode reads `2` even with no profile). Every remaining
failure mode found in the baseline was a confirmed Kiri defect and
was fixed with a regression test; evidence is in
`lab/m223-cri-tools/evidence/{baseline,intermediate,final}/`.

Claim labels: **[critest]** official suite result, **[unit]** Kiri
unit tests, **[VM]** disposable-VM evidence (smoke/cleanup/probes),
**[source]** code at the stated HEAD, **[unverified]**.

This report does **not** claim formal Kubernetes certification. It
claims exactly what the evidence shows: the independent suite's
verdict against Kiri's native CRI endpoint in the environment of §5.

## 1. Executive conclusion

- **[critest]** Baseline (M2.22 HEAD `545da26`): 16 passed /
  100 failed / 26 skipped — dominated by one cascade (empty-hostname
  rejection, 89 specs) plus eight further defect groups.
- **[critest]** Intermediate (all fixes, kept VM): 87 / 20 / 35.
- **[critest]** Final (fresh overlay, final HEAD): **102 / 5 / 35**.
- The 35 skips are all suite-mechanism skips, fully accounted in §8:
  benchmarks (5, critest's own validation-mode skip), NRI (13, no
  `-nri-socket` by milestone design), UserNamespaces (6, advertised
  unsupported), SupplementalGroupsPolicy (2, advertised unsupported),
  recursive-readonly mounts (4, advertised unsupported), Image
  Volumes (5, suite probes `Unimplemented` then skips — Kiri rejects
  image-volume mounts honestly).
- Verdict **CONDITIONAL PASS**: all required CRI lifecycle, image,
  streaming, log, stats, and security-context operations the suite
  exercises pass; the five residuals are specific, bounded, and do
  not affect the kubelet/K3s path already proven in M2.6–M2.10.

## 2. Exact versions and hashes

| Item | Value |
|---|---|
| Kiri baseline HEAD | `545da2674b865cd15dae2b8c17c54e58872e384a` (M2.22 final) |
| Kiri final HEAD | `c12e24910752eece00546294f56fa83093905c90` |
| Baseline binaries (fast profile) | kiri `7d0de453…`, kiri-init `65c0e615…` |
| Final binaries (fast profile) | kiri `9e0a83a4…`, kiri-init `3747f01b…` (full hashes in `evidence/*/provenance.txt`) |
| cri-tools | **v1.37.0** (stable, non-prerelease; also `releases/latest` at execution time — verified 2026-12-13 via GitHub API) |
| Release URL | https://github.com/kubernetes-sigs/cri-tools/releases/tag/v1.37.0 |
| critest archive sha256 | `e39780b83deac72e3d70599a6641f4db7661b63ebe15aa6d9f6d46dde06a4c05` (matches API digest and published `.sha256` sidecar) |
| critest binary sha256 | `27c1a839543551fb638fff23dd3248b3728b4a60328b28f9fb4d729a5205793f` |
| crictl archive sha256 | `67c983ee8a6bbce73d39a186e633c5fe4f8a70e62171ac3bd92a9c1b2c601670` |

Version rationale: the official compatibility guidance is to match
the Kubernetes and cri-tools minor versions. Kiri's K3s integration
target is Kubernetes 1.37.x (K3s v1.37.3+k3s1) and its checked-in
cri-api proto is `kubernetes-1.37.0`, so v1.37.0 is the correct
baseline; it was still the latest stable at execution time, so
nothing newer was silently substituted. CNI plugins v1.10.0
(guest networking tooling, sha256 in provenance) were provisioned
in the VM only — they are environment, not the artifact under test.

## 3. Environment

- Disposable QEMU VM (repo lab harness `lab/1a-netns`), fresh
  32 GiB qcow2 overlay from the verified Ubuntu 24.04.5 LTS amd64
  cloud image (sha256 `04e8f246…` checked against the image's
  published `SHA256SUMS`) per run family; final run used a newly
  bootstrapped overlay after teardown of the iteration VM.
- Guest kernel `6.8.0-147-generic`, x86_64, 4 vCPU, 4096 MiB, KVM,
  user-mode NAT (outbound registry/DNS verified by real pulls).
- cgroup v2 (`cgroup2fs`); LSMs active:
  `lockdown,capability,landlock,yama,apparmor`; **no SELinux**
  (no `/sys/fs/selinux` — see §9 not-covered).
- Kiri ran as the guest host-process daemon with its own microVM
  (nested KVM, as in all prior labs), binaries `kiri`+`kiri-init`
  side by side in `/opt/m223/bin`, fast profile, no fault-hooks.
- Dedicated test instance only: data dir `/var/lib/kiri-m223`,
  home `/var/lib/kiri-m223-home`, wiped at guest-script start.
- Networking prerequisite provisioned in-guest (a real node would
  have it): CNI plugins in `/opt/cni/bin` + bridge conflist
  (`loopback,bridge,portmap`, `10.244.0.0/16`) in `/etc/cni/net.d` —
  without usable CNI every non-hostNetwork `RunPodSandbox` fails
  before READY (`NetworkReady=false` by design). This is category-C
  environment setup, documented, identical across baseline/final.
- Pause (sandbox) image `registry.k8s.io/pause:3.10.2` pre-pulled
  through the CRI ImageService before the suite (kubelet's job in
  production; the suite never pulls it).

## 4. Endpoints and topology

- **One shared Unix socket** for both services (tonic
  `RuntimeService` + `ImageService` on one listener):
  `/run/kiri-cri-test/cri.sock` via `KIRI_CRI_SOCKET`
  (`server.rs::cri_socket_path`), mode from the standard daemon
  socket discipline. Dedicated Docker socket
  `/run/kiri-cri-test/docker.sock` also bound (unused by critest).
- HTTP streaming endpoint (Exec/Attach/PortForward) on loopback
  ephemeral port (default `127.0.0.1:0`), advertised `127.0.0.1`,
  as in production kubelet use.
- Startup path: `kiri daemon` as root in the guest (the intended
  service path, same env discipline as the M2.6 K3s lab). The suite
  exercised the **native CRI gRPC endpoint only** — no Docker API,
  no `--docker` shortcut anywhere.

## 5. Exclusive-access proof

Recorded in `evidence/{baseline,final}/exclusivity.txt` and
enforced by the guest script (refuses to start otherwise):

- no kubelet, k3s, containerd, or cri-dockerd process in the guest;
- `ss -xlp` shows `cri.sock` owned by the test daemon PID;
- `crictl ps -a` and `crictl pods` empty before the suite (the
  pause-image pull happens after this check and creates no
  sandboxes/containers);
- critest was the only CRI client for the whole run; no kubelet/K3s
  was started at any point in this milestone.

## 6. Exact test command

Confirmed against `critest -h` in-guest (captured in evidence).
Serial execution is critest's default (`-parallel` defaults to 1;
parallel>1 shells out to the ginkgo CLI). Passing `-parallel=1`
explicitly trips Ginkgo's go-test configuration check and aborts
before any spec runs — observed in baseline attempt 1 (no specs
executed; preserved locally in `logs/baseline-attempt1-*`), which
is why the flag is omitted. No focus/skip/label filters, no NRI
socket, default 1 h suite timeout retained (actual: 41 s baseline
spec time, 120 s final wall, well inside).

```bash
critest \
  --runtime-endpoint=unix:///run/kiri-cri-test/cri.sock \
  --image-endpoint=unix:///run/kiri-cri-test/cri.sock \
  --report-dir=/var/tmp/m223/final/report \
  -ginkgo.json-report=/var/tmp/m223/final/critest.json \
  -ginkgo.junit-report=/var/tmp/m223/final/critest.junit.xml \
  -ginkgo.vv -ginkgo.no-color
```

Smoke before each run (`evidence/*/smoke.txt`): `crictl version`
(0.1.0 / Kiri / 0.0.0 / v1), `info` (RuntimeReady + NetworkReady
true), CRI pull + inspect of the pause image — all green in every
run family.

## 7. Results history

| Run | Code | Passed | Failed | Skipped | Pending | Notes |
|---|---|---:|---:|---:|---:|---|
| Baseline | `545da26` unmodified | 16 | 100 | 26 | 0 | 89 failures = one hostname cascade (G1) |
| Intermediate | all fixes, kept VM | 87 | 20 | 35 | 0 | unmasked the real defect inventory |
| **Final** | **`c12e249`, fresh overlay** | **102** | **5** | **35** | **0** | §10 residuals only |

(Ginkgo counts 142 named specs; its JSON adds one empty-name suite
pseudo-report — 143 reports. All counts here are named specs.)

## 8. Area summary (final run, derived from the JSON report)

Areas are assigned by one primary rule per spec
(`lab/m223-cri-tools/scripts/area-summary.py`); NRI-unconfigured
specs count under the lifecycle area they exercise.

| Area | Passed | Failed | Skipped | Not covered | Notes |
|---|---:|---:|---:|---:|---|
| RuntimeService | 2 | 0 | 0 | — | Version + Status conditions |
| RunPodSandbox | 6 | 0 | 3 | — | 2 benchmark + 1 NRI skips |
| Container lifecycle | 16 | 0 | 13 | — | 12 NRI + 1 benchmark skips |
| ImageService | 15 | 0 | 7 | — | 2 benchmark + 5 ImageVolume self-skips |
| Streaming | 6 | 0 | 0 | — | Exec/ExecSync/Attach/PortForward |
| Logs | 3 | 0 | 0 | — | incl. multi-container log |
| Stats/metrics | 5 | 2 | 0 | — | §10 R1/R2 |
| Security/isolation | 42 | 3 | 12 | — | 6 userns + 2 supp-groups + 4 recursive-ro skips; §10 R3–R5 |
| Cleanup/concurrency | 7 | 0 | 0 | — | Idempotence incl. not-found |

§8 coverage mapping (suite inventory, not invented): Runtime
Version/Status ✓; sandbox lifecycle (run/status/list/stop/remove,
metadata, sysctls, DNS, hostname, port mappings) ✓; container
lifecycle incl. stats-listing specs ✓; image pull/status/list/
remove/fs-consistency ✓; ExecSync/Exec/Attach/PortForward ✓;
logs incl. reopen ✓; ListContainerStats ✓ (via Container specs);
**not covered by this suite**: `ListPodSandboxStats`/unary
`PodSandboxStats` RPCs (the suite tests the metrics provider
instead), streaming-list variants, WebSocket streaming transports
(flags off), `CheckpointContainer`/`CheckpointPod`/`RestorePod`
(zero specs in v1.37.0 — verified by grep of the suite source and
the inventory), SELinux specs (0 registered: §9).

## 9. Skips and not-covered, accounted

- Benchmarks (5): critest skips them in validation mode by design.
- NRI (13): `-nri-socket` unset per milestone §5.2; suite-skipped.
- UserNamespaces (6): `RuntimeHandlerFeatures.user_namespaces=false`
  advertised; suite skips. Category F.
- SupplementalGroupsPolicy (2): `supplemental_groups_policy=false`
  advertised (Merge behaviour kept for absent policy). Category F.
- Recursive-readonly mounts (4): `recursive_read_only_mounts=false`
  advertised; suite skips. Category F.
- Image Volumes (5): suite probes with an image-volume mount,
  Kiri answers `Unimplemented` honestly, suite skips itself. The
  underlying behaviour (mounting image volumes) remains unsupported
  — recorded, not hidden: if a future suite makes it mandatory this
  becomes a category-B gap.
- SELinux: **not covered** — the suite registers zero SELinux specs
  when SELinux is disabled on the host (`selinux.GetEnabled()`),
  and this guest has none. Kiri's CRI `selinux_options` remain
  rejected (`Unimplemented`); untested here, unchanged.

## 10. Final failures (5) — classification

### R1/R2. Metrics descriptors + pod sandbox metrics (2 specs) — B (partial)

- RPCs: `ListMetricDescriptors`, `ListPodSandboxMetrics`.
- Expected (suite `pod.go`): 47 descriptor names present and
  valued (58 listed − 11 the suite itself tolerates as not yet
  implemented by all runtimes). Kiri advertises 21: the original
  15 measured families (M2.9) plus M2.23's spec-limit/start-time
  six from Engine records. The remaining 26 (memory cache/rss/
  max/swap/failcnt, fs inodes/limit/usage, blkio per-device,
  network errors/dropped, fd/socket/thread counts, oom events,
  last-seen, …) are **not sampled** by the guest agent (protocol 15
  availability mask covers exactly the 15 implemented families).
- Getting them honestly needs a guest-agent protocol extension
  (more cgroup/netns/procfs fields) — substantial scope beyond this
  milestone's narrow-remediation rule (§7). No values were
  fabricated or zero-filled to chase the list.
- Production impact: kubelet's CRI metrics provider works with the
  advertised subset (proven in M2.9, phase 86); series that
  cadvisor-from-CRI would show are absent. Acceptable residual,
  tracked as future agent-sampling work.

### R3. Bidirectional mount propagation, container→host (1 spec) — B

- RPCs: `RunPodSandbox`/`CreateContainer` with
  `Propagation=BIDIRECTIONAL`, then in-container `mount --bind`.
- Host→container propagation works (rslave spec passes); the
  container→host direction does not: Kiri's child namespace holds a
  slave copy of the host mount, and a bind made from that copy
  cannot rejoin the host peer group. Correct bidirectional support
  needs runc-style pivot-first setup / fd-based source binds
  resolved before the namespace is slaved — an architectural change
  to agent mount setup, out of narrow scope. rprivate and rslave
  both pass. `Propagation=BIDIRECTIONAL` is rare in Kubernetes
  (hostPath propagation is almost always HostToContainer).

### R4/R5. Seccomp unconfined / nil profile reads `Seccomp: 2` (2 specs) — F

- RPCs: container creation with `seccomp=Unconfined` (and with no
  seccomp profile at either level, which the suite treats as
  unconfined), verified by exec-ing `grep Seccomp /proc/self/status`
  expecting substring `0`.
- Kiri **always** installs its host-boundary seccomp filter
  (vsock + io_uring denial — a deliberate VM-escape boundary, see
  `kiri-init` seccomp module) underneath any profile, including
  unconfined and privileged. The workload is functionally
  unconfined for every normal syscall (the localhost-block and
  privileged-ignore specs pass), but `/proc` reports filter mode 2.
  Removing the boundary to satisfy a `/proc` substring would weaken
  isolation (§7 forbids); classified F (deliberate, documented
  deviation) rather than a CRI-contract defect — the CRI API
  promises profile application, which happens; it does not promise
  the absence of runtime-owned filters.

## 11. Baseline defects fixed (source changes)

Baseline groups (full detail: `lab/m223-cri-tools/classification-baseline.md`):

| Group | Defect | Fix commit |
|---|---|---|
| G1 | Empty `hostname` rejected (89 specs) | `ea38988` |
| G2 | Empty `log_directory` rejected | `ea38988` |
| G6 | Stop/Remove unknown-id → `NotFound` (proto: idempotent) | `ea38988` |
| G9 | Empty container `log_path` rejected (found masked) | `bab63c1` |
| G3 | Pod sysctls `Unimplemented` | `752a43e` |
| G7 | Digest-pulled image reported as repoTag | `45c4a67` |
| G4 | Seccomp Localhost profile rejected | `5d09ac2` |
| G5 | AppArmor Localhost/deprecated profile rejected | `5d09ac2` |
| G10 | Natural-exit containers reported exit_code 0 / no reason | `d251d99` |
| G11 | Exec didn't inherit privileged caps / container user | `d251d99` |
| G12 | `mount_options` selinux_relabel rejected on SELinux-less hosts | `e72470d` |
| G13 | Mount propagation rslave/rshared rejected; plain `ro` remounted recursively | `e72470d`, `d479da7`, `0fd3ead` |
| G14 | CRI log file not flushed while container running | `328e2bd` |
| G15 | `stdin_once` rejected | `1507885` |
| G8 | Metrics: spec-limit/start-time descriptors missing (partial) | `0e11662` |

Notable mechanisms (all narrow, no Docker-API semantic changes
except where noted as alignment): sysctls reuse the existing
daemon `hostopts` namespace rules + agent application; seccomp
localhost reads the absolute-path profile file (bounded 1 MiB) and
compiles through the existing `seccomp=<json>` machinery
(privileged ignores it, per suite semantics); AppArmor localhost
names translate to the existing `apparmor=<name>` security-opt
path with a create-time loaded-profile check; natural-exit status
converges the durable record from the Engine probe (the stop-path
pattern); exec privileged/user inheritance implements the
already-documented `ExecConfig` contract (any exec in a privileged
container is privileged; no explicit exec user = container user);
plain-`ro` binds now remount single-mount (runc semantics),
cgroup hardening stays recursive; propagation applies
`MS_SLAVE|MS_SHARED|MS_REC` after the bind on the re-opened target
with the child namespace slaved (not privated) before mounts.

Regression evidence: **[unit]** `kiri` bin 1514 passed / 0 failed /
11 ignored (M2.22 baseline 1501 — +13 net new tests, incl. the
bridge fd-leak flake passing isolated when it flaked once under
parallel VM load); CRI module 445 passed; `kiri-init` 492 passed /
40 failed — byte-identical counts to M2.22's documented
pre-existing host-environment failures (DNS bind EPERM set);
`kiri-proto` 40 passed. Protected files byte-identical throughout
(`ca7f0795…`, `d80f51a0…`, combined diff `0f36a1f7…` at every
checkpoint — verified in each run's provenance and at commit time).

## 12. Cleanup proof

After the final suite (`evidence/final/cleanup.txt`): `crictl ps -a`
and `crictl pods` were **already empty before any manual cleanup**
(the suite's own teardown removed everything it created); the
guest script's normal-CRI cleanup loop then found nothing to do.
No leaked container cgroups (only the engine's `/sys/fs/cgroup/kiri`
root remains), no Kiri mounts, daemon + agent alive and answering
`Version`/`Status` after the suite. The VM was destroyed after
evidence collection (overlay deleted; final run used its own fresh
overlay).

## 13. Before any N100 testing

Nothing in the final five residuals blocks an N100 CRI trial — the
metrics subset, rshared, and the seccomp boundary behave there
exactly as here (documented deviations, not crashes). Before
pointing an N100 kubelet at Kiri CRI (a separate, later milestone,
not begun here):

1. Survey the N100 guest/host prerequisites this run relied on:
   usable CNI plugins + conflist present before kubelet starts
   (Kiri reports `NetworkReady=false` honestly without them),
   pause image pre-pulled, cgroup v2, nested-vs-host topology per
   the M2.6 K3s lab configuration.
2. Decide the AppArmor/SELinux posture of the target: this run's
   guest was AppArmor-on/SELinux-off. On an SELinux host,
   `selinux_relabel` mounts and `selinux_options` stay rejected —
   confirm the target's policy before expecting otherwise.
3. Accept §10 R1–R5 explicitly, or scope agent sampling (metrics)
   / pivot-first mounts (rshared) as follow-up work.

## 14. Safety statement

- The production N100, its K3s cluster, OpenEBS volumes, systemd
  units, and sockets were **not touched** — no network contact with
  N100 occurred at all. Every run executed inside a disposable
  QEMU VM on the CachyOS development host; teardown after each run
  verified the host's own `/usr/bin/kiri daemon` PID alive and
  untouched.
- No CRIU ran anywhere in this milestone. No push was performed
  (branch remained local; fork remote still at `545da26` unless
  noted below).
- `critest`/`crictl` binaries were never installed on the
  development host; they were hash-verified in
  `lab/m223-cri-tools/downloads/` (gitignored) and installed only
  inside the disposable VM.

## 15. Evidence index

- `lab/m223-cri-tools/evidence/baseline/` — M2.22-code run:
  JSON + JUnit reports, inventory, smoke/exclusivity/env/command/
  provenance/cleanup, `summary.txt`. Baseline attempt 1 (harness
  flag defect, zero specs) logs kept locally under `logs/`.
- `lab/m223-cri-tools/evidence/intermediate/` — all-fixes run on
  the kept VM (87/20/35): JSON/JUnit/inventory/summary/command.
- `lab/m223-cri-tools/evidence/final/` — fresh-overlay final run
  (102/5/35): same set plus daemon log tail evidence in
  `cleanup.txt`. Verbose `critest.log` and full `daemon.log` are
  preserved locally under `logs/` + guest-evidence tarballs
  (gitignored, per lab precedent); the JSON/JUnit reports are the
  committed raw record.
- `lab/m223-cri-tools/classification-baseline.md` — baseline
  failure-by-failure classification (groups G1–G8).
- `lab/m223-cri-tools/scripts/` — host orchestrator, guest script,
  bridge conflist, report parsers (reproducible rerun:
  `KIRI_LAB_APPROVED=1 lab/m223-cri-tools/scripts/run-m223.sh final`).

Fork-push note: at milestone start the fork remote was verified by
`git ls-remote` to already contain `545da26` (the M2.22 report's
"not pushed" note predated an intervening push); HEAD and ancestry
matched the milestone's expectations exactly, and protected-file
hashes matched, so work proceeded on that verified state. No push
was made by this milestone.
