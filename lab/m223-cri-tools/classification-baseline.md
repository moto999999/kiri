# M2.23 baseline failure classification (unmodified M2.22 code)

Baseline run: official `critest v1.37.0` (linux-amd64, verified
sha256), full unfiltered suite, serial, in a fresh disposable Ubuntu
24.04 VM against Kiri HEAD `545da2674b865cd15dae2b8c17c54e58872e384a`
(`evidence/baseline/`). Suite headline: **142 specs — 16 passed,
100 failed, 26 skipped, 0 pending** (116 ran; the 143rd JSON report
is ginkgo's empty-name suite pseudo-report). Duration 41 s of spec
execution — fast because the dominant defect fails sandbox creation
before any workload runs.

Attempt 1 (no specs executed) is not a baseline: the harness passed
`-parallel=1`, which Ginkgo's go-test configuration check rejects
before any spec runs. Serial is critest's default; the flag was
removed and the run above is the baseline. Attempt-1 logs are kept
locally under `logs/baseline-attempt1-*`.

Smoke before the suite (all green, `evidence/baseline/smoke.txt`):
`crictl version` (0.1.0 / Kiri / 0.0.0 / v1), `info`
(RuntimeReady + NetworkReady true via guest bridge CNI), empty
`ps -a`/`pods`, CRI pull of `registry.k8s.io/pause:3.10.2`.
Exclusivity proof in `exclusivity.txt` (no kubelet/k3s/containerd;
socket owned by the test daemon PID; runtime empty).

Categories (spec §6): A defect, B missing behaviour, C environment,
D image/network infra, E version mismatch, F genuine unsupported
optional. Exactly one primary category per group.

## G1 — empty hostname rejected (89 failures) — A

- RPC: `RunPodSandbox`. Expected: accept (critest's default pod
  configs carry no `hostname`; every reference runtime accepts and
  defaults it). Actual:
  `InvalidArgument: hostname must be non-empty when the pod network
  namespace is not NODE` for all 89.
- Source: `crates/kiri/src/daemon/cri/lifecycle.rs`
  (`validate_pod_sandbox_config`, the hostname check). The pause Spec
  already maps empty hostname to the agent default.
- Nuance, recorded honestly: the cri-api proto comment says hostname
  "could only be empty when the pod network namespace is NODE".
  The official suite — the independent contract for this milestone —
  creates non-NODE sandboxes with empty hostname throughout and
  expects success (containerd/CRI-O behaviour). Kubelet always sets
  a hostname, so production K3s was unaffected; direct CRI clients
  following the suite's shape are refused. Real interop defect: A.
- Masking: this signature covers every spec whose BeforeEach creates
  a default sandbox (container lifecycle, security context, AppArmor,
  streaming, logs, stats, networking, image volumes, mount
  propagation, OOM, multi-container). Their underlying behaviour is
  **not yet exercised**; G4/G5 below name the additional defects
  already visible in source and the one direct occurrence.
- Action: accept empty hostname (trim only); update the unit test
  that asserted rejection.

## G2 — empty log_directory rejected (2 failures) — A

- RPC: `RunPodSandbox` (Networking "set hostname"; Streaming
  "portforward in host network" — both build configs without
  `log_directory`). Actual:
  `InvalidArgument: config.log_directory is required`.
- Source: same validation in `lifecycle.rs`. No proto text requires
  it; kubelet always sends it. Accept empty = no CRI log sink for
  that sandbox's containers (log_path stays empty), which is the
  honest semantics already used for non-CRI containers.
- Action: accept empty; keep validating non-empty values as today.

## G3 — sandbox sysctls unimplemented (2 failures) — B

- RPC: `RunPodSandbox` with `linux.sysctls`
  (`kernel.shm_rmid_forced=1`, `fs.mqueue.msg_max=100`). Actual:
  `Unimplemented: sandbox sysctls are not applied at M2.3b`.
- Source: `lifecycle.rs` validation. The machinery below already
  exists and is proven on the Docker path: daemon
  `hostopts::guest_lines` classifies sysctls by kernel namespace
  (both test sysctls are IPC-namespaced) and the guest agent applies
  them inside the pause's namespaces (`apply_sysctls`).
- Action: record sysctls on the sandbox record (serde-defaulted new
  field), validate names/values, render into the pause Spec's
  `host_opts["Sysctls"]`; make `CreateContainer`'s repeated
  `sandbox_config` validation compare against the record instead of
  rejecting (containers.rs sysctl check).

## G4 — seccomp Localhost profile rejected (1 direct + 2 masked) — B

- RPC: `CreateContainer`/`RunPodSandbox` security context with
  `seccomp.profile_type=LOCALHOST`. Actual:
  `Unimplemented: seccomp Localhost profiles are not supported`.
  Direct in "should support seccomp localhost profile on the
  container"; the two SYS_ADMIN hostname specs were masked by G1.
- Source: `containers.rs` and `lifecycle.rs` security-context
  translation. The daemon already compiles arbitrary profile JSON
  for `--security-opt seccomp=<json>`
  (`daemon/seccomp.rs`, `Spec::seccomp_program`).
- Action: read the localhost-referenced profile file (bounded),
  translate to `seccomp=<json>`; privileged containers ignore the
  profile (suite expectation, containerd semantics — note the
  Docker-path engine keeps explicit profiles under privileged; the
  CRI translation must therefore skip, not the engine).

## G5 — AppArmor profiles rejected (9 specs, masked by G1) — B

- Guest has AppArmor enabled (`Y`, `env.txt`), so the suite's
  AppArmor specs registered and ran — all 9 failed at sandbox
  creation under G1 before reaching the profile. Source evidence
  for the underlying defect: `containers.rs` rejects both the
  deprecated `apparmor_profile` string and
  `apparmor.profile_type=LOCALHOST` with `Unimplemented`.
- The daemon/agent path already supports named profiles end to end
  (`daemon/apparmor.rs::profile_for` incl. not-loaded error;
  agent `hostopts` `apparmor` line applied via
  `attr/apparmor/exec`; daemon log confirms `kiri-default` loaded).
- Action: translate `localhost/<name>` and the deprecated string
  (incl. `unconfined`) to `apparmor=<name>` security_opt in both
  container and sandbox translation; new-field precedence per the
  suite's "prefer new apparmor field" specs.

## G6 — idempotence: unknown-id stop/remove error (4 direct + 2 masked) — A

- RPCs: `StopPodSandbox`, `RemovePodSandbox`, `StopContainer`,
  `RemoveContainer` on a never-existing id. Expected (proto text:
  "This call is idempotent, and must not return an error if the
  sandbox has already been removed" / resources already reclaimed):
  success. Actual: `NotFound: no such pod sandbox/container …`.
  The two "already stopped" specs were masked by G1.
- Source: `lifecycle.rs` stop/remove and `containers.rs`
  stop/remove unknown-id paths. Empty id stays `InvalidArgument`
  (suite AfterEach cascades only occur when creation itself failed).
  `PodSandboxStatus`/`ContainerStatus` on unknown ids keep their
  proto-mandated errors.
- Action: map never-existing ids to success in the four
  stop/remove RPCs; tombstoned ids already succeed.

## G7 — digest-pulled image reports a repoTag (1 failure) — A

- RPCs: `PullImage` by digest, then `ImageStatus`. Expected:
  `repo_tags` empty, `repo_digests=[<name>@<digest>]`. Actual:
  `repo_tags=[<name>@<digest>]`.
- Source: image grouping in `crates/kiri/src/daemon/cri/image.rs`
  (Store group `repo_tags`/`repo_digests` derivation): a digest-form
  reference is being recorded as a tag.
- Action: digest-form references contribute to `repo_digests` only.

## G8 — metric descriptors subset (1 direct + 1 masked) — B (partial)

- RPC: `ListMetricDescriptors` (and `ListPodSandboxMetrics`, masked
  by G1). Test expectation (`pkg/validate/pod.go`): 47 descriptor
  names present (58 listed − 11 the suite itself tolerates missing
  as "not yet implemented by all container runtimes"). Kiri ships a
  15-descriptor honest subset (M2.9) of which the CPU/memory/fs-io/
  network/pids names overlap the required set; the other ~32
  (memory cache/rss/max/swap/failcnt, fs inodes/limit/usage, blkio
  device, network errors/dropped, spec limits, threads, start
  time, oom events, sockets, fds, …) are not in the measured set.
- Honesty constraint (§7): never fabricate or zero-fill. Values the
  existing protocol-15 sample + durable records genuinely measure
  (e.g. spec memory limits, container start time) can be added;
  the rest remain a documented gap. This is expected to remain the
  one conditional-pass residual unless the sample audit finds every
  required value honestly available (it will not: e.g. blkio
  per-device and pressure/PSI counters are not sampled).
- Action: audit the sample/record fields, add every honestly
  measurable descriptor, document the remainder with per-metric
  reasons in the final report.

## Skipped (26) — all justified, none hidden

- 5 benchmark specs: critest skips benchmarks in validation mode
  by design (`SkipStrings: [benchmark]` in the report).
- 13 NRI specs: no `-nri-socket` configured (milestone §5.2);
  suite-skipped by design.
- 6 UserNamespaces specs: Kiri advertises
  `user_namespaces: false`; suite skips. Category F.
- 2 SupplementalGroupsPolicy specs: Kiri advertises
  `supplemental_groups_policy: false` and keeps Merge semantics
  for absent policy. Category F.

SELinux: zero specs registered (guest has no SELinux —
`selinux.GetEnabled()` false at tree construction), so SELinux is
**not covered** by this run, on this guest, by the suite's own
gating — recorded as not-covered, not passed.

## Passed (16 named specs)

ImageManager/ImageConsistency pull/list/status/remove (10),
RuntimeInfo version+conditions (2), NamespaceOption HostNetwork
(1 — the one sandbox shape whose hostname check passes),
RemoveImage idempotence (1), plus the suite pseudo-report.
Full per-spec inventory: `evidence/baseline/inventory.tsv`.
