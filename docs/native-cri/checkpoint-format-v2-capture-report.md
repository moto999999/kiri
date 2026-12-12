# M2.18 — Checkpoint artifact format v2 and capture metadata: report

**Status: DONE as a capture/artifact-format milestone. No restore is
implemented** — no CRIU restore execution, no restore RPC/API, no agent
adoption, no guardian changes. M2.17 constraints C1–C6 are recorded in
`checkpoint-artifact-format.md` §9.1 as mandatory for any later restore
milestone; none are implemented here.

Starting state verified before work: branch
`kiri-cri/docker-compatibility-fixes`, HEAD `e1ec3a8` (M2.17), ancestry
includes `feaa18c`, protected files `daemon/mod.rs` (`ca7f0795…`) and
`xtask/src/main.rs` (`d80f51a0…`) untouched, combined pre-existing diff
`0f36a1f7…` unchanged throughout (see §14).

Claim labels: **[source]** verified in code at this HEAD, **[tests]**
verified by unit tests, **[VM]** verified in the disposable-VM run,
**[design]** decided here, **[unverified]** still open.

## 1. Exact v2 manifest schema **[source][tests]**

`CheckpointManifestV2` (`crates/kiri/src/daemon/cri/checkpoint.rs`),
strict `deny_unknown_fields` on every new struct, no `#[serde(default)]`
anywhere. Top level: `format_version=2`, v1 identity/provenance fields
unchanged (`checkpoint_id`, `origin_instance_id`, `container_id`,
`engine_container_id`, `cri_container_id`, `created_at_unix_ns`),
`runtime{kiri_version, build_id, capture_agent_protocol}`,
`criu{version, build_capabilities}`, `kernel_release`, `architecture`,
`cgroup_mode`, `process_tree`, `namespaces`, `capture`, `image`,
`rootfs`, `criu_images{path,total_size_bytes,file_count,files[]}`,
`resources`, then the v2 additions:

| Field | Shape |
|---|---|
| `stdio` | `{stdin{kind,pipe_inode?}, stdout{kind,pipe_inode?}, stderr{kind,pipe_inode?}, tty}` (§3) |
| `destination_spec` | `{argv[], env[], cwd, user, hostname, domainname, limits{…9 fields}, restart_policy{name,max_retries}, tty, open_stdin, privileged, caps, cap_add[], cap_drop[], security_opt[], log_config{type,config{}}, stop_signal?, stop_timeout_s?, readonly_rootfs, pid_mode, init?}` (§4) |
| `security` | `{uid?,gid?,supplementary_gids?,cap_effective?,cap_permitted?,cap_inheritable?,cap_bounding?,cap_ambient?,no_new_privs?,seccomp_mode?,seccomp_filter_count?,apparmor_label?,selinux_label?}` — `?` = `Option`, `null` = unknown (§5) |
| `network` | `{mode:{kind:none\|bridge\|host\|container\|custom,target?}, shape{netns_ownership,interface_count?,loopback_only?,established_tcp}}` (§6) |
| `file_locks` | `present\|absent_proven\|unknown` (§7) |
| `required_criu_restore_capabilities` | bounded unique tokens, artifact-side requirements (§8) |
| `eligibility` | `{policy_version:1, eligible, reasons[code…]}` (§9) |
| `state` | as v1 |

Parsing (`ParsedManifest::from_bytes`): size bound (1 MiB) → JSON value
→ `format_version` gate (1→v1 schema, 2→v2 schema, else
`UnsupportedFormatVersion`) → strict deserialization → pure structural
validation. Malformed v2 never falls back to v1 **[tests]**. New captures
are always v2 **[source]**; `CheckpointManifest::from_bytes` remains the
v1-only parser.

## 2. Field-to-source authority table

| Fact | Authoritative source (exact symbol) | Read by | Sampled when | Can it change during capture? | If unreadable | Sensitive? |
|---|---|---|---|---|---|---|
| stdout/stderr pipe inode | agent `sample_stopped_facts` → `classify_fd_link("/proc/<pid>/fd/{1,2}")` (`kiri-init/src/linux/checkpoint.rs`) | agent | inside leave-stopped window, identity (pid+starttime) verified before **and** after | No — tree stopped; post-sample identity recheck discards to unknown on mismatch | `unknown` kind, eligibility rejects | Yes (becomes CRIU `inherit_fd` key) |
| stdin form | same, fd 0 | agent | same window | No | `unknown` | Yes |
| TTY | agent facts `tty` + spec `tty` + sampled fd kinds (daemon ORs them) | daemon+agent | preflight + stopped sample | No (admission gate held) | gate rejects capture | No |
| argv/env/cwd/user/hostname/domainname/limits/restart/caps/security_opt/log/stop/pid_mode/init/privileged/readonly/open_stdin | Engine `Spec` via `Engine::checkpoint_container_spec`, under admission gate | daemon | before dump, gate held across capture+publication | No — spec is durable config; gate blocks lifecycle changes | capture fails (spec unreadable = Internal) | argv/env/log values: **yes** (see §4) |
| resolved uid/gid/groups, caps (5 sets), NoNewPrivs, seccomp mode+filters | agent `parse_status_security("/proc/<pid>/status")` | agent | stopped window | No (stopped) | per-field `None` → `incomplete_security_facts` | Yes |
| AppArmor/SELinux label | agent reads `/proc/<pid>/attr/current` (+ heuristic attribution: ≥2 `:` and no space ⇒ SELinux, else AppArmor) | agent | stopped window | No | both `None` (unknown) — permission error is never `""` | Yes |
| network mode | Engine `Spec.network_mode` → `network_mode_of` (daemon `checkpoint_capture.rs`) | daemon | gate-held snapshot | No | n/a (config string, always readable) | No |
| netns ownership | agent `ns_codes` inode comparison (preflight evidence, namespace identity cannot change while container runs) | agent | preflight | No | `unknown` | No |
| interface count / loopback-only | agent `parse_net_dev("/proc/<pid>/net/dev")` | agent | stopped window | No | `None` → `unknown_network_shape` | No |
| established TCP | agent `tcp_established_in("/proc/<pid>/net/tcp{,6}")` | agent | stopped window | No | `unknown` (see §13 limitation) | No |
| file locks | daemon: `criu/filelocks.img` ∈ pulled inventory ⇒ `present`, else `unknown` | daemon | post-pull | n/a | never claims absent (see §7) | No |
| per-file CRIU size+sha256 | daemon pull digests (`pull_inventory` streaming hash, pre-existing M2.15) | daemon | during pull into registry staging | Files immutable once staged (agent staging discarded after) | pull failure discards staging, nothing publishes | Integrity |
| required restore capabilities | constant `REQUIRED_CRIU_RESTORE_CAPABILITIES` (design tokens) | daemon | manifest build | n/a | n/a | No |
| eligibility verdict | pure `CheckpointManifestV2::restore_eligibility` over recorded facts | daemon | manifest build; recomputed at every validation | n/a | n/a | No (codes only) |
| capture protocol | `kiri_proto::PROTOCOL` at capture | daemon | manifest build | n/a | n/a | No |

Consistency proof **[design][source]**: every runtime fact that can
change with process execution (fds, `/proc` security, net tables) is
sampled by the agent *after* the successful `--leave-stopped` dump and
snapshot copy, while the tree is still stopped, and the root identity
(pid + starttime) is re-verified after sampling — a mismatch discards
all sampled facts to unknown. Daemon-side facts (spec, mode) are taken
under the M2.14 admission gate held across the whole
capture→publication transaction, so they cannot diverge from the dumped
state: the gate denies lifecycle/session changes for the container
until after publication. Namespace ownership is inode identity, which
is immutable for a running container's namespaces.

## 3. Stdio identity and proof (§5) **[source][tests][VM]**

Agent `classify_fd_link` maps the actual `/proc/<root>/fd/{0,1,2}` link:
`pipe:[N]` → (`pipe`, N) with N≠0 required (malformed/zero → `unknown`),
`/dev/null` → `dev_null`, pts/console/ptmx → `tty`, missing fd →
`closed` (stdin) / `closed` (streams), anything else → `other`/
`unsupported`, read errors → `unknown`. Stdout/stderr structural rule:
`pipe` ⇒ proven non-zero inode; non-pipe ⇒ inode must be absent; zero
is never emitted. No CRIU image is decoded. VM: recorded inodes
29163/29164 matched the still-running original's `/proc` fd links
exactly; stdin `dev_null` **[VM]**.

## 4. Destination spec (§6) **[source][tests]**

Fields and justification are in spec §2.7. Excluded deliberately:
mounts/volumes/devices/ports/aliases/labels/network attachments (the
initial subset never recreates them; they are eligibility-rejecting
resources). Empty `Spec.cwd` (image default) is normalized to `/` at
capture — a bug the VM run caught and fixed (commit `3802f60`).
Sensitivity: argv/env/log-option values can contain secrets; stored
only in the 0700/0600 artifact, required for Engine-record/restart
correctness, never logged (errors/reasons carry lengths and codes
only — asserted by test that a rendered verdict contains no workload
values). No encryption/authenticity is claimed.

## 5. Security-context facts (§7) **[source][tests][VM]**

`parse_status_security` reads Uid/Gid/Groups, CapEff/Prm/Inh/Bnd/Amb,
NoNewPrivs, Seccomp, Seccomp_filters from the stopped root's status;
each field independently `Option` (missing/malformed → `None`, never 0).
VM evidence: uid/gid/groups, all five cap sets, NoNewPrivs=false,
seccomp=filter+1 filter, AppArmor label `kiri-default (enforce)` were
recorded; SELinux label stayed `null` (unknown) on this AppArmor host,
correctly yielding `incomplete_security_facts` **[VM]**. Equality
policy for a future restore: exact match of restored creds/caps against
these facts (no subset relaxation is claimed safe) **[design]**.

## 6. Network mode/shape and the G12 fix (§8) **[source][tests][VM]**

Mode is the explicit configured value (`network_mode_of`): `none`,
`bridge` (`bridge`/`default`/`""`), `host`, `container:<target>`, else
`custom:<name>`. Shape is independently verified (netns ownership,
interface count, loopback-only, established-TCP). Eligibility requires
mode `none` **and** own netns **and** loopback-only **[tests]**. VM:
bridged container (own netns, 2 interfaces, not loopback-only) recorded
`mode=bridge` and reasons `[unsupported_network_mode,
unknown_network_shape, …]` — it cannot pass on namespace ownership
alone **[VM]**.

## 7. File-lock evidence (§9) **[design][VM]**

`present` iff `criu/filelocks.img` is in the pulled inventory; otherwise
`unknown`. `absent_proven` is never emitted by M2.18 capture: a
`/proc/locks` snapshot cannot prove completeness (OFD locks, locks
without a visible holder PID, locks via passed FDs), and no
`filelocks.img` proves nothing. Both VM artifacts recorded `unknown`
→ `file_locks_unknown`, honestly restore-ineligible, forensically valid.

## 8. Compatibility semantics (§11) **[source][tests]**

Three distinct capability facts: (1) artifact requirements
`required_criu_restore_capabilities` = `swrk-restore-sibling`,
`inherit-fd`, `external-mounts` (M2.17-proven RPC features);
(2) capture-observed `criu.build_capabilities` (informational, from the
capture probe — never treated as restore-host capability);
(3) restore-host live probe (future restore milestone; v2 compatibility
checks (1) ⊆ host-offered list via `HostCompatibility::
criu_restore_capabilities`). `capture_agent_protocol` is informational:
v2 compatibility never compares it (test: host protocol 99 accepts a
v2 artifact captured at 17) **[tests]**. V1 compatibility is unchanged,
including legacy protocol equality, so v1 handling does not move.
Format-version rejection for a future restore is named
`restore_format_unsupported` (no endpoint built) **[design]**.

## 9. Restore eligibility (§12) **[source][tests]**

`restore_eligibility()` is pure over recorded facts; the persisted
verdict must equal recomputation or structural validation fails
**[tests]**. Policy and the 22 stable codes: spec §6.5. A valid forensic
artifact is never rejected for ineligibility: capture admission (the
pre-dump gate) is unchanged M2.15 behavior; the verdict is metadata.
Consequence, stated plainly: **no M2.18 VM artifact is restore-eligible**
(both carry `file_locks_unknown`, `established_tcp_unknown`, and
`incomplete_security_facts` for the SELinux-unknown reason) — by design
per §7/§13, not by accident. The evaluator's eligible path is proven by
synthetic-fact unit tests.

## 10. Per-file CRIU integrity (§10) **[source][tests][VM]**

Manifest: `criu_images.files[]` complete, strictly ascending, bounded
(4096), each under `criu/` with size + bare sha256; aggregates
cross-checked. Registry (v2): exact set equality between recorded
inventory and the no-follow directory enumeration (added/removed/links
fail), then streaming SHA-256 per file **[tests][VM: byte-flip in a
published image detected; all 36 exported images re-hashed equal]**.
V1 keeps aggregate-census verification unchanged. No CRIU decoder added.

## 11. Capture/publication transaction (§13) **[source]**

Sequence preserved: probe → admission gate → eligibility gate (M2.15) →
agent dump (watchdog-supervised, leave-stopped) → **stopped-window
sampling (new agent step, still inside the resumed-verified window;
sampling failure degrades to unknown, never blocks resumption)** →
resume+verify → disarm barrier → pull with streaming hashes → v2
manifest (verdict computed) → registry commit (full payload + per-file
verification, atomic no-replace publish). Metadata failure cannot leave
the workload stopped: sampling is read-only `/proc` access inside the
existing window and the resume path is untouched **[source]**; the
agent-kill watchdog regression passed in-VM **[VM]**.

## 12. Unit tests (§14) **[tests]**

- `checkpoint.rs` (32+8 tests): v2 round-trip/dispatch, malformed-v2
  never falls back, stdio shape rules, CRIU inventory rules (unsorted,
  duplicate, escape, aggregate mismatch, empty), eligibility core
  policy incl. bridged G12 regression for bridge/host/container/custom,
  TTY/stdin/pipe-identity/file-locks/security/TCP/bind/volume/device/
  init reasons, verdict-recomputation agreement, network-mode wire
  shape, protocol-trap removal + missing-capability, v1 regressions.
- `kiri-proto`: protocol 18 round-trip incl. sampled fields, bounds.
- `kiri-init`: fd-link classification, status-security parsing
  (field-independent fail-closed), net-dev/TCP parsers.
- `checkpoint_registry`: v2 publication + per-file corruption/extra-file
  detection; v1 publish/list/corrupt regressions unchanged.
- `checkpoint_capture`: happy path publishes v2 with sampled inodes,
  spec, honest `file_locks_unknown`; network-mode mapping table.
- Full suites: `kiri` daemon::cri (395 tests), kiri-init checkpoint
  (44), kiri-proto (39) — all green at the verification commit.

## 13. Disposable-VM evidence (§14) **[VM]**

Fresh disposable VM (QEMU/KVM, Ubuntu 24.04 guest, kernel
`6.8.0-147-generic`, guest-built CRIU 4.3.1), harness
`lab/m218-format-v2/run-m218.sh`, evidence in
`lab/m218-format-v2/evidence/` (guest log + manifest summaries; full
tarball in `logs/`, git-ignored). CRIU ran only in the guest.

| # | Required evidence | Result |
|---|---|---|
| 1 | v2 from supported standalone `--network none` | PASS `ckpt-a4dba097781468d798b6`, 36 CRIU images |
| 2 | stdout/stderr pipe inodes match original FDs | PASS 29163/29164 = original `pipe:[…]` links |
| 3 | stdin recorded correctly | PASS `dev_null` |
| 4 | security facts complete or explicitly ineligible | PASS (ineligible): all status facts + AppArmor recorded; SELinux unknown ⇒ `incomplete_security_facts` |
| 5 | network mode/shape correct | PASS `none` + own + loopback-only, 1 interface |
| 6 | per-file hashes verify after export | PASS all 36 (size+sha256) |
| 7 | bridged not restore-eligible | PASS `mode=bridge`, `unsupported_network_mode` (own netns notwithstanding) |
| 8 | open-stdin/TTY/bind/volume/device/init/unsupported-net rejected for eligibility | bridged PASS in VM; TTY/stdin/bind/volume/device/init PASS in unit tests over recorded facts (capture gate still refuses most pre-dump, as in M2.15) |
| 9 | file-lock state honest | PASS `unknown` (no `absent_proven` claim; no locks image) |
| 10 | post-capture corruption detected | PASS byte-flip ⇒ sha256 mismatch vs manifest |
| 11 | forensic capture/export intact | PASS export tar verified; registry list/export unit tests green |
| 12 | M2.15.2 watchdog regression | PASS agent SIGKILL during `criu dump`: root resumed (state 16→56), identity unchanged, no artifact, watchdog exited |

Limitations found honestly: `established_tcp` was `unknown` in the VM
(tcp6 table unavailable/empty in that netns → conservative unknown);
SELinux label unknown on an AppArmor host. Both are documented
fail-closed outcomes, with fix paths (per-LSM `/sys/kernel/security/lsm`
attribution; tcp6-absent handling) noted for a later milestone — neither
is papered over.

## 14. Verification, commits, remaining blockers

Commits (this milestone only; protected files and pre-existing
worktree changes never staged — verified by `git status` showing only
`daemon/mod.rs`/`xtask` modified-unstaged at every step; formatting was
kept consistent with surrounding code (a trial raw-rustfmt pass produced
file-wide churn in untouched regions and was reverted — no formatting
outside the changed hunks is included):
`18d8682` v2 schema+parser, `4df8bb0` protocol-18 stopped-window
sampling, `2957bcb` v2 capture + registry per-file verification,
`59eb0e1` spec docs + C1–C6 + VM harness, `3802f60` cwd normalization
(VM-found), plus this report/evidence commit. No push. No
workspace-wide fmt (only changed files were formatted/reviewed; verify
with `git diff HEAD~ --stat` scope). No CRIU on the dev host; no
production daemon/socket/cluster touched (host daemon PID untouched
throughout the VM run).

Explicit non-goals honored: no restore execution/RPC/endpoint/CLI, no
agent adoption, no guardian/watchdog changes, no pending-exit tracking,
no pod/shared-namespace or VM-guest restore.

Remaining blockers before a restore milestone (M2.19): (a) a complete
file-lock absence proof (or accept permanent ineligibility on this
fact); (b) per-LSM label attribution so AppArmor hosts can complete
security facts; (c) tcp6-absent handling for established-TCP proof;
(d) the M2.17 C1–C6 runtime itself (two-stage barrier, pending-exit
reaping, SIGSTOP-first guardian, clone3-only spawn, fresh cgroup,
helper pidfd tracking) — all unimplemented by design here.
