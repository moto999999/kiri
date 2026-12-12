# M2.13 — Checkpoint artifact format, registry and eligibility specification

**Status:** Phase 1 of the M2.11 checkpoint/restore roadmap, informed by the
M2.12 CRIU PoC. This document is the *contract*. It is not a checkpoint
implementation: no CRIU invocation, no dump/restore, no CRI/Docker checkpoint
API, and no persistent registry operation is implemented by M2.13. A small,
tested Rust foundation implements the manifest types, structural validation,
compatibility hooks, registry-state model, integrity representation, and the
pure eligibility evaluator defined here
(`crates/kiri/src/daemon/cri/checkpoint.rs`,
`crates/kiri/src/daemon/cri/checkpoint_eligibility.rs`).

**Inputs treated as evidence, not proof of lifecycle support:**
M2.11 feasibility (`checkpoint-restore-feasibility.md`, outside this repo)
and M2.12 PoC (`checkpoint-restore-poc.md`, outside this repo). Every
M2.12 fact relied on below is restated where it is used.

**Source baseline:** branch `kiri-cri/docker-compatibility-fixes`, HEAD
`c2d92c2176588796252ab2a45756d48bd65288da` at reconnaissance time. File and
symbol references are to that HEAD unless stated otherwise.

**M2.18 update:** format version 2 is specified in §2.5–§2.11 and
implemented (`CheckpointManifestV2`, `ParsedManifest` in
`checkpoint.rs`). New captures are written as v2; v1 artifacts remain
readable, listable, inspectable and exportable with unchanged
semantics, and a future restore must reject v1 with
`restore_format_unsupported` before any CRIU invocation. No restore
is implemented by M2.18. The M2.17 adoption constraints C1–C6 (§9.1)
are mandatory for any later restore milestone.

**M2.21 update:** restore is implemented daemon-side as the
Kiri-specific standalone container restore API
`POST /kiri/checkpoints/{checkpoint_id}/restore` (opt-in via
`KIRI_CHECKPOINT_RESTORE=1`, disabled by default). It reuses this
format's destination spec, eligibility recomputation and registry
leases, reserves a fresh Engine identity durably before contacting
the agent, and publishes Running only after the agent's validated
commit; Exec into a restored container remains rejected (the
compiled seccomp profile is not in the artifact). Full contract,
crash reconciliation and limitations:
`checkpoint-restore-daemon-report.md`. This is not a CRI or
Kubernetes Pod restore surface.

**M2.22 update:** no artifact format change (still format v2; the
destination cgroup identity used by daemon-side recovery is
agent-reported at restore time, never recorded in or derived from
the artifact). Wire protocol 21 (typed reply correlation) and 22
(prepare-report cgroup identity) are transport versions, distinct
from artifact compatibility. Hardening evidence, supported-surface
matrix and the CONDITIONAL GO decision:
`checkpoint-restore-hardening-report.md`.

Labels: **[Implemented]** = present and tested by M2.13 code.
**[Specified]** = contract defined here, implementation deferred to a later
milestone. **[M2.12]** = experimentally observed in the PoC.
**[Unproven]** = still unknown; do not build on it as fact.

---

## 1. Scope and governing principles

1. **The manifest is a persistent contract, not a serialization of Kiri's
   in-memory structures.** It records provenance, compatibility inputs, a
   typed resource inventory, payload references, and integrity metadata.
   It must never embed an in-memory `Proc`
   (`crates/kiri-init/src/linux/agent.rs:23`), an agent `Process`
   (`crates/kiri-init/src/linux/container.rs:76`), an Engine `Container`
   (`crates/kiri/src/daemon/engine.rs:1278`), or a CRI record. Those types
   hold fds, senders, locks and ephemera that cannot be restored from disk
   and must not become a parallel persistence framework.
2. **Deserialization is not trust.** A manifest that parses is still an
   untrusted artifact until structural validation, compatibility checks,
   checksum verification, registry provenance, and (for restore) the
   security-context contract in §8 pass. Deserialization and semantic
   validation are separate stages, in that order **[Implemented]**.
3. **Fail closed.** Unknown versions, unknown enum values, missing
   security-relevant fields, unknown resource types, and unprovable
   eligibility facts are rejections, never defaults **[Implemented]**.
4. **Kiri selects every host resource.** Nothing in an artifact — no path,
   no CRIU mount cookie, no inode, no label taken from a checkpoint image —
   is authority to access a host filesystem object. At restore, Kiri
   resolves each external resource from trusted runtime state (§4, §8).
5. **Existing Kiri architecture is reused, not duplicated.** Durable JSON
   records with whole-file atomic replacement, `unix_ns` timestamps,
   opaque `random_hex` ids, sha256 (`sha2` crate, already a dependency of
   `crates/kiri` and `crates/kiri-image`), private directories, and
   salvage-never-silently-replace discipline are the established patterns
   (`containers.json`, `sandboxes.json` in
   `crates/kiri/src/daemon/cri/pod.rs`, `volumes.json`, the image store in
   `crates/kiri-image/src/store.rs`). This format follows them (§7).

---

## 2. Artifact identity, versioning and compatibility

### 2.1 Manifest fields (format version 1) **[Implemented]**

`CheckpointManifest` (`checkpoint.rs`), serialized as JSON
(`manifest.json`, §3). Field names below are the wire names.

| Field | Type | Meaning |
|---|---|---|
| `format_version` | `u32`, must be `1` | Artifact format version (§2.2) |
| `checkpoint_id` | string | Unique, opaque artifact id. Generated by Kiri (never caller-chosen), charset `[A-Za-z0-9_-]`, 1–128 chars, never `"."`/`".."`. It is an identifier, not a path fragment — a registry must not use it as a filesystem path without its own validation (§7) |
| `origin_instance_id` | string | Identity of the Kiri daemon instance that produced the artifact. Same charset/length rules. v1 restore is same-instance only (§8) |
| `container_id` | string | Original container id as recorded by the producing surface: the CRI container id for a CRI-produced checkpoint, the Engine id otherwise |
| `engine_container_id` | string \| null | Engine id of the original container, when known. Provenance only; never used to select a live container at restore |
| `cri_container_id` | string \| null | CRI container id of the original container, when known. Same provenance-only rule |
| `created_at_unix_ns` | `u64` | Creation time, UTC, nanoseconds since the Unix epoch. This is Kiri's established record convention (`created_ns` in `containers.json` and `sandboxes.json`), chosen over RFC 3339 strings so no new timestamp format enters the daemon. Must be non-zero and before 2100-01-01 UTC |
| `runtime` | object | `{kiri_version, build_id, proto_protocol}`: Kiri runtime version (`CARGO_PKG_VERSION` convention, `crates/kiri/src/daemon/cri/runtime.rs`), build identity string assigned by the producing build (non-empty, bounded; its exact construction is a capture-milestone decision), and the `kiri-proto` wire protocol at capture (`PROTOCOL = 15`, `crates/kiri-proto/src/lib.rs:95`; `0` is structurally invalid) |
| `criu` | object | `{version, build_capabilities}`: CRIU version string, exactly three numeric components (`"4.3.1"`), and the build capabilities detected at capture (bounded token list, each `[a-z0-9_-]`, unique). Capability *names* are informational in v1; the eligibility evaluator models required capabilities separately (§6) and must not rely on parsing this list |
| `kernel_release` | string | `uname -r` of the capture host (non-empty, ≤128 chars) |
| `architecture` | string | Machine architecture (`"x86_64"`, `"aarch64"` are the supported values; structurally any bounded non-empty string parses, compatibility rejects the rest — §2.3) |
| `cgroup_mode` | enum | `v2` \| `v1` \| `hybrid` \| `unknown`. Kiri is cgroup-v2 (`crates/kiri-init/src/linux/cgroup.rs`); only `v2` is restore-compatible (§2.3) |
| `process_tree` | object | `{root_pid_in_ns, host_pid_at_capture, process_count}`: PID 1 is namespace-relative (`1` for the v1 standalone shape). `host_pid_at_capture` is forensic provenance only — host PIDs are ephemeral, collide across hosts/boots, and must never be used to locate a process at restore |
| `namespaces` | object | Inventory for `pid, net, ipc, mnt, uts, cgroup, user`; each `{ownership, criu_label}` (§4.4). `criu_label` is the opaque label CRIU used at capture (e.g. an external-mount cookie name), **not** an inode, path or authority |
| `capture` | object | `{mode, collection, consistency_point}`: `mode` = `leave_running` \| `leave_stopped`; `collection` = `ptrace` \| `freeze_cgroup` (the two mechanisms M2.12 proved **[M2.12]**); `consistency_point` = `post_dump_seized` \| `leave_stopped` \| `frozen_cgroup` — where the rootfs snapshot was taken relative to the freeze (§5) |
| `image` | object | `{image_ref, image_id, layers}`: original image reference as configured, image id (config digest, Kiri Store convention — `sha256:<64 lowercase hex>` or bare 64-hex), and ordered layer identities `{digest, diff_id}` (bounded, ≤64) |
| `rootfs` | object | Rootfs snapshot metadata (§5) |
| `criu_images` | object | `{path, total_size_bytes, file_count}`: the CRIU-generated image directory (§3). Per-file CRIU image names are version-internal and are **not** listed |
| `resources` | array | Typed external-resource inventory (§4), ≤256 entries |
| `state` | enum | Artifact state recorded at publication: `preparing` \| `complete` \| `failed` \| `deleting` \| `corrupt` (§7). A committed, reader-visible artifact must record `complete`; any other committed value is corrupt/incomplete (§7.2) |

All strings are bounded (per-field limits in `checkpoint.rs`); all
collections are bounded; unknown JSON fields are rejected
(`deny_unknown_fields` on every manifest struct) so a future field cannot
be smuggled through a v1 reader. Missing required fields are never
defaulted — no `#[serde(default)]` exists anywhere in the manifest types,
because every field above is security- or compatibility-relevant.

### 2.2 Versioning rules **[Implemented]**

- Format version 1 was the only supported version in M2.13. M2.18 adds
  version 2: `format_version` 1 selects the v1 schema, 2 selects the v2
  schema (§2.5), anything else is `UnsupportedFormatVersion` decided
  before either schema is attempted. There is no fallback: a malformed
  v2 body is never reinterpreted as v1.
- Parsing is staged: (1) reject input longer than `MAX_MANIFEST_BYTES`
  (1 MiB) before parsing; (2) parse to a JSON value and read
  `format_version` — missing, non-integer, or `!= 1` is
  `UnsupportedFormatVersion`, decided *before* full deserialization;
  (3) deserialize strictly (unknown fields/enum values are errors);
  (4) run structural validation (§2.4). An unsupported future version is
  therefore never partially deserialized into a default or partial
  manifest, and never silently interpreted. Truncated or malformed JSON
  is a distinct error (`MalformedJson`), never an empty manifest.
- Adding an *optional* field is still a version bump under this
  contract, because readers deny unknown fields. Format evolution is
  by version, not by tolerance.
- The version is a `u32` in the manifest, not the Kiri release version:
  many Kiri releases must be able to write/read format 1, and format 1
  says nothing by itself about restore compatibility (next section).

### 2.3 Five different compatibilities — do not conflate them

Sharing `format_version = 1` makes two artifacts *parseable* by the same
reader. It says nothing about whether one can be restored. Restore
compatibility is the conjunction of five independent checks, each modelled
separately **[Implemented as the `validate_compatibility` hook]**:

1. **Format compatibility** — `format_version` supported (§2.2) and the
   manifest structurally valid (§2.4). Necessary, never sufficient.
2. **Runtime compatibility** — `runtime.proto_protocol` equals the host's
   protocol, and the artifact's `origin_instance_id` equals the host
   instance (§8: v1 artifacts are local to the producing instance).
   `kiri_version`/`build_id` are recorded for diagnosis; v1 does not
   require string equality of the Kiri release, because the protocol plus
   provenance checks are the operative gates — a future milestone may
   tighten this with evidence.
   **M2.18 correction (v2 only):** the v1 protocol-equality rule conflated
   the capture-time wire protocol with restore capability. In v2 the
   capture protocol is renamed `capture_agent_protocol` and is
   *informational only* — never compared for equality. V2 runtime
   compatibility is: artifact requires a named set of CRIU restore
   capabilities (`required_criu_restore_capabilities`, §2.9), and the
   *restore host's live trusted probe* must offer every one of them.
   V1 handling is unchanged (legacy equality retained for v1 artifacts
   only, so existing v1 list/compatibility behavior does not move).
3. **Kernel compatibility** — `kernel_release` exactly equals the host's
   and `architecture` is supported (`x86_64`, `aarch64`) and equal.
   Exact-match is deliberate for v1: CRIU images are tied to kernel ABI
   and config, M2.12 proved same-host restore only **[M2.12]**, and
   "close enough" kernels are an unproven relaxation.
4. **CRIU compatibility** — host CRIU version must be `>=` the version
   that produced the artifact **and** `>= 4.3.1`, and the artifact's own
   CRIU version must be `>= 4.3.1`. The floor exists because CRIU
   `<= 4.3` is affected by the external-mount key-injection advisory
   (GHSA-7ww7-53q2-wrwx / CVE-2026-119614, fixed in 4.3.1 **[M2.12]**).
   **The floor is a named constant with a stated reason, not a law of
   nature:** future advisories may raise it, and the compatibility hook
   must apply the then-current floor to both sides. Version comparison is
   *necessary but not sufficient* — required CRIU capabilities are checked
   as separate facts by the eligibility evaluator (§6.4), never by parsing
   a version string.
5. **Container/image compatibility** — the destination container/image
   must match what the artifact records (§8.3). This is a restore-time
   check against destination spec, not a property of the manifest alone,
   and is therefore specified (§8) but not implemented in M2.13.

The hook `CheckpointManifest::validate_compatibility(&HostCompatibility)`
returns distinct errors per dimension (`ArchitectureMismatch`,
`KernelMismatch`, `CgroupModeMismatch`, `CriuVersionTooOld`,
`CriuBelowSecurityFloor`, `ProtocolMismatch`, `ProvenanceMismatch`,
`CriuCheckFailed`, …) so a later API layer can map them honestly instead
of collapsing them into one "incompatible" error. `HostCompatibility`
carries the host's facts; the manifest is never mutated to fit the host.


### 2.5 Format version 2 — overview **[Implemented, M2.18]**

`CheckpointManifestV2` keeps every v1 field name and meaning (no silent
reinterpretation) and adds, as required top-level objects: `stdio`
(§2.6), `destination_spec` (§2.7), `security` (§2.8), `network` (§2.9
mode/shape), `file_locks` (§2.10), `required_criu_restore_capabilities`
(§2.9), `eligibility` (§2.11), and a per-file CRIU inventory inside
`criu_images.files[]` (§5.1). `runtime` becomes
`{kiri_version, build_id, capture_agent_protocol}`. Parsing is staged
exactly as §2.2 with the version selecting the schema; structural
validation runs the unchanged shared-field rules (via the v1 view) plus
the v2-only rules below, in fixed order, before any filesystem access.
New captures are always v2. `ParsedManifest` is the version-dispatched
reader used by the registry for list/inspect/export of either version.

### 2.6 Stdio identity (§5 of the M2.18 task) **[Implemented]**

| Field | Meaning |
|---|---|
| `stdio.stdout` / `stdio.stderr` | `{kind: pipe\|dev_null\|tty\|other\|closed\|unknown, pipe_inode: u64\|null}` — sampled by the agent from the actual captured root FDs (`/proc/<pid>/fd/{1,2}`) inside the verified leave-stopped window, identity re-verified before/after. `pipe` ⇒ proven non-zero inode (the future CRIU `inherit_fd` key); non-pipe ⇒ no inode. Unprovable ⇒ `unknown`, never a fabricated/zero inode |
| `stdio.stdin` | `{kind: dev_null\|closed\|pipe\|unsupported\|unknown, pipe_inode}` — a pipe's identity is recorded when proven, but open stdin is restore-ineligible in the initial subset regardless |
| `stdio.tty` | TTY/console semantics, determined independently (agent TTY fact + spec + sampled fd kinds), never inferred from pipe absence. Must equal `destination_spec.tty` structurally |

### 2.7 Destination spec **[Implemented]**

The minimum Engine `Spec` subset needed to construct/manage a restored
container identity (§6 of the task): `argv` (entrypoint+cmd merged),
`env`, `cwd` (absolute), `user` (as configured), `hostname`,
`domainname`, `limits` (all Engine `Limits` fields), `restart_policy`,
`tty`, `open_stdin`, `privileged`, `caps`, `cap_add`, `cap_drop`,
`security_opt`, `log_config`, `stop_signal`, `stop_timeout_s`,
`readonly_rootfs`, `pid_mode`, `init`. Excluded on purpose: mounts,
volumes, devices, ports, aliases, labels and network attachments —
they are eligibility-rejecting resources (§4.3) that the initial
restore subset never recreates. **Sensitivity:** `argv`/`env` (and log
options) can contain secrets; they exist only inside the protected
artifact boundary, are required for correct post-restore Engine
records/restart semantics, and are never logged raw (errors carry
lengths/codes, never values). No encryption/authenticity is claimed.

### 2.8 Security context **[Implemented]**

Authoritative capture-time facts from the actual root process
(`/proc/<pid>/status`, `/proc/<pid>/attr/current`), sampled in the
stopped window — never caller-supplied spec values: `uid`, `gid`,
`supplementary_gids`, `cap_effective/permitted/inheritable/bounding/
ambient` (u64 bitmasks), `no_new_privs`, `seccomp_mode`
(`disabled|strict|filter`), `seccomp_filter_count`, `apparmor_label`,
`selinux_label`. Every field is nullable where `null` = unknown
(missing/malformed/permission-denied): a permission error is not an
empty label and a missing field is not a safe default. `Some("")`
means known-unconfined. Unknown security state is restore-ineligible.

**M2.19 LSM-label semantics (clarification, no format change):**
`apparmor_label` / `selinux_label` use three states: `Some("<label>")`
= LSM active, label read; `Some("")` = *proven none* — the LSM was
active and the process proven unconfined under it, **or** the LSM
was proven not enabled on the capture host via
`/sys/kernel/security/lsm` (the authoritative active-LSM list);
`None` = unknown (activity unproven, or active but unreadable /
unattributable). The empty string therefore never means "not
looked". No existing artifact changes meaning: pre-M2.19 `Some("")`
values were already proven-unconfined only, and `None` artifacts
remain restore-ineligible as before. A future format version could
distinguish unconfined from not-enabled if restore-time exact
LSM-state equality ever requires it; v2 eligibility needs only
proven-vs-unknown.
Exactness policy for a future restore: restored credentials/caps must
match the captured sets exactly (kernel-forced differences kill the
restore; no subset relaxation is claimed as safe). No field here
cryptographically authenticates CRIU-restored credentials.

### 2.9 Network mode, shape, and required capabilities **[Implemented]**

`network.mode`: `{kind: none|bridge|host|container|custom, target?}` —
the explicit configured Engine mode (`container:<id>` / network name
carried as `target` for provenance). `network.shape`:
`{netns_ownership, interface_count?, loopback_only?,
established_tcp: present|absent_proven|unknown}` — verified by the
agent from namespace inode comparison and the root's net tables in the
stopped window. This fixes finding G12: own-netns alone never implies
`none`; a bridged container records `bridge` and is restore-ineligible
even though it owns its namespace. `required_criu_restore_capabilities`
is the artifact-side requirement list (`swrk-restore-sibling`,
`inherit-fd`, `external-mounts` — the M2.17-proven RPC features),
distinct from capture-observed `criu.build_capabilities` (informational)
and from live restore-host probe results (checked only by a future
restore).

### 2.10 File-lock evidence **[Implemented — conservative]**

`file_locks: present|absent_proven|unknown`. M2.18 claimed
`absent_proven` never (see the M2.18 report §7 for why neither a bare
`/proc/locks` snapshot nor a missing `filelocks.img` proves absence).
**M2.19 update:** `absent_proven` is now claimed only when both
evidences agree on absence: (1) CRIU's dump with `--file-locks`
produced no `filelocks.img` (a present image is always `present`,
whatever the agent proof says), and (2) the agent's stopped-window
proof completed — a complete FD inventory of the whole seized tree
(every FD stat'ed; any failure = incomplete) matched against the
complete global `/proc/locks` table found no lock (any class, any
holder) on any inventoried inode. Everything else stays `unknown`.
Only `absent_proven` passes the initial restore rule. See
`checkpoint-restore-preparation-report.md` §3 for the proof argument,
its residuals, and the VM lock matrix.

### 2.11 Persisted restore eligibility **[Implemented]**

`eligibility: {policy_version: 1, eligible: bool, reasons: [code…]}` —
the pure evaluator's verdict over the recorded facts (§6.3). Structural
validation recomputes the verdict and requires exact agreement, so a
stored verdict can never disagree with its own facts. Reason codes are
stable snake_case (`unsupported_network_mode`, `unsupported_tty`,
`unsupported_stdin`, `unsupported_stdout_pipe_identity`,
`file_locks_unknown`, `incomplete_security_facts`,
`established_tcp_unknown`, …; §6.3) and carry no workload values.
A structurally valid but ineligible artifact is a legitimate forensic
artifact: capture admission (the M2.14/M2.15 gate) is unchanged, and
eligibility never blocks publication of an honest capture.

### 2.4 Structural validation **[Implemented]**

`CheckpointManifest::validate()` is pure (no filesystem, no clock, no
host probing) and deterministic: checks run in a fixed field order and the
first failure is returned as a typed `ManifestError`. It enforces, at
minimum:

- supported `format_version` (also enforced at parse time, §2.2);
- every id/schema string non-empty, bounded, and in its charset (§2.1);
  digest fields are `sha256:`-prefixed or bare 64-char lowercase hex;
  checksum digests are bare 64-char lowercase hex;
- `created_at_unix_ns` non-zero and in range (§2.1);
- CRIU version parses as three numeric components;
- unique resource ids, unique artifact-relative payload paths (across
  resources *and* the rootfs archive), unique non-empty mount targets;
- every artifact-relative path valid (§3.2): relative, no absolute form,
  no `..`/`.`/empty components, no backslashes or controls, bounded
  length and depth — and confined to its layout prefix (`criu/`,
  `rootfs/`, `external/`);
- required resources present: exactly one each of the three Kiri-managed
  `/etc` resources (§4.2), each `required = true`, captured, with the
  exact container-internal mount target;
- per-kind disposition/payload consistency and no contradictory
  declarations (§4.3);
- `rootfs.lower_layer_digests` exactly equals the image layer digests in
  order (§5);
- `snapshot_format` is a known value (`upper-tar-v1` in format 1);
- bounded collection sizes everywhere (resources ≤256, layers ≤64,
  capabilities ≤32, strings per-field);
- `state` is a known value (unknown values fail deserialization) — the
  *legality of a transition* is checked by the state model, §7.1.

Filesystem-coupled checks (symlink escape, payload presence/size) cannot
be pure; they live in the separate `validate_artifact_tree(root)` (§3.2).

---

## 3. Artifact directory layout

### 3.1 Layout **[Specified; no writer implemented]**

```text
<checkpoints-root>/
  <checkpoint-id>/                 # committed artifact (M2.13 creates none)
    manifest.json                  # CheckpointManifest, state=complete
    criu/                          # CRIU-generated process images
      *.img, ...                   # names are CRIU-version-internal
    rootfs/
      upper.tar                    # Kiri-managed writable-layer snapshot (§5)
    external/
      etc-hostname                 # captured /etc/hostname content (§4.2)
      etc-hosts                    # captured /etc/hosts content
      etc-resolv.conf              # captured /etc/resolv.conf content
      ...                          # future captured external files, one per resource
  .staging/<checkpoint-id>/        # Preparing artifacts; never reader-visible (§7)
    ...same layout, manifest state=preparing...
```

Component ownership:

| Component | Produced by | Contents trusted as |
|---|---|---|
| `criu/` | CRIU at capture | Process memory/fds/ns state. Highest sensitivity (§8). File set and names owned by the CRIU version; Kiri records only the directory, its total size and file count (§2.1) |
| `rootfs/upper.tar` | Kiri (snapshot of the overlay upperdir while seized/frozen **[M2.12]**) | Writable-layer diff. Checksummed payload (§5) |
| `external/` | Kiri (copy of runtime-managed files at the consistency point) | Captured contents of Kiri-managed external resources (§4.2). Each file is a checksummed payload |
| `manifest.json` | Kiri | The contract (§2). Untrusted until validated (§2.4) and provenance-checked (§8) |
| `.staging/<id>/` | Kiri during capture | Incomplete by definition; invisible to readers; GC-eligible (§7) |

`<checkpoints-root>` placement is a registry decision (§7.3): under the
daemon data directory on the producing host (Linux: the agent data tree,
e.g. `/var/lib/kiri` or the chosen storage folder's `agent/` — the same
trees that hold layers/containers/volumes today). Nothing in the manifest
records this root or any host path.

### 3.2 Path rules **[Implemented]**

- The manifest contains **artifact-relative paths only**. They are
  POSIX-style (`/`-separated), never absolute, never host paths.
- A valid artifact-relative path: non-empty; ≤512 chars; ≤8 components;
  every component `[A-Za-z0-9._-]`, not `"."` or `".."`, not empty; no
  backslash, NUL or control characters; no leading `/`.
- Confinement by prefix: the CRIU directory is exactly `criu`; the rootfs
  archive is under `rootfs/`; captured payloads are under `external/`.
  A path cannot escape its component by construction.
- Filesystem validation (`validate_artifact_tree`) additionally requires,
  for an existing artifact root: the root canonicalizes; no component of
  any payload path (including the file itself) is a symlink; the
  canonicalized payload stays under the canonical root; each file payload
  exists as a regular file with exactly the recorded size. This is a
  point-in-time check — it does not close the TOCTOU window between
  validation and use. A capture/restore implementation must open payloads
  without following symlinks (the `copyNoFollow`/openat discipline) and
  re-validate sizes/checksums at open; that mechanism is deferred (§9).
- `mount_target` is **not** a host path: it is the container-internal
  destination (`/etc/hosts`, …), validated as absolute, bounded, with no
  `..` or empty components. It selects where a runtime-chosen source is
  bound *inside* the destination container. It never selects a host source.

---

## 4. External-resource model

### 4.1 Descriptor shape **[Implemented]**

Each entry of `resources` is a `ResourceDescriptor`:

```json
{
  "id": "etc-hosts",
  "kind": "etc_hosts",
  "required": true,
  "disposition": "captured_in_artifact",
  "payload": {"path": "external/etc-hosts", "size_bytes": 123,
              "checksum": {"algorithm": "sha256", "digest_hex": "…"}},
  "mount_target": "/etc/hosts",
  "criu_label": "hosts"
}
```

- `id` — stable within the artifact, unique, charset
  `[A-Za-z0-9_-]`, ≤64 chars. Kiri-assigned at capture; meaningless
  outside the artifact.
- `kind` — one of the typed `ResourceKind` values (§4.3). Unknown kinds
  fail deserialization: a v1 reader must never guess at a future resource.
- `required` — restore cannot proceed without this resource being
  satisfied (by capture, recreation, or runtime supply, per disposition).
- `disposition` — `captured_in_artifact` (payload present, checksummed),
  `captured_by_criu` (inside `criu/` images; no separate payload),
  `recreated_by_runtime` (fresh resource made by Kiri at restore), or
  `external_must_supply` (runtime supplies it from destination spec at
  restore). `payload` is present **iff** `captured_in_artifact`.
- `payload` — artifact-relative reference + size + checksum (§3.2, §5.1).
- `mount_target` — container-internal destination when the resource is
  mounted in (§3.2); absent for pipes/namespaces/cgroups.
- `criu_label` — opaque CRIU mapping label as used at capture (e.g. the
  `hosts` in `mnt[hosts]:…` **[M2.12]**), charset `[A-Za-z0-9._:\[\]-]`,
  ≤64 chars, never a path. **A CRIU label/cookie, mount id, or inode is an
  identifier for a mapping operation at capture/restore time. It is not a
  trusted host path, not a stable Kiri identity, and never authority to
  access host resources.** M2.12's `--init` variant showed `file[]` keys
  embedding CRIU-internal sequential mount ids that must be recomputed per
  dump **[M2.12]** — exactly why labels are recorded as (untrusted) hints
  for re-derivation, while the *source* each label binds to at restore is
  chosen by Kiri (§8.2).

### 4.2 The three Kiri-managed `/etc` resources

At container start the agent writes `hostname`, `hosts`, `resolv.conf`
under `/run/kiri/<container-id>/` on the agent host and bind-mounts them
into the container rootfs (`crates/kiri-init/src/linux/container.rs`:
`write_etc_files…`, `/run/kiri` handling around lines 769, 1956–2039).
They are **external to the overlay upperdir** — M2.12 found the upperdir
containing only 0-byte placeholders while the real contents lived in the
bind sources **[M2.12]**, and CRIU dump fails without external mappings
for exactly these three mounts **[M2.12]**. They therefore get explicit
semantics, distinct from both the upperdir snapshot and arbitrary binds:

| Kind | Container target | Disposition | Capture (future) | Restore (future) | Preparer / CRIU supply |
|---|---|---|---|---|---|
| `etc_hostname` | `/etc/hostname` | captured_in_artifact, required | Copy `/run/kiri/<id>/hostname` into `external/etc-hostname` at the consistency point; checksum it | Runtime writes the verified payload to the *new* container's runtime dir and binds it to `/etc/hostname`; CRIU gets a fresh `mnt[<label>]` mapping to that runtime-chosen source | Agent prepares files + bind; daemon/agent supplies mapping |
| `etc_hosts` | `/etc/hosts` | captured_in_artifact, required | Same pattern (`hosts`) | Same pattern | Same |
| `etc_resolv_conf` | `/etc/resolv.conf` | captured_in_artifact, required | Same pattern (`resolv.conf`) | Same pattern | Same |

Why captured rather than regenerated from destination spec: their contents
at capture embody the original container's hostname, `--add-host` entries,
links, and (for `resolv.conf`) the DNS configuration and any post-start
rewrites (e.g. embedded-DNS rewrites when joining a user network
(`container.rs:2254ff`)). Regenerating them would silently change workload
state. Why not left to CRIU: CRIU external mounts only *reference* a
source; the contents are Kiri-managed files outside the upperdir and
outside the dump tree. The runtime-chosen staging dir at restore is new
runtime state, never a path taken from the artifact.

(One exception in current Kiri: build steps (`STEP`) never bind
`/etc/hostname` (`container.rs:2028`). Build-step containers are not
checkpoint candidates in any case; v1 capture eligibility (§6) admits only
standalone containers, whose agent always binds all three.)

### 4.3 Full typed inventory

`ResourceKind` values, with v1 support stated honestly. **Support** means
the M2.13 eligibility policy (§6) allows it; **Represented, rejected**
means the type exists so inventories are complete and validation can be
tested, but eligibility rejects it in v1.

| Kind | Required? | Disposition(s) allowed structurally | Owner prepares / supplies to CRIU | v1 |
|---|---|---|---|---|
| `etc_hostname`, `etc_hosts`, `etc_resolv_conf` | yes (all three, exactly once) | captured_in_artifact only | Agent / agent+daemon (§4.2) | **Support** |
| `stdout_pipe`, `stderr_pipe` | capture sets required=true for non-TTY; structural validator does not force | recreated_by_runtime only | Agent holds read ends (`Process.stdout/stderr`, pipes from `stdio()`); at restore the agent creates fresh pipes and supplies write ends via CRIU inherit-fd keyed by dumped pipe identity **[M2.12]** | **Support** |
| `stdin_pipe` | configuration-dependent (`open_stdin`) | recreated_by_runtime only | Agent (`Process.stdin`); `/dev/null` case needs no mapping **[M2.12]** | **Support** (when not open, may be absent) |
| `tty` | no | recreated_by_runtime only | Agent holds PTY master (child opens pty, sends master by fd-passing) | **Represented, rejected** (§6) — experimentally possible via CLI+console external + inherit-fd, production needs the RPC path **[M2.12]** |
| `dev_console` | no | recreated_by_runtime only | Agent-side `/dev/console` bind to the pty slave | **Represented, rejected** with TTY |
| `bind_mount` | no (must be absent) | external_must_supply only, mount_target required | Runtime re-binds from *destination* spec; CRIU mapping built by Kiri per mount | **Represented, rejected** in v1 eligibility (CRIU-feasible **[M2.12]**, but source-selection is the CVE-2026-119614 surface; deferred, §9) |
| `volume` | no (must be absent) | external_must_supply only, mount_target required | Same as bind (named/anonymous volumes are host/agent paths, never artifact content) | **Represented, rejected** |
| `tmpfs` (incl. `/dev/shm`, `/run`) | no | captured_by_criu only | CRIU captures tmpfs regular-file contents in its images **[M2.12]** (`/dev/shm` variant passed) | **Support** for runtime-created tmpfs (§6.2); user `--tmpfs` mounts are classified unknown by a v1 adapter and rejected |
| `init_host_file` | no (must be absent) | external_must_supply only | Host files mapped for the `--init` supervisor binary/libs | **Represented, rejected** — M2.12 needed per-file `file[mnt_id:inode]` externals with recomputed internal ids **[M2.12]**; v1 rejects `--init` outright |
| `namespace_reference` | no | captured_by_criu only | CRIU images record namespace identity; restore joins/creates per §8 | **Support** as inventory (ownership rules in §4.4/§6) |
| `cgroup_identity` | no | recreated_by_runtime only | Agent owns cgroups (`cgroup.rs`); CRIU soft mode in M2.12 put restored tasks in the *original* cgroup **[M2.12]** — production must pre-create the destination cgroup and manage placement | **Support** as inventory |
| `network_state` | no | captured_by_criu only | CRIU socket state in images; netns itself external (§4.4). TCP-established worked loopback-only in M2.12 with a no-op lock hook **[M2.12]**; no network lock is implemented | **Support** as inventory for the standalone shape; established-TCP preservation is **not** claimed (§9) |
| `file_lock` | no | captured_by_criu only | CRIU `filelocks.img` with `--file-locks` both sides **[M2.12]** | **Represented, rejected** in v1 eligibility (cross-container lock holders break its precondition; M2.11 §5.2) — the *kind* exists for inventory completeness |
| `device` | no (must be absent) | external_must_supply only | — | **Represented, rejected** |

Any kind outside this table fails parsing. Any *instance* whose kind the
eligibility adapter cannot classify must be reported as an unknown
resource (§6) and rejected — the evaluator never infers safety from an
unrecognized shape.

### 4.4 Namespace inventory

`namespaces` records, per namespace type, an `ownership` claim
(`own` | `shared` | `host` | `joined` | `unknown`) and an optional
`criu_label`. This is a *claim by the capturing runtime*, validated
structurally (known enum, label charset) but only *believed* for restore
when produced by this daemon instance (§8: provenance is what makes the
claim admissible at all; a foreign artifact's ownership claims are
attacker input). Eligibility (§6) separately requires
own-pid/net/ipc for v1 — the inventory exists so a future restore can
compare capture-time shape against destination shape, and so ineligible
shapes are representable and testable rather than unparseable.

---

## 5. Rootfs snapshot metadata **[Implemented types; capture Specified]**

`RootfsSnapshot`:

| Field | Meaning |
|---|---|
| `snapshot_format` | `"upper-tar-v1"` in format 1. Named, versioned, structurally checked against the known set — a future format (`upper-tar-v2`, snapshotter-native, …) is a manifest version bump if readers must distinguish handling |
| `upper_archive` | `PayloadDescriptor` for `rootfs/upper.tar` (path under `rootfs/`, size, sha256) |
| `lower_layer_digests` | Ordered digests of the image layers the snapshot was taken over; must exactly equal `image.layers[].digest` in order (structural cross-check, §2.4). This pins the snapshot to the image/layer identity it diffs against without trusting any host path: the agent's mount records lowers as unpacked layer dirs top-first deduped (`mount_rootfs_opts_labeled`, `container.rs:1279ff`), and M2.12 noted the live mount's bare-hash lowerdir name is not directly reusable **[M2.12]** — digests are the stable identity, host layout is re-derived at restore |
| `capabilities` | What the snapshot tool preserved at capture: `{xattrs, hardlinks, sparse, symlinks, whiteouts, numeric_owners}` booleans. Recorded as *claims to verify*, not assumptions: e.g. the agent's layer tooling already cares about `trusted.overlay.*` xattrs on unpack (M2.11 §6.2); a restore that cannot preserve a claimed capability must reject rather than silently degrade |

Snapshot semantics and limits, stated plainly:

- The snapshot is of the overlay **upperdir only**
  (`<containers>/<id>/upper` in the agent's tree), taken at the recorded
  consistency point. M2.12 proved two usable points — `post-dump` action
  hook while the tree is ptrace-seized, and after a `--leave-stopped`
  dump **[M2.12]** — and proved that in `--freeze-cgroup` mode the cgroup
  is already thawed at `post-dump` while the seize still holds it
  **[M2.12]**. A capture design must key off the seize window or
  leave-stopped, never assume "cgroup frozen" at hook time. Which point
  production capture uses is deferred (§9); the manifest records whichever
  was used so restore/GC can reason about it.
- `/etc/hostname|hosts|resolv.conf` are **not in the upperdir** in any
  usable form (placeholders only **[M2.12]**) and are handled solely via
  §4.2. A rootfs snapshot without the three external payloads is invalid
  (structural rule), by design.
- Overlay whiteouts, opaque dirs, hardlinks, sparse files, xattrs and
  numeric ownership are *capability claims per snapshot*, because
  preservation depends on the archiving tool/flags used at capture
  (M2.12 used `tar --acls --xattrs --sparse --numeric-owner` **[M2.12]**).
  Format 1 does not mandate tar; it mandates that whatever was used is
  recorded and was checksummed.
- **Performance is unproven.** M2.12 snapshotted a near-empty upperdir
  (20,480 bytes) **[M2.12]**. No claim is made about realistic upperdir
  size, copy cost while frozen, or quota behaviour; §7.4/§9 carry this as
  an open risk for the capture milestone, including the
  divergent-copy rule: restore must build its rootfs from the snapshot
  copy, never mount the live original upperdir.
- The lower layers themselves are image content (content-addressed blobs
  in the image Store, `crates/kiri-image/src/store.rs`), referenced by
  digest — never copied into the artifact, and never selected by a path
  from the manifest. If a lower layer is absent at restore, restore fails;
  the checker in the image store already judges blobs by their own digest
  (§7.3).

### 5.1 Integrity representation **[Implemented]**

Every Kiri-managed payload (`PayloadDescriptor`) carries:

- `size_bytes` — exact byte length;
- `checksum.algorithm` — `sha256` (the only format-1 algorithm; unknown
  algorithms fail parsing);
- `checksum.digest_hex` — 64 lowercase hex sha256 of the payload bytes.

SHA-256 via the existing `sha2` dependency (already used across
`crates/kiri` and by the image store's `sha256_digest`) — **no new
dependency**. Helpers `sha256_hex(bytes)` are provided for capture/verify
callers.

Scope and limits, explicitly:

- **Format 2 closes the format-1 gap:** `criu_images.files[]` records
  every CRIU image's artifact-relative path (under `criu/`, strictly
  ascending, no duplicates/escapes), size, and streaming SHA-256,
  with aggregate count/size cross-checked structurally. Registry
  verification requires exact set equality between the recorded
  inventory and the directory (no added/removed image passes) plus a
  per-file streaming hash. Aggregate fields alone are never sufficient
  verification in v2.
- The `criu/` directory has **no per-file checksum list in format 1**:
  CRIU owns that file set, and a canonical tree-digest (ordering,
  inclusion rules) needs capture-time design. Format 1 records directory
  total size + file count as advisory cross-checks only. This is a known
  integrity gap, carried to §9 — it is *not* papered over by inventing a
  digest the capture milestone cannot reproduce.
- The manifest cannot contain its own digest. The registry/inventory
  layer computes `manifest_sha256_hex` over the exact manifest bytes and
  stores it in the `RegistryRecord` (§7.1) — integrity of the manifest
  itself is an external, registry-side binding, which is also why
  provenance (same-instance) matters more than any in-band digest.
- **A checksum detects accidental corruption. It does not authenticate
  anything.** Anyone who can write an artifact can recompute its
  checksums. Integrity (bytes match their recorded digest), provenance
  (this daemon instance produced it), authenticity (it has not been
  tampered with since), and authorization to restore (destination policy
  allows *this* workload to run *here*) are four different properties
  (§8.1). No signing/key-management system is introduced in M2.13; if one
  is ever needed it is a separate design with its own review.

---

## 6. Eligibility policy (v1) **[Implemented evaluator]**

### 6.1 Shape of the evaluator

`checkpoint_eligibility.rs` is a **pure** function over typed facts:
no CRIU, no Engine/agent access, no I/O, no clock.

```text
EligibilityFacts ──evaluate()──▶ EligibilityOutcome { eligible, reasons: Vec<RejectReason> }
```

Facts are deliberately tri-state where reality is tri-state
(`FactBool::{Yes, No, Unknown}`, `SessionPresence::{Present,
AbsentProven, Unknown}`): "not observed" is a different value from
"proven absent", and the evaluator fails closed on `Unknown`. All
applicable rejection reasons are collected (fixed evaluation order,
duplicates collapsed), so callers and tests see the full set, never a
single generic "not eligible". Each `RejectReason` has a stable
snake_case `code()` for later API/error mapping:

`unsupported_lifecycle_state`, `active_exec_session`,
`active_attach_session`, `incomplete_process_ownership`,
`shared_namespace`, `host_namespace`, `unknown_namespace_ownership`,
`unsupported_tty`, `unsupported_init_supervisor`,
`unsupported_bind_mount`, `unsupported_volume`, `unsupported_device`,
`unsupported_external_resource`, `unsupported_criu_version`,
`criu_feature_unavailable`, `kernel_prerequisites_unavailable`,
`unsupported_architecture`, `invalid_runtime_metadata`.

### 6.2 v1 policy table

| Runtime feature | v1 policy |
|---|---|
| Running standalone container | Allow, subject to all other checks |
| Own PID namespace | Required |
| Own network namespace | Required |
| Own IPC namespace | Required (`own_shareable` IPC — owned, but joinable by others, so sole ownership is unproven — is rejected as shared) |
| Kiri-managed standard `/etc` mounts | Allow, via §4.2 external-resource handling |
| Runtime-created tmpfs (`/dev/shm`, `/run`, … + CRIU-captured content) | Allow — *clarification, not loosening:* the agent creates these for every container (including the M2.12 baseline); rejecting their mere presence would make eligibility unsatisfiable for real containers, and CRIU captures their contents **[M2.12]**. User-specified `--tmpfs` mounts are reported `unknown` by a v1 adapter and rejected |
| Active Exec session | **Reject** (§6.3) |
| Active Attach session | **Reject** (§6.3) |
| TTY/PTY | Reject initially |
| `--init` | Reject initially |
| Arbitrary bind mounts | Reject initially |
| Volumes | Reject |
| Host PID/network/IPC namespaces | Reject |
| Devices/GPU | Reject |
| Shared/pause-owned namespaces (incl. CRI pod workloads, whose net/IPC are pause-owned) | Reject |
| Stopped, paused, restarting, starting, stopping, unknown lifecycle | Reject (only `Running` passes) |
| Unknown mount/resource type | Reject |
| Unknown/incomplete process ownership | Reject |
| Unsupported kernel or CRIU version | Reject (§6.4) |

Consequence worth stating plainly: **v1 eligibility describes the M2.12
standalone shape only.** A normal CRI pod workload (pause-owned net/IPC)
is ineligible until a pod-shaped milestone exists; this evaluator must not
be wired to `CheckpointContainer` for pod containers without that work.

### 6.3 Exec/Attach: what current Kiri can and cannot prove

Reconnaissance findings at HEAD:

- **Exec (Engine side): countable, not stable.** The Engine keeps every
  exec instance in `State.execs: HashMap<String, Exec>`
  (`engine.rs:2127ff`, `Exec` at `:1615`) under the single engine
  `Mutex<State>`; `running_execs(container_id)` counts `running` execs
  under that lock (`engine.rs:10130`). The agent likewise tracks each exec
  as a direct child in its `procs` map with `Process.container = Some(id)`
  (`agent.rs` `Proc`, `container.rs:76ff`). So "no exec is running *right
  now*" is provable. **Stability is not:** nothing prevents a new exec
  from being admitted between an eligibility check and a freeze — there
  is no checkpoint admission gate, per-container lifecycle serialization
  covers only start/stop/remove (`Container.lifecycle`,
  `engine.rs:1280`), and `TryStart`/exec paths do not consult any
  checkpoint state.
- **Attach: two paths, one uncountable from outside.** CRI bounded attach
  subscriptions are registered per-container (`bounded_attached`,
  `engine.rs:1351`) with a `bounded_attach_count` accessor
  (`engine.rs:8198`) and a global admission-permit counter. Docker attach
  subscribers live in `Container.attached: Vec<Sender<…>>`
  (`engine.rs:1346`) with **no count accessor** and an unbounded,
  fire-and-forget registration (`Engine::attach`, `engine.rs:8069`);
  pruning happens lazily on output. An adapter outside the Engine cannot
  prove Docker attach absence today; an adapter inside would still face
  the same race as exec.
- **Why it matters:** M2.12 proved CRIU **silently excludes an active exec
  process while exiting 0** **[M2.12]**. A successful dump is therefore
  not evidence of a complete tree, and eligibility is the only line of
  defence. Active Attach is rejected by policy conservatism (M2.12 did
  not independently validate it), not by a known failure.

Required future mechanism **[Specified, not implemented]** — an eligibility
answer is only meaningful if it remains true until capture begins. The
capture milestone must provide, before any real checkpoint:

1. a per-container **checkpoint admission gate** held under the same
   locks that admit exec/attach/start (the Engine `State` lock, and the
   CRI per-sandbox lock `sandbox_lock`, `runtime.rs:329`, where CRI
   admission is concerned), denying new exec/attach (and lifecycle
   transitions) for the gated container from eligibility check until
   freeze completes or the gate is released on every error path;
2. session facts sampled **under** that gate (`AbsentProven` only means
   "absent, and admission closed"), with the agent-side `procs` ownership
   cross-checked (Engine exec count *and* agent `Process.container`
   entries agree);
3. fail-closed behaviour on any disagreement or unavailable source.

The evaluator models this directly: `admission_stable: FactBool` must be
`Yes`, and exec/attach `Unknown` collapses to
`incomplete_process_ownership`. **No adapter written against today's
Engine/agent can honestly produce an eligible verdict** (`admission_stable`
is `Unknown`, Docker-attach absence is `Unknown`) — that is the correct
outcome for M2.13, not a bug. The allowed-case tests construct the future
gated facts synthetically.

### 6.4 CRIU and kernel prerequisites

- **CRIU version floor 4.3.1** (`MIN_CRIU_VERSION`), both for capture
  eligibility and manifest compatibility (§2.3). Reason: the
  external-mount security advisory fixed in 4.3.1 **[M2.12]**. The
  constant is documented as *current floor, revisable upward*; no code
  may claim 4.3.1 is permanently sufficient.
- **Version is not capability.** `CriuFacts` separately requires:
  `check_passed = Yes` (the `criu check` gate — M2.12: `Looks good`,
  with a libnftables warning **[M2.12]**), `external_mounts = Yes`,
  `inherit_fd_restore = Yes`, and **at least one** collection mechanism
  (`ptrace_collection` or `freeze_cgroup_collection`) = `Yes` — both
  mechanisms worked in M2.12 and a host/kernel may offer only one.
  Missing version ⇒ `unsupported_criu_version`; any failed/unknown
  capability ⇒ `criu_feature_unavailable`. M2.13 runs no CRIU command;
  a future prober must fill these facts by actually probing.
- **Kernel:** `checkpoint_restore = Yes`, cgroup v2 present
  (`cgroup_v2 = Yes`), non-empty release string, architecture in
  `{x86_64, aarch64}`. Failures map to
  `kernel_prerequisites_unavailable` / `unsupported_architecture` /
  `invalid_runtime_metadata` respectively. Kiri-on-Linux already requires
  root and cgroup v2 in practice; CRIU additionally needs ptrace access
  and (for seccomp-filtered workloads, i.e. every Kiri container) a
  `CAP_SYS_ADMIN`-in-init-userns, unfiltered CRIU process (M2.11 §5.1) —
  a provisioning requirement for the capture milestone, recorded here so
  eligibility is never mistaken for host readiness. macOS/VM and
  rootless checkpointing remain out of scope (M2.11 §3.9, §9).

### 6.5 Restore-eligibility policy for format v2 (M2.18) **[Implemented evaluator]**

Distinct from the capture-admission evaluator (§6.1–§6.4, unchanged):
this pure evaluator runs over *recorded v2 facts* and its verdict is
persisted (§2.11). Initial subset — all must hold: format v2;
standalone container with own pid/net/ipc namespaces; explicit
`network_mode=none` with own netns, loopback-only shape and proven
no-established-TCP; no TTY; stdin `dev_null`/`closed`; proven stdout/
stderr pipe inodes; no binds/volumes/devices/`--init`/privileged;
`file_locks=absent_proven`; complete security facts; complete spec
metadata; complete per-file CRIU checksums (structural); supported
architecture/cgroup-v2/CRIU floor. Stable reason codes (fixed
evaluation order, complete set): `shared_namespace`, `host_namespace`,
`unknown_namespace_ownership`, `unsupported_network_mode`,
`unknown_network_shape`, `established_tcp_present`,
`established_tcp_unknown`, `unsupported_tty`, `unsupported_stdin`,
`unsupported_stdout_pipe_identity`, `unsupported_stderr_pipe_identity`,
`unsupported_bind_mount`, `unsupported_volume`, `unsupported_device`,
`unsupported_init_supervisor`, `privileged_container`,
`file_locks_present`, `file_locks_unknown`,
`incomplete_security_facts`, `incomplete_spec_metadata`,
`unsupported_architecture`, `unsupported_cgroup_mode`,
`unsupported_criu_version`. V1 artifacts have no verdict: a future
restore rejects them with `restore_format_unsupported` before CRIU.

---

## 7. Registry: lifecycle, publication, and architecture decision

The persistent registry is **[Specified]**; M2.13 implements only its data
model (`ArtifactState`, legal transitions, `RegistryRecord`). No directory
is created, no index is written, no GC runs.

### 7.1 States and transitions **[Implemented model]**

```text
Preparing ──▶ Complete ──▶ Deleting ──▶ (removed)
    │            │
    ├──▶ Failed  ├──▶ Corrupt ──▶ Deleting
    └──────▶ Deleting ◀──────────────┘
```

Legal transitions (`ArtifactState::can_transition_to`, tested
exhaustively):

| From | To | Meaning |
|---|---|---|
| Preparing | Complete | All payloads + manifest complete, checksummed, synced; published (§7.2) |
| Preparing | Failed | Capture abandoned/errored before publication |
| Preparing | Deleting | Cleanup of a staging artifact |
| Complete | Deleting | Reader-visible artifact being removed |
| Complete | Corrupt | Post-publication damage detected (scan/verify) |
| Failed | Deleting | Cleanup |
| Corrupt | Deleting | Cleanup |

Everything else is illegal — notably `Failed → Complete` (a failed capture
can never be published after the fact; re-capture under a new id),
`Corrupt → Complete` (damage is never healed by fiat), `Deleting → *`
(deletion is terminal; the record disappears with the directory), and any
`* → Preparing` except creation itself. `RegistryRecord {checkpoint_id,
state, manifest_sha256_hex}` is the index-entry model: the sha256 over the
exact `manifest.json` bytes (§5.1), recorded by whoever publishes/scans.

### 7.2 Publication, atomicity, recovery

Following the established Kiri pattern (whole-file tmp+rename for
`containers.json`/`sandboxes.json` via `kiri_image::jsonfile::replace`,
blob staging `tmp/` → rename for the image store, dir sync after rename):

1. Capture writes into `.staging/<checkpoint-id>/` (invisible location,
   `0700`), manifest `state = preparing` written last-but-one.
2. Every payload is written, checksummed, and `sync_all`-ed; then the
   manifest is finalized (`state = complete`, sizes/digests filled),
   written, synced; then the staging **directory** is synced.
3. **Publication is one atomic rename** `.staging/<id>` →
   `<checkpoints-root>/<id>` on the same filesystem, followed by a sync of
   the parent directory. Readers only ever scan the committed root, so a
   reader sees either no artifact or a complete one — never a partial.
   There is no "committed but manifest not yet written" window.
4. Only after the rename is durable may the capture report success. A
   crash before the rename leaves only `.staging/` debris; after it, a
   complete artifact. (`jsonfile::Durable::Now` is the existing primitive
   for the file-level half of this; the directory rename+sync is the
   store's established blob pattern, `store.rs` `sync_blobs`.)

Daemon-restart recovery **[Specified]**: scan the committed root (below);
for each `<id>/manifest.json`: parse strictly, validate structurally,
verify `state == complete`, verify payload presence/sizes/checksums and
`validate_artifact_tree`. Outcomes: fully valid → visible; parse/validation
failure, wrong state, missing/short/checksum-mismatching payload → the
artifact is **Corrupt** (never silently dropped, never repaired by
rewriting — salvage discipline: the evidence stays, diagnostics are
reported, mirroring `sandboxes.json.corrupt-*` handling; §7.3).
`.staging/` contents at boot are by definition incomplete → Failed →
eligible for GC. A committed directory without a manifest, or a manifest
whose `checkpoint_id` ≠ directory name (registry must not use the id as a
path blindly, §2.1), is Corrupt.

Deletion vs concurrent readers **[Specified]**: deletion is
mark-`Deleting` → rename the directory into a trash/staging name (atomic
unpublish) → remove tree → sync parent. Readers that already opened
payloads keep working on POSIX (unlinked-but-open files); readers that
open after the unpublish rename fail cleanly as "no such artifact". No
reader may be handed a half-deleted tree: the rename is the only
visibility transition, in both directions.

### 7.3 Decision: derived registry (scan committed manifests), no index file in v1

**Recommendation: the registry is derived by scanning committed artifact
directories; there is no separate index/checkpoints.json in v1.**

Rationale, grounded in existing architecture:

- Kiri's durable stores are whole-file JSON (`containers.json`,
  `sandboxes.json`, `volumes.json`) guarded by in-process mutexes
  (`Engine.saving`, `PodSandboxStore` under `Arc<Mutex<…>>`,
  `INDEX_LOCK` in the image store). Those files are *lists being mutated
  constantly*. Checkpoint artifacts are the opposite shape: immutable once
  published, created rarely, ~RSS-sized each. An index file would add a
  second source of truth that can disagree with the directories (the
  exact failure `sandboxes.json` corruption-salvage exists to handle),
  with lock/serialization concerns a scan does not have at this scale
  (human-admin/forensic artifacts: handfuls, not thousands).
- The manifest is self-describing (§2): everything list/show/verify
  needs is in it, plus the externally computed manifest digest recorded
  where? — in the scan result (`RegistryRecord`), recomputed at scan
  time from the exact bytes. Provenance (§8) compares
  `origin_instance_id` — also in the manifest.
- Trade-off accepted: listing is O(artifacts × payloads) if full checksum
  verification is included. Mitigation: two-tier scan — cheap tier
  (parse + structural validate + presence/size) for listing, full tier
  (checksums) on restore/open and on demand. The image store's `check()`
  already uses this shape (stat/stamp first, rehash only changed blobs).
- If artifact counts ever justify it, an index can be added later as a
  *cache* keyed by `manifest_sha256_hex`, rebuildable from the scan —
  never as the record. The `RegistryRecord` type models that future entry
  now, without committing to storing it.

Lifecycle ownership: a daemon-side checkpoint store component (future
milestone) owns the root, the staging area, publication, listing,
deletion and GC. The Engine/agent never own artifacts (the agent is
authoritative only for *running* processes, M2.11 §3.8); the CRI layer
is the first consumer and the natural home of the module
(`daemon/cri/checkpoint.rs` in M2.13 — see §10 note on placement).

### 7.4 Concurrency, references, GC, quotas, failure behaviour

**[Specified — answers to the registry questions]**

1. *Where artifacts live:* `<checkpoints-root>/<checkpoint-id>/` under the
   daemon data/agent tree (§3.1), `0700` dirs / `0600` files (artifacts
   are plaintext memory, §8).
2. *Owner:* the future daemon checkpoint store; CRI RPCs (later) call it.
3. *Index vs scan:* scan-derived (§7.3).
4. *Concurrency:* one store mutex (the established `Mutex<()>` +
   `Arc<Mutex<Store>>` pattern) serializes create-publish/list/delete
   *decisions*; payload streaming itself happens outside the lock against
   the staging dir, publication is the single rename under the lock.
   Per-artifact, `Deleting` is claimed under the lock before the unpublish
   rename, so two deleters cannot both claim one artifact.
5. *Atomic publication:* §7.2 steps 1–4.
6. *Restart/incomplete recovery:* §7.2 scan outcomes; staging → Failed/GC.
7. *References vs deletion:* v1 has no long-lived in-daemon references to
   artifacts (restore opens, verifies, and consumes promptly). A future
   restore in progress must increment an in-memory refcount/pin under the
   store lock *before* unpublish is allowed to proceed past the rename
   step; deletion of a pinned artifact waits or fails with Conflict —
   never deletes under a running restore. On-disk, the rename-unpublish
   (§7.2) bounds the race for external readers.
8. *Safe GC:* GC may delete only (a) `.staging/` trees older than the
   current boot (a live capture owns its staging dir; a crashed daemon's
   staging is dead — use boot-scoped staging names or a store-held set of
   in-flight ids so "older than boot" is decidable), and (b) artifacts in
   Failed/Corrupt/Deleting states *claimed under the store lock*.
   `Complete` artifacts are never GC'd implicitly (retention is the
   operator's decision, as with kubelet checkpoints, M2.11 §6.3) — the
   image store's equivalent is `prune_layers`'s refuse-when-damaged rule
   (`engine.rs:5727ff`, `keeps_everything`): **when the registry scan is
   damaged, GC deletes nothing.**
9. *Disk/retention limits:* enforced at capture start and during staging
   writes: refuse capture when free space < (projected need + headroom,
   along the lines of `storage.rs::check_with`'s needed+headroom
   computation), and abort+clean staging on write failure (ENOSPC) —
   never publish a truncated artifact to "make progress". A configured
   retention/count policy is an operator decision for the capture
   milestone; the *mechanism* (refusal, cleanup, no implicit deletion of
   Complete artifacts) is fixed here.
10. *Storage-full / partial-corruption failure behaviour:* capture fails
    honestly, staging is removed or left Failed for GC, the source
    container is thawed (capture-milestone duty); a partially corrupt
    *committed* artifact becomes Corrupt on scan/verify, is excluded from
    listing-as-valid and from restore, and its evidence is preserved for
    diagnosis (salvage discipline). No silent repair, no silent drop.

---

## 8. Security model and trust boundaries

### 8.1 Four properties that must not be conflated

| Property | Meaning | Provided by (v1 design) |
|---|---|---|
| Integrity | Payload bytes match recorded size+sha256 | Checksums (§5.1) — detects accidents and *detectable* tampering |
| Provenance | This daemon instance produced the artifact | Artifact lives under this daemon's private root + `origin_instance_id` in a validated manifest + registry scan binding (§7) |
| Authenticity | Artifact is bit-identical to what was produced, against an active attacker with write access | **Not provided.** Checksums are recomputable by an attacker; no signing in M2.13 (§5.1). The defence is filesystem custody (`0700`/`0600`, root-owned tree) plus same-instance provenance — an attacker who can write the root as root has already won against much else |
| Authorization to restore | *This* workload may run *here*, under *destination* policy | Restore-time security-context contract (§8.3) — **not yet implemented**, mandatory before any restore surface |

An artifact id proves nothing; a checksum proves nothing about origin.
`checkpoint_id` opacity is anti-enumeration hygiene, not trust.

### 8.2 Artifact trust rules (v1) **[Specified; structural half Implemented]**

- Artifacts are **local to the originating Kiri instance** in v1.
  `origin_instance_id` mismatch ⇒ not restore-eligible (§2.3). Cross-host
  transport/restore is out of scope.
- Filesystem custody: checkpoint root `0700`, artifact dirs `0700`,
  payloads/manifest `0600`, owned by the daemon's uid (root on Linux,
  Kiri's existing posture). The image store and `/var/lib/kiri` trees
  already enforce this discipline; checkpoint storage inherits it.
- Manifest-supplied paths never select host resources (§3.2, §4.1).
  External mount *sources* at restore are selected by Kiri from trusted
  runtime state (destination spec + freshly staged payload copies), the
  destination-side counterpart of the CVE-2026-119614 lesson: CRIU 4.3.1+
  + runtime-side key validation **[M2.12]**. CRIU labels/cookies/inodes
  from images are validated for shape and then used only as mapping keys
  for sources Kiri itself chose.
- Corrupt/incomplete artifacts (§7.2 outcomes) are never restore-eligible.
  Verification (structural + compatibility + tree + checksums) runs at
  open-for-restore time, not merely at scan time.
- Checkpoint contents are plaintext process memory: credentials, tokens,
  keys. Treat every artifact as secret-bearing regardless of the
  workload. Forensic export (the KEP-2008 tar use-case) is an operator
  action outside Kiri's custody once exported — document that at the
  future API surface, do not pretend otherwise.

### 8.3 Restore security contract (mandatory future checks) **[Specified]**

Restoring a process's state is not authorizing it to run. CRIU restores
the checkpoint's credentials/capabilities/seccomp/LSM state from the
image (M2.11 §5.2, §8.3; the 2026 containerd/CRI-O advisories are the
cautionary tale). Before any restore surface ships, the implementation
must enforce, by *rejection* on mismatch (never by silently adopting
image values over destination policy):

- UID/GID set equality between image-recorded creds and destination spec;
- capability bounding/effective set compatibility (no privilege gain);
- seccomp profile compatibility; AppArmor/SELinux (LSM) profile existence
  and equality on the destination;
- `no_new_privs` and related security settings not weakened vs destination;
- namespace isolation: destination namespaces are the ones §6 admitted
  (no host/shared substitution), cgroup is a fresh destination cgroup
  with destination limits (not the captured path string);
- every external mount source: ownership/permissions checked, source
  selected by Kiri (§8.2), read-only where the destination spec says so;
- CRIU host version ≥ current security floor (§2.3) and `criu check`
  passing at restore time;
- provenance: same-instance artifact, registry-visible, checksum-verified;
- container/image identity (§2.3.5): destination image/layers match the
  manifest's recorded digests.

How image-side security metadata is obtained at restore time (recorded at
capture vs decoded from CRIU images, e.g. `crit` output) is itself a trust
decision — recorded metadata is only as good as provenance, decoded
metadata is only as good as the CRIU version floor. Deferred to the
restore milestone (§9); M2.13 takes no position beyond "both, cross-checked,
mismatch rejects" being the safe default.

---

### 9.1 Mandatory restore-adoption constraints C1–C6 (M2.17, recorded M2.18)

Accepted as binding design requirements for any future restore
implementation (evidence: `checkpoint-restore-adoption-poc-report.md`).
**M2.18 implements none of these**; recording them is the deliverable.

- **C1 — Two-stage CRIU barrier.** Post-restore is the CRIU-enforced
  abort point; a negative pre-resume response is not an abort (CRIU
  4.3.1 resumes anyway) and requires a freeze-held kill transaction
  with positive empty-tree verification.
- **C2 — Agent reaping preserves CRIU exit status** for `CLONE_PARENT`
  children; the generic waitpid map-miss discard must not silently
  drop it (pending-exit record or pidfd/`__WALL` path).
- **C3 — Guardian recovery first action is pidfd SIGSTOP**, in native
  code, on agent-loss detection.
- **C4 — Restore spawn is clone3-only** and fails closed if atomic
  pidfd creation cannot be provided (no clone2 fallback).
- **C5 — Fresh destination cgroup per restore attempt**; never reuse
  a killed/frozen destination cgroup (reused cgroups SIGKILL new
  clones on kernel 6.8).
- **C6 — Helper processes tracked by identity and pidfd**, including
  processes outside the destination cgroup; cgroup membership alone
  is cooperative containment.

---

## 9. Implementation plan for the persistent registry and capture milestone

**[Specified — this milestone implements none of it beyond the types in
§2/§4/§5/§6/§7.1.]**

Sequenced proposal for the next milestones (M2.11 roadmap Phases 1–3,
updated by M2.12 evidence):

1. **M2.14a — Admission gate + persistent registry (no dump).**
   Per-container checkpoint admission under the Engine `State` lock +
   CRI sandbox lock (§6.3) denying new exec/attach/lifecycle transitions
   while gated; Engine accessors that report exec/attach/process-ownership
   facts under the gate (including a Docker-attach count — today only
   `bounded_attach_count` exists). Checkpoint store: root/staging
   creation (`0700`), scan-based listing with two-tier verification
   (§7.3), publication rename+sync (§7.2), delete/GC per §7.4, quota
   refusal. CRIU prober: version + `criu check` + capability facts (§6.4)
   with honest `Unavailable` when absent — probing only, no dump.
   *Acceptance:* eligibility adapter fed by real Engine/agent state;
   gate provably blocks a racing exec in tests; registry survives restart
   incl. crash-mid-publish fault injection.
2. **M2.14b — Capture (`CheckpointContainer`, forensic, leave-running).**
   Agent coordination (freeze exists; add upperdir snapshot + `/etc`
   payload staging at the seize window, or daemon-direct fs ops while
   frozen — decide from M2.12's two proven points); root helper runs
   CRIU with the §4 externalisations (etc×3 mappings, inherit-fd stdio);
   manifest finalized and published per §7.2; thaw on every exit path.
   Eligible shapes only (§6.2 — standalone v1). CRI tar export wrapping
   the same directory layout for the kubelet endpoint is part of this
   milestone's surface design, not a format change.
3. **Restore milestone** (separate, after capture is boring): §8.3
   contract, `--root` runtime-prepared rootfs in a private mount
   namespace **[M2.12]**, destination cgroup pre-creation + placement,
   agent adoption of the restored tree (new `Proc`, pipe rewiring via
   inherit-fd from the agent **[M2.12]**), new container identity.
   Disabled by default behind an explicit opt-in (upstream's post-CVE
   `checkpoint_only` lesson, M2.11 §7.5).

Explicitly deferred decisions (recorded so they are not relitigated
accidentally): CRIU tree-digest canonicalisation (§5.1); privileged-mode
containers in eligibility (not in the v1 table — privileged shapes are
expected to be caught in practice by device/unknown-mount facts, but a
dedicated rule needs evidence, not instinct); TTY via RPC
`orphan_pts_master` vs CLI workaround **[M2.12]**; bind-mount/volume
support (needs the source-selection design of §8.2 built and tested);
TCP-established policy (alpha semantics are TCP-close, M2.11 §2.3);
file-locks; snapshot performance/quota at realistic upperdir sizes;
cross-host anything.

## 10. Module placement note

The M2.13 types live in `crates/kiri/src/daemon/cri/checkpoint.rs` and
`checkpoint_eligibility.rs` (Linux-only, like the rest of `cri/`). Two
reasons: (1) the first consumer is the CRI checkpoint surface and the
format is meaningless off-Linux; (2) `crates/kiri/src/daemon/mod.rs` must
not be edited in this milestone (it carries pre-existing user-owned
changes), so a `daemon/checkpoint/` module — which would require a
declaration there — is not available. If a future internal/Docker-shaped
restore surface needs the format outside `cri/`, lifting the module to
`daemon/` is a mechanical move to make then, with the owner's change to
`mod.rs` integrated. Nothing in the types depends on CRI protobufs.

## 11. What M2.12 proved, what M2.13 implements, what remains unproven

| Claim | Status |
|---|---|
| CRIU 4.3.1 dumps/restores the representative standalone Kiri tree (both collection mechanisms) with etc×3 externals, `--root` prepared rootfs, inherit-fd stdio | **[M2.12]** proven (PoC) |
| Upperdir snapshot usable from post-dump-seized window or leave-stopped | **[M2.12]** proven for near-empty upper; scale unproven |
| Active exec silently excluded by CRIU on success exit | **[M2.12]** proven — drives §6.3 |
| Manifest schema, validation, compatibility hooks, eligibility evaluator, registry-state model | **[Implemented]** M2.13 (types + unit tests; no I/O beyond test fixtures) |
| Artifact directory layout, publication, scan recovery, GC, quotas | **[Specified]** §3/§7 — no writer/reader implemented |
| Persistent registry operations (create/list/delete) | **[Specified]** §7/§9 — not implemented |
| Checkpoint capture, CRIU invocation, restore, agent adoption, cgroup adoption, log/attach rewiring | Not implemented; **[Unproven]** in Kiri (PoC used an external harness; restored PPid was guest PID 1, cgroup was the original's **[M2.12]**) |
| Pod-shaped checkpoint/restore, TTY/`--init`/binds in production, TCP preservation, snapshot performance | **[Unproven]** / deferred (§9) |

*End of specification.*
