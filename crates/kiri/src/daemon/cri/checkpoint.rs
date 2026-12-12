//! Checkpoint artifact manifest: the versioned, untrusted persistent
//! contract for one checkpoint artifact (M2.13 foundation).
//!
//! Design: `docs/native-cri/checkpoint-artifact-format.md` in this
//! repository. This module implements the manifest types, strict
//! (de)serialization, structural validation, compatibility hooks and the
//! registry-state model from that specification — nothing more. It does
//! not write artifacts, scan a registry, invoke CRIU, or talk to the
//! Engine/agent. Persistent registry operations and capture are later
//! milestones (spec §7/§9).
//!
//! Trust rules baked into the types (spec §2/§8):
//!
//! - Deserialization and validation are separate stages. Parsing a
//!   manifest proves nothing about it; [`CheckpointManifest::validate`]
//!   is pure and deterministic, [`CheckpointManifest::validate_compatibility`]
//!   compares against separately-supplied host facts, and filesystem
//!   checks live in [`CheckpointManifest::validate_artifact_tree`].
//! - Unknown format versions are rejected *before* deserialization, and
//!   no field anywhere defaults: a missing security-relevant field is an
//!   error, never a silent `Default`.
//! - The manifest carries artifact-relative payload paths only. Host
//!   paths, and CRIU mount cookies/inodes treated as authority, never
//!   appear: `criu_label` values are opaque capture-time mapping hints
//!   whose shape is validated and whose sources a restore must choose
//!   itself (spec §4.1/§8.2).
//! - Checksums detect corruption; they do not authenticate. Manifest
//!   integrity is bound externally by the registry-side sha256 over the
//!   exact manifest bytes ([`RegistryRecord`], spec §5.1).

use std::collections::HashSet;
use std::fmt;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// The only artifact format version this build reads or writes.
pub const FORMAT_VERSION: u32 = 1;

/// Largest accepted serialized manifest. Checked before parsing, so an
/// oversized artifact is refused before any allocation proportional to
/// its claimed content (spec §2.2).
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;

/// Bounded collection sizes (spec §2.4). A manifest is a contract about
/// one container, not an inventory of a host.
pub const MAX_RESOURCES: usize = 256;
pub const MAX_LAYERS: usize = 64;
pub const MAX_CAPABILITIES: usize = 32;

/// Bounds for artifact-relative paths (spec §3.2).
pub const MAX_ARTIFACT_PATH_LEN: usize = 512;
pub const MAX_ARTIFACT_PATH_COMPONENTS: usize = 8;

/// Latest accepted `created_at_unix_ns`: 2100-01-01T00:00:00Z in unix ns.
pub const MAX_CREATED_UNIX_NS: u64 = 4_102_444_800_000_000_000;

/// The one snapshot format format-version 1 knows (spec §5).
pub const SNAPSHOT_FORMAT_UPPER_TAR_V1: &str = "upper-tar-v1";

/// The CRIU images directory name inside every artifact (spec §3.1).
pub const CRIU_DIR: &str = "criu";
/// Prefix for Kiri-managed rootfs payloads (spec §3.2).
pub const ROOTFS_PREFIX: &str = "rootfs/";
/// Prefix for captured external-resource payloads (spec §3.2).
pub const EXTERNAL_PREFIX: &str = "external/";

/// Architectures a v1 artifact may be restored on. Structural validation
/// accepts any bounded string; compatibility rejects the rest (spec §2.3).
pub const SUPPORTED_ARCHITECTURES: [&str; 2] = ["x86_64", "aarch64"];

/// One checkpoint artifact's manifest. See the spec §2.1 field table;
/// field order here is the serialization order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointManifest {
    /// Must equal [`FORMAT_VERSION`]; enforced again in
    /// [`validate`](Self::validate) for manifests built in memory.
    pub format_version: u32,
    /// Unique opaque artifact id (Kiri-generated at capture, never
    /// caller-chosen). An identifier, not a path fragment.
    pub checkpoint_id: String,
    /// Identity of the daemon instance that produced the artifact.
    pub origin_instance_id: String,
    /// Original container id as recorded by the producing surface
    /// (CRI id for CRI-produced artifacts, Engine id otherwise).
    pub container_id: String,
    /// Engine id of the original container, when known. Provenance
    /// only — never used to select a live container.
    pub engine_container_id: Option<String>,
    /// CRI container id of the original container, when known.
    /// Provenance only, as above.
    pub cri_container_id: Option<String>,
    /// Creation time, UTC, unix nanoseconds (Kiri's `*_ns` convention).
    pub created_at_unix_ns: u64,
    pub runtime: RuntimeIdentity,
    pub criu: CriuIdentity,
    pub kernel_release: String,
    pub architecture: String,
    pub cgroup_mode: CgroupMode,
    pub process_tree: ProcessTreeIdentity,
    pub namespaces: NamespaceInventory,
    pub capture: CaptureInfo,
    pub image: ImageIdentity,
    pub rootfs: RootfsSnapshot,
    pub criu_images: CriuImageSet,
    pub resources: Vec<ResourceDescriptor>,
    /// State recorded at publication. A committed, reader-visible
    /// artifact must record [`ArtifactState::Complete`]; anything else
    /// in a committed location is corrupt/incomplete (spec §7.2). The
    /// registry may additionally track state in its own records — on
    /// disagreement the artifact is treated as corrupt, never repaired.
    pub state: ArtifactState,
}

/// Who produced the artifact, in runtime terms (spec §2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeIdentity {
    /// Kiri runtime version (`CARGO_PKG_VERSION` convention).
    pub kiri_version: String,
    /// Build identity assigned by the producing build. Recorded for
    /// diagnosis; its construction is a capture-milestone decision.
    pub build_id: String,
    /// `kiri-proto` wire protocol at capture (`kiri_proto::PROTOCOL`).
    pub proto_protocol: u16,
}

/// CRIU identity at capture. `build_capabilities` tokens are
/// informational in v1: eligibility models required capabilities as
/// separate probed facts and must not parse this list (spec §2.1/§6.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriuIdentity {
    /// Exactly three numeric components, e.g. `"4.3.1"`.
    pub version: String,
    pub build_capabilities: Vec<String>,
}

/// A parsed CRIU version. Ordering is semantic (major, minor, patch),
/// never string ordering (`"4.10.0" > "4.3.1"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriuVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl CriuVersion {
    /// Current minimum supported CRIU version: 4.3.1, the first release
    /// fixing the external-mount key-injection advisory
    /// (GHSA-7ww7-53q2-wrwx / CVE-2026-119614; M2.12 proved the floor).
    ///
    /// This is a *current* floor with a stated reason, not a permanent
    /// sufficiency claim: future advisories may raise it, and both
    /// capture-time and restore-time CRIU versions must clear the
    /// then-current floor (spec §2.3).
    pub const MINIMUM_SUPPORTED: CriuVersion = CriuVersion {
        major: 4,
        minor: 3,
        patch: 1,
    };

    /// Parses exactly three dot-separated numeric components, each a
    /// non-empty digit string of at most four digits.
    pub fn parse(text: &str) -> Result<CriuVersion, ManifestError> {
        let field = "criu.version";
        let mut parts = text.split('.');
        let component = |next: Option<&str>| -> Result<u32, ManifestError> {
            let raw = next.ok_or_else(|| invalid(field, "expected three numeric components"))?;
            if raw.is_empty() || raw.len() > 4 || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid(
                    field,
                    format!("{text:?} is not three numeric components"),
                ));
            }
            raw.parse::<u32>()
                .map_err(|_| invalid(field, format!("{text:?} component out of range")))
        };
        let version = CriuVersion {
            major: component(parts.next())?,
            minor: component(parts.next())?,
            patch: component(parts.next())?,
        };
        if parts.next().is_some() {
            return Err(invalid(
                field,
                format!("{text:?} has more than three components"),
            ));
        }
        Ok(version)
    }

    /// True when this version is at or above the security floor.
    pub fn meets_security_floor(self) -> bool {
        self >= CriuVersion::MINIMUM_SUPPORTED
    }
}

impl fmt::Display for CriuVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Cgroup mode of the capture host. Kiri is cgroup-v2; only `V2` is
/// compatibility-eligible (spec §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CgroupMode {
    #[serde(rename = "v2")]
    V2,
    #[serde(rename = "v1")]
    V1,
    #[serde(rename = "hybrid")]
    Hybrid,
    #[serde(rename = "unknown")]
    Unknown,
}

/// Original process-tree identity (spec §2.1). `host_pid_at_capture` is
/// forensic provenance only: host PIDs are ephemeral and must never be
/// used to locate a process later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessTreeIdentity {
    /// Root process PID inside its PID namespace (`1` for v1's
    /// standalone own-PID-namespace shape).
    pub root_pid_in_ns: u32,
    pub host_pid_at_capture: Option<u32>,
    pub process_count: Option<u32>,
}

/// One namespace's capture-time claim (spec §4.4). `criu_label` is an
/// opaque CRIU mapping label, never a path, inode or authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceRef {
    pub ownership: NamespaceOwnership,
    pub criu_label: Option<String>,
}

/// Capture-time namespace ownership claim. `Shared` covers pause-owned
/// and joined-container namespaces alike; eligibility distinguishes the
/// cases that matter there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceOwnership {
    Own,
    Shared,
    Host,
    Joined,
    Unknown,
}

/// The namespace inventory of the original container (spec §4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceInventory {
    pub pid: NamespaceRef,
    pub net: NamespaceRef,
    pub ipc: NamespaceRef,
    pub mnt: NamespaceRef,
    pub uts: NamespaceRef,
    pub cgroup: NamespaceRef,
    pub user: NamespaceRef,
}

/// How the checkpoint was captured (spec §2.1). Both collection
/// mechanisms were proved by M2.12; which one production capture uses is
/// recorded per artifact, never assumed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureInfo {
    pub mode: CaptureMode,
    pub collection: CollectionMechanism,
    pub consistency_point: ConsistencyPoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMode {
    LeaveRunning,
    LeaveStopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionMechanism {
    Ptrace,
    FreezeCgroup,
}

/// Where the rootfs snapshot sat relative to the freeze (spec §5).
/// `PostDumpSeized` is the M2.12 action-hook window; `FrozenCgroup` is
/// claimed only when the snapshot provably ran while the cgroup freezer
/// still held the tree (M2.12 showed it does not at `post-dump`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsistencyPoint {
    PostDumpSeized,
    LeaveStopped,
    FrozenCgroup,
}

/// Original image identity (spec §2.1/§5). Digests follow the image
/// Store convention (`sha256:<64 hex>` or bare 64-char lowercase hex).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageIdentity {
    /// Image reference exactly as configured.
    pub image_ref: String,
    /// Image id — the config digest, per Kiri's Store convention.
    pub image_id: String,
    /// Ordered layer identities (manifest order).
    pub layers: Vec<LayerIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerIdentity {
    pub digest: String,
    pub diff_id: Option<String>,
}

/// Rootfs snapshot metadata (spec §5). The upperdir archive is a
/// Kiri-managed, checksummed payload; lower layers are referenced by
/// digest only — never by host path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootfsSnapshot {
    /// Known snapshot formats only (`upper-tar-v1` in format 1).
    pub snapshot_format: String,
    /// `rootfs/upper.tar` payload reference.
    pub upper_archive: PayloadDescriptor,
    /// Lower-layer digests in `image.layers` order; must match exactly.
    pub lower_layer_digests: Vec<String>,
    /// Preservation capabilities claimed by the snapshot tool at
    /// capture. A restore that cannot honor a claimed capability must
    /// reject rather than silently degrade (spec §5).
    pub capabilities: RootfsCapabilities,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootfsCapabilities {
    pub xattrs: bool,
    pub hardlinks: bool,
    pub sparse: bool,
    pub symlinks: bool,
    pub whiteouts: bool,
    pub numeric_owners: bool,
}

/// The CRIU-generated image set. Format 1 records the directory, its
/// total size and file count only: CRIU owns the internal file set, and a
/// canonical tree digest is explicitly deferred (spec §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriuImageSet {
    /// Artifact-relative directory path; exactly `"criu"` in format 1.
    pub path: String,
    pub total_size_bytes: u64,
    pub file_count: u32,
}

/// One artifact-internal file: where it lives (artifact-relative only),
/// how big it is, and its integrity checksum (spec §3.2/§5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadDescriptor {
    pub path: String,
    pub size_bytes: u64,
    pub checksum: Checksum,
}

/// Payload integrity metadata. Detects accidental corruption; it does
/// not authenticate anything (spec §5.1/§8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checksum {
    pub algorithm: ChecksumAlgorithm,
    /// Bare 64-char lowercase hex digest (no `sha256:` prefix).
    pub digest_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumAlgorithm {
    Sha256,
}

/// One entry of the typed external-resource inventory (spec §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceDescriptor {
    /// Stable within the artifact; unique; `[A-Za-z0-9_-]{1,64}`.
    pub id: String,
    pub kind: ResourceKind,
    /// Restore cannot proceed without this resource being satisfied.
    pub required: bool,
    pub disposition: ResourceDisposition,
    /// Present iff `disposition == CapturedInArtifact`.
    pub payload: Option<PayloadDescriptor>,
    /// Container-internal mount destination (e.g. `/etc/hosts`).
    /// Never a host path.
    pub mount_target: Option<String>,
    /// Opaque CRIU mapping label at capture. A hint for re-derivation,
    /// never authority (spec §4.1).
    pub criu_label: Option<String>,
}

/// Typed resource kinds (spec §4.3). Unknown kinds fail deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    EtcHostname,
    EtcHosts,
    EtcResolvConf,
    StdoutPipe,
    StderrPipe,
    StdinPipe,
    Tty,
    DevConsole,
    BindMount,
    Volume,
    Tmpfs,
    InitHostFile,
    NamespaceReference,
    CgroupIdentity,
    NetworkState,
    FileLock,
    Device,
}

impl ResourceKind {
    /// Stable snake_case code: the wire name, for diagnostics/tests.
    pub fn code(self) -> &'static str {
        match self {
            ResourceKind::EtcHostname => "etc_hostname",
            ResourceKind::EtcHosts => "etc_hosts",
            ResourceKind::EtcResolvConf => "etc_resolv_conf",
            ResourceKind::StdoutPipe => "stdout_pipe",
            ResourceKind::StderrPipe => "stderr_pipe",
            ResourceKind::StdinPipe => "stdin_pipe",
            ResourceKind::Tty => "tty",
            ResourceKind::DevConsole => "dev_console",
            ResourceKind::BindMount => "bind_mount",
            ResourceKind::Volume => "volume",
            ResourceKind::Tmpfs => "tmpfs",
            ResourceKind::InitHostFile => "init_host_file",
            ResourceKind::NamespaceReference => "namespace_reference",
            ResourceKind::CgroupIdentity => "cgroup_identity",
            ResourceKind::NetworkState => "network_state",
            ResourceKind::FileLock => "file_lock",
            ResourceKind::Device => "device",
        }
    }

    /// The container-internal target the three Kiri-managed `/etc`
    /// resources must declare, and `None` for every other kind.
    fn mandated_etc_target(self) -> Option<&'static str> {
        match self {
            ResourceKind::EtcHostname => Some("/etc/hostname"),
            ResourceKind::EtcHosts => Some("/etc/hosts"),
            ResourceKind::EtcResolvConf => Some("/etc/resolv.conf"),
            _ => None,
        }
    }

    fn is_etc(self) -> bool {
        self.mandated_etc_target().is_some()
    }
}

/// How a resource's substance reaches a restore (spec §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceDisposition {
    /// Bytes are in the artifact as a checksummed payload.
    CapturedInArtifact,
    /// Bytes/state are inside the CRIU image set; no separate payload.
    CapturedByCriu,
    /// Kiri creates a fresh equivalent at restore (pipes, cgroup, PTY).
    RecreatedByRuntime,
    /// Kiri must supply it from destination spec at restore (binds,
    /// volumes, devices). The artifact never supplies the source.
    ExternalMustSupply,
}

/// Artifact lifecycle state (spec §7.1). `Deleting` is the last
/// represented state: completion of deletion removes the artifact (and
/// its registry record), so it has no outgoing transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactState {
    Preparing,
    Complete,
    Failed,
    Deleting,
    Corrupt,
}

impl ArtifactState {
    /// The legal transition table (spec §7.1). Notably `Failed` and
    /// `Corrupt` can never return to `Complete`, and no state transitions
    /// to itself.
    pub fn can_transition_to(self, next: ArtifactState) -> bool {
        use ArtifactState::*;
        matches!(
            (self, next),
            (Preparing, Complete)
                | (Preparing, Failed)
                | (Preparing, Deleting)
                | (Complete, Deleting)
                | (Complete, Corrupt)
                | (Failed, Deleting)
                | (Corrupt, Deleting)
        )
    }

    /// Terminal in the represented lifecycle: the artifact is being
    /// removed and will cease to exist as a registry entry.
    pub fn is_terminal(self) -> bool {
        matches!(self, ArtifactState::Deleting)
    }
}

/// The registry index-entry model (spec §7.1/§7.3): what a scan-derived
/// registry records per artifact. `manifest_sha256_hex` binds the entry
/// to the exact manifest bytes — it is computed registry-side, since a
/// manifest cannot contain its own digest (spec §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryRecord {
    pub checkpoint_id: String,
    pub state: ArtifactState,
    pub manifest_sha256_hex: String,
}

impl RegistryRecord {
    /// Structural validation of the record itself (spec §2.4 rules for
    /// ids/digests). Cross-checking against a manifest is
    /// [`RegistryRecord::matches_manifest`].
    pub fn validate(&self) -> Result<(), ManifestError> {
        validate_id("checkpoint_id", &self.checkpoint_id, 128)?;
        validate_checksum_hex("manifest_sha256_hex", &self.manifest_sha256_hex)?;
        Ok(())
    }

    /// True when this record agrees with the manifest on identity and
    /// state. Disagreement means the registry view and the artifact
    /// disagree; the artifact is corrupt, never silently repaired
    /// (spec §7.1).
    pub fn matches_manifest(&self, manifest: &CheckpointManifest) -> bool {
        self.checkpoint_id == manifest.checkpoint_id && self.state == manifest.state
    }
}

/// SHA-256 of `bytes` as lowercase hex — the one checksum this format
/// uses, via the existing `sha2` dependency (no new dependency).
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Errors from parsing, structurally validating, or tree-validating a
/// manifest. Variants are deliberately coarse-grained but stable;
/// field-level detail rides in the messages (deterministic first-error
/// order, spec §2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// Input exceeded [`MAX_MANIFEST_BYTES`] (checked before parsing).
    InputTooLarge {
        len: usize,
        max: usize,
    },
    /// `format_version` missing, not an integer, or not
    /// [`FORMAT_VERSION`]. Decided before deserialization: an unknown
    /// version is never partially interpreted (spec §2.2).
    UnsupportedFormatVersion {
        found: String,
    },
    /// Not JSON, truncated JSON, unknown fields, or unknown enum values.
    MalformedJson(String),
    /// A field failed a structural rule.
    InvalidField {
        field: &'static str,
        reason: String,
    },
    DuplicateResourceId(String),
    DuplicatePayloadPath(String),
    DuplicateMountTarget(String),
    /// One of the three required `/etc` resources is absent.
    MissingRequiredResource(ResourceKind),
    UnsupportedSnapshotFormat(String),
    /// `rootfs.lower_layer_digests` does not equal the image layers.
    InconsistentRootfsLayers,
    /// Filesystem tree validation failed (missing payload, symlink
    /// escape, size mismatch, …).
    ArtifactTreeInvalid(String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::InputTooLarge { len, max } => {
                write!(
                    f,
                    "manifest input is {len} bytes, over the {max}-byte limit"
                )
            }
            ManifestError::UnsupportedFormatVersion { found } => {
                write!(
                    f,
                    "unsupported checkpoint format version {found} (this build reads version {FORMAT_VERSION})"
                )
            }
            ManifestError::MalformedJson(why) => write!(f, "malformed checkpoint manifest: {why}"),
            ManifestError::InvalidField { field, reason } => {
                write!(f, "invalid manifest field {field}: {reason}")
            }
            ManifestError::DuplicateResourceId(id) => write!(f, "duplicate resource id {id:?}"),
            ManifestError::DuplicatePayloadPath(path) => {
                write!(f, "duplicate payload path {path:?}")
            }
            ManifestError::DuplicateMountTarget(target) => {
                write!(f, "duplicate mount target {target:?}")
            }
            ManifestError::MissingRequiredResource(kind) => {
                write!(
                    f,
                    "missing required resource {} ({})",
                    kind.code(),
                    kind.mandated_etc_target().unwrap_or("")
                )
            }
            ManifestError::UnsupportedSnapshotFormat(format) => {
                write!(
                    f,
                    "unsupported rootfs snapshot format {format:?} for format version {FORMAT_VERSION}"
                )
            }
            ManifestError::InconsistentRootfsLayers => {
                write!(
                    f,
                    "rootfs lower_layer_digests do not match the image layer digests"
                )
            }
            ManifestError::ArtifactTreeInvalid(why) => {
                write!(f, "artifact tree validation failed: {why}")
            }
        }
    }
}

impl std::error::Error for ManifestError {}

fn invalid(field: &'static str, reason: impl Into<String>) -> ManifestError {
    ManifestError::InvalidField {
        field,
        reason: reason.into(),
    }
}

/// Host-side facts for [`CheckpointManifest::validate_compatibility`].
/// Every field is supplied by the *host* (trusted runtime state), never
/// read out of the artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCompatibility {
    pub architecture: String,
    pub kernel_release: String,
    pub cgroup_mode: CgroupMode,
    /// Host CRIU version, from the prober — not inferred from PATH
    /// presence or a version string at the call site.
    pub criu_version: CriuVersion,
    /// Whether `criu check` passed on this host. Modelled separately
    /// from the version, per spec §2.3/§6.4.
    pub criu_check_passed: bool,
    /// Host `kiri_proto::PROTOCOL`.
    pub proto_protocol: u16,
    /// This daemon instance's identity.
    pub origin_instance_id: String,
}

/// Why a structurally valid manifest is not compatible with a host.
/// One variant per dimension (spec §2.3) so callers can map honestly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompatibilityError {
    /// The manifest itself does not validate; compatibility is moot.
    InvalidManifest(ManifestError),
    UnsupportedArchitecture(String),
    ArchitectureMismatch {
        manifest: String,
        host: String,
    },
    KernelMismatch {
        manifest: String,
        host: String,
    },
    CgroupModeMismatch {
        manifest: String,
        host: String,
    },
    /// The artifact was captured by a CRIU below the security floor.
    ManifestCriuBelowSecurityFloor {
        version: CriuVersion,
    },
    /// The host CRIU is below the security floor.
    HostCriuBelowSecurityFloor {
        version: CriuVersion,
    },
    /// Host CRIU is older than the CRIU that produced the artifact.
    HostCriuOlderThanManifest {
        manifest: CriuVersion,
        host: CriuVersion,
    },
    CriuCheckFailed,
    ProtocolMismatch {
        manifest: u16,
        host: u16,
    },
    ProvenanceMismatch {
        manifest: String,
        host: String,
    },
}

impl fmt::Display for CompatibilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompatibilityError::InvalidManifest(e) => write!(f, "{e}"),
            CompatibilityError::UnsupportedArchitecture(arch) => {
                write!(
                    f,
                    "unsupported architecture {arch:?} (supported: {})",
                    SUPPORTED_ARCHITECTURES.join(", ")
                )
            }
            CompatibilityError::ArchitectureMismatch { manifest, host } => {
                write!(
                    f,
                    "architecture mismatch: artifact {manifest:?}, host {host:?}"
                )
            }
            CompatibilityError::KernelMismatch { manifest, host } => {
                write!(f, "kernel mismatch: artifact {manifest:?}, host {host:?}")
            }
            CompatibilityError::CgroupModeMismatch { manifest, host } => {
                write!(
                    f,
                    "cgroup mode mismatch: artifact {manifest:?}, host {host:?}"
                )
            }
            CompatibilityError::ManifestCriuBelowSecurityFloor { version } => {
                write!(
                    f,
                    "artifact CRIU {version} is below the security floor {}",
                    CriuVersion::MINIMUM_SUPPORTED
                )
            }
            CompatibilityError::HostCriuBelowSecurityFloor { version } => {
                write!(
                    f,
                    "host CRIU {version} is below the security floor {}",
                    CriuVersion::MINIMUM_SUPPORTED
                )
            }
            CompatibilityError::HostCriuOlderThanManifest { manifest, host } => {
                write!(
                    f,
                    "host CRIU {host} is older than the artifact's CRIU {manifest}"
                )
            }
            CompatibilityError::CriuCheckFailed => {
                write!(f, "criu check does not pass on this host")
            }
            CompatibilityError::ProtocolMismatch { manifest, host } => {
                write!(
                    f,
                    "kiri-proto protocol mismatch: artifact {manifest}, host {host}"
                )
            }
            CompatibilityError::ProvenanceMismatch { manifest, host } => {
                write!(
                    f,
                    "artifact origin instance {manifest:?} does not match this instance {host:?}"
                )
            }
        }
    }
}

impl std::error::Error for CompatibilityError {}

impl CheckpointManifest {
    /// Parses and structurally validates a manifest from its exact
    /// bytes. Stages (spec §2.2): size bound → JSON value →
    /// `format_version` gate → strict deserialization → [`validate`].
    pub fn from_bytes(bytes: &[u8]) -> Result<CheckpointManifest, ManifestError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::InputTooLarge {
                len: bytes.len(),
                max: MAX_MANIFEST_BYTES,
            });
        }
        let value: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| ManifestError::MalformedJson(e.to_string()))?;
        if !value.is_object() {
            return Err(ManifestError::MalformedJson(
                "top-level manifest value is not a JSON object".to_string(),
            ));
        }
        let found = match value.get("format_version") {
            None => "missing".to_string(),
            Some(v) => match v.as_u64().filter(|n| *n <= u32::MAX as u64) {
                Some(FORMAT_VERSION64) => {
                    let manifest: CheckpointManifest = serde_json::from_value(value)
                        .map_err(|e| ManifestError::MalformedJson(e.to_string()))?;
                    manifest.validate()?;
                    return Ok(manifest);
                }
                _ => v.to_string(),
            },
        };
        Err(ManifestError::UnsupportedFormatVersion { found })
    }

    /// Serializes compactly. Callers publishing an artifact must
    /// [`validate`](Self::validate) first; serialization itself does not
    /// validate, so in-memory construction stays cheap in tests/tools.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ManifestError> {
        serde_json::to_vec(self).map_err(|e| ManifestError::MalformedJson(e.to_string()))
    }

    /// Pure structural validation (spec §2.4): fixed check order, first
    /// failure wins, no filesystem/clock/host access. A manifest built
    /// in memory and a manifest parsed from bytes face identical rules.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.format_version != FORMAT_VERSION {
            return Err(ManifestError::UnsupportedFormatVersion {
                found: self.format_version.to_string(),
            });
        }
        validate_id("checkpoint_id", &self.checkpoint_id, 128)?;
        validate_id("origin_instance_id", &self.origin_instance_id, 128)?;
        validate_id("container_id", &self.container_id, 128)?;
        if let Some(id) = &self.engine_container_id {
            validate_id("engine_container_id", id, 128)?;
        }
        if let Some(id) = &self.cri_container_id {
            validate_id("cri_container_id", id, 128)?;
        }
        if self.created_at_unix_ns == 0 || self.created_at_unix_ns > MAX_CREATED_UNIX_NS {
            return Err(invalid(
                "created_at_unix_ns",
                format!(
                    "{} is outside the accepted range (0, {MAX_CREATED_UNIX_NS}]",
                    self.created_at_unix_ns
                ),
            ));
        }

        check_text("runtime.kiri_version", &self.runtime.kiri_version, 64)?;
        check_text("runtime.build_id", &self.runtime.build_id, 128)?;
        if self.runtime.proto_protocol == 0 {
            return Err(invalid(
                "runtime.proto_protocol",
                "protocol 0 is not a real kiri-proto version",
            ));
        }

        let _ = CriuVersion::parse(&self.criu.version)?;
        if self.criu.build_capabilities.len() > MAX_CAPABILITIES {
            return Err(invalid(
                "criu.build_capabilities",
                format!(
                    "{} capabilities over the {MAX_CAPABILITIES} limit",
                    self.criu.build_capabilities.len()
                ),
            ));
        }
        let mut capabilities = HashSet::new();
        for capability in &self.criu.build_capabilities {
            validate_capability("criu.build_capabilities", capability)?;
            if !capabilities.insert(capability.as_str()) {
                return Err(invalid(
                    "criu.build_capabilities",
                    format!("duplicate capability {capability:?}"),
                ));
            }
        }

        check_text("kernel_release", &self.kernel_release, 128)?;
        check_text("architecture", &self.architecture, 32)?;
        if !self
            .architecture
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(invalid(
                "architecture",
                format!("{:?} is not an architecture token", self.architecture),
            ));
        }

        if self.process_tree.root_pid_in_ns == 0 {
            return Err(invalid(
                "process_tree.root_pid_in_ns",
                "a namespace-relative root PID of 0 does not exist",
            ));
        }
        if self.process_tree.host_pid_at_capture == Some(0) {
            return Err(invalid(
                "process_tree.host_pid_at_capture",
                "host PID 0 does not exist",
            ));
        }
        if self.process_tree.process_count == Some(0) {
            return Err(invalid(
                "process_tree.process_count",
                "a captured tree has at least its root process",
            ));
        }
        for reference in [
            &self.namespaces.pid,
            &self.namespaces.net,
            &self.namespaces.ipc,
            &self.namespaces.mnt,
            &self.namespaces.uts,
            &self.namespaces.cgroup,
            &self.namespaces.user,
        ] {
            if let Some(label) = &reference.criu_label {
                validate_criu_label("namespaces.criu_label", label)?;
            }
        }

        check_text("image.image_ref", &self.image.image_ref, 512)?;
        validate_digest("image.image_id", &self.image.image_id)?;
        if self.image.layers.len() > MAX_LAYERS {
            return Err(invalid(
                "image.layers",
                format!(
                    "{} layers over the {MAX_LAYERS} limit",
                    self.image.layers.len()
                ),
            ));
        }
        for layer in &self.image.layers {
            validate_digest("image.layers.digest", &layer.digest)?;
            if let Some(diff_id) = &layer.diff_id {
                validate_digest("image.layers.diff_id", diff_id)?;
            }
        }

        if self.rootfs.snapshot_format != SNAPSHOT_FORMAT_UPPER_TAR_V1 {
            return Err(ManifestError::UnsupportedSnapshotFormat(
                self.rootfs.snapshot_format.clone(),
            ));
        }
        validate_payload(
            "rootfs.upper_archive",
            &self.rootfs.upper_archive,
            ROOTFS_PREFIX,
        )?;
        if self.rootfs.lower_layer_digests.len() > MAX_LAYERS {
            return Err(invalid(
                "rootfs.lower_layer_digests",
                format!(
                    "{} digests over the {MAX_LAYERS} limit",
                    self.rootfs.lower_layer_digests.len()
                ),
            ));
        }
        for digest in &self.rootfs.lower_layer_digests {
            validate_digest("rootfs.lower_layer_digests", digest)?;
        }
        let layer_digests: Vec<&str> = self
            .image
            .layers
            .iter()
            .map(|l| l.digest.as_str())
            .collect();
        let lower: Vec<&str> = self
            .rootfs
            .lower_layer_digests
            .iter()
            .map(String::as_str)
            .collect();
        if layer_digests != lower {
            return Err(ManifestError::InconsistentRootfsLayers);
        }

        if self.criu_images.path != CRIU_DIR {
            return Err(invalid(
                "criu_images.path",
                format!(
                    "{:?} is not the format-1 CRIU directory {CRIU_DIR:?}",
                    self.criu_images.path
                ),
            ));
        }

        self.validate_resources()
    }

    fn validate_resources(&self) -> Result<(), ManifestError> {
        if self.resources.len() > MAX_RESOURCES {
            return Err(invalid(
                "resources",
                format!(
                    "{} resources over the {MAX_RESOURCES} limit",
                    self.resources.len()
                ),
            ));
        }
        let mut ids = HashSet::new();
        let mut payload_paths: HashSet<&str> = HashSet::new();
        payload_paths.insert(self.rootfs.upper_archive.path.as_str());
        let mut mount_targets = HashSet::new();
        let mut etc_seen: Vec<ResourceKind> = Vec::new();

        for resource in &self.resources {
            validate_id("resources.id", &resource.id, 64)?;
            if !ids.insert(resource.id.as_str()) {
                return Err(ManifestError::DuplicateResourceId(resource.id.clone()));
            }
            if let Some(label) = &resource.criu_label {
                validate_criu_label("resources.criu_label", label)?;
            }
            if let Some(target) = &resource.mount_target {
                validate_mount_target("resources.mount_target", target)?;
                if !mount_targets.insert(target.as_str()) {
                    return Err(ManifestError::DuplicateMountTarget(target.clone()));
                }
            }
            // The payload biconditional: a payload exists exactly when
            // the disposition says the bytes are in the artifact.
            match (resource.disposition, &resource.payload) {
                (ResourceDisposition::CapturedInArtifact, Some(payload)) => {
                    validate_payload("resources.payload", payload, EXTERNAL_PREFIX)?;
                    if !payload_paths.insert(payload.path.as_str()) {
                        return Err(ManifestError::DuplicatePayloadPath(payload.path.clone()));
                    }
                }
                (ResourceDisposition::CapturedInArtifact, None) => {
                    return Err(invalid(
                        "resources.payload",
                        format!(
                            "resource {:?} ({}) is captured_in_artifact but carries no payload",
                            resource.id,
                            resource.kind.code()
                        ),
                    ));
                }
                (_, Some(_)) => {
                    return Err(invalid(
                        "resources.payload",
                        format!(
                            "resource {:?} ({}) carries a payload but its disposition is not captured_in_artifact",
                            resource.id,
                            resource.kind.code()
                        ),
                    ));
                }
                (_, None) => {}
            }
            validate_kind_shape(resource)?;
            if resource.kind.is_etc() {
                if etc_seen.contains(&resource.kind) {
                    return Err(invalid(
                        "resources",
                        format!("duplicate required resource kind {}", resource.kind.code()),
                    ));
                }
                etc_seen.push(resource.kind);
            }
        }
        for kind in [
            ResourceKind::EtcHostname,
            ResourceKind::EtcHosts,
            ResourceKind::EtcResolvConf,
        ] {
            if !etc_seen.contains(&kind) {
                return Err(ManifestError::MissingRequiredResource(kind));
            }
        }
        Ok(())
    }

    /// Compatibility of this (structurally valid) manifest with a host,
    /// per dimension (spec §2.3). The manifest is never mutated to fit.
    pub fn validate_compatibility(
        &self,
        host: &HostCompatibility,
    ) -> Result<(), CompatibilityError> {
        self.validate()
            .map_err(CompatibilityError::InvalidManifest)?;
        if !SUPPORTED_ARCHITECTURES.contains(&self.architecture.as_str()) {
            return Err(CompatibilityError::UnsupportedArchitecture(
                self.architecture.clone(),
            ));
        }
        if !SUPPORTED_ARCHITECTURES.contains(&host.architecture.as_str()) {
            return Err(CompatibilityError::UnsupportedArchitecture(
                host.architecture.clone(),
            ));
        }
        if self.architecture != host.architecture {
            return Err(CompatibilityError::ArchitectureMismatch {
                manifest: self.architecture.clone(),
                host: host.architecture.clone(),
            });
        }
        if self.kernel_release != host.kernel_release {
            return Err(CompatibilityError::KernelMismatch {
                manifest: self.kernel_release.clone(),
                host: host.kernel_release.clone(),
            });
        }
        if self.cgroup_mode != CgroupMode::V2 || host.cgroup_mode != CgroupMode::V2 {
            return Err(CompatibilityError::CgroupModeMismatch {
                manifest: format!("{:?}", self.cgroup_mode),
                host: format!("{:?}", host.cgroup_mode),
            });
        }
        let manifest_criu =
            CriuVersion::parse(&self.criu.version).map_err(CompatibilityError::InvalidManifest)?;
        if !manifest_criu.meets_security_floor() {
            return Err(CompatibilityError::ManifestCriuBelowSecurityFloor {
                version: manifest_criu,
            });
        }
        if !host.criu_version.meets_security_floor() {
            return Err(CompatibilityError::HostCriuBelowSecurityFloor {
                version: host.criu_version,
            });
        }
        if host.criu_version < manifest_criu {
            return Err(CompatibilityError::HostCriuOlderThanManifest {
                manifest: manifest_criu,
                host: host.criu_version,
            });
        }
        if !host.criu_check_passed {
            return Err(CompatibilityError::CriuCheckFailed);
        }
        if self.runtime.proto_protocol != host.proto_protocol {
            return Err(CompatibilityError::ProtocolMismatch {
                manifest: self.runtime.proto_protocol,
                host: host.proto_protocol,
            });
        }
        if self.origin_instance_id != host.origin_instance_id {
            return Err(CompatibilityError::ProvenanceMismatch {
                manifest: self.origin_instance_id.clone(),
                host: host.origin_instance_id.clone(),
            });
        }
        Ok(())
    }

    /// Filesystem-coupled validation against an existing artifact root
    /// (spec §3.2): no symlink component anywhere in a payload path, no
    /// escape from the canonical root, every payload present as a
    /// regular file with exactly its recorded size, and the CRIU
    /// directory present as a real directory. Point-in-time only —
    /// opening payloads must still refuse to follow symlinks (spec §9).
    pub fn validate_artifact_tree(&self, root: &Path) -> Result<(), ManifestError> {
        self.validate()?;
        let canonical_root = root
            .canonicalize()
            .map_err(|e| ManifestError::ArtifactTreeInvalid(format!("{}: {e}", root.display())))?;
        check_tree_dir(&canonical_root, Path::new(&self.criu_images.path))?;
        check_tree_file(&canonical_root, &self.rootfs.upper_archive)?;
        for resource in &self.resources {
            if let Some(payload) = &resource.payload {
                check_tree_file(&canonical_root, payload)?;
            }
        }
        Ok(())
    }
}

/// The `u64` form of [`FORMAT_VERSION`] for the parse-time gate.
const FORMAT_VERSION64: u64 = FORMAT_VERSION as u64;

fn check_tree_dir(canonical_root: &Path, relative: &Path) -> Result<(), ManifestError> {
    let full = walk_components(canonical_root, relative)?;
    let canonical = full.canonicalize().map_err(|e| tree_err(&full, e))?;
    if !canonical.starts_with(canonical_root) {
        return Err(ManifestError::ArtifactTreeInvalid(format!(
            "{} escapes the artifact root",
            full.display()
        )));
    }
    if !full.is_dir() {
        return Err(ManifestError::ArtifactTreeInvalid(format!(
            "{} is not a directory",
            full.display()
        )));
    }
    Ok(())
}

fn check_tree_file(
    canonical_root: &Path,
    payload: &PayloadDescriptor,
) -> Result<(), ManifestError> {
    let full = walk_components(canonical_root, Path::new(&payload.path))?;
    let canonical = full.canonicalize().map_err(|e| tree_err(&full, e))?;
    if !canonical.starts_with(canonical_root) {
        return Err(ManifestError::ArtifactTreeInvalid(format!(
            "{} escapes the artifact root",
            full.display()
        )));
    }
    let metadata = full.metadata().map_err(|e| tree_err(&full, e))?;
    if !metadata.is_file() {
        return Err(ManifestError::ArtifactTreeInvalid(format!(
            "{} is not a regular file",
            full.display()
        )));
    }
    if metadata.len() != payload.size_bytes {
        return Err(ManifestError::ArtifactTreeInvalid(format!(
            "{} is {} bytes, manifest records {}",
            full.display(),
            metadata.len(),
            payload.size_bytes
        )));
    }
    Ok(())
}

fn tree_err(path: &Path, e: std::io::Error) -> ManifestError {
    ManifestError::ArtifactTreeInvalid(format!("{}: {e}", path.display()))
}

/// Joins `relative` under `root` component by component, refusing any
/// symlink and any non-normal component. The final path itself is also
/// checked (a symlinked payload file is an escape, spec §3.2).
fn walk_components(root: &Path, relative: &Path) -> Result<std::path::PathBuf, ManifestError> {
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(ManifestError::ArtifactTreeInvalid(format!(
                "{} contains a non-plain path component",
                relative.display()
            )));
        };
        current.push(part);
        let metadata = current.symlink_metadata().map_err(|e| {
            ManifestError::ArtifactTreeInvalid(format!("{}: {e}", current.display()))
        })?;
        if metadata.file_type().is_symlink() {
            return Err(ManifestError::ArtifactTreeInvalid(format!(
                "{} is a symlink; artifact payload paths must not contain symlinks",
                current.display()
            )));
        }
    }
    Ok(current)
}

/// Per-kind structural shape (spec §4.3): which dispositions and
/// mount-target presence each kind may declare. Eligibility policy
/// (support vs reject) is separate and stricter for some kinds.
fn validate_kind_shape(resource: &ResourceDescriptor) -> Result<(), ManifestError> {
    let field = "resources";
    let contradiction = |why: &str| {
        invalid(
            field,
            format!(
                "resource {:?} ({}): {why}",
                resource.id,
                resource.kind.code()
            ),
        )
    };
    match resource.kind {
        ResourceKind::EtcHostname | ResourceKind::EtcHosts | ResourceKind::EtcResolvConf => {
            let target = resource.kind.mandated_etc_target().expect("etc kind");
            if resource.disposition != ResourceDisposition::CapturedInArtifact {
                return Err(contradiction(
                    "the Kiri-managed /etc resources are always captured_in_artifact",
                ));
            }
            if !resource.required {
                return Err(contradiction(
                    "the Kiri-managed /etc resources are always required",
                ));
            }
            if resource.mount_target.as_deref() != Some(target) {
                return Err(contradiction(&format!("mount_target must be {target:?}")));
            }
        }
        ResourceKind::StdoutPipe
        | ResourceKind::StderrPipe
        | ResourceKind::StdinPipe
        | ResourceKind::Tty
        | ResourceKind::DevConsole => {
            if resource.disposition != ResourceDisposition::RecreatedByRuntime {
                return Err(contradiction(
                    "stream/terminal resources are recreated_by_runtime",
                ));
            }
            if resource.mount_target.is_some() {
                return Err(contradiction(
                    "stream/terminal resources have no mount_target",
                ));
            }
        }
        ResourceKind::BindMount | ResourceKind::Volume => {
            if resource.disposition != ResourceDisposition::ExternalMustSupply {
                return Err(contradiction(
                    "bind/volume sources are supplied by the runtime at restore, never captured",
                ));
            }
            if resource.mount_target.is_none() {
                return Err(contradiction(
                    "bind/volume resources must declare their container mount_target",
                ));
            }
        }
        ResourceKind::Tmpfs => {
            if resource.disposition != ResourceDisposition::CapturedByCriu {
                return Err(contradiction(
                    "tmpfs contents are captured_by_criu in format 1",
                ));
            }
            if resource.mount_target.is_none() {
                return Err(contradiction(
                    "a tmpfs resource must declare its container mount_target",
                ));
            }
        }
        ResourceKind::NamespaceReference | ResourceKind::NetworkState => {
            if resource.disposition != ResourceDisposition::CapturedByCriu {
                return Err(contradiction(
                    "namespace/network state is captured_by_criu in format 1",
                ));
            }
            if resource.mount_target.is_some() {
                return Err(contradiction(
                    "namespace/network resources have no mount_target",
                ));
            }
        }
        ResourceKind::CgroupIdentity => {
            if resource.disposition != ResourceDisposition::RecreatedByRuntime {
                return Err(contradiction(
                    "the destination cgroup is recreated_by_runtime",
                ));
            }
            if resource.mount_target.is_some() {
                return Err(contradiction("cgroup identity has no mount_target"));
            }
        }
        ResourceKind::FileLock => {
            if resource.disposition != ResourceDisposition::CapturedByCriu {
                return Err(contradiction(
                    "file locks are captured_by_criu (filelocks.img) in format 1",
                ));
            }
        }
        ResourceKind::InitHostFile | ResourceKind::Device => {
            if resource.disposition != ResourceDisposition::ExternalMustSupply {
                return Err(contradiction(
                    "these resources can only be external_must_supply",
                ));
            }
        }
    }
    Ok(())
}

fn validate_payload(
    field: &'static str,
    payload: &PayloadDescriptor,
    prefix: &str,
) -> Result<(), ManifestError> {
    validate_artifact_relative_path(field, &payload.path)?;
    if !payload.path.starts_with(prefix) {
        return Err(invalid(
            field,
            format!(
                "path {:?} is not under the required {prefix:?} prefix",
                payload.path
            ),
        ));
    }
    validate_checksum_hex("checksum.digest_hex", &payload.checksum.digest_hex)
}

/// Validates a checkpoint id as a *directory name* for the registry
/// (M2.14): the manifest id rules (1–128 chars, `[A-Za-z0-9_-]`), which
/// by construction exclude `"."`, `".."`, separators and absolute
/// forms. The registry validates every caller- and scan-supplied id
/// through this before it touches a path.
pub fn validate_checkpoint_id(id: &str) -> Result<(), ManifestError> {
    validate_id("checkpoint_id", id, 128)
}

/// Validates an artifact-relative path (spec §3.2): relative,
/// `/`-separated, plain components only, bounded. Pure — symlink and
/// presence checks need a filesystem and live in
/// [`CheckpointManifest::validate_artifact_tree`].
pub fn validate_artifact_relative_path(
    field: &'static str,
    path: &str,
) -> Result<(), ManifestError> {
    let reject = |why: &str| invalid(field, format!("artifact path {path:?}: {why}"));
    if path.is_empty() {
        return Err(reject("path is empty"));
    }
    if path.len() > MAX_ARTIFACT_PATH_LEN {
        return Err(reject(&format!(
            "path exceeds {MAX_ARTIFACT_PATH_LEN} chars"
        )));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(reject("absolute paths are not artifact-relative"));
    }
    if path.bytes().any(|b| b == b'\\' || b.is_ascii_control()) {
        return Err(reject("backslashes and control characters are not allowed"));
    }
    let components: Vec<&str> = path.split('/').collect();
    if components.len() > MAX_ARTIFACT_PATH_COMPONENTS {
        return Err(reject(&format!(
            "more than {MAX_ARTIFACT_PATH_COMPONENTS} components"
        )));
    }
    for component in components {
        if component.is_empty() {
            return Err(reject("empty component (leading, trailing or doubled '/')"));
        }
        if component == "." || component == ".." {
            return Err(reject(&format!(
                "{component:?} components are traversal, not file names"
            )));
        }
        if !component
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(reject(&format!(
                "component {component:?} is outside [A-Za-z0-9._-]"
            )));
        }
    }
    Ok(())
}

/// Validates a container-internal mount target (spec §3.2): absolute,
/// bounded, plain components, never `"/"` itself (that is the rootfs).
fn validate_mount_target(field: &'static str, target: &str) -> Result<(), ManifestError> {
    let reject = |why: &str| invalid(field, format!("mount target {target:?}: {why}"));
    if !target.starts_with('/') || target == "/" {
        return Err(reject("must be an absolute container path other than /"));
    }
    if target.len() > 512 {
        return Err(reject("exceeds 512 chars"));
    }
    if target.bytes().any(|b| b == b'\\' || b.is_ascii_control()) {
        return Err(reject("backslashes and control characters are not allowed"));
    }
    for component in target[1..].split('/') {
        if component.is_empty() {
            return Err(reject("empty component (trailing or doubled '/')"));
        }
        if component == "." || component == ".." {
            return Err(reject(&format!(
                "{component:?} components are traversal, not names"
            )));
        }
        if !component
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(reject(&format!(
                "component {component:?} is outside [A-Za-z0-9._-]"
            )));
        }
    }
    Ok(())
}

/// Ids (checkpoint, instance, container, resource): non-empty, bounded,
/// `[A-Za-z0-9_-]` — by construction never `"."`, `".."`, or a path.
fn validate_id(field: &'static str, value: &str, max: usize) -> Result<(), ManifestError> {
    if value.is_empty() || value.len() > max {
        return Err(invalid(
            field,
            format!("id {value:?} length is outside 1..={max}"),
        ));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(invalid(
            field,
            format!("id {value:?} is outside [A-Za-z0-9_-]"),
        ));
    }
    Ok(())
}

fn validate_capability(field: &'static str, value: &str) -> Result<(), ManifestError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(invalid(
            field,
            format!("capability token {value:?} is outside [a-z0-9_-]{{1,64}}"),
        ));
    }
    Ok(())
}

/// CRIU labels/cookies: opaque mapping hints. The charset admits
/// `mnt[cookie]`-style keys while excluding every path separator, so a
/// label can never quietly become a filesystem path (spec §4.1).
fn validate_criu_label(field: &'static str, value: &str) -> Result<(), ManifestError> {
    if value.is_empty() || value.len() > 64 {
        return Err(invalid(
            field,
            format!("CRIU label {value:?} length is outside 1..=64"),
        ));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'[' | b']'))
    {
        return Err(invalid(
            field,
            format!("CRIU label {value:?} contains characters outside the label charset"),
        ));
    }
    Ok(())
}

/// Bounded free text: non-empty, within `max` chars, no control
/// characters. Whitespace *inside* a value is the field's own business
/// (ids/tokens reject it via their charsets).
fn check_text(field: &'static str, value: &str, max: usize) -> Result<(), ManifestError> {
    if value.is_empty() || value.chars().count() > max {
        return Err(invalid(
            field,
            format!("value length is outside 1..={max} chars"),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(invalid(field, "value contains control characters"));
    }
    Ok(())
}

/// Image/layer digests: optional `sha256:` prefix, then 64 lowercase hex.
fn validate_digest(field: &'static str, value: &str) -> Result<(), ManifestError> {
    let hex = value.strip_prefix("sha256:").unwrap_or(value);
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid(
            field,
            format!("digest {value:?} is not sha256:<64 lowercase hex>"),
        ));
    }
    Ok(())
}

/// Checksum digests: bare 64-char lowercase hex, no prefix.
fn validate_checksum_hex(field: &'static str, value: &str) -> Result<(), ManifestError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid(
            field,
            format!("checksum digest {value:?} is not 64 lowercase hex chars"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn checksum(hex: char) -> Checksum {
        Checksum {
            algorithm: ChecksumAlgorithm::Sha256,
            digest_hex: hex.to_string().repeat(64),
        }
    }

    fn payload(path: &str, size: u64, hex: char) -> PayloadDescriptor {
        PayloadDescriptor {
            path: path.to_string(),
            size_bytes: size,
            checksum: checksum(hex),
        }
    }

    fn own_ns() -> NamespaceRef {
        NamespaceRef {
            ownership: NamespaceOwnership::Own,
            criu_label: None,
        }
    }

    fn etc_resource(
        id: &str,
        kind: ResourceKind,
        target: &str,
        path: &str,
        label: &str,
        hex: char,
    ) -> ResourceDescriptor {
        ResourceDescriptor {
            id: id.to_string(),
            kind,
            required: true,
            disposition: ResourceDisposition::CapturedInArtifact,
            payload: Some(payload(path, 4, hex)),
            mount_target: Some(target.to_string()),
            criu_label: Some(label.to_string()),
        }
    }

    fn valid_manifest() -> CheckpointManifest {
        let layer = format!("sha256:{}", "d".repeat(64));
        CheckpointManifest {
            format_version: FORMAT_VERSION,
            checkpoint_id: "ckpt-0123456789abcdef".to_string(),
            origin_instance_id: "instance-0123456789abcdef".to_string(),
            container_id: "cri-container-1".to_string(),
            engine_container_id: Some("engine-1".to_string()),
            cri_container_id: Some("cri-container-1".to_string()),
            created_at_unix_ns: 1_700_000_000_000_000_000,
            runtime: RuntimeIdentity {
                kiri_version: "0.3.0".to_string(),
                build_id: "test-build-1".to_string(),
                proto_protocol: 16,
            },
            criu: CriuIdentity {
                version: "4.3.1".to_string(),
                build_capabilities: vec!["external-mounts".to_string(), "inherit-fd".to_string()],
            },
            kernel_release: "6.8.0-147-generic".to_string(),
            architecture: "x86_64".to_string(),
            cgroup_mode: CgroupMode::V2,
            process_tree: ProcessTreeIdentity {
                root_pid_in_ns: 1,
                host_pid_at_capture: Some(15501),
                process_count: Some(1),
            },
            namespaces: NamespaceInventory {
                pid: own_ns(),
                net: own_ns(),
                ipc: own_ns(),
                mnt: own_ns(),
                uts: own_ns(),
                cgroup: own_ns(),
                user: own_ns(),
            },
            capture: CaptureInfo {
                mode: CaptureMode::LeaveRunning,
                collection: CollectionMechanism::Ptrace,
                consistency_point: ConsistencyPoint::PostDumpSeized,
            },
            image: ImageIdentity {
                image_ref: "localhost/m212counter:v1".to_string(),
                image_id: format!("sha256:{}", "f".repeat(64)),
                layers: vec![LayerIdentity {
                    digest: layer.clone(),
                    diff_id: Some(format!("sha256:{}", "e".repeat(64))),
                }],
            },
            rootfs: RootfsSnapshot {
                snapshot_format: SNAPSHOT_FORMAT_UPPER_TAR_V1.to_string(),
                upper_archive: payload("rootfs/upper.tar", 20_480, 'c'),
                lower_layer_digests: vec![layer],
                capabilities: RootfsCapabilities {
                    xattrs: true,
                    hardlinks: true,
                    sparse: true,
                    symlinks: true,
                    whiteouts: true,
                    numeric_owners: true,
                },
            },
            criu_images: CriuImageSet {
                path: CRIU_DIR.to_string(),
                total_size_bytes: 12_345,
                file_count: 42,
            },
            resources: vec![
                etc_resource(
                    "etc-hostname",
                    ResourceKind::EtcHostname,
                    "/etc/hostname",
                    "external/etc-hostname",
                    "hostname",
                    'a',
                ),
                etc_resource(
                    "etc-hosts",
                    ResourceKind::EtcHosts,
                    "/etc/hosts",
                    "external/etc-hosts",
                    "hosts",
                    'b',
                ),
                etc_resource(
                    "etc-resolv-conf",
                    ResourceKind::EtcResolvConf,
                    "/etc/resolv.conf",
                    "external/etc-resolv.conf",
                    "resolvconf",
                    '1',
                ),
                ResourceDescriptor {
                    id: "stdout".to_string(),
                    kind: ResourceKind::StdoutPipe,
                    required: true,
                    disposition: ResourceDisposition::RecreatedByRuntime,
                    payload: None,
                    mount_target: None,
                    criu_label: None,
                },
                ResourceDescriptor {
                    id: "stderr".to_string(),
                    kind: ResourceKind::StderrPipe,
                    required: true,
                    disposition: ResourceDisposition::RecreatedByRuntime,
                    payload: None,
                    mount_target: None,
                    criu_label: None,
                },
                ResourceDescriptor {
                    id: "stdin".to_string(),
                    kind: ResourceKind::StdinPipe,
                    required: false,
                    disposition: ResourceDisposition::RecreatedByRuntime,
                    payload: None,
                    mount_target: None,
                    criu_label: None,
                },
            ],
            state: ArtifactState::Complete,
        }
    }

    fn host_fixture() -> HostCompatibility {
        HostCompatibility {
            architecture: "x86_64".to_string(),
            kernel_release: "6.8.0-147-generic".to_string(),
            cgroup_mode: CgroupMode::V2,
            criu_version: CriuVersion {
                major: 4,
                minor: 3,
                patch: 1,
            },
            criu_check_passed: true,
            proto_protocol: 16,
            origin_instance_id: "instance-0123456789abcdef".to_string(),
        }
    }

    fn mutate_json(
        manifest: &CheckpointManifest,
        edit: impl FnOnce(&mut serde_json::Value),
    ) -> Vec<u8> {
        let mut value = serde_json::to_value(manifest).unwrap();
        edit(&mut value);
        serde_json::to_vec(&value).unwrap()
    }

    #[test]
    fn round_trip_preserves_manifest() {
        let manifest = valid_manifest();
        manifest.validate().unwrap();
        let bytes = manifest.to_bytes().unwrap();
        let parsed_text = String::from_utf8(bytes.clone()).unwrap();
        // Wire shape pins: snake_case, format version first-class.
        assert!(
            parsed_text.contains("\"format_version\":1"),
            "{parsed_text}"
        );
        assert!(parsed_text.contains("\"etc_hosts\""), "{parsed_text}");
        assert!(
            parsed_text.contains("\"captured_in_artifact\""),
            "{parsed_text}"
        );
        assert_eq!(CheckpointManifest::from_bytes(&bytes).unwrap(), manifest);
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(sha256_hex(b"abc").len(), 64);
        assert_ne!(sha256_hex(b"abc"), sha256_hex(b"abd"));
    }

    #[test]
    fn criu_version_parses_and_orders_semantically() {
        assert_eq!(CriuVersion::parse("4.3.1").unwrap().to_string(), "4.3.1");
        assert!(CriuVersion::parse("4.10.0").unwrap() > CriuVersion::parse("4.3.1").unwrap());
        assert!(CriuVersion::parse("4.3.1").unwrap().meets_security_floor());
        assert!(!CriuVersion::parse("4.3.0").unwrap().meets_security_floor());
        for bad in ["4.3", "4.3.1.2", "v4.3.1", "4.x.1", "", "4..1", "12345.0.0"] {
            assert!(
                matches!(
                    CriuVersion::parse(bad),
                    Err(ManifestError::InvalidField { .. })
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn unknown_future_versions_are_rejected_before_deserialization() {
        let manifest = valid_manifest();
        for (found, version) in [
            ("2".to_string(), serde_json::json!(2)),
            ("99".to_string(), serde_json::json!(99)),
            ("0".to_string(), serde_json::json!(0)),
        ] {
            let bytes = mutate_json(&manifest, |v| v["format_version"] = version);
            assert_eq!(
                CheckpointManifest::from_bytes(&bytes),
                Err(ManifestError::UnsupportedFormatVersion { found }),
                "version mutation must fail as unsupported, never partially parse"
            );
        }
        // Missing version and string version are also version errors, not
        // "missing field" accidents.
        let missing = mutate_json(&manifest, |v| {
            v.as_object_mut().unwrap().remove("format_version");
        });
        assert!(matches!(
            CheckpointManifest::from_bytes(&missing),
            Err(ManifestError::UnsupportedFormatVersion { .. })
        ));
        let stringy = mutate_json(&manifest, |v| v["format_version"] = serde_json::json!("1"));
        assert!(matches!(
            CheckpointManifest::from_bytes(&stringy),
            Err(ManifestError::UnsupportedFormatVersion { .. })
        ));
        // In-memory construction gets the same rule from validate().
        let mut future = valid_manifest();
        future.format_version = 2;
        assert!(matches!(
            future.validate(),
            Err(ManifestError::UnsupportedFormatVersion { .. })
        ));
    }

    #[test]
    fn corrupt_and_truncated_input_is_malformed_not_empty() {
        for bytes in [
            b"not json".as_slice(),
            b"{\"format_version\":1,".as_slice(),
            b"".as_slice(),
            b"[1,2]".as_slice(),
        ] {
            assert!(
                matches!(
                    CheckpointManifest::from_bytes(bytes),
                    Err(ManifestError::MalformedJson(_))
                ),
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn oversized_input_is_rejected_before_parsing() {
        let mut bytes = valid_manifest().to_bytes().unwrap();
        bytes.resize(MAX_MANIFEST_BYTES + 1, b' ');
        assert_eq!(
            CheckpointManifest::from_bytes(&bytes),
            Err(ManifestError::InputTooLarge {
                len: MAX_MANIFEST_BYTES + 1,
                max: MAX_MANIFEST_BYTES
            })
        );
    }

    #[test]
    fn missing_required_metadata_is_rejected() {
        let manifest = valid_manifest();
        for field in [
            "checkpoint_id",
            "origin_instance_id",
            "kernel_release",
            "resources",
        ] {
            let bytes = mutate_json(&manifest, |v| {
                v.as_object_mut().unwrap().remove(field);
            });
            assert!(
                matches!(
                    CheckpointManifest::from_bytes(&bytes),
                    Err(ManifestError::MalformedJson(_))
                ),
                "missing {field} must error, never default: {:?}",
                CheckpointManifest::from_bytes(&bytes)
            );
        }
        // Unknown fields are rejected too: no smuggling future fields
        // through a v1 reader.
        let smuggled = mutate_json(&manifest, |v| v["host_root"] = serde_json::json!("/etc"));
        assert!(matches!(
            CheckpointManifest::from_bytes(&smuggled),
            Err(ManifestError::MalformedJson(_))
        ));
    }

    #[test]
    fn invalid_ids_are_rejected() {
        for bad in [
            "",
            "../evil",
            "a/b",
            "a b",
            ".hidden",
            "a..b",
            "x".repeat(129).as_str(),
        ] {
            let mut manifest = valid_manifest();
            manifest.checkpoint_id = bad.to_string();
            assert!(
                matches!(
                    manifest.validate(),
                    Err(ManifestError::InvalidField {
                        field: "checkpoint_id",
                        ..
                    })
                ),
                "{bad:?}"
            );
        }
        let mut manifest = valid_manifest();
        manifest.origin_instance_id = "/run/kiri/x".to_string();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn invalid_timestamps_and_runtime_fields_are_rejected() {
        let mut manifest = valid_manifest();
        manifest.created_at_unix_ns = 0;
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::InvalidField {
                field: "created_at_unix_ns",
                ..
            })
        ));
        manifest.created_at_unix_ns = MAX_CREATED_UNIX_NS + 1;
        assert!(manifest.validate().is_err());
        let mut manifest = valid_manifest();
        manifest.runtime.proto_protocol = 0;
        assert!(manifest.validate().is_err());
        let mut manifest = valid_manifest();
        manifest.runtime.build_id = String::new();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn duplicate_resource_ids_and_payload_paths_are_rejected() {
        let mut manifest = valid_manifest();
        manifest.resources[1].id = manifest.resources[0].id.clone();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::DuplicateResourceId(_))
        ));

        let mut manifest = valid_manifest();
        // Same path as etc-hostname, different id/target.
        manifest.resources[1].payload.as_mut().unwrap().path = "external/etc-hostname".to_string();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::DuplicatePayloadPath(_))
        ));

        let mut manifest = valid_manifest();
        // Colliding with the rootfs archive path is also a duplicate.
        manifest.resources[0].payload.as_mut().unwrap().path = "rootfs/upper.tar".to_string();
        assert!(
            manifest.validate().is_err(),
            "prefix + duplicate rules must both bite"
        );

        let mut manifest = valid_manifest();
        manifest.resources[1].mount_target = Some("/etc/hostname".to_string());
        assert!(
            manifest.validate().is_err(),
            "duplicate mount target (or wrong etc target) must fail"
        );
    }

    #[test]
    fn absolute_and_traversing_paths_are_rejected() {
        for bad in [
            "/etc/passwd",
            "../secret",
            "external/../secret",
            "external//etc-hosts",
            "external/",
            "",
            "external\\etc-hosts",
            "external/./etc-hosts",
            "a/b/c/d/e/f/g/h/i",
        ] {
            assert!(
                validate_artifact_relative_path("path", bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
        for good in [
            "criu",
            "rootfs/upper.tar",
            "external/etc-resolv.conf",
            "external/a-b_c.d",
        ] {
            assert!(
                validate_artifact_relative_path("path", good).is_ok(),
                "{good:?}"
            );
        }
        // Through the manifest: a payload path escaping external/.
        let mut manifest = valid_manifest();
        manifest.resources[0].payload.as_mut().unwrap().path = "../outside".to_string();
        assert!(manifest.validate().is_err());
        let mut manifest = valid_manifest();
        manifest.resources[0].payload.as_mut().unwrap().path = "/run/kiri/hosts".to_string();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn mount_targets_and_criu_labels_are_not_host_paths() {
        let mut manifest = valid_manifest();
        manifest.resources[0].mount_target = Some("etc/hostname".to_string());
        assert!(manifest.validate().is_err(), "relative mount target");
        let mut manifest = valid_manifest();
        manifest.resources[0].mount_target = Some("/etc/../hostname".to_string());
        assert!(manifest.validate().is_err(), "traversing mount target");
        let mut manifest = valid_manifest();
        manifest.resources[0].mount_target = Some("/srv/other".to_string());
        assert!(
            manifest.validate().is_err(),
            "etc resources must declare their mandated target"
        );
        let mut manifest = valid_manifest();
        manifest.resources[0].criu_label = Some("/run/kiri/hostname".to_string());
        assert!(
            manifest.validate().is_err(),
            "a label containing '/' is a path in disguise"
        );
        let mut manifest = valid_manifest();
        manifest.resources[0].criu_label = Some("mnt[hosts]".to_string());
        assert!(
            manifest.validate().is_ok(),
            "bracketed CRIU keys are labels, allowed as hints"
        );
    }

    #[test]
    fn missing_required_etc_resources_are_rejected() {
        for kind in [
            ResourceKind::EtcHostname,
            ResourceKind::EtcHosts,
            ResourceKind::EtcResolvConf,
        ] {
            let mut manifest = valid_manifest();
            manifest.resources.retain(|r| r.kind != kind);
            assert_eq!(
                manifest.validate(),
                Err(ManifestError::MissingRequiredResource(kind))
            );
        }
        // A second etc_hosts is a contradiction, not a spare.
        let mut manifest = valid_manifest();
        let mut dupe = manifest.resources[1].clone();
        dupe.id = "etc-hosts-copy".to_string();
        manifest.resources.push(dupe);
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn contradictory_dispositions_are_rejected() {
        // etc resource pretending to be recreated.
        let mut manifest = valid_manifest();
        manifest.resources[0].disposition = ResourceDisposition::RecreatedByRuntime;
        manifest.resources[0].payload = None;
        assert!(manifest.validate().is_err());
        // Captured without payload.
        let mut manifest = valid_manifest();
        manifest.resources[0].payload = None;
        assert!(manifest.validate().is_err());
        // Pipe carrying a payload.
        let mut manifest = valid_manifest();
        manifest.resources[3].payload = Some(payload("external/stdout", 1, '9'));
        assert!(manifest.validate().is_err());
        // Bind mount claiming captured content (v1: sources are runtime-supplied).
        let mut manifest = valid_manifest();
        manifest.resources.push(ResourceDescriptor {
            id: "bind1".to_string(),
            kind: ResourceKind::BindMount,
            required: true,
            disposition: ResourceDisposition::CapturedInArtifact,
            payload: Some(payload("external/bind1", 1, '8')),
            mount_target: Some("/bind".to_string()),
            criu_label: Some("bind".to_string()),
        });
        assert!(manifest.validate().is_err());
        // Well-formed bind descriptor validates structurally (eligibility
        // is the layer that rejects it in v1).
        let mut manifest = valid_manifest();
        manifest.resources.push(ResourceDescriptor {
            id: "bind1".to_string(),
            kind: ResourceKind::BindMount,
            required: true,
            disposition: ResourceDisposition::ExternalMustSupply,
            payload: None,
            mount_target: Some("/bind".to_string()),
            criu_label: Some("bind".to_string()),
        });
        manifest.validate().unwrap();
    }

    #[test]
    fn invalid_checksum_metadata_is_rejected() {
        for bad in [
            "xyz",
            "A".repeat(64).as_str(),
            format!("sha256:{}", "a".repeat(64)).as_str(),
            "a".repeat(63).as_str(),
            "g".repeat(64).as_str(),
        ] {
            let mut manifest = valid_manifest();
            manifest.resources[0]
                .payload
                .as_mut()
                .unwrap()
                .checksum
                .digest_hex = bad.to_string();
            assert!(
                matches!(
                    manifest.validate(),
                    Err(ManifestError::InvalidField {
                        field: "checksum.digest_hex",
                        ..
                    })
                ),
                "{bad:?}"
            );
        }
        // Unknown algorithm fails at parse time.
        let bytes = mutate_json(&valid_manifest(), |v| {
            v["resources"][0]["payload"]["checksum"]["algorithm"] = serde_json::json!("md5");
        });
        assert!(matches!(
            CheckpointManifest::from_bytes(&bytes),
            Err(ManifestError::MalformedJson(_))
        ));
    }

    #[test]
    fn unknown_enums_are_rejected_at_parse() {
        let manifest = valid_manifest();
        let cases: Vec<fn(&mut serde_json::Value)> = vec![
            |v: &mut serde_json::Value| {
                v["resources"][0]["kind"] = serde_json::json!("socket_eavesdropper")
            },
            |v: &mut serde_json::Value| v["state"] = serde_json::json!("published"),
            |v: &mut serde_json::Value| v["cgroup_mode"] = serde_json::json!("v3"),
            |v: &mut serde_json::Value| v["capture"]["collection"] = serde_json::json!("telepathy"),
        ];
        for edit in cases {
            let bytes = mutate_json(&manifest, edit);
            assert!(
                matches!(
                    CheckpointManifest::from_bytes(&bytes),
                    Err(ManifestError::MalformedJson(_))
                ),
                "{:?}",
                CheckpointManifest::from_bytes(&bytes)
            );
        }
    }

    #[test]
    fn rootfs_metadata_inconsistencies_are_rejected() {
        let mut manifest = valid_manifest();
        manifest.rootfs.snapshot_format = "upper-tar-v99".to_string();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::UnsupportedSnapshotFormat(_))
        ));
        let mut manifest = valid_manifest();
        manifest.rootfs.lower_layer_digests = vec![format!("sha256:{}", "0".repeat(64))];
        assert_eq!(
            manifest.validate(),
            Err(ManifestError::InconsistentRootfsLayers)
        );
        let mut manifest = valid_manifest();
        manifest.criu_images.path = "criu-images".to_string();
        assert!(manifest.validate().is_err());
        let mut manifest = valid_manifest();
        manifest.rootfs.upper_archive.path = "external/upper.tar".to_string();
        assert!(
            manifest.validate().is_err(),
            "upper archive belongs under rootfs/"
        );
    }

    #[test]
    fn state_transition_table_is_exact() {
        use ArtifactState::*;
        let legal = [
            (Preparing, Complete),
            (Preparing, Failed),
            (Preparing, Deleting),
            (Complete, Deleting),
            (Complete, Corrupt),
            (Failed, Deleting),
            (Corrupt, Deleting),
        ];
        for from in [Preparing, Complete, Failed, Deleting, Corrupt] {
            for to in [Preparing, Complete, Failed, Deleting, Corrupt] {
                assert_eq!(
                    from.can_transition_to(to),
                    legal.contains(&(from, to)),
                    "{from:?} -> {to:?}"
                );
            }
        }
        assert!(Deleting.is_terminal());
        assert!(!Preparing.is_terminal() && !Complete.is_terminal());
    }

    #[test]
    fn registry_record_validation_and_manifest_matching() {
        let manifest = valid_manifest();
        let mut record = RegistryRecord {
            checkpoint_id: manifest.checkpoint_id.clone(),
            state: manifest.state,
            manifest_sha256_hex: sha256_hex(&manifest.to_bytes().unwrap()),
        };
        record.validate().unwrap();
        assert!(record.matches_manifest(&manifest));
        record.state = ArtifactState::Preparing;
        assert!(
            !record.matches_manifest(&manifest),
            "record/manifest state disagreement is detectable"
        );
        record.state = manifest.state;
        record.checkpoint_id = "other-id".to_string();
        assert!(!record.matches_manifest(&manifest));
        record.checkpoint_id = manifest.checkpoint_id.clone();
        record.manifest_sha256_hex = "not-hex".to_string();
        assert!(record.validate().is_err());
    }

    #[test]
    fn compatibility_accepts_matching_host() {
        valid_manifest()
            .validate_compatibility(&host_fixture())
            .unwrap();
        // A newer host CRIU is fine.
        let mut newer = host_fixture();
        newer.criu_version = CriuVersion {
            major: 5,
            minor: 0,
            patch: 2,
        };
        valid_manifest().validate_compatibility(&newer).unwrap();
    }

    #[test]
    fn compatibility_rejects_each_dimension_independently() {
        let manifest = valid_manifest();
        let mut host = host_fixture();
        host.kernel_release = "6.9.0-other".to_string();
        assert!(matches!(
            manifest.validate_compatibility(&host),
            Err(CompatibilityError::KernelMismatch { .. })
        ));

        let mut host = host_fixture();
        host.architecture = "aarch64".to_string();
        assert!(matches!(
            manifest.validate_compatibility(&host),
            Err(CompatibilityError::ArchitectureMismatch { .. })
        ));

        let mut alien = valid_manifest();
        alien.architecture = "riscv64".to_string();
        assert!(matches!(
            alien.validate_compatibility(&host_fixture()),
            Err(CompatibilityError::UnsupportedArchitecture(_))
        ));

        let mut host = host_fixture();
        host.cgroup_mode = CgroupMode::Hybrid;
        assert!(matches!(
            manifest.validate_compatibility(&host),
            Err(CompatibilityError::CgroupModeMismatch { .. })
        ));

        // Host CRIU older than the capturing CRIU.
        let mut captured_newer = valid_manifest();
        captured_newer.criu.version = "5.1.0".to_string();
        assert!(matches!(
            captured_newer.validate_compatibility(&host_fixture()),
            Err(CompatibilityError::HostCriuOlderThanManifest { .. })
        ));

        // Below the security floor, on either side.
        let mut old_capture = valid_manifest();
        old_capture.criu.version = "4.2.1".to_string();
        assert!(matches!(
            old_capture.validate_compatibility(&host_fixture()),
            Err(CompatibilityError::ManifestCriuBelowSecurityFloor { .. })
        ));
        let mut host = host_fixture();
        host.criu_version = CriuVersion {
            major: 4,
            minor: 3,
            patch: 0,
        };
        assert!(matches!(
            manifest.validate_compatibility(&host),
            Err(CompatibilityError::HostCriuBelowSecurityFloor { .. })
        ));

        // criu check failing is distinct from version problems.
        let mut host = host_fixture();
        host.criu_check_passed = false;
        assert!(matches!(
            manifest.validate_compatibility(&host),
            Err(CompatibilityError::CriuCheckFailed)
        ));

        let mut host = host_fixture();
        host.proto_protocol = 16;
        assert!(matches!(
            manifest.validate_compatibility(&host),
            Err(CompatibilityError::ProtocolMismatch { .. })
        ));

        let mut host = host_fixture();
        host.origin_instance_id = "another-instance".to_string();
        assert!(matches!(
            manifest.validate_compatibility(&host),
            Err(CompatibilityError::ProvenanceMismatch { .. })
        ));

        // An invalid manifest never reaches dimension checks.
        let mut broken = valid_manifest();
        broken.checkpoint_id = "../x".to_string();
        assert!(matches!(
            broken.validate_compatibility(&host_fixture()),
            Err(CompatibilityError::InvalidManifest(_))
        ));
    }

    fn fixture_root(name: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("kiri-ckpt-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn write_payload(root: &Path, path: &str, bytes: &[u8]) {
        let full = root.join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, bytes).unwrap();
    }

    /// A manifest whose recorded sizes match the fixture files below.
    fn tree_manifest() -> CheckpointManifest {
        let mut manifest = valid_manifest();
        manifest.rootfs.upper_archive.size_bytes = 5;
        for resource in manifest.resources.iter_mut() {
            if let Some(payload) = &mut resource.payload {
                payload.size_bytes = 4;
            }
        }
        manifest
    }

    fn build_tree(root: &Path) {
        write_payload(root, "rootfs/upper.tar", b"upper");
        write_payload(root, "external/etc-hostname", b"host");
        write_payload(root, "external/etc-hosts", b"host");
        write_payload(root, "external/etc-resolv.conf", b"host");
        fs::create_dir_all(root.join("criu")).unwrap();
        fs::write(root.join("criu/core-1.img"), b"img").unwrap();
    }

    #[test]
    fn artifact_tree_validation_accepts_a_well_formed_tree() {
        let root = fixture_root("tree-ok");
        build_tree(&root);
        tree_manifest().validate_artifact_tree(&root).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn artifact_tree_validation_rejects_missing_and_wrong_size_payloads() {
        let root = fixture_root("tree-missing");
        build_tree(&root);
        fs::remove_file(root.join("external/etc-hosts")).unwrap();
        assert!(matches!(
            tree_manifest().validate_artifact_tree(&root),
            Err(ManifestError::ArtifactTreeInvalid(_))
        ));
        let _ = fs::remove_dir_all(&root);

        let root = fixture_root("tree-size");
        build_tree(&root);
        fs::write(root.join("external/etc-hosts"), b"longer-content").unwrap();
        assert!(matches!(
            tree_manifest().validate_artifact_tree(&root),
            Err(ManifestError::ArtifactTreeInvalid(_))
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn artifact_tree_validation_rejects_symlink_escape() {
        // Symlinked payload file pointing outside the artifact.
        let root = fixture_root("tree-symlink-file");
        let outside = fixture_root("tree-outside-file");
        build_tree(&root);
        fs::write(outside.join("secret"), b"host").unwrap();
        fs::remove_file(root.join("external/etc-hosts")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), root.join("external/etc-hosts"))
            .unwrap();
        assert!(matches!(
            tree_manifest().validate_artifact_tree(&root),
            Err(ManifestError::ArtifactTreeInvalid(_))
        ));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);

        // Symlinked directory component.
        let root = fixture_root("tree-symlink-dir");
        let outside = fixture_root("tree-outside-dir");
        build_tree(&root);
        fs::write(outside.join("etc-hosts"), b"host").unwrap();
        fs::remove_dir_all(root.join("external")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("external")).unwrap();
        assert!(matches!(
            tree_manifest().validate_artifact_tree(&root),
            Err(ManifestError::ArtifactTreeInvalid(_))
        ));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
