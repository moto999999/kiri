//! Persistent, scan-derived checkpoint artifact registry (M2.14).
//!
//! Implements the v1 registry from
//! `docs/native-cri/checkpoint-artifact-format.md` §3/§7 (§7.3's
//! decision: the registry is *derived by scanning* committed artifact
//! directories — there is deliberately no index file or database in
//! v1; committed directories and their `manifest.json` files are the
//! source of truth, and [`RegistryRecord`]s are recomputed at scan
//! time from the exact manifest bytes).
//!
//! Layout under the Kiri Store root (`<store>/checkpoints/`):
//!
//! ```text
//! checkpoints/
//!   <checkpoint-id>/        committed, reader-visible artifacts
//!     manifest.json         CheckpointManifest, state=complete
//!     criu/                 CRIU-owned images (count/size recorded)
//!     rootfs/upper.tar      checksummed payload
//!     external/…            checksummed captured payloads
//!   .staging/<id>/          in-progress publication, never listed
//!   .deleting/<id>/         deletion quarantine (atomic unpublish)
//!   .lock                   cross-process registry lock file
//! ```
//!
//! Publication durability order (commit): verify every payload
//! (presence, size, streaming SHA-256) and the CRIU directory
//! census → `sync_all` each payload file → sync directories
//! bottom-up → write `manifest.json` and sync it → sync the staging
//! directory → take the registry lock (in-process mutex, then
//! `flock`) → no-replace rename staging → final (Linux
//! `renameat2(RENAME_NOREPLACE)`; other platforms fail explicitly
//! with [`RegistryError::UnsupportedPlatform`] rather than silently
//! falling back to replacing rename semantics) → sync the registry
//! parent (and staging parent). Only then is publication reported
//! durable; a parent-sync failure after a successful rename is
//! reconciled against the on-disk result and reported as
//! [`CommitReceipt::parent_synced`] = false, never by deleting or
//! overwriting the published directory.
//!
//! Path safety: ids are validated before any path is built
//! ([`validate_checkpoint_id`]); payload references come only from
//! the validated manifest and are re-validated as artifact-relative
//! paths; no component of any walked path may be a symlink;
//! payloads are opened with `O_NOFOLLOW` where available and their
//! size/digest verified while streaming; recursive deletion walks
//! with `symlink_metadata` and unlinks symlinks themselves rather
//! than following them, and refuses to recurse into a path whose
//! identity/containment was not just verified. `canonicalize` is
//! never used as a security boundary.
//!
//! Concurrency: an in-process mutex serialises registry *decisions*
//! (begin/commit/delete critical sections; payload streaming to a
//! staging directory happens outside it), and an OS-level `flock` on
//! `.lock` serialises them across processes sharing one Store root
//! (Kiri's image Store already assumes multiple processes can open
//! one root — its index lock file is the precedent). Read/use leases
//! are in-process RAII ([`ArtifactLease`]) whose counts are keyed by
//! the canonical registry root in a process-global table (M2.22):
//! every instance opened over the same root in this process — the
//! Engine's shared registry, a capture call's fresh instance — shares
//! one lease table, so a lease taken through any instance refuses
//! deletion through every other. (Before M2.22 the table was
//! per-instance and a second instance could delete under a live
//! lease; the `.lock` flock never covered lease lifetime, only each
//! delete's own critical section.) A lease still cannot survive a
//! daemon restart, so a stale lease never blocks deletion forever.
//! Cross-process readers that already opened payloads keep working
//! through an unpublish rename (POSIX open-file semantics); that
//! rename — not the recursive removal — is the visibility transition.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sha2::{Digest as _, Sha256};

use super::checkpoint::{
    ArtifactState, Checksum, ChecksumAlgorithm, CriuImageSet, EXTERNAL_PREFIX,
    MAX_MANIFEST_BYTES, ParsedManifest, PayloadDescriptor, ROOTFS_PREFIX, RegistryRecord,
    validate_checkpoint_id,
};

/// Directory name of the registry root inside the Kiri Store root.
pub const REGISTRY_DIR: &str = "checkpoints";
/// Staging area inside the registry root (never reader-visible).
pub const STAGING_DIR: &str = ".staging";
/// Deletion-quarantine area inside the registry root.
pub const DELETING_DIR: &str = ".deleting";
/// Cross-process registry lock file inside the registry root.
pub const LOCK_FILE_NAME: &str = ".lock";
/// Manifest file name inside every artifact directory.
pub const MANIFEST_FILE: &str = "manifest.json";

/// Registry failures. Individual invalid artifacts found by a scan
/// are *data* ([`InvalidArtifact`]), not this error: a scan never
/// fails (or silently drops evidence) because one artifact is bad.
#[derive(Debug)]
pub enum RegistryError {
    /// Checkpoint id failed [`super::checkpoint::validate_checkpoint_id`].
    InvalidCheckpointId(String),
    /// An artifact-relative path failed manifest path validation.
    InvalidArtifactPath(String),
    /// A manifest (or the checkpoint-id rule) failed M2.13 validation.
    Manifest(super::checkpoint::ManifestError),
    /// A commit-time state/id inconsistency (wrong state, id ≠ dir).
    InvalidState(String),
    /// The requested checkpoint/staging entry does not exist.
    NotFound(String),
    /// The id is taken (committed or already staged); publication
    /// never overwrites an existing artifact.
    AlreadyExists(String),
    /// An explicit deletion was refused because a read/use lease is held.
    Leased(String),
    /// On-disk state is corrupt or unsafe to act on (symlink where a
    /// directory was required, interrupted deletion needing recovery…).
    Corrupt(String),
    /// The operation needs a platform primitive this build lacks
    /// (no-replace rename off Linux, `flock` off Unix). Explicit,
    /// never a silent semantic fallback.
    UnsupportedPlatform(String),
    Io(io::Error),
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegistryError::InvalidCheckpointId(id) => {
                write!(f, "invalid checkpoint id {id:?}")
            }
            RegistryError::InvalidArtifactPath(p) => {
                write!(f, "invalid artifact path {p:?}")
            }
            RegistryError::Manifest(e) => write!(f, "{e}"),
            RegistryError::InvalidState(why) => write!(f, "invalid artifact state: {why}"),
            RegistryError::NotFound(what) => write!(f, "not found: {what}"),
            RegistryError::AlreadyExists(what) => write!(f, "already exists: {what}"),
            RegistryError::Leased(id) => write!(f, "checkpoint {id} is in use (leased)"),
            RegistryError::Corrupt(why) => write!(f, "corrupt checkpoint registry state: {why}"),
            RegistryError::UnsupportedPlatform(why) => {
                write!(f, "unsupported platform for checkpoint registry: {why}")
            }
            RegistryError::Io(e) => write!(f, "checkpoint registry I/O error: {e}"),
        }
    }
}

impl std::error::Error for RegistryError {}

impl From<io::Error> for RegistryError {
    fn from(e: io::Error) -> Self {
        RegistryError::Io(e)
    }
}

impl From<super::checkpoint::ManifestError> for RegistryError {
    fn from(e: super::checkpoint::ManifestError) -> Self {
        RegistryError::Manifest(e)
    }
}

fn corrupt(why: impl Into<String>) -> RegistryError {
    RegistryError::Corrupt(why.into())
}

// ---- filesystem-operation seam ---------------------------------------------

/// The narrow filesystem surface the registry's durability order is
/// built from. Production uses [`RealFsOps`]; tests inject failures
/// at each sync/rename boundary without needing real power loss.
pub trait RegistryFsOps: Send + Sync {
    /// Flush one regular file's data + metadata (`sync_all`).
    fn sync_file(&self, path: &Path) -> io::Result<()>;
    /// Flush one directory's entries (`sync_all` on the directory).
    fn sync_dir(&self, path: &Path) -> io::Result<()>;
    /// Atomically rename `from` → `to`, failing (`AlreadyExists`)
    /// instead of replacing anything at `to`.
    fn rename_noreplace(&self, from: &Path, to: &Path) -> io::Result<()>;
}

/// Production [`RegistryFsOps`]. The no-replace rename is Linux
/// `renameat2(RENAME_NOREPLACE)`; directory sync and `flock` are
/// Unix primitives — elsewhere they fail explicitly.
#[derive(Debug, Default)]
pub struct RealFsOps;

impl RealFsOps {
    fn sync_path(path: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            File::open(path)?.sync_all()
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "directory/file sync is not available on this platform",
            ))
        }
    }
}

impl RegistryFsOps for RealFsOps {
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        Self::sync_path(path)
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        Self::sync_path(path)
    }

    fn rename_noreplace(&self, from: &Path, to: &Path) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let c_from = std::ffi::CString::new(from.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
            let c_to = std::ffi::CString::new(to.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
            // SAFETY: both C strings outlive the call; AT_FDCWD-relative
            // plain paths, no file descriptors are borrowed.
            let ret = unsafe {
                libc::renameat2(
                    libc::AT_FDCWD,
                    c_from.as_ptr(),
                    libc::AT_FDCWD,
                    c_to.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            };
            if ret != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (from, to);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "renameat2(RENAME_NOREPLACE) is not available on this platform",
            ))
        }
    }
}

// ---- scan / recovery reports ------------------------------------------------

/// One validated, committed checkpoint as found by a scan.
#[derive(Debug, Clone)]
pub struct CheckpointEntry {
    /// Scan-derived record: identity + `complete` state + SHA-256 over
    /// the exact `manifest.json` bytes (spec §5.1/§7.1).
    pub record: RegistryRecord,
    pub manifest: ParsedManifest,
    /// The committed artifact directory (`<root>/<checkpoint-id>`).
    pub path: PathBuf,
}

/// One directory that is *not* a usable committed checkpoint,
/// reported with its reason and never silently dropped or removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidArtifact {
    /// Directory (or entry) name as found in the registry root.
    pub directory_name: String,
    pub reason: String,
}

/// The result of scanning the committed namespace: valid artifacts
/// and invalid ones, both in deterministic (name) order.
#[derive(Debug, Default)]
pub struct ScanReport {
    pub valid: Vec<CheckpointEntry>,
    pub invalid: Vec<InvalidArtifact>,
}

impl ScanReport {
    /// Ids of the valid artifacts, in scan (sorted) order.
    pub fn valid_ids(&self) -> Vec<&str> {
        self.valid
            .iter()
            .map(|e| e.record.checkpoint_id.as_str())
            .collect()
    }
}

/// The result of a recovery pass. Recovery *classifies*; it never
/// deletes staging/quarantine/corrupt evidence on its own — cleanup
/// is explicit ([`CheckpointRegistry::discard_staging`],
/// [`CheckpointRegistry::delete`]).
#[derive(Debug, Default)]
pub struct RecoveryReport {
    /// Committed namespace, as [`CheckpointRegistry::list`] sees it.
    pub committed: ScanReport,
    /// Complete-looking staging directories (interrupted publications).
    /// By definition incomplete; never listed as committed.
    pub staging: Vec<String>,
    /// Quarantined trees (interrupted deletions awaiting `delete`).
    pub deleting: Vec<String>,
    /// Entry names in `.staging/`/`.deleting/` that are neither valid
    /// ids nor plain directories (symlinks, invalid names, files).
    pub unexpected: Vec<String>,
}

/// The outcome of a successful publication.
#[derive(Debug, Clone)]
pub struct CommitReceipt {
    pub record: RegistryRecord,
    /// True when the registry parent directory was synced after the
    /// rename, making the publication durable. False means the
    /// rename succeeded and the artifact is committed and visible,
    /// but the parent sync failed (reconciled on disk, never undone
    /// by deleting/overwriting): the caller must treat durability
    /// as uncertain and may re-check with a scan.
    pub parent_synced: bool,
}

impl CommitReceipt {
    /// Whether publication completed the full durability order.
    pub fn is_durable(&self) -> bool {
        self.parent_synced
    }
}

// ---- RAII lease --------------------------------------------------------------

/// Process-global lease tables, keyed by canonical registry root
/// (M2.22 §9). Every `CheckpointRegistry` opened over the same root
/// in this process shares the table for that root; different roots
/// never share counts. An entry is kept for the process lifetime
/// (one Store root in a daemon; test roots are unique), even at
/// count zero — removing it would race a concurrent opener handing
/// out a second table for the same root.
static LEASE_TABLES: std::sync::LazyLock<
    Mutex<HashMap<PathBuf, Arc<Mutex<HashMap<String, usize>>>>>,
> = std::sync::LazyLock::new(Mutex::default);

fn shared_lease_table(root: &Path) -> Arc<Mutex<HashMap<String, usize>>> {
    // Canonicalize so alternate spellings (symlinked or `..`-bearing
    // paths) of one root share a table. The layout exists by the time
    // this runs, so canonicalize should succeed; fall back to the
    // path as given rather than failing construction.
    let key = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut tables = LEASE_TABLES.lock().unwrap_or_else(|e| e.into_inner());
    tables
        .entry(key)
        .or_insert_with(|| Arc::new(Mutex::new(HashMap::new())))
        .clone()
}

/// A read/use lease on one committed artifact. While any lease is
/// held, [`CheckpointRegistry::delete`] refuses that id with
/// [`RegistryError::Leased`] — through any registry instance over the
/// same root in this process (the lease table is keyed by root, see
/// [`shared_lease_table`]). Released exactly once on drop — every
/// error/cancellation path included — and incapable of surviving a
/// daemon restart (the table is in-memory), so a stale lease never
/// blocks deletion forever.
#[derive(Debug)]
pub struct ArtifactLease {
    leases: Arc<Mutex<HashMap<String, usize>>>,
    checkpoint_id: String,
}

impl ArtifactLease {
    pub fn checkpoint_id(&self) -> &str {
        &self.checkpoint_id
    }
}

impl Drop for ArtifactLease {
    fn drop(&mut self) {
        let mut leases = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = leases.get_mut(&self.checkpoint_id) {
            *n -= 1;
            if *n == 0 {
                leases.remove(&self.checkpoint_id);
            }
        }
    }
}

// ---- the registry -------------------------------------------------------------

/// The scan-derived checkpoint registry rooted at a Store's
/// `checkpoints/` directory. Cheap to clone's worth of `Arc`s inside;
/// share one `Arc<CheckpointRegistry>` across the daemon.
pub struct CheckpointRegistry {
    root: PathBuf,
    staging_root: PathBuf,
    deleting_root: PathBuf,
    lock_file: PathBuf,
    /// Serialises registry decisions in-process. Taken before the
    /// `flock` in [`lock_registry`](Self::lock_registry), always in
    /// that order, and never held across payload *writing* (staging
    /// I/O happens on the caller's `StagedPublication`).
    mutex: Mutex<()>,
    /// Lease counts for this root, shared process-wide across every
    /// instance over the same root (see [`shared_lease_table`]).
    leases: Arc<Mutex<HashMap<String, usize>>>,
    ops: Arc<dyn RegistryFsOps>,
}

impl std::fmt::Debug for CheckpointRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckpointRegistry")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

/// Holds the registry decision lock (in-process mutex + cross-process
/// `flock`) for one critical section.
struct RegistryLock<'a> {
    _mutex: std::sync::MutexGuard<'a, ()>,
    _file: File,
}

impl CheckpointRegistry {
    /// Opens (creating if needed, `0700`) the registry under a Kiri
    /// Store root: `<store_root>/checkpoints`.
    pub fn open(store_root: &Path) -> Result<Self, RegistryError> {
        Self::open_at(store_root.join(REGISTRY_DIR))
    }

    /// Opens (creating if needed) a registry at an explicit
    /// checkpoints root — tests use isolated temporary roots.
    pub fn open_at(root: PathBuf) -> Result<Self, RegistryError> {
        Self::open_at_with_ops(root, Arc::new(RealFsOps))
    }

    /// As [`open_at`](Self::open_at) with an injected filesystem seam.
    pub fn open_at_with_ops(
        root: PathBuf,
        ops: Arc<dyn RegistryFsOps>,
    ) -> Result<Self, RegistryError> {
        let mut registry = CheckpointRegistry {
            staging_root: root.join(STAGING_DIR),
            deleting_root: root.join(DELETING_DIR),
            lock_file: root.join(LOCK_FILE_NAME),
            root,
            mutex: Mutex::new(()),
            leases: Arc::new(Mutex::new(HashMap::new())),
            ops,
        };
        registry.ensure_layout()?;
        // Now the root exists and canonicalizes: adopt the shared
        // per-root lease table (M2.22), replacing the placeholder.
        registry.leases = shared_lease_table(&registry.root.clone());
        Ok(registry)
    }

    /// The checkpoints root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn ensure_layout(&self) -> Result<(), RegistryError> {
        ensure_private_dir(&self.root)?;
        ensure_private_dir(&self.staging_root)?;
        ensure_private_dir(&self.deleting_root)?;
        // The lock file: created once, never a symlink.
        match self.lock_file.symlink_metadata() {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_file() {
                    return Err(corrupt(format!(
                        "{} is not a regular file",
                        self.lock_file.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                create_private_file(&self.lock_file)?;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// Takes the decision lock: in-process mutex first, then the
    /// cross-process `flock`. The order is fixed everywhere.
    fn lock_registry(&self) -> Result<RegistryLock<'_>, RegistryError> {
        let mutex = self.mutex.lock().unwrap_or_else(|e| e.into_inner());
        let file = open_no_follow(&self.lock_file)?;
        flock_exclusive(&file)?;
        Ok(RegistryLock {
            _mutex: mutex,
            _file: file,
        })
    }

    /// Scans the committed namespace. Valid artifacts (manifest
    /// parses, validates, `state == complete`, id == directory name,
    /// every payload present with exact size and SHA-256, CRIU census
    /// matches) are returned in deterministic order; everything else
    /// in the root is reported in `invalid` with its reason — never
    /// silently dropped, never auto-deleted. Staging/quarantine/lock
    /// entries are internal and never listed as artifacts.
    pub fn list(&self) -> Result<ScanReport, RegistryError> {
        let mut report = ScanReport::default();
        let entries = match read_dir_sorted(&self.root) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(report),
            Err(e) => return Err(e.into()),
        };
        for (name, path) in entries {
            if name == STAGING_DIR || name == DELETING_DIR || name == LOCK_FILE_NAME {
                continue;
            }
            match validate_checkpoint_id(&name) {
                Ok(()) => {}
                Err(e) => {
                    report.invalid.push(InvalidArtifact {
                        directory_name: name,
                        reason: format!("invalid checkpoint id directory name: {e}"),
                    });
                    continue;
                }
            }
            match validate_committed_dir(&path, &name, &self.ops) {
                Ok(entry) => report.valid.push(entry),
                Err(reason) => report.invalid.push(InvalidArtifact {
                    directory_name: name,
                    reason,
                }),
            }
        }
        Ok(report)
    }

    /// Reads and fully validates one committed checkpoint by id.
    pub fn read(&self, checkpoint_id: &str) -> Result<CheckpointEntry, RegistryError> {
        super::checkpoint::validate_checkpoint_id(checkpoint_id)?;
        let path = self.root.join(checkpoint_id);
        match path.symlink_metadata() {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(corrupt(format!("{} is a symlink", path.display())));
                }
                if !md.is_dir() {
                    return Err(corrupt(format!("{} is not a directory", path.display())));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(RegistryError::NotFound(checkpoint_id.to_string()));
            }
            Err(e) => return Err(e.into()),
        }
        validate_committed_dir(&path, checkpoint_id, &self.ops)
            .map_err(corrupt)
            .and_then(|entry| {
                if entry.record.checkpoint_id == checkpoint_id {
                    Ok(entry)
                } else {
                    Err(corrupt(format!(
                        "manifest checkpoint_id {:?} does not match directory {checkpoint_id:?}",
                        entry.record.checkpoint_id
                    )))
                }
            })
            .map_err(|e| match e {
                RegistryError::Corrupt(reason) => {
                    RegistryError::Corrupt(format!("{checkpoint_id}: {reason}"))
                }
                other => other,
            })
    }

    /// Classifies on-disk state for restart recovery: committed scan
    /// plus staging (interrupted publications) and quarantine
    /// (interrupted deletions). Purely a report — nothing is removed.
    pub fn recover(&self) -> Result<RecoveryReport, RegistryError> {
        let mut report = RecoveryReport {
            committed: self.list()?,
            ..Default::default()
        };
        for (root, sink) in [
            (&self.staging_root, &mut report.staging),
            (&self.deleting_root, &mut report.deleting),
        ] {
            match root.symlink_metadata() {
                Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {}
                Ok(_) => {
                    report.unexpected.push(
                        root.file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned(),
                    );
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            }
            for (name, path) in read_dir_sorted(root)? {
                let is_dir = path
                    .symlink_metadata()
                    .map(|md| md.is_dir() && !md.file_type().is_symlink())
                    .unwrap_or(false);
                if is_dir && super::checkpoint::validate_checkpoint_id(&name).is_ok() {
                    sink.push(name);
                } else {
                    report.unexpected.push(name);
                }
            }
        }
        Ok(report)
    }

    /// Begins a publication: creates `.staging/<id>` (`0700`) for the
    /// caller to fill, failing if the id is already committed or
    /// staged (an id collision never overwrites; a crashed earlier
    /// attempt is explicitly discarded via
    /// [`discard_staging`](Self::discard_staging) first).
    pub fn begin_publication(
        self: &Arc<Self>,
        checkpoint_id: &str,
    ) -> Result<StagedPublication, RegistryError> {
        super::checkpoint::validate_checkpoint_id(checkpoint_id)?;
        let _lock = self.lock_registry()?;
        let final_path = self.root.join(checkpoint_id);
        if final_path.symlink_metadata().is_ok() {
            return Err(RegistryError::AlreadyExists(format!(
                "checkpoint {checkpoint_id} is already committed"
            )));
        }
        let staging_path = self.staging_root.join(checkpoint_id);
        match staging_path.symlink_metadata() {
            Ok(_) => {
                return Err(RegistryError::AlreadyExists(format!(
                    "checkpoint {checkpoint_id} is already staged (discard it explicitly first)"
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        create_private_dir(&staging_path)?;
        self.ops.sync_dir(&self.staging_root).map_err(|e| {
            RegistryError::Io(io::Error::new(
                e.kind(),
                format!("syncing staging root after creating {checkpoint_id}: {e}"),
            ))
        })?;
        Ok(StagedPublication {
            registry: self.clone(),
            checkpoint_id: checkpoint_id.to_string(),
            path: staging_path,
        })
    }

    /// Explicitly removes one staging tree (an abandoned or failed
    /// publication). Containment is verified first; symlinks inside
    /// are unlinked, never followed.
    pub fn discard_staging(&self, checkpoint_id: &str) -> Result<(), RegistryError> {
        super::checkpoint::validate_checkpoint_id(checkpoint_id)?;
        let _lock = self.lock_registry()?;
        let path = self.staging_root.join(checkpoint_id);
        match path.symlink_metadata() {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_dir() {
                    return Err(corrupt(format!(
                        "staging path {} is not a plain directory; refusing to delete through it",
                        path.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(RegistryError::NotFound(format!(
                    "no staging checkpoint {checkpoint_id}"
                )));
            }
            Err(e) => return Err(e.into()),
        }
        remove_tree_no_follow(&path)?;
        self.ops.sync_dir(&self.staging_root)?;
        Ok(())
    }

    /// Acquires a read/use lease on a committed, fully validated
    /// checkpoint. The lease is RAII: drop releases it on every path.
    /// The count is registered under the registry decision lock (the
    /// same lock [`delete`](Self::delete) checks it under) after
    /// re-confirming the artifact is still committed, so a delete
    /// racing this acquisition either wins first (this lease then
    /// fails `NotFound`) or sees the incremented count and refuses —
    /// never both a granted lease and a deleted tree. Lock order is
    /// registry lock before lease table everywhere.
    pub fn acquire_lease(&self, checkpoint_id: &str) -> Result<ArtifactLease, RegistryError> {
        self.read(checkpoint_id)?;
        let _lock = self.lock_registry()?;
        let path = self.root.join(checkpoint_id);
        match path.symlink_metadata() {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_dir() {
                    return Err(corrupt(format!("{checkpoint_id}: not a plain directory")));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(RegistryError::NotFound(checkpoint_id.to_string()));
            }
            Err(e) => return Err(e.into()),
        }
        let mut leases = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        *leases.entry(checkpoint_id.to_string()).or_insert(0) += 1;
        Ok(ArtifactLease {
            leases: self.leases.clone(),
            checkpoint_id: checkpoint_id.to_string(),
        })
    }

    /// Live lease count for one id (diagnostics/tests).
    pub fn lease_count(&self, checkpoint_id: &str) -> usize {
        self.leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(checkpoint_id)
            .copied()
            .unwrap_or(0)
    }

    /// Deletes one checkpoint: refuses while leased, atomically
    /// unpublishes by renaming `<root>/<id>` into `.deleting/<id>`
    /// (the visibility transition), then removes the quarantined
    /// tree without following symlinks and syncs the parents. An
    /// interrupted earlier deletion (tree already in `.deleting/`)
    /// is resumed and finished. Explicitly deleting a *corrupt*
    /// committed artifact is allowed — it is the operator's
    /// recovery action — but a symlink/non-directory at the id is
    /// refused rather than deleted through.
    pub fn delete(&self, checkpoint_id: &str) -> Result<(), RegistryError> {
        super::checkpoint::validate_checkpoint_id(checkpoint_id)?;
        let _lock = self.lock_registry()?;
        if self.lease_count(checkpoint_id) > 0 {
            return Err(RegistryError::Leased(checkpoint_id.to_string()));
        }
        let committed = self.root.join(checkpoint_id);
        let quarantined = self.deleting_root.join(checkpoint_id);
        let committed_md = committed.symlink_metadata();
        let quarantined_md = quarantined.symlink_metadata();
        let quarantined_exists = quarantined_md.is_ok();
        match (committed_md, quarantined_md) {
            (Ok(md), _) => {
                if md.file_type().is_symlink() || !md.is_dir() {
                    return Err(corrupt(format!(
                        "{} is not a plain directory; refusing to delete through it",
                        committed.display()
                    )));
                }
                if quarantined_exists {
                    return Err(corrupt(format!(
                        "both {} and {} exist; reconcile with recover() before deleting",
                        committed.display(),
                        quarantined.display()
                    )));
                }
                self.ops
                    .rename_noreplace(&committed, &quarantined)
                    .map_err(map_rename_error)?;
                self.ops.sync_dir(&self.root).map_err(RegistryError::Io)?;
                self.ops
                    .sync_dir(&self.deleting_root)
                    .map_err(RegistryError::Io)?;
            }
            (Err(e), Ok(md)) if e.kind() == io::ErrorKind::NotFound => {
                // Resume an interrupted deletion.
                if md.file_type().is_symlink() || !md.is_dir() {
                    return Err(corrupt(format!(
                        "{} is not a plain directory; refusing to delete through it",
                        quarantined.display()
                    )));
                }
            }
            (Err(e), Err(_)) if e.kind() == io::ErrorKind::NotFound => {
                return Err(RegistryError::NotFound(checkpoint_id.to_string()));
            }
            (Err(e), _) => return Err(e.into()),
        }
        remove_tree_no_follow(&quarantined)?;
        self.ops.sync_dir(&self.deleting_root)?;
        Ok(())
    }
}

/// One in-progress publication in `.staging/<id>`. The caller writes
/// payloads (via [`write_payload`](Self::write_payload) for
/// Kiri-managed files, or directly under `criu/` for CRIU-produced
/// images in the future capture milestone), then calls
/// [`commit`](Self::commit). Dropping without committing leaves the
/// staging tree for recovery to classify — it is never committed
/// implicitly and never listed.
pub struct StagedPublication {
    registry: Arc<CheckpointRegistry>,
    checkpoint_id: String,
    path: PathBuf,
}

impl std::fmt::Debug for StagedPublication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedPublication")
            .field("checkpoint_id", &self.checkpoint_id)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl StagedPublication {
    pub fn checkpoint_id(&self) -> &str {
        &self.checkpoint_id
    }

    /// The staging directory the caller fills.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Creates an artifact-relative directory (`criu` for the CRIU
    /// image set) inside staging, `0700`, refusing symlink components.
    pub fn ensure_dir(&self, relative: &str) -> Result<PathBuf, RegistryError> {
        super::checkpoint::validate_artifact_relative_path("staging path", relative)
            .map_err(|e| RegistryError::InvalidArtifactPath(format!("{relative:?}: {e}")))?;
        let mut cur = self.path.clone();
        for component in relative.split('/') {
            cur.push(component);
            match cur.symlink_metadata() {
                Ok(md) => {
                    if md.file_type().is_symlink() || !md.is_dir() {
                        return Err(corrupt(format!(
                            "{} is not a plain directory",
                            cur.display()
                        )));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    create_private_dir(&cur)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(cur)
    }

    /// Writes one Kiri-managed payload (`rootfs/…` or `external/…`)
    /// create-new, `0600`, synced before returning, and returns its
    /// descriptor-sized facts as `(size, sha256_hex)` for the
    /// caller's manifest. The relative path is validated as an
    /// artifact-relative path and confined to its prefix.
    pub fn write_payload(
        &self,
        relative_path: &str,
        bytes: &[u8],
    ) -> Result<(u64, String), RegistryError> {
        super::checkpoint::validate_artifact_relative_path("payload path", relative_path)
            .map_err(|e| RegistryError::InvalidArtifactPath(format!("{relative_path:?}: {e}")))?;
        if !(relative_path.starts_with(ROOTFS_PREFIX) || relative_path.starts_with(EXTERNAL_PREFIX))
        {
            return Err(RegistryError::InvalidArtifactPath(format!(
                "{relative_path:?} is not under rootfs/ or external/"
            )));
        }
        let parent_relative = relative_path
            .rsplit_once('/')
            .map(|(p, _)| p.to_string())
            .unwrap_or_default();
        let parent = if parent_relative.is_empty() {
            self.path.clone()
        } else {
            self.ensure_dir(&parent_relative)?
        };
        let full = parent.join(relative_path.rsplit('/').next().expect("validated path"));
        {
            let mut file = create_private_file(&full)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        self.registry.ops.sync_dir(&parent)?;
        Ok((bytes.len() as u64, super::checkpoint::sha256_hex(bytes)))
    }

    /// Validates the staged tree, runs the durability order, and
    /// atomically publishes it (see the module docs). On any error
    /// before the rename the staging tree is left intact for the
    /// caller to inspect/discard; after a successful rename the
    /// artifact is committed and this never deletes or overwrites
    /// it — a parent-sync failure is reported in the receipt.
    pub fn commit(self, manifest: ParsedManifest) -> Result<CommitReceipt, RegistryError> {
        let registry = self.registry.clone();
        // Identity + state gates, before any filesystem trust.
        if manifest.checkpoint_id() != self.checkpoint_id {
            return Err(RegistryError::InvalidState(format!(
                "manifest checkpoint_id {:?} != staged id {:?}",
                manifest.checkpoint_id(), self.checkpoint_id
            )));
        }
        if manifest.state() != ArtifactState::Complete {
            return Err(RegistryError::InvalidState(format!(
                "committed manifest must record state=complete, found {:?}",
                manifest.state()
            )));
        }
        manifest.validate()?;
        // Staging identity/containment, re-checked at commit time.
        check_plain_dir(&registry.staging_root)?;
        check_plain_dir(&self.path)?;
        // Full payload verification (presence/size/digest + CRIU census).
        verify_payloads(&self.path, &manifest)
            .map_err(|reason| corrupt(format!("{}: {reason}", self.checkpoint_id)))?;

        // Durability order, steps 1–4 (spec §7.2 / module docs):
        // sync payload files, sync directories bottom-up.
        for payload in manifest.all_payloads() {
            registry.ops.sync_file(&self.path.join(&payload.path))?;
        }
        let mut dirs = Vec::new();
        collect_dirs_no_follow(&self.path, &mut dirs)
            .map_err(|reason| corrupt(format!("{}: {reason}", self.checkpoint_id)))?;
        dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        for dir in &dirs {
            registry.ops.sync_dir(dir)?;
        }
        // Manifest last-but-one: write + sync, then sync staging dir.
        let manifest_bytes = manifest.to_bytes()?;
        if manifest_bytes.len() > MAX_MANIFEST_BYTES {
            return Err(RegistryError::InvalidState(format!(
                "serialized manifest is {} bytes, over the {MAX_MANIFEST_BYTES}-byte limit",
                manifest_bytes.len()
            )));
        }
        let manifest_path = self.path.join(MANIFEST_FILE);
        {
            let mut file = create_private_file(&manifest_path)?;
            file.write_all(&manifest_bytes)?;
            file.sync_all()?;
        }
        registry.ops.sync_file(&manifest_path)?;
        registry.ops.sync_dir(&self.path)?;

        let record = RegistryRecord {
            checkpoint_id: self.checkpoint_id.clone(),
            state: ArtifactState::Complete,
            manifest_sha256_hex: super::checkpoint::sha256_hex(&manifest_bytes),
        };
        record.validate()?;

        // Steps 5–7 under the decision lock: no-replace rename, then
        // parent syncs. The lock is held only across the rename and
        // syncs — payload work above happened outside it.
        let final_path = registry.root.join(&self.checkpoint_id);
        let parent_synced;
        {
            let _lock = registry.lock_registry()?;
            if final_path.symlink_metadata().is_ok() {
                return Err(RegistryError::AlreadyExists(format!(
                    "checkpoint {} is already committed",
                    self.checkpoint_id
                )));
            }
            registry
                .ops
                .rename_noreplace(&self.path, &final_path)
                .map_err(map_rename_error)
                .map_err(|e| match e {
                    RegistryError::AlreadyExists(_) => RegistryError::AlreadyExists(format!(
                        "checkpoint {} already exists at commit",
                        self.checkpoint_id
                    )),
                    other => other,
                })?;
            // Reconcile on-disk state before reporting: the rename
            // landed, so the artifact is committed whatever the
            // parent syncs say. Never undo it here.
            let root_sync = registry.ops.sync_dir(&registry.root);
            let staging_sync = registry.ops.sync_dir(&registry.staging_root);
            parent_synced = root_sync.is_ok() && staging_sync.is_ok();
        }
        Ok(CommitReceipt {
            record,
            parent_synced,
        })
    }

    /// Abandons this staging tree (explicit removal; see
    /// [`CheckpointRegistry::discard_staging`]).
    pub fn discard(self) -> Result<(), RegistryError> {
        self.registry.discard_staging(&self.checkpoint_id)
    }

    /// Opens a streaming payload writer (M2.15 capture pull): the
    /// caller feeds bounded chunks as they arrive from the agent and
    /// [`PayloadWriter::finish`] returns the descriptor facts
    /// `(size, sha256_hex)` for the manifest, syncing file and parent
    /// directory exactly like [`write_payload`](Self::write_payload).
    /// Allowed prefixes are `rootfs/`, `external/` and `criu/` (the
    /// image set the agent staged); the path is validated and
    /// confined exactly as for `write_payload`. Dropping a writer
    /// without `finish` leaves a partial staging file — the caller
    /// discards the whole staging tree on any failure, so a partial
    /// file can never be published.
    pub fn begin_payload_write(
        &self,
        relative_path: &str,
    ) -> Result<PayloadWriter, RegistryError> {
        super::checkpoint::validate_artifact_relative_path("payload path", relative_path)
            .map_err(|e| RegistryError::InvalidArtifactPath(format!("{relative_path:?}: {e}")))?;
        if !(relative_path.starts_with(ROOTFS_PREFIX)
            || relative_path.starts_with(EXTERNAL_PREFIX)
            || relative_path.starts_with("criu/"))
        {
            return Err(RegistryError::InvalidArtifactPath(format!(
                "{relative_path:?} is not under rootfs/, external/ or criu/"
            )));
        }
        let parent_relative = relative_path
            .rsplit_once('/')
            .map(|(p, _)| p.to_string())
            .unwrap_or_default();
        let parent = if parent_relative.is_empty() {
            self.path.clone()
        } else {
            self.ensure_dir(&parent_relative)?
        };
        let full = parent.join(relative_path.rsplit('/').next().expect("validated path"));
        Ok(PayloadWriter {
            registry: self.registry.clone(),
            parent,
            file: create_private_file(&full)?,
            hasher: Sha256::new(),
            counted: 0,
        })
    }
}

/// Streaming staged-payload writer; see
/// [`StagedPublication::begin_payload_write`].
pub struct PayloadWriter {
    registry: Arc<CheckpointRegistry>,
    parent: PathBuf,
    file: std::fs::File,
    hasher: sha2::Sha256,
    counted: u64,
}

impl PayloadWriter {
    pub fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), RegistryError> {
        use std::io::Write as _;
        self.file.write_all(bytes)?;
        self.hasher.update(bytes);
        self.counted += bytes.len() as u64;
        Ok(())
    }

    /// Syncs the file and its parent directory, returning the
    /// descriptor-sized facts `(size, sha256_hex)`.
    pub fn finish(mut self) -> Result<(u64, String), RegistryError> {
        self.file.sync_all()?;
        let digest = self
            .hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let counted = self.counted;
        drop(self.file);
        self.registry.ops.sync_dir(&self.parent)?;
        Ok((counted, digest))
    }
}

// ---- committed-artifact validation -------------------------------------------

/// Validates one committed directory completely and returns its
/// entry, or the failure reason. Shared by scan and `read`.
fn validate_committed_dir(
    path: &Path,
    expected_id: &str,
    _ops: &Arc<dyn RegistryFsOps>,
) -> Result<CheckpointEntry, String> {
    let md = path
        .symlink_metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if md.file_type().is_symlink() {
        return Err(format!("{} is a symlink", path.display()));
    }
    if !md.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    let manifest_path = path.join(MANIFEST_FILE);
    let bytes =
        read_bounded_no_follow(&manifest_path).map_err(|e| format!("manifest.json: {e}"))?;
    let manifest =
        ParsedManifest::from_bytes(&bytes).map_err(|e| format!("manifest.json: {e}"))?;
    manifest
        .validate()
        .map_err(|e| format!("manifest.json: {e}"))?;
    if manifest.checkpoint_id() != expected_id {
        return Err(format!(
            "manifest checkpoint_id {:?} does not match directory {expected_id:?}",
            manifest.checkpoint_id()
        ));
    }
    if manifest.state() != ArtifactState::Complete {
        return Err(format!(
            "committed manifest records state {:?}, not complete",
            manifest.state()
        ));
    }
    verify_payloads(path, &manifest)?;
    Ok(CheckpointEntry {
        record: RegistryRecord {
            checkpoint_id: manifest.checkpoint_id().to_string(),
            state: manifest.state(),
            manifest_sha256_hex: super::checkpoint::sha256_hex(&bytes),
        },
        manifest,
        path: path.to_path_buf(),
    })
}

/// Verifies payload presence/size/SHA-256 (streaming, no-follow) and
/// the CRIU image set: v1 by aggregate census only (its unchanged
/// contract), v2 by complete per-file inventory (exact set equality
/// plus per-file streaming SHA-256 — added/removed/modified images
/// all fail, never a silently partial set).
fn verify_payloads(root: &Path, manifest: &ParsedManifest) -> Result<(), String> {
    for payload in manifest.all_payloads() {
        verify_payload(root, payload)?;
    }
    match manifest {
        ParsedManifest::V1(m) => verify_criu_census(root, &m.criu_images),
        ParsedManifest::V2(m) => verify_criu_files(root, m),
    }
}

/// V2 CRIU verification: enumerate the directory no-follow and require
/// exact equality with the recorded inventory (no extra, missing,
/// duplicate, or symlinked entries; bounded count/size), then stream-
/// hash every recorded file. Path components come only from the
/// validated manifest and directory enumeration, never from callers.
fn verify_criu_files(
    root: &Path,
    manifest: &super::checkpoint::CheckpointManifestV2,
) -> Result<(), String> {
    let images = &manifest.criu_images;
    let dir = walk_plain_path(root, &images.path)?;
    // Enumerate regular files under criu/ as artifact-relative paths.
    let mut found: Vec<String> = Vec::new();
    let mut stack = vec![dir.clone()];
    while let Some(current) = stack.pop() {
        let entries =
            read_dir_sorted(&current).map_err(|e| format!("{}: {e}", current.display()))?;
        for (_name, path) in entries {
            let md = path
                .symlink_metadata()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let ft = md.file_type();
            if ft.is_symlink() {
                return Err(format!("{} is a symlink", path.display()));
            } else if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| format!("{} escapes the artifact root", path.display()))?
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
                    return Err(format!("{rel:?} is not a plain artifact path"));
                }
                found.push(rel);
                if found.len() > super::checkpoint::MAX_CRIU_FILES {
                    return Err(format!(
                        "criu/ holds more than {} files",
                        super::checkpoint::MAX_CRIU_FILES
                    ));
                }
            } else {
                return Err(format!(
                    "{} is not a regular file or directory",
                    path.display()
                ));
            }
        }
    }
    found.sort();
    let recorded: Vec<&str> = images.files.iter().map(|f| f.path.as_str()).collect();
    if found.iter().map(|s| s.as_str()).collect::<Vec<_>>() != recorded {
        return Err(format!(
            "criu/ file set mismatch: manifest records {} file(s) {:?}, directory holds {} file(s) {:?}",
            recorded.len(),
            recorded,
            found.len(),
            found
        ));
    }
    for file in &images.files {
        verify_payload(
            root,
            &PayloadDescriptor {
                path: file.path.clone(),
                size_bytes: file.size_bytes,
                checksum: Checksum {
                    algorithm: ChecksumAlgorithm::Sha256,
                    digest_hex: file.sha256.clone(),
                },
            },
        )?;
    }
    Ok(())
}

/// Verifies one payload file under `root` against its descriptor.
fn verify_payload(root: &Path, payload: &PayloadDescriptor) -> Result<(), String> {
    super::checkpoint::validate_artifact_relative_path("payload path", &payload.path)
        .map_err(|e| format!("{}: {e}", payload.path))?;
    let full = walk_plain_path(root, &payload.path)?;
    let mut file = open_no_follow(&full).map_err(|e| format!("{}: {e}", payload.path))?;
    let mut hasher = Sha256::new();
    let mut counted: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", payload.path))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        counted += n as u64;
        if counted > payload.size_bytes {
            return Err(format!(
                "{} is larger than the recorded {} bytes",
                payload.path, payload.size_bytes
            ));
        }
    }
    if counted != payload.size_bytes {
        return Err(format!(
            "{} is {counted} bytes, manifest records {}",
            payload.path, payload.size_bytes
        ));
    }
    let digest = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if digest != payload.checksum.digest_hex {
        return Err(format!(
            "{} sha256 mismatch: manifest records {}, file hashes to {digest}",
            payload.path, payload.checksum.digest_hex
        ));
    }
    Ok(())
}

/// Verifies the CRIU image directory: present as a plain directory,
/// no symlinks anywhere inside, regular-file count and total size
/// exactly as recorded (advisory in the format spec; enforced here
/// so a tampered/truncated image set never scans as valid).
fn verify_criu_census(root: &Path, images: &CriuImageSet) -> Result<(), String> {
    if images.path != super::checkpoint::CRIU_DIR {
        return Err(format!(
            "criu_images.path {:?} is not the format-1 {:?} directory",
            images.path,
            super::checkpoint::CRIU_DIR
        ));
    }
    let dir = walk_plain_path(root, &images.path)?;
    let mut count: u32 = 0;
    let mut total: u64 = 0;
    let mut stack = vec![dir];
    while let Some(current) = stack.pop() {
        let entries =
            read_dir_sorted(&current).map_err(|e| format!("{}: {e}", current.display()))?;
        for (name, path) in entries {
            let _ = name;
            let md = path
                .symlink_metadata()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let ft = md.file_type();
            if ft.is_symlink() {
                return Err(format!("{} is a symlink", path.display()));
            } else if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                count = count
                    .checked_add(1)
                    .ok_or_else(|| format!("{}: file count overflow", images.path))?;
                total += md.len();
            } else {
                return Err(format!(
                    "{} is not a regular file or directory",
                    path.display()
                ));
            }
        }
    }
    if count != images.file_count || total != images.total_size_bytes {
        return Err(format!(
            "criu census mismatch: manifest records {} file(s) / {} bytes, directory holds {count} file(s) / {total} bytes",
            images.file_count, images.total_size_bytes
        ));
    }
    Ok(())
}

/// Joins an already-validated artifact-relative path under `root`,
/// refusing any symlink component (including the final one) and any
/// non-plain component. Point-in-time: callers that then open the
/// file use `O_NOFOLLOW` to close the substitution window.
fn walk_plain_path(root: &Path, relative: &str) -> Result<PathBuf, String> {
    let mut current = root.to_path_buf();
    let parts: Vec<&str> = relative.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || *part == "." || *part == ".." {
            return Err(format!("{relative:?} contains a non-plain component"));
        }
        current.push(part);
        let md = current
            .symlink_metadata()
            .map_err(|e| format!("{}: {e}", current.display()))?;
        if md.file_type().is_symlink() {
            return Err(format!("{} is a symlink", current.display()));
        }
        let last = i + 1 == parts.len();
        if !last && !md.is_dir() {
            return Err(format!("{} is not a directory", current.display()));
        }
        if last && parts.len() > 1 && relative != super::checkpoint::CRIU_DIR && !md.is_file() {
            return Err(format!("{} is not a regular file", current.display()));
        }
    }
    Ok(current)
}

/// Collects every directory at/under `root` (no-follow) for bottom-up syncing.
fn collect_dirs_no_follow(root: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    out.push(root.to_path_buf());
    for (name, path) in read_dir_sorted(root).map_err(|e| format!("{}: {e}", root.display()))? {
        let _ = name;
        let md = path
            .symlink_metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if md.file_type().is_symlink() {
            return Err(format!("{} is a symlink", path.display()));
        }
        if md.is_dir() {
            collect_dirs_no_follow(&path, out)?;
        }
    }
    Ok(())
}

// ---- low-level filesystem helpers ---------------------------------------------

fn map_rename_error(ioe: io::Error) -> RegistryError {
    match ioe.kind() {
        io::ErrorKind::AlreadyExists => {
            RegistryError::AlreadyExists(format!("destination exists ({ioe})"))
        }
        io::ErrorKind::Unsupported => RegistryError::UnsupportedPlatform(ioe.to_string()),
        _ => RegistryError::Io(ioe),
    }
}

fn check_plain_dir(path: &Path) -> Result<(), RegistryError> {
    let md = path.symlink_metadata().map_err(RegistryError::Io)?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(corrupt(format!(
            "{} is not a plain directory",
            path.display()
        )));
    }
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<(), RegistryError> {
    match path.symlink_metadata() {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err(corrupt(format!(
                    "{} is not a plain directory",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent()
                && parent.symlink_metadata().is_err()
            {
                ensure_private_dir(parent)?;
            }
            create_private_dir(path)
        }
        Err(e) => Err(e.into()),
    }
}

fn create_private_dir(path: &Path) -> Result<(), RegistryError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)?;
    }
    Ok(())
}

fn create_private_file(path: &Path) -> Result<File, RegistryError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    Ok(opts.open(path)?)
}

fn open_no_follow(path: &Path) -> Result<File, RegistryError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    Ok(opts.open(path)?)
}

fn flock_exclusive(file: &File) -> Result<(), RegistryError> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        // SAFETY: `file` owns the fd for this call.
        let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if ret != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Err(RegistryError::UnsupportedPlatform(
            "flock is not available on this platform".into(),
        ))
    }
}

/// Reads a whole file bounded at [`MAX_MANIFEST_BYTES`] (one byte
/// past the limit proves oversize without allocating it).
fn read_bounded_no_follow(path: &Path) -> Result<Vec<u8>, RegistryError> {
    let mut file = open_no_follow(path)?;
    let mut bytes = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(corrupt(format!(
                "{} exceeds the {MAX_MANIFEST_BYTES}-byte manifest limit",
                path.display()
            )));
        }
    }
    Ok(bytes)
}

/// `read_dir` with deterministic name order; names are lossy strings
/// (an undecodable name surfaces as an invalid-id entry upstream).
fn read_dir_sorted(path: &Path) -> Result<Vec<(String, PathBuf)>, io::Error> {
    let mut out = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        out.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Recursively removes a tree without ever following a symlink:
/// symlinks (and special files) are unlinked themselves, directories
/// are recursed then `rmdir`-ed. The caller has verified the root's
/// identity/containment; each entry is re-`lstat`-ed here.
fn remove_tree_no_follow(path: &Path) -> Result<(), RegistryError> {
    let md = path.symlink_metadata()?;
    if md.file_type().is_symlink() || !md.is_dir() {
        fs::remove_file(path)?;
        return Ok(());
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        remove_tree_no_follow(&entry.path())?;
    }
    fs::remove_dir(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::checkpoint::{
        CaptureInfo, CaptureMode, CgroupMode, Checksum, ChecksumAlgorithm, CollectionMechanism,
        ConsistencyPoint, CriuIdentity, CriuImageSet, ImageIdentity, LayerIdentity,
        NamespaceInventory, NamespaceOwnership, NamespaceRef, PayloadDescriptor,
        ProcessTreeIdentity, ResourceDescriptor, ResourceDisposition, ResourceKind,
        RootfsCapabilities, RootfsSnapshot, RuntimeIdentity, SNAPSHOT_FORMAT_UPPER_TAR_V1,
    };
    use super::*;
    use crate::daemon::cri::checkpoint as ckpt_types;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // ---- fixtures ---------------------------------------------------------

    const UPPER: &[u8] = b"upper-layer-bytes";
    const HOSTNAME: &[u8] = b"host\n";
    const HOSTS: &[u8] = b"127.0.0.1 localhost\n";
    const RESOLV: &[u8] = b"nameserver 127.0.0.53\n";
    const CRIU_IMG: &[u8] = b"fake-criu-image-bytes";

    fn payload_of(path: &str, bytes: &[u8]) -> PayloadDescriptor {
        PayloadDescriptor {
            path: path.to_string(),
            size_bytes: bytes.len() as u64,
            checksum: Checksum {
                algorithm: ChecksumAlgorithm::Sha256,
                digest_hex: super::super::checkpoint::sha256_hex(bytes),
            },
        }
    }

    fn own_ns() -> NamespaceRef {
        NamespaceRef {
            ownership: NamespaceOwnership::Own,
            criu_label: None,
        }
    }

    fn etc(
        id: &str,
        kind: ResourceKind,
        target: &str,
        path: &str,
        label: &str,
        bytes: &[u8],
    ) -> ResourceDescriptor {
        ResourceDescriptor {
            id: id.to_string(),
            kind,
            required: true,
            disposition: ResourceDisposition::CapturedInArtifact,
            payload: Some(payload_of(path, bytes)),
            mount_target: Some(target.to_string()),
            criu_label: Some(label.to_string()),
        }
    }

    /// A manifest matching the fixture payloads exactly (CRIU census:
    /// one file of `CRIU_IMG` bytes).
    fn test_manifest(id: &str) -> ckpt_types::CheckpointManifest {
        let layer = format!("sha256:{}", "d".repeat(64));
        ckpt_types::CheckpointManifest {
            format_version: ckpt_types::FORMAT_VERSION_V1,
            checkpoint_id: id.to_string(),
            origin_instance_id: "instance-test-1".to_string(),
            container_id: "cri-container-1".to_string(),
            engine_container_id: Some("engine-1".to_string()),
            cri_container_id: Some("cri-container-1".to_string()),
            created_at_unix_ns: 1_700_000_000_000_000_000,
            runtime: RuntimeIdentity {
                kiri_version: "0.3.0".to_string(),
                build_id: "test-build-1".to_string(),
                proto_protocol: 17,
            },
            criu: CriuIdentity {
                version: "4.3.1".to_string(),
                build_capabilities: vec!["external-mounts".to_string()],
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
                image_ref: "localhost/test:v1".to_string(),
                image_id: format!("sha256:{}", "f".repeat(64)),
                layers: vec![LayerIdentity {
                    digest: layer.clone(),
                    diff_id: Some(format!("sha256:{}", "e".repeat(64))),
                }],
            },
            rootfs: RootfsSnapshot {
                snapshot_format: SNAPSHOT_FORMAT_UPPER_TAR_V1.to_string(),
                upper_archive: payload_of("rootfs/upper.tar", UPPER),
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
                path: super::super::checkpoint::CRIU_DIR.to_string(),
                total_size_bytes: CRIU_IMG.len() as u64,
                file_count: 1,
            },
            resources: vec![
                etc(
                    "etc-hostname",
                    ResourceKind::EtcHostname,
                    "/etc/hostname",
                    "external/etc-hostname",
                    "hostname",
                    HOSTNAME,
                ),
                etc(
                    "etc-hosts",
                    ResourceKind::EtcHosts,
                    "/etc/hosts",
                    "external/etc-hosts",
                    "hosts",
                    HOSTS,
                ),
                etc(
                    "etc-resolv-conf",
                    ResourceKind::EtcResolvConf,
                    "/etc/resolv.conf",
                    "external/etc-resolv.conf",
                    "resolvconf",
                    RESOLV,
                ),
            ],
            state: ArtifactState::Complete,
        }
    }

    fn fixture_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "kiri-checkpoint-registry-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn open_registry(name: &str) -> (PathBuf, Arc<CheckpointRegistry>) {
        let root = fixture_root(name);
        let registry = Arc::new(CheckpointRegistry::open_at(root.join("checkpoints")).unwrap());
        (root, registry)
    }

    /// Fills a staging publication with the fixture payloads and a
    /// fake CRIU image set.
    fn fill(staged: &StagedPublication) {
        staged.write_payload("rootfs/upper.tar", UPPER).unwrap();
        staged
            .write_payload("external/etc-hostname", HOSTNAME)
            .unwrap();
        staged.write_payload("external/etc-hosts", HOSTS).unwrap();
        staged
            .write_payload("external/etc-resolv.conf", RESOLV)
            .unwrap();
        let criu = staged.ensure_dir("criu").unwrap();
        fs::write(criu.join("core-1.img"), CRIU_IMG).unwrap();
    }

    fn publish(registry: &Arc<CheckpointRegistry>, id: &str) -> CommitReceipt {
        let staged = registry.begin_publication(id).unwrap();
        fill(&staged);
        staged.commit(ckpt_types::ParsedManifest::V1(test_manifest(id))).unwrap()
    }

    fn cleanup(root: &Path) {
        let _ = fs::remove_dir_all(root);
    }

    /// Builds the v2 twin of `test_manifest`: same shared fields, plus
    /// complete v2 facts whose per-file inventory matches `fill`.
    fn test_manifest_v2(id: &str) -> ckpt_types::CheckpointManifestV2 {
        let v1 = test_manifest(id);
        let mut m = ckpt_types::CheckpointManifestV2 {
            format_version: ckpt_types::FORMAT_VERSION_V2,
            checkpoint_id: v1.checkpoint_id.clone(),
            origin_instance_id: v1.origin_instance_id.clone(),
            container_id: v1.container_id.clone(),
            engine_container_id: v1.engine_container_id.clone(),
            cri_container_id: v1.cri_container_id.clone(),
            created_at_unix_ns: v1.created_at_unix_ns,
            runtime: ckpt_types::RuntimeIdentityV2 {
                kiri_version: v1.runtime.kiri_version.clone(),
                build_id: v1.runtime.build_id.clone(),
                capture_agent_protocol: v1.runtime.proto_protocol,
            },
            criu: v1.criu.clone(),
            kernel_release: v1.kernel_release.clone(),
            architecture: v1.architecture.clone(),
            cgroup_mode: v1.cgroup_mode,
            process_tree: v1.process_tree.clone(),
            namespaces: v1.namespaces.clone(),
            capture: v1.capture.clone(),
            image: v1.image.clone(),
            rootfs: v1.rootfs.clone(),
            criu_images: ckpt_types::CriuImageSetV2 {
                path: ckpt_types::CRIU_DIR.to_string(),
                total_size_bytes: CRIU_IMG.len() as u64,
                file_count: 1,
                files: vec![ckpt_types::CriuImageFile {
                    path: "criu/core-1.img".to_string(),
                    size_bytes: CRIU_IMG.len() as u64,
                    sha256: ckpt_types::sha256_hex(CRIU_IMG),
                }],
            },
            resources: v1.resources.clone(),
            stdio: ckpt_types::StdioIdentity {
                stdin: ckpt_types::StdinIdentity {
                    kind: ckpt_types::StdinKind::DevNull,
                    pipe_inode: None,
                },
                stdout: ckpt_types::StreamIdentity {
                    kind: ckpt_types::StreamKind::Pipe,
                    pipe_inode: Some(101),
                },
                stderr: ckpt_types::StreamIdentity {
                    kind: ckpt_types::StreamKind::Pipe,
                    pipe_inode: Some(102),
                },
                tty: false,
            },
            destination_spec: ckpt_types::DestinationSpec {
                argv: vec!["/bin/true".to_string()],
                env: Vec::new(),
                cwd: "/".to_string(),
                user: String::new(),
                hostname: String::new(),
                domainname: String::new(),
                limits: ckpt_types::DestinationLimits {
                    memory_max_bytes: 0,
                    cpu_quota: 0,
                    cpu_period: 0,
                    cpu_weight: 0,
                    pids_max: 0,
                    shm_size: 0,
                    memory_swap: 0,
                    nano_cpus: 0,
                    cpu_shares: 0,
                },
                restart_policy: ckpt_types::RestartPolicySpec {
                    name: "no".to_string(),
                    max_retries: 0,
                },
                tty: false,
                open_stdin: false,
                privileged: false,
                caps: 0,
                cap_add: Vec::new(),
                cap_drop: Vec::new(),
                security_opt: Vec::new(),
                log_config: ckpt_types::LogConfigSpec {
                    kind: "json-file".to_string(),
                    config: Default::default(),
                },
                stop_signal: None,
                stop_timeout_s: None,
                readonly_rootfs: false,
                pid_mode: String::new(),
                init: None,
            },
            security: ckpt_types::SecurityContext {
                uid: Some(0),
                gid: Some(0),
                supplementary_gids: Some(vec![0]),
                cap_effective: Some(0),
                cap_permitted: Some(0),
                cap_inheritable: Some(0),
                cap_bounding: Some(0),
                cap_ambient: Some(0),
                no_new_privs: Some(false),
                seccomp_mode: Some(ckpt_types::SeccompMode::Disabled),
                seccomp_filter_count: Some(0),
                apparmor_label: Some(String::new()),
                selinux_label: Some(String::new()),
            },
            network: ckpt_types::NetworkFacts {
                mode: ckpt_types::NetworkMode::None,
                shape: ckpt_types::NetworkShape {
                    netns_ownership: ckpt_types::NamespaceOwnership::Own,
                    interface_count: Some(1),
                    loopback_only: Some(true),
                    established_tcp: ckpt_types::EstablishedTcp::AbsentProven,
                },
            },
            file_locks: ckpt_types::FileLockState::AbsentProven,
            required_criu_restore_capabilities: ckpt_types::REQUIRED_CRIU_RESTORE_CAPABILITIES
                .iter()
                .map(|s| s.to_string())
                .collect(),
            eligibility: ckpt_types::RestoreEligibility {
                policy_version: ckpt_types::RESTORE_POLICY_VERSION,
                eligible: true,
                reasons: Vec::new(),
            },
            state: ckpt_types::ArtifactState::Complete,
        };
        m.eligibility = m.restore_eligibility();
        m
    }

    #[test]
    fn v2_publication_verifies_per_file_criu_hashes() {
        let (root, registry) = open_registry("v2-criu-verify");
        let staged = registry.begin_publication("ckpt-v2").unwrap();
        fill(&staged);
        staged
            .commit(ckpt_types::ParsedManifest::V2(test_manifest_v2("ckpt-v2")))
            .unwrap();
        let report = registry.list().unwrap();
        assert_eq!(report.valid_ids(), vec!["ckpt-v2"]);
        assert!(report.invalid.is_empty(), "{:?}", report.invalid);
        // Corrupt one CRIU image byte: per-file hash must catch it
        // (size and count still agree — the aggregate cannot).
        let img = registry.root().join("ckpt-v2/criu/core-1.img");
        let mut bytes = fs::read(&img).unwrap();
        bytes[0] ^= 1;
        fs::write(&img, &bytes).unwrap();
        let report = registry.list().unwrap();
        assert!(report.valid.is_empty());
        assert_eq!(report.invalid.len(), 1);
        assert!(report.invalid[0].reason.contains("sha256"), "{}", report.invalid[0].reason);
        // Restore the bytes; an extra unrecorded file must also fail
        // exact-set verification.
        fs::write(&img, CRIU_IMG).unwrap();
        fs::write(registry.root().join("ckpt-v2/criu/extra.img"), b"sneaky").unwrap();
        let report = registry.list().unwrap();
        assert!(report.valid.is_empty(), "extra CRIU file must be detected: {report:?}");
        cleanup(&root);
    }

    // ---- failure-injection seam -------------------------------------------

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum FailPoint {
        SyncFile,
        SyncDir,
        Rename,
        /// Fail only a sync of the registry root itself (the
        /// post-rename parent sync).
        SyncParent,
    }

    struct FailingOps {
        fail: FailPoint,
        /// Ordinal of the sync_dir/sync_file call to fail (sync_file
        /// and sync_dir count separately).
        fail_at: usize,
        hits: AtomicUsize,
        file_hits: AtomicUsize,
        root: PathBuf,
    }

    impl FailingOps {
        fn new(fail: FailPoint, fail_at: usize, root: PathBuf) -> Self {
            FailingOps {
                fail,
                fail_at,
                hits: AtomicUsize::new(0),
                file_hits: AtomicUsize::new(0),
                root,
            }
        }
    }

    impl RegistryFsOps for FailingOps {
        fn sync_file(&self, path: &Path) -> io::Result<()> {
            if self.fail == FailPoint::SyncFile
                && self.file_hits.fetch_add(1, Ordering::SeqCst) == self.fail_at
            {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "injected sync_file failure",
                ));
            }
            RealFsOps.sync_file(path)
        }
        fn sync_dir(&self, path: &Path) -> io::Result<()> {
            let target = (self.fail == FailPoint::SyncDir
                && self.hits.fetch_add(1, Ordering::SeqCst) == self.fail_at)
                || (self.fail == FailPoint::SyncParent && path == self.root.as_path());
            if target {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "injected sync_dir failure",
                ));
            }
            RealFsOps.sync_dir(path)
        }
        fn rename_noreplace(&self, from: &Path, to: &Path) -> io::Result<()> {
            if self.fail == FailPoint::Rename {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "injected rename failure",
                ));
            }
            RealFsOps.rename_noreplace(from, to)
        }
    }

    // ---- tests --------------------------------------------------------------

    #[test]
    fn empty_registry_scans_clean() {
        let (root, registry) = open_registry("empty");
        let report = registry.list().unwrap();
        assert!(report.valid.is_empty() && report.invalid.is_empty());
        let recovery = registry.recover().unwrap();
        assert!(
            recovery.staging.is_empty()
                && recovery.deleting.is_empty()
                && recovery.unexpected.is_empty()
        );
        assert!(matches!(
            registry.read("ckpt-none"),
            Err(RegistryError::NotFound(_))
        ));
        cleanup(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn successful_publication_then_listing_and_read() {
        let (root, registry) = open_registry("publish");
        let receipt = publish(&registry, "ckpt-bravo");
        assert!(receipt.is_durable(), "{receipt:?}");
        assert_eq!(receipt.record.checkpoint_id, "ckpt-bravo");
        assert_eq!(receipt.record.state, ArtifactState::Complete);
        assert_eq!(receipt.record.manifest_sha256_hex.len(), 64);
        // A second artifact sorts deterministically by id.
        publish(&registry, "ckpt-alpha");
        let report = registry.list().unwrap();
        assert!(report.invalid.is_empty(), "{:?}", report.invalid);
        assert_eq!(report.valid_ids(), ["ckpt-alpha", "ckpt-bravo"]);
        let entry = registry.read("ckpt-bravo").unwrap();
        assert_eq!(entry.manifest.checkpoint_id(), "ckpt-bravo");
        assert_eq!(entry.record, receipt.record);
        assert_eq!(entry.path, registry.root().join("ckpt-bravo"));
        // Reopening the same root derives the same registry (no index).
        let reopened = CheckpointRegistry::open_at(registry.root().to_path_buf()).unwrap();
        assert_eq!(
            reopened.list().unwrap().valid_ids(),
            ["ckpt-alpha", "ckpt-bravo"]
        );
        cleanup(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn existing_id_is_never_overwritten_and_publishers_race_one_wins() {
        let (root, registry) = open_registry("collision");
        publish(&registry, "ckpt-one");
        // Sequential collision: begin refuses the committed id.
        assert!(matches!(
            registry.begin_publication("ckpt-one"),
            Err(RegistryError::AlreadyExists(_))
        ));
        // Concurrent publishers, same id: exactly one begins (and
        // therefore exactly one can commit).
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let (registry, barrier) = (registry.clone(), barrier.clone());
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                registry.begin_publication("ckpt-race")
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
        assert_eq!(
            winners.len(),
            1,
            "exactly one publisher may stage a given id"
        );
        // The loser saw the staging-exists refusal.
        assert!(
            results
                .iter()
                .any(|r| matches!(r, Err(RegistryError::AlreadyExists(_))))
        );
        // Clean up the winner's staging explicitly.
        registry.discard_staging("ckpt-race").unwrap();
        cleanup(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn staging_is_never_listed_and_interrupted_publication_recovers() {
        let (root, registry) = open_registry("staging");
        let staged = registry.begin_publication("ckpt-half").unwrap();
        fill(&staged);
        // Simulate a crash mid-publication: drop without commit.
        drop(staged);
        let report = registry.list().unwrap();
        assert!(
            report.valid.is_empty() && report.invalid.is_empty(),
            "staging must not appear committed"
        );
        assert!(matches!(
            registry.read("ckpt-half"),
            Err(RegistryError::NotFound(_))
        ));
        let recovery = registry.recover().unwrap();
        assert_eq!(recovery.staging, ["ckpt-half"]);
        assert!(recovery.committed.valid.is_empty());
        // Explicit discard clears it; recovery then sees nothing.
        registry.discard_staging("ckpt-half").unwrap();
        assert!(registry.recover().unwrap().staging.is_empty());
        cleanup(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn durability_failures_abort_before_rename_and_leave_no_artifact() {
        for (name, fail) in [
            ("sync-file", FailPoint::SyncFile),
            ("sync-dir", FailPoint::SyncDir),
            ("rename", FailPoint::Rename),
        ] {
            let root = fixture_root(&format!("fail-{name}"));
            // SyncDir fail_at=5: begin (0) + four write_payload
            // parent syncs (1..=4) precede the first commit sync.
            let fail_at = if fail == FailPoint::SyncDir { 5 } else { 0 };
            let registry = Arc::new(
                CheckpointRegistry::open_at_with_ops(
                    root.join("checkpoints"),
                    Arc::new(FailingOps::new(fail, fail_at, root.join("checkpoints"))),
                )
                .unwrap(),
            );
            let staged = registry.begin_publication("ckpt-fail").unwrap();
            fill(&staged);
            let err = staged.commit(ckpt_types::ParsedManifest::V1(test_manifest("ckpt-fail"))).unwrap_err();
            assert!(
                matches!(err, RegistryError::Io(_) | RegistryError::AlreadyExists(_)),
                "{fail:?}: {err:?}"
            );
            // Nothing became visible; the staging tree survived for recovery.
            assert!(registry.list().unwrap().valid.is_empty(), "{fail:?}");
            assert_eq!(
                registry.recover().unwrap().staging,
                ["ckpt-fail"],
                "{fail:?}"
            );
            cleanup(&root);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parent_sync_failure_after_rename_is_reconciled_not_undone() {
        let root = fixture_root("parent-sync");
        let registry = Arc::new(
            CheckpointRegistry::open_at_with_ops(
                root.join("checkpoints"),
                Arc::new(FailingOps::new(
                    FailPoint::SyncParent,
                    0,
                    root.join("checkpoints"),
                )),
            )
            .unwrap(),
        );
        let staged = registry.begin_publication("ckpt-uncertain").unwrap();
        fill(&staged);
        let receipt = staged.commit(ckpt_types::ParsedManifest::V1(test_manifest("ckpt-uncertain"))).unwrap();
        assert!(
            !receipt.is_durable(),
            "parent sync failed: receipt must say uncertain"
        );
        // The artifact is committed and visible — reconciled on
        // disk, not deleted or overwritten.
        let entry = registry.read("ckpt-uncertain").unwrap();
        assert_eq!(entry.record, receipt.record);
        assert_eq!(registry.list().unwrap().valid_ids(), ["ckpt-uncertain"]);
        cleanup(&root);
    }

    #[test]
    fn invalid_ids_and_paths_are_rejected_before_touching_disk() {
        let (root, registry) = open_registry("bad-ids");
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "/abs",
            "white space",
            "semi;colon",
            &"x".repeat(129),
        ] {
            assert!(
                matches!(
                    registry.begin_publication(bad),
                    Err(RegistryError::Manifest(_))
                ),
                "{bad:?}"
            );
            assert!(registry.read(bad).is_err(), "{bad:?}");
            assert!(registry.delete(bad).is_err(), "{bad:?}");
        }
        // Payload path validation on the staging writer.
        let staged = registry.begin_publication("ckpt-paths").unwrap();
        for bad in [
            "../escape",
            "/etc/passwd",
            "rootfs/../escape",
            "rootfs//x",
            "criu/core.img",
            "external\\x",
        ] {
            assert!(
                matches!(
                    staged.write_payload(bad, b"x"),
                    Err(RegistryError::InvalidArtifactPath(_))
                ),
                "{bad:?}"
            );
        }
        staged.discard().unwrap();
        cleanup(&root);
    }

    #[cfg(unix)]
    #[test]
    fn corrupt_committed_artifacts_are_reported_never_silently_removed() {
        let (root, registry) = open_registry("corrupt-scan");
        let ckpt = registry.root().join("ckpt-victim");
        fs::create_dir_all(ckpt.join("criu")).unwrap();
        // Missing manifest.
        let report = registry.list().unwrap();
        assert_eq!(report.valid.len(), 0);
        assert_eq!(report.invalid.len(), 1);
        assert_eq!(report.invalid[0].directory_name, "ckpt-victim");
        assert!(ckpt.exists(), "a corrupt artifact is evidence, not garbage");
        // Truncated manifest JSON.
        fs::write(ckpt.join(MANIFEST_FILE), b"{\"format_version\":1,").unwrap();
        let report = registry.list().unwrap();
        assert_eq!(report.invalid.len(), 1);
        assert!(
            report.invalid[0].reason.contains("manifest"),
            "{}",
            report.invalid[0].reason
        );
        // Unsupported future format version. (Version 2 is now a real
        // schema: a v1-shaped body stamped 2 is malformed-v2, tested in
        // checkpoint.rs; 99 exercises the version gate itself.)
        let mut value = serde_json::to_value(test_manifest("ckpt-victim")).unwrap();
        value["format_version"] = serde_json::json!(99);
        fs::write(
            ckpt.join(MANIFEST_FILE),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
        let report = registry.list().unwrap();
        assert_eq!(report.invalid.len(), 1);
        assert!(
            report.invalid[0].reason.contains("format version"),
            "{}",
            report.invalid[0].reason
        );
        // The directory is still there, untouched by every scan.
        assert!(ckpt.exists());
        cleanup(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn payload_corruption_size_digest_and_traversal_are_detected() {
        let (root, registry) = open_registry("payload-corrupt");
        publish(&registry, "ckpt-good");
        let dir = registry.root().join("ckpt-good");
        // Digest mismatch (same size).
        let hosts = dir.join("external/etc-hosts");
        let mut bytes = fs::read(&hosts).unwrap();
        bytes[0] ^= 1;
        fs::write(&hosts, &bytes).unwrap();
        let report = registry.list().unwrap();
        assert!(report.valid.is_empty());
        assert!(
            report.invalid[0].reason.contains("sha256 mismatch"),
            "{}",
            report.invalid[0].reason
        );
        // Size mismatch.
        publish(&registry, "ckpt-good2");
        fs::write(
            registry.root().join("ckpt-good2/external/etc-hosts"),
            b"short",
        )
        .unwrap();
        let report = registry.list().unwrap();
        assert_eq!(report.valid_ids(), [] as [&str; 0]);
        assert_eq!(report.invalid.len(), 2);
        assert!(
            report
                .invalid
                .iter()
                .any(|i| i.reason.contains("bytes, manifest records")),
            "{:?}",
            report.invalid
        );
        // Missing payload.
        let _ = fs::remove_file(registry.root().join("ckpt-good2/external/etc-hosts"));
        let report = registry.list().unwrap();
        assert!(
            report
                .invalid
                .iter()
                .any(|i| i.reason.contains("etc-hosts")),
            "{:?}",
            report.invalid
        );
        // Nested symlink substitution: replace a payload with a link outside.
        publish(&registry, "ckpt-good3");
        let outside = root.join("outside-secret");
        fs::write(&outside, b"secret").unwrap();
        let victim = registry.root().join("ckpt-good3/external/etc-hostname");
        fs::remove_file(&victim).unwrap();
        std::os::unix::fs::symlink(&outside, &victim).unwrap();
        let report = registry.list().unwrap();
        assert!(
            report
                .invalid
                .iter()
                .any(|i| i.directory_name == "ckpt-good3" && i.reason.contains("symlink")),
            "{:?}",
            report.invalid
        );
        // Symlink as a whole committed entry at the root.
        let link = registry.root().join("ckpt-link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let report = registry.list().unwrap();
        assert!(
            report
                .invalid
                .iter()
                .any(|i| i.directory_name == "ckpt-link" && i.reason.contains("symlink")),
            "{:?}",
            report.invalid
        );
        cleanup(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn leases_block_deletion_and_release_allows_it() {
        let (root, registry) = open_registry("leases");
        publish(&registry, "ckpt-leased");
        let lease = registry.acquire_lease("ckpt-leased").unwrap();
        assert_eq!(lease.checkpoint_id(), "ckpt-leased");
        assert_eq!(registry.lease_count("ckpt-leased"), 1);
        assert!(matches!(
            registry.delete("ckpt-leased"),
            Err(RegistryError::Leased(_))
        ));
        assert_eq!(registry.list().unwrap().valid_ids(), ["ckpt-leased"]);
        drop(lease);
        assert_eq!(registry.lease_count("ckpt-leased"), 0);
        registry.delete("ckpt-leased").unwrap();
        assert!(registry.list().unwrap().valid.is_empty());
        assert!(!registry.root().join("ckpt-leased").exists());
        // Deleting again is an honest NotFound.
        assert!(matches!(
            registry.delete("ckpt-leased"),
            Err(RegistryError::NotFound(_))
        ));
        cleanup(&root);
    }

    /// M2.22 §9 regression: a lease taken through one registry instance
    /// must block deletion through another instance over the same root
    /// (capture opens a fresh registry per call; the Engine holds its
    /// own shared one). Lease counts are keyed by the store root, not
    /// by instance.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_lease_through_one_instance_blocks_deletion_through_another() {
        let (root, registry_a) = open_registry("leases-xinst");
        publish(&registry_a, "ckpt-xinst");
        let registry_b = Arc::new(
            CheckpointRegistry::open_at(registry_a.root().to_path_buf()).unwrap(),
        );
        // Lease through A, delete through B: refused, and B sees the count.
        let lease_a = registry_a.acquire_lease("ckpt-xinst").unwrap();
        assert_eq!(registry_b.lease_count("ckpt-xinst"), 1);
        assert!(matches!(
            registry_b.delete("ckpt-xinst"),
            Err(RegistryError::Leased(_))
        ));
        assert_eq!(registry_b.list().unwrap().valid_ids(), ["ckpt-xinst"]);
        drop(lease_a);
        // Lease through B, delete through A: refused the other way too.
        let lease_b = registry_b.acquire_lease("ckpt-xinst").unwrap();
        assert_eq!(registry_a.lease_count("ckpt-xinst"), 1);
        assert!(matches!(
            registry_a.delete("ckpt-xinst"),
            Err(RegistryError::Leased(_))
        ));
        drop(lease_b);
        assert_eq!(registry_a.lease_count("ckpt-xinst"), 0);
        registry_b.delete("ckpt-xinst").unwrap();
        assert!(registry_a.list().unwrap().valid.is_empty());
        cleanup(&root);
    }

    /// Concurrent cross-instance delete attempts while a lease is held
    /// all refuse; the artifact stays valid until the lease is dropped.
    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_cross_instance_deletes_all_refuse_while_leased() {
        let (root, registry_a) = open_registry("leases-xconc");
        publish(&registry_a, "ckpt-xconc");
        let registry_b = Arc::new(
            CheckpointRegistry::open_at(registry_a.root().to_path_buf()).unwrap(),
        );
        let _lease = registry_a.acquire_lease("ckpt-xconc").unwrap();
        let mut handles = Vec::new();
        for _ in 0..4 {
            let b = registry_b.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..5 {
                    assert!(matches!(
                        b.delete("ckpt-xconc"),
                        Err(RegistryError::Leased(_))
                    ));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(registry_b.list().unwrap().valid_ids(), ["ckpt-xconc"]);
        cleanup(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_deletion_is_reported_and_resumable() {
        let (root, registry) = open_registry("delete-recovery");
        publish(&registry, "ckpt-gone");
        // Simulate a crash after the unpublish rename: move the tree
        // into quarantine by hand, exactly as delete() would.
        let committed = registry.root().join("ckpt-gone");
        let quarantined = registry.root().join(DELETING_DIR).join("ckpt-gone");
        fs::rename(&committed, &quarantined).unwrap();
        let recovery = registry.recover().unwrap();
        assert_eq!(recovery.deleting, ["ckpt-gone"]);
        assert!(
            recovery.committed.valid.is_empty(),
            "quarantined is not committed"
        );
        // delete() resumes and finishes it.
        registry.delete("ckpt-gone").unwrap();
        assert!(!quarantined.exists());
        assert!(registry.recover().unwrap().deleting.is_empty());
        cleanup(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_publish_list_delete_stay_consistent() {
        let (root, registry) = open_registry("concurrent");
        publish(&registry, "ckpt-stable");
        let mut handles = Vec::new();
        for n in 0..4 {
            let registry = registry.clone();
            handles.push(std::thread::spawn(move || {
                for round in 0..10 {
                    let id = format!("ckpt-worker-{n}-{round}");
                    publish(&registry, &id);
                    let _ = registry.list().unwrap();
                    let _ = registry.read("ckpt-stable").unwrap();
                    registry.delete(&id).unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let report = registry.list().unwrap();
        assert!(report.invalid.is_empty(), "{:?}", report.invalid);
        assert_eq!(report.valid_ids(), ["ckpt-stable"]);
        cleanup(&root);
    }

    #[test]
    fn commit_rejects_mismatched_id_state_and_incomplete_payloads() {
        let (root, registry) = open_registry("commit-gates");
        // Id mismatch between staging and manifest.
        let staged = registry.begin_publication("ckpt-a").unwrap();
        fill(&staged);
        assert!(matches!(
            staged.commit(ckpt_types::ParsedManifest::V1(test_manifest("ckpt-b"))),
            Err(RegistryError::InvalidState(_))
        ));
        // Preparing-state manifest cannot commit.
        let staged = registry.begin_publication("ckpt-c").unwrap();
        fill(&staged);
        let mut preparing = test_manifest("ckpt-c");
        preparing.state = ArtifactState::Preparing;
        assert!(matches!(
            staged.commit(ckpt_types::ParsedManifest::V1(preparing)),
            Err(RegistryError::InvalidState(_))
        ));
        // Missing payload: verification refuses before any rename.
        let staged = registry.begin_publication("ckpt-d").unwrap();
        staged.write_payload("rootfs/upper.tar", UPPER).unwrap();
        assert!(staged.commit(ckpt_types::ParsedManifest::V1(test_manifest("ckpt-d"))).is_err());
        assert!(registry.list().unwrap().valid.is_empty());
        // Discard every leftover staging tree explicitly.
        for id in ["ckpt-a", "ckpt-c", "ckpt-d"] {
            registry.discard_staging(id).unwrap();
        }
        cleanup(&root);
    }
}
