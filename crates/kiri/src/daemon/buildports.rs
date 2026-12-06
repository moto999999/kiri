//! Kiri's engine as `kiri-forge worker`'s step runner, layer store and base
//! image source, served over the framed JSON + `SCM_RIGHTS` Unix-socket RPC
//! protocol (`crate::forge_rpc`).
//!
//! A layer's id is its blob's digest in the store. For a layer made here the
//! blob is the uncompressed tar, so its id is its diff_id; for a pulled one
//! the id is the compressed blob's and the diff_id comes from an image's
//! config.

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use kiri_proto::layertar;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::forge_rpc::{Cancel, Digest, Error, Ulimit, b64, error_to_json, recv_frame, send_frame};

use super::engine::{Engine, StepNetwork, StepSpec};

/// Built-in `/etc/hosts` lines for a Forge `RUN` step so `host.docker.internal`,
/// `host.kiri.internal`, and `gateway.docker.internal` resolve just like
/// `Engine::start` (mapped by `kiri-init` on Linux bridge and `--network host`).
pub(super) fn step_extra_hosts(wsl_host_active: bool) -> [String; 2] {
    let host_ip = if wsl_host_active {
        crate::hostrelay::WSL_HOST_ADDR_STR
    } else {
        super::ports::HOST_ADDR
    };
    [
        format!("{host_ip}\thost.docker.internal host.kiri.internal"),
        format!("{host_ip}\tgateway.docker.internal"),
    ]
}

/// Merges Settings -> Network -> "Pass to containers" proxy variables into a
/// build step's environment without overriding or shadowing any proxy variable
/// (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, or lowercase counterpart) already
/// present from image `ENV`, Dockerfile `ENV`, or `--build-arg`.
pub(super) fn step_env_with_proxy(step_env: &[String], proxy_env: Vec<String>) -> Vec<String> {
    if proxy_env.is_empty() {
        return step_env.to_vec();
    }
    let mut env = step_env.to_vec();
    for p in proxy_env {
        let key = p.split('=').next().unwrap_or_default();
        if !step_env.iter().any(|e| {
            e.split('=')
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case(key))
        }) {
            env.push(p);
        }
    }
    env
}

/// The media type of every layer made here: an uncompressed tar.
const TAR: &str = "application/vnd.oci.image.layer.v1.tar";

/// The agent's first stderr line for a step it could not start
/// (kiri-init `sys::STEP_START_FAILED`).
const STEP_START_FAILED: &str = "kiri: cannot start step: ";

/// How a step's writable folder is named between the runner and the store.
const STEP_PREFIX: &str = "kiri-step/";

/// A secret is sent to the guest inside the step's start, which a frame
/// limits; BuildKit's own limit is 500 KiB.
const MAX_SECRET: usize = 256 << 10;

/// Where the guest keeps cache mounts: its own disk, never a layer.
pub(super) const CACHE_ROOT: &str = "/var/lib/kiri/build-cache";

/// Cache folders in use now, by folder: `private` sharing gives a step
/// that finds one in use a folder of its own.
static CACHES_IN_USE: std::sync::LazyLock<Mutex<HashMap<String, usize>>> =
    std::sync::LazyLock::new(Mutex::default);

/// One lock per `locked` cache id, shared by every build.
static CACHE_LOCKS: std::sync::LazyLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> =
    std::sync::LazyLock::new(Mutex::default);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LayerId(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderTime {
    pub path: String,
    pub mtime_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLayer {
    pub id: LayerId,
    pub folder_times: Vec<FolderTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
    pub variant: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerBlob {
    pub digest: Digest,
    pub media_type: String,
    pub size: u64,
    pub diff_id: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedImage {
    pub reference: String,
    pub root_digest: Digest,
    pub manifest_digest: Digest,
    pub config_digest: Digest,
    pub layers: Vec<LayerBlob>,
}

#[derive(Debug, Clone)]
pub struct ImageRecord {
    pub config: Vec<u8>,
    pub layers: Vec<LayerId>,
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sharing {
    Shared,
    Private,
    Locked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Network {
    #[default]
    Default,
    None,
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Removals {
    Overlay,
    Listed {
        removed: Vec<String>,
        opaque: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WritableFolder {
    pub path: PathBuf,
    pub removals: Removals,
}

#[derive(Debug)]
pub enum MountKind {
    Tmpfs,
    TmpfsSized {
        bytes: u64,
    },
    HostBind {
        path: PathBuf,
        handle: Option<OwnedFd>,
    },
    Bind {
        layers: Vec<LayerId>,
        path: String,
    },
    Cache {
        id: String,
    },
    CacheFolder {
        id: String,
        sharing: Sharing,
        uid: u32,
        gid: u32,
        mode: u32,
        seed: Option<(Vec<LayerId>, String)>,
        prune_first: bool,
    },
    Secret {
        data: Vec<u8>,
        uid: u32,
        gid: u32,
        mode: u32,
    },
    SshAgent {
        id: String,
        uid: u32,
        gid: u32,
        mode: u32,
    },
}

#[derive(Debug)]
pub struct Mount {
    pub target: String,
    pub kind: MountKind,
    pub read_only: bool,
}

#[derive(Debug)]
pub struct StepRequest {
    pub root_layers: Vec<LayerId>,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub user: String,
    pub workdir: String,
    pub network: Network,
    pub mounts: Vec<Mount>,
    pub hostname: String,
    pub ulimits: Vec<Ulimit>,
    pub cancel: Cancel,
    pub insecure: bool,
}

#[derive(Debug)]
pub struct StepOutcome {
    pub exit_code: i32,
    pub changes: Option<WritableFolder>,
    pub failure: Option<String>,
}

#[derive(Debug, Clone)]
struct Known {
    diff_id: Digest,
    media_type: String,
    size: u64,
}

struct PendingIngest {
    temp_path: PathBuf,
    had_before: Option<bool>,
}

struct PipelinedStep {
    handle: Mutex<Option<std::thread::JoinHandle<Result<(String, u64), Error>>>>,
    resolved: Mutex<Option<Result<(String, u64), String>>>,
}

struct EphemeralTar {
    hex: String,
    lower: Vec<String>,
    materialized: Mutex<Option<(PathBuf, u64)>>,
}

enum StepLayerStream {
    Vm(kiri_vmm::VsockStream),
    #[cfg(test)]
    Test(OwnedFd),
}

impl StepLayerStream {
    fn try_clone_file(&self) -> io::Result<File> {
        match self {
            StepLayerStream::Vm(s) => Ok(File::from(s.fd.try_clone()?)),
            #[cfg(test)]
            StepLayerStream::Test(fd) => Ok(File::from(fd.try_clone()?)),
        }
    }
}

#[cfg(test)]
type StepLayerHook = Arc<dyn Fn(&str, &[String], &str) -> Result<OwnedFd, Error> + Send + Sync>;

impl PipelinedStep {
    fn wait(&self) -> Result<(String, u64), Error> {
        let maybe_h = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(h) = maybe_h {
            let out = match h.join() {
                Ok(Ok(v)) => Ok(v),
                Ok(Err(e)) => {
                    let msg = e.to_string();
                    *self.resolved.lock().unwrap_or_else(|p| p.into_inner()) = Some(Err(msg));
                    return Err(e);
                }
                Err(_) => {
                    let msg = "background stepdiff worker panicked".to_owned();
                    *self.resolved.lock().unwrap_or_else(|p| p.into_inner()) =
                        Some(Err(msg.clone()));
                    return Err(Error::Io(io::Error::other(msg)));
                }
            };
            *self.resolved.lock().unwrap_or_else(|p| p.into_inner()) =
                out.as_ref().ok().cloned().map(Ok);
            return out;
        }
        match self
            .resolved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            Some(Ok(v)) => Ok(v),
            Some(Err(m)) => Err(Error::Io(io::Error::other(m))),
            None => Err(Error::Io(io::Error::other("pipelined step missing result"))),
        }
    }
}

struct MountedView {
    mountpoint: Option<PathBuf>,
    scratch_dir: Option<PathBuf>,
}

impl MountedView {
    fn cleanup(self) {
        #[cfg(target_os = "linux")]
        if let Some(mp) = &self.mountpoint
            && let Ok(c) =
                std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(mp.as_os_str()))
        {
            // SAFETY: `c` is NUL-terminated.
            while unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) }
                == 0
            {}
        }
        #[cfg(not(target_os = "linux"))]
        let _ = &self.mountpoint;
        if let Some(dir) = &self.scratch_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Kiri's engine as the builder worker's step runner, layer store and image source.
pub struct Ports {
    engine: Arc<Engine>,
    known: Mutex<HashMap<String, Known>>,
    step_mounts: Mutex<HashMap<String, String>>,
    pins: Arc<Mutex<Vec<kiri_image::store::Pin>>>,
    pub ssh_session: Option<String>,
    pub cancel: Cancel,
    pub state_dir: Option<PathBuf>,
    next_token: AtomicU64,
    ingests: Mutex<HashMap<u64, PendingIngest>>,
    streams: Mutex<HashMap<u64, std::thread::JoinHandle<Result<(), Error>>>>,
    created_blobs: Mutex<Vec<String>>,
    staged_layers: Mutex<Vec<String>>,
    ephemeral_layers: Mutex<Vec<String>>,
    ephemeral_tars: Mutex<HashMap<String, Arc<EphemeralTar>>>,
    ephemeral_dir: Mutex<Option<PathBuf>>,
    adopted_in_build: Mutex<std::collections::HashSet<String>>,
    pipelined: Mutex<HashMap<String, Arc<PipelinedStep>>>,
    views: Mutex<HashMap<u64, MountedView>>,
    /// How many times this build decompressed a pulled layer whole.
    unpacked: AtomicU64,
    #[cfg(test)]
    test_step_layer: Mutex<Option<StepLayerHook>>,
}

impl Drop for Ports {
    fn drop(&mut self) {
        self.cleanup_all_views();
        self.cleanup_ephemeral_dir();
        let pipes: Vec<Arc<PipelinedStep>> = self
            .pipelined
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, p)| p)
            .collect();
        for p in pipes {
            let _ = p.wait();
        }
        let eph: Vec<String> = std::mem::take(
            &mut *self
                .ephemeral_layers
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        )
        .into_iter()
        .map(|d| format!("-{d}"))
        .collect();
        if !eph.is_empty() {
            let _ = self.engine.sync_build_layers(&eph);
        }
        let leftover: Vec<PendingIngest> = self
            .ingests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, p)| p)
            .collect();
        for p in leftover {
            self.engine.store.abort_ingest_file(&p.temp_path);
        }
        let streams: Vec<_> = self
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, h)| h)
            .collect();
        for h in streams {
            let _ = h.join();
        }
    }
}

impl std::fmt::Debug for Ports {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ports").finish_non_exhaustive()
    }
}

/// Takes every lock in `locks`, in their order, waiting while another
/// step holds one; `None`, with none held, once `cancel` is set.
fn hold_locks<'l>(locks: &'l [Arc<Mutex<()>>], cancel: &Cancel) -> Option<Vec<MutexGuard<'l, ()>>> {
    let mut held = Vec::with_capacity(locks.len());
    for l in locks {
        loop {
            match l.try_lock() {
                Ok(g) => break held.push(g),
                Err(std::sync::TryLockError::Poisoned(e)) => break held.push(e.into_inner()),
                Err(std::sync::TryLockError::WouldBlock) => {
                    if cancel.is_cancelled() {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }
    Some(held)
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Calls `f` with whether a step uses a cache folder (by name) now; no step
/// takes one meanwhile. For prune.
pub(super) fn cache_folders_in_use(f: &mut super::buildcache::Visitor<'_>) {
    let in_use = CACHES_IN_USE.lock().unwrap_or_else(|e| e.into_inner());
    f(&|name| in_use.contains_key(&format!("{CACHE_ROOT}/{name}")))
}

struct CacheUse {
    folder: String,
}

impl Drop for CacheUse {
    fn drop(&mut self) {
        let mut in_use = CACHES_IN_USE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = in_use.get_mut(&self.folder) {
            *n -= 1;
            if *n == 0 {
                in_use.remove(&self.folder);
            }
        }
    }
}

fn engine_error(e: super::engine::Error) -> Error {
    match e {
        super::engine::Error::NotFound(m) => Error::NotFound(m),
        super::engine::Error::Io(e) => Error::Io(e),
        super::engine::Error::Conflict(m)
        | super::engine::Error::BadRequest(m)
        | super::engine::Error::Unauthorized(m)
        | super::engine::Error::Forbidden(m) => Error::Io(io::Error::other(m)),
    }
}

fn bad_digest(d: &str) -> Error {
    Error::Refused(format!("not a layer of this store: {d}"))
}

fn copy_blob_out(
    blob_path: &Path,
    digest: &str,
    k: &Known,
    out: &mut dyn Write,
) -> Result<u64, Error> {
    let file = io::BufReader::with_capacity(256 * 1024, File::open(blob_path)?);
    let mut reader: Box<dyn Read> = if k.media_type.ends_with("gzip") {
        Box::new(flate2::read::MultiGzDecoder::new(file))
    } else if k.media_type.ends_with("zstd") {
        Box::new(kiri_image::compress::ZstdFrames::new(file))
    } else {
        Box::new(file)
    };
    let mut hashing = Hashing {
        out,
        hash: Sha256::new(),
        n: 0,
    };
    io::copy(&mut reader, &mut hashing)?;
    let got = Digest::from_hash(&hashing.hash.finalize());
    if got != k.diff_id {
        return Err(Error::Mismatch(format!(
            "layer {digest} unpacks to {got}, not {}",
            k.diff_id
        )));
    }
    Ok(hashing.n)
}

struct Hashing<'a> {
    out: &'a mut dyn Write,
    hash: Sha256,
    n: u64,
}

impl Write for Hashing<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.out.write(buf)?;
        self.hash.update(&buf[..n]);
        self.n += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Extra platforms supported by the guest runtime (Rosetta `linux/amd64` on Apple silicon).
pub fn extra_platforms() -> Vec<Platform> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) && kiri_vmm::rosetta_installed() {
        return vec![Platform {
            os: "linux".into(),
            architecture: "amd64".into(),
            variant: String::new(),
        }];
    }
    Vec::new()
}

impl Ports {
    pub fn new(engine: Arc<Engine>) -> Ports {
        engine.store.use_native_checks();
        Ports {
            engine,
            pins: Arc::new(Mutex::new(Vec::new())),
            known: Mutex::new(HashMap::new()),
            step_mounts: Mutex::new(HashMap::new()),
            ssh_session: None,
            cancel: Cancel::default(),
            state_dir: None,
            next_token: AtomicU64::new(1),
            ingests: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            created_blobs: Mutex::new(Vec::new()),
            staged_layers: Mutex::new(Vec::new()),
            ephemeral_layers: Mutex::new(Vec::new()),
            ephemeral_tars: Mutex::new(HashMap::new()),
            ephemeral_dir: Mutex::new(None),
            adopted_in_build: Mutex::new(std::collections::HashSet::new()),
            pipelined: Mutex::new(HashMap::new()),
            views: Mutex::new(HashMap::new()),
            unpacked: AtomicU64::new(0),
            #[cfg(test)]
            test_step_layer: Mutex::new(None),
        }
    }

    fn cleanup_all_views(&self) {
        let views: Vec<MountedView> = self
            .views
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, v)| v)
            .collect();
        for v in views {
            v.cleanup();
        }
    }

    fn cleanup_ephemeral_dir(&self) {
        if let Some(dir) = self
            .ephemeral_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    fn open_step_layer(
        &self,
        id: &str,
        layers: &[String],
        mount_targets: &str,
    ) -> Result<StepLayerStream, Error> {
        #[cfg(test)]
        if let Some(hook) = self
            .test_step_layer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return hook(id, layers, mount_targets).map(StepLayerStream::Test);
        }
        self.engine
            .step_layer(id, layers, mount_targets)
            .map(StepLayerStream::Vm)
            .map_err(engine_error)
    }

    fn ensure_ephemeral_dir(&self) -> io::Result<PathBuf> {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut guard = self.ephemeral_dir.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(dir) = guard.as_ref()
            && dir.is_dir()
        {
            return Ok(dir.clone());
        }
        let base = match &self.state_dir {
            Some(s) => s.join("build/ephemeral"),
            None => super::state_dir()
                .map(|s| s.join("build/ephemeral"))
                .unwrap_or_else(|_| std::env::temp_dir()),
        };
        std::fs::create_dir_all(&base)?;
        let pid = std::process::id();
        for _ in 0..16 {
            let token = self.next_token.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!(
                "eph-{pid}-{token}-{}",
                super::engine::random_hex(6)
            ));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    *guard = Some(dir.clone());
                    return Ok(dir);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate ephemeral layer directory",
        ))
    }

    fn ensure_ephemeral_tar(&self, digest: &str) -> Result<Option<(PathBuf, u64)>, Error> {
        let eph = self
            .ephemeral_tars
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(digest)
            .cloned();
        let Some(eph) = eph else {
            return Ok(None);
        };
        let mut guard = eph.materialized.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((path, size)) = guard.as_ref()
            && path.is_file()
        {
            return Ok(Some((path.clone(), *size)));
        }
        let dir = self.ensure_ephemeral_dir()?;
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let part_path = dir.join(format!("{}.tar.part-{token}", eph.hex));
        let final_path = dir.join(format!("{}.tar", eph.hex));
        let written = (|| -> Result<u64, Error> {
            let out_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&part_path)?;
            let mut writer = io::BufWriter::with_capacity(256 * 1024, out_file);
            let s = self.open_step_layer(&format!("layer:{}", eph.hex), &eph.lower, "")?;
            let mut sf = s.try_clone_file()?;
            guest_answer(&mut sf)?;
            let bytes = io::copy(
                &mut Chunks {
                    inner: &mut sf,
                    left: 0,
                    done: false,
                },
                &mut writer,
            )?;
            let mut ignored_times = Vec::new();
            io::Read::read_to_end(
                &mut Chunks {
                    inner: &mut sf,
                    left: 0,
                    done: false,
                },
                &mut ignored_times,
            )?;
            guest_answer(&mut sf)?;
            let mut out_file = writer.into_inner().map_err(|e| Error::Io(e.into_error()))?;
            out_file.flush()?;
            drop(out_file);
            std::fs::rename(&part_path, &final_path)?;
            Ok(bytes)
        })();
        match written {
            Ok(size) => {
                *guard = Some((final_path.clone(), size));
                Ok(Some((final_path, size)))
            }
            Err(e) => {
                let _ = std::fs::remove_file(&part_path);
                Err(e)
            }
        }
    }

    fn resolve_pipelined(&self, id: &str) -> Result<Option<String>, Error> {
        let p = self
            .pipelined
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned();
        let Some(p) = p else { return Ok(None) };
        let (actual, size) = p.wait()?;
        let d = Digest::parse(&actual).map_err(|_| bad_digest(&actual))?;
        self.lock().insert(
            actual.clone(),
            Known {
                diff_id: d,
                media_type: TAR.into(),
                size,
            },
        );
        self.created_blobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(actual.clone());
        Ok(Some(actual))
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Known>> {
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn learn_images(&self) -> Result<(), Error> {
        let images = self.engine.store.images()?;
        let mut found = Vec::new();
        for image in &images {
            if image
                .layers
                .iter()
                .all(|l| self.lock().contains_key(&l.digest))
            {
                continue;
            }
            let Ok(bytes) = self.engine.store.read_config(&image.config_digest) else {
                continue;
            };
            let Ok(cfg) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            let diff_ids = kiri_image::diffid::config_diff_ids(&cfg)
                .cloned()
                .unwrap_or_default();
            if diff_ids.len() != image.layers.len() {
                continue;
            }
            for (l, d) in image.layers.iter().zip(diff_ids) {
                if let Some(d) = d.as_str().and_then(|d| Digest::parse(d).ok()) {
                    found.push((
                        l.digest.clone(),
                        Known {
                            diff_id: d,
                            media_type: l.media_type.clone(),
                            size: l.size,
                        },
                    ));
                }
            }
        }
        let mut known = self.lock();
        for (k, v) in found {
            known.entry(k).or_insert(v);
        }
        Ok(())
    }

    fn info(&self, layer: &LayerId) -> Result<Known, Error> {
        if let Some(k) = self.lock().get(&layer.0) {
            return Ok(k.clone());
        }
        self.learn_images()?;
        if let Some(k) = self.lock().get(&layer.0) {
            return Ok(k.clone());
        }
        let d = Digest::parse(&layer.0).map_err(|_| bad_digest(&layer.0))?;
        let path = self.engine.store.blob_path(d.as_str())?;
        match std::fs::metadata(&path) {
            Ok(m) => {
                let k = Known {
                    diff_id: d,
                    media_type: TAR.into(),
                    size: m.len(),
                };
                self.lock().insert(layer.0.clone(), k.clone());
                Ok(k)
            }
            Err(_) => Err(Error::NotFound(format!("layer {}", layer.0))),
        }
    }

    fn find_unpinned(&self, diff_id: &Digest) -> Result<Option<LayerId>, Error> {
        let hit = |known: &HashMap<String, Known>| {
            known
                .iter()
                .filter(|(_, k)| &k.diff_id == diff_id)
                .find(|(d, k)| self.engine.store.has_blob(d, k.size))
                .map(|(d, _)| LayerId(d.clone()))
        };
        if let Some(l) = hit(&self.lock()) {
            return Ok(Some(l));
        }
        self.learn_images()?;
        if let Some(l) = hit(&self.lock()) {
            return Ok(Some(l));
        }
        let own = LayerId(diff_id.as_str().to_owned());
        Ok(self
            .info(&own)
            .ok()
            .filter(|k| self.engine.store.has_blob(&own.0, k.size))
            .map(|_| own))
    }

    fn finish_nosync(&self, ingest: kiri_image::store::Ingest) -> Result<(String, u64), Error> {
        let (digest, size, pin) = ingest.finish_pinned_nosync()?;
        self.pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(pin);
        self.created_blobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(digest.clone());
        Ok((digest, size))
    }

    fn pin(&self, digest: &str) {
        let p = self.engine.store.pin(digest);
        self.pins.lock().unwrap_or_else(|e| e.into_inner()).push(p);
    }

    fn sync_created_blobs(&self) -> io::Result<()> {
        let mut blobs =
            std::mem::take(&mut *self.created_blobs.lock().unwrap_or_else(|e| e.into_inner()));
        blobs.sort_unstable();
        blobs.dedup();
        for digest in &blobs {
            if let Ok(path) = self.engine.store.blob_path(digest)
                && let Ok(f) = File::open(&path)
            {
                f.sync_all()?;
            }
        }
        if !blobs.is_empty() {
            File::open(self.engine.store.root().join("blobs/sha256"))?.sync_all()?;
        }
        Ok(())
    }

    fn copy_out(&self, digest: &str, k: &Known, out: &mut dyn Write) -> Result<u64, Error> {
        let blob_path = self.engine.store.blob_path(digest)?;
        if k.media_type != TAR {
            self.unpacked.fetch_add(1, Ordering::Relaxed);
        }
        copy_blob_out(&blob_path, digest, k, out)
    }

    fn cache_folder(
        &self,
        id: &str,
        sharing: Sharing,
        locks: &mut Vec<Arc<Mutex<()>>>,
    ) -> CacheUse {
        let key = hexs(&Sha256::digest(id.as_bytes()));
        if sharing == Sharing::Locked {
            let lock = CACHE_LOCKS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(key.clone())
                .or_default()
                .clone();
            if !locks.iter().any(|l| Arc::ptr_eq(l, &lock)) {
                locks.push(lock);
            }
        }
        let mut in_use = CACHES_IN_USE.lock().unwrap_or_else(|e| e.into_inner());
        let folder = match sharing {
            Sharing::Private => (0..)
                .map(|n| {
                    if n == 0 {
                        format!("{CACHE_ROOT}/{key}")
                    } else {
                        format!("{CACHE_ROOT}/{key}.{n}")
                    }
                })
                .find(|f| !in_use.contains_key(f))
                .expect("an unused folder"),
            Sharing::Shared | Sharing::Locked => format!("{CACHE_ROOT}/{key}"),
        };
        *in_use.entry(folder.clone()).or_default() += 1;
        super::buildcache::mount_used(&folder);
        CacheUse { folder }
    }

    // ---- 1. Running a step ----

    pub fn run(
        &self,
        step: StepRequest,
        output: &mut dyn FnMut(Stream, &[u8]),
    ) -> Result<StepOutcome, Error> {
        let mut mount_lines = Vec::with_capacity(step.mounts.len());
        let mut mount_layers = Vec::new();
        let mut targets = String::new();
        let mut locks: Vec<Arc<Mutex<()>>> = Vec::new();
        let mut uses: Vec<CacheUse> = Vec::new();
        let mut ssh_agents: Vec<super::buildssh::StepAgent> = Vec::new();
        #[cfg(target_os = "linux")]
        let mut staged: Vec<super::bindstage::Staged> = Vec::new();
        for m in &step.mounts {
            if !m.target.starts_with('/')
                || m.target.contains(['\t', '\n'])
                || m.target.split('/').any(|c| c == "..")
            {
                return Err(Error::Refused(format!("bad mount target {:?}", m.target)));
            }
            let ro = if m.read_only { ",ro" } else { "" };
            targets.push_str(&m.target);
            targets.push('\n');
            match &m.kind {
                MountKind::Tmpfs => mount_lines.push(format!(
                    "\t{}\ttmpfs,nosuid{}",
                    m.target,
                    if m.read_only { ",ro" } else { "" }
                )),
                MountKind::TmpfsSized { bytes } => mount_lines.push(format!(
                    "\t{}\ttmpfs,nosuid,size={bytes}{}",
                    m.target,
                    if m.read_only { ",ro" } else { "" }
                )),
                MountKind::HostBind { path, handle } => {
                    #[cfg(target_os = "linux")]
                    let path = &match handle {
                        Some(h) => {
                            let binds_dir = match &self.state_dir {
                                Some(s) => s.join("build/binds"),
                                None => super::state_dir().map_err(Error::Io)?.join("build/binds"),
                            };
                            let s = super::bindstage::Staged::new(
                                std::os::fd::AsFd::as_fd(h),
                                &binds_dir,
                            )
                            .map_err(Error::Io)?;
                            let p = s.path().to_path_buf();
                            staged.push(s);
                            p
                        }
                        None => path.clone(),
                    };
                    #[cfg(not(target_os = "linux"))]
                    let _ = handle;
                    let p = path
                        .to_str()
                        .filter(|p| p.starts_with('/') && !p.contains(['\t', '\n']))
                        .ok_or_else(|| {
                            Error::Refused(format!("bad bind source {}", path.display()))
                        })?;
                    let guest = super::api::guest_bind_source(p).map_err(engine_error)?;
                    if cfg!(target_os = "macos") && guest == p {
                        return Err(Error::Unsupported(format!(
                            "a bind of {p}, which the VM cannot see (not under the shared folders)"
                        )));
                    }
                    mount_lines.push(format!(
                        "{guest}\t{}\t{}",
                        m.target,
                        if m.read_only { "ro" } else { "lower,rw" }
                    ));
                }
                MountKind::Bind { layers, path } => {
                    if path.contains(['\t', '\n']) {
                        return Err(Error::Refused(format!("bad bind path {path:?}")));
                    }
                    if layers.is_empty() {
                        if !path.trim_matches('/').is_empty() {
                            return Err(Error::NotFound(format!(
                                "{path} in a stage with no files"
                            )));
                        }
                        mount_lines.push(format!(
                            "\t{}\ttmpfs,nosuid{}",
                            m.target,
                            if m.read_only { ",ro" } else { "" }
                        ));
                        continue;
                    }
                    let mut hexes = Vec::with_capacity(layers.len());
                    let eph_set: std::collections::HashSet<String> = self
                        .ephemeral_layers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .cloned()
                        .collect();
                    for l in layers.iter().rev() {
                        let k = self.info(l)?;
                        if !eph_set.contains(&l.0) {
                            mount_layers.push((l.0.clone(), k.diff_id.as_str().to_owned()));
                        }
                        hexes.push(l.0.trim_start_matches("sha256:").to_owned());
                    }
                    mount_lines.push(format!(
                        "{path}\t{}\tlayers={},{}",
                        m.target,
                        hexes.join(":"),
                        if m.read_only { "ro" } else { "rw" }
                    ));
                }
                MountKind::Cache { id } => {
                    let u = self.cache_folder(id, Sharing::Shared, &mut locks);
                    mount_lines.push(format!("{}\t{}\tmkdir=0:0:755{ro}", u.folder, m.target));
                    uses.push(u);
                }
                MountKind::CacheFolder {
                    id,
                    sharing,
                    uid,
                    gid,
                    mode,
                    seed,
                    prune_first,
                } => {
                    let mut seeded = String::new();
                    if let Some((from, path)) = seed.as_ref().filter(|(l, _)| !l.is_empty()) {
                        let mut hexes = Vec::with_capacity(from.len());
                        let eph_set: std::collections::HashSet<String> = self
                            .ephemeral_layers
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .iter()
                            .cloned()
                            .collect();
                        for l in from.iter().rev() {
                            if !eph_set.contains(&l.0) {
                                mount_layers
                                    .push((l.0.clone(), self.info(l)?.diff_id.as_str().to_owned()));
                            }
                            hexes.push(l.0.trim_start_matches("sha256:").to_owned());
                        }
                        seeded = format!(
                            ",seed={},seedpath={}",
                            hexes.join(":"),
                            hexs(path.as_bytes())
                        );
                    }
                    let u = self.cache_folder(id, *sharing, &mut locks);
                    let prune = if *prune_first { ",prune" } else { "" };
                    mount_lines.push(format!(
                        "{}\t{}\tmkdir={uid}:{gid}:{:o}{seeded}{prune}{ro}",
                        u.folder,
                        m.target,
                        mode & 0o7777
                    ));
                    uses.push(u);
                }
                MountKind::SshAgent { id, uid, gid, mode } => {
                    let session = self.ssh_session.as_deref().ok_or_else(|| {
                        Error::NotFound(format!("no SSH key {id:?} forwarded from the client"))
                    })?;
                    let agent =
                        super::buildssh::step_agent(session, id).map_err(Error::NotFound)?;
                    mount_lines.push(format!(
                        "\t{}\tssh={},uid={uid},gid={gid},mode={:o}",
                        m.target,
                        agent.token,
                        mode & 0o7777
                    ));
                    ssh_agents.push(agent);
                }
                MountKind::Secret {
                    data,
                    uid,
                    gid,
                    mode,
                } => {
                    if data.len() > MAX_SECRET {
                        return Err(Error::Refused(format!(
                            "secret for {} is {} bytes; at most {MAX_SECRET} can be mounted",
                            m.target,
                            data.len()
                        )));
                    }
                    mount_lines.push(format!(
                        "\t{}\tsecret={},uid={uid},gid={gid},mode={:o}",
                        m.target,
                        hexs(data),
                        mode & 0o7777
                    ));
                }
            }
        }
        locks.sort_by_key(|l| Arc::as_ptr(l) as usize);
        let Some(_held) = hold_locks(&locks, &step.cancel) else {
            return Ok(StepOutcome {
                exit_code: 137,
                changes: None,
                failure: None,
            });
        };
        let mut layers = Vec::with_capacity(step.root_layers.len());
        let eph_set: std::collections::HashSet<String> = self
            .ephemeral_layers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect();
        for l in step.root_layers.iter().rev() {
            let k = self.info(l)?;
            let diff = k.diff_id.as_str().to_owned();
            if let Ok(vm) = self.engine.vm() {
                if eph_set.contains(&l.0) {
                    let _ = vm.has_layer(&l.0, &diff);
                } else if k.media_type == TAR
                    && l.0 == diff
                    && !vm.has_layer(&l.0, &diff).unwrap_or(false)
                    && let Ok(blob_path) = self.engine.store.blob_path(&l.0)
                    && self.engine.unpack_build_tar(&l.0, &blob_path).is_ok()
                {
                    self.staged_layers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(l.0.clone());
                    let _ = vm.has_layer(&l.0, &diff);
                }
            }
            layers.push((l.0.clone(), diff));
        }
        let network = match step.network {
            Network::Default => StepNetwork::Bridge,
            Network::None => StepNetwork::None,
            Network::Host => StepNetwork::Host,
        };
        let id = format!(
            "{}{}",
            super::engine::STEP_ID_PREFIX,
            super::engine::random_hex(16)
        );
        let hostname = if step.hostname.is_empty() {
            "buildkitsandbox"
        } else {
            step.hostname.as_str()
        };
        let opts = super::hostopts::step_rlimit_lines(&step.ulimits).map_err(Error::Refused)?;
        let spec = StepSpec {
            id: &id,
            layers: &layers,
            argv: &step.argv,
            env: &step.env,
            cwd: &step.workdir,
            user: &step.user,
            hostname,
            network,
            mounts: &mount_lines,
            mount_layers: &mount_layers,
            opts: &opts,
            privileged: step.insecure,
        };
        let mut start_failure: Option<String> = None;
        let mut said_anything = false;
        let cancel = step.cancel.clone();
        let ran = self
            .engine
            .step_run(&spec, &|| cancel.is_cancelled(), &mut |s, data| {
                if !said_anything
                    && s == kiri_proto::Stream::Stderr
                    && let Some(why) = data.strip_prefix(STEP_START_FAILED.as_bytes())
                {
                    start_failure = Some(String::from_utf8_lossy(why).trim_end().to_owned());
                    said_anything = true;
                    return;
                }
                said_anything = true;
                output(
                    if s == kiri_proto::Stream::Stdout {
                        Stream::Stdout
                    } else {
                        Stream::Stderr
                    },
                    data,
                )
            });
        match ran {
            Ok((0, _)) => {
                self.step_mounts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(id.clone(), targets);
                Ok(StepOutcome {
                    exit_code: 0,
                    changes: Some(WritableFolder {
                        path: PathBuf::from(format!("{STEP_PREFIX}{id}")),
                        removals: Removals::Overlay,
                    }),
                    failure: None,
                })
            }
            Ok((code, _)) => {
                self.engine.step_remove(&id);
                Ok(StepOutcome {
                    exit_code: code,
                    changes: None,
                    failure: start_failure.filter(|_| code == 127),
                })
            }
            Err(e) => {
                self.engine.step_remove(&id);
                Err(engine_error(e))
            }
        }
    }

    // ---- 2. Layer store ----

    pub fn find_layer(&self, diff_id: &Digest) -> Result<Option<LayerId>, Error> {
        let Some(l) = self.find_unpinned(diff_id)? else {
            return Ok(None);
        };
        self.pin(&l.0);
        Ok(self
            .info(&l)
            .ok()
            .filter(|k| self.engine.store.has_blob(&l.0, k.size))
            .map(|_| l))
    }

    pub fn diff_id(&self, layer: &LayerId) -> Result<Digest, Error> {
        if let Some(actual) = self.resolve_pipelined(&layer.0)? {
            return Digest::parse(&actual).map_err(|_| bad_digest(&actual));
        }
        Ok(self.info(layer)?.diff_id)
    }

    #[cfg_attr(not(any(test, feature = "build-test-routes")), allow(dead_code))]
    pub fn read_layer(&self, layer: &LayerId, out: &mut dyn Write) -> Result<u64, Error> {
        if let Some((path, size)) = self.ensure_ephemeral_tar(&layer.0)? {
            let mut file = io::BufReader::with_capacity(256 * 1024, File::open(&path)?);
            let copied = io::copy(&mut file, out)?;
            if copied != size {
                return Err(Error::Mismatch(format!(
                    "layer {} read {copied} bytes, expected {size}",
                    layer.0
                )));
            }
            return Ok(copied);
        }
        if let Some(actual) = self.resolve_pipelined(&layer.0)? {
            let resolved = LayerId(actual);
            let k = self.info(&resolved)?;
            return self.copy_out(&resolved.0, &k, out);
        }
        let k = self.info(layer)?;
        self.copy_out(&layer.0, &k, out)
    }

    pub fn layer_file(&self, layer: &LayerId) -> Option<PathBuf> {
        match self.ensure_ephemeral_tar(&layer.0) {
            Ok(Some((path, _))) => return Some(path),
            Ok(None) => {}
            Err(e) => {
                crate::diag::warn!(
                    "an ephemeral layer was not written out as a file",
                    layer = layer.0,
                    error = format!("{e}")
                );
                return None;
            }
        }
        if let Ok(Some(actual)) = self.resolve_pipelined(&layer.0) {
            return self.layer_file_direct(&LayerId(actual));
        }
        self.layer_file_direct(layer)
    }

    fn layer_file_direct(&self, layer: &LayerId) -> Option<PathBuf> {
        let k = self.info(layer).ok()?;
        if k.media_type == TAR {
            return Digest::parse(&layer.0)
                .is_ok_and(|d| d == k.diff_id)
                .then(|| self.engine.store.verified_blob_path(&layer.0).ok())
                .flatten();
        }
        let made = self
            .engine
            .store
            .layer_tar(&layer.0, k.diff_id.as_str(), &mut |w| {
                self.copy_out(&layer.0, &k, w)
                    .map(|_| ())
                    .map_err(|e| match e {
                        Error::Io(e) => e,
                        e => io::Error::new(io::ErrorKind::InvalidData, e.to_string()),
                    })
            });
        match made {
            Ok((path, pin)) => {
                self.pins
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(pin);
                Some(path)
            }
            Err(e) => {
                crate::diag::warn!(
                    "a pulled layer was not kept unpacked",
                    layer = layer.0,
                    error = format!("{e}")
                );
                None
            }
        }
    }

    #[allow(dead_code)]
    pub fn take_step_layer(
        &self,
        folder: WritableFolder,
        lower: &[LayerId],
    ) -> Result<NewLayer, Error> {
        self.take_step_layer_mode(folder, lower, "persistent")
    }

    pub fn take_step_layer_mode(
        &self,
        folder: WritableFolder,
        lower: &[LayerId],
        mode: &str,
    ) -> Result<NewLayer, Error> {
        let id = folder
            .path
            .to_str()
            .and_then(|p| p.strip_prefix(STEP_PREFIX))
            .ok_or_else(|| {
                Error::Refused(format!(
                    "{} is not a step folder of this engine",
                    folder.path.display()
                ))
            })?
            .to_owned();
        if folder.removals != Removals::Overlay {
            return Err(Error::Unsupported(
                "a step folder that lists its removals".into(),
            ));
        }
        let layers: Vec<String> = lower.iter().rev().map(|l| l.0.clone()).collect();
        if mode == "ephemeral" {
            let eph_hex = format!(
                "{}{}",
                super::engine::random_hex(16),
                super::engine::random_hex(16)
            );
            let eph_digest = format!("sha256:{eph_hex}");
            let result = (|| {
                let targets = self
                    .step_mounts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id)
                    .unwrap_or_default();
                let stream = self
                    .engine
                    .step_adopt_ephemeral(&id, &eph_digest, &layers, &targets)
                    .map_err(engine_error)?;
                let mut f = File::from(stream.fd.try_clone()?);
                guest_answer(&mut f)?;
                let mut times = Vec::new();
                io::Read::read_to_end(
                    &mut Chunks {
                        inner: &mut f,
                        left: 0,
                        done: false,
                    },
                    &mut times,
                )?;
                guest_answer(&mut f)?;
                let folder_times = parse_folder_times(&times)?;
                let d = Digest::parse(&eph_digest).map_err(|_| bad_digest(&eph_digest))?;
                self.lock().insert(
                    eph_digest.clone(),
                    Known {
                        diff_id: d,
                        media_type: TAR.into(),
                        size: 0,
                    },
                );
                self.ephemeral_tars
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        eph_digest.clone(),
                        Arc::new(EphemeralTar {
                            hex: eph_hex,
                            lower: layers.clone(),
                            materialized: Mutex::new(None),
                        }),
                    );
                self.ephemeral_layers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(eph_digest.clone());
                self.adopted_in_build
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(eph_digest.clone());
                if let Ok(vm) = self.engine.vm() {
                    let _ = vm.has_layer(&eph_digest, &eph_digest);
                }
                Ok(NewLayer {
                    id: LayerId(eph_digest),
                    folder_times,
                })
            })();
            self.engine.step_remove(&id);
            return result;
        }
        #[cfg(target_os = "linux")]
        if mode == "pipelined" {
            let temp_hex = format!(
                "{}{}",
                super::engine::random_hex(16),
                super::engine::random_hex(16)
            );
            let temp_digest = format!("sha256:{temp_hex}");
            let result = (|| {
                let targets = self
                    .step_mounts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id)
                    .unwrap_or_default();
                let stream = self
                    .engine
                    .step_adopt_ephemeral(&id, &temp_digest, &layers, &targets)
                    .map_err(engine_error)?;
                let mut f = File::from(stream.fd.try_clone()?);
                guest_answer(&mut f)?;
                let mut times = Vec::new();
                io::Read::read_to_end(
                    &mut Chunks {
                        inner: &mut f,
                        left: 0,
                        done: false,
                    },
                    &mut times,
                )?;
                guest_answer(&mut f)?;
                let folder_times = parse_folder_times(&times)?;
                let placeholder =
                    Digest::parse(&temp_digest).map_err(|_| bad_digest(&temp_digest))?;
                self.lock().insert(
                    temp_digest.clone(),
                    Known {
                        diff_id: placeholder,
                        media_type: TAR.into(),
                        size: 0,
                    },
                );
                self.ephemeral_layers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(temp_digest.clone());
                self.adopted_in_build
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(temp_digest.clone());
                if let Ok(vm) = self.engine.vm() {
                    let _ = vm.has_layer(&temp_digest, &temp_digest);
                }

                let engine = Arc::clone(&self.engine);
                let pins = Arc::clone(&self.pins);
                let layers_bg = layers.clone();
                let temp_hex_bg = temp_hex.clone();
                let handle = std::thread::Builder::new()
                    .name("kiri-stepdiff-bg".into())
                    .spawn(move || -> Result<(String, u64), Error> {
                        let _awake = engine.hold_awake();
                        let s = engine
                            .step_layer(&format!("layer:{temp_hex_bg}"), &layers_bg, "")
                            .map_err(engine_error)?;
                        let mut sf = File::from(s.fd.try_clone()?);
                        guest_answer(&mut sf)?;
                        let mut ingest = engine.store.ingest()?;
                        io::copy(
                            &mut Chunks {
                                inner: &mut sf,
                                left: 0,
                                done: false,
                            },
                            &mut ingest,
                        )?;
                        let mut ignored_times = Vec::new();
                        io::Read::read_to_end(
                            &mut Chunks {
                                inner: &mut sf,
                                left: 0,
                                done: false,
                            },
                            &mut ignored_times,
                        )?;
                        guest_answer(&mut sf)?;
                        let (actual_digest, size, pin) = ingest.finish_pinned_nosync()?;
                        pins.lock().unwrap_or_else(|e| e.into_inner()).push(pin);
                        Ok((actual_digest, size))
                    })?;
                let pipe = Arc::new(PipelinedStep {
                    handle: Mutex::new(Some(handle)),
                    resolved: Mutex::new(None),
                });
                self.pipelined
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(temp_digest.clone(), pipe);
                Ok(NewLayer {
                    id: LayerId(temp_digest),
                    folder_times,
                })
            })();
            self.engine.step_remove(&id);
            return result;
        }
        let result = (|| {
            let targets = self
                .step_mounts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id)
                .unwrap_or_default();
            let stream = self
                .engine
                .step_layer(&id, &layers, &targets)
                .map_err(engine_error)?;
            let mut f = File::from(stream.fd.try_clone()?);
            guest_answer(&mut f)?;
            let mut ingest = self.engine.store.ingest()?;
            io::copy(
                &mut Chunks {
                    inner: &mut f,
                    left: 0,
                    done: false,
                },
                &mut ingest,
            )?;
            let mut times = Vec::new();
            io::Read::read_to_end(
                &mut Chunks {
                    inner: &mut f,
                    left: 0,
                    done: false,
                },
                &mut times,
            )?;
            guest_answer(&mut f)?;
            let folder_times = parse_folder_times(&times)?;
            let (digest, size) = self.finish_nosync(ingest)?;
            let d = Digest::parse(&digest).map_err(|_| bad_digest(&digest))?;
            self.lock().insert(
                digest.clone(),
                Known {
                    diff_id: d,
                    media_type: TAR.into(),
                    size,
                },
            );
            drop(stream);
            match self.engine.step_adopt_opts(&id, &digest, false) {
                Ok(()) => {
                    self.staged_layers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(digest.clone());
                    self.adopted_in_build
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(digest.clone());
                    if let Ok(vm) = self.engine.vm() {
                        let _ = vm.has_layer(&digest, &digest);
                    }
                }
                Err(e) => {
                    crate::diag::warn!(
                        "a build step's layer was not kept in place; it will be sent again",
                        layer = digest,
                        error = format!("{e:?}")
                    );
                }
            }
            Ok(NewLayer {
                id: LayerId(digest),
                folder_times,
            })
        })();
        self.engine.step_remove(&id);
        result
    }

    pub fn record_image(&self, mut image: ImageRecord) -> Result<Digest, Error> {
        // Unmount any active `RootView` overlays before renaming pipelined
        // layer directories or promoting `.staging` markers.
        self.cleanup_all_views();
        for l in &mut image.layers {
            if let Some(actual) = self.resolve_pipelined(&l.0)? {
                let temp_id = l.0.clone();
                let temp_hex = temp_id.trim_start_matches("sha256:");
                if temp_id != actual {
                    if let Err(e) = self.engine.step_adopt_opts(
                        &format!("rename:{temp_hex}:{actual}"),
                        &actual,
                        false,
                    ) {
                        crate::diag::warn!(
                            "pipelined step layer rename skipped",
                            from = temp_id,
                            to = actual,
                            error = format!("{e:?}")
                        );
                    } else if let Ok(vm) = self.engine.vm() {
                        let _ = vm.has_layer(&actual, &actual);
                    }
                }
                self.ephemeral_layers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|x| x != &temp_id);
                self.staged_layers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(actual.clone());
                *l = LayerId(actual);
            }
        }

        let cfg: Value = serde_json::from_slice(&image.config)
            .map_err(|e| Error::Refused(format!("image config: {e}")))?;
        let diff_ids: Vec<&str> = kiri_image::diffid::config_diff_ids(&cfg)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if diff_ids.len() != image.layers.len() {
            return Err(Error::Mismatch(format!(
                "the config names {} layers, the image has {}",
                diff_ids.len(),
                image.layers.len()
            )));
        }
        let mut layers = Vec::with_capacity(image.layers.len());
        for (l, want) in image.layers.iter().zip(&diff_ids) {
            let k = self.info(l)?;
            if k.diff_id.as_str() != *want {
                return Err(Error::Mismatch(format!(
                    "layer {} is {}, the config says {want}",
                    l.0, k.diff_id
                )));
            }
            if !self.engine.store.has_blob(&l.0, k.size) {
                return Err(Error::NotFound(format!("layer {}", l.0)));
            }
            layers.push(kiri_image::Layer {
                digest: l.0.clone(),
                size: k.size,
                media_type: k.media_type,
            });
        }
        let mut ingest = self.engine.store.ingest()?;
        ingest.write_all(&image.config)?;
        let (config_digest, _) = self.finish_nosync(ingest)?;

        // Unlink ephemeral builder layers BEFORE any fsync/syncfs so unlinked
        // dirty page-cache buffers (`node_modules`, Go build cache) are dropped
        // in RAM without touching disk; then sync only the exported blobs and
        // promote staged target layers.
        let mut layer_ops: Vec<String> = std::mem::take(
            &mut *self
                .ephemeral_layers
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        )
        .into_iter()
        .map(|d| format!("-{d}"))
        .collect();
        for d in std::mem::take(&mut *self.staged_layers.lock().unwrap_or_else(|e| e.into_inner()))
        {
            layer_ops.push(format!("+{d}"));
        }
        if !layer_ops.is_empty()
            && let Err(e) = self.engine.sync_build_layers(&layer_ops)
        {
            crate::diag::warn!(
                "layer commit sync reported an error",
                error = format!("{e:?}")
            );
        }
        self.sync_created_blobs()?;
        let names: Vec<String> = if image.names.is_empty() {
            vec![config_digest.clone()]
        } else {
            image
                .names
                .iter()
                .map(|n| {
                    kiri_image::Reference::parse(n)
                        .map(|r| r.short())
                        .map_err(|e| Error::Refused(format!("invalid reference format: {e}")))
                })
                .collect::<Result<_, _>>()?
        };
        for name in names {
            self.engine
                .store
                .put_image(kiri_image::archive::from_config(
                    name.clone(),
                    &config_digest,
                    &cfg,
                    layers.clone(),
                ))?;
            self.engine.emit_image("tag", &config_digest, &name);
        }
        Digest::parse(&config_digest).map_err(|_| bad_digest(&config_digest))
    }

    // ---- 3. Base image source ----

    fn resolved(&self, reference: &str, image: &kiri_image::Image) -> Result<ResolvedImage, Error> {
        let parse = |d: &str| Digest::parse(d).map_err(|_| bad_digest(d));
        let cfg: Value =
            serde_json::from_slice(&self.engine.store.read_config(&image.config_digest)?)
                .map_err(|e| Error::Io(io::Error::other(e)))?;
        let diff_ids = kiri_image::diffid::config_diff_ids(&cfg)
            .cloned()
            .unwrap_or_default();
        if diff_ids.len() != image.layers.len() {
            return Err(Error::Mismatch(format!(
                "{reference}: the config names {} layers, the manifest {}",
                diff_ids.len(),
                image.layers.len()
            )));
        }
        let mut layers = Vec::with_capacity(image.layers.len());
        for (l, d) in image.layers.iter().zip(diff_ids) {
            let diff_id = parse(d.as_str().unwrap_or_default())?;
            self.lock().entry(l.digest.clone()).or_insert(Known {
                diff_id: diff_id.clone(),
                media_type: l.media_type.clone(),
                size: l.size,
            });
            layers.push(LayerBlob {
                digest: parse(&l.digest)?,
                media_type: l.media_type.clone(),
                size: l.size,
                diff_id,
            });
        }
        Ok(ResolvedImage {
            reference: reference.to_owned(),
            root_digest: parse(image.index_digest.as_deref().unwrap_or(&image.digest))?,
            manifest_digest: parse(&image.digest)?,
            config_digest: parse(&image.config_digest)?,
            layers,
        })
    }

    fn resolve_local(
        &self,
        reference: &str,
        name: &str,
        platforms: &[&str],
    ) -> Result<Option<ResolvedImage>, Error> {
        let find = || -> Result<Option<kiri_image::Image>, Error> {
            Ok(self
                .engine
                .store
                .find(name)?
                .filter(|i| platforms.contains(&i.platform.as_str())))
        };
        let mut image = find()?;
        while let Some(i) = image {
            self.pin(&i.config_digest);
            for l in &i.layers {
                self.pin(&l.digest);
            }
            match find()? {
                Some(again)
                    if again.config_digest == i.config_digest && again.layers == i.layers =>
                {
                    return self.resolved(reference, &again).map(Some);
                }
                other => image = other,
            }
        }
        Ok(None)
    }

    pub fn resolve(&self, reference: &str, platform: &Platform) -> Result<ResolvedImage, Error> {
        if self.cancel.is_cancelled() {
            return Err(Error::Io(io::Error::other(crate::forge_rpc::CANCELED)));
        }
        let r = kiri_image::Reference::parse(reference)
            .map_err(|e| Error::Refused(format!("invalid reference format: {e}")))?;
        let want = if platform.variant.is_empty() {
            format!("{}/{}", platform.os, platform.architecture)
        } else {
            format!(
                "{}/{}/{}",
                platform.os, platform.architecture, platform.variant
            )
        };
        let plain = format!("{}/{}", platform.os, platform.architecture);
        if let Some(image) = self.resolve_local(reference, &r.short(), &[&want, &plain])? {
            return Ok(image);
        }
        let wanted = kiri_image::Platform {
            os: platform.os.clone(),
            architecture: platform.architecture.clone(),
        };
        let _ = self.engine.vm();
        let tee = self.engine.layer_tee();
        let pull_cancel = kiri_image::Cancel::new();
        let image = kiri_image::Client::new()
            .pull_tee(
                &self.engine.store,
                &r,
                &wanted,
                &|_| {
                    if self.cancel.is_cancelled() {
                        pull_cancel.cancel();
                    }
                },
                &pull_cancel,
                tee.as_ref()
                    .map(|t| t as &dyn kiri_image::registry::LayerTee),
            )
            .map_err(|e| match e {
                kiri_image::registry::Error::NotFound(m) => Error::NotFound(m),
                kiri_image::registry::Error::Cancelled => {
                    Error::Io(io::Error::other(crate::forge_rpc::CANCELED))
                }
                e => Error::Io(io::Error::other(
                    super::api::format_registry_transport_error(&e, &r.registry, true),
                )),
            })?;
        self.engine
            .emit_image("pull", &image.config_digest, &image.name);
        match self.resolve_local(reference, &image.name, &[&image.platform])? {
            Some(resolved) => Ok(resolved),
            None => self.resolved(reference, &image),
        }
    }

    pub fn fetch_config(&self, image: &ResolvedImage) -> Result<Vec<u8>, Error> {
        let bytes = self
            .engine
            .store
            .read_config(image.config_digest.as_str())?;
        if Digest::of(&bytes) != image.config_digest {
            return Err(Error::Mismatch(format!("config {}", image.config_digest)));
        }
        Ok(bytes)
    }

    // ---- 4. Concurrent RPC server loop for `kiri-forge worker` ----

    /// Serves all `{"id": u64, "<method>": ...}` port RPCs and forwards
    /// `{"event": ...}` frames until `kiri-forge worker` sends `{"done": ...}`.
    pub fn serve_stream(
        &self,
        sock: UnixStream,
        on_event: &mut dyn FnMut(&Value),
    ) -> Result<Value, String> {
        let writer = Arc::new(Mutex::new(sock.try_clone().map_err(|e| e.to_string())?));
        std::thread::scope(|scope| -> Result<Value, String> {
            loop {
                let (frame, fds) = match recv_frame(&sock) {
                    Ok(Some(pair)) => pair,
                    Ok(None) => {
                        return Err("kiri-forge worker closed connection before finishing".into());
                    }
                    Err(e) => return Err(format!("kiri-forge worker read failed: {e}")),
                };
                if frame.get("done").is_some() {
                    return Ok(frame);
                }
                if frame.get("event").is_some() {
                    on_event(&frame);
                    continue;
                }
                let Some(req_id) = frame["id"].as_u64() else {
                    continue;
                };
                let Some((method, params)) = frame
                    .as_object()
                    .and_then(|m| m.iter().find(|(k, _)| k.as_str() != "id"))
                    .map(|(k, v)| (k.clone(), v.clone()))
                else {
                    send_rpc_reply(
                        &writer,
                        req_id,
                        Err(Error::Unsupported("missing RPC method".into())),
                    );
                    continue;
                };
                // Fast state/metadata operations run inline; potentially blocking I/O,
                // pull, and container step operations run concurrently on scoped threads.
                match method.as_str() {
                    "find_layer" | "diff_id" | "begin_copy_layer" | "abort_ingest"
                    | "begin_import_layer" | "finish_open_layer" | "finish_fetch_layer"
                    | "release_view" => {
                        let res = self.handle_rpc(req_id, &method, &params, fds, &writer);
                        send_rpc_reply(&writer, req_id, res);
                    }
                    _ => {
                        let writer_c = Arc::clone(&writer);
                        scope.spawn(move || {
                            let res = self.handle_rpc(req_id, &method, &params, fds, &writer_c);
                            send_rpc_reply(&writer_c, req_id, res);
                        });
                    }
                }
            }
        })
    }

    fn handle_rpc(
        &self,
        req_id: u64,
        method: &str,
        params: &Value,
        fds: Vec<OwnedFd>,
        writer: &Arc<Mutex<UnixStream>>,
    ) -> Result<(Value, Vec<OwnedFd>), Error> {
        match method {
            "find_layer" => {
                let d = Digest::parse(params["diff_id"].as_str().unwrap_or_default())?;
                let found = self.find_layer(&d)?;
                Ok((json!({"layer": found.map(|l| l.0)}), Vec::new()))
            }
            "diff_id" => {
                let l = LayerId(params["layer"].as_str().unwrap_or_default().to_owned());
                let d = self.diff_id(&l)?;
                Ok((json!({"diff_id": d.as_str()}), Vec::new()))
            }
            "layer_file" => {
                let l = LayerId(params["layer"].as_str().unwrap_or_default().to_owned());
                let path = self
                    .layer_file(&l)
                    .map(|p| p.to_string_lossy().into_owned());
                Ok((json!({"path": path}), Vec::new()))
            }
            "open_layer" => {
                let mut l = LayerId(params["layer"].as_str().unwrap_or_default().to_owned());
                if let Some((path, size)) = self.ensure_ephemeral_tar(&l.0)? {
                    let f = File::open(&path)?;
                    return Ok((
                        json!({"size": size, "diff_id": Value::Null, "stream_token": Value::Null}),
                        vec![OwnedFd::from(f)],
                    ));
                }
                if let Some(actual) = self.resolve_pipelined(&l.0)? {
                    l = LayerId(actual);
                }
                let k = self.info(&l)?;
                if let Some(path) = self.layer_file(&l)
                    && let Ok(f) = File::open(&path)
                    && let Ok(meta) = f.metadata()
                {
                    return Ok((
                        json!({"size": meta.len(), "diff_id": k.diff_id.as_str(), "stream_token": Value::Null}),
                        vec![OwnedFd::from(f)],
                    ));
                }
                let (token, r_fd) = self.spawn_layer_stream(&l.0, &k)?;
                Ok((
                    json!({"diff_id": k.diff_id.as_str(), "stream_token": token}),
                    vec![r_fd],
                ))
            }
            "mount_view" => {
                #[cfg(target_os = "linux")]
                {
                    let layers: Vec<LayerId> = params["layers"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|s| s.as_str().map(|x| LayerId(x.to_owned())))
                        .collect();
                    let timed: Vec<&str> = params["timed_layers"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect();
                    return self.mount_linux_view(&layers, &timed);
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Ok((json!({"path": Value::Null}), Vec::new()))
                }
            }
            "release_view" => {
                let token = params["token"].as_u64().unwrap_or(0);
                if let Some(v) = self
                    .views
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&token)
                {
                    v.cleanup();
                }
                Ok((json!({}), Vec::new()))
            }
            "finish_open_layer" | "finish_fetch_layer" => {
                let token = params["stream_token"].as_u64().unwrap_or(0);
                let handle = self
                    .streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&token);
                if let Some(h) = handle {
                    h.join().unwrap_or_else(|_| {
                        Err(Error::Io(io::Error::other("layer stream thread panicked")))
                    })?;
                }
                Ok((json!({}), Vec::new()))
            }
            "begin_copy_layer" => {
                let prev_id = params["previous"].as_str().map(|s| LayerId(s.to_owned()));
                let (temp_path, ingest_file) = self.engine.store.open_ingest_file()?;
                let prev_file = prev_id.as_ref().and_then(|p| {
                    let k = self.info(p).ok().filter(|k| k.media_type == TAR)?;
                    let f = File::open(self.engine.store.verified_blob_path(&p.0).ok()?).ok()?;
                    (f.metadata().ok()?.len() == k.size).then_some(f)
                });
                let has_prev = prev_file.is_some();
                let token = self.next_token.fetch_add(1, Ordering::Relaxed);
                self.ingests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        token,
                        PendingIngest {
                            temp_path,
                            had_before: None,
                        },
                    );
                let mut out_fds = vec![OwnedFd::from(ingest_file)];
                if let Some(pf) = prev_file {
                    out_fds.push(OwnedFd::from(pf));
                }
                Ok((
                    json!({"ingest_token": token, "has_prev": has_prev}),
                    out_fds,
                ))
            }
            "finish_copy_layer" => {
                let token = params["ingest_token"].as_u64().unwrap_or(0);
                let pending = self
                    .ingests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&token)
                    .ok_or_else(|| Error::Refused(format!("unknown ingest_token {token}")))?;
                let trusted = params["computed_digest"]
                    .as_str()
                    .zip(params["computed_size"].as_u64());
                let (digest, size, pin) = self.engine.store.finish_ingest_file_opts(
                    &pending.temp_path,
                    trusted,
                    false,
                )?;
                self.pins
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(pin);
                self.created_blobs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(digest.clone());
                let d = Digest::parse(&digest).map_err(|_| bad_digest(&digest))?;
                self.lock().insert(
                    digest.clone(),
                    Known {
                        diff_id: d,
                        media_type: TAR.into(),
                        size,
                    },
                );

                if let (Some(base), Some(arr), true) = (
                    params["base"].as_str(),
                    params["delta_ranges"].as_array(),
                    self.engine.is_awake(),
                ) {
                    let ranges: VecDeque<(u64, u64)> = arr
                        .iter()
                        .filter_map(|pair| Some((pair.get(0)?.as_u64()?, pair.get(1)?.as_u64()?)))
                        .collect();
                    let removed: Vec<String> = params["delta_removed"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect();
                    match (|| -> Result<(), Error> {
                        let file = File::open(self.engine.store.blob_path(&digest)?)?;
                        let mut r = Ranges {
                            file,
                            ranges,
                            end: layertar::END.len(),
                            sent: 0,
                        };
                        self.engine
                            .layer_delta_opts(base, &digest, &removed, &mut r, false)
                            .map_err(engine_error)
                    })() {
                        Ok(()) => {
                            self.staged_layers
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(digest.clone());
                            if let Ok(vm) = self.engine.vm() {
                                let _ = vm.has_layer(&digest, &digest);
                            }
                        }
                        Err(e) => {
                            crate::diag::info!("layer delta not sent", error = e.to_string());
                        }
                    }
                }

                let xattr_lines: Vec<String> = params["xattr_lines"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.as_str().filter(|l| !l.contains('\n')).map(str::to_owned))
                    .collect();
                if !xattr_lines.is_empty() {
                    if let Ok(blob_path) = self.engine.store.blob_path(&digest)
                        && self.engine.unpack_build_tar(&digest, &blob_path).is_ok()
                    {
                        self.staged_layers
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(digest.clone());
                    }
                    if let Err(e) = self.engine.layer_xattrs(&digest, &digest, &xattr_lines) {
                        crate::diag::warn!(
                            "a COPY's extended attributes were not kept for the next steps",
                            layer = digest,
                            error = format!("{e:?}")
                        );
                    }
                }
                Ok((json!({"layer": digest}), Vec::new()))
            }
            "abort_ingest" => {
                let token = params["ingest_token"].as_u64().unwrap_or(0);
                if let Some(p) = self
                    .ingests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&token)
                {
                    self.engine.store.abort_ingest_file(&p.temp_path);
                }
                Ok((json!({}), Vec::new()))
            }
            "begin_import_layer" => {
                let diff_id = params["diff_id"].as_str().unwrap_or_default();
                let had = self
                    .engine
                    .store
                    .blob_path(diff_id)
                    .is_ok_and(|p| p.exists());
                let (temp_path, ingest_file) = self.engine.store.open_ingest_file()?;
                let token = self.next_token.fetch_add(1, Ordering::Relaxed);
                self.ingests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        token,
                        PendingIngest {
                            temp_path,
                            had_before: Some(had),
                        },
                    );
                Ok((
                    json!({"ingest_token": token}),
                    vec![OwnedFd::from(ingest_file)],
                ))
            }
            "finish_import_layer" => {
                let token = params["ingest_token"].as_u64().unwrap_or(0);
                let want_diff = Digest::parse(params["diff_id"].as_str().unwrap_or_default())?;
                let pending = self
                    .ingests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&token)
                    .ok_or_else(|| Error::Refused(format!("unknown ingest_token {token}")))?;
                let trusted = params["computed_digest"]
                    .as_str()
                    .zip(params["computed_size"].as_u64());
                let (digest, size, pin) = self.engine.store.finish_ingest_file_opts(
                    &pending.temp_path,
                    trusted,
                    false,
                )?;
                if digest != want_diff.as_str() {
                    drop(pin);
                    if pending.had_before == Some(false) {
                        let _ = self.engine.store.remove_if_unused(&digest);
                    }
                    return Err(Error::Mismatch(format!(
                        "layer {want_diff} came as {digest}"
                    )));
                }
                self.pins
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(pin);
                self.created_blobs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(digest.clone());
                self.lock().insert(
                    digest.clone(),
                    Known {
                        diff_id: want_diff,
                        media_type: TAR.into(),
                        size,
                    },
                );
                Ok((json!({"layer": digest}), Vec::new()))
            }
            "take_step_layer" => {
                let folder_path = PathBuf::from(params["folder"].as_str().unwrap_or_default());
                let removals = match &params["removals"] {
                    Value::Object(m) => Removals::Listed {
                        removed: m
                            .get("removed")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(|s| s.as_str().map(str::to_owned))
                            .collect(),
                        opaque: m
                            .get("opaque")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(|s| s.as_str().map(str::to_owned))
                            .collect(),
                    },
                    _ => Removals::Overlay,
                };
                let lower: Vec<LayerId> = params["lower"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.as_str().map(|x| LayerId(x.to_owned())))
                    .collect();
                let mode = params["mode"].as_str().unwrap_or("persistent");
                let nl = self.take_step_layer_mode(
                    WritableFolder {
                        path: folder_path,
                        removals,
                    },
                    &lower,
                    mode,
                )?;
                let fts: Vec<Value> = nl
                    .folder_times
                    .into_iter()
                    .map(|ft| json!({"path": ft.path, "mtime_ns": ft.mtime_ns}))
                    .collect();
                Ok((json!({"layer": nl.id.0, "folder_times": fts}), Vec::new()))
            }
            "record_image" => {
                let config = params["config_b64"]
                    .as_str()
                    .and_then(b64::decode)
                    .ok_or_else(|| Error::Refused("record_image: invalid config_b64".into()))?;
                let layers: Vec<LayerId> = params["layers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.as_str().map(|x| LayerId(x.to_owned())))
                    .collect();
                let names: Vec<String> = params["names"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.as_str().map(str::to_owned))
                    .collect();
                let id = self.record_image(ImageRecord {
                    config,
                    layers,
                    names,
                })?;
                Ok((json!({"id": id.as_str()}), Vec::new()))
            }
            "resolve_image" => {
                let reference = params["reference"].as_str().unwrap_or_default();
                let p = &params["platform"];
                let platform = Platform {
                    os: p["os"].as_str().unwrap_or("linux").to_owned(),
                    architecture: p["architecture"].as_str().unwrap_or_default().to_owned(),
                    variant: p["variant"].as_str().unwrap_or_default().to_owned(),
                };
                let resolved = self.resolve(reference, &platform)?;
                Ok((resolved_to_json(&resolved), Vec::new()))
            }
            "fetch_config" => {
                let image = resolved_from_json(&params["image"])?;
                let bytes = self.fetch_config(&image)?;
                Ok((json!({"config_b64": b64::encode(&bytes)}), Vec::new()))
            }
            "fetch_layer" => {
                let layer = layer_blob_from_json(&params["layer"])?;
                let k = Known {
                    diff_id: layer.diff_id.clone(),
                    media_type: layer.media_type.clone(),
                    size: layer.size,
                };
                if !self
                    .engine
                    .store
                    .has_blob(layer.digest.as_str(), layer.size)
                {
                    return Err(Error::NotFound(format!("layer {}", layer.digest)));
                }
                self.lock()
                    .entry(layer.digest.as_str().to_owned())
                    .or_insert_with(|| k.clone());
                let lid = LayerId(layer.digest.as_str().to_owned());
                if let Some(path) = self.layer_file(&lid)
                    && let Ok(f) = File::open(&path)
                {
                    return Ok((json!({"stream_token": Value::Null}), vec![OwnedFd::from(f)]));
                }
                let (token, r_fd) = self.spawn_layer_stream(layer.digest.as_str(), &k)?;
                Ok((json!({"stream_token": token}), vec![r_fd]))
            }
            "fetch_url" => {
                let url = params["url"].as_str().unwrap_or_default();
                let mut temp = self.open_unlinked_temp_file()?;
                let reply = if let (Some(max_bytes), Some(total_ms), Some(read_ms)) = (
                    params["max_bytes"].as_u64(),
                    params["total_ms"].as_u64(),
                    params["read_ms"].as_u64(),
                ) {
                    super::buildfetch::get_bounded(
                        url,
                        &mut temp,
                        max_bytes,
                        Duration::from_millis(total_ms),
                        Duration::from_millis(read_ms),
                        &self.cancel,
                    )?
                } else {
                    super::buildfetch::get(url, &mut temp, &self.cancel)?
                };
                temp.flush()?;
                temp.seek(SeekFrom::Start(0))?;
                let out_fds = if (200..400).contains(&reply.status) {
                    vec![OwnedFd::from(temp)]
                } else {
                    Vec::new()
                };
                Ok((
                    json!({"status": reply.status, "last_modified": reply.last_modified}),
                    out_fds,
                ))
            }
            "run_step" => {
                let step = parse_step_request(&params["step"], fds, self.cancel.clone())?;
                let outcome = self.run(step, &mut |stream, data| {
                    let s_name = match stream {
                        Stream::Stdout => "stdout",
                        Stream::Stderr => "stderr",
                    };
                    let out_frame = json!({
                        "step_output": req_id,
                        "stream": s_name,
                        "data_b64": b64::encode(data),
                    });
                    if let Ok(guard) = writer.lock() {
                        let _ = send_frame(&guard, &out_frame, &[]);
                    }
                })?;
                let changes = outcome.changes.map(|w| match w.removals {
                    Removals::Overlay => json!(w.path.to_string_lossy()),
                    Removals::Listed { removed, opaque } => json!({
                        "path": w.path.to_string_lossy(),
                        "removals": { "removed": removed, "opaque": opaque },
                    }),
                });
                Ok((
                    json!({
                        "exit_code": outcome.exit_code,
                        "changes": changes,
                        "failure": outcome.failure,
                    }),
                    Vec::new(),
                ))
            }
            other => Err(Error::Unsupported(format!("unknown port RPC {other:?}"))),
        }
    }

    fn spawn_layer_stream(&self, digest: &str, k: &Known) -> Result<(u64, OwnedFd), Error> {
        let blob_path = self.engine.store.blob_path(digest)?;
        if k.media_type != TAR {
            self.unpacked.fetch_add(1, Ordering::Relaxed);
        }
        let (r_sock, mut w_sock) = UnixStream::pair()?;
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let digest_owned = digest.to_owned();
        let k_owned = k.clone();
        let handle = std::thread::Builder::new()
            .name("kiri-layer-stream".into())
            .spawn(move || {
                let res =
                    copy_blob_out(&blob_path, &digest_owned, &k_owned, &mut w_sock).map(|_| ());
                let _ = w_sock.shutdown(std::net::Shutdown::Both);
                res
            })?;
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token, handle);
        Ok((token, OwnedFd::from(r_sock)))
    }

    fn open_unlinked_temp_file(&self) -> io::Result<File> {
        let dir = match &self.state_dir {
            Some(s) => s.join("build/tmp"),
            None => super::state_dir()
                .map(|s| s.join("build/tmp"))
                .unwrap_or_else(|_| std::env::temp_dir()),
        };
        std::fs::create_dir_all(&dir)?;
        for _ in 0..8 {
            let path = dir.join(format!("kiri-rpc-fetch-{}", super::engine::random_hex(8)));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(f) => {
                    let _ = std::fs::remove_file(&path);
                    return Ok(f);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate temporary fetch file",
        ))
    }

    /// Mounts (or borrows for a single layer) a read-only Linux view directly
    /// over `/var/lib/kiri/layers/<hex>` so `COPY`, `WORKDIR`, and `COPY --from`
    /// never need to gunzip base-image blobs into `<store>/layer-tars/` or parse
    /// tar headers into memory.
    #[cfg(target_os = "linux")]
    fn mount_linux_view(
        &self,
        layers: &[LayerId],
        timed_layers: &[&str],
    ) -> Result<(Value, Vec<OwnedFd>), Error> {
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return Ok((json!({"path": Value::Null}), Vec::new()));
        }
        let layer_root = Path::new("/var/lib/kiri/layers");
        if !layer_root.is_dir() {
            return Ok((json!({"path": Value::Null}), Vec::new()));
        }
        if !timed_layers.is_empty() {
            let adopted = self
                .adopted_in_build
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if timed_layers.iter().any(|t| !adopted.contains(*t)) {
                return Ok((json!({"path": Value::Null}), Vec::new()));
            }
        }
        let views_root = match &self.state_dir {
            Some(s) => s.join("build/views"),
            None => super::state_dir()
                .map(|s| s.join("build/views"))
                .unwrap_or_else(|_| std::env::temp_dir()),
        };
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        if layers.is_empty() {
            let scratch = views_root.join(format!("view-{token}-{}", super::engine::random_hex(6)));
            let root = scratch.join("root");
            std::fs::create_dir_all(&root)?;
            let root_str = root.to_string_lossy().into_owned();
            self.views.lock().unwrap_or_else(|e| e.into_inner()).insert(
                token,
                MountedView {
                    mountpoint: None,
                    scratch_dir: Some(scratch),
                },
            );
            return Ok((json!({"path": root_str, "token": token}), Vec::new()));
        }

        // Ensure every layer is unpacked in `/var/lib/kiri/layers/`.
        let mut missing_base: Vec<(String, String)> = Vec::new();
        let mut unique_lowers: Vec<PathBuf> = Vec::with_capacity(layers.len());
        let mut seen_hex: Vec<String> = Vec::with_capacity(layers.len());
        for l in layers.iter().rev() {
            let hex = l.0.trim_start_matches("sha256:");
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok((json!({"path": Value::Null}), Vec::new()));
            }
            if seen_hex.iter().any(|s| s == hex) {
                continue;
            }
            seen_hex.push(hex.to_owned());
            let dir = layer_root.join(hex);
            let ready = dir.is_dir()
                && (layer_root.join(format!("{hex}.done")).is_file()
                    || layer_root.join(format!("{hex}.staging")).is_file());
            if !ready {
                let k = match self.info(l) {
                    Ok(k) => k,
                    Err(_) => return Ok((json!({"path": Value::Null}), Vec::new())),
                };
                if k.media_type == TAR && l.0 == k.diff_id.as_str() {
                    let Ok(blob_path) = self.engine.store.blob_path(&l.0) else {
                        return Ok((json!({"path": Value::Null}), Vec::new()));
                    };
                    if self.engine.unpack_build_tar(&l.0, &blob_path).is_ok() {
                        self.staged_layers
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(l.0.clone());
                        if let Ok(vm) = self.engine.vm() {
                            let _ = vm.has_layer(&l.0, &l.0);
                        }
                    } else {
                        return Ok((json!({"path": Value::Null}), Vec::new()));
                    }
                } else {
                    missing_base.push((l.0.clone(), k.diff_id.as_str().to_owned()));
                }
            }
            unique_lowers.push(dir);
        }
        if !missing_base.is_empty()
            && self
                .engine
                .ensure_build_layers(
                    missing_base
                        .iter()
                        .map(|(d, diff)| (d.as_str(), diff.as_str())),
                )
                .is_err()
        {
            return Ok((json!({"path": Value::Null}), Vec::new()));
        }
        if unique_lowers.iter().any(|d| !d.is_dir()) {
            return Ok((json!({"path": Value::Null}), Vec::new()));
        }

        if unique_lowers.len() == 1 {
            let p = unique_lowers[0].to_string_lossy().into_owned();
            return Ok((json!({"path": p, "token": Value::Null}), Vec::new()));
        }

        let lower_opt: Vec<String> = unique_lowers
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let opts_str = format!(
            "lowerdir={},index=off,redirect_dir=nofollow,metacopy=off",
            lower_opt.join(":")
        );
        // `mount(2)` option data page limit is 4096 bytes; fall back cleanly for >44 layers.
        if opts_str.len() >= 3800 {
            return Ok((json!({"path": Value::Null}), Vec::new()));
        }
        let scratch = views_root.join(format!("view-{token}-{}", super::engine::random_hex(6)));
        let root = scratch.join("root");
        std::fs::create_dir_all(&root)?;
        let (Ok(c_target), Ok(c_opts)) = (
            std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(root.as_os_str())),
            std::ffi::CString::new(opts_str.as_bytes()),
        ) else {
            let _ = std::fs::remove_dir_all(&scratch);
            return Ok((json!({"path": Value::Null}), Vec::new()));
        };
        // SAFETY: valid NUL-terminated C strings for a read-only overlayfs mount.
        let rc = unsafe {
            libc::mount(
                c"overlay".as_ptr(),
                c_target.as_ptr(),
                c"overlay".as_ptr(),
                libc::MS_RDONLY,
                c_opts.as_ptr().cast(),
            )
        };
        if rc != 0 {
            let _ = std::fs::remove_dir_all(&scratch);
            return Ok((json!({"path": Value::Null}), Vec::new()));
        }
        let root_str = root.to_string_lossy().into_owned();
        self.views.lock().unwrap_or_else(|e| e.into_inner()).insert(
            token,
            MountedView {
                mountpoint: Some(root),
                scratch_dir: Some(scratch),
            },
        );
        Ok((json!({"path": root_str, "token": token}), Vec::new()))
    }
}

fn send_rpc_reply(
    writer: &Arc<Mutex<UnixStream>>,
    id: u64,
    res: Result<(Value, Vec<OwnedFd>), Error>,
) {
    let guard = writer.lock().unwrap_or_else(|e| e.into_inner());
    match res {
        Ok((val, fds)) => {
            let raw_fds: Vec<RawFd> = fds.iter().map(OwnedFd::as_raw_fd).collect();
            let _ = send_frame(&guard, &json!({"id": id, "ok": val}), &raw_fds);
            drop(fds);
        }
        Err(err) => {
            let _ = send_frame(&guard, &json!({"id": id, "err": error_to_json(&err)}), &[]);
        }
    }
}

fn resolved_to_json(img: &ResolvedImage) -> Value {
    json!({
        "reference": img.reference,
        "root_digest": img.root_digest.as_str(),
        "manifest_digest": img.manifest_digest.as_str(),
        "config_digest": img.config_digest.as_str(),
        "layers": img.layers.iter().map(|l| json!({
            "digest": l.digest.as_str(),
            "media_type": l.media_type,
            "size": l.size,
            "diff_id": l.diff_id.as_str(),
        })).collect::<Vec<_>>(),
    })
}

fn layer_blob_from_json(v: &Value) -> Result<LayerBlob, Error> {
    Ok(LayerBlob {
        digest: Digest::parse(v["digest"].as_str().unwrap_or_default())?,
        media_type: v["media_type"].as_str().unwrap_or_default().to_owned(),
        size: v["size"].as_u64().unwrap_or(0),
        diff_id: Digest::parse(v["diff_id"].as_str().unwrap_or_default())?,
    })
}

fn resolved_from_json(v: &Value) -> Result<ResolvedImage, Error> {
    let mut layers = Vec::new();
    for l in v["layers"].as_array().into_iter().flatten() {
        layers.push(layer_blob_from_json(l)?);
    }
    Ok(ResolvedImage {
        reference: v["reference"].as_str().unwrap_or_default().to_owned(),
        root_digest: Digest::parse(v["root_digest"].as_str().unwrap_or_default())?,
        manifest_digest: Digest::parse(v["manifest_digest"].as_str().unwrap_or_default())?,
        config_digest: Digest::parse(v["config_digest"].as_str().unwrap_or_default())?,
        layers,
    })
}

fn parse_step_request(v: &Value, fds: Vec<OwnedFd>, cancel: Cancel) -> Result<StepRequest, Error> {
    let mut fd_slots: Vec<Option<OwnedFd>> = fds.into_iter().map(Some).collect();
    let strings = |val: &Value| -> Vec<String> {
        val.as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect()
    };
    let layers_of = |val: &Value| -> Vec<LayerId> {
        val.as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(|x| LayerId(x.to_owned())))
            .collect()
    };
    let mut mounts = Vec::new();
    for m in v["mounts"].as_array().into_iter().flatten() {
        let target = m["target"].as_str().unwrap_or_default().to_owned();
        let read_only = m["read_only"].as_bool().unwrap_or(false);
        let num = |k: &str, d: u64| m[k].as_u64().unwrap_or(d) as u32;
        let kind = match m["kind"].as_str().unwrap_or_default() {
            "tmpfs" => MountKind::Tmpfs,
            "tmpfs_sized" => MountKind::TmpfsSized {
                bytes: m["bytes"].as_u64().unwrap_or(0),
            },
            "host_bind" => {
                let handle = m["handle_idx"]
                    .as_u64()
                    .and_then(|i| usize::try_from(i).ok())
                    .and_then(|i| fd_slots.get_mut(i))
                    .and_then(Option::take);
                MountKind::HostBind {
                    path: PathBuf::from(m["path"].as_str().unwrap_or_default()),
                    handle,
                }
            }
            "bind" => MountKind::Bind {
                layers: layers_of(&m["layers"]),
                path: m["path"].as_str().unwrap_or_default().to_owned(),
            },
            "cache" => MountKind::Cache {
                id: m["id"].as_str().unwrap_or_default().to_owned(),
            },
            "cache_folder" => MountKind::CacheFolder {
                id: m["id"].as_str().unwrap_or_default().to_owned(),
                sharing: match m["sharing"].as_str() {
                    Some("private") => Sharing::Private,
                    Some("locked") => Sharing::Locked,
                    _ => Sharing::Shared,
                },
                uid: num("uid", 0),
                gid: num("gid", 0),
                mode: num("mode", 0o755),
                seed: m["seed"].as_object().map(|s| {
                    (
                        layers_of(s.get("layers").unwrap_or(&Value::Null)),
                        s.get("path")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    )
                }),
                prune_first: m["prune_first"].as_bool().unwrap_or(false),
            },
            "secret" => {
                let data = m["data_b64"]
                    .as_str()
                    .and_then(b64::decode)
                    .ok_or_else(|| Error::Refused("secret mount: invalid data_b64".into()))?;
                MountKind::Secret {
                    data,
                    uid: num("uid", 0),
                    gid: num("gid", 0),
                    mode: num("mode", 0o400),
                }
            }
            "ssh_agent" => MountKind::SshAgent {
                id: m["id"].as_str().unwrap_or_default().to_owned(),
                uid: num("uid", 0),
                gid: num("gid", 0),
                mode: num("mode", 0o600),
            },
            other => {
                return Err(Error::Unsupported(format!(
                    "unknown step mount kind {other:?}"
                )));
            }
        };
        mounts.push(Mount {
            target,
            kind,
            read_only,
        });
    }
    let network = match v["network"].as_str().unwrap_or("default") {
        "none" => Network::None,
        "host" => Network::Host,
        _ => Network::Default,
    };
    let mut ulimits = Vec::new();
    for u in v["ulimits"].as_array().into_iter().flatten() {
        if let (Some(name), Some(soft), Some(hard)) =
            (u["name"].as_str(), u["soft"].as_i64(), u["hard"].as_i64())
        {
            ulimits.push(Ulimit {
                name: name.to_owned(),
                soft,
                hard,
            });
        }
    }
    Ok(StepRequest {
        root_layers: layers_of(&v["root_layers"]),
        argv: strings(&v["argv"]),
        env: strings(&v["env"]),
        user: v["user"].as_str().unwrap_or_default().to_owned(),
        workdir: v["workdir"].as_str().unwrap_or("/").to_owned(),
        network,
        mounts,
        hostname: v["hostname"].as_str().unwrap_or_default().to_owned(),
        ulimits,
        cancel,
        insecure: v["insecure"].as_bool().unwrap_or(false),
    })
}

/// Byte ranges of a file, then the tar's end blocks: a layer's delta tar.
struct Ranges {
    file: File,
    ranges: VecDeque<(u64, u64)>,
    end: usize,
    sent: u64,
}

impl Read for Ranges {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::unix::fs::FileExt as _;
        while let Some(&(a, b)) = self.ranges.front() {
            if a >= b {
                self.ranges.pop_front();
                continue;
            }
            let want = buf.len().min(usize::try_from(b - a).unwrap_or(usize::MAX));
            let n = self.file.read_at(&mut buf[..want], a)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the layer is shorter than its record",
                ));
            }
            self.ranges[0].0 += n as u64;
            self.sent += n as u64;
            return Ok(n);
        }
        let n = buf.len().min(self.end);
        buf[..n].fill(0);
        self.end -= n;
        self.sent += n as u64;
        Ok(n)
    }
}

/// The guest's `copy_op::STEP_LAYER` chunks: `len: u32 LE | bytes`, ended by
/// an empty one.
struct Chunks<R> {
    inner: R,
    left: u32,
    done: bool,
}

impl<R: Read> Read for Chunks<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.left == 0 {
            if self.done || buf.is_empty() {
                return Ok(0);
            }
            let mut len = [0u8; 4];
            self.inner.read_exact(&mut len)?;
            self.left = u32::from_le_bytes(len);
            self.done = self.left == 0;
        }
        let want = buf.len().min(self.left as usize);
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the layer ended inside a chunk",
            ));
        }
        self.left -= n as u32;
        Ok(n)
    }
}

fn parse_folder_times(mut b: &[u8]) -> Result<Vec<FolderTime>, Error> {
    let bad = || {
        Error::Io(io::Error::other(
            "the guest's folder times do not read back",
        ))
    };
    let mut out = Vec::new();
    while !b.is_empty() {
        let len =
            u32::from_le_bytes(b.get(..4).ok_or_else(bad)?.try_into().map_err(|_| bad())?) as usize;
        let rec = b.get(4..4 + len + 12).ok_or_else(bad)?;
        let (path, t) = rec.split_at(len);
        let sec = i64::from_le_bytes(t[..8].try_into().map_err(|_| bad())?);
        let nsec = u32::from_le_bytes(t[8..12].try_into().map_err(|_| bad())?);
        if let Ok(path) = std::str::from_utf8(path) {
            out.push(FolderTime {
                path: path.to_owned(),
                mtime_ns: sec
                    .saturating_mul(1_000_000_000)
                    .saturating_add(i64::from(nsec)),
            });
        }
        b = &b[4 + len + 12..];
    }
    Ok(out)
}

fn guest_answer(f: &mut File) -> Result<(), Error> {
    let frame = super::api::guest_frame(f)?;
    match kiri_proto::decode(&frame) {
        Ok(kiri_proto::Msg::CopyDone) => Ok(()),
        Ok(kiri_proto::Msg::Error(m)) => Err(match m.strip_prefix("refused: ") {
            Some(why) => Error::Refused(why.to_owned()),
            None => Error::Io(io::Error::other(m.to_owned())),
        }),
        other => Err(Error::Io(io::Error::other(format!(
            "unexpected answer from the guest: {other:?}"
        )))),
    }
}

/// `POST /kiri/build/steps`, only in a build with `build-test-routes` and
/// `KIRI_BUILD_PORTS_TEST=1`.
#[cfg(feature = "build-test-routes")]
pub(super) fn try_steps(body: &[u8], engine: &Arc<Engine>) -> Result<Value, super::engine::Error> {
    let bad = |m: String| super::engine::Error::BadRequest(m);
    let fail = |e: Error| super::engine::Error::Io(io::Error::other(e.to_string()));
    if std::env::var("KIRI_BUILD_PORTS_TEST").as_deref() != Ok("1") {
        return Err(super::engine::Error::NotFound("page not found".into()));
    }
    let v: Value = serde_json::from_slice(body).map_err(|e| bad(e.to_string()))?;
    let strings = |v: &Value| -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let ports = Ports::new(engine.clone());
    let host = kiri_image::Platform::host_linux();
    let platform = Platform {
        os: host.os.clone(),
        architecture: host.architecture.clone(),
        variant: String::new(),
    };
    let base = ports
        .resolve(v["from"].as_str().unwrap_or_default(), &platform)
        .map_err(fail)?;
    let mut cfg: Value = serde_json::from_slice(&ports.fetch_config(&base).map_err(fail)?)
        .map_err(|e| bad(e.to_string()))?;
    let mut layers = Vec::new();
    for l in &base.layers {
        layers.push(
            ports.find_layer(&l.diff_id).map_err(fail)?.ok_or_else(|| {
                super::engine::Error::NotFound(format!("base layer {}", l.diff_id))
            })?,
        );
    }
    let base_layers = layers.clone();
    let mut report = Vec::new();
    for s in v["steps"].as_array().cloned().unwrap_or_default() {
        let network = match s["network"].as_str().unwrap_or("default") {
            "none" => Network::None,
            "host" => Network::Host,
            _ => Network::Default,
        };
        let mut mounts = Vec::new();
        for m in s["mounts"].as_array().into_iter().flatten() {
            let text = |k: &str| m[k].as_str().unwrap_or_default().to_owned();
            let num = |k: &str, d: u64| m[k].as_u64().unwrap_or(d) as u32;
            let kind = match m["type"].as_str().unwrap_or_default() {
                "tmpfs" => MountKind::Tmpfs,
                "host" => MountKind::HostBind {
                    path: PathBuf::from(text("path")),
                    handle: None,
                },
                "layers" => MountKind::Bind {
                    layers: base_layers.clone(),
                    path: text("path"),
                },
                "ssh" => {
                    return Err(super::engine::Error::BadRequest(
                        "an ssh mount needs a build's ssh session".into(),
                    ));
                }
                "secret" => MountKind::Secret {
                    data: text("data").into_bytes(),
                    uid: num("uid", 0),
                    gid: num("gid", 0),
                    mode: num("mode", 0o400),
                },
                _ => MountKind::CacheFolder {
                    id: text("id"),
                    sharing: match m["sharing"].as_str() {
                        Some("locked") => Sharing::Locked,
                        Some("private") => Sharing::Private,
                        _ => Sharing::Shared,
                    },
                    uid: num("uid", 0),
                    gid: num("gid", 0),
                    mode: num("mode", 0o755),
                    seed: m["seed"]
                        .as_str()
                        .map(|p| (base_layers.clone(), p.to_owned())),
                    prune_first: m["prune"].as_bool() == Some(true),
                },
            };
            mounts.push(Mount {
                target: text("target"),
                kind,
                read_only: m["rw"].as_bool() != Some(true)
                    && m["type"] != "cache"
                    && m["type"] != "tmpfs",
            });
        }
        let step = StepRequest {
            root_layers: layers.clone(),
            argv: strings(&s["argv"]),
            env: strings(&s["env"]),
            user: s["user"].as_str().unwrap_or_default().to_owned(),
            workdir: s["workdir"].as_str().unwrap_or("/").to_owned(),
            network,
            mounts,
            hostname: String::new(),
            ulimits: vec![],
            cancel: Cancel::default(),
            insecure: false,
        };
        let mut out = Vec::new();
        let started = std::time::Instant::now();
        let outcome = ports
            .run(step, &mut |_, d| out.extend_from_slice(d))
            .map_err(fail)?;
        let run_ms = started.elapsed().as_secs_f64() * 1e3;
        let mut line = json!({"exit": outcome.exit_code, "output": String::from_utf8_lossy(&out), "run_ms": run_ms});
        let Some(folder) = outcome.changes else {
            report.push(line);
            return Ok(json!({"steps": report}));
        };
        let started = std::time::Instant::now();
        let new = ports.take_step_layer(folder, &layers).map_err(fail)?;
        line["commit_ms"] = json!(started.elapsed().as_secs_f64() * 1e3);
        let diff_id = ports.diff_id(&new.id).map_err(fail)?;
        line["layer"] = json!({"id": new.id.0, "diff_id": diff_id.as_str()});
        cfg["rootfs"]["diff_ids"]
            .as_array_mut()
            .ok_or_else(|| bad("base config has no diff_ids".into()))?
            .push(json!(diff_id.as_str()));
        layers.push(new.id);
        report.push(line);
    }
    let names = v["tag"]
        .as_str()
        .map(|t| vec![t.to_owned()])
        .unwrap_or_default();
    let config = serde_json::to_vec(&cfg).map_err(|e| bad(e.to_string()))?;
    let id = ports
        .record_image(ImageRecord {
            config,
            layers,
            names,
        })
        .map_err(fail)?;
    Ok(json!({"steps": report, "image": id.as_str()}))
}

/// `POST /kiri/build/golden`, only in a build with `build-test-routes` and
/// `KIRI_BUILD_PORTS_TEST=1`: delegates the golden build to `kiri-forge worker`'s
/// `"op": "golden_build"` over RPC and reads back any built layers & config.
#[cfg(feature = "build-test-routes")]
pub(super) fn golden_build(
    body: &[u8],
    engine: &Arc<Engine>,
    caller: Option<crate::forge_rpc::Caller>,
) -> Result<Value, super::engine::Error> {
    let bad = |m: String| super::engine::Error::BadRequest(m);
    if std::env::var("KIRI_BUILD_PORTS_TEST").as_deref() != Ok("1") {
        return Err(super::engine::Error::NotFound("page not found".into()));
    }
    let v: Value = serde_json::from_slice(body).map_err(|e| bad(e.to_string()))?;
    let state = super::state_dir()?;
    let sock = crate::forge_mgr::connect_worker(&state)
        .map_err(|e| super::engine::Error::Io(io::Error::other(e.to_string())))?;
    let mut ports = Ports::new(engine.clone());
    ports.state_dir = Some(state);
    let host = kiri_image::Platform::host_linux();
    let caller_json = match caller {
        Some(c) => json!({"uid": c.uid, "gid": c.gid, "groups": c.groups}),
        None => Value::Null,
    };
    let extra: Vec<Value> = extra_platforms()
        .into_iter()
        .map(|p| json!({"os": p.os, "architecture": p.architecture, "variant": p.variant}))
        .collect();
    let (cancel_r, _cancel_w) = UnixStream::pair()?;
    let op_req = json!({
        "op": "golden_build",
        "ask": v,
        "caller": caller_json,
        "host": {
            "os": host.os,
            "architecture": host.architecture,
            "variant": if host.architecture == "arm64" { "v8" } else { "" },
        },
        "extra_platforms": extra,
        "ephemeral_layer_files": true,
    });
    send_frame(&sock, &op_req, &[cancel_r.as_raw_fd()])?;
    drop(cancel_r);
    let done = ports
        .serve_stream(sock, &mut |_| {})
        .map_err(|m| super::engine::Error::Io(io::Error::other(m)))?;
    if done["done"].as_str() == Some("error") {
        return Err(super::engine::Error::Io(io::Error::other(
            done["message"]
                .as_str()
                .unwrap_or("golden_build failed")
                .to_owned(),
        )));
    }
    let result = &done["result"];
    let steps = result["steps"].as_array().cloned().unwrap_or_default();
    if let Some(err) = result["error"].as_str() {
        return Ok(json!({"steps": steps, "error": err}));
    }
    if let Some(why) = result["unsupported"].as_str() {
        return Ok(json!({"steps": steps, "unsupported": why}));
    }
    let id = result["image"].as_str().ok_or_else(|| {
        super::engine::Error::Io(io::Error::other("golden_build returned no image"))
    })?;
    let image = engine
        .store
        .images()?
        .into_iter()
        .find(|i| i.config_digest == id)
        .ok_or_else(|| super::engine::Error::NotFound(format!("image {id}")))?;
    let skip = v["skip"].as_u64().unwrap_or(0) as usize;
    let mut layers = Vec::new();
    for l in image.layers.iter().skip(skip) {
        let mut tar = Vec::new();
        ports
            .read_layer(&LayerId(l.digest.clone()), &mut tar)
            .map_err(|e| super::engine::Error::Io(io::Error::other(e.to_string())))?;
        layers.push(json!(kiri_image::b64::encode(&tar)));
    }
    let config: Value = serde_json::from_slice(&engine.store.read_config(&image.config_digest)?)
        .unwrap_or(Value::Null);
    let _ = engine.store.remove_image(&image.name);
    Ok(json!({"steps": steps, "image": id, "layers": layers, "config": config}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cancelled_step_stops_waiting_for_a_locked_cache() {
        let lock = Arc::new(Mutex::new(()));
        let held = lock.lock().unwrap();
        let cancel = Cancel::default();
        let t = std::time::Instant::now();
        std::thread::scope(|s| {
            let w = s.spawn(|| hold_locks(std::slice::from_ref(&lock), &cancel).is_none());
            std::thread::sleep(Duration::from_millis(200));
            cancel.cancel();
            assert!(w.join().unwrap(), "a cancelled waiter took the lock");
        });
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        let free = Cancel::default();
        std::thread::scope(|s| {
            let w = s.spawn(|| hold_locks(std::slice::from_ref(&lock), &free).map(|g| g.len()));
            std::thread::sleep(Duration::from_millis(100));
            drop(held);
            assert_eq!(w.join().unwrap(), Some(1));
        });
    }

    #[test]
    fn cache_sharing_holds_across_builds() {
        let root = std::env::temp_dir().join(format!(
            "kiri-cache-sharing-{}",
            super::super::engine::random_hex(8)
        ));
        let engine = super::super::engine::boot_without_vm(&root);
        let id = format!("//c-{}", super::super::engine::random_hex(8));
        let (a, b) = (Ports::new(engine.clone()), Ports::new(engine.clone()));
        let (mut la, mut lb) = (Vec::new(), Vec::new());
        let held = a.cache_folder(&id, Sharing::Shared, &mut la);
        let private = b.cache_folder(&id, Sharing::Private, &mut lb);
        assert_ne!(
            private.folder, held.folder,
            "a private step took the folder another build's step uses"
        );
        drop((held, private));
        let (mut la, mut lb) = (Vec::new(), Vec::new());
        let _ua = a.cache_folder(&id, Sharing::Locked, &mut la);
        let _ub = b.cache_folder(&id, Sharing::Locked, &mut lb);
        assert!(
            Arc::ptr_eq(&la[0], &lb[0]),
            "two builds' locked steps on one id have different locks"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_image_recorded_while_its_twin_is_removed_keeps_its_config() {
        let root = std::env::temp_dir().join(format!(
            "kiri-record-race-{}",
            super::super::engine::random_hex(8)
        ));
        let engine = super::super::engine::boot_without_vm(&root);
        let config = serde_json::to_vec(&json!({
            "os": "linux",
            "architecture": "amd64",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": []}
        }))
        .unwrap();
        std::thread::scope(|s| {
            for name in ["localhost:1/twin-a:1", "localhost:1/twin-b:1"] {
                let (engine, config) = (&engine, &config);
                s.spawn(move || {
                    for round in 0..100 {
                        let ports = Ports::new(engine.clone());
                        let id = ports
                            .record_image(ImageRecord {
                                config: config.clone(),
                                layers: Vec::new(),
                                names: vec![name.into()],
                            })
                            .unwrap();
                        drop(ports);
                        assert!(
                            engine.store.blob_path(id.as_str()).unwrap().exists(),
                            "{name} round {round}: its config is gone"
                        );
                        engine.store.remove_image(name).unwrap();
                    }
                });
            }
        });
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_resolved_local_image_stays_whole_while_its_name_is_removed() {
        let root = std::env::temp_dir().join(format!(
            "kiri-resolve-race-{}",
            super::super::engine::random_hex(8)
        ));
        let engine = super::super::engine::boot_without_vm(&root);
        let layer_tar = {
            let mut b = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_ustar();
            h.set_size(3);
            h.set_mode(0o644);
            b.append_data(&mut h, "f", &b"abc"[..]).unwrap();
            b.into_inner().unwrap()
        };
        let put = |bytes: &[u8]| {
            let mut w = engine.store.ingest().unwrap();
            w.write_all(bytes).unwrap();
            w.finish().unwrap()
        };
        let diff_id = kiri_image::store::sha256_digest(&layer_tar);
        let config = json!({
            "os": "linux",
            "architecture": kiri_image::Platform::host_linux().architecture,
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": [diff_id]}
        });
        let record = || {
            let (cfg, _) = put(&serde_json::to_vec(&config).unwrap());
            let (layer, size) = put(&layer_tar);
            let mut image = kiri_image::archive::from_config(
                "localhost:1/base:1".into(),
                &cfg,
                &config,
                vec![kiri_image::Layer {
                    digest: layer,
                    size,
                    media_type: TAR.into(),
                }],
            );
            image.digest = cfg.clone();
            engine.store.put_image(image).unwrap();
        };
        record();
        let platform = format!("linux/{}", kiri_image::Platform::host_linux().architecture);
        {
            let ports = Ports::new(engine.clone());
            let image = ports
                .resolve_local("localhost:1/base:1", "localhost:1/base:1", &[&platform])
                .unwrap()
                .unwrap();
            engine.store.remove_image("localhost:1/base:1").unwrap();
            ports.fetch_config(&image).unwrap();
            let l = ports
                .find_layer(&image.layers[0].diff_id)
                .unwrap()
                .expect("the layer is held");
            ports.read_layer(&l, &mut Vec::new()).unwrap();
        }
        record();
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    engine.store.remove_image("localhost:1/base:1").unwrap();
                    record();
                }
            });
            for round in 0..2000 {
                let ports = Ports::new(engine.clone());
                let image = match ports.resolve_local(
                    "localhost:1/base:1",
                    "localhost:1/base:1",
                    &[&platform],
                ) {
                    Ok(Some(i)) => i,
                    Ok(None) => continue,
                    Err(e) => panic!("round {round}: resolve: {e:?}"),
                };
                let config = ports
                    .fetch_config(&image)
                    .unwrap_or_else(|e| panic!("round {round}: config: {e}"));
                assert!(!config.is_empty());
                let l = ports
                    .find_layer(&image.layers[0].diff_id)
                    .unwrap()
                    .unwrap_or_else(|| panic!("round {round}: the layer is gone"));
                let mut out = Vec::new();
                ports
                    .read_layer(&l, &mut out)
                    .unwrap_or_else(|e| panic!("round {round}: layer: {e}"));
            }
            stop.store(true, Ordering::Relaxed);
        });
        let _ = std::fs::remove_dir_all(&root);
    }

    fn pulled(engine: &Engine, name: &str, body: &[u8]) -> Digest {
        let layer_tar = {
            let mut b = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_ustar();
            h.set_entry_type(tar::EntryType::Directory);
            h.set_mode(0o755);
            h.set_size(0);
            b.append_data(&mut h, "etc/", &[][..]).unwrap();
            let mut h = tar::Header::new_ustar();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            b.append_data(&mut h, "etc/f", body).unwrap();
            b.into_inner().unwrap()
        };
        let gz = {
            let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            z.write_all(&layer_tar).unwrap();
            z.finish().unwrap()
        };
        let put = |bytes: &[u8]| {
            let mut w = engine.store.ingest().unwrap();
            w.write_all(bytes).unwrap();
            w.finish().unwrap()
        };
        let diff_id = kiri_image::store::sha256_digest(&layer_tar);
        let config = json!({
            "os": "linux",
            "architecture": kiri_image::Platform::host_linux().architecture,
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": [diff_id]}
        });
        let (cfg, _) = put(&serde_json::to_vec(&config).unwrap());
        let (layer, size) = put(&gz);
        let mut image = kiri_image::archive::from_config(
            name.into(),
            &cfg,
            &config,
            vec![kiri_image::Layer {
                digest: layer,
                size,
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            }],
        );
        image.digest = cfg.clone();
        engine.store.put_image(image).unwrap();
        Digest::parse(&diff_id).unwrap()
    }

    fn read_f(ports: &Ports, layer: &LayerId) -> Vec<u8> {
        let path = ports
            .layer_file(layer)
            .expect("cached unpacked layer tar path");
        let mut a = tar::Archive::new(File::open(path).unwrap());
        for entry in a.entries().unwrap() {
            let mut entry = entry.unwrap();
            if entry.path_bytes().as_ref() == b"etc/f" {
                let mut out = Vec::new();
                entry.read_to_end(&mut out).unwrap();
                return out;
            }
        }
        panic!("no etc/f in layer tar");
    }

    #[test]
    fn a_pulled_layer_is_decompressed_once_whatever_reads_a_view_of_it() {
        let root = std::env::temp_dir().join(format!(
            "kiri-view-once-{}",
            super::super::engine::random_hex(8)
        ));
        let engine = super::super::engine::boot_without_vm(&root);
        let diff_id = pulled(&engine, "localhost:1/big:1", b"first");
        for build in 0..3 {
            let ports = Ports::new(engine.clone());
            let l = ports
                .find_layer(&diff_id)
                .unwrap()
                .expect("the layer is there");
            for _ in 0..3 {
                assert_eq!(read_f(&ports, &l), b"first");
            }
            let n = ports.unpacked.load(Ordering::Relaxed);
            assert_eq!(
                n,
                u64::from(build == 0),
                "build {build}: decompressed {n} times"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn what_a_view_keeps_of_a_pulled_layer_goes_with_it_and_is_checked() {
        let root = std::env::temp_dir().join(format!(
            "kiri-view-gone-{}",
            super::super::engine::random_hex(8)
        ));
        let engine = super::super::engine::boot_without_vm(&root);
        let first = pulled(&engine, "localhost:1/big:1", b"first");
        let kept = |d: &Digest| -> Vec<PathBuf> {
            let ports = Ports::new(engine.clone());
            let l = ports.find_layer(d).unwrap().unwrap();
            vec![engine.store.layer_tar_path(&l.0).unwrap()]
        };
        {
            let ports = Ports::new(engine.clone());
            let l = ports.find_layer(&first).unwrap().unwrap();
            assert_eq!(read_f(&ports, &l), b"first");
        }
        let paths = kept(&first);
        assert!(paths[0].exists(), "a view keeps the layer unpacked");
        engine.store.remove_image("localhost:1/big:1").unwrap();
        assert!(
            !paths[0].exists(),
            "removing the image removes what was kept of its layer"
        );
        let second = pulled(&engine, "localhost:1/big:1", b"second");
        assert_ne!(first, second);
        {
            let ports = Ports::new(engine.clone());
            assert!(ports.find_layer(&first).unwrap().is_none());
            let l = ports.find_layer(&second).unwrap().unwrap();
            assert_eq!(read_f(&ports, &l), b"second");
        }
        let path = kept(&second).remove(0);
        let mut bytes = std::fs::read(&path).unwrap();
        let at = bytes.windows(6).position(|w| w == b"second").unwrap();
        bytes[at..at + 6].copy_from_slice(b"SECOND");
        std::fs::write(&path, &bytes).unwrap();
        {
            let ports = Ports::new(engine.clone());
            let l = ports.find_layer(&second).unwrap().unwrap();
            assert_eq!(read_f(&ports, &l), b"second");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ephemeral_layers_materialize_on_demand_and_clean_up_on_drop() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!(
            "kiri-eph-lazy-{}",
            super::super::engine::random_hex(8)
        ));
        let state_dir = root.join("state");
        let engine_dir = root.join("engine");
        std::fs::create_dir_all(&state_dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&engine_dir);

        let tar_bytes = {
            let mut b = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_ustar();
            h.set_size(3);
            h.set_mode(0o644);
            b.append_data(&mut h, "a.txt", &b"hi\n"[..]).unwrap();
            b.into_inner().unwrap()
        };

        let eph_hex = "a1".repeat(32);
        let eph_digest = format!("sha256:{eph_hex}");
        let bad_hex = "b2".repeat(32);
        let bad_digest = format!("sha256:{bad_hex}");
        let lower_layer = format!("sha256:{}", "0c".repeat(32));

        let calls = Arc::new(AtomicU64::new(0));
        let calls_hook = Arc::clone(&calls);
        let tar_hook = tar_bytes.clone();
        let want_lower = lower_layer.clone();
        let want_good_id = format!("layer:{eph_hex}");
        let want_bad_id = format!("layer:{bad_hex}");

        let mut ports = Ports::new(engine);
        ports.state_dir = Some(state_dir.clone());
        *ports.test_step_layer.lock().unwrap() = Some(Arc::new(move |id, layers, targets| {
            assert_eq!(layers, std::slice::from_ref(&want_lower));
            assert_eq!(targets, "");
            calls_hook.fetch_add(1, Ordering::SeqCst);
            let (host_end, mut guest_end) = UnixStream::pair()?;
            if id == want_good_id {
                let payload = tar_hook.clone();
                std::thread::spawn(move || {
                    let mut frame = Vec::new();
                    kiri_proto::Msg::CopyDone.encode(&mut frame);
                    guest_end.write_all(&frame).unwrap();
                    super::super::api::send_chunks(&mut io::Cursor::new(&payload), &mut guest_end)
                        .unwrap();
                    guest_end.write_all(&0u32.to_le_bytes()).unwrap();
                    guest_end.write_all(&frame).unwrap();
                });
                Ok(OwnedFd::from(host_end))
            } else if id == want_bad_id {
                std::thread::spawn(move || {
                    let mut frame = Vec::new();
                    kiri_proto::Msg::CopyDone.encode(&mut frame);
                    guest_end.write_all(&frame).unwrap();
                    guest_end.write_all(&16u32.to_le_bytes()).unwrap();
                    guest_end.write_all(b"short").unwrap();
                });
                Ok(OwnedFd::from(host_end))
            } else {
                panic!("unexpected step_layer id {id}");
            }
        }));

        let register = |ports: &Ports, hex: &str, digest: &str| {
            let d = Digest::parse(digest).unwrap();
            ports.lock().insert(
                digest.to_owned(),
                Known {
                    diff_id: d,
                    media_type: TAR.into(),
                    size: 0,
                },
            );
            ports.ephemeral_tars.lock().unwrap().insert(
                digest.to_owned(),
                Arc::new(EphemeralTar {
                    hex: hex.to_owned(),
                    lower: vec![lower_layer.clone()],
                    materialized: Mutex::new(None),
                }),
            );
        };
        register(&ports, &eph_hex, &eph_digest);
        register(&ports, &bad_hex, &bad_digest);

        let eph_id = LayerId(eph_digest.clone());
        let expected_placeholder = Digest::parse(&eph_digest).unwrap();

        // Lazy: nothing is materialized or created on disk until a caller asks to read it.
        assert_eq!(ports.diff_id(&eph_id).unwrap(), expected_placeholder);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!state_dir.join("build/ephemeral").exists());

        // 1. `layer_file` materializes once into a 0700 build folder as a 0600 tar file.
        let path = ports
            .layer_file(&eph_id)
            .expect("materialized ephemeral tar path");
        assert!(path.is_file());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let eph_dir = path.parent().unwrap().to_path_buf();
        assert_eq!(
            std::fs::metadata(&eph_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(ports.layer_file(&eph_id).as_deref(), Some(path.as_path()));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "second layer_file call must reuse cached tar"
        );
        assert_eq!(ports.diff_id(&eph_id).unwrap(), expected_placeholder);

        // 2. `read_layer` streams the cached tar and checks its byte length.
        let mut out = Vec::new();
        let n = ports.read_layer(&eph_id, &mut out).unwrap();
        assert_eq!(n, tar_bytes.len() as u64);
        assert_eq!(out, tar_bytes);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 3. `open_layer` RPC returns `diff_id: null`, exact `size`, `stream_token: null`, and an fd.
        let (s1, _s2) = UnixStream::pair().unwrap();
        let writer = Arc::new(Mutex::new(s1));
        let (ok, mut fds) = ports
            .handle_rpc(
                7,
                "open_layer",
                &json!({"layer": eph_digest}),
                Vec::new(),
                &writer,
            )
            .unwrap();
        assert!(
            ok["diff_id"].is_null(),
            "ephemeral open_layer must omit diff_id: {ok}"
        );
        assert!(ok["stream_token"].is_null(), "{ok}");
        assert_eq!(ok["size"].as_u64(), Some(tar_bytes.len() as u64));
        assert_eq!(fds.len(), 1);
        let mut via_fd = Vec::new();
        File::from(fds.remove(0)).read_to_end(&mut via_fd).unwrap();
        assert_eq!(via_fd, tar_bytes);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 4. Truncated guest stream removes its `.tar.part-*` file cleanly.
        assert!(ports.ensure_ephemeral_tar(&bad_digest).is_err());
        let entries: Vec<_> = std::fs::read_dir(&eph_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec![format!("{eph_hex}.tar")]);

        // 5. Dropping `Ports` removes the entire build-scoped `eph_dir`.
        drop(ports);
        assert!(!eph_dir.exists(), "Ports::drop must delete ephemeral_dir");
        let remaining: Vec<_> = std::fs::read_dir(state_dir.join("build/ephemeral"))
            .unwrap()
            .collect();
        assert!(
            remaining.is_empty(),
            "build/ephemeral must be empty after drop: {remaining:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn step_hosts_and_proxy_env_preserve_explicit_overrides() {
        assert_eq!(
            step_extra_hosts(false),
            [
                "198.19.248.254\thost.docker.internal host.kiri.internal".to_owned(),
                "198.19.248.254\tgateway.docker.internal".to_owned(),
            ]
        );
        assert_eq!(
            step_extra_hosts(true),
            [
                "192.168.65.254\thost.docker.internal host.kiri.internal".to_owned(),
                "192.168.65.254\tgateway.docker.internal".to_owned(),
            ]
        );

        let proxy_env = super::super::proxy::container_env_for(&super::super::proxy::Effective {
            http: Some("http://127.0.0.1:8888".into()),
            https: Some("http://localhost:8889".into()),
            no_proxy: vec!["corp.internal".into()],
            pac: false,
        });
        assert_eq!(proxy_env.len(), 6);
        assert!(proxy_env.contains(&"HTTP_PROXY=http://host.docker.internal:8888".to_owned()));
        assert!(proxy_env.contains(&"HTTPS_PROXY=http://host.docker.internal:8889".to_owned()));

        // Empty proxy env ("Pass to containers" disabled) leaves step env untouched.
        let base = vec!["PATH=/usr/bin:/bin".to_owned()];
        assert_eq!(step_env_with_proxy(&base, Vec::new()), base);

        // No proxy vars in step env: all 6 container proxy vars are injected.
        let merged = step_env_with_proxy(&base, proxy_env.clone());
        assert_eq!(merged.len(), 7);
        assert!(merged.contains(&"http_proxy=http://host.docker.internal:8888".to_owned()));
        assert!(merged.contains(&"https_proxy=http://host.docker.internal:8889".to_owned()));

        // Explicit uppercase HTTP_PROXY (Dockerfile ENV or --build-arg) blocks both
        // HTTP_PROXY and lowercase http_proxy so curl/wget/Go do not prefer http_proxy.
        let with_upper_http = vec![
            "PATH=/usr/bin:/bin".to_owned(),
            "HTTP_PROXY=http://dockerfile:3128".to_owned(),
        ];
        let merged_http = step_env_with_proxy(&with_upper_http, proxy_env.clone());
        assert!(merged_http.contains(&"HTTP_PROXY=http://dockerfile:3128".to_owned()));
        assert!(
            !merged_http.iter().any(|e| e.starts_with("http_proxy=")),
            "{merged_http:?}"
        );
        assert!(merged_http.contains(&"HTTPS_PROXY=http://host.docker.internal:8889".to_owned()));
        assert!(merged_http.contains(&"NO_PROXY=corp.internal,localhost,127.0.0.1,.kiri.local,.kiri.localhost,host.docker.internal".to_owned()));

        // Explicit lowercase https_proxy and no_proxy block their uppercase counterparts too.
        let with_lower = vec![
            "https_proxy=http://arg:8443".to_owned(),
            "no_proxy=.internal".to_owned(),
        ];
        let merged_lower = step_env_with_proxy(&with_lower, proxy_env);
        assert!(merged_lower.contains(&"https_proxy=http://arg:8443".to_owned()));
        assert!(
            !merged_lower.iter().any(|e| e.starts_with("HTTPS_PROXY=")),
            "{merged_lower:?}"
        );
        assert!(
            !merged_lower.iter().any(|e| e.starts_with("NO_PROXY=")),
            "{merged_lower:?}"
        );
        assert!(merged_lower.contains(&"HTTP_PROXY=http://host.docker.internal:8888".to_owned()));
    }
}
