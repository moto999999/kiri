//! `ImageService` handlers (M2.5a + M2.5b).
//!
//! Implemented: `ListImages`, `StreamImages`, `ImageStatus`,
//! `ImageFsInfo`, `PullImage` and `RemoveImage`, all through the
//! existing Engine Store and registry client — no second image
//! database, no external runtime.
//!
//! Image identity (the v1.36 CRI contract): `Image.id`,
//! `Container.image_id`/`ContainerStatus.image_id` (containers.rs) and —
//! from M2.5b — `PullImageResponse.image_ref` are one value for one image.
//! Kiri already records that value at container creation as the image's
//! config digest (`ImageRecord.image_id = image.config_digest`, the same
//! value Docker inspect reports as `Id`), so the CRI `Image.id` here is
//! the config digest too. Store entries are grouped by config digest:
//! every tag of the same image becomes one CRI `Image` whose `repo_tags`
//! are the entry names and whose `repo_digests` are the entries'
//! registry digests (`Image::repo_digest`). An entry kept under its ID
//! (`name` is a bare `sha256:…`, Docker's untagged form) contributes no
//! tag and no repo digest.
//!
//! Filters: `ImageFilter`/`ImageStatus` carry only an `ImageSpec` (the
//! CRI proto has no label selector for images). The reference needle is
//! `image`, falling back to `user_specified_image`, falling back to
//! `image_ref`, and it matches a group by tag name (normalized through
//! `Reference::parse`, so `alpine` means `alpine:latest`), by
//! `repo@digest` (platform-manifest or index digest), by bare
//! manifest/index digest, or by exact config digest (the CRI id). A
//! non-empty `runtime_handler` (only the default, empty, handler is
//! advertised) is rejected `Unimplemented` rather than silently
//! ignored. Spec `annotations` are accepted and ignored for lookup
//! (M2.6c): kubelet attaches config-tracking metadata
//! (`kubernetes.io/config.seen/source`, …) to every image spec it
//! sends — verified in-VM — and Kiri's Store is single-platform
//! (host-platform pulls, conditions in `PullImage`), so annotations
//! carry no selection semantics here yet. Image config labels are not filterable through
//! CRI; they are surfaced in verbose `ImageStatus` info.
//!
//! Sizes are the Store's own accounting (`Image.size`, the compressed
//! layers), never guest unpacked sizes. `ImageFsInfo.used_bytes` is
//! measured by walking the host blob store (`blobs/` plus the kept
//! layer tars under the Store root); it deliberately excludes the
//! guest's unpacked rootfs copies, and `inodes_used` is omitted rather
//! than fabricated. All Store/filesystem work runs in `spawn_blocking`.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::{Arc, Mutex};

use tonic::{Request, Response, Status};

use crate::daemon::cri::config::CriConfig;
use crate::daemon::cri::generated::runtime_v1::image_service_server;
use crate::daemon::cri::generated::runtime_v1::{
    AuthConfig, FilesystemIdentifier, FilesystemUsage, Image as CriImage, ImageFilter,
    ImageFsInfoResponse, ImageSpec, ImageStatusRequest, ImageStatusResponse, Int64Value,
    ListImagesRequest, ListImagesResponse, PullImageRequest, PullImageResponse, RemoveImageRequest,
    RemoveImageResponse, StreamImagesRequest, StreamImagesResponse, UInt64Value,
};
use crate::daemon::cri::pod::PodSandboxStore;
use crate::daemon::engine::Engine;
use kiri_image::registry::Error as RegistryError;
use kiri_image::{Cancel, Credentials, Image as StoreImage, Platform, Reference};

pub(crate) struct ImageServiceImpl {
    engine: Arc<Engine>,
    // Captured once at server start (pause image), read-only. Used only to
    // mark the configured sandbox image `pinned` in image listings.
    config: CriConfig,
    // The durable CRI sandbox records, shared with RuntimeService. Read
    // (briefly, under its lock) by RemoveImage so an image a workload
    // record still names — including one in its Creating window, before
    // its Engine container exists — is not removed under it.
    pod_store: Arc<Mutex<PodSandboxStore>>,
    // Per-reference pull coordination: concurrent PullImage calls for the
    // same normalized reference + platform + credentials fingerprint
    // serialize here, so they cannot race the Store index or duplicate
    // registry work; unrelated pulls stay independent.
    pull_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl std::fmt::Debug for ImageServiceImpl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageServiceImpl")
            .field("engine", &self.engine)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl ImageServiceImpl {
    pub(crate) fn new(
        engine: Arc<Engine>,
        config: CriConfig,
        pod_store: Arc<Mutex<PodSandboxStore>>,
    ) -> Self {
        Self {
            engine,
            config,
            pod_store,
            pull_locks: Mutex::new(HashMap::new()),
        }
    }

    fn pull_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.pull_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }
}

/// One CRI image: every Store entry sharing a config digest, plus the
/// labels the Engine caches for that config (aligned by the whole list).
struct ImageGroup {
    id: String,
    entries: Vec<StoreImage>,
    labels: serde_json::Value,
}

fn is_untagged_name(name: &str) -> bool {
    name.starts_with("sha256:")
}

/// A digest-form entry name (`repo@sha256:…`, as recorded when an
/// image is pulled by digest): a repository digest reference, never
/// a tag (M2.23 critest G7: digest-pulled images report empty
/// `repo_tags` and the ref under `repo_digests`).
fn is_digest_ref_name(name: &str) -> bool {
    name.contains('@')
}

/// Whether an entry name is a real tag (`repo:tag`).
fn is_tag_name(name: &str) -> bool {
    !is_untagged_name(name) && !is_digest_ref_name(name)
}

impl ImageGroup {
    /// The entry that speaks for the group: the first tagged one if any,
    /// else the first (untagged/digest entries carry the same
    /// config/layers).
    fn primary(&self) -> &StoreImage {
        self.entries
            .iter()
            .find(|e| is_tag_name(&e.name))
            .or_else(|| self.entries.iter().find(|e| !is_untagged_name(&e.name)))
            .unwrap_or(&self.entries[0])
    }

    fn untagged_only(&self) -> bool {
        self.entries.iter().all(|e| is_untagged_name(&e.name))
    }

    fn repo_tags(&self) -> Vec<String> {
        let mut tags = Vec::new();
        for e in &self.entries {
            if is_tag_name(&e.name) && !tags.contains(&e.name) {
                tags.push(e.name.clone());
            }
        }
        tags
    }

    fn repo_digests(&self) -> Vec<String> {
        if self.untagged_only() {
            return Vec::new();
        }
        let mut digests = Vec::new();
        for e in &self.entries {
            if let Some(d) = e.repo_digest()
                && !digests.contains(&d)
            {
                digests.push(d);
            }
        }
        digests
    }
}

fn group_images(images: Vec<StoreImage>, labels: Vec<serde_json::Value>) -> Vec<ImageGroup> {
    let mut groups: Vec<ImageGroup> = Vec::new();
    for (entry, labels) in images.into_iter().zip(labels) {
        match groups.iter_mut().find(|g| g.id == entry.config_digest) {
            Some(g) => g.entries.push(entry),
            None => groups.push(ImageGroup {
                id: entry.config_digest.clone(),
                entries: vec![entry],
                labels,
            }),
        }
    }
    groups
}

/// The CRI `uid`/`username` pair from an image config's `User`
/// (`user`, `uid`, `user:group`, `uid:gid`): a numeric user part is the
/// uid, a named one the username, empty is neither. Never both.
fn user_of(user: &str) -> (Option<Int64Value>, String) {
    let part = user.split(':').next().unwrap_or_default().trim();
    if part.is_empty() {
        return (None, String::new());
    }
    match part.parse::<i64>() {
        Ok(uid) if part.bytes().all(|b| b.is_ascii_digit()) => {
            (Some(Int64Value { value: uid }), String::new())
        }
        _ => (None, part.to_string()),
    }
}

fn to_cri_image(group: &ImageGroup, pinned_id: Option<&str>) -> CriImage {
    let primary = group.primary();
    let repo_tags = group.repo_tags();
    let (uid, username) = user_of(&primary.config.user);
    // The Store's size is the compressed layers; `size` is already that
    // sum when recorded, so this only repairs a stale lower record.
    let layer_sum: u64 = primary.layers.iter().map(|l| l.size).sum();
    CriImage {
        id: group.id.clone(),
        repo_tags: repo_tags.clone(),
        repo_digests: group.repo_digests(),
        size: primary.size.max(layer_sum),
        uid,
        username,
        spec: Some(ImageSpec {
            image: group.id.clone(),
            annotations: HashMap::new(),
            user_specified_image: repo_tags.first().cloned().unwrap_or_default(),
            runtime_handler: String::new(),
            image_ref: String::new(),
        }),
        pinned: pinned_id == Some(group.id.as_str()),
    }
}

/// Whether `needle` could name an image at all: a parseable reference, an
/// exact Store name/digest/id, or an id-shaped digest. A needle that is
/// none of those is malformed input, not merely a miss.
fn is_id_shaped(needle: &str) -> bool {
    let hex = needle.strip_prefix("sha256:").unwrap_or(needle);
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn entry_matches(entry: &StoreImage, needle: &str, parsed: Option<&Reference>) -> bool {
    if entry.name == needle
        || entry.config_digest == needle
        || entry.digest == needle
        || entry.index_digest.as_deref() == Some(needle)
        || entry.repo_digest().as_deref() == Some(needle)
    {
        return true;
    }
    let bare = needle.strip_prefix("sha256:").unwrap_or(needle);
    if bare.len() == 64
        && entry
            .config_digest
            .strip_prefix("sha256:")
            .is_some_and(|h| h == bare)
    {
        return true;
    }
    parsed.is_some_and(|r| entry.name == r.short() || entry.matches(r))
}

fn group_matches(group: &ImageGroup, needle: &str, parsed: Option<&Reference>) -> bool {
    group
        .entries
        .iter()
        .any(|e| entry_matches(e, needle, parsed))
}

/// The malformed-needle error, when `needle` matched nothing and could
/// not name an image in the first place.
fn malformed_needle(needle: &str) -> Option<Status> {
    if Reference::parse(needle).is_err() && !is_id_shaped(needle) {
        Some(Status::invalid_argument(format!(
            "invalid image reference {needle:?}"
        )))
    } else {
        None
    }
}

/// Spec fields Kiri cannot honor yet, rejected honestly instead of being
/// silently dropped: a non-default runtime handler has no
/// implementation. Spec `annotations` are accepted (M2.6c): kubelet
/// attaches config-tracking metadata to every spec it sends, and the
/// single-platform Store has no platform-selection semantics for them
/// to disagree with (documented at the module level).
fn validate_image_spec(spec: &ImageSpec) -> Result<(), Status> {
    if !spec.runtime_handler.trim().is_empty() {
        return Err(Status::unimplemented(format!(
            "runtime handler {:?} is not supported; only the default handler (empty runtime_handler) is implemented",
            spec.runtime_handler
        )));
    }
    Ok(())
}

/// The reference a spec asks about: `image`, else the user-specified
/// form, else the image-volume digest reference. Empty when the spec
/// names nothing.
fn spec_reference(spec: &ImageSpec) -> String {
    for candidate in [
        spec.image.as_str(),
        spec.user_specified_image.as_str(),
        spec.image_ref.as_str(),
    ] {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    String::new()
}

/// The filter needle of a list request: `None` lists everything.
fn filter_needle(filter: Option<&ImageFilter>) -> Result<Option<String>, Status> {
    let Some(spec) = filter.and_then(|f| f.image.as_ref()) else {
        return Ok(None);
    };
    validate_image_spec(spec)?;
    let needle = spec_reference(spec);
    Ok((!needle.is_empty()).then_some(needle))
}

/// Snapshot + grouping, on a blocking thread. Also resolves the pinned
/// sandbox image's config digest, when that image is present locally.
fn snapshot(
    engine: &Engine,
    config: &CriConfig,
) -> Result<(Vec<ImageGroup>, Option<String>), Status> {
    let images = engine
        .store
        .images()
        .map_err(|e| Status::internal(format!("could not read the local image store: {e}")))?;
    let labels = engine.image_labels(&images);
    let groups = group_images(images, labels);
    let pinned_id = config
        .resolve_sandbox_image(engine)
        .ok()
        .map(|s| s.image().config_digest.clone());
    Ok((groups, pinned_id))
}

/// `ListImages`/`StreamImages` core: every group, or the groups the
/// needle matches. A malformed needle is `InvalidArgument` only when it
/// matched nothing (an exact Store name that no longer parses as a
/// reference still matches what it names).
fn list_groups<'a>(
    groups: &'a [ImageGroup],
    needle: Option<&str>,
) -> Result<Vec<&'a ImageGroup>, Status> {
    let Some(needle) = needle else {
        return Ok(groups.iter().collect());
    };
    let parsed = Reference::parse(needle).ok();
    let matched: Vec<&ImageGroup> = groups
        .iter()
        .filter(|g| group_matches(g, needle, parsed.as_ref()))
        .collect();
    if matched.is_empty()
        && let Some(err) = malformed_needle(needle)
    {
        return Err(err);
    }
    Ok(matched)
}

fn unix_ns_now() -> i64 {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_nanos()).unwrap_or(i64::MAX)
}

/// Bytes under `dir`, recursively (regular files only). A missing
/// directory is 0 — an empty store — and unreadable entries are skipped:
/// this is a measurement of what is there, on a best-effort walk.
fn dir_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                total = total.saturating_add(entry.metadata().map_or(0, |m| m.len()));
            }
        }
    }
    total
}

/// The mountpoint of the filesystem holding `path`: the highest ancestor
/// on the same device (the classic walk-up). Off Unix there is no
/// device walk, so the path itself identifies the filesystem we measured.
#[cfg(unix)]
fn mountpoint_for(path: &Path) -> String {
    use std::os::unix::fs::MetadataExt;
    let mut cur = path.to_path_buf();
    loop {
        let Ok(md) = std::fs::metadata(&cur) else {
            match cur.parent() {
                Some(parent) => {
                    cur = parent.to_path_buf();
                    continue;
                }
                None => return "/".to_string(),
            }
        };
        let dev = md.dev();
        match cur.parent() {
            Some(parent) if parent != cur => match std::fs::metadata(parent) {
                Ok(pmd) if pmd.dev() == dev => cur = parent.to_path_buf(),
                _ => return cur.display().to_string(),
            },
            _ => return cur.display().to_string(),
        }
    }
}

#[cfg(not(unix))]
fn mountpoint_for(path: &Path) -> String {
    path.display().to_string()
}

/// Bytes the image store occupies on this host: every blob
/// (`blobs/sha256/<hex>`, not the `blobs/stamps` bookkeeping beside it)
/// plus the kept uncompressed layer tars (`layer-tars/<hex>`, likewise
/// beside their stamps file). The guest's unpacked rootfs copies are not
/// in the host store and are not counted here.
fn image_store_bytes(engine: &Engine) -> u64 {
    let root = engine.store.root();
    let blobs = dir_bytes(&root.join("blobs").join("sha256"));
    let mut tars = 0u64;
    if let Ok(entries) = std::fs::read_dir(root.join("layer-tars")) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                tars = tars.saturating_add(entry.metadata().map_or(0, |m| m.len()));
            }
        }
    }
    blobs.saturating_add(tars)
}

/// Cancels a pull when dropped: the async handler held across the
/// `spawn_blocking` await owns one, so a dropped handler future (client
/// gone, gRPC deadline enforced by the server dropping the call) stops
/// the registry download instead of letting it run unattended. Dropped
/// after a finished pull it cancels an already-discarded token.
struct CancelOnDrop(Cancel);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// A registry host as the pull paths compare it: scheme, userinfo and
/// path stripped, lowercased, Docker Hub's spellings unified.
fn normalize_registry_host(server: &str) -> String {
    let s = server.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.split('/').next().unwrap_or_default();
    let s = s.rsplit('@').next().unwrap_or_default();
    let s = s.trim().to_ascii_lowercase();
    match s.as_str() {
        "docker.io" | "index.docker.io" | "registry-1.docker.io" => "docker.io".to_string(),
        _ => s,
    }
}

/// The CRI `AuthConfig` as registry credentials, validated against the
/// image's registry before anything is sent: credentials addressed to a
/// different registry are refused, never forwarded there. `auth`
/// (base64 `user:password`) is expanded the way `Credentials::
/// from_header` expands it for the Docker API; credential material
/// without a usable identity (a password with no user or token) is
/// refused rather than silently dropped to an anonymous pull. An empty
/// auth config is an anonymous pull.
fn cri_credentials(
    auth: Option<&AuthConfig>,
    reference: &Reference,
) -> Result<Option<Credentials>, Status> {
    let Some(auth) = auth else {
        return Ok(None);
    };
    if !auth.server_address.trim().is_empty()
        && normalize_registry_host(&auth.server_address)
            != normalize_registry_host(&reference.registry)
    {
        return Err(Status::invalid_argument(format!(
            "auth server_address {:?} does not match the image registry {:?}",
            auth.server_address, reference.registry
        )));
    }
    normalize_credentials(auth)
}

/// Credential material without the server check (a pull by already-present
/// image id contacts no registry, so there is no server to match — the
/// material is still validated, never silently ignored).
fn normalize_credentials(auth: &AuthConfig) -> Result<Option<Credentials>, Status> {
    let mut creds = Credentials {
        username: auth.username.clone(),
        password: auth.password.clone(),
        auth: auth.auth.clone(),
        server_address: auth.server_address.clone(),
        identity_token: auth.identity_token.clone(),
        registry_token: auth.registry_token.clone(),
    };
    if creds.username.is_empty() && !creds.auth.is_empty() {
        let decoded = kiri_image::b64::decode(creds.auth.trim())
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| {
                s.split_once(':')
                    .map(|(u, p)| (u.to_string(), p.to_string()))
            });
        match decoded {
            Some((user, pass)) => {
                creds.username = user;
                creds.password = pass;
            }
            None => {
                return Err(Status::invalid_argument(
                    "auth.auth is not base64-encoded user:password".to_string(),
                ));
            }
        }
    }
    let usable = !creds.username.is_empty()
        || !creds.identity_token.is_empty()
        || !creds.registry_token.is_empty();
    if !usable {
        let has_material = !creds.password.is_empty() || !creds.auth.is_empty();
        if has_material {
            return Err(Status::invalid_argument(
                "auth carries a password without a username or token".to_string(),
            ));
        }
        return Ok(None);
    }
    Ok(Some(creds))
}

/// A fingerprint of the credentials for pull-lock keying: same sign-in,
/// same lock; different sign-ins never share or block on each other's
/// pull. The fingerprint itself is never logged or sent anywhere.
fn credentials_fingerprint(creds: &Option<Credentials>) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    match creds {
        None => 0u64.hash(&mut hasher),
        Some(c) => {
            c.username.hash(&mut hasher);
            c.password.hash(&mut hasher);
            c.auth.hash(&mut hasher);
            c.identity_token.hash(&mut hasher);
            c.registry_token.hash(&mut hasher);
        }
    }
    hasher.finish()
}

/// Registry failures as gRPC statuses, by kind — never a blanket
/// Internal for a registry that said no, asked for a login, or is down.
fn registry_status(e: &RegistryError) -> Status {
    match e {
        RegistryError::Cancelled => Status::cancelled("image pull cancelled"),
        RegistryError::NotFound(m) => Status::not_found(m.clone()),
        RegistryError::NoPlatform { wanted, available } => Status::failed_precondition(format!(
            "no {wanted} image; available: {}",
            available.join(", ")
        )),
        RegistryError::Status { status, .. } => match status {
            401 | 403 => Status::unauthenticated(format!("{e}")),
            404 => Status::not_found(format!("{e}")),
            408 | 504 => Status::deadline_exceeded(format!("{e}")),
            429 => Status::resource_exhausted(format!("{e}")),
            // Other 4xx are the registry refusing this request as sent;
            // 5xx is the registry (or a mirror in front of it) down.
            // Both are worth a retry by the kubelet, unlike the above.
            _ => Status::unavailable(format!("{e}")),
        },
        RegistryError::Http(m) => Status::unavailable(format!("network error: {m}")),
        RegistryError::Manifest(m) => Status::internal(format!("unexpected manifest: {m}")),
        RegistryError::Io(e) => Status::internal(format!("{e}")),
    }
}

/// The blocking pull itself, on a `spawn_blocking` thread: resolve the
/// target, pull through the existing registry client into the existing
/// Store, then verify the image is actually there under the returned
/// identity before claiming success. Returns the CRI image id (the
/// config digest — the same value ListImages/ImageStatus and container
/// creation report).
fn pull_blocking(
    engine: &Engine,
    needle: &str,
    creds: Option<Credentials>,
    cancel: &Cancel,
) -> Result<String, Status> {
    // By bare/full config digest: content already addressed, so a local
    // hit needs no registry at all — and a miss cannot be pulled, as a
    // bare digest names no repository.
    if is_id_shaped(needle) {
        let bare = needle.strip_prefix("sha256:").unwrap_or(needle);
        let images = engine
            .store
            .images()
            .map_err(|e| Status::internal(format!("could not read the local image store: {e}")))?;
        if let Some(found) = images.iter().find(|i| {
            i.config_digest == needle
                || i.config_digest
                    .strip_prefix("sha256:")
                    .is_some_and(|h| h == bare)
        }) {
            return Ok(found.config_digest.clone());
        }
        return Err(Status::invalid_argument(format!(
            "image {needle:?} is a bare digest; pull by repository@digest instead"
        )));
    }
    let reference = Reference::parse(needle).map_err(|e| {
        Status::invalid_argument(format!("invalid image reference {needle:?}: {e}"))
    })?;
    // By digest, the exact content is content-addressed: already holding
    // that manifest is a completed pull, no registry round trip needed.
    if reference.is_digest() {
        let images = engine
            .store
            .images()
            .map_err(|e| Status::internal(format!("could not read the local image store: {e}")))?;
        if let Some(found) = images.iter().find(|i| i.matches(&reference)) {
            return Ok(found.config_digest.clone());
        }
    }
    let platform = Platform::host_linux();
    let client = kiri_image::Client::new().with_credentials(creds);
    // The guest-unpack tee when the VM is already awake (as in the
    // Docker pull path); asleep, layers unpack at container create.
    let tee = engine.layer_tee();
    let tee_ref = tee
        .as_ref()
        .map(|t| t as &dyn kiri_image::registry::LayerTee);
    let image = client
        .pull_tee(
            &engine.store,
            &reference,
            &platform,
            &|_progress: kiri_image::Progress| {},
            cancel,
            tee_ref,
        )
        .map_err(|e| registry_status(&e))?;
    engine.prune_layers();
    engine.emit_image("pull", &image.config_digest, &image.name);
    // Do not claim a pull whose image is not verifiably in the Store.
    let verified = engine
        .store
        .images()
        .map_err(|e| Status::internal(format!("could not read the local image store: {e}")))?
        .iter()
        .any(|i| i.name == image.name && i.config_digest == image.config_digest);
    if !verified {
        return Err(Status::internal(format!(
            "pull of {} reported success but the image is not in the local store",
            image.name
        )));
    }
    Ok(image.config_digest)
}

/// The blocking removal itself. Group semantics per the CRI proto:
/// removing by one tag removes every tag of the same image (same config
/// digest group). Any Engine container — and any non-removed CRI
/// workload record — still naming the image blocks removal with
/// `FailedPrecondition`, as does a possibly-incomplete container list
/// (the Engine refusal Docker removal routes through). A well-formed
/// but absent image is an idempotent success.
fn remove_blocking(
    engine: &Engine,
    pod_store: &Mutex<PodSandboxStore>,
    needle: &str,
) -> Result<(), Status> {
    let images = engine
        .store
        .images()
        .map_err(|e| Status::internal(format!("could not read the local image store: {e}")))?;
    let count = images.len();
    let groups = group_images(images, vec![serde_json::Value::Null; count]);
    let parsed = Reference::parse(needle).ok();
    let Some(group) = groups
        .iter()
        .find(|g| group_matches(g, needle, parsed.as_ref()))
    else {
        if let Some(err) = malformed_needle(needle) {
            return Err(err);
        }
        return Ok(());
    };
    let primary = group.primary().clone();
    let id = group.id.clone();
    // Engine containers in use (any status — Docker blocks removal while
    // a stopped container still uses the image, and so does this).
    if let Some(user) = engine
        .each(|c| {
            (c.spec.image_id == id
                && (c.layers.is_empty()
                    || c.layers
                        .iter()
                        .eq(primary.layers.iter().rev().map(|l| &l.digest))))
            .then(|| c.short_id().to_owned())
        })
        .into_iter()
        .next()
    {
        return Err(Status::failed_precondition(format!(
            "image {needle:?} is in use by container {user}; remove the container first"
        )));
    }
    // CRI workload records in use — including Creating ones whose Engine
    // container does not exist yet. Snapshot under the lock, then let go.
    let workload_user = {
        let store = pod_store
            .lock()
            .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
        store.list().iter().find_map(|sandbox| {
            sandbox
                .workload_containers
                .iter()
                .filter(|w| !w.state.is_terminal())
                .find(|w| w.image.image_id == id)
                .map(|w| w.container_id.clone())
        })
    };
    if let Some(user) = workload_user {
        return Err(Status::failed_precondition(format!(
            "image {needle:?} is in use by container {user}; remove the container first"
        )));
    }
    // The container list may be missing a container: only a removal
    // known safe goes ahead (Docker's forced-removal refusal, mapped to
    // the CRI precondition the kubelet retries under).
    if let Some(why) = engine.refusal(&format!(
        "Image {needle} was not removed, because the container list may be missing a container that uses it"
    )) {
        return Err(Status::failed_precondition(why));
    }
    let names: Vec<String> = group.entries.iter().map(|e| e.name.clone()).collect();
    for name in &names {
        engine
            .store
            .remove_image(name)
            .map_err(|e| Status::internal(format!("removing image {name} failed: {e}")))?;
        engine.emit_image("untag", &id, name);
    }
    engine.prune_layers();
    engine.emit_image("delete", &id, &primary.name);
    Ok(())
}

#[tonic::async_trait]
impl image_service_server::ImageService for ImageServiceImpl {
    async fn list_images(
        &self,
        request: Request<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        let needle = filter_needle(request.get_ref().filter.as_ref())?;
        let engine = self.engine.clone();
        let config = self.config.clone();
        let images = tokio::task::spawn_blocking(move || -> Result<Vec<CriImage>, Status> {
            let (groups, pinned_id) = snapshot(&engine, &config)?;
            Ok(list_groups(&groups, needle.as_deref())?
                .iter()
                .map(|g| to_cri_image(g, pinned_id.as_deref()))
                .collect())
        })
        .await
        .map_err(|e| Status::internal(format!("image listing failed: {e}")))??;
        Ok(Response::new(ListImagesResponse { images }))
    }

    async fn stream_images(
        &self,
        request: Request<StreamImagesRequest>,
    ) -> Result<Response<tonic::codegen::BoxStream<StreamImagesResponse>>, Status> {
        // The pinned API's streaming semantics are exactly ListImages
        // delivered in chunks: each image in exactly one response, then
        // EOF when the iterator ends. Chunking keeps any single gRPC
        // message bounded on a very large store.
        let needle = filter_needle(request.into_inner().filter.as_ref())?;
        let engine = self.engine.clone();
        let config = self.config.clone();
        let images = tokio::task::spawn_blocking(move || -> Result<Vec<CriImage>, Status> {
            let (groups, pinned_id) = snapshot(&engine, &config)?;
            Ok(list_groups(&groups, needle.as_deref())?
                .iter()
                .map(|g| to_cri_image(g, pinned_id.as_deref()))
                .collect())
        })
        .await
        .map_err(|e| Status::internal(format!("image listing failed: {e}")))??;
        let chunks: Vec<StreamImagesResponse> = images
            .chunks(64)
            .map(|c| StreamImagesResponse { images: c.to_vec() })
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(
            chunks.into_iter().map(Ok),
        ))))
    }

    async fn image_status(
        &self,
        request: Request<ImageStatusRequest>,
    ) -> Result<Response<ImageStatusResponse>, Status> {
        let req = request.into_inner();
        let spec = req
            .image
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("image is required"))?;
        validate_image_spec(spec)?;
        let needle = spec_reference(spec);
        if needle.is_empty() {
            return Err(Status::invalid_argument("image.image is required"));
        }
        let verbose = req.verbose;
        let engine = self.engine.clone();
        let config = self.config.clone();
        let found = tokio::task::spawn_blocking(
            move || -> Result<Option<(CriImage, HashMap<String, String>)>, Status> {
                let (groups, pinned_id) = snapshot(&engine, &config)?;
                let parsed = Reference::parse(&needle).ok();
                let Some(group) = groups
                    .iter()
                    .find(|g| group_matches(g, &needle, parsed.as_ref()))
                else {
                    if let Some(err) = malformed_needle(&needle) {
                        return Err(err);
                    }
                    return Ok(None);
                };
                let image = to_cri_image(group, pinned_id.as_deref());
                let info = if verbose {
                    let mut info = HashMap::new();
                    info.insert("labels".to_string(), group.labels.to_string());
                    info.insert("platform".to_string(), group.primary().platform.clone());
                    if !group.primary().created.is_empty() {
                        info.insert("created".to_string(), group.primary().created.clone());
                    }
                    info.insert("digest".to_string(), group.primary().digest.clone());
                    if let Some(index) = &group.primary().index_digest {
                        info.insert("index_digest".to_string(), index.clone());
                    }
                    // The raw config, when it can be read: debug material
                    // of the kind the proto's `info` exists for. A damaged
                    // or missing config blob omits it, never fails status.
                    if let Ok(bytes) = engine.store.read_config(&group.id) {
                        info.insert(
                            "config".to_string(),
                            String::from_utf8_lossy(&bytes).into_owned(),
                        );
                    }
                    info
                } else {
                    HashMap::new()
                };
                Ok(Some((image, info)))
            },
        )
        .await
        .map_err(|e| Status::internal(format!("image status failed: {e}")))??;
        let (image, info) = match found {
            Some((image, info)) => (Some(image), info),
            // CRI semantics: a missing image is a nil Image, not an error.
            None => (None, HashMap::new()),
        };
        Ok(Response::new(ImageStatusResponse { image, info }))
    }

    async fn image_fs_info(
        &self,
        _request: Request<crate::daemon::cri::generated::runtime_v1::ImageFsInfoRequest>,
    ) -> Result<Response<ImageFsInfoResponse>, Status> {
        let engine = self.engine.clone();
        let (mountpoint, used) = tokio::task::spawn_blocking(move || {
            (
                mountpoint_for(engine.store.root()),
                image_store_bytes(&engine),
            )
        })
        .await
        .map_err(|e| Status::internal(format!("image filesystem info failed: {e}")))?;
        Ok(Response::new(ImageFsInfoResponse {
            image_filesystems: vec![FilesystemUsage {
                timestamp: unix_ns_now(),
                fs_id: Some(FilesystemIdentifier { mountpoint }),
                used_bytes: Some(UInt64Value { value: used }),
                // Not measured: the image store's inode accounting is
                // not derived from the host filesystem walk above.
                inodes_used: None,
            }],
            // Container (writable-layer) storage lives in the guest and
            // is not measured here; the proto's default is empty.
            container_filesystems: Vec::new(),
        }))
    }

    async fn pull_image(
        &self,
        request: Request<PullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status> {
        let req = request.into_inner();
        let spec = req
            .image
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("image is required"))?;
        validate_image_spec(spec)?;
        // Pulling by the image-volume digest alone (no repository) cannot
        // be served: image volumes are out of scope.
        if spec.image.trim().is_empty()
            && spec.user_specified_image.trim().is_empty()
            && !spec.image_ref.trim().is_empty()
        {
            return Err(Status::unimplemented(
                "pulling by image volume digest (image_ref without a repository) is not supported"
                    .to_string(),
            ));
        }
        let needle = spec_reference(spec);
        if needle.is_empty() {
            return Err(Status::invalid_argument("image.image is required"));
        }
        // `sandbox_config` is pull context only (the kubelet pulls pod
        // images before any sandbox exists): it carries no handler or
        // credentials of its own, and no sandbox is required or created
        // here. Credentials are validated against the registry below.
        let creds = if is_id_shaped(&needle) {
            // Already-present-by-id pulls touch no registry; still refuse
            // unusable credential material rather than ignoring it.
            match req.auth.as_ref() {
                None => None,
                Some(auth) => normalize_credentials(auth)?,
            }
        } else {
            let reference = Reference::parse(&needle).map_err(|_| {
                // Rejected again, precisely, inside pull_blocking; here the
                // credential check needs the parsed registry, and a needle
                // that does not parse fails there as InvalidArgument.
                Status::invalid_argument(format!("invalid image reference {needle:?}"))
            })?;
            cri_credentials(req.auth.as_ref(), &reference)?
        };
        // Serialize concurrent pulls of the same reference + platform +
        // sign-in; the async lock wait itself is cancellable.
        let lock_key = format!(
            "{needle}\n{}\n{}",
            Platform::host_linux(),
            credentials_fingerprint(&creds)
        );
        let lock = self.pull_lock(&lock_key);
        let cancel = Cancel::new();
        let _cancel_guard = CancelOnDrop(cancel.clone());
        let _guard = lock.lock().await;
        let engine = self.engine.clone();
        let image_ref =
            tokio::task::spawn_blocking(move || pull_blocking(&engine, &needle, creds, &cancel))
                .await
                .map_err(|e| Status::internal(format!("image pull failed: {e}")))??;
        Ok(Response::new(PullImageResponse { image_ref }))
    }

    async fn remove_image(
        &self,
        request: Request<RemoveImageRequest>,
    ) -> Result<Response<RemoveImageResponse>, Status> {
        let req = request.into_inner();
        let spec = req
            .image
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("image is required"))?;
        validate_image_spec(spec)?;
        if spec.image.trim().is_empty()
            && spec.user_specified_image.trim().is_empty()
            && !spec.image_ref.trim().is_empty()
        {
            // A bare volume digest removes by digest like any other
            // needle below (exact digest match); nothing special needed.
        }
        let needle = spec_reference(spec);
        if needle.is_empty() {
            return Err(Status::invalid_argument("image.image is required"));
        }
        let engine = self.engine.clone();
        let pod_store = self.pod_store.clone();
        tokio::task::spawn_blocking(move || remove_blocking(&engine, &pod_store, &needle))
            .await
            .map_err(|e| Status::internal(format!("image removal failed: {e}")))??;
        Ok(Response::new(RemoveImageResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::generated::runtime_v1::image_service_server::ImageService as _;
    use crate::daemon::cri::generated::runtime_v1::{
        ImageFsInfoRequest, ImageStatusRequest, ListImagesRequest, StreamImagesRequest,
    };
    use crate::daemon::engine::boot_without_vm;
    use std::io::Write as _;
    use std::path::PathBuf;
    use tokio_stream::StreamExt as _;

    const CFG_A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CFG_B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const MANIFEST_A: &str =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const INDEX_A: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    fn engine_fixture(name: &str) -> (PathBuf, Arc<Engine>, ImageServiceImpl) {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-image-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = boot_without_vm(&root);
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(&root).0));
        let svc = ImageServiceImpl::new(
            engine.clone(),
            CriConfig::from_value("").unwrap(),
            pod_store,
        );
        (root, engine, svc)
    }

    fn entry(name: &str, config_digest: &str) -> StoreImage {
        // Distinct manifest/index digests per config, so bare-digest
        // filters can tell the fixtures apart.
        let (digest, index) = if config_digest.starts_with("sha256:bbbb") {
            (
                "sha256:4444444444444444444444444444444444444444444444444444444444444444",
                "sha256:5555555555555555555555555555555555555555555555555555555555555555",
            )
        } else {
            (MANIFEST_A, INDEX_A)
        };
        StoreImage {
            name: name.into(),
            digest: digest.into(),
            index_digest: Some(index.into()),
            config_digest: config_digest.into(),
            layers: vec![kiri_image::Layer {
                digest: "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                    .into(),
                size: 40,
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            }],
            size: 40,
            platform: "linux/amd64".into(),
            created: "2026-01-01T00:00:00Z".into(),
            pulled_at: 7,
            config: kiri_image::RunConfig {
                user: "1000:1000".into(),
                ..Default::default()
            },
            mirror: None,
        }
    }

    fn put(engine: &Engine, image: StoreImage) {
        engine.store.put_image(image).unwrap();
    }

    /// Writes a config blob with labels and returns its digest.
    fn config_with_labels(engine: &Engine, labels: &str) -> String {
        let body = format!(
            "{{\"architecture\":\"amd64\",\"os\":\"linux\",\"config\":{{\"Labels\":{labels},\"User\":\"daemon\"}},\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[]}}}}"
        );
        let mut w = engine.store.ingest().unwrap();
        w.write_all(body.as_bytes()).unwrap();
        w.finish().unwrap().0
    }

    fn spec(image: &str) -> Option<ImageSpec> {
        Some(ImageSpec {
            image: image.into(),
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn empty_store_lists_nothing_and_status_is_nil() {
        let (_root, _engine, svc) = engine_fixture("empty");
        let resp = svc
            .list_images(Request::new(ListImagesRequest { filter: None }))
            .await
            .unwrap();
        assert!(resp.get_ref().images.is_empty());

        let resp = svc
            .image_status(Request::new(ImageStatusRequest {
                image: spec("alpine:latest"),
                verbose: false,
            }))
            .await
            .unwrap();
        assert!(
            resp.get_ref().image.is_none(),
            "missing image is nil, not an error"
        );
        assert!(resp.get_ref().info.is_empty());

        let resp = svc
            .image_fs_info(Request::new(ImageFsInfoRequest {}))
            .await
            .unwrap();
        let got = resp.get_ref();
        assert_eq!(got.image_filesystems.len(), 1);
        let fs = &got.image_filesystems[0];
        assert!(fs.timestamp > 0);
        assert!(!fs.fs_id.as_ref().unwrap().mountpoint.is_empty());
        assert_eq!(fs.used_bytes.as_ref().unwrap().value, 0);
        assert!(fs.inodes_used.is_none());
        assert!(got.container_filesystems.is_empty());
    }

    #[tokio::test]
    async fn multiple_tags_group_by_config_digest() {
        let (_root, engine, svc) = engine_fixture("grouped");
        put(&engine, entry("example/app:v1", CFG_A));
        put(&engine, entry("example/app:latest", CFG_A));
        put(&engine, entry("example/other:1", CFG_B));

        let resp = svc
            .list_images(Request::new(ListImagesRequest { filter: None }))
            .await
            .unwrap();
        let images = &resp.get_ref().images;
        assert_eq!(images.len(), 2, "{images:?}");
        let a = images.iter().find(|i| i.id == CFG_A).unwrap();
        let mut tags = a.repo_tags.clone();
        tags.sort();
        assert_eq!(tags, ["example/app:latest", "example/app:v1"]);
        // One repo_digest per repository of the group, deduped; both
        // entries share repo example/app, so exactly one.
        assert_eq!(
            a.repo_digests,
            ["example/app@sha256:2222222222222222222222222222222222222222222222222222222222222222"]
        );
        assert_eq!(a.size, 40);
        assert_eq!(a.spec.as_ref().unwrap().image, CFG_A);
        assert_eq!(a.uid.as_ref().unwrap().value, 1000);
        assert!(a.username.is_empty());
        assert!(!a.pinned);
    }

    #[tokio::test]
    async fn duplicate_reference_replaces_and_untagged_has_no_tags() {
        let (_root, engine, svc) = engine_fixture("dup");
        put(&engine, entry("example/app:v1", CFG_A));
        // Re-putting the same name replaces the entry (Store semantics).
        let mut again = entry("example/app:v1", CFG_A);
        again.size = 41;
        put(&engine, again);
        // An untagged entry kept under its id alone.
        put(&engine, entry(CFG_B, CFG_B));

        let resp = svc
            .list_images(Request::new(ListImagesRequest { filter: None }))
            .await
            .unwrap();
        let images = &resp.get_ref().images;
        assert_eq!(images.len(), 2, "{images:?}");
        let a = images.iter().find(|i| i.id == CFG_A).unwrap();
        assert_eq!(a.repo_tags, ["example/app:v1"]);
        assert_eq!(a.size, 41);
        let b = images.iter().find(|i| i.id == CFG_B).unwrap();
        assert!(b.repo_tags.is_empty(), "untagged entry has no tags: {b:?}");
        assert!(b.repo_digests.is_empty());
    }

    /// M2.23 critest G7: an image pulled by digest is stored under
    /// its `repo@digest` name; CRI must report it under
    /// `repo_digests` with empty `repo_tags` (and a tagged sibling
    /// in the same group must not leak the digest ref into tags).
    #[tokio::test]
    async fn digest_form_entry_is_repo_digest_not_repo_tag() {
        let (_root, engine, svc) = engine_fixture("digest-form");
        put(&engine, entry("example/app:v1", CFG_A));
        put(
            &engine,
            entry(
                "example/app@sha256:2222222222222222222222222222222222222222222222222222222222222222",
                CFG_A,
            ),
        );
        put(
            &engine,
            entry(
                "example/solo@sha256:5555555555555555555555555555555555555555555555555555555555555555",
                CFG_B,
            ),
        );

        let resp = svc
            .list_images(Request::new(ListImagesRequest { filter: None }))
            .await
            .unwrap();
        let images = &resp.get_ref().images;
        assert_eq!(images.len(), 2, "{images:?}");
        let a = images.iter().find(|i| i.id == CFG_A).unwrap();
        assert_eq!(a.repo_tags, ["example/app:v1"]);
        assert_eq!(
            a.repo_digests,
            ["example/app@sha256:2222222222222222222222222222222222222222222222222222222222222222"]
        );
        let b = images.iter().find(|i| i.id == CFG_B).unwrap();
        assert!(b.repo_tags.is_empty(), "digest-only group has no tags: {b:?}");
        assert_eq!(
            b.repo_digests,
            ["example/solo@sha256:5555555555555555555555555555555555555555555555555555555555555555"]
        );
    }

    #[tokio::test]
    async fn filters_match_by_tag_digest_and_id() {
        let (_root, engine, svc) = engine_fixture("filters");
        put(&engine, entry("example/app:v1", CFG_A));
        put(&engine, entry("example/other:1", CFG_B));

        let list = |needle: &'static str| {
            let svc = &svc;
            async move {
                svc.list_images(Request::new(ListImagesRequest {
                    filter: Some(ImageFilter {
                        image: spec(needle),
                    }),
                }))
                .await
                .unwrap()
                .into_inner()
                .images
            }
        };
        // By exact tag, by short tag name (same stored form), by find
        // via index digest, manifest digest, repo@digest, config id.
        for needle in [
            "example/app:v1",
            "example/app@sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            CFG_A,
        ] {
            let got = list(needle).await;
            assert_eq!(got.len(), 1, "{needle}: {got:?}");
            assert_eq!(got[0].id, CFG_A, "{needle}");
        }
        // Well-formed but absent: empty, not an error.
        assert!(list("example/missing:1").await.is_empty());
        assert!(
            list("sha256:9999999999999999999999999999999999999999999999999999999999999999")
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn malformed_references_are_invalid_argument() {
        let (_root, engine, svc) = engine_fixture("malformed");
        put(&engine, entry("example/app:v1", CFG_A));

        let err = svc
            .list_images(Request::new(ListImagesRequest {
                filter: Some(ImageFilter {
                    image: spec("UPPERCASE BAD!!"),
                }),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");

        let err = svc
            .image_status(Request::new(ImageStatusRequest {
                image: spec("no such image!!"),
                verbose: false,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");

        let err = svc
            .image_status(Request::new(ImageStatusRequest {
                image: None,
                verbose: false,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // A known unsupported input is Unimplemented, not ignored.
        let mut bad = ImageSpec {
            image: "example/app:v1".into(),
            ..Default::default()
        };
        bad.runtime_handler = "special".into();
        let err = svc
            .list_images(Request::new(ListImagesRequest {
                filter: Some(ImageFilter { image: Some(bad) }),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented, "{err}");
    }

    #[tokio::test]
    async fn image_status_and_list_accept_kubelet_config_annotations() {
        // M2.6c regression (in-VM capture): kubelet attaches
        // config-tracking annotations to every ImageSpec it sends;
        // rejecting them made every pod fail ImageInspectError.
        let (_root, engine, svc) = engine_fixture("status-annotations");
        let cfg = config_with_labels(&engine, "{\"app\":\"web\"}");
        put(&engine, entry("example/app:v1", &cfg));

        let mut annotated = spec("example/app:v1").unwrap();
        annotated.annotations = HashMap::from([
            (
                "kubernetes.io/config.seen".to_string(),
                "2026-12-11T16:47:42Z".to_string(),
            ),
            ("kubernetes.io/config.source".to_string(), "api".to_string()),
            (
                "helmcharts.helm.cattle.io/configHash".to_string(),
                "SHA256=deadbeef".to_string(),
            ),
        ]);
        let resp = svc
            .image_status(Request::new(ImageStatusRequest {
                image: Some(annotated.clone()),
                verbose: false,
            }))
            .await
            .unwrap();
        assert_eq!(resp.get_ref().image.as_ref().unwrap().id, cfg);

        let resp = svc
            .list_images(Request::new(ListImagesRequest {
                filter: Some(ImageFilter {
                    image: Some(annotated),
                }),
            }))
            .await
            .unwrap();
        assert_eq!(resp.get_ref().images.len(), 1);
        assert_eq!(resp.get_ref().images[0].id, cfg);
    }

    #[tokio::test]
    async fn status_by_id_and_name_agree_and_verbose_carries_labels() {
        let (_root, engine, svc) = engine_fixture("status");
        let cfg = config_with_labels(&engine, "{\"app\":\"web\"}");
        let mut img = entry("example/app:v1", &cfg);
        img.config.user = "daemon".into();
        put(&engine, img);

        for needle in ["example/app:v1", cfg.as_str()] {
            let resp = svc
                .image_status(Request::new(ImageStatusRequest {
                    image: spec(needle),
                    verbose: false,
                }))
                .await
                .unwrap();
            let got = resp.get_ref();
            let image = got.image.as_ref().unwrap();
            assert_eq!(image.id, cfg, "{needle}");
            assert_eq!(image.repo_tags, ["example/app:v1"]);
            assert_eq!(image.username, "daemon");
            assert!(image.uid.is_none());
            assert!(got.info.is_empty(), "info is verbose-only");
        }

        let resp = svc
            .image_status(Request::new(ImageStatusRequest {
                image: spec("example/app:v1"),
                verbose: true,
            }))
            .await
            .unwrap();
        let got = resp.get_ref();
        assert_eq!(
            got.info.get("labels").map(String::as_str),
            Some("{\"app\":\"web\"}")
        );
        assert!(
            got.info
                .get("config")
                .is_some_and(|c| c.contains("\"Labels\""))
        );
        assert_eq!(
            got.info.get("platform").map(String::as_str),
            Some("linux/amd64")
        );
    }

    #[tokio::test]
    async fn damaged_config_blob_still_lists_with_empty_labels() {
        let (_root, engine, svc) = engine_fixture("damaged");
        // Config digest names no blob in the store.
        put(&engine, entry("example/app:v1", CFG_A));

        let resp = svc
            .image_status(Request::new(ImageStatusRequest {
                image: spec("example/app:v1"),
                verbose: true,
            }))
            .await
            .unwrap();
        let got = resp.get_ref();
        assert!(got.image.is_some());
        assert_eq!(got.info.get("labels").map(String::as_str), Some("{}"));
        assert!(!got.info.contains_key("config"));
    }

    #[tokio::test]
    async fn sandbox_image_is_pinned_and_others_are_not() {
        let (_root, engine, svc) = engine_fixture("pinned");
        // Default sandbox image from CriConfig::from_value("").
        put(&engine, entry("registry.k8s.io/pause:3.10.2", CFG_A));
        put(&engine, entry("example/app:v1", CFG_B));

        let resp = svc
            .list_images(Request::new(ListImagesRequest { filter: None }))
            .await
            .unwrap();
        for i in &resp.get_ref().images {
            if i.id == CFG_A {
                assert!(i.pinned, "the configured sandbox image is pinned");
            } else {
                assert!(!i.pinned);
            }
        }
    }

    #[tokio::test]
    async fn stream_images_delivers_each_image_once() {
        let (_root, engine, svc) = engine_fixture("stream");
        put(&engine, entry("example/app:v1", CFG_A));
        put(&engine, entry("example/app:v2", CFG_A));
        put(&engine, entry("example/other:1", CFG_B));

        let resp = svc
            .stream_images(Request::new(StreamImagesRequest { filter: None }))
            .await
            .unwrap();
        let mut stream = resp.into_inner();
        let mut ids = Vec::new();
        while let Some(chunk) = stream.next().await {
            for i in chunk.unwrap().images {
                ids.push(i.id);
            }
        }
        ids.sort();
        assert_eq!(ids, [CFG_A, CFG_B], "each image exactly once, then EOF");
    }

    #[tokio::test]
    async fn fs_info_measures_blob_bytes_on_disk() {
        let (_root, engine, svc) = engine_fixture("fsinfo");
        let mut w = engine.store.ingest().unwrap();
        w.write_all(&[7u8; 1234]).unwrap();
        let (digest, _size) = w.finish().unwrap();
        assert!(engine.store.blob_path(&digest).unwrap().exists());

        let resp = svc
            .image_fs_info(Request::new(ImageFsInfoRequest {}))
            .await
            .unwrap();
        let fs = &resp.get_ref().image_filesystems[0];
        assert_eq!(fs.used_bytes.as_ref().unwrap().value, 1234);
        assert!(!fs.fs_id.as_ref().unwrap().mountpoint.is_empty());
    }

    #[test]
    fn user_parsing_splits_uid_and_name() {
        let (uid, name) = user_of("1000:1000");
        assert_eq!(uid.unwrap().value, 1000);
        assert!(name.is_empty());
        let (uid, name) = user_of("daemon");
        assert!(uid.is_none());
        assert_eq!(name, "daemon");
        let (uid, name) = user_of("");
        assert!(uid.is_none() && name.is_empty());
        let (uid, name) = user_of("0");
        assert_eq!(uid.unwrap().value, 0);
        assert!(name.is_empty());
    }

    // ---- PullImage against a fake loopback registry ------------------

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(bytes);
        format!(
            "sha256:{}",
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    }

    struct FakeRegistry {
        // Held for the registry's whole lifetime (M2.6a): serializes
        // against the ports relay fd-leak test's measurement window
        // (`daemon/ports.rs::FD_COUNT_TEST_LOCK`) so this listener and
        // its connections never pollute that process-wide fd count.
        // Also serializes concurrent fake-registry tests with each
        // other, which is intentional and harmless.
        _fd_guard: std::sync::MutexGuard<'static, ()>,
        host: String,
        seen: Arc<Mutex<Vec<String>>>,
        manifest_hits: Arc<std::sync::atomic::AtomicUsize>,
        config_digest: String,
        manifest_digest: String,
        stop: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for FakeRegistry {
        fn drop(&mut self) {
            // Close the listener thread too: test-binary-wide fd counts
            // (the ports relay leak test's) must not see our listeners.
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// One-image registry on 127.0.0.1, optionally Bearer-gated behind a
    /// Basic-auth token endpoint (`me`/`secret` → token `tok123`).
    fn fake_registry(require_auth: bool) -> FakeRegistry {
        use std::io::{Read as _, Write as _};
        // Acquired before the listener binds; released when the
        // returned `FakeRegistry` drops (see `_fd_guard`).
        let fd_guard = crate::daemon::ports::FD_COUNT_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut tb = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_size(b"hello cri\n".len() as u64);
        header.set_mode(0o644);
        tb.append_data(&mut header, "hello.txt", &b"hello cri\n"[..])
            .unwrap();
        let tar_bytes = tb.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        let layer = gz.finish().unwrap();
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            other => other,
        };
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture": arch, "os": "linux",
            "config": {"Labels": {"app": "web"}},
            "rootfs": {"type": "layers", "diff_ids": [sha256_hex(&tar_bytes)]},
        }))
        .unwrap();
        let config_digest = sha256_hex(&config);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_digest, "size": config.len()},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha256_hex(&layer), "size": layer.len()}],
        }))
        .unwrap();
        let manifest_digest = sha256_hex(&manifest);
        let blobs: Vec<(String, Vec<u8>)> =
            vec![(config_digest.clone(), config), (sha256_hex(&layer), layer)];
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let host = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (seen2, hits2, host2, manifest2, manifest_digest2) = (
            seen.clone(),
            hits.clone(),
            host.clone(),
            manifest.clone(),
            manifest_digest.clone(),
        );
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_thread = stop.clone();
        std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop_thread.load(std::sync::atomic::Ordering::SeqCst) {
                let conn = match listener.accept() {
                    Ok((conn, _)) => conn,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => continue,
                };
                let (seen, hits, host, manifest, blobs, manifest_digest) = (
                    seen2.clone(),
                    hits2.clone(),
                    host2.clone(),
                    manifest2.clone(),
                    blobs.clone(),
                    manifest_digest2.clone(),
                );
                std::thread::spawn(move || {
                    let _ = conn.set_read_timeout(Some(std::time::Duration::from_secs(10)));
                    let mut first = [0u8; 1];
                    if conn.peek(&mut first).unwrap_or(0) == 0x16 {
                        let _ = (&conn).write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        return;
                    }
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    let mut stream = conn;
                    while !head.ends_with(b"\r\n\r\n") && head.len() < 65536 {
                        match stream.read(&mut byte) {
                            Ok(1) => head.push(byte[0]),
                            _ => break,
                        }
                    }
                    let head_str = String::from_utf8_lossy(&head).into_owned();
                    seen.lock().unwrap().push(head_str.clone());
                    let path = head_str
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_string();
                    let authz = head_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("authorization")
                                .then(|| v.trim().to_string())
                        })
                        .unwrap_or_default();
                    let expected_basic = format!("Basic {}", kiri_image::b64::encode(b"me:secret"));
                    let mut respond = |status: &str, ctype: &str, extra: &str, body: &[u8]| {
                        let mut out = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
                            body.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(body);
                        let _ = stream.write_all(&out);
                        let _ = stream.flush();
                    };
                    if path.starts_with("/token") {
                        if authz == expected_basic {
                            respond(
                                "200 OK",
                                "application/json",
                                "",
                                br#"{"token":"tok123","access_token":"tok123"}"#,
                            );
                        } else {
                            respond("401 Unauthorized", "application/json", "", b"{}");
                        }
                    } else if require_auth && authz != "Bearer tok123" {
                        let realm = format!(
                            "WWW-Authenticate: Bearer realm=\"http://{host}/token\",service=\"registry\",scope=\"repository:test/app:pull\"\r\n"
                        );
                        respond("401 Unauthorized", "application/json", &realm, b"{}");
                    } else if path.contains("/manifests/") {
                        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let extra = format!("Docker-Content-Digest: {manifest_digest}\r\n");
                        respond(
                            "200 OK",
                            "application/vnd.oci.image.manifest.v1+json",
                            &extra,
                            &manifest,
                        );
                    } else if path.contains("/blobs/") {
                        match blobs.iter().find(|(d, _)| path.ends_with(d.as_str())) {
                            Some((_, b)) => respond("200 OK", "application/octet-stream", "", b),
                            None => respond("404 Not Found", "application/json", "", b"{}"),
                        }
                    } else {
                        respond("200 OK", "application/json", "", b"{}");
                    }
                });
            }
        });
        FakeRegistry {
            _fd_guard: fd_guard,
            host,
            seen,
            manifest_hits: hits,
            config_digest,
            manifest_digest,
            stop,
        }
    }

    async fn pull(
        svc: &ImageServiceImpl,
        image: &str,
        auth: Option<AuthConfig>,
    ) -> Result<String, Status> {
        svc.pull_image(Request::new(PullImageRequest {
            image: spec(image),
            auth,
            sandbox_config: None,
        }))
        .await
        .map(|r| r.into_inner().image_ref)
    }

    async fn remove(svc: &ImageServiceImpl, image: &str) -> Result<(), Status> {
        svc.remove_image(Request::new(RemoveImageRequest { image: spec(image) }))
            .await
            .map(|_| ())
    }

    #[tokio::test]
    async fn pull_from_local_registry_and_identity_is_consistent() {
        let (_root, engine, svc) = engine_fixture("pull-ok");
        let reg = fake_registry(false);
        let name = format!("{}/test/app:v1", reg.host);

        let id = pull(&svc, &name, None).await.unwrap();
        assert_eq!(
            id,
            reg.config_digest.clone(),
            "image_ref is the config digest"
        );
        // Verifiably in the Store under the pulled name, same identity.
        let stored = engine.store.images().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].name, name);
        assert_eq!(stored[0].config_digest, id);

        // ListImages agrees on id, tags and digests.
        let resp = svc
            .image_status(Request::new(ImageStatusRequest {
                image: spec(&name),
                verbose: false,
            }))
            .await
            .unwrap();
        let image = resp.get_ref().image.as_ref().unwrap();
        assert_eq!(image.id, id);
        assert_eq!(image.repo_tags, [name.clone()]);
        assert_eq!(
            image.repo_digests,
            [format!("{}/test/app@{}", reg.host, reg.manifest_digest)]
        );

        // By digest and by id: content already present, no new manifest
        // fetch, same returned identity.
        let hits = reg.manifest_hits.load(std::sync::atomic::Ordering::SeqCst);
        assert!(hits >= 1);
        let by_digest = format!("{}/test/app@{}", reg.host, reg.manifest_digest);
        assert_eq!(pull(&svc, &by_digest, None).await.unwrap(), id);
        assert_eq!(pull(&svc, &reg.config_digest, None).await.unwrap(), id);
        assert_eq!(
            reg.manifest_hits.load(std::sync::atomic::Ordering::SeqCst),
            hits,
            "digest/id pulls of present content do not re-fetch"
        );
    }

    #[tokio::test]
    async fn pull_with_credentials_failed_auth_and_server_mismatch() {
        let (_root, engine, svc) = engine_fixture("pull-auth");
        let reg = fake_registry(true);
        let auth = |password: &str, server: &str| {
            Some(AuthConfig {
                username: "me".into(),
                password: password.into(),
                server_address: server.into(),
                ..Default::default()
            })
        };

        let id = pull(
            &svc,
            &format!("{}/test/app:v1", reg.host),
            auth("secret", &reg.host),
        )
        .await
        .unwrap();
        assert_eq!(id, reg.config_digest.clone());
        let heads = reg.seen.lock().unwrap().join("\n").to_ascii_lowercase();
        assert!(
            heads.contains("authorization: basic"),
            "token was fetched with Basic: {heads}"
        );
        assert!(heads.contains("authorization: bearer tok123"), "{heads}");

        // Wrong password: Unauthenticated, and nothing recorded for v2.
        let err = pull(
            &svc,
            &format!("{}/test/app:v2", reg.host),
            auth("nope", &reg.host),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated, "{err}");

        // Credentials addressed to another registry are refused before
        // any network use.
        let seen_before = reg.seen.lock().unwrap().len();
        let err = pull(
            &svc,
            &format!("{}/test/app:v2", reg.host),
            auth("secret", "ghcr.io"),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
        assert_eq!(reg.seen.lock().unwrap().len(), seen_before);

        // The `auth` form (base64 user:password, no username) works too.
        let via_auth = AuthConfig {
            auth: kiri_image::b64::encode(b"me:secret"),
            ..Default::default()
        };
        assert_eq!(
            pull(&svc, &format!("{}/test/app:v3", reg.host), Some(via_auth))
                .await
                .unwrap(),
            reg.config_digest.clone()
        );

        // Password without a user/token is refused, never silently
        // downgraded to an anonymous pull.
        let orphan = AuthConfig {
            password: "secret".into(),
            ..Default::default()
        };
        let err = pull(&svc, &format!("{}/test/app:v4", reg.host), Some(orphan))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
        assert!(
            !engine
                .store
                .images()
                .unwrap()
                .iter()
                .any(|i| i.name.ends_with(":v2") || i.name.ends_with(":v4"))
        );
    }

    #[tokio::test]
    async fn pull_validates_inputs_and_cancellation() {
        let (_root, engine, svc) = engine_fixture("pull-invalid");
        let reg = fake_registry(false);

        let err = svc
            .pull_image(Request::new(PullImageRequest {
                image: None,
                auth: None,
                sandbox_config: None,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let err = pull(&svc, "BAD IMAGE!!", None).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");

        let mut handler = ImageSpec {
            image: format!("{}/test/app:v1", reg.host),
            ..Default::default()
        };
        handler.runtime_handler = "special".into();
        let err = svc
            .pull_image(Request::new(PullImageRequest {
                image: Some(handler),
                auth: None,
                sandbox_config: None,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented, "{err}");

        // A pre-cancelled pull ends Canceled and records nothing.
        let cancel = Cancel::new();
        cancel.cancel();
        let err = pull_blocking(&engine, &format!("{}/test/app:v1", reg.host), None, &cancel)
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Cancelled, "{err}");
        assert!(engine.store.images().unwrap().is_empty());
    }

    #[test]
    fn registry_error_status_mapping() {
        use RegistryError as E;
        assert_eq!(
            registry_status(&E::Cancelled).code(),
            tonic::Code::Cancelled
        );
        assert_eq!(
            registry_status(&E::NotFound("no such".into())).code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            registry_status(&E::Status {
                url: "http://r".into(),
                status: 401,
                body: "unauthorized".into(),
            })
            .code(),
            tonic::Code::Unauthenticated
        );
        assert_eq!(
            registry_status(&E::Status {
                url: "http://r".into(),
                status: 404,
                body: String::new(),
            })
            .code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            registry_status(&E::NoPlatform {
                wanted: "linux/amd64".into(),
                available: vec!["linux/arm64".into()],
            })
            .code(),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            registry_status(&E::Http("refused".into())).code(),
            tonic::Code::Unavailable
        );
    }

    #[tokio::test]
    async fn concurrent_pulls_of_one_image_agree() {
        let (_root, engine, svc) = engine_fixture("pull-concurrent");
        let reg = fake_registry(false);
        let name = format!("{}/test/app:v1", reg.host);
        let svc = Arc::new(svc);
        let mut handles = Vec::new();
        for _ in 0..2 {
            let svc = svc.clone();
            let name = name.clone();
            handles.push(tokio::spawn(async move { pull(&svc, &name, None).await }));
        }
        let mut ids = Vec::new();
        for h in handles {
            ids.push(h.await.unwrap().unwrap());
        }
        assert_eq!(ids, [reg.config_digest.clone(), reg.config_digest.clone()]);
        let stored: Vec<_> = engine
            .store
            .images()
            .unwrap()
            .into_iter()
            .filter(|i| i.name == name)
            .collect();
        assert_eq!(stored.len(), 1, "one Store entry after both pulls");
    }

    #[tokio::test]
    async fn remove_image_removes_the_group_and_is_idempotent() {
        let (_root, engine, svc) = engine_fixture("remove-group");
        put(&engine, entry("example/app:v1", CFG_A));
        put(&engine, entry("example/app:latest", CFG_A));
        put(&engine, entry("example/other:1", CFG_B));

        remove(&svc, "example/app:v1").await.unwrap();
        // Every tag of the group is gone (CRI semantics), B remains.
        let resp = svc
            .list_images(Request::new(ListImagesRequest { filter: None }))
            .await
            .unwrap();
        let ids: Vec<_> = resp
            .get_ref()
            .images
            .iter()
            .map(|i| i.id.as_str())
            .collect();
        assert_eq!(ids, [CFG_B]);

        // Repeats and well-formed misses are successes.
        remove(&svc, "example/app:v1").await.unwrap();
        remove(&svc, "example/missing:9").await.unwrap();
        // By config id works too.
        remove(&svc, CFG_B).await.unwrap();
        assert!(engine.store.images().unwrap().is_empty());

        // Malformed and empty requests are InvalidArgument.
        assert_eq!(
            remove(&svc, "BAD!!").await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        let err = svc
            .remove_image(Request::new(RemoveImageRequest { image: None }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn remove_image_in_use_by_engine_container_is_refused() {
        let (_root, engine, svc) = engine_fixture("remove-inuse");
        let mut img = entry("example/app:v1", CFG_A);
        img.layers = Vec::new();
        img.size = 0;
        put(&engine, img.clone());
        let spec: crate::daemon::engine::Spec = serde_json::from_value(serde_json::json!({
            "image": "example/app:v1", "image_id": CFG_A, "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let container_id = engine
            .create(Some("remove-blocker".into()), spec, &img)
            .unwrap();

        let err = remove(&svc, "example/app:v1").await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err}");
        assert_eq!(engine.store.images().unwrap().len(), 1);

        engine.remove(&container_id, false, false).unwrap();
        remove(&svc, "example/app:v1").await.unwrap();
        assert!(engine.store.images().unwrap().is_empty());
    }

    #[tokio::test]
    async fn remove_image_in_use_by_cri_workload_record_is_refused() {
        use crate::daemon::cri::pod::{
            ContainerRecord, ImageRecord, PodSandboxRecord, RecordState, WorkloadState,
        };
        use std::collections::BTreeMap;
        let (_root, engine, svc) = engine_fixture("remove-workload");
        put(&engine, entry("example/app:v1", CFG_A));
        let record = PodSandboxRecord {
            sandbox_id: "sandbox-1".into(),
            pause_container_id: None,
            metadata_name: "web".into(),
            namespace: "default".into(),
            uid: "uid-1".into(),
            attempt: 0,
            hostname: String::new(),
            log_directory: "/var/log/pods/x".into(),
            sysctls: BTreeMap::new(),
            dns_config: None,
            port_mappings: Vec::new(),
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            state: RecordState::Ready,
            created_ns: 1,
            runtime_handler: String::new(),
            cgroup_parent: String::new(),
            namespace_options: None,
            workload_containers: vec![ContainerRecord {
                container_id: "workload-1".into(),
                engine_container_id: None,
                metadata_name: "app".into(),
                metadata_attempt: 0,
                image: ImageRecord {
                    image: "example/app:v1".into(),
                    image_ref: String::new(),
                    image_id: CFG_A.into(),
                    annotations: BTreeMap::new(),
                },
                labels: BTreeMap::new(),
                annotations: BTreeMap::new(),
                log_path: "app/0.log".into(),
                stdin_once: false,
                mounts: Vec::new(),
                state: WorkloadState::Created,
                created_ns: 1,
                started_ns: None,
                finished_ns: None,
                exit_code: 0,
            }],
            cni: Default::default(),
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
        };
        svc.pod_store.lock().unwrap().add_sandbox(record).unwrap();

        let err = remove(&svc, "example/app:v1").await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err}");
        assert!(err.message().contains("workload-1"), "{}", err.message());

        // Once the workload record is terminally removed, removal goes.
        svc.pod_store
            .lock()
            .unwrap()
            .with_container("sandbox-1", "workload-1", |w| {
                w.state = WorkloadState::Removed;
            })
            .unwrap();
        remove(&svc, "example/app:v1").await.unwrap();
        assert!(engine.store.images().unwrap().is_empty());
    }
}
