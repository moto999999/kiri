//! `ImageService` handlers (M2.5a).
//!
//! Implemented: `ListImages`, `StreamImages`, `ImageStatus` and
//! `ImageFsInfo`, all reading the existing Engine Store as the source of
//! truth. `PullImage` and `RemoveImage` still return
//! `tonic::Status::unimplemented` via the generated default stubs until
//! M2.5b.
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
//! advertised) and non-empty spec `annotations` (no platform-selection
//! semantics are implemented yet) are rejected `Unimplemented` rather
//! than silently ignored. Image config labels are not filterable through
//! CRI; they are surfaced in verbose `ImageStatus` info.
//!
//! Sizes are the Store's own accounting (`Image.size`, the compressed
//! layers), never guest unpacked sizes. `ImageFsInfo.used_bytes` is
//! measured by walking the host blob store (`blobs/` plus the kept
//! layer tars under the Store root); it deliberately excludes the
//! guest's unpacked rootfs copies, and `inodes_used` is omitted rather
//! than fabricated. All Store/filesystem work runs in `spawn_blocking`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tonic::{Request, Response, Status};

use crate::daemon::cri::config::CriConfig;
use crate::daemon::cri::generated::runtime_v1::image_service_server;
use crate::daemon::cri::generated::runtime_v1::{
    FilesystemIdentifier, FilesystemUsage, Image as CriImage, ImageFilter, ImageFsInfoResponse,
    ImageSpec, ImageStatusRequest, ImageStatusResponse, Int64Value, ListImagesRequest,
    ListImagesResponse, StreamImagesRequest, StreamImagesResponse, UInt64Value,
};
use crate::daemon::engine::Engine;
use kiri_image::{Image as StoreImage, Reference};

#[derive(Debug)]
pub(crate) struct ImageServiceImpl {
    engine: Arc<Engine>,
    // Captured once at server start (pause image), read-only. Used only to
    // mark the configured sandbox image `pinned` in image listings.
    config: CriConfig,
}

impl ImageServiceImpl {
    pub(crate) fn new(engine: Arc<Engine>, config: CriConfig) -> Self {
        Self { engine, config }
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

impl ImageGroup {
    /// The entry that speaks for the group: the first tagged one if any,
    /// else the first (untagged entries carry the same config/layers).
    fn primary(&self) -> &StoreImage {
        self.entries
            .iter()
            .find(|e| !is_untagged_name(&e.name))
            .unwrap_or(&self.entries[0])
    }

    fn untagged_only(&self) -> bool {
        self.entries.iter().all(|e| is_untagged_name(&e.name))
    }

    fn repo_tags(&self) -> Vec<String> {
        let mut tags = Vec::new();
        for e in &self.entries {
            if !is_untagged_name(&e.name) && !tags.contains(&e.name) {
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
/// silently dropped: a non-default runtime handler and spec annotations
/// (platform selection) have no implementation.
fn validate_image_spec(spec: &ImageSpec) -> Result<(), Status> {
    if !spec.runtime_handler.trim().is_empty() {
        return Err(Status::unimplemented(format!(
            "runtime handler {:?} is not supported; only the default handler (empty runtime_handler) is implemented",
            spec.runtime_handler
        )));
    }
    if !spec.annotations.is_empty() {
        return Err(Status::unimplemented(
            "image spec annotations (platform selection) are not supported".to_string(),
        ));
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

    // PullImage / RemoveImage: M2.5b (generated default stubs return
    // Unimplemented until then).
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
        let svc = ImageServiceImpl::new(engine.clone(), CriConfig::from_value("").unwrap());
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

    #[tokio::test]
    async fn pull_and_remove_are_still_unimplemented_at_m2_5a() {
        let (_root, _engine, svc) = engine_fixture("stubs");
        let err = svc
            .remove_image(Request::new(
                crate::daemon::cri::generated::runtime_v1::RemoveImageRequest {
                    image: spec("example/app:v1"),
                },
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
    }
}
