//! Runtime configuration for the CRI server — captured and validated once
//! at server start, never re-read from the environment per RPC.
//!
//! The one piece of configuration at M2.3 is the pause (sandbox) image:
//! `KIRI_CRI_SANDBOX_IMAGE`, with the default `registry.k8s.io/pause:3.10.2`
//! when the variable is unset or empty. The image is resolved exclusively
//! through Kiri's existing local image Store — no pull, no annotation or
//! metadata parsing to discover the image, no embedded or fabricated pause
//! executable or image. If the configured image is not available locally,
//! resolution fails with a clear CRI error naming the image, the env var and
//! the default.
//!
//! The CRI request carries **no** image field (`RunPodSandboxRequest` has no
//! image; kubelet stopped passing `--pod-infra-container-image` in v1.35), so
//! the pause image is runtime configuration, never something read out of a
//! request. See `docs/native-cri/implementation-roadmap.md` §M2.3 and
//! `docs/native-cri/risks.md` §1.9.

use std::io;

use tonic::Status;

use crate::daemon::engine::Engine;

/// Environment variable that overrides the configured pause image.
pub(crate) const SANDBOX_IMAGE_ENV: &str = "KIRI_CRI_SANDBOX_IMAGE";

/// Image used when `SANDBOX_IMAGE_ENV` is unset or empty — the same default
/// cri-o (`pause_image` in crio.conf) and containerd (`sandbox_image`) use.
pub(crate) const DEFAULT_SANDBOX_IMAGE: &str = "registry.k8s.io/pause:3.10.2";

/// The CRI server's runtime configuration, captured once at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CriConfig {
    sandbox_image: String,
}

impl CriConfig {
    /// Builds the configuration from the environment. Reads
    /// `KIRI_CRI_SANDBOX_IMAGE` exactly once here; nothing reads the
    /// variable again per RPC.
    pub(crate) fn from_env() -> io::Result<Self> {
        let raw = std::env::var(SANDBOX_IMAGE_ENV).unwrap_or_default();
        Self::from_value(&raw)
    }

    /// Builds the configuration from an explicit value (split out so the
    /// default/validation rules are testable without touching the process
    /// environment). Unset/empty/whitespace values select the default; any
    /// other value must be a valid image reference, or an
    /// `InvalidInput` error is returned.
    pub(crate) fn from_value(value: &str) -> io::Result<Self> {
        let trimmed = value.trim();
        let sandbox_image = if trimmed.is_empty() {
            DEFAULT_SANDBOX_IMAGE.to_string()
        } else {
            kiri_image::Reference::parse(trimmed).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid {SANDBOX_IMAGE_ENV} image reference {trimmed:?}: {e}"),
                )
            })?;
            trimmed.to_string()
        };
        Ok(Self { sandbox_image })
    }

    /// The configured pause image reference (never empty).
    pub(crate) fn sandbox_image(&self) -> &str {
        &self.sandbox_image
    }

    /// Resolves the configured sandbox image exclusively through Kiri's
    /// local image Store. No pull, no annotation/metadata parsing to
    /// discover the image: the image must already be present locally, and
    /// an unavailable image is a clear CRI error (`NotFound`) naming the
    /// image, the env var and the default.
    ///
    /// Note: this is a synchronous Store access — the RPC handler must call
    /// it inside `spawn_blocking`, as every other Engine access does
    /// (`docs/native-cri/architecture.md` §4.4.2).
    // Reserved for the M2.3 lifecycle handlers (`RunPodSandbox` /
    // `CreateContainer`); nothing in the M2.2/M2.3-config surface calls it yet.
    #[allow(dead_code)]
    pub(crate) fn resolve_sandbox_image(&self, engine: &Engine) -> Result<SandboxImage, Status> {
        let name = self.sandbox_image().to_string();
        let (image, pins) = engine
            .store
            .find_pinned(&name)
            .map_err(|e| Status::internal(format!("could not read the local image store: {e}")))?
            .ok_or_else(|| Self::not_available(&name))?;
        Ok(SandboxImage { image, _pins: pins })
    }

    /// The CRI error for a configured image that is not present locally.
    /// Every resolution failure shares this shape so the RPC error never
    /// blames the wrong cause.
    #[allow(dead_code)]
    fn not_available(name: &str) -> Status {
        Status::not_found(format!(
            "sandbox image {name:?} is not available locally; pull it with `kiri pull {name}` or set {SANDBOX_IMAGE_ENV} to a locally available image (default is {DEFAULT_SANDBOX_IMAGE:?})"
        ))
    }
}

/// A resolved local sandbox image plus the blob pins held for it. Dropping
/// the guard releases the pins.
///
/// Reserved for the M2.3 lifecycle handlers; constructed by the dead-coded
/// `resolve_sandbox_image`.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct SandboxImage {
    image: kiri_image::Image,
    _pins: Vec<kiri_image::store::Pin>,
}

impl SandboxImage {
    /// The resolved image. Suitable for `Engine::create`.
    #[allow(dead_code)]
    pub(crate) fn image(&self) -> &kiri_image::Image {
        &self.image
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::engine::boot_without_vm;

    /// A temp root plus a booted (VM-free) engine, never the production store.
    fn engine_fixture(name: &str) -> (std::path::PathBuf, std::sync::Arc<Engine>) {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-config-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::create_dir_all(&root);
        let engine = boot_without_vm(&root);
        (root, engine)
    }

    fn test_image(name: &str) -> kiri_image::Image {
        kiri_image::Image {
            name: name.into(),
            digest: "sha256:0123".into(),
            index_digest: None,
            config_digest: "sha256:0123".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
            mirror: None,
        }
    }

    #[test]
    fn unset_and_empty_select_the_default_image() {
        assert_eq!(
            CriConfig::from_value("").unwrap().sandbox_image(),
            DEFAULT_SANDBOX_IMAGE
        );
        assert_eq!(
            CriConfig::from_value("   ").unwrap().sandbox_image(),
            DEFAULT_SANDBOX_IMAGE
        );
    }

    #[test]
    fn environment_override_selects_the_configured_image() {
        // The env var is set and restored within this single test only; no
        // other test reads it, and restoration happens before the test returns.
        let prev = std::env::var_os(SANDBOX_IMAGE_ENV);
        // SAFETY: no other test reads or writes `KIRI_CRI_SANDBOX_IMAGE`
        // concurrently and the value is restored before this test returns.
        unsafe { std::env::set_var(SANDBOX_IMAGE_ENV, "ghcr.io/o/pause:3.10.2") };
        let config = CriConfig::from_env().unwrap();
        assert_eq!(config.sandbox_image(), "ghcr.io/o/pause:3.10.2");
        // SAFETY: restoring the previous value.
        unsafe {
            match prev {
                Some(v) => std::env::set_var(SANDBOX_IMAGE_ENV, v),
                None => std::env::remove_var(SANDBOX_IMAGE_ENV),
            }
        }
    }

    #[test]
    fn explicit_value_overrides_and_is_trimmed() {
        let config = CriConfig::from_value("  ghcr.io/o/pause:3.10.2  ").unwrap();
        assert_eq!(config.sandbox_image(), "ghcr.io/o/pause:3.10.2");
    }

    #[test]
    fn invalid_reference_is_rejected_at_capture_time() {
        for bad in ["not a reference", "UPPERCASE/repo:1", "repo:bad:tag", ""] {
            if bad.is_empty() {
                continue; // covered by the unset/empty test
            }
            let err = CriConfig::from_value(bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
        }
    }

    #[test]
    fn missing_image_is_a_clear_not_found_error() {
        let (root, engine) = engine_fixture("missing");
        let config = CriConfig::from_value("registry.k8s.io/pause:3.10.2").unwrap();
        let err = config.resolve_sandbox_image(&engine).unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        let msg = err.message().to_string();
        assert!(msg.contains("registry.k8s.io/pause:3.10.2"), "{msg}");
        assert!(msg.contains(SANDBOX_IMAGE_ENV), "{msg}");
        assert!(msg.contains("not available locally"), "{msg}");
        let _ = root;
    }

    #[test]
    fn locally_present_image_resolves_through_the_store() {
        let (_root, engine) = engine_fixture("present");
        let image = test_image("registry.k8s.io/pause:3.10.2");
        engine.store.put_image(image.clone()).unwrap();
        let config = CriConfig::from_value("registry.k8s.io/pause:3.10.2").unwrap();
        let resolved = config.resolve_sandbox_image(&engine).unwrap();
        assert_eq!(resolved.image().name, "registry.k8s.io/pause:3.10.2");
        assert_eq!(resolved.image().digest, image.digest);
        assert_eq!(resolved.image().config_digest, image.config_digest);
    }

    #[test]
    fn resolution_is_not_obtained_by_annotation_or_metadata_parsing() {
        // The configured reference resolves only through the local Store;
        // no annotation/metadata parsing is consulted to find the image.
        let (_root, engine) = engine_fixture("store-only");
        engine
            .store
            .put_image(test_image("other/pause:fake"))
            .unwrap();
        let config = CriConfig::from_value("registry.k8s.io/pause:3.10.2").unwrap();
        assert_eq!(
            config.resolve_sandbox_image(&engine).unwrap_err().code(),
            tonic::Code::NotFound
        );
    }
}
