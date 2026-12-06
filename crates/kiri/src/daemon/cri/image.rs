//! `ImageService` handlers — M2.2 scope: **none implemented**.
//!
//! The six ImageService RPCs (`ListImages`, `StreamImages`, `ImageStatus`,
//! `PullImage`, `RemoveImage`, `ImageFsInfo`) are all left as
//! `tonic::Status::unimplemented` via the generated default stubs — native
//! image operations arrive with the CRI image milestone (M2.5).
//!
//! The default stubs are generated for *every* RPC in the checked-in
//! `generated/runtime.v1.rs` (via `generate_default_stubs(true)`), so nothing is
//! hand-written here beyond the service type the server registers. The
//! `engine` field is reserved for the RPCs M2.5 will implement; it is
//! `allow(dead_code)`d until then so the struct stays constructible and
//! introspectable without pretending anything works.

use std::sync::Arc;

use crate::daemon::cri::generated::runtime_v1::image_service_server;
use crate::daemon::engine::Engine;

#[derive(Debug)]
pub(crate) struct ImageServiceImpl {
    #[allow(dead_code)]
    engine: Arc<Engine>,
}

impl ImageServiceImpl {
    pub(crate) fn new(engine: Arc<Engine>) -> Self {
        Self { engine }
    }
}

#[tonic::async_trait]
impl image_service_server::ImageService for ImageServiceImpl {
    // All RPCs intentionally default to `Status::unimplemented`.
}
