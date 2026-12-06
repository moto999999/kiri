//! Native Kubernetes CRI v1 gRPC server (`daemon/cri/`).
//!
//! M2.2 + M2.3a scope — **gRPC foundation plus the durable sandbox
//! persistence/recovery foundation**. The two CRI services are registered on
//! a dedicated Tokio thread (`server.rs`) and exactly the three lightweight
//! RPCs (`RuntimeService/Version`, `RuntimeService/RuntimeConfig`,
//! `RuntimeService/Status`) are implemented. Everything else — including all
//! pod/container lifecycle RPCs — returns `tonic::Status::unimplemented`,
//! and `mount_options` remains unadvertised. No CNI, no image operations.
//!
//! `config.rs` captures and validates the CRI runtime configuration once at
//! server start (from `daemon::run`, never per RPC): the pause image
//! override `KIRI_CRI_SANDBOX_IMAGE` with the default
//! `registry.k8s.io/pause:3.10.2`. The resolution helper resolves exclusively
//! through Kiri's local image Store — no pull, no annotation parsing — and
//! is reserved for the lifecycle RPCs.
//!
//! `pod.rs` (M2.3a) is the durable persistence/recovery foundation:
//! `sandboxes.json` (atomic tmp+rename save, corruption salvage, exactly
//! like containers.json and volumes.json), `PodSandboxRecord` +
//! `ContainerRecord` with stable opaque CRI ids, the durable lifecycle
//! state machine (`CREATING → READY → STOPPING → STOPPED → REMOVING →
//! REMOVED`, terminal tombstones preserved), and a one-time recovery pass in
//! `server.rs::serve_until_shutdown` (before the listener accepts
//! requests). The lifecycle RPCs land at M2.3b/c/d.
//!
//! Design: `docs/native-cri/architecture.md` §3.2 (sandbox model), §4 (server/
//! lifecycle/socket) and §4.8 (startup sequence), §4.6 (readiness reporting),
//! `docs/native-cri/rpc-coverage.md` (RPC matrix),
//! `docs/native-cri/implementation-roadmap.md` §M2.2/M2.3 (acceptance criteria).
//!
//! # Proto source and generated definitions
//!
//! The protobuf definitions are generated from the canonical
//! `kubernetes/cri-api` source **`kubernetes-1.37.0`**
//! (`pkg/apis/runtime/v1/api.proto`), checked in at
//! `proto/runtime/v1/api.proto` (package `runtime.v1`).
//!
//! The generated Rust code in `generated/runtime.v1.rs` is **checked in** (not
//! generated at build time), so `cargo build -p kiri` never needs `protoc`.
//! It is regenerated only when the pinned proto source changes, with:
//!
//! ```text
//! cargo xtask cri-proto     # needs `protoc` on PATH; requires xtask to build
//! ```
//!
//! Same proto source + same `tonic-prost-build` version => same generated
//! file. Regeneration is documented here because the checked-in definitions
//! exist precisely to make builds reproducible offline and to keep the
//! daemon — including the degraded-storage path and every other consumer of
//! `daemon/mod.rs::run` — from needing `protoc` on PATH.

pub(crate) mod config;
pub(crate) mod generated;
pub(crate) mod image;
pub(crate) mod pod;
pub(crate) mod runtime;
pub(crate) mod server;
