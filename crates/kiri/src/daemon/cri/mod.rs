//! Native Kubernetes CRI v1 gRPC server (`daemon/cri/`).
//!
//! M2.2 + M2.3a + M2.3b + M2.3c + M2.3d scope — **gRPC foundation, the durable
//! sandbox persistence/recovery foundation, the five PodSandbox lifecycle
//! RPCs, the six workload-container lifecycle RPCs, and CRI mount-option
//! translation/enforcement** (`mounts.rs`; `RuntimeFeatures.mount_options`
//! is advertised). The two CRI services are registered on a dedicated
//! Tokio thread (`server.rs`).
//! Implemented: the three lightweight RPCs
//! (`RuntimeService/Version`, `RuntimeService/RuntimeConfig`,
//! `RuntimeService/Status`), the five PodSandbox lifecycle RPCs
//! (`RunPodSandbox`, `StopPodSandbox`, `RemovePodSandbox`,
//! `PodSandboxStatus`, `ListPodSandbox`) and the six workload-container
//! RPCs (`CreateContainer`, `StartContainer`, `StopContainer`,
//! `RemoveContainer`, `ContainerStatus`, `ListContainers`), the six
//! ImageService RPCs (`ListImages`, `StreamImages`, `ImageStatus`,
//! `ImageFsInfo`, `PullImage`, `RemoveImage` in `image.rs`), and the
//! M2.5c observability RPCs (`ReopenContainerLog` in `containers.rs`;
//! `ContainerStats`, `ListContainerStats`, `PodSandboxStats`,
//! `ListPodSandboxStats` in `stats.rs`, with the CRI log tee in
//! `logfile.rs` driven by `Spec.cri_log_path`). Everything else returns
//! `tonic::Status::unimplemented`.
//! `cni.rs` (M2.4) is the native CNI discovery/executor; RunPodSandbox
//! runs CNI ADD against the pause netns before READY (lifecycle.rs).
//! `checkpoint.rs` (M2.13) is the checkpoint artifact foundation: the
//! versioned manifest types, structural/compatibility validation and
//! registry-state model of `docs/native-cri/checkpoint-artifact-format.md`,
//! with the pure eligibility evaluator in `checkpoint_eligibility.rs`.
//! M2.14 added the admission gate, the crash-safe registry and the CRIU
//! prober; M2.15 wires forensic `CheckpointContainer` capture
//! (`checkpoint_capture.rs` + the agent-side capture in `kiri-init`):
//! `CheckpointPod`/`RestorePod` remain `Unimplemented`.
//!
//! `config.rs` captures and validates the CRI runtime configuration once at
//! server start (from `daemon::run`, never per RPC): the pause image
//! override `KIRI_CRI_SANDBOX_IMAGE` with the default
//! `registry.k8s.io/pause:3.10.2`. The resolution helper resolves exclusively
//! through Kiri's local image Store — no pull, no annotation parsing — and
//! backs the RunPodSandbox handler.
//!
//! `pod.rs` (M2.3a/c1) is the durable persistence/recovery foundation:
//! `sandboxes.json` (atomic tmp+rename save, corruption salvage, exactly
//! like containers.json and volumes.json), `PodSandboxRecord` +
//! `ContainerRecord` (workload records inside the sandbox record) with
//! stable opaque CRI ids, the durable lifecycle state machine (sandbox:
//! `CREATING → READY → STOPPING → STOPPED → REMOVING → REMOVED`; workload:
//! `CREATING → CREATED → STARTING → RUNNING → STOPPING → EXITED →
//! REMOVING → REMOVED`, terminal tombstones preserved), and a one-time
//! recovery pass in `server.rs::serve_until_shutdown` (before the listener
//! accepts requests). `lifecycle.rs` (M2.3b) is the thin adapter over that
//! foundation and the Engine: it validates the request, reserves the stable
//! opaque CRI id, resolves + creates + starts the pause container (isolation
//! or host networking, both through the same Engine path) and persists the
//! Engine id + READY transition immediately after a successful start.
//! `containers.rs` (M2.3c) is the workload-container adapter over the same
//! foundation: it validates the request, reserves the stable opaque CRI id,
//! and persists the reservation record (state CREATING) before the Engine is
//! touched, then creates the workload container (never started — start is
//! the separate `StartContainer` RPC) and persists the Engine id + CREATED
//! transition immediately after a successful create. The remaining
//! workload RPCs cover start/stop/remove/status/list; `StopPodSandbox` and
//! `RemovePodSandbox` handle their dependent workloads before the pause.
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

// M2.13 foundation: exercised by unit tests, consumed by the capture
// milestone; nothing calls it yet, so the dead-code lint would be noise.
#[allow(dead_code)]
pub(crate) mod checkpoint;
#[allow(dead_code)]
pub(crate) mod checkpoint_eligibility;
#[allow(dead_code)]
pub(crate) mod checkpoint_prober;
pub(crate) mod checkpoint_capture;
#[allow(dead_code)]
pub(crate) mod checkpoint_prepare;
#[allow(dead_code)]
pub(crate) mod checkpoint_registry;
pub(crate) mod checkpoint_recovery;
pub(crate) mod checkpoint_restore;
pub(crate) mod cni;
pub(crate) mod config;
pub(crate) mod containers;
pub(crate) mod events;
pub(crate) mod generated;
pub(crate) mod image;
pub(crate) mod lifecycle;
pub(crate) mod metrics;
pub(crate) mod mounts;
pub(crate) mod pod;
pub(crate) mod portforward;
pub(crate) mod remotecommand;
pub(crate) mod runtime;
pub(crate) mod server;
pub(crate) mod spdy;
pub(crate) mod stats;
pub(crate) mod streaming;
