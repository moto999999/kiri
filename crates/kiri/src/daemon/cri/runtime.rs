//! `RuntimeService` handlers — M2.2 scope.
//!
//! Implemented: Version, RuntimeConfig, Status (M2.2), the five PodSandbox
//! lifecycle RPCs (M2.3b), the six workload-container lifecycle RPCs
//! (M2.3c: CreateContainer, StartContainer, StopContainer, RemoveContainer,
//! ContainerStatus, ListContainers) and the M2.5c observability RPCs
//! (ReopenContainerLog, ContainerStats, ListContainerStats,
//! PodSandboxStats, ListPodSandboxStats — handlers in `containers.rs`
//! and `stats.rs`, delegated below). Every other RPC is
//! `tonic::Status::unimplemented` via the generated default stubs
//! (`generate_default_stubs(true)`, checked in at `generated/runtime.v1.rs`).
//!
//! Semantics (approved design, `docs/native-cri/rpc-coverage.md`,
//! `docs/native-cri/architecture.md` §4.6):
//! - Version: `version="0.1.0"` (kubelet pins exactly this),
//!   `runtime_name="Kiri"`, `runtime_version` = Kiri build semver,
//!   `runtime_api_version="v1"` — never the Kubernetes release.
//! - RuntimeConfig: `LinuxRuntimeConfiguration.cgroup_driver == CGROUPFS` —
//!   the driver Kiri actually enforces (verified live via `/info`), never
//!   SYSTEMD and never derived from the kubelet's config.
//! - Status: conditions derived from actual subsystem state — RuntimeReady
//!   (engine booted, storage readable, containers.json not damaged) and
//!   NetworkReady (false at M2.2: no CNI; never true because the daemon
//!   started). Never hardcoded true. `info` is empty unless Verbose.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tonic::{Request, Response, Status};

use crate::daemon::cri::cni::{CniError, CniExecutor, CniUsableInfo};
use crate::daemon::cri::config::CriConfig;
use crate::daemon::cri::generated::runtime_v1::*;
use crate::daemon::cri::pod::PodSandboxStore;
use crate::daemon::engine::Engine;

/// The `RuntimeReady` condition, derived from the engine's actual state —
/// storage is readable and the container list is not damaged. Split out from
/// the RPC `status` so every variant is unit-testable without a read-only
/// fixture filesystem.
fn runtime_ready_condition(
    storage_readonly: Option<String>,
    damage: &[String],
) -> RuntimeCondition {
    if let Some(message) = storage_readonly {
        RuntimeCondition {
            r#type: "RuntimeReady".into(),
            status: false,
            reason: "StorageReadonly".into(),
            message,
        }
    } else if !damage.is_empty() {
        RuntimeCondition {
            r#type: "RuntimeReady".into(),
            status: false,
            reason: "RecordsDamaged".into(),
            message: damage.join("; "),
        }
    } else {
        RuntimeCondition {
            r#type: "RuntimeReady".into(),
            status: true,
            reason: "EngineReady".into(),
            message: "engine booted and the data directory is readable".into(),
        }
    }
}

/// The `NetworkReady` condition (M2.4), derived from a *live* CNI
/// usability check (`CniExecutor::check_usable`: a network configuration
/// is selected, every plugin binary is present and executable, and
/// every plugin answers `CNI_COMMAND=VERSION`). True only when plugin
/// execution is demonstrably usable right now — never merely because a
/// configuration file exists, and never on platforms without Linux host
/// pid/netns semantics (pause pids there are guest pids whose netns the
/// host cannot enter).
fn network_ready_condition(usable: &Result<CniUsableInfo, CniError>) -> RuntimeCondition {
    if !cfg!(target_os = "linux") {
        return RuntimeCondition {
            r#type: "NetworkReady".into(),
            status: false,
            reason: "CniUnsupportedPlatform".into(),
            message: "native CNI requires Linux host pid/netns semantics".into(),
        };
    }
    match usable {
        Ok(info) => RuntimeCondition {
            r#type: "NetworkReady".into(),
            status: true,
            reason: "CniReady".into(),
            message: format!(
                "CNI network {:?} ({}) is usable: plugins {}",
                info.network_name,
                info.source_path.display(),
                info.plugin_types.join(", ")
            ),
        },
        Err(e) => {
            let (reason, message) = match e {
                CniError::NoConfig { .. } => (
                    "CniNotConfigured",
                    format!("no CNI network configuration is selected: {e}"),
                ),
                CniError::InvalidConfig { .. } => (
                    "CniConfigInvalid",
                    format!("selected CNI configuration is invalid: {e}"),
                ),
                CniError::PluginMissing { .. } | CniError::PluginNotExecutable { .. } => (
                    "CniPluginUnavailable",
                    format!("a required CNI plugin binary is unavailable: {e}"),
                ),
                _ => (
                    "CniPluginCheckFailed",
                    format!("CNI plugins did not prove usable: {e}"),
                ),
            };
            RuntimeCondition {
                r#type: "NetworkReady".into(),
                status: false,
                reason: reason.into(),
                message,
            }
        }
    }
}

pub(crate) struct RuntimeServiceImpl {
    engine: Arc<Engine>,
    // Captured and validated once in `daemon::run`, never re-read per RPC.
    // The M2.3b lifecycle RPCs resolve the pause image through this
    // (`resolve_sandbox_image`); the M2.3c create-container path will
    // resolve the workload image the same way.
    config: CriConfig,
    // Durable CRI sandbox records (M2.3a). The Status handler reports the
    // load-time damage as part of RuntimeReady; the lifecycle RPCs in M2.3b
    // and M2.3c mutate it through the same lock.
    pod_store: Arc<Mutex<PodSandboxStore>>,
    // One-time diagnostics from the startup recovery pass, reported in
    // verbose status info so a crash recovery is visible without logs.
    recovery_diagnostics: Vec<String>,
    // Native CNI executor (M2.4), built once from the captured config.
    // Stateless; every call is synchronous work done in spawn_blocking.
    cni: Arc<CniExecutor>,
    // Resolves a pause pid to its network namespace path on this host.
    // Production: /proc/<pid>/ns/net (Linux host pid semantics — see
    // engine.rs `Container.pid`). Tests substitute a temp/resolvable path
    // because the fake-start seam has no real pause process.
    netns_resolver: Arc<dyn Fn(u32) -> PathBuf + Send + Sync>,
    // Per-sandbox coordination locks, keyed by stable CRI sandbox id. A
    // put-then-lock dance before any lifecycle state mutation, held across
    // the whole RPC's engine work — unrelated sandboxes stay independent.
    sandbox_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    // How one container's raw usage sample is collected (M2.5c):
    // production is `Engine::stats` (the guest cgroup/netns sample);
    // tests substitute a fixed sample, the same injection seam the
    // netns resolver above uses. Always called in `spawn_blocking`.
    stats_fn: Arc<
        dyn Fn(&Engine, &str) -> Result<kiri_proto::ContainerStats, crate::daemon::engine::Error>
            + Send
            + Sync,
    >,
    // Last pod_cidr from UpdateRuntimeConfig (M2.6e): kubelet pushes
    // it during node-status sync; recorded for honest verbose status
    // reporting. CNI configuration stays file-driven (flannel owns
    // the subnet allocation), so this never drives plugin config.
    pod_cidr: Mutex<Option<String>>,
    // CRI HTTP streaming sessions (M2.7b): the Exec/Attach/PortForward
    // RPCs mint one-time capability-token sessions here; the HTTP
    // streaming server in `server.rs` shares the same manager. Wired
    // by `with_streaming` at server start; `None` base URL (unit-test
    // impls that never start the HTTP server) makes those RPCs fail
    // honestly instead of returning an unreachable URL.
    streaming: Arc<crate::daemon::cri::streaming::SessionManager>,
    stream_base_url: Option<String>,
    // CRI container-event bus (M2.7e): lifecycle transitions publish
    // here; GetContainerEvents subscribers fan out from it.
    events: Arc<crate::daemon::cri::events::ContainerEventBus>,
}

impl std::fmt::Debug for RuntimeServiceImpl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeServiceImpl")
            .field("engine", &self.engine)
            .field("config", &self.config)
            .field("cni", &self.cni)
            .finish_non_exhaustive()
    }
}

impl RuntimeServiceImpl {
    pub(crate) fn new(
        engine: Arc<Engine>,
        config: CriConfig,
        pod_store: Arc<Mutex<PodSandboxStore>>,
        recovery_diagnostics: Vec<String>,
    ) -> Self {
        Self::with_netns_resolver(
            engine,
            config,
            pod_store,
            recovery_diagnostics,
            Arc::new(|pid| PathBuf::from(format!("/proc/{pid}/ns/net"))),
        )
    }

    /// Like `new`, with an explicit pause-pid → netns-path resolver
    /// (tests; production uses `new`'s /proc default).
    pub(crate) fn with_netns_resolver(
        engine: Arc<Engine>,
        config: CriConfig,
        pod_store: Arc<Mutex<PodSandboxStore>>,
        recovery_diagnostics: Vec<String>,
        netns_resolver: Arc<dyn Fn(u32) -> PathBuf + Send + Sync>,
    ) -> Self {
        let cni = Arc::new(config.cni_executor());
        Self {
            engine,
            config,
            pod_store,
            recovery_diagnostics,
            cni,
            netns_resolver,
            sandbox_locks: Mutex::new(HashMap::new()),
            stats_fn: Arc::new(|engine, id| engine.stats(id).map(|(_, _, s)| s)),
            pod_cidr: Mutex::new(None),
            streaming: Arc::new(crate::daemon::cri::streaming::SessionManager::new()),
            stream_base_url: None,
            events: Arc::new(crate::daemon::cri::events::ContainerEventBus::new()),
        }
    }

    /// Wires the HTTP streaming server's session manager and the
    /// advertised base URL (`http://host:port`, no trailing slash) —
    /// called once by `server.rs` after the listener is bound, so the
    /// port in returned URLs is the real one.
    pub(crate) fn with_streaming(
        mut self,
        streaming: Arc<crate::daemon::cri::streaming::SessionManager>,
        stream_base_url: Option<String>,
    ) -> Self {
        self.streaming = streaming;
        self.stream_base_url = stream_base_url;
        self
    }

    /// The streaming session manager shared with the HTTP server.
    pub(crate) fn streaming(&self) -> Arc<crate::daemon::cri::streaming::SessionManager> {
        self.streaming.clone()
    }

    /// The container-event bus shared with `GetContainerEvents`.
    pub(crate) fn container_events(&self) -> Arc<crate::daemon::cri::events::ContainerEventBus> {
        self.events.clone()
    }

    /// Builds the dialable URL for a minted session token. The token
    /// is a capability: callers must not log the returned URL.
    pub(crate) fn streaming_url(
        &self,
        kind: &crate::daemon::cri::streaming::SessionKind,
        token: &str,
    ) -> Option<String> {
        self.stream_base_url
            .as_ref()
            .map(|base| format!("{base}/{}/{token}", kind.path_segment()))
    }

    /// Substitutes the container-stats sampler (tests; production uses
    /// `Engine::stats`). Mirrors `with_netns_resolver`'s seam.
    pub(crate) fn with_stats_fn(
        mut self,
        stats_fn: Arc<
            dyn Fn(
                    &Engine,
                    &str,
                )
                    -> Result<kiri_proto::ContainerStats, crate::daemon::engine::Error>
                + Send
                + Sync,
        >,
    ) -> Self {
        self.stats_fn = stats_fn;
        self
    }

    /// The container-stats sampler (M2.5c).
    pub(crate) fn stats_fn(
        &self,
    ) -> Arc<
        dyn Fn(&Engine, &str) -> Result<kiri_proto::ContainerStats, crate::daemon::engine::Error>
            + Send
            + Sync,
    > {
        self.stats_fn.clone()
    }

    /// The native CNI executor (M2.4).
    pub(crate) fn cni_executor(&self) -> Arc<CniExecutor> {
        self.cni.clone()
    }

    /// The netns path for a pause pid, per the configured resolver.
    pub(crate) fn netns_path_for_pid(&self, pid: u32) -> PathBuf {
        (self.netns_resolver)(pid)
    }

    /// The Engine, shared with the lifecycle handlers.
    pub(crate) fn engine(&self) -> Arc<Engine> {
        self.engine.clone()
    }

    /// The captured CRI configuration (pause image), read-only.
    pub(crate) fn config(&self) -> &CriConfig {
        &self.config
    }

    /// The durable sandbox store, mounted behind a lock shared with the
    /// lifecycle handlers.
    pub(crate) fn pod_store(&self) -> &Arc<Mutex<PodSandboxStore>> {
        &self.pod_store
    }

    /// The per-sandbox coordination lock for `sandbox_id` — unrelated
    /// sandboxes stay independent, and concurrent callers of the same
    /// sandbox serialize. Held across the whole RPC's engine work (never
    /// across the global store mutex, which is only held briefly to
    /// persist intent/results).
    pub(crate) fn sandbox_lock(&self, sandbox_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.sandbox_locks
            .lock()
            .map(|mut locks| {
                locks
                    .entry(sandbox_id.to_string())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                    .clone()
            })
            .unwrap_or_else(|e| {
                // A poisoned lock map is unrecoverable: the caller will see
                // the honest internal error from the lock, not a silent one.
                panic!("sandbox lock map poisoned: {e}")
            })
    }
}

#[tonic::async_trait]
impl runtime_service_server::RuntimeService for RuntimeServiceImpl {
    async fn version(
        &self,
        _request: Request<VersionRequest>,
    ) -> Result<Response<VersionResponse>, Status> {
        Ok(Response::new(VersionResponse {
            version: "0.1.0".into(),
            runtime_name: "Kiri".into(),
            runtime_version: env!("CARGO_PKG_VERSION").into(),
            runtime_api_version: "v1".into(),
        }))
    }

    async fn runtime_config(
        &self,
        _request: Request<RuntimeConfigRequest>,
    ) -> Result<Response<RuntimeConfigResponse>, Status> {
        Ok(Response::new(RuntimeConfigResponse {
            linux: Some(LinuxRuntimeConfiguration {
                cgroup_driver: CgroupDriver::Cgroupfs as i32,
            }),
        }))
    }

    /// `UpdateRuntimeConfig` (M2.6e): kubelet pushes the node pod CIDR
    /// here during node-status sync (and retries forever while it
    /// fails — observed in-VM every 10s). The CIDR is validated,
    /// recorded and reported in verbose Status; CNI configuration
    /// stays file-driven (flannel owns subnet allocation from its
    /// own files), so the value never drives plugin config. An
    /// absent/empty network config is an accepted no-op.
    async fn update_runtime_config(
        &self,
        request: Request<UpdateRuntimeConfigRequest>,
    ) -> Result<Response<UpdateRuntimeConfigResponse>, Status> {
        let req = request.into_inner();
        let pod_cidr = req
            .runtime_config
            .and_then(|c| c.network_config)
            .map(|n| n.pod_cidr.trim().to_string())
            .unwrap_or_default();
        if pod_cidr.is_empty() {
            return Ok(Response::new(UpdateRuntimeConfigResponse {}));
        }
        let valid = pod_cidr.split_once('/').is_some_and(|(addr, prefix)| {
            let addr_ok = addr.parse::<std::net::IpAddr>().is_ok();
            let prefix_ok = prefix
                .parse::<u32>()
                .is_ok_and(|p| p <= if addr.contains(':') { 128 } else { 32 });
            addr_ok && prefix_ok
        });
        if !valid {
            return Err(Status::invalid_argument(format!(
                "invalid pod_cidr {pod_cidr:?}: expected <ip>/<prefix-len>"
            )));
        }
        *self
            .pod_cidr
            .lock()
            .map_err(|e| Status::internal(format!("pod_cidr probe failed: {e}")))? = Some(pod_cidr);
        Ok(Response::new(UpdateRuntimeConfigResponse {}))
    }

    /// `UpdatePodSandboxResources` (M2.6e): best-effort sandbox
    /// resource update (pod resize). Validated like creation and
    /// persisted onto the durable record (recorded-never-applied,
    /// same stance as creation-time sandbox resources — no pod
    /// cgroup exists); unknown/removed sandboxes are `NotFound`.
    async fn update_pod_sandbox_resources(
        &self,
        request: Request<UpdatePodSandboxResourcesRequest>,
    ) -> Result<Response<UpdatePodSandboxResourcesResponse>, Status> {
        let req = request.into_inner();
        let sandbox_id = req.pod_sandbox_id.trim().to_string();
        if sandbox_id.is_empty() {
            return Err(Status::invalid_argument("pod_sandbox_id is required"));
        }
        let overhead = match &req.overhead {
            Some(r) => Some(crate::daemon::cri::lifecycle::validate_sandbox_resources(
                r,
            )?),
            None => None,
        };
        let resources = match &req.resources {
            Some(r) => Some(crate::daemon::cri::lifecycle::validate_sandbox_resources(
                r,
            )?),
            None => None,
        };
        let lock = self.sandbox_lock(&sandbox_id);
        let _guard = lock.lock().await;
        let mut store = self
            .pod_store()
            .lock()
            .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
        let exists = store
            .get(&sandbox_id)
            .is_some_and(|s| s.state != crate::daemon::cri::pod::RecordState::Removed);
        if !exists {
            return Err(Status::not_found(format!(
                "no such pod sandbox {sandbox_id}"
            )));
        }
        store
            .with_sandbox(&sandbox_id, |s| {
                if overhead.is_some() {
                    s.overhead = overhead.clone();
                }
                if resources.is_some() {
                    s.resources = resources.clone();
                }
            })
            .map_err(|e| Status::internal(format!("updating sandbox resources failed: {e}")))?;
        Ok(Response::new(UpdatePodSandboxResourcesResponse {}))
    }

    async fn status(
        &self,
        request: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        let verbose = request.get_ref().verbose;
        // Engine calls go through `spawn_blocking` so the async loop never
        // blocks on a lock or an I/O-bound engine probe (approved pattern,
        // `architecture.md` §4.4.2).
        let engine = self.engine.clone();
        let cni_executor = self.cni.clone();
        let (storage, damage, cni_usable) = tokio::task::spawn_blocking(move || {
            (
                engine.storage_readonly(),
                engine.records_damage(),
                // Live check (M2.4): discovery + binary validation +
                // VERSION execution per plugin, re-derived on every
                // Status call — never stale startup state.
                cni_executor.check_usable(),
            )
        })
        .await
        .map_err(|e| Status::internal(format!("engine status probe failed: {e}")))?;

        // The durable CRI sandbox records join the same RuntimeReady
        // condition as containers.json damage: anything that makes the
        // data directory untrustworthy must not be reported as ready.
        let pod_damage = self
            .pod_store
            .lock()
            .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?
            .records_damage();
        let damage: Vec<String> = damage.into_iter().chain(pod_damage).collect();

        let runtime_ready = runtime_ready_condition(storage, &damage);
        let network_ready = network_ready_condition(&cni_usable);

        let info: HashMap<String, String> = if verbose {
            // Verbose is the only case where info is populated (approved
            // semantics, `architecture.md` §4.6). Actual values only.
            let mut info = [
                ("runtime_name".to_string(), "Kiri".to_string()),
                (
                    "runtime_version".to_string(),
                    env!("CARGO_PKG_VERSION").to_string(),
                ),
                ("runtime_api_version".to_string(), "v1".to_string()),
                ("cgroup_driver".to_string(), "CGROUPFS".to_string()),
            ]
            .into_iter()
            .collect::<HashMap<String, String>>();
            if let Ok(Some(pod_cidr)) = self.pod_cidr.lock().map(|g| g.clone()) {
                info.insert("pod_cidr".to_string(), pod_cidr);
            }
            // CNI diagnostics from the same live check (M2.4): actual
            // values only — the selected network, effective search
            // dirs, and the reason the network is not ready, if so.
            match &cni_usable {
                Ok(usable) => {
                    info.insert(
                        "cni".to_string(),
                        format!(
                            "ready:{}:{}",
                            usable.network_name,
                            usable.plugin_types.join(",")
                        ),
                    );
                    info.insert("cni_network".to_string(), usable.network_name.clone());
                    info.insert(
                        "cni_conf".to_string(),
                        usable.source_path.display().to_string(),
                    );
                    if !usable.invalid_files.is_empty() {
                        info.insert(
                            "cni_invalid_files".to_string(),
                            usable
                                .invalid_files
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect::<Vec<_>>()
                                .join(","),
                        );
                    }
                }
                Err(e) => {
                    info.insert("cni".to_string(), format!("not-ready:{e}"));
                }
            }
            info.insert(
                "cni_conf_dirs".to_string(),
                self.config
                    .cni_conf_dirs()
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(":"),
            );
            info.insert(
                "cni_bin_dirs".to_string(),
                self.config
                    .cni_bin_dirs()
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(":"),
            );
            if !self.recovery_diagnostics.is_empty() {
                info.insert(
                    "sandbox_recovery".to_string(),
                    self.recovery_diagnostics.join("; "),
                );
            }
            info
        } else {
            HashMap::new()
        };

        Ok(Response::new(StatusResponse {
            status: Some(RuntimeStatus {
                conditions: vec![runtime_ready, network_ready],
            }),
            info,
            runtime_handlers: vec![RuntimeHandler {
                name: String::new(),
                features: Some(RuntimeHandlerFeatures {
                    recursive_read_only_mounts: false,
                    user_namespaces: false,
                }),
            }],
            features: Some(RuntimeFeatures {
                supplemental_groups_policy: false,
                user_namespaces_host_network: false,
                // Advertised since M2.3d: the CRI CreateContainer path
                // translates `Mount.mount_options` (`cri/mounts.rs`) into
                // Engine mount-line flags, and the Linux agent enforces
                // them on the real bind-mount remount (`noexec`/`nodev`/
                // `nosuid` via `mount_setattr`/remount in
                // `kiri-init`'s `apply_mount_labeled`; a failed enforcement
                // fails the start). Proven by the agent's user-namespace
                // enforcement test asserting kernel mountinfo + a refused
                // exec on a `noexec` bind.
                mount_options: true,
            }),
        }))
    }

    async fn run_pod_sandbox(
        &self,
        request: Request<RunPodSandboxRequest>,
    ) -> Result<Response<RunPodSandboxResponse>, Status> {
        self.run_pod_sandbox(request.into_inner()).await
    }

    async fn stop_pod_sandbox(
        &self,
        request: Request<StopPodSandboxRequest>,
    ) -> Result<Response<StopPodSandboxResponse>, Status> {
        self.stop_pod_sandbox(request.into_inner()).await
    }

    async fn remove_pod_sandbox(
        &self,
        request: Request<RemovePodSandboxRequest>,
    ) -> Result<Response<RemovePodSandboxResponse>, Status> {
        self.remove_pod_sandbox(request.into_inner()).await
    }

    async fn pod_sandbox_status(
        &self,
        request: Request<PodSandboxStatusRequest>,
    ) -> Result<Response<PodSandboxStatusResponse>, Status> {
        self.pod_sandbox_status(request.into_inner()).await
    }

    async fn list_pod_sandbox(
        &self,
        request: Request<ListPodSandboxRequest>,
    ) -> Result<Response<ListPodSandboxResponse>, Status> {
        self.list_pod_sandbox(request.into_inner()).await
    }

    async fn create_container(
        &self,
        request: Request<CreateContainerRequest>,
    ) -> Result<Response<CreateContainerResponse>, Status> {
        self.create_container(request.into_inner()).await
    }

    async fn start_container(
        &self,
        request: Request<StartContainerRequest>,
    ) -> Result<Response<StartContainerResponse>, Status> {
        self.start_container(request.into_inner()).await
    }

    async fn stop_container(
        &self,
        request: Request<StopContainerRequest>,
    ) -> Result<Response<StopContainerResponse>, Status> {
        self.stop_container(request.into_inner()).await
    }

    async fn remove_container(
        &self,
        request: Request<RemoveContainerRequest>,
    ) -> Result<Response<RemoveContainerResponse>, Status> {
        self.remove_container(request.into_inner()).await
    }

    async fn container_status(
        &self,
        request: Request<ContainerStatusRequest>,
    ) -> Result<Response<ContainerStatusResponse>, Status> {
        self.container_status(request.into_inner()).await
    }

    async fn list_containers(
        &self,
        request: Request<ListContainersRequest>,
    ) -> Result<Response<ListContainersResponse>, Status> {
        self.list_containers(request.into_inner()).await
    }

    async fn reopen_container_log(
        &self,
        request: Request<ReopenContainerLogRequest>,
    ) -> Result<Response<ReopenContainerLogResponse>, Status> {
        self.reopen_container_log(request.into_inner()).await
    }

    async fn exec_sync(
        &self,
        request: Request<ExecSyncRequest>,
    ) -> Result<Response<ExecSyncResponse>, Status> {
        self.exec_sync(request.into_inner()).await
    }

    /// `CheckpointContainer` (M2.15): forensic capture. The caller's
    /// gRPC deadline (the `grpc-timeout` header) bounds the capture
    /// alongside the request's own `timeout` field.
    async fn checkpoint_container(
        &self,
        request: Request<CheckpointContainerRequest>,
    ) -> Result<Response<CheckpointContainerResponse>, Status> {
        let grpc_timeout = request
            .metadata()
            .get("grpc-timeout")
            .and_then(|v| v.to_str().ok())
            .and_then(crate::daemon::cri::checkpoint_capture::parse_grpc_timeout_header);
        self.checkpoint_container(request.into_inner(), grpc_timeout)
            .await
    }

    async fn exec(&self, request: Request<ExecRequest>) -> Result<Response<ExecResponse>, Status> {
        self.exec(request.into_inner()).await
    }

    async fn attach(
        &self,
        request: Request<AttachRequest>,
    ) -> Result<Response<AttachResponse>, Status> {
        self.attach(request.into_inner()).await
    }

    async fn port_forward(
        &self,
        request: Request<PortForwardRequest>,
    ) -> Result<Response<PortForwardResponse>, Status> {
        self.port_forward(request.into_inner()).await
    }

    async fn get_container_events(
        &self,
        request: Request<GetEventsRequest>,
    ) -> Result<Response<tonic::codegen::BoxStream<ContainerEventResponse>>, Status> {
        self.get_container_events(request.into_inner()).await
    }

    async fn stream_containers(
        &self,
        request: Request<StreamContainersRequest>,
    ) -> Result<Response<tonic::codegen::BoxStream<StreamContainersResponse>>, Status> {
        self.stream_containers(request.into_inner()).await
    }

    async fn stream_pod_sandboxes(
        &self,
        request: Request<StreamPodSandboxesRequest>,
    ) -> Result<Response<tonic::codegen::BoxStream<StreamPodSandboxesResponse>>, Status> {
        self.stream_pod_sandboxes(request.into_inner()).await
    }

    async fn update_container_resources(
        &self,
        request: Request<UpdateContainerResourcesRequest>,
    ) -> Result<Response<UpdateContainerResourcesResponse>, Status> {
        self.update_container_resources(request.into_inner()).await
    }

    async fn container_stats(
        &self,
        request: Request<ContainerStatsRequest>,
    ) -> Result<Response<ContainerStatsResponse>, Status> {
        self.container_stats(request.into_inner()).await
    }

    async fn list_container_stats(
        &self,
        request: Request<ListContainerStatsRequest>,
    ) -> Result<Response<ListContainerStatsResponse>, Status> {
        self.list_container_stats(request.into_inner()).await
    }

    async fn stream_container_stats(
        &self,
        request: Request<StreamContainerStatsRequest>,
    ) -> Result<Response<tonic::codegen::BoxStream<StreamContainerStatsResponse>>, Status> {
        self.stream_container_stats(request.into_inner()).await
    }

    async fn pod_sandbox_stats(
        &self,
        request: Request<PodSandboxStatsRequest>,
    ) -> Result<Response<PodSandboxStatsResponse>, Status> {
        self.pod_sandbox_stats(request.into_inner()).await
    }

    async fn list_pod_sandbox_stats(
        &self,
        request: Request<ListPodSandboxStatsRequest>,
    ) -> Result<Response<ListPodSandboxStatsResponse>, Status> {
        self.list_pod_sandbox_stats(request.into_inner()).await
    }

    async fn stream_pod_sandbox_stats(
        &self,
        request: Request<StreamPodSandboxStatsRequest>,
    ) -> Result<Response<tonic::codegen::BoxStream<StreamPodSandboxStatsResponse>>, Status> {
        self.stream_pod_sandbox_stats(request.into_inner()).await
    }

    async fn list_metric_descriptors(
        &self,
        request: Request<ListMetricDescriptorsRequest>,
    ) -> Result<Response<ListMetricDescriptorsResponse>, Status> {
        self.list_metric_descriptors(request.into_inner()).await
    }

    async fn list_pod_sandbox_metrics(
        &self,
        request: Request<ListPodSandboxMetricsRequest>,
    ) -> Result<Response<ListPodSandboxMetricsResponse>, Status> {
        self.list_pod_sandbox_metrics(request.into_inner()).await
    }

    async fn stream_pod_sandbox_metrics(
        &self,
        request: Request<StreamPodSandboxMetricsRequest>,
    ) -> Result<Response<tonic::codegen::BoxStream<StreamPodSandboxMetricsResponse>>, Status> {
        self.stream_pod_sandbox_metrics(request.into_inner()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::generated::runtime_v1::runtime_service_server::RuntimeService;
    use crate::daemon::engine::boot_without_vm;

    fn default_config() -> CriConfig {
        CriConfig::from_value("").unwrap()
    }

    fn engine_fixture(name: &str) -> (std::path::PathBuf, Arc<Engine>) {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-runtime-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::create_dir_all(&root);
        let engine = boot_without_vm(&root);
        (root, engine)
    }

    /// The M2.3a wiring: an impl over a freshly-loaded (empty) durable pod
    /// store and no recovery diagnostics. M2.4: CNI dirs point at empty
    /// temp dirs so NetworkReady is deterministically false regardless
    /// of what the host has installed.
    fn test_impl(root: &std::path::Path, engine: Arc<Engine>) -> RuntimeServiceImpl {
        test_impl_with_cni(root, engine, root.join("cni/net.d"), root.join("cni/bin"))
    }

    fn test_impl_with_cni(
        root: &std::path::Path,
        engine: Arc<Engine>,
        conf: std::path::PathBuf,
        bin: std::path::PathBuf,
    ) -> RuntimeServiceImpl {
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(root).0));
        let config =
            default_config().with_cni(Some(conf), Some(bin), std::time::Duration::from_secs(5));
        RuntimeServiceImpl::new(engine, config, pod_store, Vec::new())
    }

    /// A one-plugin CNI tree whose plugin answers VERSION (M2.4).
    fn fake_cni_tree(root: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let conf = root.join("cni/net.d");
        let bin = root.join("cni/bin");
        std::fs::create_dir_all(&conf).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let script = "#!/bin/sh\ncase \"$CNI_COMMAND\" in\nVERSION) printf '%s' '{\"cniVersion\":\"1.0.0\",\"supportedVersions\":[\"1.0.0\"]}' ;;\n*) printf '{}' ;;\nesac\n";
        let path = bin.join("flannel");
        std::fs::write(&path, script).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
        std::fs::write(
            conf.join("10-flannel.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"}]}"#,
        )
        .unwrap();
        (conf, bin)
    }

    #[tokio::test]
    async fn version_reports_exact_approved_fields() {
        let (root, engine) = engine_fixture("version");
        let svc = test_impl(&root, engine);
        let resp = svc
            .version(Request::new(VersionRequest {
                version: "0.1.0".into(),
            }))
            .await
            .unwrap();
        let got = resp.get_ref();
        assert_eq!(got.version, "0.1.0");
        assert_eq!(got.runtime_name, "Kiri");
        assert_eq!(got.runtime_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(got.runtime_api_version, "v1");
    }

    #[tokio::test]
    async fn runtime_config_reports_cgroupfs() {
        let (root, engine) = engine_fixture("config");
        let svc = test_impl(&root, engine);
        let resp = svc
            .runtime_config(Request::new(RuntimeConfigRequest {}))
            .await
            .unwrap();
        let got = resp.get_ref();
        let linux = got.linux.as_ref().unwrap();
        assert_eq!(linux.cgroup_driver, CgroupDriver::Cgroupfs as i32);
    }

    #[test]
    fn runtime_ready_condition_maps_actual_state() {
        // Storage read-only wins over any damage message.
        let c = runtime_ready_condition(Some("storage is read-only".into()), &["d1".into()]);
        assert_eq!(c.r#type, "RuntimeReady");
        assert!(!c.status);
        assert_eq!(c.reason, "StorageReadonly");
        assert_eq!(c.message, "storage is read-only");

        // Containers.json damaged, storage fine.
        let c = runtime_ready_condition(None, &["d1".into(), "d2".into()]);
        assert!(!c.status);
        assert_eq!(c.reason, "RecordsDamaged");
        assert_eq!(c.message, "d1; d2");

        // Healthy: engine booted, storage readable, no damage.
        let c = runtime_ready_condition(None, &[]);
        assert!(c.status);
        assert_eq!(c.reason, "EngineReady");
    }

    #[test]
    fn network_ready_is_false_before_cni() {
        let c = network_ready_condition(&Err(CniError::NoConfig {
            searched: vec![std::path::PathBuf::from("/etc/cni/net.d")],
        }));
        assert_eq!(c.r#type, "NetworkReady");
        assert!(!c.status);
        assert_eq!(c.reason, "CniNotConfigured");

        let c = network_ready_condition(&Err(CniError::PluginMissing {
            plugin: "flannel".into(),
            searched: vec![std::path::PathBuf::from("/opt/cni/bin")],
        }));
        assert!(!c.status);
        assert_eq!(c.reason, "CniPluginUnavailable");

        if cfg!(target_os = "linux") {
            let c = network_ready_condition(&Ok(CniUsableInfo {
                network_name: "cbr0".into(),
                source_path: std::path::PathBuf::from("/etc/cni/net.d/10-flannel.conflist"),
                plugin_types: vec!["flannel".into()],
                invalid_files: Vec::new(),
            }));
            assert!(c.status, "usable CNI must report NetworkReady");
            assert_eq!(c.reason, "CniReady");
        }
    }

    #[tokio::test]
    async fn status_network_ready_reflects_live_cni_check() {
        // Usable fake CNI (VERSION answers) -> NetworkReady true.
        let (root, engine) = engine_fixture("status-cni-ready");
        let (conf, bin) = fake_cni_tree(&root);
        let svc = test_impl_with_cni(&root, engine, conf, bin);
        let resp = svc
            .status(Request::new(StatusRequest { verbose: true }))
            .await
            .unwrap();
        let got = resp.get_ref();
        let cond = &got.status.as_ref().unwrap().conditions;
        assert_eq!(cond[1].r#type, "NetworkReady");
        if cfg!(target_os = "linux") {
            assert!(cond[1].status, "{:?}", cond[1]);
            assert_eq!(cond[1].reason, "CniReady");
            assert_eq!(
                got.info.get("cni").map(String::as_str),
                Some("ready:cbr0:flannel")
            );
            assert_eq!(
                got.info.get("cni_network").map(String::as_str),
                Some("cbr0")
            );
        }

        // Same config but the plugin binary is gone -> not ready, named.
        let (root2, engine2) = engine_fixture("status-cni-missing-bin");
        let conf2 = root2.join("cni/net.d");
        let bin2 = root2.join("cni/bin");
        std::fs::create_dir_all(&conf2).unwrap();
        std::fs::create_dir_all(&bin2).unwrap();
        std::fs::write(
            conf2.join("10-flannel.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"}]}"#,
        )
        .unwrap();
        let svc2 = test_impl_with_cni(&root2, engine2, conf2, bin2);
        let resp2 = svc2
            .status(Request::new(StatusRequest { verbose: true }))
            .await
            .unwrap();
        let cond2 = &resp2.get_ref().status.as_ref().unwrap().conditions;
        assert!(!cond2[1].status);
        assert_eq!(cond2[1].reason, "CniPluginUnavailable");
        assert!(
            resp2
                .get_ref()
                .info
                .get("cni")
                .map(String::as_str)
                .unwrap_or_default()
                .starts_with("not-ready:"),
            "{:?}",
            resp2.get_ref().info
        );
        let _ = (root, root2);
    }

    #[tokio::test]
    async fn status_returns_actual_conditions_and_empty_info() {
        let (root, engine) = engine_fixture("status");
        let svc = test_impl(&root, engine);
        let resp = svc
            .status(Request::new(StatusRequest { verbose: false }))
            .await
            .unwrap();
        let got = resp.get_ref();
        let cond = &got.status.as_ref().unwrap().conditions;
        assert_eq!(cond.len(), 2);
        // Fresh temp store: not readonly, not damaged.
        assert_eq!(cond[0].r#type, "RuntimeReady");
        assert!(cond[0].status);
        assert_eq!(cond[0].reason, "EngineReady");
        assert_eq!(cond[1].r#type, "NetworkReady");
        assert!(!cond[1].status);
        assert!(got.info.is_empty());
        let handlers = got.runtime_handlers.as_slice();
        assert_eq!(handlers.len(), 1);
        let features = handlers[0].features.as_ref().unwrap();
        assert!(!features.recursive_read_only_mounts);
        assert!(!features.user_namespaces);
        let feats = got.features.as_ref().unwrap();
        assert!(!feats.supplemental_groups_policy);
        assert!(!feats.user_namespaces_host_network);
        // Advertised since M2.3d: translation + agent enforcement are
        // implemented and tested (see `cri/mounts.rs` and the agent's
        // bind-flag enforcement test).
        assert!(feats.mount_options);
    }

    #[tokio::test]
    async fn status_advertises_mount_options() {
        // `mount_options` is a capability: Kiri advertises it only because
        // the CRI CreateContainer path actually applies the requested OCI
        // words (noexec/nodev/nosuid) to container mounts — translation in
        // `cri/mounts.rs`, enforcement by the Linux agent's bind remount
        // (proven against real kernel mounts in `kiri-init` tests).
        let (root, engine) = engine_fixture("mount-options-capability");
        let svc = test_impl(&root, engine);
        let resp = svc
            .status(Request::new(StatusRequest { verbose: false }))
            .await
            .unwrap();
        let got = resp.get_ref();
        let feats = got.features.as_ref().unwrap();
        assert!(feats.mount_options);
    }

    #[tokio::test]
    async fn status_populates_info_only_when_verbose() {
        let (root, engine) = engine_fixture("verbose");
        let svc = test_impl(&root, engine);
        let resp = svc
            .status(Request::new(StatusRequest { verbose: true }))
            .await
            .unwrap();
        let got = resp.get_ref();
        assert_eq!(
            got.info.get("runtime_name").map(String::as_str),
            Some("Kiri")
        );
        assert_eq!(
            got.info.get("runtime_api_version").map(String::as_str),
            Some("v1")
        );
        assert_eq!(
            got.info.get("runtime_version").map(String::as_str),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            got.info.get("cgroup_driver").map(String::as_str),
            Some("CGROUPFS")
        );
        let cni = got.info.get("cni").map(String::as_str).unwrap_or_default();
        assert!(cni.starts_with("not-ready:"), "{cni}");
        assert!(got.info.contains_key("cni_conf_dirs"));
        assert!(got.info.contains_key("cni_bin_dirs"));
    }

    #[tokio::test]
    async fn update_runtime_config_records_validated_pod_cidr() {
        // M2.6e: kubelet pushes pod_cidr here during node-status sync
        // and retries forever while it fails (in-VM error spam).
        let (root, engine) = engine_fixture("update-runtime-config");
        let svc = test_impl(&root, engine);

        // Absent network config: accepted no-op.
        svc.update_runtime_config(Request::new(UpdateRuntimeConfigRequest {
            runtime_config: None,
        }))
        .await
        .unwrap();
        // Invalid CIDR: rejected, never recorded.
        let err = svc
            .update_runtime_config(Request::new(UpdateRuntimeConfigRequest {
                runtime_config: Some(RuntimeConfig {
                    network_config: Some(NetworkConfig {
                        pod_cidr: "not-a-cidr".into(),
                    }),
                }),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
        // Valid CIDR: accepted and visible in verbose Status info.
        svc.update_runtime_config(Request::new(UpdateRuntimeConfigRequest {
            runtime_config: Some(RuntimeConfig {
                network_config: Some(NetworkConfig {
                    pod_cidr: "10.42.0.0/16".into(),
                }),
            }),
        }))
        .await
        .unwrap();
        let resp = svc
            .status(Request::new(StatusRequest { verbose: true }))
            .await
            .unwrap();
        assert_eq!(
            resp.get_ref().info.get("pod_cidr").map(String::as_str),
            Some("10.42.0.0/16")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn update_pod_sandbox_resources_persists_and_validates() {
        use crate::daemon::cri::pod::{
            CniAttachmentRecord, NamespaceOptionsRecord, PodSandboxRecord, RecordState,
        };
        use std::collections::BTreeMap;
        let (root, engine) = engine_fixture("update-sandbox-resources");
        let svc = test_impl(&root, engine);
        let record = PodSandboxRecord {
            sandbox_id: "sb-update".into(),
            pause_container_id: None,
            metadata_name: "web".into(),
            namespace: "default".into(),
            uid: "uid-1".into(),
            attempt: 0,
            hostname: "web".into(),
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
            namespace_options: Some(NamespaceOptionsRecord {
                network: 0,
                pid: 0,
                ipc: 0,
            }),
            workload_containers: Vec::new(),
            cni: CniAttachmentRecord::default(),
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
        };
        svc.pod_store().lock().unwrap().add_sandbox(record).unwrap();

        // Empty id → InvalidArgument; unknown sandbox → NotFound.
        let err = svc
            .update_pod_sandbox_resources(Request::new(UpdatePodSandboxResourcesRequest {
                pod_sandbox_id: " ".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = svc
            .update_pod_sandbox_resources(Request::new(UpdatePodSandboxResourcesRequest {
                pod_sandbox_id: "no-such".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound, "{err}");

        svc.update_pod_sandbox_resources(Request::new(UpdatePodSandboxResourcesRequest {
            pod_sandbox_id: "sb-update".into(),
            overhead: None,
            resources: Some(LinuxContainerResources {
                cpu_shares: 512,
                memory_limit_in_bytes: 134_217_728,
                ..Default::default()
            }),
        }))
        .await
        .unwrap();
        let stored = svc
            .pod_store()
            .lock()
            .unwrap()
            .get("sb-update")
            .unwrap()
            .clone();
        let resources = stored.resources.expect("resources persisted");
        assert_eq!(resources.cpu_shares, 512);
        assert_eq!(resources.memory_limit_in_bytes, 134_217_728);
        assert!(
            stored.overhead.is_none(),
            "absent overhead leaves the record untouched"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn unsupported_rpc_defaults_to_unimplemented() {
        let (root, engine) = engine_fixture("unimplemented");
        let svc = test_impl(&root, engine);
        // Directly drive a generated default method: every RPC except the
        // implemented ones must be UNIMPLEMENTED via the default stub.
        // ExecSync landed at M2.6e, interactive streaming (Exec/Attach)
        // at M2.7c, and CheckpointContainer at M2.15; CheckpointPod (and
        // restore) stays unimplemented.
        let err = svc
            .checkpoint_pod(Request::new(CheckpointPodRequest {
                pod_sandbox_id: "anything".into(),
                output_path: "/tmp/nowhere".into(),
                container_ids: vec!["anything".into()],
                options: Default::default(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
    }

    #[tokio::test]
    async fn m2_3c_container_rpcs_are_routed() {
        // M2.3c (this slice): all six workload-container lifecycle RPCs are
        // routed through the generated tonic methods — they no longer
        // return Unimplemented. A missing-field request must be
        // InvalidArgument (the validation boundary), never a silent
        // fall-through.
        let (root, engine) = engine_fixture("m2-3c-routing");
        let svc = test_impl(&root, engine);
        // Invoke the inherent methods directly (the generated RuntimeService
        // overlay delegates to them).
        let err = svc
            .create_container(CreateContainerRequest {
                pod_sandbox_id: String::new(),
                config: None,
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = svc
            .start_container(StartContainerRequest {
                container_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = svc
            .stop_container(StopContainerRequest {
                container_id: String::new(),
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = svc
            .remove_container(RemoveContainerRequest {
                container_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = svc
            .container_status(ContainerStatusRequest {
                container_id: String::new(),
                verbose: false,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        // LIST_CONTAINERS has no required field, but an unknown state value
        // is rejected honestly rather than coerced into "no filter".
        let err = svc
            .list_containers(ListContainersRequest {
                filter: Some(ContainerFilter {
                    state: Some(ContainerStateValue { state: 99 }),
                    ..Default::default()
                }),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn version_ignores_kubelet_version_input() {
        // The RPC answers with the Kiri-pinned version regardless of the
        // kubelet's requested version; the implemented RPC never errors.
        let (root, engine) = engine_fixture("ignore_input");
        let svc = test_impl(&root, engine);
        let resp = svc
            .version(Request::new(VersionRequest { version: "".into() }))
            .await
            .unwrap();
        assert_eq!(resp.get_ref().version, "0.1.0");
    }
}
