//! CRI `GetContainerEvents` (M2.7e): lifecycle event streaming.
//!
//! Events are published by the CRI layer itself at the durable-record
//! transitions (create/start/stop/remove in `containers.rs`, including
//! the sandbox-cascade variants), never by polling and never from the
//! Docker-shaped Engine event bus. That gives the properties the
//! kubelet contract needs:
//!
//! - CRI opaque ids only (Engine ids never appear; pause containers
//!   are never workload records, so they never produce events).
//! - At most once per transition, in transition order: emission is
//!   sequential at each persist site, and idempotent repeats
//!   (already-stopped/already-removed early returns) emit nothing.
//! - A delete event is built from the REMOVED tombstone record, which
//!   is preserved durably, so it can be emitted after the workload is
//!   terminal.
//! - `created_at` is the nanosecond timestamp of the transition; the
//!   embedded statuses are snapshots built from the durable records
//!   plus an Engine probe at emission time (never fabricated).
//!
//! Overflow policy: the Engine's own event bus drops silently on a
//! full queue, which is unacceptable here (a lost state-changing event
//! would leave the kubelet believing a healthy stream). Each
//! subscriber has a bounded queue (256); on overflow that subscriber
//! is dropped — its stream ends, and the kubelet reconnects and
//! reconciles through the list RPCs, exactly its documented recovery
//! path. Lifecycle RPCs never block on a slow event consumer
//! (`try_send` only).
//!
//! Reconnect semantics: subscribing streams only future events (no
//! replay). The kubelet's consumer (`GetContainerEvents` in
//! cri-client) reconnects with backoff on stream end and reconciles
//! state via list/status RPCs, so replay would only duplicate.

use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tonic::{Response, Status};

use crate::daemon::cri::containers::container_wire_state;
use crate::daemon::cri::generated::runtime_v1::*;
use crate::daemon::cri::pod::{
    CniAttachmentState, ContainerRecord, PodSandboxRecord, PodSandboxStore, WorkloadState, unix_ns,
};
use crate::daemon::cri::runtime::RuntimeServiceImpl;
use crate::daemon::engine::{Engine, Status as EngineStatus};
use crate::diag;

/// Per-subscriber buffered events before that subscriber is dropped
/// (stream closed for reconnect+reconcile; see module docs).
const SUBSCRIBER_CAPACITY: usize = 256;

/// The CRI container-event bus: fan-out to live `GetContainerEvents`
/// subscribers. Emission is non-blocking (`try_send`).
pub(crate) struct ContainerEventBus {
    subscribers: Mutex<Vec<mpsc::Sender<ContainerEventResponse>>>,
}

impl std::fmt::Debug for ContainerEventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainerEventBus")
            .field(
                "subscribers",
                &self.subscribers.lock().map(|s| s.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl Default for ContainerEventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl ContainerEventBus {
    pub(crate) fn new() -> Self {
        Self {
            subscribers: Mutex::new(Vec::new()),
        }
    }

    /// Registers a subscriber and returns its receiver. The sender is
    /// unregistered lazily on the next emission after disconnect (or
    /// immediately when capacity overflows).
    pub(crate) fn subscribe(&self) -> mpsc::Receiver<ContainerEventResponse> {
        let (tx, rx) = mpsc::channel(SUBSCRIBER_CAPACITY);
        self.subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(tx);
        rx
    }

    /// Delivers one event to every live subscriber. A subscriber whose
    /// queue is full is dropped (its stream then ends); disconnected
    /// subscribers are pruned. Never blocks.
    pub(crate) fn emit(&self, event: ContainerEventResponse) {
        let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        subs.retain(|tx| match tx.try_send(event.clone()) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                diag::warn!(
                    "CRI container-event subscriber overflowed its bounded queue; dropping it so the kubelet reconnects and reconciles"
                );
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        });
    }

    /// Live subscriber count (tests/diagnostics).
    pub(crate) fn subscriber_count(&self) -> usize {
        self.subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

/// Builds the event-carried `ContainerStatus` from a durable workload
/// record plus the probed Engine status — the same field mapping as
/// the unary `ContainerStatus` RPC, except `log_path` (the unary RPC
/// probes the active CRI sink; an event snapshot does not claim one).
/// A REMOVED tombstone maps to EXITED when it carries a finish time
/// (it ran), else UNKNOWN — the record is terminal either way.
fn event_container_status(
    record: &ContainerRecord,
    probe: Option<EngineStatus>,
) -> ContainerStatus {
    let state = if record.state == WorkloadState::Removed {
        if record.finished_ns.is_some() {
            ContainerState::ContainerExited as i32
        } else {
            ContainerState::ContainerUnknown as i32
        }
    } else {
        container_wire_state(record.state, probe)
    };
    ContainerStatus {
        id: record.container_id.clone(),
        metadata: Some(ContainerMetadata {
            name: record.metadata_name.clone(),
            attempt: record.metadata_attempt,
        }),
        state,
        created_at: record.created_ns as i64,
        started_at: record.started_ns.unwrap_or(0) as i64,
        finished_at: record.finished_ns.unwrap_or(0) as i64,
        exit_code: record.exit_code,
        image: Some(ImageSpec {
            image: record.image.image.clone(),
            annotations: record
                .image
                .annotations
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        }),
        image_ref: record.image.image_ref.clone(),
        reason: String::new(),
        message: String::new(),
        labels: record
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        annotations: record
            .annotations
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        mounts: record
            .mounts
            .iter()
            .map(|m| Mount {
                container_path: m.container_path.clone(),
                host_path: m.host_path.clone(),
                readonly: m.readonly,
                selinux_relabel: false,
                propagation: MountPropagation::PropagationPrivate as i32,
                uid_mappings: Vec::new(),
                gid_mappings: Vec::new(),
                recursive_read_only: false,
                image: None,
                image_sub_path: String::new(),
                mount_options: m.mount_options.clone(),
            })
            .collect(),
        log_path: String::new(),
        resources: None,
        image_id: record.image.image_id.clone(),
        user: None,
        stop_signal: Signal::RuntimeDefault as i32,
    }
}

/// Builds the event-carried `PodSandboxStatus` from the durable record
/// plus the pause Engine probe — mirroring the unary builder's
/// readiness rule (READY + CNI satisfied + confidently-owned running
/// pause) and network reporting (persisted CNI result only).
fn event_sandbox_status(engine: &Engine, record: &PodSandboxRecord) -> PodSandboxStatus {
    let pause_running = record.pause_container_id.as_ref().is_some_and(|pause| {
        engine
            .with(pause, |c| {
                c.status == EngineStatus::Running
                    && c.spec
                        .labels
                        .get(crate::daemon::cri::pod::SANDBOX_LABEL)
                        .and_then(|v| v.as_str())
                        == Some(record.sandbox_id.as_str())
                    && c.spec
                        .labels
                        .get(crate::daemon::cri::pod::OWNER_LABEL)
                        .and_then(|v| v.as_str())
                        == Some(crate::daemon::cri::pod::OWNER_POD_SANDBOX)
            })
            .unwrap_or(false)
    });
    let ready = record.state.is_ready() && record.cni_satisfied() && pause_running;
    PodSandboxStatus {
        id: record.sandbox_id.clone(),
        metadata: Some(PodSandboxMetadata {
            name: record.metadata_name.clone(),
            uid: record.uid.clone(),
            namespace: record.namespace.clone(),
            attempt: record.attempt,
        }),
        state: if ready {
            PodSandboxState::SandboxReady as i32
        } else {
            PodSandboxState::SandboxNotready as i32
        },
        created_at: record.created_ns as i64,
        network: if matches!(record.cni.state, CniAttachmentState::Attached) {
            record
                .cni
                .primary_ip
                .as_ref()
                .map(|ip| PodSandboxNetworkStatus {
                    ip: ip.clone(),
                    additional_ips: record
                        .cni
                        .additional_ips
                        .iter()
                        .map(|extra| PodIp { ip: extra.clone() })
                        .collect(),
                })
        } else {
            None
        },
        linux: record
            .namespace_options
            .as_ref()
            .map(|ns| LinuxPodSandboxStatus {
                namespaces: Some(Namespace {
                    options: Some(NamespaceOption {
                        network: ns.network,
                        pid: ns.pid,
                        ipc: ns.ipc,
                        target_id: String::new(),
                        userns_options: None,
                    }),
                }),
            }),
        labels: record
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        annotations: record
            .annotations
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        runtime_handler: String::new(),
    }
}

impl RuntimeServiceImpl {
    /// Publishes one lifecycle event for a workload transition that
    /// has just been persisted. The snapshot is built off the async
    /// executor (store lock + Engine probes in `spawn_blocking`);
    /// callers must not hold the store lock. Failures to build a
    /// snapshot (record raced away) drop the event with a diagnostic
    /// rather than fabricating a status — and never fail the RPC that
    /// caused the transition.
    pub(crate) async fn publish_container_event(
        &self,
        sandbox_id: &str,
        container_id: &str,
        event_type: ContainerEventType,
    ) {
        let engine = self.engine();
        let store = self.pod_store().clone();
        let sandbox_id = sandbox_id.to_string();
        let container_id = container_id.to_string();
        let log_container_id = container_id.clone();
        let created_ns = unix_ns();
        let snapshot = tokio::task::spawn_blocking(move || {
            let (sandbox, container) = {
                let store = store.lock().unwrap_or_else(|e| e.into_inner());
                let sandbox = store.get(&sandbox_id)?.clone();
                let container = sandbox
                    .workload_containers
                    .iter()
                    .find(|c| c.container_id == container_id)?
                    .clone();
                (sandbox, container)
            };
            let probe = container
                .engine_container_id
                .as_ref()
                .and_then(|id| engine.with(id, |c| c.status).ok());
            let status = event_container_status(&container, probe);
            let pod_sandbox_status = if sandbox.state.is_terminal() {
                None
            } else {
                Some(event_sandbox_status(&engine, &sandbox))
            };
            Some(ContainerEventResponse {
                container_id: container.container_id.clone(),
                container_event_type: event_type as i32,
                created_at: created_ns as i64,
                pod_sandbox_status,
                containers_statuses: vec![status],
            })
        })
        .await;
        match snapshot {
            Ok(Some(event)) => self.container_events().emit(event),
            Ok(None) => {
                diag::warn!(
                    "CRI container event dropped: record not found at publish time",
                    container_id = log_container_id
                );
            }
            Err(e) => {
                diag::warn!(
                    "CRI container event snapshot failed",
                    error = format!("{e}")
                );
            }
        }
    }

    /// `StreamContainers` (M2.7e): the unary `ListContainers` result
    /// delivered in bounded chunks from one consistent snapshot (the
    /// unary call's own), each container in exactly one response,
    /// then EOF. No store/engine lock is held while sending.
    pub(crate) async fn stream_containers(
        &self,
        request: StreamContainersRequest,
    ) -> Result<Response<tonic::codegen::BoxStream<StreamContainersResponse>>, Status> {
        let containers = self
            .list_containers(ListContainersRequest {
                filter: request.filter,
            })
            .await?
            .into_inner()
            .containers;
        let chunks: Vec<StreamContainersResponse> = containers
            .chunks(64)
            .map(|c| StreamContainersResponse {
                containers: c.to_vec(),
            })
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(
            chunks.into_iter().map(Ok),
        ))))
    }

    /// `StreamPodSandboxes` (M2.7e): as [`stream_containers`](Self::stream_containers)
    /// over the unary `ListPodSandbox` snapshot.
    pub(crate) async fn stream_pod_sandboxes(
        &self,
        request: StreamPodSandboxesRequest,
    ) -> Result<Response<tonic::codegen::BoxStream<StreamPodSandboxesResponse>>, Status> {
        let pod_sandboxes = self
            .list_pod_sandbox(ListPodSandboxRequest {
                filter: request.filter,
            })
            .await?
            .into_inner()
            .items;
        let chunks: Vec<StreamPodSandboxesResponse> = pod_sandboxes
            .chunks(64)
            .map(|c| StreamPodSandboxesResponse {
                pod_sandboxes: c.to_vec(),
            })
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(
            chunks.into_iter().map(Ok),
        ))))
    }

    /// `GetContainerEvents` (M2.7e): a live-only stream of future
    /// lifecycle events (see module docs for reconnect/overflow
    /// semantics — the kubelet reconciles via list RPCs on reconnect).
    pub(crate) async fn get_container_events(
        &self,
        _request: GetEventsRequest,
    ) -> Result<Response<tonic::codegen::BoxStream<ContainerEventResponse>>, Status> {
        use tokio_stream::StreamExt as _;
        let rx = self.container_events().subscribe();
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx).map(Ok),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::config::CriConfig;
    use crate::daemon::cri::pod::PodSandboxStore;
    use crate::daemon::engine::boot_without_vm;
    use std::path::Path;
    use std::time::Duration;

    fn test_svc(name: &str) -> (std::path::PathBuf, RuntimeServiceImpl) {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-events-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::create_dir_all(&root);
        let engine = boot_without_vm(&root);
        let store = Arc::new(Mutex::new(PodSandboxStore::load(&root).0));
        let config = CriConfig::from_value("").unwrap();
        (
            root,
            RuntimeServiceImpl::new(engine, config, store, Vec::new()),
        )
    }

    fn persist_workload(svc: &RuntimeServiceImpl, state: WorkloadState) {
        use crate::daemon::cri::pod::{
            ContainerRecord, ImageRecord, PodSandboxRecord, RecordState,
        };
        use std::collections::BTreeMap;
        let record = PodSandboxRecord {
            sandbox_id: "sb1".into(),
            pause_container_id: None,
            metadata_name: "web".into(),
            namespace: "default".into(),
            uid: "uid1".into(),
            attempt: 0,
            hostname: "web".into(),
            log_directory: "/tmp/logs".into(),
            sysctls: BTreeMap::new(),
            dns_config: None,
            port_mappings: Vec::new(),
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            state: RecordState::Ready,
            created_ns: 10,
            runtime_handler: String::new(),
            cgroup_parent: String::new(),
            namespace_options: None,
            workload_containers: vec![ContainerRecord {
                container_id: "cri-c1".into(),
                engine_container_id: Some("eng-c1".into()),
                metadata_name: "main".into(),
                metadata_attempt: 2,
                image: ImageRecord {
                    image: "app:1".into(),
                    image_ref: "app@sha256:x".into(),
                    image_id: "sha256:x".into(),
                    annotations: BTreeMap::new(),
                },
                labels: BTreeMap::from([("app".into(), "web".into())]),
                annotations: BTreeMap::new(),
                log_path: "main/0.log".into(),
                stdin_once: false,
                mounts: Vec::new(),
                state,
                created_ns: 20,
                started_ns: Some(30),
                finished_ns: (state == WorkloadState::Removed).then_some(40),
                exit_code: 3,
            }],
            cni: crate::daemon::cri::pod::CniAttachmentRecord::default(),
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
        };
        svc.pod_store().lock().unwrap().add_sandbox(record).unwrap();
    }

    #[tokio::test]
    async fn publish_delivers_event_with_snapshots_and_cri_ids() {
        let (root, svc) = test_svc("publish");
        persist_workload(&svc, WorkloadState::Running);
        let mut rx = svc.container_events().subscribe();
        svc.publish_container_event("sb1", "cri-c1", ContainerEventType::ContainerStartedEvent)
            .await;
        let event = rx.recv().await.unwrap();
        assert_eq!(event.container_id, "cri-c1", "never an Engine id");
        assert_eq!(
            event.container_event_type,
            ContainerEventType::ContainerStartedEvent as i32
        );
        assert!(event.created_at > 0, "nanosecond timestamp");
        let statuses = &event.containers_statuses;
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].id, "cri-c1");
        assert_eq!(statuses[0].metadata.as_ref().unwrap().name, "main");
        assert_eq!(statuses[0].metadata.as_ref().unwrap().attempt, 2);
        assert_eq!(statuses[0].image_id, "sha256:x");
        assert!(event.pod_sandbox_status.is_some());
        assert_eq!(event.pod_sandbox_status.as_ref().unwrap().id, "sb1");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn deleted_event_builds_from_the_tombstone() {
        let (root, svc) = test_svc("deleted");
        persist_workload(&svc, WorkloadState::Removed);
        let mut rx = svc.container_events().subscribe();
        svc.publish_container_event("sb1", "cri-c1", ContainerEventType::ContainerDeletedEvent)
            .await;
        let event = rx.recv().await.unwrap();
        assert_eq!(
            event.container_event_type,
            ContainerEventType::ContainerDeletedEvent as i32
        );
        assert_eq!(event.containers_statuses.len(), 1);
        assert_eq!(
            event.containers_statuses[0].state,
            ContainerState::ContainerExited as i32,
            "tombstone with a finish time reports exited"
        );
        assert_eq!(event.containers_statuses[0].finished_at, 40);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn get_container_events_streams_only_future_events() {
        let (root, svc) = test_svc("stream");
        persist_workload(&svc, WorkloadState::Created);
        let mut rx = svc.container_events().subscribe();
        // No replay: subscribing alone delivers nothing.
        assert!(rx.try_recv().is_err());
        svc.publish_container_event("sb1", "cri-c1", ContainerEventType::ContainerCreatedEvent)
            .await;
        let event = rx.recv().await.unwrap();
        assert_eq!(
            event.container_event_type,
            ContainerEventType::ContainerCreatedEvent as i32
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bus_drops_slow_subscriber_on_overflow_and_prunes_dead() {
        let bus = ContainerEventBus::new();
        let mut slow = bus.subscribe();
        let event = || ContainerEventResponse {
            container_id: "c".into(),
            container_event_type: 0,
            created_at: 1,
            pod_sandbox_status: None,
            containers_statuses: Vec::new(),
        };
        for _ in 0..SUBSCRIBER_CAPACITY + 10 {
            bus.emit(event());
        }
        // The slow subscriber was dropped: its receiver drains the
        // buffered events then closes.
        let mut drained = 0;
        while slow.try_recv().is_ok() {
            drained += 1;
        }
        assert_eq!(drained, SUBSCRIBER_CAPACITY);
        assert_eq!(
            bus.subscriber_count(),
            0,
            "overflowed subscriber unregistered"
        );
        // A disconnected subscriber is pruned on next emit.
        let rx = bus.subscribe();
        drop(rx);
        bus.emit(event());
        assert_eq!(bus.subscriber_count(), 0);
    }

    fn workload_record(id: &str, name: &str, state: WorkloadState) -> ContainerRecord {
        use crate::daemon::cri::pod::ImageRecord;
        use std::collections::BTreeMap;
        ContainerRecord {
            container_id: id.into(),
            engine_container_id: Some(format!("eng-{id}")),
            metadata_name: name.into(),
            metadata_attempt: 0,
            image: ImageRecord {
                image: "app:1".into(),
                image_ref: String::new(),
                image_id: "sha256:x".into(),
                annotations: BTreeMap::new(),
            },
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            log_path: "x/0.log".into(),
            stdin_once: false,
            mounts: Vec::new(),
            state,
            created_ns: 1,
            started_ns: None,
            finished_ns: None,
            exit_code: 0,
        }
    }

    fn sandbox_with(sandbox_id: &str, workloads: Vec<ContainerRecord>) -> PodSandboxRecord {
        use crate::daemon::cri::pod::RecordState;
        use std::collections::BTreeMap;
        PodSandboxRecord {
            sandbox_id: sandbox_id.into(),
            pause_container_id: None,
            metadata_name: format!("pod-{sandbox_id}"),
            namespace: "default".into(),
            uid: format!("uid-{sandbox_id}"),
            attempt: 0,
            hostname: format!("pod-{sandbox_id}"),
            log_directory: "/tmp/logs".into(),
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
            workload_containers: workloads,
            cni: crate::daemon::cri::pod::CniAttachmentRecord::default(),
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
        }
    }

    #[tokio::test]
    async fn stream_containers_chunks_each_container_once() {
        use tokio_stream::StreamExt as _;
        let (root, svc) = test_svc("stream-containers");
        let workloads: Vec<ContainerRecord> = (0..70)
            .map(|i| {
                workload_record(
                    &format!("cri-{i:02}"),
                    &format!("w{i}"),
                    WorkloadState::Created,
                )
            })
            .collect();
        svc.pod_store()
            .lock()
            .unwrap()
            .add_sandbox(sandbox_with("sb-many", workloads))
            .unwrap();
        let resp = svc
            .stream_containers(StreamContainersRequest { filter: None })
            .await
            .unwrap();
        let mut stream = resp.into_inner();
        let mut sizes = Vec::new();
        let mut ids = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.unwrap();
            sizes.push(chunk.containers.len());
            ids.extend(chunk.containers.iter().map(|c| c.id.clone()));
        }
        assert_eq!(sizes, [64, 6], "bounded chunks, at least one item each");
        let unique: std::collections::HashSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), 70, "each container exactly once");
        assert_eq!(ids[0], "cri-00");
        assert_eq!(ids[69], "cri-69");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stream_containers_filter_matches_unary() {
        use tokio_stream::StreamExt as _;
        let (root, svc) = test_svc("stream-filter");
        let workloads = vec![
            workload_record("cri-run", "run", WorkloadState::Running),
            workload_record("cri-new", "new", WorkloadState::Created),
            workload_record("cri-gone", "gone", WorkloadState::Removed),
        ];
        svc.pod_store()
            .lock()
            .unwrap()
            .add_sandbox(sandbox_with("sb-f", workloads))
            .unwrap();
        let filter = ContainerFilter {
            state: Some(ContainerStateValue {
                state: ContainerState::ContainerRunning as i32,
            }),
            ..Default::default()
        };
        // The stream must match the unary list exactly (including its
        // Engine-probe-based state mapping).
        let unary = svc
            .list_containers(ListContainersRequest {
                filter: Some(filter.clone()),
            })
            .await
            .unwrap()
            .into_inner()
            .containers
            .iter()
            .map(|c| c.id.clone())
            .collect::<Vec<_>>();
        let resp = svc
            .stream_containers(StreamContainersRequest {
                filter: Some(filter),
            })
            .await
            .unwrap();
        let mut stream = resp.into_inner();
        let mut ids = Vec::new();
        while let Some(chunk) = stream.next().await {
            ids.extend(chunk.unwrap().containers.iter().map(|c| c.id.clone()));
        }
        assert_eq!(ids, unary, "same filtering as ListContainers");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stream_pod_sandboxes_delivers_each_once() {
        use tokio_stream::StreamExt as _;
        let (root, svc) = test_svc("stream-sandboxes");
        svc.pod_store()
            .lock()
            .unwrap()
            .add_sandbox(sandbox_with("sb-a", Vec::new()))
            .unwrap();
        svc.pod_store()
            .lock()
            .unwrap()
            .add_sandbox(sandbox_with("sb-b", Vec::new()))
            .unwrap();
        let resp = svc
            .stream_pod_sandboxes(StreamPodSandboxesRequest { filter: None })
            .await
            .unwrap();
        let mut stream = resp.into_inner();
        let mut ids = Vec::new();
        while let Some(chunk) = stream.next().await {
            ids.extend(chunk.unwrap().pod_sandboxes.iter().map(|s| s.id.clone()));
        }
        ids.sort();
        assert_eq!(ids, ["sb-a", "sb-b"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn get_container_events_overflow_drains_eof_then_reconnect_reconciles() {
        use tokio_stream::StreamExt as _;
        // M2.10c end-to-end at the gRPC handler boundary (not just the
        // bus): open the RPC stream, stop consuming, publish past the
        // 256-event bound, then drain — exactly the buffered events
        // arrive, then EOF; the subscriber is gone; publishing stayed
        // non-blocking throughout (emit is try_send, exercised here in
        // a tight loop that would hang on a blocking publish).
        // Reconnecting reconciles through the list RPCs and the new
        // stream receives future events. Live-only semantics are
        // unchanged: no replay is added.
        let (root, svc) = test_svc("rpc-overflow");
        persist_workload(&svc, WorkloadState::Running);
        let resp = svc.get_container_events(GetEventsRequest {}).await.unwrap();
        let mut stream = resp.into_inner();
        let bus = svc.container_events();
        assert_eq!(bus.subscriber_count(), 1);
        let event = |n: i64| ContainerEventResponse {
            container_id: "cri-c1".into(),
            container_event_type: 0,
            created_at: n,
            pod_sandbox_status: None,
            containers_statuses: Vec::new(),
        };
        for n in 1..=(SUBSCRIBER_CAPACITY as i64 + 64) {
            bus.emit(event(n));
        }
        assert_eq!(bus.subscriber_count(), 0, "overflowed subscriber removed");
        let mut drained = Vec::new();
        while let Some(item) = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("stream must reach EOF promptly after draining")
        {
            drained.push(item.unwrap());
        }
        assert_eq!(
            drained.len(),
            SUBSCRIBER_CAPACITY,
            "exactly the bounded pending events drain before EOF"
        );
        assert_eq!(drained.first().unwrap().created_at, 1);
        assert_eq!(
            drained.last().unwrap().created_at,
            SUBSCRIBER_CAPACITY as i64
        );
        // Reconcile through the existing list/status RPCs, exactly as
        // the kubelet does on reconnect.
        let listed = svc
            .list_containers(ListContainersRequest { filter: None })
            .await
            .unwrap()
            .into_inner();
        assert!(
            listed.containers.iter().any(|c| c.id == "cri-c1"),
            "reconciliation sees the workload the lost events concerned"
        );
        // A fresh stream receives future events (and nothing replayed).
        let resp2 = svc.get_container_events(GetEventsRequest {}).await.unwrap();
        let mut stream2 = resp2.into_inner();
        assert_eq!(bus.subscriber_count(), 1);
        bus.emit(event(9999));
        let fresh = tokio::time::timeout(Duration::from_secs(5), stream2.next())
            .await
            .expect("new stream delivers")
            .unwrap()
            .unwrap();
        assert_eq!(
            fresh.created_at, 9999,
            "future event, no replay of the lost backlog"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn get_container_events_rpc_streams_published_events() {
        use tokio_stream::StreamExt as _;
        let (root, svc) = test_svc("rpc");
        persist_workload(&svc, WorkloadState::Running);
        let resp = svc.get_container_events(GetEventsRequest {}).await.unwrap();
        let mut stream = resp.into_inner();
        svc.publish_container_event("sb1", "cri-c1", ContainerEventType::ContainerStartedEvent)
            .await;
        let event = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(event.container_id, "cri-c1");
        let _ = Path::new(&root);
        let _ = std::fs::remove_dir_all(&root);
    }
}
