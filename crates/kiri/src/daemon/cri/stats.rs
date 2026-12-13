//! Container and pod-sandbox statistics RPCs (M2.5c).
//!
//! `ContainerStats`, `ListContainerStats`, `PodSandboxStats` and
//! `ListPodSandboxStats`, mapped from the one sample the Engine already
//! collects for `docker stats` (`Engine::stats` → the guest agent's
//! cgroup/netns reading, `kiri_proto::ContainerStats`).
//!
//! What maps honestly, and what is deliberately omitted rather than
//! zero-filled:
//!
//! - CPU: `usage_core_nano_seconds` from `cpu_usage_usec` (µs → ns), and
//!   the whole `cpu` field is omitted when the agent did not obtain
//!   that measurement for this sample (availability mask, protocol
//!   15). No windowed rate (`usage_nano_cores`) — that needs two samples
//!   and a retained previous value per container, which Kiri does not
//!   keep; kubelet/cAdvisor derives rates from successive cumulative
//!   samples. No PSI (the agent does not collect it for containers).
//! - Memory: `working_set_bytes` = `mem_current − mem_inactive_file`
//!   (the reclaimable page cache Docker also leaves out of usage),
//!   reported only when *both* inputs were measured for this sample;
//!   `usage_bytes` = `mem_current`, reported only when it was measured;
//!   and `available_bytes` = limit − working set only when the working
//!   set is measurable *and* the container has a finite limit
//!   (`MEM_LIMIT` set with `mem_max > 0`; a successfully read unlimited
//!   `max` and an unavailable limit both omit it). RSS and page faults
//!   are not collected — omitted. The whole `memory` field is omitted
//!   when no memory field can be filled honestly.
//! - `writable_layer`, `swap` and `io`: omitted. The writable-layer
//!   size exists only as a guest-wide disk walk (`system df`), far too
//!   heavy per stats call; swap usage and blkio PSI are not collected
//!   by the agent at all. An omitted CRI field is "not measured";
//!   a zero field would claim a measurement that never happened.
//! - Pod aggregates are sums over the sandbox's workload containers
//!   (the pause container is not a workload record — consistent with
//!   `ListContainers` — so pod CPU/memory exclude pause overhead;
//!   network usage is omitted entirely because the agent sums
//!   interfaces without names or error counters, and summing one
//!   netns across its containers would double-count). Process count
//!   is the sum of the containers' cgroup pids (`pids.current`).
//!   Stopped / not-yet-created workloads (`Ok(None)` samples) are
//!   legitimately absent from the sums. A *running* workload whose
//!   sample fails (`Err`) makes the sample set incomplete: the
//!   per-container stats that did succeed are still reported, but
//!   the pod-level cpu/memory/process aggregates are omitted rather
//!   than silently underreported, and the failure is logged
//!   (M2.6a). An aggregate presented as a sum must be complete.
//!
//!   Aggregates are per measurement family (M2.10a): a pod CPU
//!   aggregate is presented only when every sampled workload measured
//!   CPU usage, a memory aggregate only when every sampled workload
//!   measured the inputs that aggregate needs (working set needs
//!   current + inactive-file on *each*; usage needs current on each;
//!   available needs a finite limit on each), and a process aggregate
//!   only when every sampled workload measured `pids.current`. One
//!   family's unavailability never suppresses another family's
//!   complete aggregate. The pause container never contributes.
//! - Timestamps are when the daemon received the sample (Unix ns):
//!   the agent's `read_ns` is guest CLOCK_BOOTTIME, a different clock
//!   that cannot be converted here.
//!
//! A container that is not running (or has no Engine container yet)
//! produces attributes with no measurements, never zeros. Single
//! `ContainerStats` on a running container whose sample fails is an
//! `Internal` error; list calls skip containers without a sample.
//! Unknown/removed containers are `NotFound` (single) or absent (list).

use std::collections::HashMap;

use tonic::{Response, Status};

use crate::daemon::cri::containers::find_container;
use crate::daemon::cri::generated::runtime_v1::*;
use crate::daemon::cri::pod::{ContainerRecord, PodSandboxRecord, WorkloadState, unix_ns};
use crate::daemon::engine::{Error as EngineError, Status as EngineStatus};

/// Items per streaming response for the M2.8 stats streams — the same
/// bound as the M2.7 list streams (`StreamContainers`/
/// `StreamPodSandboxes`/`StreamImages`), so no single gRPC message
/// grows with the number of containers/pods on the node.
const STATS_STREAM_BATCH: usize = 64;

fn attributes_of(record: &ContainerRecord) -> ContainerAttributes {
    ContainerAttributes {
        id: record.container_id.clone(),
        metadata: Some(ContainerMetadata {
            name: record.metadata_name.clone(),
            attempt: record.metadata_attempt,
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
    }
}

/// The working set of one sample: current memory minus the reclaimable
/// inactive page cache. Saturating, as before — but only meaningful
/// when both inputs were measured; see [`working_set_checked`].
pub(crate) fn working_set(sample: &kiri_proto::ContainerStats) -> u64 {
    sample.mem_current.saturating_sub(sample.mem_inactive_file)
}

/// The working set, only when both required measurements were actually
/// obtained for this sample (protocol 15 availability mask). A genuine
/// measured zero (`mem_current` 0, or inactive ≥ current) still returns
/// `Some(0)`; an unmeasured input returns `None`, never a zero.
pub(crate) fn working_set_checked(sample: &kiri_proto::ContainerStats) -> Option<u64> {
    sample
        .has_all(kiri_proto::avail::MEM_CURRENT | kiri_proto::avail::MEM_INACTIVE_FILE)
        .then(|| working_set(sample))
}

/// Whether the sample's memory limit was determined *and* is finite.
/// A successfully read unlimited `max` (`MEM_LIMIT` set, `mem_max` 0)
/// and an unavailable limit (`MEM_LIMIT` clear) are both not finite.
fn finite_mem_limit(sample: &kiri_proto::ContainerStats) -> bool {
    sample.has(kiri_proto::avail::MEM_LIMIT) && sample.mem_max > 0
}

fn cpu_usage(sample: &kiri_proto::ContainerStats, timestamp: i64) -> Option<CpuUsage> {
    sample.has(kiri_proto::avail::CPU_USAGE).then(|| CpuUsage {
        timestamp,
        usage_core_nano_seconds: Some(UInt64Value {
            value: sample.cpu_usage_usec.saturating_mul(1000),
        }),
        usage_nano_cores: None,
        psi: None,
    })
}

/// The memory usage of one sample, or `None` when nothing in it can be
/// stated honestly. Each field is present only when its own inputs
/// were measured: usage needs `mem_current`; working set needs current
/// *and* inactive-file; available needs a measurable working set
/// *and* a finite limit.
fn memory_usage(sample: &kiri_proto::ContainerStats, timestamp: i64) -> Option<MemoryUsage> {
    let current = sample.has(kiri_proto::avail::MEM_CURRENT);
    let working = working_set_checked(sample);
    if !current && working.is_none() {
        return None;
    }
    Some(MemoryUsage {
        timestamp,
        working_set_bytes: working.map(|value| UInt64Value { value }),
        available_bytes: match working {
            Some(w) if finite_mem_limit(sample) => Some(UInt64Value {
                value: sample.mem_max.saturating_sub(w),
            }),
            _ => None,
        },
        usage_bytes: current.then(|| UInt64Value {
            value: sample.mem_current,
        }),
        rss_bytes: None,
        page_faults: None,
        major_page_faults: None,
        psi: None,
    })
}

fn map_sample(record: &ContainerRecord, sample: &kiri_proto::ContainerStats) -> ContainerStats {
    let timestamp = unix_ns() as i64;
    ContainerStats {
        attributes: Some(attributes_of(record)),
        cpu: cpu_usage(sample, timestamp),
        memory: memory_usage(sample, timestamp),
        writable_layer: None,
        swap: None,
        io: None,
    }
}

impl crate::daemon::cri::runtime::RuntimeServiceImpl {
    /// One workload's mapped stats plus its raw sample, when the Engine
    /// confirms the container is running and a sample was collected.
    /// `Ok(None)` is "no measurement available" (not created yet, not
    /// running, exited between probe and sample); a sampler failure on
    /// a running container is the `Err` arm for the caller to map.
    pub(crate) async fn sampled_stats(
        &self,
        record: &ContainerRecord,
    ) -> Result<Option<(ContainerStats, kiri_proto::ContainerStats)>, Status> {
        let Some(engine_id) = record.engine_container_id.clone() else {
            return Ok(None);
        };
        let probe = self.probe_workload(Some(engine_id.clone())).await;
        if !matches!(probe, Some((EngineStatus::Running, _))) {
            return Ok(None);
        }
        let engine = self.engine();
        let sampler = self.stats_fn();
        let sampled = tokio::task::spawn_blocking(move || sampler(&engine, &engine_id))
            .await
            .map_err(|e| Status::internal(format!("container stats failed: {e}")))?;
        match sampled {
            Ok(sample) => Ok(Some((map_sample(record, &sample), sample))),
            // Raced with an exit between probe and sample: no sample,
            // honestly absent rather than an error for a gone container.
            Err(EngineError::Conflict(_)) | Err(EngineError::NotFound(_)) => Ok(None),
            Err(e) => Err(Status::internal(format!(
                "container stats for {} failed: {e:?}",
                record.container_id
            ))),
        }
    }

    /// `ContainerStats` — one workload's stats. A stopped or
    /// not-yet-created container answers with its attributes and no
    /// measurements; unknown and removed containers are `NotFound`.
    pub(crate) async fn container_stats(
        &self,
        request: ContainerStatsRequest,
    ) -> Result<Response<ContainerStatsResponse>, Status> {
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }
        let lock = self.sandbox_lock_for_container(&container_id).await?;
        let _guard = lock.lock().await;
        let record = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            find_container(&store, &container_id)?.1
        };
        if record.state == WorkloadState::Removed {
            return Err(Status::not_found(format!(
                "no such container {container_id}"
            )));
        }
        let stats = match self.sampled_stats(&record).await? {
            Some((mapped, _)) => mapped,
            None => ContainerStats {
                attributes: Some(attributes_of(&record)),
                cpu: None,
                memory: None,
                writable_layer: None,
                swap: None,
                io: None,
            },
        };
        Ok(Response::new(ContainerStatsResponse { stats: Some(stats) }))
    }

    /// `ListContainerStats` — stats of the running workload containers
    /// matching the id/pod/label filters (ANDed, exact). Containers
    /// without a sample are absent, as the proto specifies ("stats of
    /// all running containers").
    pub(crate) async fn list_container_stats(
        &self,
        request: ListContainerStatsRequest,
    ) -> Result<Response<ListContainerStatsResponse>, Status> {
        let filter = request.filter.as_ref();
        let id_filter = filter.map(|f| f.id.trim().to_string()).unwrap_or_default();
        let pod_filter = filter
            .map(|f| f.pod_sandbox_id.trim().to_string())
            .unwrap_or_default();
        let label_selector: HashMap<String, String> =
            filter.map(|f| f.label_selector.clone()).unwrap_or_default();

        let records: Vec<(String, ContainerRecord)> = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .list()
                .iter()
                .flat_map(|sandbox| {
                    sandbox
                        .workload_containers
                        .iter()
                        .filter(|c| !c.state.is_terminal())
                        .map(|c| (sandbox.sandbox_id.clone(), c.clone()))
                })
                .collect()
        };

        let mut stats = Vec::new();
        for (sandbox_id, record) in records {
            if !id_filter.is_empty() && record.container_id != id_filter {
                continue;
            }
            if !pod_filter.is_empty() && sandbox_id != pod_filter {
                continue;
            }
            if !label_selector
                .iter()
                .all(|(k, v)| record.labels.get(k).is_some_and(|actual| actual == v))
            {
                continue;
            }
            match self.sampled_stats(&record).await {
                Ok(Some((mapped, _))) => stats.push(mapped),
                Ok(None) => {}
                // A failed sample excludes this container (the next
                // kubelet poll retries it); it does not fail the list.
                Err(e) => {
                    crate::diag::warn!(
                        "skipping container without stats in list",
                        container = record.container_id,
                        error = e.message()
                    );
                }
            }
        }
        Ok(Response::new(ListContainerStatsResponse { stats }))
    }

    /// `StreamContainerStats` (M2.8a): the unary `ListContainerStats`
    /// result delivered in bounded chunks from one collection (the
    /// unary call's own), each container in exactly one response,
    /// then EOF. Same filters/selection as the unary RPC by
    /// construction (this delegates to it); a collection failure
    /// propagates as the handler's `Err` before any stream exists,
    /// never as a truncated successful stream. No lock is held while
    /// sending.
    pub(crate) async fn stream_container_stats(
        &self,
        request: StreamContainerStatsRequest,
    ) -> Result<Response<tonic::codegen::BoxStream<StreamContainerStatsResponse>>, Status> {
        let stats = self
            .list_container_stats(ListContainerStatsRequest {
                filter: request.filter,
            })
            .await?
            .into_inner()
            .stats;
        let chunks: Vec<StreamContainerStatsResponse> = stats
            .chunks(STATS_STREAM_BATCH)
            .map(|s| StreamContainerStatsResponse {
                container_stats: s.to_vec(),
            })
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(
            chunks.into_iter().map(Ok),
        ))))
    }

    /// One sandbox's aggregated stats from its workload records.
    ///
    /// Stopped/not-yet-created workloads return `Ok(None)` from
    /// `sampled_stats` and are simply absent. A running workload
    /// whose sample fails returns `Err`: that failure is logged and
    /// marks the sample set incomplete, so no pod-level aggregate is
    /// presented (it would silently underreport) — the successfully
    /// sampled per-container stats are still included (M2.6a).
    async fn pod_sandbox_stats_for(&self, sandbox: &PodSandboxRecord) -> PodSandboxStats {
        let mut containers = Vec::new();
        let mut samples = Vec::new();
        let mut incomplete = false;
        for record in sandbox
            .workload_containers
            .iter()
            .filter(|c| !c.state.is_terminal())
        {
            match self.sampled_stats(record).await {
                Ok(Some((mapped, sample))) => {
                    containers.push(mapped);
                    samples.push(sample);
                }
                Ok(None) => {}
                Err(e) => {
                    incomplete = true;
                    crate::diag::warn!(
                        "pod stats sample failed for a running workload; pod aggregates omitted as incomplete",
                        sandbox = sandbox.sandbox_id,
                        container = record.container_id,
                        error = e.message()
                    );
                }
            }
        }
        if incomplete {
            crate::diag::warn!(
                "pod stats aggregates omitted: sample set incomplete",
                sandbox = sandbox.sandbox_id,
                sampled = samples.len()
            );
        }
        let timestamp = unix_ns() as i64;
        // Per-family completeness (M2.10a): an aggregate is a sum over
        // every sampled workload, presented only when each of them
        // measured what that aggregate needs. A failed sample (`Err`,
        // `incomplete`) measures nothing, so it suppresses every
        // family — the M2.6a rule — but a successful sample missing
        // one family suppresses only that family.
        let linux = if samples.is_empty() || incomplete {
            LinuxPodSandboxStats {
                cpu: None,
                memory: None,
                network: None,
                process: None,
                containers,
                io: None,
            }
        } else {
            use kiri_proto::avail;
            let cpu = samples
                .iter()
                .all(|s| s.has(avail::CPU_USAGE))
                .then(|| CpuUsage {
                    timestamp,
                    usage_core_nano_seconds: Some(UInt64Value {
                        value: samples
                            .iter()
                            .map(|s| s.cpu_usage_usec.saturating_mul(1000))
                            .sum(),
                    }),
                    usage_nano_cores: None,
                    psi: None,
                });
            let usage_total = samples
                .iter()
                .all(|s| s.has(avail::MEM_CURRENT))
                .then(|| samples.iter().map(|s| s.mem_current).sum::<u64>());
            let working_total = samples
                .iter()
                .all(|s| s.has_all(avail::MEM_CURRENT | avail::MEM_INACTIVE_FILE))
                .then(|| samples.iter().map(working_set).sum::<u64>());
            // Available is the sum of limits minus the sum of working
            // sets, only when the working set is complete and every
            // sampled container has a finite limit — a partial sum
            // would invent a pod limit.
            let available = match working_total {
                Some(w) if samples.iter().all(finite_mem_limit) => Some(UInt64Value {
                    value: samples
                        .iter()
                        .map(|s| s.mem_max)
                        .sum::<u64>()
                        .saturating_sub(w),
                }),
                _ => None,
            };
            let memory = (usage_total.is_some() || working_total.is_some()).then(|| MemoryUsage {
                timestamp,
                working_set_bytes: working_total.map(|value| UInt64Value { value }),
                available_bytes: available,
                usage_bytes: usage_total.map(|value| UInt64Value { value }),
                rss_bytes: None,
                page_faults: None,
                major_page_faults: None,
                psi: None,
            });
            let process = samples
                .iter()
                .all(|s| s.has(avail::PIDS))
                .then(|| ProcessUsage {
                    timestamp,
                    process_count: Some(UInt64Value {
                        value: samples.iter().map(|s| u64::from(s.pids)).sum(),
                    }),
                });
            LinuxPodSandboxStats {
                cpu,
                memory,
                network: None,
                process,
                containers,
                io: None,
            }
        };
        PodSandboxStats {
            attributes: Some(PodSandboxAttributes {
                id: sandbox.sandbox_id.clone(),
                metadata: Some(PodSandboxMetadata {
                    name: sandbox.metadata_name.clone(),
                    namespace: sandbox.namespace.clone(),
                    uid: sandbox.uid.clone(),
                    attempt: sandbox.attempt,
                }),
                labels: sandbox
                    .labels
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                annotations: sandbox
                    .annotations
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            }),
            linux: Some(linux),
            windows: None,
        }
    }

    /// `PodSandboxStats` — one sandbox's aggregated stats. An unknown
    /// or removed sandbox is `NotFound`; a sandbox with no running
    /// workloads answers with attributes and empty linux stats.
    pub(crate) async fn pod_sandbox_stats(
        &self,
        request: PodSandboxStatsRequest,
    ) -> Result<Response<PodSandboxStatsResponse>, Status> {
        let sandbox_id = request.pod_sandbox_id.trim().to_string();
        if sandbox_id.is_empty() {
            return Err(Status::invalid_argument("pod_sandbox_id is required"));
        }
        let lock = self.sandbox_lock(&sandbox_id);
        let _guard = lock.lock().await;
        let sandbox = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .get(&sandbox_id)
                .filter(|s| s.state != crate::daemon::cri::pod::RecordState::Removed)
                .cloned()
                .ok_or_else(|| Status::not_found(format!("no such pod sandbox {sandbox_id}")))?
        };
        let stats = self.pod_sandbox_stats_for(&sandbox).await;
        Ok(Response::new(PodSandboxStatsResponse {
            stats: Some(stats),
        }))
    }

    /// `ListPodSandboxStats` — stats of the non-removed sandboxes
    /// matching the id/label filters (ANDed, exact).
    pub(crate) async fn list_pod_sandbox_stats(
        &self,
        request: ListPodSandboxStatsRequest,
    ) -> Result<Response<ListPodSandboxStatsResponse>, Status> {
        let filter = request.filter.as_ref();
        let id_filter = filter.map(|f| f.id.trim().to_string()).unwrap_or_default();
        let label_selector: HashMap<String, String> =
            filter.map(|f| f.label_selector.clone()).unwrap_or_default();
        let sandboxes: Vec<PodSandboxRecord> = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .list()
                .iter()
                .filter(|s| s.state != crate::daemon::cri::pod::RecordState::Removed)
                .filter(|s| id_filter.is_empty() || s.sandbox_id == id_filter)
                .filter(|s| {
                    label_selector
                        .iter()
                        .all(|(k, v)| s.labels.get(k).is_some_and(|actual| actual == v))
                })
                .cloned()
                .collect()
        };
        let mut stats = Vec::new();
        for sandbox in &sandboxes {
            stats.push(self.pod_sandbox_stats_for(sandbox).await);
        }
        Ok(Response::new(ListPodSandboxStatsResponse { stats }))
    }

    /// `StreamPodSandboxStats` (M2.8b): the unary
    /// `ListPodSandboxStats` result delivered in bounded chunks from
    /// one collection (the unary call's own), each sandbox in exactly
    /// one response, then EOF. Same filters/selection and the same
    /// omitted-not-fabricated aggregate semantics as the unary RPC
    /// by construction (this delegates to it); a collection failure
    /// propagates as the handler's `Err` before any stream exists,
    /// never as a truncated successful stream. No lock is held while
    /// sending.
    pub(crate) async fn stream_pod_sandbox_stats(
        &self,
        request: StreamPodSandboxStatsRequest,
    ) -> Result<Response<tonic::codegen::BoxStream<StreamPodSandboxStatsResponse>>, Status> {
        let stats = self
            .list_pod_sandbox_stats(ListPodSandboxStatsRequest {
                filter: request.filter,
            })
            .await?
            .into_inner()
            .stats;
        let chunks: Vec<StreamPodSandboxStatsResponse> = stats
            .chunks(STATS_STREAM_BATCH)
            .map(|s| StreamPodSandboxStatsResponse {
                pod_sandbox_stats: s.to_vec(),
            })
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(
            chunks.into_iter().map(Ok),
        ))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::config::CriConfig;
    use crate::daemon::cri::pod::{
        ContainerRecord, ImageRecord, PodSandboxRecord, PodSandboxStore, RecordState, WorkloadState,
    };
    use crate::daemon::cri::runtime::RuntimeServiceImpl;
    use crate::daemon::engine::{Engine, Status as EngineStatus, boot_without_vm};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    fn sample(
        cpu_usec: u64,
        current: u64,
        inactive: u64,
        max: u64,
        pids: u32,
    ) -> kiri_proto::ContainerStats {
        kiri_proto::ContainerStats {
            cpu_usage_usec: cpu_usec,
            mem_current: current,
            mem_inactive_file: inactive,
            mem_max: max,
            pids,
            // The fixture declares exactly the measurements it sets:
            // CPU usage, all of memory (max 0 = determined unlimited),
            // and the process count.
            available: kiri_proto::avail::CPU_USAGE
                | kiri_proto::avail::MEM_CURRENT
                | kiri_proto::avail::MEM_INACTIVE_FILE
                | kiri_proto::avail::MEM_LIMIT
                | kiri_proto::avail::PIDS,
            ..Default::default()
        }
    }

    struct Fixture {
        root: std::path::PathBuf,
        svc: RuntimeServiceImpl,
        // engine container id -> sample the fake sampler returns, or
        // None to make the sampler fail with an Internal-shaped error.
        samples: Arc<Mutex<BTreeMap<String, Option<kiri_proto::ContainerStats>>>>,
        calls: Arc<Mutex<Vec<String>>>,
    }

    /// A service over a VM-free engine, one sandbox (`sb1`) with two
    /// workloads: `running` (Engine Running, sampled) and `stopped`
    /// (Engine Created, never sampled). Returns also the engine ids.
    fn fixture(name: &str) -> (Fixture, String, String) {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-stats-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = boot_without_vm(&root);
        let make_container = |engine: &Arc<Engine>, cname: &str, running: bool| {
            let spec: crate::daemon::engine::Spec = serde_json::from_value(serde_json::json!({
                "image": "example/app:v1", "image_id": "sha256:cfg", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
                "restart": {"name": "no", "max_retries": 0}
            }))
            .unwrap();
            let image = kiri_image::Image {
                mirror: None,
                name: "example/app:v1".into(),
                digest: "sha256:cfg".into(),
                index_digest: None,
                config_digest: "sha256:cfg".into(),
                layers: Vec::new(),
                size: 0,
                platform: "linux/amd64".into(),
                created: String::new(),
                pulled_at: 0,
                config: Default::default(),
            };
            let id = engine.create(Some(cname.into()), spec, &image).unwrap();
            if running {
                engine.set_status(&id, EngineStatus::Running);
            }
            id
        };
        let running_engine_id = make_container(&engine, "running-one", true);
        let stopped_engine_id = make_container(&engine, "stopped-one", false);

        let workload = |container_id: &str,
                        engine_id: &str,
                        state: WorkloadState,
                        labels: &[(&str, &str)]| ContainerRecord {
            container_id: container_id.into(),
            engine_container_id: Some(engine_id.into()),
            metadata_name: container_id.into(),
            metadata_attempt: 0,
            image: ImageRecord {
                image: "example/app:v1".into(),
                image_ref: String::new(),
                image_id: "sha256:cfg".into(),
                annotations: BTreeMap::new(),
            },
            labels: labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            annotations: BTreeMap::new(),
            log_path: "app/0.log".into(),
            stdin_once: false,
            mounts: Vec::new(),
            state,
            created_ns: 1,
            started_ns: None,
            finished_ns: None,
            exit_code: 0,
        };
        let sandbox = PodSandboxRecord {
            sandbox_id: "sb1".into(),
            pause_container_id: None,
            metadata_name: "web".into(),
            namespace: "default".into(),
            uid: "uid-1".into(),
            attempt: 2,
            hostname: "web".into(),
            log_directory: "/var/log/pods/x".into(),
            sysctls: BTreeMap::new(),
            dns_config: None,
            port_mappings: Vec::new(),
            labels: BTreeMap::from([("app".into(), "web".into())]),
            annotations: BTreeMap::new(),
            state: RecordState::Ready,
            created_ns: 1,
            runtime_handler: String::new(),
            cgroup_parent: String::new(),
            namespace_options: None,
            workload_containers: vec![
                workload(
                    "running",
                    &running_engine_id,
                    WorkloadState::Running,
                    &[("app", "web")],
                ),
                workload(
                    "stopped",
                    &stopped_engine_id,
                    WorkloadState::Created,
                    &[("app", "db")],
                ),
            ],
            cni: Default::default(),
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
        };
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(&root).0));
        pod_store.lock().unwrap().add_sandbox(sandbox).unwrap();

        let samples: Arc<Mutex<BTreeMap<String, Option<kiri_proto::ContainerStats>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let (samples2, calls2) = (samples.clone(), calls.clone());
        let sampler: Arc<
            dyn Fn(&Engine, &str) -> Result<kiri_proto::ContainerStats, EngineError> + Send + Sync,
        > = Arc::new(move |_engine, id| {
            calls2.lock().unwrap().push(id.to_string());
            match samples2.lock().unwrap().get(id) {
                Some(Some(s)) => Ok(*s),
                Some(None) => Err(EngineError::Io(std::io::Error::other("sampler boom"))),
                None => Err(EngineError::Conflict("not sampled".into())),
            }
        });
        let config = CriConfig::from_value("").unwrap().with_cni(
            Some(root.join("no-conf")),
            Some(root.join("no-bin")),
            std::time::Duration::from_secs(5),
        );
        let svc =
            RuntimeServiceImpl::new(engine, config, pod_store, Vec::new()).with_stats_fn(sampler);
        (
            Fixture {
                root,
                svc,
                samples,
                calls,
            },
            running_engine_id,
            stopped_engine_id,
        )
    }

    fn set_sample(fx: &Fixture, engine_id: &str, s: Option<kiri_proto::ContainerStats>) {
        fx.samples.lock().unwrap().insert(engine_id.into(), s);
    }

    /// Drains a `StreamContainerStats` response to EOF (stream end is
    /// the gRPC EOF the kubelet waits for).
    async fn drain_container_streams(
        resp: Response<tonic::codegen::BoxStream<StreamContainerStatsResponse>>,
    ) -> Vec<StreamContainerStatsResponse> {
        use tokio_stream::StreamExt as _;
        let mut stream = resp.into_inner();
        let mut out = Vec::new();
        while let Some(chunk) = stream.next().await {
            out.push(chunk.unwrap());
        }
        out
    }

    fn stream_ids(chunks: &[StreamContainerStatsResponse]) -> Vec<String> {
        chunks
            .iter()
            .flat_map(|c| {
                c.container_stats
                    .iter()
                    .map(|s| s.attributes.as_ref().unwrap().id.clone())
            })
            .collect()
    }

    /// Drains a `StreamPodSandboxStats` response to EOF.
    async fn drain_pod_streams(
        resp: Response<tonic::codegen::BoxStream<StreamPodSandboxStatsResponse>>,
    ) -> Vec<StreamPodSandboxStatsResponse> {
        use tokio_stream::StreamExt as _;
        let mut stream = resp.into_inner();
        let mut out = Vec::new();
        while let Some(chunk) = stream.next().await {
            out.push(chunk.unwrap());
        }
        out
    }

    fn pod_stream_ids(chunks: &[StreamPodSandboxStatsResponse]) -> Vec<String> {
        chunks
            .iter()
            .flat_map(|c| {
                c.pod_sandbox_stats
                    .iter()
                    .map(|s| s.attributes.as_ref().unwrap().id.clone())
            })
            .collect()
    }

    /// `count` sandboxes (`sb-000`…), each with one running workload
    /// (the last sandbox is Stopped with a never-started workload, so
    /// its pod stats carry no measurements — the unary semantics for
    /// a non-ready sandbox). Extra removed sandbox `sb-gone` proves
    /// tombstones are excluded. Sandbox labels: `app=manypod` on all;
    /// `fullbatch=yes` on the first 64; `plusbatch=yes` on the first
    /// 65 (label filters select exactly 64 / 65 sandboxes).
    fn many_sandboxes_fixture(name: &str, count: usize) -> Fixture {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-stats-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = boot_without_vm(&root);
        let mut sandboxes = Vec::new();
        let mut engine_ids = Vec::new();
        for i in 0..count {
            let spec: crate::daemon::engine::Spec = serde_json::from_value(serde_json::json!({
                "image": "example/app:v1", "image_id": "sha256:cfg", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
                "restart": {"name": "no", "max_retries": 0}
            }))
            .unwrap();
            let image = kiri_image::Image {
                mirror: None,
                name: "example/app:v1".into(),
                digest: "sha256:cfg".into(),
                index_digest: None,
                config_digest: "sha256:cfg".into(),
                layers: Vec::new(),
                size: 0,
                platform: "linux/amd64".into(),
                created: String::new(),
                pulled_at: 0,
                config: Default::default(),
            };
            let id = engine
                .create(Some(format!("pod-{i}")), spec, &image)
                .unwrap();
            let last = i + 1 == count;
            if !last {
                engine.set_status(&id, EngineStatus::Running);
            }
            engine_ids.push(id.clone());
            let mut labels = BTreeMap::from([("app".into(), "manypod".into())]);
            if i < 64 {
                labels.insert("fullbatch".into(), "yes".into());
            }
            if i < 65 {
                labels.insert("plusbatch".into(), "yes".into());
            }
            sandboxes.push(PodSandboxRecord {
                sandbox_id: format!("sb-{i:03}"),
                pause_container_id: None,
                metadata_name: format!("pod-{i:03}"),
                namespace: "default".into(),
                uid: format!("uid-{i:03}"),
                attempt: 0,
                hostname: format!("pod-{i:03}"),
                log_directory: "/var/log/pods/x".into(),
                sysctls: BTreeMap::new(),
                dns_config: None,
                port_mappings: Vec::new(),
                labels,
                annotations: BTreeMap::new(),
                state: if last {
                    RecordState::Stopped
                } else {
                    RecordState::Ready
                },
                created_ns: 1,
                runtime_handler: String::new(),
                cgroup_parent: String::new(),
                namespace_options: None,
                workload_containers: vec![ContainerRecord {
                    container_id: format!("w-{i:03}"),
                    engine_container_id: Some(id),
                    metadata_name: format!("w-{i:03}"),
                    metadata_attempt: 0,
                    image: ImageRecord {
                        image: "example/app:v1".into(),
                        image_ref: String::new(),
                        image_id: "sha256:cfg".into(),
                        annotations: BTreeMap::new(),
                    },
                    labels: BTreeMap::from([("app".into(), "web".into())]),
                    annotations: BTreeMap::new(),
                    log_path: "app/0.log".into(),
                    stdin_once: false,
                    mounts: Vec::new(),
                    state: if last {
                        WorkloadState::Created
                    } else {
                        WorkloadState::Running
                    },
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
            });
        }
        // A removed tombstone sandbox: never sampled, never listed.
        sandboxes.push(PodSandboxRecord {
            sandbox_id: "sb-gone".into(),
            pause_container_id: None,
            metadata_name: "gone".into(),
            namespace: "default".into(),
            uid: "uid-gone".into(),
            attempt: 0,
            hostname: "gone".into(),
            log_directory: "/var/log/pods/x".into(),
            sysctls: BTreeMap::new(),
            dns_config: None,
            port_mappings: Vec::new(),
            labels: BTreeMap::from([("app".into(), "manypod".into())]),
            annotations: BTreeMap::new(),
            state: RecordState::Removed,
            created_ns: 1,
            runtime_handler: String::new(),
            cgroup_parent: String::new(),
            namespace_options: None,
            workload_containers: vec![ContainerRecord {
                container_id: "w-gone".into(),
                engine_container_id: Some("eng-gone".into()),
                metadata_name: "w-gone".into(),
                metadata_attempt: 0,
                image: ImageRecord {
                    image: "example/app:v1".into(),
                    image_ref: String::new(),
                    image_id: "sha256:cfg".into(),
                    annotations: BTreeMap::new(),
                },
                labels: BTreeMap::new(),
                annotations: BTreeMap::new(),
                log_path: "app/0.log".into(),
                stdin_once: false,
                mounts: Vec::new(),
                state: WorkloadState::Running,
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
        });
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(&root).0));
        for sandbox in sandboxes {
            pod_store.lock().unwrap().add_sandbox(sandbox).unwrap();
        }

        let samples: Arc<Mutex<BTreeMap<String, Option<kiri_proto::ContainerStats>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let (samples2, calls2) = (samples.clone(), calls.clone());
        let sampler: Arc<
            dyn Fn(&Engine, &str) -> Result<kiri_proto::ContainerStats, EngineError> + Send + Sync,
        > = Arc::new(move |_engine, id| {
            calls2.lock().unwrap().push(id.to_string());
            match samples2.lock().unwrap().get(id) {
                Some(Some(s)) => Ok(*s),
                Some(None) => Err(EngineError::Io(std::io::Error::other("sampler boom"))),
                None => Err(EngineError::Conflict("not sampled".into())),
            }
        });
        let config = CriConfig::from_value("").unwrap().with_cni(
            Some(root.join("no-conf")),
            Some(root.join("no-bin")),
            std::time::Duration::from_secs(5),
        );
        let svc =
            RuntimeServiceImpl::new(engine, config, pod_store, Vec::new()).with_stats_fn(sampler);
        let fx = Fixture {
            root,
            svc,
            samples,
            calls,
        };
        for (i, id) in engine_ids.iter().enumerate() {
            // The last (Stopped) sandbox's workload is never sampled;
            // registering a sample proves nothing: the Engine probe
            // (not Running) is what excludes it, as in the unary RPC.
            set_sample(
                &fx,
                id,
                Some(sample(1_000 * (i as u64 + 1), 2000, 500, 4000, 2)),
            );
        }
        fx
    }

    /// `count` running workloads (`c-000`…), all in one sandbox
    /// `sb-many`, each with a registered sample. Labels: every workload
    /// has `app=many`; the first 64 also `fullbatch=yes`; the first 65
    /// also `plusbatch=yes` — so label filters can select exactly one
    /// full batch (64), one batch plus one (65), or a single item.
    fn many_running_fixture(name: &str, count: usize) -> (Fixture, Vec<String>) {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-stats-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = boot_without_vm(&root);
        let mut engine_ids = Vec::new();
        let mut workloads = Vec::new();
        for i in 0..count {
            let spec: crate::daemon::engine::Spec = serde_json::from_value(serde_json::json!({
                "image": "example/app:v1", "image_id": "sha256:cfg", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
                "restart": {"name": "no", "max_retries": 0}
            }))
            .unwrap();
            let image = kiri_image::Image {
                mirror: None,
                name: "example/app:v1".into(),
                digest: "sha256:cfg".into(),
                index_digest: None,
                config_digest: "sha256:cfg".into(),
                layers: Vec::new(),
                size: 0,
                platform: "linux/amd64".into(),
                created: String::new(),
                pulled_at: 0,
                config: Default::default(),
            };
            let id = engine
                .create(Some(format!("many-{i}")), spec, &image)
                .unwrap();
            engine.set_status(&id, EngineStatus::Running);
            let mut labels = BTreeMap::from([("app".into(), "many".into())]);
            if i < 64 {
                labels.insert("fullbatch".into(), "yes".into());
            }
            if i < 65 {
                labels.insert("plusbatch".into(), "yes".into());
            }
            workloads.push(ContainerRecord {
                container_id: format!("c-{i:03}"),
                engine_container_id: Some(id.clone()),
                metadata_name: format!("c-{i:03}"),
                metadata_attempt: 0,
                image: ImageRecord {
                    image: "example/app:v1".into(),
                    image_ref: String::new(),
                    image_id: "sha256:cfg".into(),
                    annotations: BTreeMap::new(),
                },
                labels,
                annotations: BTreeMap::new(),
                log_path: "app/0.log".into(),
                stdin_once: false,
                mounts: Vec::new(),
                state: WorkloadState::Running,
                created_ns: 1,
                started_ns: None,
                finished_ns: None,
                exit_code: 0,
            });
            engine_ids.push(id);
        }
        let sandbox = PodSandboxRecord {
            sandbox_id: "sb-many".into(),
            pause_container_id: None,
            metadata_name: "many".into(),
            namespace: "default".into(),
            uid: "uid-many".into(),
            attempt: 0,
            hostname: "many".into(),
            log_directory: "/var/log/pods/x".into(),
            sysctls: BTreeMap::new(),
            dns_config: None,
            port_mappings: Vec::new(),
            labels: BTreeMap::from([("app".into(), "many".into())]),
            annotations: BTreeMap::new(),
            state: RecordState::Ready,
            created_ns: 1,
            runtime_handler: String::new(),
            cgroup_parent: String::new(),
            namespace_options: None,
            workload_containers: workloads,
            cni: Default::default(),
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
        };
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(&root).0));
        pod_store.lock().unwrap().add_sandbox(sandbox).unwrap();

        let samples: Arc<Mutex<BTreeMap<String, Option<kiri_proto::ContainerStats>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let (samples2, calls2) = (samples.clone(), calls.clone());
        let sampler: Arc<
            dyn Fn(&Engine, &str) -> Result<kiri_proto::ContainerStats, EngineError> + Send + Sync,
        > = Arc::new(move |_engine, id| {
            calls2.lock().unwrap().push(id.to_string());
            match samples2.lock().unwrap().get(id) {
                Some(Some(s)) => Ok(*s),
                Some(None) => Err(EngineError::Io(std::io::Error::other("sampler boom"))),
                None => Err(EngineError::Conflict("not sampled".into())),
            }
        });
        let config = CriConfig::from_value("").unwrap().with_cni(
            Some(root.join("no-conf")),
            Some(root.join("no-bin")),
            std::time::Duration::from_secs(5),
        );
        let svc =
            RuntimeServiceImpl::new(engine, config, pod_store, Vec::new()).with_stats_fn(sampler);
        let fx = Fixture {
            root,
            svc,
            samples,
            calls,
        };
        for (i, id) in engine_ids.iter().enumerate() {
            set_sample(
                &fx,
                id,
                Some(sample(1_000 * (i as u64 + 1), 2000, 500, 0, 1)),
            );
        }
        (fx, engine_ids)
    }

    #[tokio::test]
    async fn container_stats_maps_running_and_attributes_only_when_stopped() {
        let (fx, running_id, stopped_id) = fixture("single");
        set_sample(
            &fx,
            &running_id,
            Some(sample(2_000_000, 1000, 300, 4000, 3)),
        );
        // Even with a sample registered, a stopped container is not sampled.
        set_sample(&fx, &stopped_id, Some(sample(9, 9, 0, 9, 9)));

        let resp = fx
            .svc
            .container_stats(ContainerStatsRequest {
                container_id: "running".into(),
            })
            .await
            .unwrap();
        let st = resp.get_ref().stats.as_ref().unwrap();
        assert_eq!(st.attributes.as_ref().unwrap().id, "running");
        assert_eq!(
            st.cpu
                .as_ref()
                .unwrap()
                .usage_core_nano_seconds
                .as_ref()
                .unwrap()
                .value,
            2_000_000_000,
            "microseconds become nanoseconds"
        );
        assert!(st.cpu.as_ref().unwrap().timestamp > 0);
        assert!(st.cpu.as_ref().unwrap().usage_nano_cores.is_none());
        let mem = st.memory.as_ref().unwrap();
        assert_eq!(mem.working_set_bytes.as_ref().unwrap().value, 700);
        assert_eq!(mem.usage_bytes.as_ref().unwrap().value, 1000);
        assert_eq!(mem.available_bytes.as_ref().unwrap().value, 3300);
        assert!(mem.rss_bytes.is_none() && mem.page_faults.is_none());
        assert!(st.writable_layer.is_none() && st.swap.is_none() && st.io.is_none());

        let resp = fx
            .svc
            .container_stats(ContainerStatsRequest {
                container_id: "stopped".into(),
            })
            .await
            .unwrap();
        let st = resp.get_ref().stats.as_ref().unwrap();
        assert_eq!(st.attributes.as_ref().unwrap().id, "stopped");
        assert!(
            st.cpu.is_none() && st.memory.is_none(),
            "no fabricated zeros"
        );
        assert!(
            !fx.calls.lock().unwrap().iter().any(|c| *c == stopped_id),
            "a stopped container is never sampled"
        );
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn container_stats_validates_and_reports_missing() {
        let (fx, _, _) = fixture("validate");
        let err = fx
            .svc
            .container_stats(ContainerStatsRequest {
                container_id: " ".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = fx
            .svc
            .container_stats(ContainerStatsRequest {
                container_id: "no-such".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn container_stats_running_sample_failure_is_internal() {
        let (fx, running_id, _) = fixture("sample-fails");
        set_sample(&fx, &running_id, None);
        let err = fx
            .svc
            .container_stats(ContainerStatsRequest {
                container_id: "running".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal, "{err}");
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn list_container_stats_filters_and_matches_single() {
        let (fx, running_id, _) = fixture("list");
        set_sample(&fx, &running_id, Some(sample(5_000, 2000, 500, 0, 1)));

        let all = fx
            .svc
            .list_container_stats(ListContainerStatsRequest { filter: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            all.stats.len(),
            1,
            "only the running container: {:?}",
            all.stats
        );
        // Unlimited memory: no available figure is invented.
        let mem = all.stats[0].memory.as_ref().unwrap();
        assert_eq!(mem.working_set_bytes.as_ref().unwrap().value, 1500);
        assert!(mem.available_bytes.is_none());

        // Consistency with the single-container call.
        let single = fx
            .svc
            .container_stats(ContainerStatsRequest {
                container_id: "running".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .stats
            .unwrap();
        assert_eq!(
            single.cpu.unwrap().usage_core_nano_seconds,
            all.stats[0].cpu.clone().unwrap().usage_core_nano_seconds
        );

        let by_label = fx
            .svc
            .list_container_stats(ListContainerStatsRequest {
                filter: Some(ContainerStatsFilter {
                    id: String::new(),
                    pod_sandbox_id: String::new(),
                    label_selector: std::collections::HashMap::from([("app".into(), "web".into())]),
                }),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(by_label.stats.len(), 1);
        let by_pod = fx
            .svc
            .list_container_stats(ListContainerStatsRequest {
                filter: Some(ContainerStatsFilter {
                    id: "running".into(),
                    pod_sandbox_id: "sb1".into(),
                    label_selector: std::collections::HashMap::new(),
                }),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(by_pod.stats.len(), 1);
        let wrong_pod = fx
            .svc
            .list_container_stats(ListContainerStatsRequest {
                filter: Some(ContainerStatsFilter {
                    id: String::new(),
                    pod_sandbox_id: "other".into(),
                    label_selector: std::collections::HashMap::new(),
                }),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(wrong_pod.stats.is_empty());
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn stream_container_stats_matches_unary_filters() {
        let (fx, running_id, _) = fixture("stream-filters");
        set_sample(&fx, &running_id, Some(sample(5_000, 2000, 500, 0, 1)));

        // No filter: identical ids and measurements as the unary list
        // from the same fixture (timestamps legitimately differ).
        let unary = fx
            .svc
            .list_container_stats(ListContainerStatsRequest { filter: None })
            .await
            .unwrap()
            .into_inner();
        let chunks = drain_container_streams(
            fx.svc
                .stream_container_stats(StreamContainerStatsRequest { filter: None })
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].container_stats.len(), 1);
        let streamed = &chunks[0].container_stats;
        assert_eq!(streamed.len(), unary.stats.len());
        assert_eq!(
            streamed[0].attributes.as_ref().unwrap().id,
            unary.stats[0].attributes.as_ref().unwrap().id,
            "the stopped workload is excluded exactly as unary excludes it"
        );
        assert_eq!(
            streamed[0].cpu.as_ref().unwrap().usage_core_nano_seconds,
            unary.stats[0].cpu.as_ref().unwrap().usage_core_nano_seconds
        );
        assert_eq!(
            streamed[0].memory.as_ref().unwrap().working_set_bytes,
            unary.stats[0].memory.as_ref().unwrap().working_set_bytes
        );

        let filter = |id: &str, pod: &str, labels: &[(&str, &str)]| {
            Some(ContainerStatsFilter {
                id: id.into(),
                pod_sandbox_id: pod.into(),
                label_selector: labels
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            })
        };
        let cases: Vec<(Option<ContainerStatsFilter>, Vec<&str>)> = vec![
            (filter("running", "", &[]), vec!["running"]),
            // Unary trims ids; the stream must keep that exact behavior.
            (filter(" running ", "", &[]), vec!["running"]),
            (filter("", "sb1", &[]), vec!["running"]),
            (filter("", "", &[("app", "web")]), vec!["running"]),
            (filter("running", "sb1", &[("app", "web")]), vec!["running"]),
            // Combined mismatch: the stopped workload's label matches
            // nothing running.
            (filter("running", "sb1", &[("app", "db")]), vec![]),
            (filter("", "other", &[]), vec![]),
            // The stopped workload itself is never included.
            (filter("stopped", "", &[]), vec![]),
            (filter("no-such", "", &[]), vec![]),
        ];
        for (f, expect) in cases {
            let chunks = drain_container_streams(
                fx.svc
                    .stream_container_stats(StreamContainerStatsRequest { filter: f })
                    .await
                    .unwrap(),
            )
            .await;
            if expect.is_empty() {
                assert!(
                    chunks.is_empty(),
                    "an empty result is immediate EOF, never an empty batch"
                );
            } else {
                assert!(
                    chunks.iter().all(|c| !c.container_stats.is_empty()),
                    "no empty response batches"
                );
                assert_eq!(stream_ids(&chunks), expect);
            }
        }

        // Explicit EOF: an empty-match stream ends at once.
        let resp = fx
            .svc
            .stream_container_stats(StreamContainerStatsRequest {
                filter: filter("", "other", &[]),
            })
            .await
            .unwrap();
        use tokio_stream::StreamExt as _;
        let mut stream = resp.into_inner();
        let first = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
            .await
            .expect("empty stream must end promptly");
        assert!(first.is_none(), "EOF with no batches");
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn stream_container_stats_batch_boundaries() {
        use tokio_stream::StreamExt as _;
        let (fx, _) = many_running_fixture("stream-batches", 129);
        let label = |k: &str, v: &str| {
            Some(ContainerStatsFilter {
                id: String::new(),
                pod_sandbox_id: String::new(),
                label_selector: std::collections::HashMap::from([(k.into(), v.into())]),
            })
        };

        // Multiple full batches plus a remainder: 129 = 64 + 64 + 1.
        let chunks = drain_container_streams(
            fx.svc
                .stream_container_stats(StreamContainerStatsRequest { filter: None })
                .await
                .unwrap(),
        )
        .await;
        let sizes: Vec<usize> = chunks.iter().map(|c| c.container_stats.len()).collect();
        assert_eq!(sizes, [64, 64, 1], "bounded batches, remainder last");
        let ids = stream_ids(&chunks);
        assert_eq!(ids.len(), 129);
        let unique: std::collections::HashSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), 129, "no duplicates across batches");
        let expected: Vec<String> = (0..129).map(|i| format!("c-{i:03}")).collect();
        assert_eq!(ids, expected, "no missing ids, fixture order preserved");
        // The stream is the unary result, item for item.
        let unary_ids: Vec<String> = fx
            .svc
            .list_container_stats(ListContainerStatsRequest { filter: None })
            .await
            .unwrap()
            .into_inner()
            .stats
            .iter()
            .map(|s| s.attributes.as_ref().unwrap().id.clone())
            .collect();
        assert_eq!(ids, unary_ids);

        // Exactly one full batch (64 selected by label).
        let chunks = drain_container_streams(
            fx.svc
                .stream_container_stats(StreamContainerStatsRequest {
                    filter: label("fullbatch", "yes"),
                })
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            chunks
                .iter()
                .map(|c| c.container_stats.len())
                .collect::<Vec<_>>(),
            [64]
        );
        assert_eq!(stream_ids(&chunks)[63], "c-063");

        // One item beyond the batch boundary (65 selected by label).
        let chunks = drain_container_streams(
            fx.svc
                .stream_container_stats(StreamContainerStatsRequest {
                    filter: label("plusbatch", "yes"),
                })
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            chunks
                .iter()
                .map(|c| c.container_stats.len())
                .collect::<Vec<_>>(),
            [64, 1]
        );
        assert_eq!(stream_ids(&chunks)[64], "c-064");

        // One result.
        let chunks = drain_container_streams(
            fx.svc
                .stream_container_stats(StreamContainerStatsRequest {
                    filter: Some(ContainerStatsFilter {
                        id: "c-042".into(),
                        pod_sandbox_id: "sb-many".into(),
                        label_selector: std::collections::HashMap::new(),
                    }),
                })
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(stream_ids(&chunks), ["c-042"]);
        assert_eq!(chunks.len(), 1);

        // Client disconnect mid-stream: dropping the stream after the
        // first batch stops delivery cleanly (this is what tonic does
        // on a cancelled/reset connection; the pre-collected batches
        // are in-memory items, so no send error can masquerade as a
        // truncated successful stream).
        let resp = fx
            .svc
            .stream_container_stats(StreamContainerStatsRequest { filter: None })
            .await
            .unwrap();
        let mut stream = resp.into_inner();
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.container_stats.len(), 64);
        drop(stream);
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn stream_container_stats_collection_error_propagates() {
        let (fx, running_id, _) = fixture("stream-collerr");
        set_sample(&fx, &running_id, Some(sample(5_000, 2000, 500, 0, 1)));
        // Poison the pod-store mutex: the collection step must fail
        // the RPC with Internal before any stream is produced — the
        // same error the unary list returns — never a successful
        // (truncated) stream.
        let store = fx.svc.pod_store().clone();
        let poisoned = std::thread::spawn(move || {
            let _guard = store.lock().unwrap();
            panic!("poison the pod-store mutex");
        });
        assert!(poisoned.join().is_err());

        let err = fx
            .svc
            .stream_container_stats(StreamContainerStatsRequest { filter: None })
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal, "{err}");
        let err = fx
            .svc
            .list_container_stats(ListContainerStatsRequest { filter: None })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal, "{err}");
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn stream_container_stats_cancellation_while_collecting() {
        // The sampler blocks until released: cancelling (dropping)
        // the handler future mid-collection must abandon the call
        // promptly instead of completing a stream.
        let (fx, _running_id, _) = fixture("stream-cancel");
        let root = fx.root.clone();
        let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let rel = release.clone();
        let svc = fx.svc.with_stats_fn(Arc::new(move |_engine, _id| {
            let (lock, cv) = &*rel;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cv
                    .wait_timeout(released, std::time::Duration::from_millis(50))
                    .unwrap()
                    .0;
            }
            Err(EngineError::Conflict("released".into()))
        }));

        let timed = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            svc.stream_container_stats(StreamContainerStatsRequest { filter: None }),
        )
        .await;
        assert!(
            timed.is_err(),
            "a cancelled collection must not complete a stream"
        );
        // Let the abandoned blocking sampler finish so the test
        // runtime can shut down cleanly.
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn pod_sandbox_stats_aggregates_sampled_workloads() {
        let (fx, running_id, _) = fixture("pod");
        set_sample(
            &fx,
            &running_id,
            Some(sample(2_000_000, 1000, 300, 4000, 3)),
        );

        let resp = fx
            .svc
            .pod_sandbox_stats(PodSandboxStatsRequest {
                pod_sandbox_id: "sb1".into(),
            })
            .await
            .unwrap();
        let st = resp.get_ref().stats.as_ref().unwrap();
        let attrs = st.attributes.as_ref().unwrap();
        assert_eq!(attrs.id, "sb1");
        assert_eq!(attrs.metadata.as_ref().unwrap().name, "web");
        assert_eq!(attrs.metadata.as_ref().unwrap().attempt, 2);
        let linux = st.linux.as_ref().unwrap();
        assert_eq!(
            linux.containers.len(),
            1,
            "the stopped workload has no sample"
        );
        assert_eq!(
            linux
                .cpu
                .as_ref()
                .unwrap()
                .usage_core_nano_seconds
                .as_ref()
                .unwrap()
                .value,
            2_000_000_000
        );
        assert_eq!(
            linux
                .memory
                .as_ref()
                .unwrap()
                .working_set_bytes
                .as_ref()
                .unwrap()
                .value,
            700
        );
        assert_eq!(
            linux
                .process
                .as_ref()
                .unwrap()
                .process_count
                .as_ref()
                .unwrap()
                .value,
            3
        );
        assert!(linux.network.is_none() && linux.io.is_none());

        let err = fx
            .svc
            .pod_sandbox_stats(PodSandboxStatsRequest {
                pod_sandbox_id: " ".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = fx
            .svc
            .pod_sandbox_stats(PodSandboxStatsRequest {
                pod_sandbox_id: "no-such".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        let list = fx
            .svc
            .list_pod_sandbox_stats(ListPodSandboxStatsRequest {
                filter: Some(PodSandboxStatsFilter {
                    id: String::new(),
                    label_selector: std::collections::HashMap::from([("app".into(), "web".into())]),
                }),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(list.stats.len(), 1);
        assert_eq!(list.stats[0].attributes.as_ref().unwrap().id, "sb1");
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn pod_sandbox_stats_without_samples_has_empty_linux() {
        let (fx, _, _) = fixture("pod-empty");
        // No samples registered: the stopped workload only.
        let resp = fx
            .svc
            .pod_sandbox_stats(PodSandboxStatsRequest {
                pod_sandbox_id: "sb1".into(),
            })
            .await
            .unwrap();
        let linux = resp
            .get_ref()
            .stats
            .as_ref()
            .unwrap()
            .linux
            .as_ref()
            .unwrap();
        assert!(linux.containers.is_empty());
        assert!(linux.cpu.is_none() && linux.memory.is_none() && linux.process.is_none());
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn pod_stats_omit_aggregates_when_a_running_sample_fails() {
        let (fx, running_id, _) = fixture("pod-incomplete");
        // A second *running* workload in the same sandbox, created the
        // way the fixture creates the first one.
        let engine = fx.svc.engine();
        let spec: crate::daemon::engine::Spec = serde_json::from_value(serde_json::json!({
            "image": "example/app:v1", "image_id": "sha256:cfg", "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let image = kiri_image::Image {
            mirror: None,
            name: "example/app:v1".into(),
            digest: "sha256:cfg".into(),
            index_digest: None,
            config_digest: "sha256:cfg".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/amd64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let running2_id = engine
            .create(Some("running-two".into()), spec, &image)
            .unwrap();
        engine.set_status(&running2_id, EngineStatus::Running);
        fx.svc
            .pod_store()
            .lock()
            .unwrap()
            .add_container(
                "sb1",
                ContainerRecord {
                    container_id: "running2".into(),
                    engine_container_id: Some(running2_id.clone()),
                    metadata_name: "running2".into(),
                    metadata_attempt: 0,
                    image: ImageRecord {
                        image: "example/app:v1".into(),
                        image_ref: String::new(),
                        image_id: "sha256:cfg".into(),
                        annotations: BTreeMap::new(),
                    },
                    labels: BTreeMap::from([("app".into(), "web2".into())]),
                    annotations: BTreeMap::new(),
                    log_path: "app/0.log".into(),
                    stdin_once: false,
                    mounts: Vec::new(),
                    state: WorkloadState::Running,
                    created_ns: 1,
                    started_ns: None,
                    finished_ns: None,
                    exit_code: 0,
                },
            )
            .unwrap();

        // One running workload samples, the other fails, and the
        // fixture's stopped workload is present throughout (absent,
        // not a failure).
        set_sample(
            &fx,
            &running_id,
            Some(sample(2_000_000, 1000, 300, 4000, 3)),
        );
        set_sample(&fx, &running2_id, None);

        let resp = fx
            .svc
            .pod_sandbox_stats(PodSandboxStatsRequest {
                pod_sandbox_id: "sb1".into(),
            })
            .await
            .unwrap();
        let linux = resp
            .get_ref()
            .stats
            .as_ref()
            .unwrap()
            .linux
            .as_ref()
            .unwrap();
        assert_eq!(
            linux.containers.len(),
            1,
            "the successfully sampled workload is still reported"
        );
        assert_eq!(
            linux.containers[0].attributes.as_ref().unwrap().id,
            "running"
        );
        assert!(
            linux.cpu.is_none() && linux.memory.is_none() && linux.process.is_none(),
            "aggregates are omitted, not silently underreported: {:?}",
            linux
        );

        let list = fx
            .svc
            .list_pod_sandbox_stats(ListPodSandboxStatsRequest { filter: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(list.stats.len(), 1);
        let linux = list.stats[0].linux.as_ref().unwrap();
        assert_eq!(linux.containers.len(), 1);
        assert!(
            linux.cpu.is_none() && linux.memory.is_none() && linux.process.is_none(),
            "list aggregates are likewise omitted when incomplete"
        );

        // Once the failing workload samples again, the aggregates
        // return as the sum over both running workloads (the stopped
        // one still contributes nothing).
        set_sample(&fx, &running2_id, Some(sample(1_000_000, 2000, 500, 0, 4)));
        let resp = fx
            .svc
            .pod_sandbox_stats(PodSandboxStatsRequest {
                pod_sandbox_id: "sb1".into(),
            })
            .await
            .unwrap();
        let linux = resp
            .get_ref()
            .stats
            .as_ref()
            .unwrap()
            .linux
            .as_ref()
            .unwrap();
        assert_eq!(linux.containers.len(), 2);
        assert_eq!(
            linux
                .cpu
                .as_ref()
                .unwrap()
                .usage_core_nano_seconds
                .as_ref()
                .unwrap()
                .value,
            3_000_000_000,
            "complete aggregates sum both running workloads"
        );
        assert_eq!(
            linux
                .memory
                .as_ref()
                .unwrap()
                .working_set_bytes
                .as_ref()
                .unwrap()
                .value,
            2200
        );
        assert_eq!(
            linux
                .process
                .as_ref()
                .unwrap()
                .process_count
                .as_ref()
                .unwrap()
                .value,
            7
        );
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn stream_pod_sandbox_stats_matches_unary_filters() {
        let (fx, running_id, _) = fixture("stream-pod-filters");
        set_sample(
            &fx,
            &running_id,
            Some(sample(2_000_000, 1000, 300, 4000, 3)),
        );

        // No filter: identical sandbox ids and aggregates as unary.
        let unary = fx
            .svc
            .list_pod_sandbox_stats(ListPodSandboxStatsRequest { filter: None })
            .await
            .unwrap()
            .into_inner();
        let chunks = drain_pod_streams(
            fx.svc
                .stream_pod_sandbox_stats(StreamPodSandboxStatsRequest { filter: None })
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].pod_sandbox_stats.len(), 1);
        let streamed = &chunks[0].pod_sandbox_stats[0];
        assert_eq!(
            streamed.attributes.as_ref().unwrap().id,
            unary.stats[0].attributes.as_ref().unwrap().id
        );
        let linux = streamed.linux.as_ref().unwrap();
        let unary_linux = unary.stats[0].linux.as_ref().unwrap();
        assert_eq!(linux.containers.len(), unary_linux.containers.len());
        assert_eq!(
            linux.cpu.as_ref().unwrap().usage_core_nano_seconds,
            unary_linux.cpu.as_ref().unwrap().usage_core_nano_seconds
        );
        assert_eq!(
            streamed.attributes.as_ref().unwrap().id,
            "sb1",
            "the pause container is not a sandbox and never appears"
        );

        let filter = |id: &str, labels: &[(&str, &str)]| {
            Some(PodSandboxStatsFilter {
                id: id.into(),
                label_selector: labels
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            })
        };
        let cases: Vec<(Option<PodSandboxStatsFilter>, Vec<&str>)> = vec![
            (filter("sb1", &[]), vec!["sb1"]),
            // Unary trims the id filter; the stream keeps that exactly.
            (filter(" sb1 ", &[]), vec!["sb1"]),
            (filter("", &[("app", "web")]), vec!["sb1"]),
            (filter("sb1", &[("app", "web")]), vec!["sb1"]),
            (filter("sb1", &[("app", "db")]), vec![]),
            (filter("no-such", &[]), vec![]),
            (filter("", &[("app", "nope")]), vec![]),
        ];
        for (f, expect) in cases {
            let chunks = drain_pod_streams(
                fx.svc
                    .stream_pod_sandbox_stats(StreamPodSandboxStatsRequest { filter: f })
                    .await
                    .unwrap(),
            )
            .await;
            if expect.is_empty() {
                assert!(
                    chunks.is_empty(),
                    "an empty result is immediate EOF, never an empty batch"
                );
            } else {
                assert!(
                    chunks.iter().all(|c| !c.pod_sandbox_stats.is_empty()),
                    "no empty response batches"
                );
                assert_eq!(pod_stream_ids(&chunks), expect);
            }
        }

        // Explicit EOF: an empty-match stream ends at once.
        let resp = fx
            .svc
            .stream_pod_sandbox_stats(StreamPodSandboxStatsRequest {
                filter: filter("no-such", &[]),
            })
            .await
            .unwrap();
        use tokio_stream::StreamExt as _;
        let mut stream = resp.into_inner();
        let first = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
            .await
            .expect("empty stream must end promptly");
        assert!(first.is_none(), "EOF with no batches");
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn stream_pod_sandbox_stats_omits_aggregates_when_incomplete() {
        let (fx, running_id, stopped_id) = fixture("stream-pod-incomplete");
        // The fixture's second workload is Engine-Created; promote it
        // to Engine-Running so its (failing) sample makes the pod
        // sample set incomplete, exactly as in the unary test.
        fx.svc
            .engine()
            .set_status(&stopped_id, EngineStatus::Running);
        set_sample(
            &fx,
            &running_id,
            Some(sample(2_000_000, 1000, 300, 4000, 3)),
        );
        set_sample(&fx, &stopped_id, None);

        let chunks = drain_pod_streams(
            fx.svc
                .stream_pod_sandbox_stats(StreamPodSandboxStatsRequest { filter: None })
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(pod_stream_ids(&chunks), ["sb1"]);
        let linux = chunks[0].pod_sandbox_stats[0].linux.as_ref().unwrap();
        assert_eq!(
            linux.containers.len(),
            1,
            "the successfully sampled workload is still reported"
        );
        assert_eq!(
            linux.containers[0].attributes.as_ref().unwrap().id,
            "running"
        );
        assert!(
            linux.cpu.is_none() && linux.memory.is_none() && linux.process.is_none(),
            "aggregates omitted, not silently underreported, when a \
             running workload's sample fails: {:?}",
            linux
        );
        // Unary agrees, item for item.
        let unary = fx
            .svc
            .list_pod_sandbox_stats(ListPodSandboxStatsRequest { filter: None })
            .await
            .unwrap()
            .into_inner();
        let ulinux = unary.stats[0].linux.as_ref().unwrap();
        assert_eq!(ulinux.containers.len(), 1);
        assert!(ulinux.cpu.is_none() && ulinux.memory.is_none() && ulinux.process.is_none());

        // Once the failing workload samples, complete aggregates
        // return over both running workloads.
        set_sample(&fx, &stopped_id, Some(sample(1_000_000, 2000, 500, 0, 4)));
        let chunks = drain_pod_streams(
            fx.svc
                .stream_pod_sandbox_stats(StreamPodSandboxStatsRequest { filter: None })
                .await
                .unwrap(),
        )
        .await;
        let linux = chunks[0].pod_sandbox_stats[0].linux.as_ref().unwrap();
        assert_eq!(linux.containers.len(), 2);
        assert_eq!(
            linux
                .cpu
                .as_ref()
                .unwrap()
                .usage_core_nano_seconds
                .as_ref()
                .unwrap()
                .value,
            3_000_000_000
        );
        assert_eq!(
            linux
                .process
                .as_ref()
                .unwrap()
                .process_count
                .as_ref()
                .unwrap()
                .value,
            7
        );
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn stream_pod_sandbox_stats_batch_boundaries() {
        use tokio_stream::StreamExt as _;
        let fx = many_sandboxes_fixture("stream-pod-batches", 129);
        let label = |k: &str, v: &str| {
            Some(PodSandboxStatsFilter {
                id: String::new(),
                label_selector: std::collections::HashMap::from([(k.into(), v.into())]),
            })
        };

        // Multiple full batches plus a remainder: 129 = 64 + 64 + 1.
        // The removed tombstone sandbox is excluded; the Stopped last
        // sandbox is included exactly as unary includes it.
        let chunks = drain_pod_streams(
            fx.svc
                .stream_pod_sandbox_stats(StreamPodSandboxStatsRequest { filter: None })
                .await
                .unwrap(),
        )
        .await;
        let sizes: Vec<usize> = chunks.iter().map(|c| c.pod_sandbox_stats.len()).collect();
        assert_eq!(sizes, [64, 64, 1], "bounded batches, remainder last");
        let ids = pod_stream_ids(&chunks);
        assert_eq!(ids.len(), 129);
        let unique: std::collections::HashSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), 129, "no duplicates across batches");
        let expected: Vec<String> = (0..129).map(|i| format!("sb-{i:03}")).collect();
        assert_eq!(ids, expected, "no missing ids; tombstone excluded");
        assert!(!ids.iter().any(|id| id == "sb-gone"));
        // First sandbox: complete aggregates from its one workload.
        let first_linux = chunks[0].pod_sandbox_stats[0].linux.as_ref().unwrap();
        assert_eq!(first_linux.containers.len(), 1);
        assert_eq!(
            first_linux
                .cpu
                .as_ref()
                .unwrap()
                .usage_core_nano_seconds
                .as_ref()
                .unwrap()
                .value,
            1_000_000,
            "1000 µs becomes 1_000_000 ns"
        );
        // Last (Stopped) sandbox: attributes with no measurements —
        // never fabricated zeros, exactly the unary semantics.
        let last = chunks[2].pod_sandbox_stats[0].linux.as_ref().unwrap();
        assert!(last.containers.is_empty());
        assert!(last.cpu.is_none() && last.memory.is_none() && last.process.is_none());
        // Stream ids are the unary ids, in order.
        let unary_ids: Vec<String> = fx
            .svc
            .list_pod_sandbox_stats(ListPodSandboxStatsRequest { filter: None })
            .await
            .unwrap()
            .into_inner()
            .stats
            .iter()
            .map(|s| s.attributes.as_ref().unwrap().id.clone())
            .collect();
        assert_eq!(ids, unary_ids);

        // Exactly one full batch (64 selected by label).
        let chunks = drain_pod_streams(
            fx.svc
                .stream_pod_sandbox_stats(StreamPodSandboxStatsRequest {
                    filter: label("fullbatch", "yes"),
                })
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            chunks
                .iter()
                .map(|c| c.pod_sandbox_stats.len())
                .collect::<Vec<_>>(),
            [64]
        );
        assert_eq!(pod_stream_ids(&chunks)[63], "sb-063");

        // One item beyond the batch boundary (65 selected by label).
        let chunks = drain_pod_streams(
            fx.svc
                .stream_pod_sandbox_stats(StreamPodSandboxStatsRequest {
                    filter: label("plusbatch", "yes"),
                })
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            chunks
                .iter()
                .map(|c| c.pod_sandbox_stats.len())
                .collect::<Vec<_>>(),
            [64, 1]
        );
        assert_eq!(pod_stream_ids(&chunks)[64], "sb-064");

        // One result.
        let chunks = drain_pod_streams(
            fx.svc
                .stream_pod_sandbox_stats(StreamPodSandboxStatsRequest {
                    filter: Some(PodSandboxStatsFilter {
                        id: "sb-042".into(),
                        label_selector: std::collections::HashMap::from([(
                            "app".into(),
                            "manypod".into(),
                        )]),
                    }),
                })
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(pod_stream_ids(&chunks), ["sb-042"]);
        assert_eq!(chunks.len(), 1);

        // Client disconnect mid-stream: dropping after the first
        // batch stops delivery cleanly (what tonic does on a
        // cancelled/reset connection).
        let resp = fx
            .svc
            .stream_pod_sandbox_stats(StreamPodSandboxStatsRequest { filter: None })
            .await
            .unwrap();
        let mut stream = resp.into_inner();
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.pod_sandbox_stats.len(), 64);
        drop(stream);
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn stream_pod_sandbox_stats_collection_error_propagates() {
        let (fx, running_id, _) = fixture("stream-pod-collerr");
        set_sample(
            &fx,
            &running_id,
            Some(sample(2_000_000, 1000, 300, 4000, 3)),
        );
        let store = fx.svc.pod_store().clone();
        let poisoned = std::thread::spawn(move || {
            let _guard = store.lock().unwrap();
            panic!("poison the pod-store mutex");
        });
        assert!(poisoned.join().is_err());

        let err = fx
            .svc
            .stream_pod_sandbox_stats(StreamPodSandboxStatsRequest { filter: None })
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal, "{err}");
        let err = fx
            .svc
            .list_pod_sandbox_stats(ListPodSandboxStatsRequest { filter: None })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal, "{err}");
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn stream_pod_sandbox_stats_cancellation_while_collecting() {
        let (fx, _running_id, _) = fixture("stream-pod-cancel");
        let root = fx.root.clone();
        let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let rel = release.clone();
        let svc = fx.svc.with_stats_fn(Arc::new(move |_engine, _id| {
            let (lock, cv) = &*rel;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cv
                    .wait_timeout(released, std::time::Duration::from_millis(50))
                    .unwrap()
                    .0;
            }
            Err(EngineError::Conflict("released".into()))
        }));

        let timed = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            svc.stream_pod_sandbox_stats(StreamPodSandboxStatsRequest { filter: None }),
        )
        .await;
        assert!(
            timed.is_err(),
            "a cancelled collection must not complete a stream"
        );
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn memory_mapping_saturates_and_omits_unlimited_available() {
        let s = sample(0, 100, 250, 0, 0);
        let mem = memory_usage(&s, 42).expect("measured memory maps");
        assert_eq!(
            mem.working_set_bytes.unwrap().value,
            0,
            "inactive > current saturates"
        );
        assert!(
            mem.available_bytes.is_none(),
            "unlimited has no available figure"
        );
        let s = sample(0, 100, 250, 80, 0);
        let mem = memory_usage(&s, 42).expect("measured memory maps");
        assert_eq!(mem.available_bytes.unwrap().value, 80);
    }

    #[test]
    fn unavailable_measurements_are_omitted_never_zero_filled() {
        use kiri_proto::avail;
        // No CPU measurement: the cpu field is omitted entirely.
        let mut s = sample(5_000, 1000, 300, 4000, 3);
        s.available &= !avail::CPU_USAGE;
        assert!(cpu_usage(&s, 1).is_none(), "unmeasured CPU is omitted");

        // A genuinely measured zero CPU still maps.
        let s = sample(0, 1000, 300, 4000, 3);
        let cpu = cpu_usage(&s, 1).expect("measured zero CPU maps");
        assert_eq!(cpu.usage_core_nano_seconds.unwrap().value, 0);

        // Inactive-file unmeasured: usage survives, working set and
        // available (both derived from it) are omitted.
        let mut s = sample(5_000, 1000, 300, 4000, 3);
        s.available &= !avail::MEM_INACTIVE_FILE;
        let mem = memory_usage(&s, 1).expect("current was measured");
        assert_eq!(mem.usage_bytes.as_ref().unwrap().value, 1000);
        assert!(mem.working_set_bytes.is_none());
        assert!(mem.available_bytes.is_none());

        // Limit unmeasured (bit clear) even with a finite-looking
        // value: no available figure is claimed.
        let mut s = sample(5_000, 1000, 300, 4000, 3);
        s.available &= !avail::MEM_LIMIT;
        let mem = memory_usage(&s, 1).expect("current was measured");
        assert_eq!(mem.working_set_bytes.as_ref().unwrap().value, 700);
        assert!(mem.available_bytes.is_none());

        // Current unmeasured: no memory field can be stated at all.
        let mut s = sample(5_000, 1000, 300, 4000, 3);
        s.available &= !avail::MEM_CURRENT;
        assert!(memory_usage(&s, 1).is_none());

        // Nothing measured (a legacy/no-availability sample): both
        // families omitted rather than reported as zeros.
        let s = kiri_proto::ContainerStats {
            cpu_usage_usec: 9,
            mem_current: 9,
            ..Default::default()
        };
        assert!(cpu_usage(&s, 1).is_none());
        assert!(memory_usage(&s, 1).is_none());
        assert!(working_set_checked(&s).is_none());
    }

    #[tokio::test]
    async fn pod_aggregates_are_per_family() {
        use kiri_proto::avail;
        let (fx, ids) = many_running_fixture("podfam", 2);
        async fn pod_linux(fx: &Fixture) -> LinuxPodSandboxStats {
            let resp = fx
                .svc
                .pod_sandbox_stats(PodSandboxStatsRequest {
                    pod_sandbox_id: "sb-many".into(),
                })
                .await
                .unwrap()
                .into_inner();
            resp.stats.unwrap().linux.unwrap()
        }

        // Baseline: complete samples aggregate every family.
        let linux = pod_linux(&fx).await;
        assert!(linux.cpu.is_some() && linux.memory.is_some() && linux.process.is_some());

        // One container lacks CPU but has memory: cpu aggregate
        // omitted, memory (and process) aggregates survive.
        let mut s = sample(1_000, 2000, 500, 0, 1);
        s.available &= !avail::CPU_USAGE;
        set_sample(&fx, &ids[0], Some(s));
        let linux = pod_linux(&fx).await;
        assert!(linux.cpu.is_none(), "incomplete CPU sum is omitted");
        assert!(linux.memory.is_some(), "complete memory sum survives");
        assert!(linux.process.is_some());

        // Restore CPU; now one container lacks memory (both inputs)
        // but has CPU: memory aggregate omitted, CPU survives.
        set_sample(&fx, &ids[0], Some(sample(1_000, 2000, 500, 0, 1)));
        let mut s = sample(2_000, 2000, 500, 0, 1);
        s.available &= !(avail::MEM_CURRENT | avail::MEM_INACTIVE_FILE);
        set_sample(&fx, &ids[1], Some(s));
        let linux = pod_linux(&fx).await;
        assert!(linux.cpu.is_some(), "complete CPU sum survives");
        assert!(linux.memory.is_none(), "incomplete memory sum is omitted");
        assert!(linux.process.is_some());

        // One container lacks inactive-file only: usage_bytes (sum of
        // currents) stays complete, working set + available omitted.
        let mut s = sample(2_000, 2000, 500, 4000, 1);
        s.available &= !avail::MEM_INACTIVE_FILE;
        set_sample(&fx, &ids[0], Some(sample(1_000, 2000, 500, 4000, 1)));
        set_sample(&fx, &ids[1], Some(s));
        let linux = pod_linux(&fx).await;
        let mem = linux.memory.expect("usage sum is still complete");
        assert_eq!(mem.usage_bytes.unwrap().value, 4000);
        assert!(mem.working_set_bytes.is_none());
        assert!(mem.available_bytes.is_none());

        // One container lacks pids: the process aggregate is omitted,
        // not zero-filled for it.
        set_sample(&fx, &ids[1], Some(sample(2_000, 2000, 500, 4000, 1)));
        let mut s = sample(1_000, 2000, 500, 4000, 7);
        s.available &= !avail::PIDS;
        set_sample(&fx, &ids[0], Some(s));
        let linux = pod_linux(&fx).await;
        assert!(linux.process.is_none(), "incomplete pids sum is omitted");
        assert!(linux.cpu.is_some() && linux.memory.is_some());
        let _ = std::fs::remove_dir_all(&fx.root);
    }
}
