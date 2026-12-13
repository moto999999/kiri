//! Native CRI pod/container metrics provider (M2.9).
//!
//! `ListMetricDescriptors`, `ListPodSandboxMetrics` and
//! `StreamPodSandboxMetrics`, mapped from the one sample the Engine
//! already collects for `docker stats` and the M2.5c/M2.8 stats RPCs
//! (`Engine::stats` → the guest agent's cgroup/netns reading,
//! `kiri_proto::ContainerStats`, via `stats.rs::sampled_stats`).
//!
//! Metric support matrix (data source → CRI metric). Only families
//! Kiri actually measures are advertised; everything else is absent,
//! never zero-filled:
//!
//! | Family | Source (`ContainerStats` field) | Scope | Type |
//! |---|---|---|---|
//! | CPU usage/user/system seconds | `cpu_usage_usec`/`cpu_user_usec`/`cpu_system_usec` (cgroup `cpu.stat`, µs) | Container | Counter |
//! | CPU CFS periods/throttled periods | `cpu_periods`/`cpu_throttled_periods` (`cpu.stat`) | Container | Counter |
//! | CPU throttled seconds | `cpu_throttled_usec` (cgroup v2 µs; v1 ns converted by the agent) | Container | Counter |
//! | Memory usage bytes | `mem_current` (`memory.current`) | Container | Gauge |
//! | Memory working-set bytes | `mem_current − mem_inactive_file` (existing Kiri definition) | Container | Gauge |
//! | Block I/O read/write bytes | `io_read_bytes`/`io_write_bytes` (`io.stat`, summed over devices by the agent) | Container | Counter |
//! | Processes | `pids` (`pids.current`: tasks in the cgroup) | Container | Gauge |
//! | Network receive/transmit bytes & packets | `rx_*`/`tx_*` (workload netns `/proc/<pid>/net/dev`, summed over non-loopback interfaces by the agent) | Pod | Counter |
//!
//! Availability (M2.10a): a metric is emitted only when the sample's
//! availability mask (protocol 15) says its source measurement was
//! obtained — a missing/unreadable/malformed cgroup source omits that
//! metric entirely rather than exporting a fabricated zero, while a
//! genuinely measured zero counter is still emitted. Families are
//! independent (the working set needs both memory inputs). The static
//! descriptor registry is unchanged: descriptors advertise what Kiri
//! *can* measure; a given sample may legitimately omit some.
//!
//! Deliberate omissions (not measured by Kiri today): per-interface
//! network counters and network errors/drops (the agent sums
//! interfaces without names and does not collect errors/drops, so no
//! `interface` label is fabricated); per-device block I/O and I/O
//! operation counts (the agent aggregates bytes over devices, so no
//! `device` label is fabricated); memory RSS/cache/max-usage (note
//! `mem_max` is the cgroup memory *limit*, parsed from `memory.max`
//! where `max` becomes 0 — it is not a historical maximum usage and
//! is never reported as one); PSI pressure, swap usage, page faults,
//! filesystem capacity/inodes. CPU spec quota/shares/period, memory
//! spec limits and container start time joined at M2.23 from the
//! Engine spec limits and the durable record (emitted only when
//! configured/recorded). No guest-agent protocol extension was
//! needed for the supported set.
//!
//! Units and precision: the pinned CRI schema carries only integer
//! (`UInt64Value`) metric values, so CPU seconds are whole seconds —
//! microseconds truncated by integer division (the established
//! containerd conversion), never microseconds placed in a
//! seconds-named metric. Sub-second CPU time therefore reads as 0
//! until a full second accumulates; that is the representation's
//! precision limit, not a fabricated measurement. Memory and I/O are
//! bytes; packet/period/process counts are unitless counts.
//! Timestamps are 0: samples are collected live on demand, which is
//! what timestamp 0 means in the pinned schema.
//!
//! Labels: the kubelet's CRI metrics collector (`cri_metrics.go`)
//! fetches descriptors once and pairs them with the runtime's label
//! values positionally — it adds no Kubernetes metadata of its own.
//! Kiri therefore supplies, in descriptor order `["pod", "namespace",
//! "container", "id", "image"]` (containerd's base label set): pod
//! metrics use `container=""`, `image=""` and `id` = the CRI sandbox
//! id; container metrics use the workload's name, CRI container id
//! and durable-record image reference. All values come from the
//! durable sandbox/container records. There are deliberately no
//! `interface` or `device` labels (see omissions above).

use tonic::{Response, Status};

use crate::daemon::cri::generated::runtime_v1::*;
use crate::daemon::cri::pod::{ContainerRecord, PodSandboxRecord};

/// Label keys shared by every metric Kiri advertises, in order.
pub(crate) const BASE_LABEL_KEYS: &[&str] = &["pod", "namespace", "container", "id", "image"];

/// One static descriptor definition: CRI name, Prometheus help text,
/// the counter/gauge intent (the CRI descriptor itself carries no
/// type — the type travels on each emitted `Metric`), and label keys.
struct DescriptorDef {
    name: &'static str,
    help: &'static str,
    metric_type: MetricType,
    label_keys: &'static [&'static str],
}

/// The static descriptor table (M2.9a). Built once at compile time;
/// the set never varies with running containers or configuration —
/// kubelet reads it once when constructing its CRI metrics collector,
/// so a change here requires that collector (kubelet) to restart, per
/// the CRI schema. Order is alphabetical by name and deterministic.
const DESCRIPTOR_DEFS: &[DescriptorDef] = &[
    DescriptorDef {
        name: "container_cpu_cfs_periods_total",
        help: "Number of elapsed enforcement period intervals.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_cpu_cfs_throttled_periods_total",
        help: "Number of CPU throttled period intervals.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_cpu_cfs_throttled_seconds_total",
        help: "Total time duration the container has been throttled.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_cpu_system_seconds_total",
        help: "Cumulative system CPU time consumed in seconds.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_cpu_usage_seconds_total",
        help: "Cumulative CPU time consumed in seconds.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_cpu_user_seconds_total",
        help: "Cumulative user CPU time consumed in seconds.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_fs_reads_bytes_total",
        help: "Cumulative count of bytes read from all block devices combined.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_fs_writes_bytes_total",
        help: "Cumulative count of bytes written to all block devices combined.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_memory_usage_bytes",
        help: "Current memory usage in bytes, including all memory regardless of when it was accessed.",
        metric_type: MetricType::Gauge,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_memory_working_set_bytes",
        help: "Amount of memory that is actively used by the container, excluding cached memory.",
        metric_type: MetricType::Gauge,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_network_receive_bytes_total",
        help: "Cumulative count of bytes received across all network interfaces combined.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_network_receive_packets_total",
        help: "Cumulative count of packets received across all network interfaces combined.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_network_transmit_bytes_total",
        help: "Cumulative count of bytes transmitted across all network interfaces combined.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_network_transmit_packets_total",
        help: "Cumulative count of packets transmitted across all network interfaces combined.",
        metric_type: MetricType::Counter,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_processes",
        help: "Number of processes (tasks) running inside the container cgroup (pids.current).",
        metric_type: MetricType::Gauge,
        label_keys: BASE_LABEL_KEYS,
    },
    // M2.23: spec/start-time family from the Engine spec limits and
    // the durable record (not the live sample). Each is emitted only
    // when actually configured/recorded — never for unset limits.
    DescriptorDef {
        name: "container_spec_cpu_period",
        help: "CPU period in microseconds, as configured for the container.",
        metric_type: MetricType::Gauge,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_spec_cpu_quota",
        help: "CPU quota in microseconds, as configured for the container.",
        metric_type: MetricType::Gauge,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_spec_cpu_shares",
        help: "CPU shares as configured for the container.",
        metric_type: MetricType::Gauge,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_spec_memory_limit_bytes",
        help: "Memory limit in bytes, as configured for the container.",
        metric_type: MetricType::Gauge,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_spec_memory_swap_limit_bytes",
        help: "Memory swap limit in bytes, as configured for the container.",
        metric_type: MetricType::Gauge,
        label_keys: BASE_LABEL_KEYS,
    },
    DescriptorDef {
        name: "container_start_time_seconds",
        help: "Start time of the container in seconds (unix epoch).",
        metric_type: MetricType::Gauge,
        label_keys: BASE_LABEL_KEYS,
    },
];

/// The definition for one metric name, if Kiri advertises it.
fn descriptor_def(name: &str) -> Option<&'static DescriptorDef> {
    DESCRIPTOR_DEFS.iter().find(|d| d.name == name)
}

/// The full static descriptor list, in table order.
fn metric_descriptors() -> Vec<MetricDescriptor> {
    DESCRIPTOR_DEFS
        .iter()
        .map(|d| MetricDescriptor {
            name: d.name.to_string(),
            help: d.help.to_string(),
            label_keys: d.label_keys.iter().map(|k| k.to_string()).collect(),
        })
        .collect()
}

/// One live metric sample: timestamp 0 (collected on demand, per the
/// pinned schema), the registry's counter/gauge type for `name`, and
/// the integer value. Callers supply label values in the descriptor's
/// label-key order — `debug_assert`ed here against the registry.
fn metric(name: &str, label_values: Vec<String>, value: u64) -> Metric {
    let def = descriptor_def(name).expect("metrics are only built for advertised names");
    debug_assert_eq!(
        label_values.len(),
        def.label_keys.len(),
        "label values must match the descriptor for {name}"
    );
    Metric {
        name: name.to_string(),
        timestamp: 0,
        metric_type: def.metric_type as i32,
        label_values,
        value: Some(UInt64Value { value }),
    }
}

/// Microseconds to whole seconds (integer division, truncating) —
/// the conversion the integer CRI value requires for a
/// seconds-named metric (see the module doc on precision).
fn usec_to_seconds(usec: u64) -> u64 {
    usec / 1_000_000
}

/// Label values for one workload container, in `BASE_LABEL_KEYS`
/// order, from the durable records.
fn container_labels(sandbox: &PodSandboxRecord, record: &ContainerRecord) -> Vec<String> {
    vec![
        sandbox.metadata_name.clone(),
        sandbox.namespace.clone(),
        record.metadata_name.clone(),
        record.container_id.clone(),
        record.image.image.clone(),
    ]
}

/// Label values for pod-level metrics, in `BASE_LABEL_KEYS` order:
/// `container` and `image` are empty (there is no workload container
/// or image at pod scope), `id` is the CRI sandbox id.
fn pod_labels(sandbox: &PodSandboxRecord) -> Vec<String> {
    vec![
        sandbox.metadata_name.clone(),
        sandbox.namespace.clone(),
        String::new(),
        sandbox.sandbox_id.clone(),
        String::new(),
    ]
}

/// Whether the sandbox's network namespace is the host's
/// (`hostNetwork`, namespace mode NODE = 2). Absent options are the
/// POD default, as everywhere else in the record handling.
fn is_host_network(sandbox: &PodSandboxRecord) -> bool {
    sandbox
        .namespace_options
        .as_ref()
        .is_some_and(|ns| ns.network == 2)
}

/// All supported container metrics from one raw sample, in
/// descriptor-table order. Every value comes straight from the
/// sample fields named in the module support matrix, and a metric is
/// emitted *only* when its required source measurement was actually
/// obtained for this sample (protocol 15 availability mask): an
/// unavailable family is omitted, never emitted as a zero, while a
/// genuinely measured zero is emitted. Families are independent —
/// missing CPU never suppresses a measured memory gauge, and the
/// working set additionally needs both `mem_current` and
/// `mem_inactive_file`.
fn container_metrics_from_sample(
    sandbox: &PodSandboxRecord,
    record: &ContainerRecord,
    sample: &kiri_proto::ContainerStats,
    limits: &crate::daemon::engine::Limits,
) -> Vec<Metric> {
    use kiri_proto::avail;
    let labels = container_labels(sandbox, record);
    let mut out = Vec::new();
    let mut push = |name: &str, value: u64| out.push(metric(name, labels.clone(), value));
    if sample.has(avail::CPU_PERIODS) {
        push("container_cpu_cfs_periods_total", sample.cpu_periods);
    }
    if sample.has(avail::CPU_THROTTLED_PERIODS) {
        push(
            "container_cpu_cfs_throttled_periods_total",
            sample.cpu_throttled_periods,
        );
    }
    if sample.has(avail::CPU_THROTTLED_USEC) {
        push(
            "container_cpu_cfs_throttled_seconds_total",
            usec_to_seconds(sample.cpu_throttled_usec),
        );
    }
    if sample.has(avail::CPU_SYSTEM) {
        push(
            "container_cpu_system_seconds_total",
            usec_to_seconds(sample.cpu_system_usec),
        );
    }
    if sample.has(avail::CPU_USAGE) {
        push(
            "container_cpu_usage_seconds_total",
            usec_to_seconds(sample.cpu_usage_usec),
        );
    }
    if sample.has(avail::CPU_USER) {
        push(
            "container_cpu_user_seconds_total",
            usec_to_seconds(sample.cpu_user_usec),
        );
    }
    if sample.has(avail::IO_READ) {
        push("container_fs_reads_bytes_total", sample.io_read_bytes);
    }
    if sample.has(avail::IO_WRITE) {
        push("container_fs_writes_bytes_total", sample.io_write_bytes);
    }
    if sample.has(avail::MEM_CURRENT) {
        push("container_memory_usage_bytes", sample.mem_current);
    }
    if let Some(working) = crate::daemon::cri::stats::working_set_checked(sample) {
        push("container_memory_working_set_bytes", working);
    }
    if sample.has(avail::PIDS) {
        push("container_processes", u64::from(sample.pids));
    }
    // M2.23 spec/start-time family: from the Engine spec limits and
    // the durable record, emitted only when actually configured /
    // recorded (0/unset means "not configured" in Kiri's Limits
    // semantics — never a fabricated zero).
    if limits.cpu_period > 0 {
        push("container_spec_cpu_period", u64::from(limits.cpu_period));
    }
    if limits.cpu_quota > 0 {
        push("container_spec_cpu_quota", limits.cpu_quota as u64);
    }
    if limits.cpu_shares > 0 {
        push("container_spec_cpu_shares", limits.cpu_shares);
    }
    if limits.memory_max > 0 {
        push("container_spec_memory_limit_bytes", limits.memory_max);
    }
    if limits.memory_swap > 0 {
        push(
            "container_spec_memory_swap_limit_bytes",
            limits.memory_swap as u64,
        );
    }
    if let Some(started_ns) = record.started_ns {
        push(
            "container_start_time_seconds",
            started_ns / 1_000_000_000,
        );
    }
    out
}

/// Pod-level network metrics from one representative workload sample.
/// All workloads in a sandbox share its network namespace, so the
/// sample's netns counters are the pod's — collected once here,
/// never summed across containers.
fn pod_network_metrics_from_sample(
    sandbox: &PodSandboxRecord,
    sample: &kiri_proto::ContainerStats,
) -> Vec<Metric> {
    use kiri_proto::avail;
    let labels = pod_labels(sandbox);
    let mut out = Vec::new();
    let mut push = |name: &str, value: u64| out.push(metric(name, labels.clone(), value));
    if sample.has(avail::NET_RX_BYTES) {
        push("container_network_receive_bytes_total", sample.rx_bytes);
    }
    if sample.has(avail::NET_RX_PACKETS) {
        push("container_network_receive_packets_total", sample.rx_packets);
    }
    if sample.has(avail::NET_TX_BYTES) {
        push("container_network_transmit_bytes_total", sample.tx_bytes);
    }
    if sample.has(avail::NET_TX_PACKETS) {
        push(
            "container_network_transmit_packets_total",
            sample.tx_packets,
        );
    }
    out
}

impl crate::daemon::cri::runtime::RuntimeServiceImpl {
    /// `ListMetricDescriptors` (M2.9a): the static descriptor table,
    /// identical on every call for the daemon's lifetime.
    pub(crate) async fn list_metric_descriptors(
        &self,
        _request: ListMetricDescriptorsRequest,
    ) -> Result<Response<ListMetricDescriptorsResponse>, Status> {
        Ok(Response::new(ListMetricDescriptorsResponse {
            descriptors: metric_descriptors(),
        }))
    }

    /// One sandbox's metrics from its workload records, reusing the
    /// stats sampler (`sampled_stats`: Engine probe + one raw sample
    /// per running workload; the mapped `ContainerStats` half is not
    /// needed here). Returns `None` when nothing was measurable —
    /// the sandbox is then absent from the response rather than
    /// present with fabricated zeros.
    ///
    /// Failure policy (same stance as the M2.5c/M2.8 stats lists): a
    /// workload with no sample (not created, not running, exited
    /// between probe and sample) is simply absent; a running
    /// workload whose sample fails is logged and omitted — its
    /// metrics are never zero-filled, and no pod aggregate is
    /// presented as complete over a partial set. Pod network
    /// counters come from the first successfully sampled workload
    /// (the shared netns makes any workload's sample the pod's
    /// counters) and are omitted entirely for `hostNetwork`
    /// sandboxes, whose netns is the host's.
    async fn pod_sandbox_metrics_for(
        &self,
        sandbox: &PodSandboxRecord,
    ) -> Option<PodSandboxMetrics> {
        let mut container_metrics = Vec::new();
        let mut network_sample: Option<kiri_proto::ContainerStats> = None;
        const NET_ALL: u64 = kiri_proto::avail::NET_RX_BYTES
            | kiri_proto::avail::NET_RX_PACKETS
            | kiri_proto::avail::NET_TX_BYTES
            | kiri_proto::avail::NET_TX_PACKETS;
        for record in sandbox
            .workload_containers
            .iter()
            .filter(|c| !c.state.is_terminal())
        {
            match self.sampled_stats(record).await {
                Ok(Some((_, sample))) => {
                    // The shared netns is sampled once: prefer the first
                    // workload that actually measured network counters;
                    // a workload whose sample lacks them does not block
                    // a later one's measurement (and none is fabricated
                    // when no workload measured them).
                    let prefer = network_sample
                        .as_ref()
                        .is_none_or(|cur| !cur.has_all(NET_ALL) && sample.has_all(NET_ALL));
                    if prefer {
                        network_sample = Some(sample);
                    }
                    // Spec limits for the M2.23 spec family come from
                    // the Engine container's recorded Spec (brief
                    // in-memory read via spawn_blocking, like probes).
                    let limits = match &record.engine_container_id {
                        Some(engine_id) => {
                            let engine = self.engine();
                            let engine_id = engine_id.clone();
                            tokio::task::spawn_blocking(move || {
                                engine
                                    .with(&engine_id, |c| c.spec.limits.clone())
                                    .unwrap_or_default()
                            })
                            .await
                            .unwrap_or_default()
                        }
                        None => crate::daemon::engine::Limits::default(),
                    };
                    let metrics =
                        container_metrics_from_sample(sandbox, record, &sample, &limits);
                    if !metrics.is_empty() {
                        container_metrics.push(ContainerMetrics {
                            container_id: record.container_id.clone(),
                            metrics,
                        });
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    crate::diag::warn!(
                        "skipping container without metrics in pod sandbox metrics",
                        sandbox = sandbox.sandbox_id,
                        container = record.container_id,
                        error = e.message()
                    );
                }
            }
        }
        let metrics = match (&network_sample, is_host_network(sandbox)) {
            (Some(sample), false) => pod_network_metrics_from_sample(sandbox, sample),
            _ => Vec::new(),
        };
        if metrics.is_empty() && container_metrics.is_empty() {
            return None;
        }
        Some(PodSandboxMetrics {
            pod_sandbox_id: sandbox.sandbox_id.clone(),
            metrics,
            container_metrics,
        })
    }

    /// `ListPodSandboxMetrics` (M2.9b): the complete current metrics
    /// snapshot. The API has no request filter. Sandbox records are
    /// cloned under the store lock and released before any sampling;
    /// sampling is sequential per workload, exactly as the stats
    /// lists sample (bounded by construction — no task per
    /// container), and each sample is one guest-agent cgroup/netns
    /// read, never a filesystem walk.
    pub(crate) async fn list_pod_sandbox_metrics(
        &self,
        _request: ListPodSandboxMetricsRequest,
    ) -> Result<Response<ListPodSandboxMetricsResponse>, Status> {
        let sandboxes: Vec<PodSandboxRecord> = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .list()
                .iter()
                .filter(|s| !s.state.is_terminal())
                .cloned()
                .collect()
        };
        let mut pod_metrics = Vec::new();
        for sandbox in &sandboxes {
            if let Some(metrics) = self.pod_sandbox_metrics_for(sandbox).await {
                pod_metrics.push(metrics);
            }
        }
        Ok(Response::new(ListPodSandboxMetricsResponse { pod_metrics }))
    }

    /// `StreamPodSandboxMetrics` (M2.9c): the unary
    /// `ListPodSandboxMetrics` result delivered in bounded chunks
    /// from one collection (the unary call's own), each sandbox in
    /// exactly one response with all of its metrics together, then
    /// EOF. Metrics are pre-collected once here — never recollected
    /// per batch — so the stream is unary-identical by construction;
    /// a collection failure propagates as the handler's `Err` before
    /// any stream exists, never as a truncated successful stream.
    /// No lock is held while sending.
    pub(crate) async fn stream_pod_sandbox_metrics(
        &self,
        _request: StreamPodSandboxMetricsRequest,
    ) -> Result<Response<tonic::codegen::BoxStream<StreamPodSandboxMetricsResponse>>, Status> {
        let pod_metrics = self
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await?
            .into_inner()
            .pod_metrics;
        let chunks: Vec<StreamPodSandboxMetricsResponse> = pod_metrics
            .chunks(METRICS_STREAM_BATCH)
            .map(|s| StreamPodSandboxMetricsResponse {
                pod_sandbox_metrics: s.to_vec(),
            })
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(
            chunks.into_iter().map(Ok),
        ))))
    }
}

/// Items per streaming response for `StreamPodSandboxMetrics`.
const METRICS_STREAM_BATCH: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::config::CriConfig;
    use crate::daemon::cri::pod::{
        ContainerRecord, ImageRecord, NamespaceOptionsRecord, PodSandboxRecord, PodSandboxStore,
        RecordState, WorkloadState,
    };
    use crate::daemon::cri::runtime::RuntimeServiceImpl;
    use crate::daemon::engine::{
        Engine, Error as EngineError, Status as EngineStatus, boot_without_vm,
    };
    use std::collections::{BTreeMap, HashSet};
    use std::sync::{Arc, Mutex};

    /// The exact supported set, in table order. Anything not listed
    /// here must not be advertised.
    const EXPECTED_NAMES: &[&str] = &[
        "container_cpu_cfs_periods_total",
        "container_cpu_cfs_throttled_periods_total",
        "container_cpu_cfs_throttled_seconds_total",
        "container_cpu_system_seconds_total",
        "container_cpu_usage_seconds_total",
        "container_cpu_user_seconds_total",
        "container_fs_reads_bytes_total",
        "container_fs_writes_bytes_total",
        "container_memory_usage_bytes",
        "container_memory_working_set_bytes",
        "container_network_receive_bytes_total",
        "container_network_receive_packets_total",
        "container_network_transmit_bytes_total",
        "container_network_transmit_packets_total",
        "container_processes",
        "container_spec_cpu_period",
        "container_spec_cpu_quota",
        "container_spec_cpu_shares",
        "container_spec_memory_limit_bytes",
        "container_spec_memory_swap_limit_bytes",
        "container_start_time_seconds",
    ];

    fn svc(name: &str) -> (std::path::PathBuf, RuntimeServiceImpl) {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-metrics-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = boot_without_vm(&root);
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(&root).0));
        let config = CriConfig::from_value("").unwrap();
        (
            root,
            RuntimeServiceImpl::new(engine, config, pod_store, Vec::new()),
        )
    }

    #[tokio::test]
    async fn descriptors_are_static_unique_and_deterministic() {
        let (root, svc) = svc("static");
        let first = svc
            .list_metric_descriptors(ListMetricDescriptorsRequest {})
            .await
            .unwrap()
            .into_inner()
            .descriptors;
        let second = svc
            .list_metric_descriptors(ListMetricDescriptorsRequest {})
            .await
            .unwrap()
            .into_inner()
            .descriptors;
        assert_eq!(first, second, "repeated calls return the same set");
        assert_eq!(first.len(), EXPECTED_NAMES.len());
        let names: Vec<&str> = first.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, EXPECTED_NAMES, "exact supported set, stable order");
        let unique: HashSet<&str> = names.iter().copied().collect();
        assert_eq!(unique.len(), names.len(), "descriptor names are unique");
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(
            names, sorted,
            "descriptor order is deterministic (alphabetical)"
        );
        for d in &first {
            assert_eq!(
                d.label_keys,
                BASE_LABEL_KEYS
                    .iter()
                    .map(|k| k.to_string())
                    .collect::<Vec<_>>(),
                "{} label keys are the stable base set, in order",
                d.name
            );
            assert!(!d.help.trim().is_empty(), "{} has help text", d.name);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unsupported_metrics_are_not_advertised() {
        let names: HashSet<&str> = DESCRIPTOR_DEFS.iter().map(|d| d.name).collect();
        for absent in [
            // Memory fields Kiri does not measure. In particular
            // max-usage: `mem_max` is the cgroup limit, not a
            // historical maximum.
            "container_memory_max_usage_bytes",
            "container_memory_rss",
            "container_memory_cache",
            "container_memory_swap",
            "container_memory_failcnt",
            "container_memory_failures_total",
            "container_oom_events_total",
            // Network fields the agent does not collect.
            "container_network_receive_errors_total",
            "container_network_receive_packets_dropped_total",
            "container_network_transmit_errors_total",
            "container_network_transmit_packets_dropped_total",
            // Per-device / per-operation-count fields the agent
            // aggregates away.
            "container_fs_reads_total",
            "container_fs_writes_total",
            "container_blkio_device_usage_total",
            // Filesystem capacity/inodes: not measured (no walk).
            "container_fs_usage_bytes",
            "container_fs_limit_bytes",
            "container_fs_inodes_total",
            "container_fs_inodes_free",
            // PSI and misc families not measured. (Spec limits and
            // start time ARE advertised since M2.23 from the Engine
            // spec / durable record — see EXPECTED_NAMES.)
            "container_pressure_cpu_stalled_seconds_total",
            "container_file_descriptors",
            "container_sockets",
            "container_threads",
            "container_threads_max",
            "container_last_seen",
        ] {
            assert!(!names.contains(absent), "{absent} must not be advertised");
        }
        // And no interface/device label is promised anywhere.
        for d in DESCRIPTOR_DEFS {
            assert!(
                !d.label_keys.contains(&"interface") && !d.label_keys.contains(&"device"),
                "{} must not promise a label Kiri cannot fill",
                d.name
            );
        }
    }

    #[test]
    fn metric_constructor_uses_registry_type_and_live_timestamp() {
        let labels = || BASE_LABEL_KEYS.iter().map(|k| k.to_string()).collect();
        let counter = metric("container_cpu_usage_seconds_total", labels(), 42);
        assert_eq!(counter.name, "container_cpu_usage_seconds_total");
        assert_eq!(counter.metric_type, MetricType::Counter as i32);
        assert_eq!(counter.timestamp, 0, "live on-demand sample");
        assert_eq!(counter.value.unwrap().value, 42);
        assert_eq!(counter.label_values.len(), BASE_LABEL_KEYS.len());

        let gauge = metric("container_memory_usage_bytes", labels(), 1000);
        assert_eq!(gauge.metric_type, MetricType::Gauge as i32);

        // Registry and constructor agree for every advertised name.
        for def in DESCRIPTOR_DEFS {
            let m = metric(def.name, labels(), 7);
            assert_eq!(m.metric_type, def.metric_type as i32, "{}", def.name);
        }
    }

    // --- M2.9b collection fixtures -------------------------------------------

    fn sample_a() -> kiri_proto::ContainerStats {
        kiri_proto::ContainerStats {
            cpu_usage_usec: 2_500_000,
            cpu_user_usec: 1_999_999,
            cpu_system_usec: 500_000,
            cpu_periods: 11,
            cpu_throttled_periods: 3,
            cpu_throttled_usec: 3_700_000,
            mem_current: 1000,
            mem_inactive_file: 300,
            mem_max: 4000,
            pids: 7,
            rx_bytes: 111,
            rx_packets: 10,
            tx_bytes: 222,
            tx_packets: 20,
            io_read_bytes: 5000,
            io_write_bytes: 6000,
            available: kiri_proto::avail::ALL,
            ..Default::default()
        }
    }

    fn sample_b() -> kiri_proto::ContainerStats {
        // Same shared-netns counters as A (by construction — the
        // fixture models one netns), different cgroup counters, and
        // inactive_file above current (working set saturates at 0).
        kiri_proto::ContainerStats {
            cpu_usage_usec: 9_000_000,
            cpu_user_usec: 8_000_000,
            cpu_system_usec: 1_000_000,
            cpu_periods: 20,
            cpu_throttled_periods: 0,
            cpu_throttled_usec: 0,
            mem_current: 2000,
            mem_inactive_file: 2500,
            mem_max: 0,
            pids: 2,
            rx_bytes: 111,
            rx_packets: 10,
            tx_bytes: 222,
            tx_packets: 20,
            io_read_bytes: 1,
            io_write_bytes: 2,
            available: kiri_proto::avail::ALL,
            ..Default::default()
        }
    }

    fn sample_host() -> kiri_proto::ContainerStats {
        kiri_proto::ContainerStats {
            cpu_usage_usec: 4_000_000,
            mem_current: 3000,
            mem_inactive_file: 0,
            pids: 5,
            rx_bytes: 999_999,
            rx_packets: 888,
            tx_bytes: 777_777,
            tx_packets: 666,
            available: kiri_proto::avail::ALL,
            ..Default::default()
        }
    }

    /// M2.23: spec/start-time metrics come from the Engine spec
    /// limits + durable record, only when configured/recorded.
    #[test]
    fn spec_and_start_time_metrics_follow_availability() {
        let sandbox = sandbox_record(
            "sb-spec",
            "web",
            RecordState::Ready,
            None,
            Vec::new(),
        );
        let mut record = workload("ctr-spec", "eng-1", WorkloadState::Running);
        let unset = container_metrics_from_sample(
            &sandbox,
            &record,
            &sample_a(),
            &crate::daemon::engine::Limits::default(),
        );
        let names: Vec<&str> = unset.iter().map(|m| m.name.as_str()).collect();
        // Unset record start + unset limits: sample family only.
        assert!(!names.contains(&"container_start_time_seconds"));
        assert!(!names.contains(&"container_spec_memory_limit_bytes"));
        assert!(!names.contains(&"container_spec_cpu_shares"));

        record.started_ns = Some(1_700_000_000_500_000_000);
        let with_limits = container_metrics_from_sample(
            &sandbox,
            &record,
            &sample_a(),
            &crate::daemon::engine::Limits {
                memory_max: 64 * 1024 * 1024,
                memory_swap: 64 * 1024 * 1024,
                cpu_period: 100_000,
                cpu_quota: 20_000,
                cpu_shares: 1024,
                ..Default::default()
            },
        );
        let get = |n: &str| {
            with_limits
                .iter()
                .find(|m| m.name == n)
                .map(|m| m.value.clone().unwrap().value)
        };
        assert_eq!(get("container_start_time_seconds"), Some(1_700_000_000));
        assert_eq!(get("container_spec_memory_limit_bytes"), Some(67_108_864));
        assert_eq!(get("container_spec_memory_swap_limit_bytes"), Some(67_108_864));
        assert_eq!(get("container_spec_cpu_period"), Some(100_000));
        assert_eq!(get("container_spec_cpu_quota"), Some(20_000));
        assert_eq!(get("container_spec_cpu_shares"), Some(1024));
    }

    struct Fx {
        root: std::path::PathBuf,
        svc: RuntimeServiceImpl,
        samples: Arc<Mutex<BTreeMap<String, Option<kiri_proto::ContainerStats>>>>,
        calls: Arc<Mutex<Vec<String>>>,
        eng_a: String,
        eng_b: String,
        eng_stopped: String,
        eng_removed_w: String,
        eng_host: String,
        eng_gone: String,
    }

    fn workload(container_id: &str, engine_id: &str, state: WorkloadState) -> ContainerRecord {
        ContainerRecord {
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
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            log_path: "app/0.log".into(),
            stdin_once: false,
            mounts: Vec::new(),
            state,
            created_ns: 1,
            started_ns: None,
            finished_ns: None,
            exit_code: 0,
        }
    }

    fn sandbox_record(
        sandbox_id: &str,
        name: &str,
        state: RecordState,
        namespace_options: Option<NamespaceOptionsRecord>,
        workloads: Vec<ContainerRecord>,
    ) -> PodSandboxRecord {
        PodSandboxRecord {
            sandbox_id: sandbox_id.into(),
            pause_container_id: Some("pause-eng".into()),
            metadata_name: name.into(),
            namespace: "default".into(),
            uid: format!("uid-{sandbox_id}"),
            attempt: 0,
            hostname: name.into(),
            log_directory: "/var/log/pods/x".into(),
            sysctls: BTreeMap::new(),
            dns_config: None,
            port_mappings: Vec::new(),
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            state,
            created_ns: 1,
            runtime_handler: String::new(),
            cgroup_parent: String::new(),
            namespace_options,
            workload_containers: workloads,
            cni: Default::default(),
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
        }
    }

    /// sb1 (POD netns): running-a + running-b sampled, stopped never
    /// sampled, removed-w terminal. sb-host (hostNetwork): one
    /// running workload. sb-gone: Removed tombstone.
    fn fixture(name: &str) -> Fx {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-metrics-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = boot_without_vm(&root);
        let make = |cname: &str, running: bool| {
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
        let eng_a = make("a", true);
        let eng_b = make("b", true);
        let eng_stopped = make("stopped", false);
        let eng_removed_w = make("removed-w", true);
        let eng_host = make("host", true);
        let eng_gone = make("gone", true);

        let pod_ns = Some(NamespaceOptionsRecord {
            network: 0,
            pid: 0,
            ipc: 0,
        });
        let host_ns = Some(NamespaceOptionsRecord {
            network: 2,
            pid: 0,
            ipc: 0,
        });
        let sandboxes = vec![
            sandbox_record(
                "sb1",
                "web",
                RecordState::Ready,
                pod_ns.clone(),
                vec![
                    workload("running-a", &eng_a, WorkloadState::Running),
                    workload("running-b", &eng_b, WorkloadState::Running),
                    workload("stopped", &eng_stopped, WorkloadState::Created),
                    workload("removed-w", &eng_removed_w, WorkloadState::Removed),
                ],
            ),
            sandbox_record(
                "sb-host",
                "hostpod",
                RecordState::Ready,
                host_ns,
                vec![workload("host-w", &eng_host, WorkloadState::Running)],
            ),
            sandbox_record(
                "sb-gone",
                "gonepod",
                RecordState::Removed,
                pod_ns,
                vec![workload("gone-w", &eng_gone, WorkloadState::Running)],
            ),
        ];
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(&root).0));
        for sb in sandboxes {
            pod_store.lock().unwrap().add_sandbox(sb).unwrap();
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
        let fx = Fx {
            root,
            svc,
            samples,
            calls,
            eng_a,
            eng_b,
            eng_stopped,
            eng_removed_w,
            eng_host,
            eng_gone,
        };
        fx.samples
            .lock()
            .unwrap()
            .insert(fx.eng_a.clone(), Some(sample_a()));
        fx.samples
            .lock()
            .unwrap()
            .insert(fx.eng_b.clone(), Some(sample_b()));
        fx.samples
            .lock()
            .unwrap()
            .insert(fx.eng_host.clone(), Some(sample_host()));
        fx.samples
            .lock()
            .unwrap()
            .insert(fx.eng_stopped.clone(), Some(sample_a()));
        fx.samples
            .lock()
            .unwrap()
            .insert(fx.eng_removed_w.clone(), Some(sample_a()));
        fx.samples
            .lock()
            .unwrap()
            .insert(fx.eng_gone.clone(), Some(sample_a()));
        fx
    }

    fn set_sample(fx: &Fx, engine_id: &str, s: Option<kiri_proto::ContainerStats>) {
        fx.samples.lock().unwrap().insert(engine_id.into(), s);
    }

    fn value_of(metrics: &[Metric], name: &str) -> u64 {
        metrics
            .iter()
            .find(|m| m.name == name)
            .unwrap_or_else(|| panic!("metric {name} present in {metrics:?}"))
            .value
            .expect("metric value present")
            .value
    }

    fn all_values(resp: &ListPodSandboxMetricsResponse) -> Vec<u64> {
        resp.pod_metrics
            .iter()
            .flat_map(|p| {
                p.metrics
                    .iter()
                    .chain(p.container_metrics.iter().flat_map(|c| c.metrics.iter()))
            })
            .map(|m| m.value.expect("metric value present").value)
            .collect()
    }

    /// Every emitted metric has a descriptor, the declared label
    /// count, and the registry type; no series is duplicated.
    fn assert_descriptor_consistent(resp: &ListPodSandboxMetricsResponse) {
        // Hold the descriptors alive for the map's lifetime.
        let owned = metric_descriptors();
        let descs: std::collections::HashMap<&str, &MetricDescriptor> =
            owned.iter().map(|d| (d.name.as_str(), d)).collect();
        for pod in &resp.pod_metrics {
            let mut seen: HashSet<(String, Vec<String>)> = HashSet::new();
            let mut check = |m: &Metric| {
                let desc = descs
                    .get(m.name.as_str())
                    .unwrap_or_else(|| panic!("{} has a descriptor", m.name));
                assert_eq!(m.label_values.len(), desc.label_keys.len(), "{}", m.name);
                assert_eq!(
                    m.metric_type,
                    descriptor_def(&m.name).unwrap().metric_type as i32,
                    "{} type matches registry",
                    m.name
                );
                assert_eq!(m.timestamp, 0, "{} is a live sample", m.name);
                assert!(m.value.is_some(), "{} has a value", m.name);
                assert!(
                    seen.insert((m.name.clone(), m.label_values.clone())),
                    "duplicate series {} {:?}",
                    m.name,
                    m.label_values
                );
            };
            for m in &pod.metrics {
                check(m);
            }
            for c in &pod.container_metrics {
                for m in &c.metrics {
                    check(m);
                }
            }
        }
    }

    #[tokio::test]
    async fn container_metrics_map_raw_sample_exactly() {
        let fx = fixture("map");
        let resp = fx
            .svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_descriptor_consistent(&resp);
        let sb1 = resp
            .pod_metrics
            .iter()
            .find(|p| p.pod_sandbox_id == "sb1")
            .expect("sb1 present");
        assert_eq!(
            sb1.container_metrics.len(),
            2,
            "only the two running workloads"
        );
        let a = sb1
            .container_metrics
            .iter()
            .find(|c| c.container_id == "running-a")
            .unwrap();
        // Expected values computed by hand from sample_a(), not via
        // the mapping helpers.
        assert_eq!(value_of(&a.metrics, "container_cpu_usage_seconds_total"), 2);
        assert_eq!(value_of(&a.metrics, "container_cpu_user_seconds_total"), 1);
        assert_eq!(
            value_of(&a.metrics, "container_cpu_system_seconds_total"),
            0
        );
        assert_eq!(value_of(&a.metrics, "container_cpu_cfs_periods_total"), 11);
        assert_eq!(
            value_of(&a.metrics, "container_cpu_cfs_throttled_periods_total"),
            3
        );
        assert_eq!(
            value_of(&a.metrics, "container_cpu_cfs_throttled_seconds_total"),
            3
        );
        assert_eq!(value_of(&a.metrics, "container_memory_usage_bytes"), 1000);
        assert_eq!(
            value_of(&a.metrics, "container_memory_working_set_bytes"),
            700
        );
        assert_eq!(value_of(&a.metrics, "container_fs_reads_bytes_total"), 5000);
        assert_eq!(
            value_of(&a.metrics, "container_fs_writes_bytes_total"),
            6000
        );
        assert_eq!(value_of(&a.metrics, "container_processes"), 7);
        assert_eq!(a.metrics.len(), 11);
        // Types: counters vs gauges.
        let ty = |name: &str| {
            a.metrics
                .iter()
                .find(|m| m.name == name)
                .unwrap()
                .metric_type
        };
        assert_eq!(
            ty("container_cpu_usage_seconds_total"),
            MetricType::Counter as i32
        );
        assert_eq!(ty("container_memory_usage_bytes"), MetricType::Gauge as i32);
        assert_eq!(ty("container_processes"), MetricType::Gauge as i32);
        // Labels in BASE_LABEL_KEYS order: pod, namespace, container, id, image.
        let usage = a
            .metrics
            .iter()
            .find(|m| m.name == "container_cpu_usage_seconds_total")
            .unwrap();
        assert_eq!(
            usage.label_values,
            vec!["web", "default", "running-a", "running-a", "example/app:v1"]
        );
        // B: different cgroup counters; working set saturates at 0.
        let b = sb1
            .container_metrics
            .iter()
            .find(|c| c.container_id == "running-b")
            .unwrap();
        assert_eq!(value_of(&b.metrics, "container_cpu_usage_seconds_total"), 9);
        assert_eq!(
            value_of(&b.metrics, "container_memory_working_set_bytes"),
            0
        );
        assert_eq!(value_of(&b.metrics, "container_processes"), 2);
        // Terminal/stopped/pause/gone are never sampled.
        let calls = fx.calls.lock().unwrap();
        assert!(calls.contains(&fx.eng_a));
        assert!(calls.contains(&fx.eng_b));
        assert!(!calls.contains(&fx.eng_stopped), "stopped never sampled");
        assert!(!calls.contains(&fx.eng_removed_w), "terminal never sampled");
        assert!(
            !calls.contains(&fx.eng_gone),
            "removed sandbox never sampled"
        );
        assert!(
            resp.pod_metrics
                .iter()
                .all(|p| p.pod_sandbox_id != "sb-gone"),
            "removed sandbox absent"
        );
        assert!(
            sb1.container_metrics
                .iter()
                .all(|c| c.container_id != "pause-eng"),
            "pause is never a workload metric"
        );
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn pod_network_counters_collected_once_not_summed() {
        let fx = fixture("podnet");
        let resp = fx
            .svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap()
            .into_inner();
        let sb1 = resp
            .pod_metrics
            .iter()
            .find(|p| p.pod_sandbox_id == "sb1")
            .expect("sb1 present");
        // Both workloads report the same shared-netns counters; the
        // pod sees them exactly once (111, not 222).
        assert_eq!(sb1.metrics.len(), 4);
        assert_eq!(
            value_of(&sb1.metrics, "container_network_receive_bytes_total"),
            111
        );
        assert_eq!(
            value_of(&sb1.metrics, "container_network_receive_packets_total"),
            10
        );
        assert_eq!(
            value_of(&sb1.metrics, "container_network_transmit_bytes_total"),
            222
        );
        assert_eq!(
            value_of(&sb1.metrics, "container_network_transmit_packets_total"),
            20
        );
        let m = sb1
            .metrics
            .iter()
            .find(|m| m.name == "container_network_receive_bytes_total")
            .unwrap();
        assert_eq!(m.label_values, vec!["web", "default", "", "sb1", ""]);
        assert_eq!(m.metric_type, MetricType::Counter as i32);
        // No container-level network metrics exist to double-count.
        for c in &sb1.container_metrics {
            assert!(
                c.metrics
                    .iter()
                    .all(|m| !m.name.starts_with("container_network_")),
                "network is pod-scoped only"
            );
        }
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn host_network_pod_has_container_metrics_but_no_network() {
        let fx = fixture("hostnet");
        let resp = fx
            .svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap()
            .into_inner();
        let host = resp
            .pod_metrics
            .iter()
            .find(|p| p.pod_sandbox_id == "sb-host")
            .expect("host pod present");
        assert!(
            host.metrics.is_empty(),
            "host netns counters are not a pod's"
        );
        assert_eq!(host.container_metrics.len(), 1);
        assert_eq!(
            value_of(
                &host.container_metrics[0].metrics,
                "container_memory_usage_bytes"
            ),
            3000
        );
        // The host's distinctive counters appear nowhere.
        let values = all_values(&resp);
        assert!(
            !values.contains(&999_999),
            "host rx bytes leaked: {values:?}"
        );
        assert!(
            !values.contains(&777_777),
            "host tx bytes leaked: {values:?}"
        );
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn sampling_failure_omits_container_without_fake_zeros() {
        let fx = fixture("failure");
        set_sample(&fx, &fx.eng_b, None);
        let resp = fx
            .svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap()
            .into_inner();
        let sb1 = resp
            .pod_metrics
            .iter()
            .find(|p| p.pod_sandbox_id == "sb1")
            .expect("sb1 survives on its other workload");
        assert_eq!(sb1.container_metrics.len(), 1);
        assert_eq!(sb1.container_metrics[0].container_id, "running-a");
        assert_eq!(
            value_of(&sb1.metrics, "container_network_receive_bytes_total"),
            111
        );
        // Every workload failing: the sandbox is absent, not zeroed.
        set_sample(&fx, &fx.eng_a, None);
        let resp = fx
            .svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap()
            .into_inner();
        assert!(
            resp.pod_metrics.iter().all(|p| p.pod_sandbox_id != "sb1"),
            "unmeasurable sandbox is absent, never fabricated: {resp:?}"
        );
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn unavailable_families_are_omitted_and_valid_zeros_emitted() {
        use kiri_proto::avail;
        let fx = fixture("avail");
        // running-a: CPU, io-read and processes unmeasured; memory and
        // io-write measured. running-b: untouched (all measured).
        let mut a = sample_a();
        a.available &= !(avail::CPU_USAGE
            | avail::CPU_USER
            | avail::CPU_SYSTEM
            | avail::CPU_PERIODS
            | avail::CPU_THROTTLED_PERIODS
            | avail::CPU_THROTTLED_USEC
            | avail::IO_READ
            | avail::PIDS);
        set_sample(&fx, &fx.eng_a, Some(a));
        let resp = fx
            .svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_descriptor_consistent(&resp);
        let sb1 = resp
            .pod_metrics
            .iter()
            .find(|p| p.pod_sandbox_id == "sb1")
            .expect("sb1 present");
        let a = sb1
            .container_metrics
            .iter()
            .find(|c| c.container_id == "running-a")
            .unwrap();
        for absent in [
            "container_cpu_usage_seconds_total",
            "container_cpu_user_seconds_total",
            "container_cpu_system_seconds_total",
            "container_cpu_cfs_periods_total",
            "container_cpu_cfs_throttled_periods_total",
            "container_cpu_cfs_throttled_seconds_total",
            "container_fs_reads_bytes_total",
            "container_processes",
        ] {
            assert!(
                a.metrics.iter().all(|m| m.name != absent),
                "{absent} must be omitted when unmeasured: {:?}",
                a.metrics.iter().map(|m| &m.name).collect::<Vec<_>>()
            );
        }
        // Measured families survive independently.
        assert_eq!(value_of(&a.metrics, "container_memory_usage_bytes"), 1000);
        assert_eq!(
            value_of(&a.metrics, "container_memory_working_set_bytes"),
            700
        );
        assert_eq!(
            value_of(&a.metrics, "container_fs_writes_bytes_total"),
            6000
        );
        // running-b is unaffected.
        let b = sb1
            .container_metrics
            .iter()
            .find(|c| c.container_id == "running-b")
            .unwrap();
        assert_eq!(value_of(&b.metrics, "container_cpu_usage_seconds_total"), 9);

        // Pod network: clear the net bits on both workloads — the pod
        // metrics vanish rather than reading as zeros; container
        // metrics remain.
        let mut a = sample_a();
        a.available &= !(avail::NET_RX_BYTES
            | avail::NET_RX_PACKETS
            | avail::NET_TX_BYTES
            | avail::NET_TX_PACKETS);
        set_sample(&fx, &fx.eng_a, Some(a));
        let mut b = sample_b();
        b.available &= !(avail::NET_RX_BYTES
            | avail::NET_RX_PACKETS
            | avail::NET_TX_BYTES
            | avail::NET_TX_PACKETS);
        set_sample(&fx, &fx.eng_b, Some(b));
        let resp = fx
            .svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap()
            .into_inner();
        let sb1 = resp
            .pod_metrics
            .iter()
            .find(|p| p.pod_sandbox_id == "sb1")
            .expect("sb1 survives on container metrics");
        assert!(sb1.metrics.is_empty(), "unmeasured pod network is omitted");
        assert_eq!(sb1.container_metrics.len(), 2);

        // A genuinely measured all-zero sample (every bit set, every
        // value 0) emits its metrics at 0 — zero is a measurement.
        let zero = kiri_proto::ContainerStats {
            available: avail::ALL,
            ..Default::default()
        };
        set_sample(&fx, &fx.eng_a, Some(zero));
        set_sample(&fx, &fx.eng_b, Some(zero));
        let resp = fx
            .svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_descriptor_consistent(&resp);
        let sb1 = resp
            .pod_metrics
            .iter()
            .find(|p| p.pod_sandbox_id == "sb1")
            .expect("sb1 present");
        assert_eq!(sb1.metrics.len(), 4, "measured zero pod network emitted");
        assert_eq!(
            value_of(&sb1.metrics, "container_network_receive_bytes_total"),
            0
        );
        let a = sb1
            .container_metrics
            .iter()
            .find(|c| c.container_id == "running-a")
            .unwrap();
        assert_eq!(a.metrics.len(), 11, "all measured families emitted");
        assert_eq!(value_of(&a.metrics, "container_cpu_usage_seconds_total"), 0);
        assert_eq!(value_of(&a.metrics, "container_processes"), 0);
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn empty_store_gives_empty_metrics_response() {
        let (root, svc) = svc("empty");
        let resp = svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap()
            .into_inner();
        assert!(resp.pod_metrics.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    // --- M2.9c streaming -------------------------------------------------------

    /// `count` Ready sandboxes (`sb-000`…), each with one running
    /// workload whose sample carries CPU seconds = index+1.
    fn many_sandboxes(
        name: &str,
        count: usize,
    ) -> (
        std::path::PathBuf,
        RuntimeServiceImpl,
        Arc<Mutex<BTreeMap<String, Option<kiri_proto::ContainerStats>>>>,
    ) {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-metrics-{name}-{}", std::process::id()));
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
                .create(Some(format!("many-{i}")), spec, &image)
                .unwrap();
            engine.set_status(&id, EngineStatus::Running);
            engine_ids.push(id.clone());
            let mut sb = sandbox_record(
                &format!("sb-{i:03}"),
                &format!("pod-{i:03}"),
                RecordState::Ready,
                Some(NamespaceOptionsRecord {
                    network: 0,
                    pid: 0,
                    ipc: 0,
                }),
                vec![workload(&format!("w-{i:03}"), &id, WorkloadState::Running)],
            );
            sb.pause_container_id = None;
            sandboxes.push(sb);
        }
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(&root).0));
        for sb in sandboxes {
            pod_store.lock().unwrap().add_sandbox(sb).unwrap();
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
        for (i, id) in engine_ids.iter().enumerate() {
            let mut s = sample_a();
            s.cpu_usage_usec = ((i as u64) + 1) * 1_000_000;
            samples.lock().unwrap().insert(id.clone(), Some(s));
        }
        (root, svc, samples)
    }

    async fn drain_metrics_streams(
        resp: Response<tonic::codegen::BoxStream<StreamPodSandboxMetricsResponse>>,
    ) -> Vec<StreamPodSandboxMetricsResponse> {
        use tokio_stream::StreamExt as _;
        let mut stream = resp.into_inner();
        let mut out = Vec::new();
        while let Some(chunk) = stream.next().await {
            out.push(chunk.unwrap());
        }
        out
    }

    fn stream_pod_ids(chunks: &[StreamPodSandboxMetricsResponse]) -> Vec<String> {
        chunks
            .iter()
            .flat_map(|c| {
                c.pod_sandbox_metrics
                    .iter()
                    .map(|p| p.pod_sandbox_id.clone())
            })
            .collect()
    }

    #[tokio::test]
    async fn stream_metrics_empty_is_immediate_eof() {
        use tokio_stream::StreamExt as _;
        let (root, svc) = svc("stream-empty");
        let resp = svc
            .stream_pod_sandbox_metrics(StreamPodSandboxMetricsRequest {})
            .await
            .unwrap();
        let mut stream = resp.into_inner();
        let first = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
            .await
            .expect("empty stream must end promptly");
        assert!(first.is_none(), "EOF with no batches, never an empty batch");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stream_metrics_batch_boundaries_and_unary_equivalence() {
        for (count, expect_sizes) in [(1usize, vec![1usize]), (64, vec![64]), (65, vec![64, 1])] {
            let (root, svc, _samples) = many_sandboxes(&format!("stream-{count}"), count);
            let chunks = drain_metrics_streams(
                svc.stream_pod_sandbox_metrics(StreamPodSandboxMetricsRequest {})
                    .await
                    .unwrap(),
            )
            .await;
            let sizes: Vec<usize> = chunks.iter().map(|c| c.pod_sandbox_metrics.len()).collect();
            assert_eq!(sizes, expect_sizes, "count={count}");
            assert!(
                chunks.iter().all(|c| !c.pod_sandbox_metrics.is_empty()),
                "no empty batches (count={count})"
            );
            let ids = stream_pod_ids(&chunks);
            let expected: Vec<String> = (0..count).map(|i| format!("sb-{i:03}")).collect();
            assert_eq!(ids, expected, "exact-once, fixture order (count={count})");
            let _ = std::fs::remove_dir_all(&root);
        }

        // 129 = 64 + 64 + 1, and the stream is the unary result
        // item-for-item (all metrics, labels and values preserved).
        let (root, svc, _samples) = many_sandboxes("stream-129", 129);
        let chunks = drain_metrics_streams(
            svc.stream_pod_sandbox_metrics(StreamPodSandboxMetricsRequest {})
                .await
                .unwrap(),
        )
        .await;
        let sizes: Vec<usize> = chunks.iter().map(|c| c.pod_sandbox_metrics.len()).collect();
        assert_eq!(sizes, [64, 64, 1]);
        let streamed: Vec<PodSandboxMetrics> = chunks
            .into_iter()
            .flat_map(|c| c.pod_sandbox_metrics)
            .collect();
        let unique: HashSet<&str> = streamed.iter().map(|p| p.pod_sandbox_id.as_str()).collect();
        assert_eq!(unique.len(), 129, "no duplicate sandboxes across batches");
        let unary = svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap()
            .into_inner()
            .pod_metrics;
        assert_eq!(streamed, unary, "stream is unary-identical");
        assert_eq!(
            value_of(
                &streamed[0].container_metrics[0].metrics,
                "container_cpu_usage_seconds_total"
            ),
            1,
            "first sandbox sample preserved through streaming"
        );
        assert_eq!(
            value_of(
                &streamed[128].container_metrics[0].metrics,
                "container_cpu_usage_seconds_total"
            ),
            129
        );
        assert_descriptor_consistent(&ListPodSandboxMetricsResponse {
            pod_metrics: streamed,
        });
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stream_metrics_collection_error_propagates() {
        let (root, svc, _samples) = many_sandboxes("stream-collerr", 1);
        let store = svc.pod_store().clone();
        let poisoned = std::thread::spawn(move || {
            let _guard = store.lock().unwrap();
            panic!("poison the pod-store mutex");
        });
        assert!(poisoned.join().is_err());
        let err = svc
            .stream_pod_sandbox_metrics(StreamPodSandboxMetricsRequest {})
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal, "{err}");
        let err = svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal, "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stream_metrics_cancellation_while_collecting() {
        // The sampler blocks until released: cancelling (dropping)
        // the handler future mid-collection must abandon the call
        // promptly instead of completing a stream.
        let fx = fixture("stream-cancel");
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
            svc.stream_pod_sandbox_metrics(StreamPodSandboxMetricsRequest {}),
        )
        .await;
        assert!(
            timed.is_err(),
            "a cancelled collection must not complete a stream"
        );
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let _ = std::fs::remove_dir_all(&fx.root);
    }

    #[tokio::test]
    async fn stream_metrics_disconnect_mid_stream_leaves_service_healthy() {
        use tokio_stream::StreamExt as _;
        let (root, svc, _samples) = many_sandboxes("stream-disconnect", 129);
        let resp = svc
            .stream_pod_sandbox_metrics(StreamPodSandboxMetricsRequest {})
            .await
            .unwrap();
        let mut stream = resp.into_inner();
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.pod_sandbox_metrics.len(), 64);
        drop(stream);
        // The service is unaffected: a fresh unary collection works.
        let resp = svc
            .list_pod_sandbox_metrics(ListPodSandboxMetricsRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.pod_metrics.len(), 129);
        let _ = std::fs::remove_dir_all(&root);
    }
}
