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
//! Deliberate omissions (not measured by Kiri today): per-interface
//! network counters and network errors/drops (the agent sums
//! interfaces without names and does not collect errors/drops, so no
//! `interface` label is fabricated); per-device block I/O and I/O
//! operation counts (the agent aggregates bytes over devices, so no
//! `device` label is fabricated); memory RSS/cache/max-usage (note
//! `mem_max` is the cgroup memory *limit*, parsed from `memory.max`
//! where `max` becomes 0 — it is not a historical maximum usage and
//! is never reported as one); PSI pressure, swap, page faults,
//! filesystem capacity/inodes, CPU spec quota/shares. No guest-agent
//! protocol extension was needed for the supported set.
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
#[allow(dead_code)] // exercised by the collector landing in M2.9b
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::config::CriConfig;
    use crate::daemon::cri::pod::PodSandboxStore;
    use crate::daemon::cri::runtime::RuntimeServiceImpl;
    use crate::daemon::engine::boot_without_vm;
    use std::collections::HashSet;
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
            // PSI, spec and misc families not measured.
            "container_pressure_cpu_stalled_seconds_total",
            "container_spec_cpu_quota",
            "container_spec_cpu_shares",
            "container_spec_memory_limit_bytes",
            "container_file_descriptors",
            "container_sockets",
            "container_threads",
            "container_threads_max",
            "container_last_seen",
            "container_start_time_seconds",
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
}
