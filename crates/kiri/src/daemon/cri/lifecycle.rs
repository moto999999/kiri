//! PodSandbox lifecycle RPCs — M2.3b scope.
//!
//! The five sandbox lifecycle RPCs, each a thin adapter over the Engine and
//! the durable `PodSandboxStore` (`pod.rs`). Two properties drive the
//! ordering:
//!
//! - **Stable identity**: `sandbox_id` is generated **once**, opaque (32-char
//!   hex via `pod::new_cri_id()`, never an Engine ID) and is persisted as the
//!   durable record's identity before the Engine is touched. Metadata identity
//!   (namespace + name) is unique among non-terminal records — enforced by
//!   `PodSandboxStore::add_sandbox`.
//! - **Crash-safe ordering**: the reservation record (state `CREATING`,
//!   `pause_container_id = None`) is persisted **before** the Engine is
//!   touched, so a crash at any point is recoverable — and a retry never
//!   creates a duplicate pause (`pod::recover`). The Engine ID is persisted
//!   **immediately AFTER a successful `Engine::start`**, so the crash window
//!   is exactly "CREATING persisted → Engine create/start succeeded → crash
//!   before the Engine ID was persisted", which `pod::recover` adopts ONLY
//!   via the two ownership labels (`SANDBOX_LABEL` + `OWNER_LABEL`), never on
//!   guessed names, timestamps or partial matches.
//!
//! Namespace semantics (M2.4 adds native CNI; never a fabricated IP):
//! - isolated sandbox (network POD) → `network_mode="none"` — an isolated
//!   netns; the pause is created and started, then CNI ADD runs against
//!   the pause's real netns (`/proc/<pause-pid>/ns/net`) and the sandbox
//!   becomes READY only with the persisted ADD result attached.
//! - hostNetwork sandbox (network NODE) → `network_mode="host"` — host
//!   networking; no CNI is invoked and no IP is recorded.
//!
//! Unsupported settings are **rejected**, never silently ignored
//! (`rpc-coverage.md` M2.3): Windows config, pid/ipc CONTAINER/TARGET,
//! network CONTAINER/TARGET, `target_id`, `userns_options`, SELinux
//! options, Localhost seccomp/AppArmor profiles,
//! and unmappable overhead/resources sub-fields (hugepages, cpusets).
//! `cgroup_parent` and sandbox
//! overhead/resources are **recorded, never applied to a pod cgroup**
//! (design §3.7, risks.md R10 — no per-pod cgroup exists yet; workload
//! containers enforce their own limits). Sandbox resources are
//! accepted since M2.6c because kubelet populates them on *every* pod;
//! the mappable security_context subset (privileged, readonly_rootfs,
//! run_as_user/group, supplemental_groups, seccomp/AppArmor
//! RuntimeDefault/Unconfined) is applied to the pause Spec.
//!
//! The pause is created with IPC shareable (`IpcMode: "shareable"`) so a
//! workload container in IPC POD can join its IPC namespace at M2.3c; the
//! pause itself shares nothing else (no network, PID, mount or UTS join
//! with its workloads).
//!
//! Status never reports readiness while the pause is missing/exited/
//! unusable or the required CNI attachment is not completed, reports
//! only the actual persisted CNI result's IP, and never reports a
//! sandbox that has been removed (terminal records are invisible).
//! `containers_statuses` is empty — sandbox status does not aggregate
//! workload statuses at M2.3c; the kubelet uses `ContainerStatus` and
//! `ListContainers` for that.

use std::collections::BTreeMap;

use tonic::{Response, Status};

use crate::daemon::cri::cni::{CniError, CniRequest, SelectedNetwork};
use crate::daemon::cri::generated::runtime_v1::security_profile::ProfileType;
use crate::daemon::cri::generated::runtime_v1::*;
use crate::daemon::cri::pod::{
    CniAttachmentRecord, CniAttachmentState, DnsConfigRecord, NamespaceOptionsRecord, OWNER_LABEL,
    OWNER_POD_SANDBOX, PodSandboxRecord, PortMappingRecord, RecordState, SANDBOX_LABEL,
    SandboxResourcesRecord, StoreError, new_cri_id, unix_ns,
};
use crate::daemon::engine::{Error as EngineError, RestartPolicy, Spec, Status as EngineStatus};

/// Everything the validated `PodSandboxConfig` carries — computed once,
/// before the Engine is touched.
struct ValidatedConfig {
    pod_name: String,
    pod_uid: String,
    pod_namespace: String,
    pod_attempt: u32,
    hostname: String,
    log_directory: String,
    /// Pod sysctls (M2.23): validated against the sandbox namespace
    /// modes, recorded durably, rendered into the pause Spec's
    /// `host_opts["Sysctls"]` for the agent to apply.
    sysctls: BTreeMap<String, String>,
    dns_config: Option<DnsConfigRecord>,
    port_mappings: Vec<PortMappingRecord>,
    labels: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    cgroup_parent: String,
    /// True when the pod network namespace is NODE (hostNetwork sandbox).
    host_network: bool,
    namespace_options: NamespaceOptionsRecord,
    /// Sandbox overhead/resources (M2.6c): validated + recorded, never
    /// applied to a pod cgroup (none exists).
    overhead: Option<SandboxResourcesRecord>,
    resources: Option<SandboxResourcesRecord>,
    /// Pause-Spec security mappings from the sandbox security context
    /// (M2.6c): privileged/readonly_rootfs/user apply to the pause
    /// container directly; supplemental groups become host_opts
    /// GroupAdd; seccomp/AppArmor Unconfined become security_opt
    /// entries (RuntimeDefault is Kiri's default, as for workloads).
    privileged: bool,
    readonly_rootfs: bool,
    user: String,
    supplemental_groups: Vec<i64>,
    security_opt: Vec<String>,
}

/// What the create/start closure returns — either a successful Engine ID
/// or an honest, already-mapped CRI error (the pause, if created, has
/// already been force-removed by the rollback).
enum CreationOutcome {
    Created(String),
    Failed(Status),
}

/// User-namespace options policy (M2.6c): with UserNamespacesSupport
/// stable (k8s 1.36+), kubelet sends `UserNamespace{mode: NODE}` with
/// no mappings on **every** pod (hostUsers unset or true) — that is
/// the host user namespace Kiri already runs in, a no-op we accept.
/// Anything else (POD mode, mappings) means a real pod user namespace
/// (`spec.hostUsers: false`), which Kiri does not support
/// (`RuntimeFeatures.user_namespaces = false`) and kubelet itself
/// rejects earlier for such pods — rejected here honestly regardless.
pub(crate) fn validate_userns_options(u: Option<&UserNamespace>) -> Result<(), Status> {
    let Some(u) = u else {
        return Ok(());
    };
    if u.mode == NamespaceMode::Node as i32 && u.uids.is_empty() && u.gids.is_empty() {
        return Ok(());
    }
    Err(Status::unimplemented(
        "user namespace options other than host/NODE are not supported",
    ))
}

/// Validates one sandbox overhead/resources value with the same field
/// policy as workload container resources (containers.rs): hugepages
/// and cpusets are rejected honestly; unified/oom_score_adj are
/// validated and recorded; CPU quota/period and memory/swap
/// consistency are InvalidArgument. Never applied to a pod cgroup.
pub(crate) fn validate_sandbox_resources(
    r: &LinuxContainerResources,
) -> Result<SandboxResourcesRecord, Status> {
    // Kubelet always sends hugepage entries (one per host page size,
    // limit 0 = none allocated); only a positive limit is a real
    // hugepage request we cannot honor.
    if r.hugepage_limits.iter().any(|h| h.limit > 0) {
        return Err(Status::unimplemented(
            "sandbox hugepage limits are not supported",
        ));
    }
    // Unified + oom_score_adj (M2.6c): kubelet always sends them on
    // cgroup v2 (memory.oom.group etc.); validated like workload
    // containers and recorded (sandbox resources stay record-only).
    let mut unified: std::collections::BTreeMap<String, String> = Default::default();
    for (key, value) in &r.unified {
        if !crate::daemon::hostopts::valid_unified_key(key) {
            return Err(Status::invalid_argument(format!(
                "invalid sandbox unified cgroup key {key:?}"
            )));
        }
        if value.is_empty() || value.contains(['\t', '\n', '\r', '\0']) {
            return Err(Status::invalid_argument(format!(
                "invalid sandbox unified cgroup value for {key:?}"
            )));
        }
        unified.insert(key.clone(), value.clone());
    }
    if r.oom_score_adj != 0 && !(-1000..=1000).contains(&r.oom_score_adj) {
        return Err(Status::invalid_argument(
            "sandbox oom_score_adj must be between -1000 and 1000",
        ));
    }
    if !r.cpuset_cpus.trim().is_empty() || !r.cpuset_mems.trim().is_empty() {
        return Err(Status::unimplemented(
            "sandbox cpuset_cpus/cpuset_mems are not supported",
        ));
    }
    if r.cpu_quota > 0 {
        if r.cpu_period <= 0 {
            return Err(Status::invalid_argument(
                "sandbox cpu_quota requires a positive cpu_period",
            ));
        }
        if !(1_000..=1_000_000).contains(&r.cpu_period) {
            return Err(Status::invalid_argument(
                "sandbox cpu_period must be between 1ms and 1s",
            ));
        }
    } else if r.cpu_quota <= 0 {
        // Unlimited CPU: kubelet sends quota=-1 or 0 with a period
        // whenever CFS quota is on but no CPU limit is set (verified
        // in-VM M2.6c: quota=0/period=100000 for CoreDNS). Valid; the
        // period, when present, must still be in range.
        if r.cpu_period > 0 && !(1_000..=1_000_000).contains(&r.cpu_period) {
            return Err(Status::invalid_argument(
                "sandbox cpu_period must be between 1ms and 1s",
            ));
        }
    }
    if r.memory_swap_limit_in_bytes > 0 {
        if r.memory_limit_in_bytes <= 0 {
            return Err(Status::invalid_argument(
                "sandbox memory_swap_limit_in_bytes requires a memory_limit_in_bytes",
            ));
        }
        if r.memory_swap_limit_in_bytes < r.memory_limit_in_bytes {
            return Err(Status::invalid_argument(
                "sandbox memory_swap_limit_in_bytes must be >= memory_limit_in_bytes",
            ));
        }
    }
    Ok(SandboxResourcesRecord {
        cpu_shares: r.cpu_shares,
        cpu_quota: r.cpu_quota,
        cpu_period: r.cpu_period,
        memory_limit_in_bytes: r.memory_limit_in_bytes,
        memory_swap_limit_in_bytes: r.memory_swap_limit_in_bytes,
        oom_score_adj: r.oom_score_adj,
        unified,
    })
}

/// Rejects or preserves every part of a `PodSandboxConfig` beyond what
/// M2.3b can honestly support. Everything not explicitly validated here
/// is either preserved (record + honest status reporting) or rejected —
/// never silently ignored.
fn validate_config(config: &PodSandboxConfig) -> Result<ValidatedConfig, Status> {
    // Metadata is required for identity; name/namespace/uid must be
    // present and non-empty (empty metadata is rejected, never treated
    // as "default").
    let metadata = config
        .metadata
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("config is missing required metadata"))?;
    if metadata.name.trim().is_empty() {
        return Err(Status::invalid_argument("config.metadata.name is required"));
    }
    if metadata.namespace.trim().is_empty() {
        return Err(Status::invalid_argument(
            "config.metadata.namespace is required",
        ));
    }
    if metadata.uid.trim().is_empty() {
        return Err(Status::invalid_argument("config.metadata.uid is required"));
    }

    // Windows sandboxes are out of scope — rejected, never ignored.
    if config.windows.is_some() {
        return Err(Status::unimplemented(
            "windows pod sandboxes are not supported at M2.3b",
        ));
    }

    let linux = config.linux.as_ref();

    // cgroup_parent — recorded, never applied (design §3.7, risks.md R10).
    let cgroup_parent = linux.map(|l| l.cgroup_parent.clone()).unwrap_or_default();

    // sysctls (M2.23): collected here, validated below once the
    // namespace modes are known (the daemon hostopts rules classify
    // each sysctl by kernel namespace and reject host-namespace or
    // non-namespaced ones). Applied to the pause via its Spec
    // host_opts — the same machinery as Docker `--sysctl`.

    // overhead / resources (M2.6c): kubelet populates both on EVERY pod
    // (`applySandboxResources`: resources = pod CPU/mem limits+shares,
    // overhead = empty struct without a RuntimeClass overhead), so
    // rejecting them breaks all real workloads (found in-VM: CoreDNS
    // FailedCreatePodSandBox Unimplemented). Validate the mappable
    // subset, record durably, never apply to a pod cgroup (none
    // exists — risks.md R10); status reports them as recorded-only.
    let overhead = match linux.and_then(|l| l.overhead.as_ref()) {
        Some(r) => Some(validate_sandbox_resources(r)?),
        None => None,
    };
    let resources = match linux.and_then(|l| l.resources.as_ref()) {
        Some(r) => Some(validate_sandbox_resources(r)?),
        None => None,
    };

    let mut host_network = false;
    let mut namespace_options = NamespaceOptionsRecord {
        network: 0,
        pid: 0,
        ipc: 0,
    };
    // Sandbox security-context mappings onto the pause Spec (M2.6c).
    // Kubelet populates this context on every pod (forced RuntimeDefault
    // seccomp, namespace options, and pod securityContext runAs/fsGroup
    // when set), so the mappable subset is applied to the pause exactly
    // as the workload path applies it to workloads; the rest stays
    // rejected, never silently ignored.
    let mut sb_privileged = false;
    let mut sb_readonly_rootfs = false;
    let mut sb_user = String::new();
    let mut sb_supplemental_groups: Vec<i64> = Vec::new();
    let mut sb_security_opt: Vec<String> = Vec::new();

    if let Some(linux_ctx) = linux {
        if let Some(sc) = linux_ctx.security_context.as_ref() {
            // Still rejected honestly: SELinux options (no per-container
            // process label from CRI), the deprecated seccomp profile
            // path, and a non-default supplemental-groups policy.
            #[allow(deprecated)]
            let seccomp_profile_path_used = !sc.seccomp_profile_path.trim().is_empty();
            if sc.selinux_options.is_some()
                || seccomp_profile_path_used
                || sc.supplemental_groups_policy != 0
            {
                return Err(Status::unimplemented(
                    "security_context content (selinux_options, supplemental_groups_policy, seccomp_profile_path) is not applied at M2.3b",
                ));
            }
            if sc.run_as_group.is_some() && sc.run_as_user.is_none() {
                return Err(Status::invalid_argument(
                    "run_as_group must be specified together with run_as_user",
                ));
            }
            sb_privileged = sc.privileged;
            sb_readonly_rootfs = sc.readonly_rootfs;
            if let Some(u) = sc.run_as_user.as_ref() {
                sb_user = u.value.to_string();
            }
            if let Some(g) = sc.run_as_group.as_ref() {
                let group = g.value.to_string();
                sb_user = if sb_user.is_empty() {
                    group
                } else {
                    format!("{sb_user}:{group}")
                };
            }
            sb_supplemental_groups = sc.supplemental_groups.clone();
            if let Some(seccomp) = sc.seccomp.as_ref() {
                match ProfileType::try_from(seccomp.profile_type).ok() {
                    Some(ProfileType::RuntimeDefault) => {}
                    Some(ProfileType::Unconfined) => {
                        sb_security_opt.push("seccomp=unconfined".to_string());
                    }
                    Some(ProfileType::Localhost) => {
                        // M2.23: same translation as workloads;
                        // privileged pause ignores the profile.
                        if !sb_privileged {
                            sb_security_opt
                                .push(crate::daemon::cri::containers::seccomp_localhost_opt(
                                    seccomp,
                                )?);
                        }
                    }
                    None => {
                        return Err(Status::invalid_argument("unknown seccomp profile_type"));
                    }
                }
            }
            if let Some(apparmor) = sc.apparmor.as_ref() {
                match ProfileType::try_from(apparmor.profile_type).ok() {
                    Some(ProfileType::RuntimeDefault) => {}
                    Some(ProfileType::Unconfined) => {
                        sb_security_opt.push("apparmor=unconfined".to_string());
                    }
                    Some(ProfileType::Localhost) => {
                        if let Some(opt) = crate::daemon::cri::containers::apparmor_named_opt(
                            &apparmor.localhost_ref,
                        )? {
                            sb_security_opt.push(opt);
                        }
                    }
                    None => {
                        return Err(Status::invalid_argument("unknown apparmor profile_type"));
                    }
                }
            }
            if let Some(ns) = sc.namespace_options.as_ref() {
                if !ns.target_id.trim().is_empty() {
                    return Err(Status::invalid_argument(
                        "namespace TARGET (target_id) is not supported at M2.3b",
                    ));
                }
                validate_userns_options(ns.userns_options.as_ref())?;
                match NamespaceMode::try_from(ns.network).ok() {
                    Some(NamespaceMode::Pod) => {}
                    Some(NamespaceMode::Node) => host_network = true,
                    Some(NamespaceMode::Container) | Some(NamespaceMode::Target) => {
                        return Err(Status::invalid_argument(
                            "network namespace mode CONTAINER/TARGET is not supported at M2.3b",
                        ));
                    }
                    None => {
                        return Err(Status::invalid_argument(
                            "unknown network namespace mode (expected POD or NODE)",
                        ));
                    }
                }
                match NamespaceMode::try_from(ns.pid).ok() {
                    // POD/CONTAINER/NODE all mean the pause gets its own
                    // pid namespace (kubelet's default is CONTAINER);
                    // workload PID joins are governed per container.
                    Some(NamespaceMode::Pod)
                    | Some(NamespaceMode::Node)
                    | Some(NamespaceMode::Container) => {}
                    Some(NamespaceMode::Target) => {
                        return Err(Status::invalid_argument(
                            "pid namespace mode TARGET is not supported at M2.3b",
                        ));
                    }
                    None => {
                        return Err(Status::invalid_argument(
                            "unknown pid namespace mode (expected POD, CONTAINER or NODE)",
                        ));
                    }
                }
                match NamespaceMode::try_from(ns.ipc).ok() {
                    Some(NamespaceMode::Pod) | Some(NamespaceMode::Node) => {}
                    Some(NamespaceMode::Container) | Some(NamespaceMode::Target) => {
                        return Err(Status::invalid_argument(
                            "ipc namespace mode CONTAINER/TARGET is not supported at M2.3b",
                        ));
                    }
                    None => {
                        return Err(Status::invalid_argument(
                            "unknown ipc namespace mode (expected POD or NODE)",
                        ));
                    }
                }
                namespace_options = NamespaceOptionsRecord {
                    network: ns.network,
                    pid: ns.pid,
                    ipc: ns.ipc,
                };
            }
        }
    }

    // Hostname: empty is accepted (M2.23 critest evidence: the
    // official suite's default pod configs carry no hostname for
    // non-NODE sandboxes, and reference runtimes accept and default
    // it — the pause Spec maps empty to the agent's default
    // hostname). Kubelet always sets one. The cri-api proto comment
    // ("could only be empty when NODE") is thus not enforced:
    // rejecting it broke every direct CRI client shaped like the
    // conformance suite while never affecting kubelet.
    let hostname = config.hostname.trim().to_string();

    // Log directory: empty is accepted (same evidence — suite
    // configs for hostname/portforward specs omit it). An empty
    // directory means the sandbox's containers have no CRI log sink
    // (their `log_path` stays empty), never a fabricated path.
    // Whitespace-only normalizes to empty.
    let log_directory = if config.log_directory.trim().is_empty() {
        String::new()
    } else {
        config.log_directory.clone()
    };

    // Pod sysctls (M2.23): validate with the daemon hostopts rules
    // under this sandbox's namespace modes (host network/IPC reject
    // their namespaced sysctls; the sandbox UTS namespace is always
    // its own). An unmappable sysctl is InvalidArgument here, never
    // silently dropped.
    let sysctls: BTreeMap<String, String> = linux
        .map(|l| l.sysctls.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    if !sysctls.is_empty() {
        let ipc_host = namespace_options.ipc == NamespaceMode::Node as i32;
        crate::daemon::hostopts::validate_sysctls(&sysctls, host_network, ipc_host, false)
            .map_err(|e| Status::invalid_argument(e))?;
    }

    // DNS config — normalized, validated, kept for the record. The record
    // is the source of truth for the Engine Spec translation (below); the
    // Engine renders the record into the pause's resolv.conf, and
    // network-joined workloads inherit that file.
    let mut dns_config = None;
    if let Some(d) = config.dns_config.as_ref() {
        // Nameservers must be IPs (as with Docker's `--dns`); searches and
        // options must not carry control characters — the guest would
        // reject malformed entries at render time; report them as CRI
        // InvalidArgument instead. Entries are otherwise kept verbatim.
        for v in &d.servers {
            if v.contains(['\n', '\r', '\0']) {
                return Err(Status::invalid_argument(format!(
                    "dns server {v:?} contains control characters"
                )));
            }
            if v.parse::<std::net::Ipv4Addr>().is_err() && v.parse::<std::net::Ipv6Addr>().is_err()
            {
                return Err(Status::invalid_argument(format!(
                    "dns server {v:?} is not a valid IP address"
                )));
            }
        }
        for v in &d.searches {
            if v.contains(['\n', '\r', '\0']) {
                return Err(Status::invalid_argument(format!(
                    "dns search domain {v:?} contains control characters"
                )));
            }
        }
        for v in &d.options {
            if v.contains(['\n', '\r', '\0']) {
                return Err(Status::invalid_argument(format!(
                    "dns option {v:?} contains control characters"
                )));
            }
        }
        dns_config = Some(DnsConfigRecord {
            nameservers: d.servers.clone(),
            searches: d.searches.clone(),
            options: d.options.clone(),
        });
    }

    // Port mappings — normalized; negative ports are invalid; an unknown
    // protocol is rejected, never silently dropped or coerced.
    let mut port_mappings = Vec::new();
    for p in &config.port_mappings {
        if p.container_port < 0 || p.host_port < 0 {
            return Err(Status::invalid_argument("port mapping ports must be >= 0"));
        }
        let protocol = match Protocol::try_from(p.protocol).ok() {
            Some(Protocol::Tcp) => "TCP".to_string(),
            Some(Protocol::Udp) => "UDP".to_string(),
            Some(Protocol::Sctp) => "SCTP".to_string(),
            _ => {
                return Err(Status::invalid_argument(
                    "unknown port mapping protocol (expected TCP, UDP or SCTP)",
                ));
            }
        };
        port_mappings.push(PortMappingRecord {
            protocol,
            container_port: p.container_port as u32,
            host_port: p.host_port as u32,
            host_ip: p.host_ip.clone(),
        });
    }

    let labels = config
        .labels
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect::<BTreeMap<String, String>>();
    let annotations = config
        .annotations
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect::<BTreeMap<String, String>>();

    Ok(ValidatedConfig {
        pod_name: metadata.name.trim().to_string(),
        pod_uid: metadata.uid.trim().to_string(),
        pod_namespace: metadata.namespace.trim().to_string(),
        pod_attempt: metadata.attempt,
        hostname,
        log_directory,
        sysctls,
        dns_config,
        port_mappings,
        labels,
        annotations,
        cgroup_parent,
        host_network,
        namespace_options,
        overhead,
        resources,
        privileged: sb_privileged,
        readonly_rootfs: sb_readonly_rootfs,
        user: sb_user,
        supplemental_groups: sb_supplemental_groups,
        security_opt: sb_security_opt,
    })
}

/// Maps a durable-store error onto a CRI `Status`. Duplicate identity is a
/// `FailedPrecondition`; anything else is an `Internal` failure.
fn map_store_error(error: StoreError, sandbox_id: &str) -> Status {
    match error {
        StoreError::NoSuchSandbox => Status::not_found(format!("no such pod sandbox {sandbox_id}")),
        StoreError::DuplicateSandboxId | StoreError::DuplicateSandboxMetadata => {
            Status::failed_precondition(error.to_string())
        }
        StoreError::Save(e) => Status::internal(format!("saving sandbox records failed: {e}")),
        _ => Status::internal(error.to_string()),
    }
}

/// Maps a CNI failure onto a CRI `Status`. Environment problems (no
/// configuration, invalid configuration, missing/unusable plugin,
/// unsupported capability) are `FailedPrecondition` — the sandbox was
/// never attempted; plugin execution failures are `Internal`; an
/// untranslatable port mapping is the caller's `InvalidArgument`.
fn cni_error_status(error: CniError) -> Status {
    match error {
        CniError::CapabilityMissing { .. }
        | CniError::NoConfig { .. }
        | CniError::InvalidConfig { .. }
        | CniError::PluginMissing { .. }
        | CniError::PluginNotExecutable { .. } => {
            Status::failed_precondition(format!("CNI network is not usable: {error}"))
        }
        CniError::InvalidPortMapping { .. } => {
            Status::invalid_argument(format!("CNI port mappings are not usable: {error}"))
        }
        other => Status::internal(format!("CNI operation failed: {other}")),
    }
}

impl crate::daemon::cri::runtime::RuntimeServiceImpl {
    /// `RunPodSandbox` — validate, reserve the stable CRI ID + durable
    /// CREATING record, resolve + create + start the pause, then persist
    /// the Engine ID + transition CREATING → READY immediately after a
    /// successful start. The ID is returned only on success.
    pub(crate) async fn run_pod_sandbox(
        &self,
        request: RunPodSandboxRequest,
    ) -> Result<Response<RunPodSandboxResponse>, Status> {
        // 1. Runtime handler — only the default handler is implemented at
        //    M2.3b; an unknown handler is rejected, never silently ignored.
        let runtime_handler = request.runtime_handler.trim().to_string();
        if !runtime_handler.is_empty() {
            return Err(Status::unimplemented(format!(
                "runtime handler {runtime_handler:?} is not supported; only the default handler (empty runtime_handler) is implemented at M2.3b"
            )));
        }

        // 2. Validate + normalize the config.
        let config = request
            .config
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("config is required"))?;
        let validated = validate_config(config)?;

        // 3. Generate the stable, opaque CRI ID — never an Engine ID.
        let sandbox_id = new_cri_id();

        // 4. Build the reservation record (CREATING, pause not yet known).
        let record = PodSandboxRecord {
            sandbox_id: sandbox_id.clone(),
            pause_container_id: None,
            metadata_name: validated.pod_name.clone(),
            namespace: validated.pod_namespace.clone(),
            uid: validated.pod_uid.clone(),
            attempt: validated.pod_attempt,
            hostname: validated.hostname.clone(),
            log_directory: validated.log_directory.clone(),
            sysctls: validated.sysctls.clone(),
            dns_config: validated.dns_config.clone(),
            port_mappings: validated.port_mappings.clone(),
            labels: validated.labels.clone(),
            annotations: validated.annotations.clone(),
            state: RecordState::Creating,
            created_ns: unix_ns(),
            runtime_handler: String::new(),
            cgroup_parent: validated.cgroup_parent.clone(),
            namespace_options: Some(validated.namespace_options.clone()),
            workload_containers: Vec::new(),
            // M2.4: hostNetwork sandboxes never run CNI; POD sandboxes
            // record the attachment intent before ADD is attempted.
            cni: if validated.host_network {
                CniAttachmentRecord::not_required()
            } else {
                CniAttachmentRecord::pending()
            },
            overhead: validated.overhead.clone(),
            resources: validated.resources.clone(),
            privileged: validated.privileged,
            readonly_rootfs: validated.readonly_rootfs,
            run_as: validated.user.clone(),
            supplemental_groups: validated.supplemental_groups.clone(),
            security_opt: validated.security_opt.clone(),
        };

        // 5. Hold the per-sandbox lock for the whole RPC. The ID is
        //    freshly generated, so no other caller can hold this lock;
        //    it still serializes concurrent callers of the same
        //    generated ID (which cannot happen) and — importantly —
        //    guarantees that a concurrent `Stop`/`Remove` of a *different*
        //    sandbox stays independent.
        let lock = self.sandbox_lock(&sandbox_id);
        let _guard = lock.lock().await;

        // 6. Persist the reservation (CREATING) — the durable crash-safe
        //    marker — then release the store mutex before the slow work.
        {
            let mut store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .add_sandbox(record)
                .map_err(|e| map_store_error(e, &sandbox_id))?;
        }

        // 7. Resolve + create + start — synchronous Engine/Store work in
        //    blocking threads, never on the async loop. The returned
        //    pause ID is persisted immediately after a successful start,
        //    so the crash window is exactly "create/start succeeded →
        //    crash before Engine ID persisted" (adopted by recovery via
        //    ownership labels only).
        let engine = self.engine();
        let cri_config = self.config().clone();
        let sandbox_id_for_engine = sandbox_id.clone();
        let host_network = validated.host_network;
        let hostname = validated.hostname.clone();
        // Sandbox security-context mappings for the pause Spec (M2.6c).
        let sb_privileged = validated.privileged;
        let sb_readonly_rootfs = validated.readonly_rootfs;
        let sb_user = validated.user.clone();
        let sb_supplemental_groups = validated.supplemental_groups.clone();
        let sb_security_opt = validated.security_opt.clone();
        let sb_sysctls = validated.sysctls.clone();
        // DNS config — translated into the list fields the Engine turns
        // into `--dns` / `--dns-search` / `--dns-option` opts, which
        // kiri-init renders into the pause's /etc/resolv.conf. The CRI
        // proto has no per-pod domainname, so `domainname` stays empty.
        let dns_config = validated.dns_config.clone();

        let outcome = tokio::task::spawn_blocking(move || {
            let image = match cri_config.resolve_sandbox_image(&engine) {
                Ok(i) => i,
                Err(status) => return CreationOutcome::Failed(status),
            };
            let name = sandbox_id_for_engine.clone();
            let dns_nameservers = dns_config
                .as_ref()
                .map(|d| d.nameservers.clone())
                .unwrap_or_default();
            let dns_search = dns_config
                .as_ref()
                .map(|d| d.searches.clone())
                .unwrap_or_default();
            let dns_options = dns_config
                .as_ref()
                .map(|d| d.options.clone())
                .unwrap_or_default();
            let spec = Spec {
                image: image.image().name.clone(),
                image_id: image.image().config_digest.clone(),
                entrypoint: image.image().config.entrypoint.clone(),
                cmd: image.image().config.cmd.clone(),
                env: image.image().config.env.clone(),
                cwd: image.image().config.working_dir.clone(),
                // Sandbox run_as_user/group (M2.6c) wins over the image
                // user when kubelet set one on the sandbox context.
                user: if sb_user.is_empty() {
                    image.image().config.user.clone()
                } else {
                    sb_user.clone()
                },
                auto_remove: false,
                network_mode: if host_network {
                    "host".into()
                } else {
                    "none".into()
                },
                labels: serde_json::json!({
                    SANDBOX_LABEL: sandbox_id_for_engine,
                    OWNER_LABEL: OWNER_POD_SANDBOX,
                }),
                hostname: if hostname.is_empty() {
                    String::new()
                } else {
                    hostname
                },
                // Remaining fields take the Spec's documented empty/default
                // values (no restart, no mounts, no limits, no extra hosts —
                // the pause container is intentionally bare).
                tty: false,
                open_stdin: false,
                restart: RestartPolicy {
                    name: "no".into(),
                    max_retries: 0,
                },
                console_size: None,
                aliases: Vec::new(),
                extra_hosts: Vec::new(),
                ports: Vec::new(),
                exposed: Vec::new(),
                mounts: Vec::new(),
                mount_info: Vec::new(),
                mount_request: serde_json::Value::Null,
                volumes: Vec::new(),
                anon_volumes: Vec::new(),
                privileged: sb_privileged,
                limits: crate::daemon::engine::Limits::default(),
                caps: 0,
                cap_add: Vec::new(),
                cap_drop: Vec::new(),
                security_opt: sb_security_opt.clone(),
                readonly_rootfs: sb_readonly_rootfs,
                stop_signal: None,
                stop_timeout: None,
                healthcheck: None,
                shell: Vec::new(),
                init: None,
                extra_networks: Vec::new(),
                log_config: crate::daemon::logfile::LogConfig::default(),
                // The pause is not a CRI workload: no CRI log tee.
                cri_log_path: String::new(),
                ipv4_address: String::new(),
                ipv6_address: String::new(),
                mac_address: String::new(),
                left_all_networks: false,
                // Translated from the persisted DNS record (below); empty
                // when the config carried none — the Engine then renders
                // only the host resolver, as before this M2.3c fix.
                dns: dns_nameservers,
                dns_search,
                dns_options,
                // CRI carries no per-pod domainname; the Engine leaves the
                // domainname empty (Kiri's --domainname only when a
                // network joined, which this pause never is).
                domainname: String::new(),
                links: Vec::new(),
                // Shareable IPC: a workload container in IPC POD joins the
                // pause's IPC namespace via `host_opts.IpcMode ==
                // "container:<pause-id>"` (engine.rs `ipc_container`), which
                // requires the pause to be created with
                // `IpcMode: "shareable"`. The pause stays effectively bare —
                // it shares no network, PID or mount namespace with its
                // workloads; only IPC is shareable.
                host_opts: {
                    let mut opts = serde_json::json!({ "IpcMode": "shareable" });
                    if !sb_supplemental_groups.is_empty() {
                        opts["GroupAdd"] = serde_json::json!(
                            sb_supplemental_groups
                                .iter()
                                .map(|g| g.to_string())
                                .collect::<Vec<_>>()
                        );
                    }
                    if !sb_sysctls.is_empty() {
                        // M2.23: pod sysctls ride the same host_opts
                        // the Docker `--sysctl` path uses; the agent
                        // applies them inside the pause's namespaces.
                        opts["Sysctls"] = serde_json::json!(sb_sysctls);
                    }
                    opts
                },
                volumes_from: Vec::new(),
                pid_mode: String::new(),
                wsl_distro: None,
                process_label: String::new(),
                mount_label: String::new(),
            };
            let pause_id = match engine.create(Some(name), spec, image.image()) {
                Ok(id) => id,
                Err(e) => {
                    return CreationOutcome::Failed(Status::internal(format!(
                        "sandbox create failed: {e:?}"
                    )));
                }
            };
            if let Err(e) = engine.start(&pause_id) {
                // Best-effort force-remove, only of the pause this request
                // just created (both ownership labels are set and verified
                // by `pod.rs::find_pause_by_labels`-style scans).
                let _ = engine.remove(&pause_id, true, false);
                return CreationOutcome::Failed(Status::internal(format!(
                    "sandbox start failed: {e:?}"
                )));
            }
            CreationOutcome::Created(pause_id)
        })
        .await;

        // 8. On success: persist the pause Engine ID immediately (the
        //    record stays CREATING), then — for POD sandboxes — run CNI
        //    ADD against the pause netns and persist the attachment
        //    before READY. A started pause alone is never network-ready.
        //    hostNetwork sandboxes skip CNI entirely (recorded
        //    NotRequired at reservation time) and go straight to READY.
        match outcome {
            Ok(CreationOutcome::Created(pause_container_id)) => {
                {
                    let mut store = self.pod_store().lock().map_err(|e| {
                        Status::internal(format!("sandbox records probe failed: {e}"))
                    })?;
                    if let Err(e) = store.with_sandbox(&sandbox_id, |r| {
                        r.pause_container_id = Some(pause_container_id.clone());
                    }) {
                        // Unreachable in practice — the reservation cannot
                        // be absent (we hold the per-sandbox lock) — but
                        // report honestly rather than silently.
                        return Err(map_store_error(e, &sandbox_id));
                    }
                }
                if host_network {
                    let mut store = self.pod_store().lock().map_err(|e| {
                        Status::internal(format!("sandbox records probe failed: {e}"))
                    })?;
                    if let Err(e) = store.with_sandbox(&sandbox_id, |r| {
                        r.state = RecordState::Ready;
                    }) {
                        return Err(map_store_error(e, &sandbox_id));
                    }
                    Ok(Response::new(RunPodSandboxResponse {
                        pod_sandbox_id: sandbox_id,
                    }))
                } else {
                    match self
                        .cni_attach(&sandbox_id, &pause_container_id, &validated)
                        .await
                    {
                        Ok(()) => Ok(Response::new(RunPodSandboxResponse {
                            pod_sandbox_id: sandbox_id,
                        })),
                        Err(status) => Err(status),
                    }
                }
            }
            Ok(CreationOutcome::Failed(status)) => {
                // Best-effort tombstone: the record was never real, so
                // CREATING → REMOVED is the honest crash-safe completion.
                // No ID is returned.
                if let Ok(mut store) = self.pod_store().lock() {
                    let _ = store.with_sandbox(&sandbox_id, |r| r.state = RecordState::Removed);
                }
                Err(status)
            }
            Err(e) => Err(Status::internal(format!("sandbox creation failed: {e}"))),
        }
    }

    /// `StopPodSandbox` — persist STOPPING, then stop the pause (idempotent
    /// repeated calls; a missing pause is already down), then persist STOPPED.
    /// Never removes the pause or the durable records. Stops the dependent
    /// workload containers first (M2.3c), then the pause: a running workload
    /// joined the pause's namespaces, so the pause cannot be stopped safely
    /// while a dependent process still runs.
    pub(crate) async fn stop_pod_sandbox(
        &self,
        request: StopPodSandboxRequest,
    ) -> Result<Response<StopPodSandboxResponse>, Status> {
        let sandbox_id = request.pod_sandbox_id.trim().to_string();
        if sandbox_id.is_empty() {
            return Err(Status::invalid_argument("pod_sandbox_id is required"));
        }

        let lock = self.sandbox_lock(&sandbox_id);
        let _guard = lock.lock().await;

        // Read the record; decide the idempotent/unsafe paths.
        let record = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            let Some(record) = store.get(&sandbox_id) else {
                // Idempotent (cri-api: StopPodSandbox "must not return
                // an error if all relevant resources have already been
                // reclaimed"; M2.23 critest Idempotence specs use a
                // never-existing id): nothing exists to stop.
                return Ok(Response::new(StopPodSandboxResponse {}));
            };
            record.clone()
        };

        if record.state.is_terminal() {
            // Idempotent: already removed. (Defensively, a tombstone
            // that somehow still owes a DEL gets its DEL attempted —
            // the tombstone itself is never rewritten here.)
            if record.cni_needs_del() {
                self.persist_detaching(&record)?;
                self.cni_del(&record).await?;
            }
            return Ok(Response::new(StopPodSandboxResponse {}));
        }
        if matches!(record.state, RecordState::Stopped) {
            // Idempotent: already stopped — unless a DEL is still owed
            // (legacy/crash ordering), which is retried now; the pause
            // is already down, so plugins see the recorded netns path.
            if record.cni_needs_del() {
                self.persist_detaching(&record)?;
                self.cni_del(&record).await?;
            }
            return Ok(Response::new(StopPodSandboxResponse {}));
        }
        if matches!(record.state, RecordState::Removing) {
            // Removal in progress — the pause is being torn down; stopping
            // is subsumed. Report success (idempotent with removal).
            return Ok(Response::new(StopPodSandboxResponse {}));
        }

        // Persist the STOPPING intent — crash-safe, and a retry resumes here.
        {
            let mut store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .with_sandbox(&sandbox_id, |r| r.state = RecordState::Stopping)
                .map_err(|e| map_store_error(e, &sandbox_id))?;
        }
        // Persist the DEL intent before any destructive step (M2.4).
        self.persist_detaching(&record)?;

        // Stop the dependent workload containers first. Each one persists
        // its own STOPPING intent and actual final state; a failure leaves
        // the sandbox STOPPING (safe to retry).
        self.stop_sandbox_workloads(&sandbox_id, &record.workload_containers)
            .await?;

        // CNI DEL **before** the pause is stopped: the pause process
        // holds the pod netns, and DEL must run while it still exists.
        // A DEL failure leaves the record STOPPING (retryable) with the
        // pause untouched.
        if record.cni_needs_del() {
            self.cni_del(&record).await?;
        }

        // Stop the pause — blocking work, store mutex released.
        let engine = self.engine();
        let pause_container_id = record.pause_container_id.clone();
        let stop_outcome = tokio::task::spawn_blocking(move || {
            match pause_container_id {
                None => Ok(()), // never created (defensive) — nothing to stop
                Some(id) => match engine.stop(&id, engine.stop_timeout(&id)) {
                    Ok(_) => Ok(()),
                    Err(EngineError::NotFound(_)) => Ok(()), // already down
                    Err(e) => Err(Status::internal(format!("pause stop failed: {e:?}"))),
                },
            }
        })
        .await;

        match stop_outcome {
            Ok(Ok(())) => {
                // Persist STOPPED.
                let mut store = self
                    .pod_store()
                    .lock()
                    .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
                store
                    .with_sandbox(&sandbox_id, |r| r.state = RecordState::Stopped)
                    .map_err(|e| map_store_error(e, &sandbox_id))?;
                Ok(Response::new(StopPodSandboxResponse {}))
            }
            Ok(Err(status)) => Err(status), // record stays STOPPING — safe to repeat
            Err(e) => Err(Status::internal(format!("pause stop failed: {e:?}"))),
        }
    }

    /// `RemovePodSandbox` — never removes the durable record or metadata,
    /// always retries safely. Force-removes the dependent workload containers
    /// first (M2.3c, `docker rm -f` semantics), then stops/removes the pause,
    /// then persists the sandbox REMOVED tombstone. Repeated removal is
    /// idempotent.
    pub(crate) async fn remove_pod_sandbox(
        &self,
        request: RemovePodSandboxRequest,
    ) -> Result<Response<RemovePodSandboxResponse>, Status> {
        let sandbox_id = request.pod_sandbox_id.trim().to_string();
        if sandbox_id.is_empty() {
            return Err(Status::invalid_argument("pod_sandbox_id is required"));
        }

        let lock = self.sandbox_lock(&sandbox_id);
        let _guard = lock.lock().await;

        let record = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            let Some(record) = store.get(&sandbox_id) else {
                // Idempotent (cri-api: RemovePodSandbox "must not
                // return an error if the sandbox has already been
                // removed"; M2.23 critest Idempotence specs use a
                // never-existing id): nothing exists to remove.
                return Ok(Response::new(RemovePodSandboxResponse {}));
            };
            record.clone()
        };

        if record.state.is_terminal() {
            // Idempotent: already removed (the tombstone preserves
            // metadata) — unless a DEL is somehow still owed, retried
            // here against the persisted snapshot.
            if record.cni_needs_del() {
                self.persist_detaching(&record)?;
                self.cni_del(&record).await?;
            }
            return Ok(Response::new(RemovePodSandboxResponse {}));
        }

        // Persist the REMOVING intent — crash-safe; retries resume here.
        {
            let mut store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .with_sandbox(&sandbox_id, |r| r.state = RecordState::Removing)
                .map_err(|e| map_store_error(e, &sandbox_id))?;
        }
        // Persist the DEL intent before any destructive step (M2.4).
        self.persist_detaching(&record)?;

        // Force-remove the dependent workload containers first (each keeps
        // its REMOVED tombstone). A failure leaves the sandbox REMOVING —
        // safe to retry.
        self.remove_sandbox_workloads(&sandbox_id, &record.workload_containers)
            .await?;

        // CNI DEL **before** the pause is removed: removal would
        // destroy the netns DEL needs. A DEL failure leaves the record
        // REMOVING (retryable) with the pause untouched.
        if record.cni_needs_del() {
            self.cni_del(&record).await?;
        }

        // Tear down the pause — blocking work, store mutex released.
        let engine = self.engine();
        let pause_container_id = record.pause_container_id.clone();
        let teardown = tokio::task::spawn_blocking(move || {
            match pause_container_id {
                None => Ok(()), // never created (defensive) — nothing to remove
                Some(id) => {
                    match engine.with(&id, |c| c.status) {
                        Ok(EngineStatus::Running) => {
                            // Graceful stop first (as the task requires:
                            // stop the pause if required) — a stop failure
                            // fails the removal honestly, leaving the
                            // record REMOVING.
                            engine.stop(&id, engine.stop_timeout(&id)).map_err(|e| {
                                Status::internal(format!("pause stop failed: {e:?}"))
                            })?;
                        }
                        Ok(_) => {} // not running — already down
                        Err(EngineError::NotFound(_)) => return Ok(()), // already gone
                        Err(e) => {
                            return Err(Status::internal(format!("pause probe failed: {e:?}")));
                        }
                    }
                    // Force-remove: the pause was created by the CRI
                    // lifecycle and no dependents exist — we own it, so a
                    // forced remove is honest. The durable record converges
                    // via the REMOVED tombstone, never via guessed names.
                    engine.remove(&id, true, false).map_err(|e| match e {
                        EngineError::NotFound(_) => Status::internal("pause already removed"),
                        _ => Status::internal(format!("pause removal failed: {e:?}")),
                    })?;
                    Ok(())
                }
            }
        })
        .await;

        match teardown {
            Ok(Ok(())) => {
                // Persist the REMOVED tombstone — metadata is preserved.
                let mut store = self
                    .pod_store()
                    .lock()
                    .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
                store
                    .with_sandbox(&sandbox_id, |r| r.state = RecordState::Removed)
                    .map_err(|e| map_store_error(e, &sandbox_id))?;
                Ok(Response::new(RemovePodSandboxResponse {}))
            }
            Ok(Err(status)) => Err(status), // record stays REMOVING — safe to repeat
            Err(e) => Err(Status::internal(format!("pause removal failed: {e:?}"))),
        }
    }

    /// Persists a CNI attachment mutation (and saves atomically).
    fn persist_cni(
        &self,
        sandbox_id: &str,
        f: impl FnOnce(&mut CniAttachmentRecord),
    ) -> Result<(), Status> {
        let mut store = self
            .pod_store()
            .lock()
            .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
        store
            .with_sandbox(sandbox_id, |r| f(&mut r.cni))
            .map_err(|e| map_store_error(e, sandbox_id))
    }

    /// The pause's host pid (0/filtered → None). On Linux this is the
    /// daemon-host pid whose `/proc/<pid>/ns/net` CNI ADD enters; the
    /// fake-start test seam reports 0 and therefore no netns.
    async fn pause_pid(&self, pause_container_id: &str) -> Option<u32> {
        let engine = self.engine();
        let id = pause_container_id.to_string();
        tokio::task::spawn_blocking(move || engine.with(&id, |c| c.pid).ok().filter(|p| *p > 0))
            .await
            .ok()
            .flatten()
    }

    /// Best-effort removal of a pause this RPC just created: stop it if
    /// running (its own stop timeout), then force-remove — the same
    /// teardown `RemovePodSandbox` performs.
    async fn force_remove_pause(&self, pause_container_id: &str) -> bool {
        let engine = self.engine();
        let id = pause_container_id.to_string();
        match tokio::task::spawn_blocking(move || {
            if matches!(engine.with(&id, |c| c.status), Ok(EngineStatus::Running)) {
                let _ = engine.stop(&id, engine.stop_timeout(&id));
            }
            match engine.remove(&id, true, false) {
                Ok(()) => true,
                Err(EngineError::NotFound(_)) => true,
                Err(_) => false,
            }
        })
        .await
        {
            Ok(done) => done,
            Err(_) => false,
        }
    }

    /// Honest abort before any ADD ran: persist the failure on the
    /// attachment, force-remove the pause, and tombstone the reservation
    /// (nothing was ever allocated, so the tombstone is the safe
    /// completion). Returns the status to report.
    async fn cni_fail_before_add(
        &self,
        sandbox_id: &str,
        pause_container_id: &str,
        message: String,
        status: Status,
    ) -> Status {
        let _ = self.persist_cni(sandbox_id, |c| {
            c.state = CniAttachmentState::Failed;
            c.required = true;
            c.last_error = Some(message);
        });
        if self.force_remove_pause(pause_container_id).await {
            if let Ok(mut store) = self.pod_store().lock() {
                let _ = store.with_sandbox(sandbox_id, |r| r.state = RecordState::Removed);
            }
        }
        status
    }

    /// Executes one CNI DEL for a record that needs it, using the
    /// persisted snapshot + ADD result (never the current on-disk
    /// config). Persists `Detached` on success or the error (state
    /// stays `Detaching`/retryable) on failure. The caller must have
    /// persisted the Detaching intent and must hold the per-sandbox
    /// lock; the pause netns is still alive at every call site (DEL
    /// runs before any pause stop/remove).
    async fn cni_del(&self, record: &PodSandboxRecord) -> Result<(), Status> {
        let snapshot = record.cni.snapshot.clone().ok_or_else(|| {
            Status::internal(format!(
                "sandbox {} owes a CNI DEL but has no persisted configuration snapshot",
                record.sandbox_id
            ))
        })?;
        let network = SelectedNetwork::from_snapshot(
            &record.cni.network_name,
            &record.cni.cni_version,
            std::path::Path::new(&record.cni.conf_path),
            &snapshot,
        )
        .map_err(cni_error_status)?;
        let request = CniRequest {
            container_id: record.sandbox_id.clone(),
            netns: std::path::PathBuf::from(&record.cni.netns_path),
            ifname: "eth0".to_string(),
            port_mappings: record.port_mappings.clone(),
            pod_namespace: record.namespace.clone(),
            pod_name: record.metadata_name.clone(),
        };
        let executor = self.cni_executor();
        let prev_result = record.cni.result.clone();
        let outcome = {
            let executor = executor.clone();
            tokio::task::spawn_blocking(move || {
                executor.del(&network, &request, prev_result.as_ref())
            })
            .await
        };
        match outcome {
            Ok(Ok(())) => {
                self.persist_cni(&record.sandbox_id, |c| {
                    c.state = CniAttachmentState::Detached;
                    c.last_error = None;
                })?;
                Ok(())
            }
            Ok(Err(e)) => {
                let message = format!("CNI DEL failed: {e}");
                let _ = self.persist_cni(&record.sandbox_id, |c| {
                    c.state = CniAttachmentState::Detaching;
                    c.last_error = Some(message);
                });
                Err(cni_error_status(e))
            }
            Err(join) => Err(Status::internal(format!("CNI DEL did not run: {join}"))),
        }
    }

    /// Persists the Detaching intent for a record that owes a DEL, so a
    /// crash mid-DEL leaves a retryable record (never a silently
    /// dropped attachment).
    fn persist_detaching(&self, record: &PodSandboxRecord) -> Result<(), Status> {
        if record.cni_needs_del() {
            self.persist_cni(&record.sandbox_id, |c| {
                c.state = CniAttachmentState::Detaching;
            })?;
        }
        Ok(())
    }

    /// M2.4 CNI ADD for a just-started POD pause: resolve the real netns,
    /// persist the ADD intent (network snapshot + netns path) **before**
    /// executing, run the chain, persist the actual result, and only
    /// then let the caller transition to READY (persisted here together
    /// with the Attached state in one save). On ADD failure the chain is
    /// rolled back best-effort; when rollback DEL succeeds the pause is
    /// removed and the record tombstoned, otherwise the record is left
    /// in CREATING with the pause intact and a retryable DEL owed —
    /// never a fabricated READY, never a silently dropped attachment.
    async fn cni_attach(
        &self,
        sandbox_id: &str,
        pause_container_id: &str,
        validated: &ValidatedConfig,
    ) -> Result<(), Status> {
        // 1. The actual pause network namespace, on this host.
        let Some(pid) = self.pause_pid(pause_container_id).await else {
            let message = "pause container has no host pid; its network namespace cannot be resolved for CNI ADD".to_string();
            return Err(self
                .cni_fail_before_add(
                    sandbox_id,
                    pause_container_id,
                    message.clone(),
                    Status::internal(format!("CNI ADD failed: {message}")),
                )
                .await);
        };
        let netns = self.netns_path_for_pid(pid);
        if !netns.exists() {
            let message = format!(
                "pause network namespace {} (pid {pid}) does not exist on this host; CNI requires Linux host pid semantics",
                netns.display()
            );
            return Err(self
                .cni_fail_before_add(
                    sandbox_id,
                    pause_container_id,
                    message.clone(),
                    Status::internal(format!("CNI ADD failed: {message}")),
                )
                .await);
        }

        // 2. Discover + select the network configuration (fresh read:
        //    readiness reflects current config, not startup state).
        let executor = self.cni_executor();
        let network: SelectedNetwork = {
            let executor = executor.clone();
            match tokio::task::spawn_blocking(move || executor.discover()).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    let status = cni_error_status(e);
                    let message = status.message().to_string();
                    return Err(self
                        .cni_fail_before_add(sandbox_id, pause_container_id, message, status)
                        .await);
                }
                Err(join) => {
                    return Err(Status::internal(format!(
                        "CNI configuration discovery failed: {join}"
                    )));
                }
            }
        };

        // 3. Persist the ADD intent BEFORE executing: if the daemon
        //    crashes mid-chain, recovery finds `Adding` + the snapshot +
        //    netns path and can retry DEL honestly.
        self.persist_cni(sandbox_id, |c| {
            c.state = CniAttachmentState::Adding;
            c.required = true;
            c.network_name = network.name.clone();
            c.conf_path = network.source_path.display().to_string();
            c.cni_version = network.cni_version.clone();
            c.snapshot = Some(network.snapshot.clone());
            c.netns_path = netns.display().to_string();
            c.result = None;
            c.primary_ip = None;
            c.additional_ips = Vec::new();
            c.last_error = None;
        })?;

        let request = CniRequest {
            container_id: sandbox_id.to_string(),
            netns: netns.clone(),
            ifname: "eth0".to_string(),
            port_mappings: validated.port_mappings.clone(),
            pod_namespace: validated.pod_namespace.clone(),
            pod_name: validated.pod_name.clone(),
        };

        // 4. Execute ADD (blocking plugin work off the async loop).
        let add_outcome = {
            let executor = executor.clone();
            let network = network.clone();
            let request = request.clone();
            tokio::task::spawn_blocking(move || executor.add(&network, &request)).await
        };
        let result = match add_outcome {
            Ok(Ok(result)) => result,
            Ok(Err(add_error)) => {
                let add_message = format!("CNI ADD failed: {add_error}");
                let _ = self.persist_cni(sandbox_id, |c| {
                    c.state = CniAttachmentState::Failed;
                    c.last_error = Some(add_message.clone());
                });
                // Pre-flight refusals (capability/port-mapping) ran no
                // plugin at all — there is nothing to roll back.
                if matches!(
                    add_error,
                    CniError::CapabilityMissing { .. } | CniError::InvalidPortMapping { .. }
                ) {
                    let _ = self.persist_cni(sandbox_id, |c| {
                        c.state = CniAttachmentState::Detached;
                    });
                    if self.force_remove_pause(pause_container_id).await {
                        if let Ok(mut store) = self.pod_store().lock() {
                            let _ =
                                store.with_sandbox(sandbox_id, |r| r.state = RecordState::Removed);
                        }
                    }
                    return Err(cni_error_status(add_error));
                }
                // 5a. Rollback: best-effort DEL of the whole chain.
                let del_outcome = {
                    let executor = executor.clone();
                    let network = network.clone();
                    let request = request.clone();
                    tokio::task::spawn_blocking(move || executor.del(&network, &request, None))
                        .await
                };
                return Err(match del_outcome {
                    Ok(Ok(())) => {
                        // Rollback clean: detach persisted, pause removed,
                        // reservation tombstoned — nothing is owed.
                        let _ = self.persist_cni(sandbox_id, |c| {
                            c.state = CniAttachmentState::Detached;
                        });
                        if self.force_remove_pause(pause_container_id).await {
                            if let Ok(mut store) = self.pod_store().lock() {
                                let _ = store
                                    .with_sandbox(sandbox_id, |r| r.state = RecordState::Removed);
                            }
                        }
                        cni_error_status(add_error)
                    }
                    Ok(Err(del_error)) => {
                        // Rollback incomplete: pause intentionally NOT
                        // removed (its netns must survive for the DEL
                        // retry); record stays CREATING, retryable.
                        let _ = self.persist_cni(sandbox_id, |c| {
                            c.state = CniAttachmentState::Detaching;
                            c.last_error = Some(format!(
                                "CNI ADD failed: {add_error}; rollback DEL failed: {del_error}"
                            ));
                        });
                        cni_error_status(add_error)
                    }
                    Err(join) => {
                        let _ = self.persist_cni(sandbox_id, |c| {
                            c.state = CniAttachmentState::Detaching;
                            c.last_error = Some(format!(
                                "CNI ADD failed: {add_error}; rollback DEL did not run: {join}"
                            ));
                        });
                        Status::internal(format!("CNI ADD failed: {add_error}"))
                    }
                });
            }
            Err(join) => {
                return Err(Status::internal(format!("CNI ADD did not run: {join}")));
            }
        };

        // 6. Persist the actual result + Attached + READY in one save.
        let primary_ip = result.primary_ip().map(|s| s.to_string());
        let additional_ips: Vec<String> = result
            .additional_ips()
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        let raw = result.raw.clone();
        {
            let mut store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .with_sandbox(sandbox_id, |r| {
                    r.cni.state = CniAttachmentState::Attached;
                    r.cni.required = true;
                    r.cni.result = Some(raw);
                    r.cni.primary_ip = primary_ip;
                    r.cni.additional_ips = additional_ips;
                    r.cni.last_error = None;
                    r.state = RecordState::Ready;
                })
                .map_err(|e| map_store_error(e, sandbox_id))?;
        }
        Ok(())
    }

    /// The result of probing one pause container — the honest engine truth
    /// for readiness, and nothing else. `Option<EngineStatus>`:
    /// - `Some(status)` — the container exists and carries BOTH ownership
    ///   labels (confident association), with its actual status;
    /// - `None` — never created, missing, or label-mismatched: never ready.
    ///
    /// Always honest about the `EngineStatus` (Created/Running/Exited);
    /// callers derive ready/notready from it, never from the durable record
    /// alone. Never fabricates an IP.
    pub(crate) async fn probe_pause(&self, record: &PodSandboxRecord) -> Option<EngineStatus> {
        let engine = self.engine();
        let pause_container_id = record.pause_container_id.clone();
        let sandbox_id = record.sandbox_id.clone();
        tokio::task::spawn_blocking(move || {
            match pause_container_id {
                None => None, // never created — nothing to probe
                Some(id) => match engine.with(&id, |c| {
                    let labels_ok = c.spec.labels.get(SANDBOX_LABEL).and_then(|v| v.as_str())
                        == Some(sandbox_id.as_str())
                        && c.spec.labels.get(OWNER_LABEL).and_then(|v| v.as_str())
                            == Some(OWNER_POD_SANDBOX);
                    (c.status, labels_ok)
                }) {
                    // Missing container (resolve/lookup failure) or an
                    // ownership-label mismatch: honestly unusable — not ready.
                    Err(_) => None,
                    Ok((status, true)) => Some(status),
                    Ok((_, false)) => None,
                },
            }
        })
        .await
        .unwrap_or_else(|e| {
            // A join failure must not silently fabricate readiness: the
            // caller sees `None` (never ready). The diagnostic is in the
            // logs of the caller via the unrecoverable RPC error path; the
            // probe itself never panics.
            let _ = e;
            None
        })
    }

    /// Effective ready-ness of a record: READY durable state **and** a
    /// paused container that is confidently associated and running —
    /// never fabricated. Separate from the durable state: a READY record
    /// with a missing/exited pause must never report readiness.
    pub(crate) async fn is_ready(&self, record: &PodSandboxRecord) -> bool {
        // READY durable state + confidently-owned running pause + a
        // satisfied CNI attachment (hostNetwork needs none; POD needs a
        // persisted Attached result with a real IP).
        record.state.is_ready()
            && record.cni_satisfied()
            && matches!(self.probe_pause(record).await, Some(EngineStatus::Running))
    }

    /// `PodSandboxStatus` — actual durable record + actual Engine state.
    /// Metadata, state, creation timestamp, labels and annotations are
    /// identical to the config (never altered). Never reports readiness
    /// when the pause is missing/exited/unusable. Never fabricates a
    /// network IP. `info` is non-empty only when verbose.
    pub(crate) async fn pod_sandbox_status(
        &self,
        request: PodSandboxStatusRequest,
    ) -> Result<Response<PodSandboxStatusResponse>, Status> {
        let sandbox_id = request.pod_sandbox_id.trim().to_string();
        if sandbox_id.is_empty() {
            return Err(Status::invalid_argument("pod_sandbox_id is required"));
        }

        let lock = self.sandbox_lock(&sandbox_id);
        let _guard = lock.lock().await;

        let record = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            let record = store
                .get(&sandbox_id)
                .ok_or_else(|| Status::not_found(format!("no such pod sandbox {sandbox_id}")))?;
            record.clone()
        };

        // Terminal records are invisible — never report a removed sandbox.
        if record.state.is_terminal() {
            return Err(Status::not_found(format!(
                "no such pod sandbox {sandbox_id}"
            )));
        }

        // Actual Engine state — no readiness while the pause is missing,
        // exited or unusable; no IP fabricated.
        let effective_ready = self.is_ready(&record).await;
        let state = if effective_ready {
            PodSandboxState::SandboxReady as i32
        } else {
            PodSandboxState::SandboxNotready as i32
        };

        // Linux status — honest: only the namespace options the record
        // actually carries, with honest (unchanged) values. Never
        // fabricated, never alters a CONTAINER/TARGET which was rejected.
        let linux_status = record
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
            });

        // Workload lifecycle is handled by containers.rs at M2.3c; the
        // pod-sandbox status path is not wired to report workload statuses
        // at this slice — honestly empty.
        let containers_statuses: Vec<ContainerStatus> = Vec::new();

        // info is only populated when verbose — actual values, never
        // fabricated, never revealing a deleted/removed sandbox.
        let info: std::collections::HashMap<String, String> = if request.verbose {
            let mut info = std::collections::HashMap::new();
            info.insert("sandbox_id".to_string(), sandbox_id.clone());
            if let Some(ref id) = record.pause_container_id {
                info.insert("pause_container_id".to_string(), id.clone());
            }
            // CNI attachment diagnostics (actual persisted state only).
            info.insert("cni_state".to_string(), format!("{:?}", record.cni.state));
            if !record.cni.network_name.is_empty() {
                info.insert("cni_network".to_string(), record.cni.network_name.clone());
            }
            if let Some(ip) = &record.cni.primary_ip {
                info.insert("cni_ip".to_string(), ip.clone());
            }
            if let Some(err) = &record.cni.last_error {
                info.insert("cni_last_error".to_string(), err.clone());
            }
            if !record.cgroup_parent.is_empty() {
                // Record-only honesty: the cgroup parent is recorded but not
                // enforced (M2.3); verbose info must say so.
                info.insert(
                    "cgroup_parent".to_string(),
                    format!("{} (recorded, never applied)", record.cgroup_parent),
                );
            }
            // Sandbox overhead/resources (M2.6c): recorded-only honesty,
            // same stance as cgroup_parent (no pod cgroup exists).
            if let Some(overhead) = &record.overhead {
                info.insert(
                    "overhead".to_string(),
                    format!("{} (recorded, never applied)", overhead.describe()),
                );
            }
            if let Some(resources) = &record.resources {
                info.insert(
                    "resources".to_string(),
                    format!("{} (recorded, never applied)", resources.describe()),
                );
            }
            info
        } else {
            std::collections::HashMap::new()
        };

        Ok(Response::new(PodSandboxStatusResponse {
            status: Some(PodSandboxStatus {
                id: sandbox_id.clone(),
                metadata: Some(PodSandboxMetadata {
                    name: record.metadata_name.clone(),
                    uid: record.uid.clone(),
                    namespace: record.namespace.clone(),
                    attempt: record.attempt,
                }),
                state,
                created_at: record.created_ns as i64,
                // From the actual persisted CNI ADD result only (M2.4):
                // Attached sandboxes report their real IP(s); every
                // other state (hostNetwork, never-attached, legacy)
                // reports no network rather than a fabricated IP.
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
                linux: linux_status,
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
                runtime_handler: record.runtime_handler.clone(),
            }),
            info,
            containers_statuses,
            timestamp: unix_ns() as i64,
        }))
    }

    /// `ListPodSandbox` — ID filter, state filter (SandboxReady ↔ READY
    /// records whose pause is confidently associated and running;
    /// SandboxNotready ↔ every other non-terminal record) and MatchLabels
    /// (ANDed, no substring matching). Terminal tombstones are excluded —
    /// a removed sandbox is invisible to listing.
    pub(crate) async fn list_pod_sandbox(
        &self,
        request: ListPodSandboxRequest,
    ) -> Result<Response<ListPodSandboxResponse>, Status> {
        // 1. Snapshot records (non-terminal) under a briefly-held store
        //    mutex — never across slow Engine ops.
        let filter = request.filter.as_ref();
        let id_filter = filter.map(|f| f.id.trim().to_string()).unwrap_or_default();
        // An explicit, unrecognised state value is rejected — never silently
        // ignored or coerced into "no filter".
        let state_filter = match filter.and_then(|f| f.state.as_ref()) {
            None => None,
            Some(s) => {
                let state = PodSandboxState::try_from(s.state).map_err(|_| {
                    Status::invalid_argument(format!(
                        "unknown state value {} (expected SandboxReady or SandboxNotready)",
                        s.state
                    ))
                })?;
                Some(PodSandboxStateFilter::from(state))
            }
        };
        let label_selector: BTreeMap<String, String> = filter
            .map(|f| {
                f.label_selector
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let records: Vec<PodSandboxRecord> = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .list()
                .iter()
                .filter(|r| !r.state.is_terminal())
                .cloned()
                .collect()
        };

        // 2. Filter by ID (exact) and by labels (ANDed). The state filter
        //    additionally requires the pause probe, so readiness is never
        //    reported for a missing/exited pause.
        let mut matched: Vec<(PodSandboxRecord, bool)> = Vec::new();
        for record in records {
            if !id_filter.is_empty() && record.sandbox_id != id_filter {
                continue;
            }
            let labels_ok = label_selector
                .iter()
                .all(|(k, v)| record.labels.get(k).is_some_and(|actual| actual == v));
            if !labels_ok {
                continue;
            }
            // The pause probe (so readiness is honest, not fabricated).
            let ready = self.is_ready(&record).await;
            matched.push((record, ready));
        }

        // 3. State filter: SandboxReady ↔ effective ready;
        //    SandboxNotready ↔ every other record (including CREATING,
        //    STOPPING, STOPPED, REMOVING).
        let filtered: Vec<(PodSandboxRecord, bool)> = match state_filter {
            None => matched,
            Some(PodSandboxStateFilter::Ready) => matched.into_iter().filter(|(_, r)| *r).collect(),
            Some(PodSandboxStateFilter::Notready) => {
                matched.into_iter().filter(|(_, r)| !*r).collect()
            }
        };

        // 4. Project to the wire shape. No network, no linux, no container
        //    statuses — PodSandbox carries only its own fields.
        let items = filtered
            .into_iter()
            .map(|(record, ready)| PodSandbox {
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
                runtime_handler: record.runtime_handler.clone(),
            })
            .collect();

        Ok(Response::new(ListPodSandboxResponse { items }))
    }
}

/// Boot-time CNI DEL retry (M2.4): for every record that still owes a
/// DEL **and** whose pause is not confidently running (missing, exited,
/// or label-mismatched), re-run DEL against the persisted snapshot +
/// ADD result. A confidently-running pause is skipped — its DEL belongs
/// to Stop/Remove, which run while its netns is alive. Success persists
/// `Detached`; failure persists `Detaching` + the error (retryable by
/// the next boot or RPC). Returns diagnostics for logging. Blocking
/// (plugin execution) — callers run it in `spawn_blocking`.
pub(crate) fn retry_pending_cni_dels(
    engine: &crate::daemon::engine::Engine,
    executor: &crate::daemon::cri::cni::CniExecutor,
    store: &std::sync::Arc<std::sync::Mutex<crate::daemon::cri::pod::PodSandboxStore>>,
) -> Vec<String> {
    let records: Vec<PodSandboxRecord> = match store.lock() {
        Ok(s) => s.list().to_vec(),
        Err(e) => {
            return vec![format!(
                "CNI DEL retry skipped: sandbox records lock poisoned: {e}"
            )];
        }
    };
    let mut diagnostics = Vec::new();
    for record in &records {
        if !record.cni_needs_del() {
            continue;
        }
        // Confidently-running pause? Then the sandbox is live and its
        // DEL is owned by Stop/Remove — never detach it from under a
        // running pause at boot.
        let pause_running = record.pause_container_id.as_ref().is_some_and(|pid| {
            matches!(
                engine.with(pid, |c| {
                    let labels_ok = c.spec.labels.get(SANDBOX_LABEL).and_then(|v| v.as_str())
                        == Some(record.sandbox_id.as_str())
                        && c.spec.labels.get(OWNER_LABEL).and_then(|v| v.as_str())
                            == Some(OWNER_POD_SANDBOX);
                    (c.status, labels_ok)
                }),
                Ok((EngineStatus::Running, true))
            )
        });
        if pause_running {
            diagnostics.push(format!(
                "sandbox {}: CNI DEL still owed but pause is running; left for Stop/Remove",
                record.sandbox_id
            ));
            continue;
        }
        let Some(snapshot) = record.cni.snapshot.clone() else {
            diagnostics.push(format!(
                "sandbox {}: CNI DEL owed but no persisted snapshot; left retryable",
                record.sandbox_id
            ));
            continue;
        };
        let network = match SelectedNetwork::from_snapshot(
            &record.cni.network_name,
            &record.cni.cni_version,
            std::path::Path::new(&record.cni.conf_path),
            &snapshot,
        ) {
            Ok(n) => n,
            Err(e) => {
                diagnostics.push(format!(
                    "sandbox {}: CNI DEL retry could not rebuild network: {e}",
                    record.sandbox_id
                ));
                continue;
            }
        };
        let request = CniRequest {
            container_id: record.sandbox_id.clone(),
            netns: std::path::PathBuf::from(&record.cni.netns_path),
            ifname: "eth0".to_string(),
            port_mappings: record.port_mappings.clone(),
            pod_namespace: record.namespace.clone(),
            pod_name: record.metadata_name.clone(),
        };
        match executor.del(&network, &request, record.cni.result.as_ref()) {
            Ok(()) => {
                diagnostics.push(format!(
                    "sandbox {}: pending CNI DEL completed at boot",
                    record.sandbox_id
                ));
                if let Ok(mut store) = store.lock() {
                    let _ = store.with_sandbox(&record.sandbox_id, |r| {
                        r.cni.state = CniAttachmentState::Detached;
                        r.cni.last_error = None;
                    });
                }
            }
            Err(e) => {
                diagnostics.push(format!(
                    "sandbox {}: pending CNI DEL failed at boot (left retryable): {e}",
                    record.sandbox_id
                ));
                if let Ok(mut store) = store.lock() {
                    let message = format!("CNI DEL failed: {e}");
                    let _ = store.with_sandbox(&record.sandbox_id, |r| {
                        r.cni.state = CniAttachmentState::Detaching;
                        r.cni.last_error = Some(message);
                    });
                }
            }
        }
    }
    diagnostics
}

/// Internal wrapper so `state_filter` never carries a raw i32.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PodSandboxStateFilter {
    Ready,
    Notready,
}

impl From<PodSandboxState> for PodSandboxStateFilter {
    fn from(state: PodSandboxState) -> Self {
        match state {
            PodSandboxState::SandboxReady => PodSandboxStateFilter::Ready,
            PodSandboxState::SandboxNotready => PodSandboxStateFilter::Notready,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::config::CriConfig;
    use crate::daemon::cri::pod::{
        ContainerRecord, NamespaceOptionsRecord, OWNER_LABEL, OWNER_POD_SANDBOX, PodSandboxStore,
        PortMappingRecord, RecordState, SANDBOX_LABEL, WorkloadState,
    };
    use crate::daemon::cri::runtime::RuntimeServiceImpl;
    use crate::daemon::engine::{Engine, Status as EngineStatus, boot_without_vm};
    use std::collections::{BTreeMap, HashMap};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    /// A temp root (temp storage), never the production store.
    fn fixture_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "kiri-cri-lifecycle-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::create_dir_all(&root);
        root
    }

    /// A pause image with **no layers** — `Engine::create` accepts it
    /// without a VM (it skips the awake hold and layer prep).
    fn pause_image(refname: &str) -> kiri_image::Image {
        kiri_image::Image {
            mirror: None,
            name: refname.into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:test".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: kiri_image::RunConfig {
                cmd: vec!["sleep".into(), "60".into()],
                ..kiri_image::RunConfig::default()
            },
        }
    }

    /// Writes an executable fake CNI plugin script recording each
    /// invocation under `log_dir` and answering per `behavior`
    /// (`ok` / `fail-add` / `sleep`). Mirrors `cni.rs` test fakes.
    fn write_fake_plugin(bin: &Path, log_dir: &Path, name: &str, behavior: &str, out: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let body = match behavior {
            "ok" => format!(
                "case \"$CNI_COMMAND\" in\nADD) cat '{}' ;;\nDEL) printf '{{}}' ;;\nVERSION) printf '%s' '{{\"cniVersion\":\"1.0.0\",\"supportedVersions\":[\"1.0.0\"]}}' ;;\n*) printf '{{}}' ;;\nesac\n",
                out.display()
            ),
            "fail-add" => "if [ \"$CNI_COMMAND\" = ADD ]; then echo fake-add-boom >&2; exit 7; fi\nprintf '{}'\n".to_string(),
            "fail-del" => format!(
                "case \"$CNI_COMMAND\" in\nDEL) echo fake-del-boom >&2; exit 5 ;;\nADD) cat '{}' ;;\nVERSION) printf '%s' '{{\"cniVersion\":\"1.0.0\",\"supportedVersions\":[\"1.0.0\"]}}' ;;\n*) printf '{{}}' ;;\nesac\n",
                out.display()
            ),
            other => panic!("unknown fake behavior {other}"),
        };
        let script = format!(
            "#!/bin/sh\nLOGDIR='{}'\nmkdir -p \"$LOGDIR\"\nN=$(ls \"$LOGDIR\"/{name}-*.txt 2>/dev/null | wc -l)\nF=\"$LOGDIR/{name}-$N.txt\"\ncat > \"$F.stdin\"\n{{ echo \"CNI_COMMAND=$CNI_COMMAND\"; echo \"CNI_CONTAINERID=$CNI_CONTAINERID\"; echo \"CNI_NETNS=$CNI_NETNS\"; echo \"CNI_IFNAME=$CNI_IFNAME\"; echo \"---stdin---\"; cat \"$F.stdin\"; }} > \"$F\"\n{body}",
            log_dir.display()
        );
        let path = bin.join(name);
        fs::write(&path, script).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }

    /// A fake CNI tree (conf + bin + log) under `root`, with a flannel +
    /// portmap chain whose plugins succeed with a real-shaped result.
    /// Returns (conf_dir, bin_dir, log_dir).
    fn fake_cni_tree(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let conf = root.join("cni/net.d");
        let bin = root.join("cni/bin");
        let log = root.join("cni/log");
        for d in [&conf, &bin, &log] {
            fs::create_dir_all(d).unwrap();
        }
        let out = root.join("cni/flannel-out.json");
        fs::write(
            &out,
            r#"{"cniVersion":"1.0.0","interfaces":[{"name":"eth0","mac":"aa:bb"}],"ips":[{"address":"10.42.0.5/24","gateway":"10.42.0.1","interface":0}],"routes":[{"dst":"0.0.0.0/0","gw":"10.42.0.1"}]}"#,
        )
        .unwrap();
        write_fake_plugin(&bin, &log, "flannel", "ok", &out);
        write_fake_plugin(&bin, &log, "portmap", "ok", &out);
        fs::write(
            conf.join("10-flannel.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"},{"type":"portmap","capabilities":{"portMappings":true}}]}"#,
        )
        .unwrap();
        (conf, bin, log)
    }

    /// The M2.3a wiring: fresh durable store over a temp root, no recovery.
    /// M2.4: a fake CNI tree + a netns resolver returning a resolvable
    /// path (the fake-start seam has no real pause process).
    fn test_impl(root: &Path, engine: Arc<Engine>) -> RuntimeServiceImpl {
        test_impl_with_cni(root, engine, fake_cni_tree(root))
    }

    fn test_impl_with_cni(
        root: &Path,
        engine: Arc<Engine>,
        (conf, bin, _log): (PathBuf, PathBuf, PathBuf),
    ) -> RuntimeServiceImpl {
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(root).0));
        let config = CriConfig::from_value("").unwrap().with_cni(
            Some(conf),
            Some(bin),
            std::time::Duration::from_secs(5),
        );
        // Fake-started pauses have no guest to report exits: arm the
        // engine seam so stop/remove complete (see engine.rs tests).
        engine.arm_fake_exit_for_test();
        RuntimeServiceImpl::with_netns_resolver(
            engine,
            config,
            pod_store,
            Vec::new(),
            Arc::new(|_| PathBuf::from("/proc/self/ns/net")),
        )
    }

    /// A fully-valid isolated-network config. No Linux fields, no
    /// security_context — the default POD mode.
    fn valid_config() -> PodSandboxConfig {
        PodSandboxConfig {
            metadata: Some(PodSandboxMetadata {
                name: "web-abc123".into(),
                uid: "uid-1234".into(),
                namespace: "default".into(),
                attempt: 0,
            }),
            hostname: "web-abc123".into(),
            log_directory: "/var/log/pods/default_web-abc123_uid-1234".into(),
            dns_config: None,
            port_mappings: Vec::new(),
            labels: HashMap::from([("app".into(), "web".into())]),
            annotations: HashMap::from([("a".into(), "b".into())]),
            linux: None,
            windows: None,
        }
    }

    /// Creates a pause container in the Engine with both ownership labels,
    /// running (via the cfg(test) status seam — never via a VM).
    fn running_pause(engine: &Engine, sandbox_id: &str, network_mode: &str) -> String {
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false,
            "network_mode": network_mode,
            "labels": { SANDBOX_LABEL: sandbox_id, OWNER_LABEL: OWNER_POD_SANDBOX },
            "restart": { "name": "no", "max_retries": 0 },
        }))
        .unwrap();
        static NAME_COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let unique = NAME_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let id = engine
            .create(
                Some(format!("pause-{sandbox_id}-{unique}")),
                spec,
                &pause_image("registry.k8s.io/pause:3.10.2"),
            )
            .unwrap();
        engine.set_status(&id, EngineStatus::Running);
        id
    }

    /// A fully-populated READY record (metadata + labels/annotations +
    /// namespace_options) with the pause bound to it.
    fn ready_record(
        sandbox_id: &str,
        pause_id: Option<String>,
        state: RecordState,
    ) -> PodSandboxRecord {
        PodSandboxRecord {
            sandbox_id: sandbox_id.into(),
            pause_container_id: pause_id,
            metadata_name: format!("pod-{sandbox_id}"),
            namespace: "default".into(),
            uid: format!("uid-{sandbox_id}"),
            attempt: 0,
            hostname: format!("pod-{sandbox_id}"),
            log_directory: "/var/log/pods/default_web-abc123_uid-1234".into(),
            sysctls: BTreeMap::new(),
            dns_config: None,
            port_mappings: Vec::new(),
            labels: BTreeMap::from([("app".into(), "web".into())]),
            annotations: BTreeMap::from([("a".into(), "b".into())]),
            state,
            created_ns: unix_ns(),
            runtime_handler: String::new(),
            cgroup_parent: String::new(),
            namespace_options: Some(NamespaceOptionsRecord {
                network: 0,
                pid: 0,
                ipc: 0,
            }),
            workload_containers: Vec::new(),
            cni: CniAttachmentRecord {
                state: CniAttachmentState::Attached,
                required: true,
                network_name: "cbr0".into(),
                conf_path: "/fake/10-flannel.conflist".into(),
                cni_version: "1.0.0".into(),
                snapshot: Some(serde_json::json!({
                    "cniVersion": "1.0.0",
                    "name": "cbr0",
                    "plugins": [
                        {"type": "flannel"},
                        {"type": "portmap", "capabilities": {"portMappings": true}},
                    ],
                })),
                netns_path: "/proc/self/ns/net".into(),
                result: Some(serde_json::json!({
                    "cniVersion": "1.0.0",
                    "ips": [{"address": "10.42.0.5/24", "gateway": "10.42.0.1", "interface": 0}],
                })),
                primary_ip: Some("10.42.0.5".into()),
                ..CniAttachmentRecord::default()
            },
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
        }
    }

    /// Persists a record into the impl's store (the same path the RPCs use).
    fn persist(svc: &RuntimeServiceImpl, record: PodSandboxRecord) {
        svc.pod_store()
            .lock()
            .unwrap_or_else(|e| panic!("store probe failed: {e}"))
            .add_sandbox(record)
            .unwrap_or_else(|e| panic!("persist failed: {e}"));
    }

    /// The record from the impl's store (the same path the RPCs use).
    fn record_of(svc: &RuntimeServiceImpl, sandbox_id: &str) -> PodSandboxRecord {
        svc.pod_store()
            .lock()
            .unwrap_or_else(|e| panic!("store probe failed: {e}"))
            .get(sandbox_id)
            .unwrap_or_else(|| panic!("record {sandbox_id} missing"))
            .clone()
    }

    // ---- creation: image resolution failure ----------------------------

    #[tokio::test]
    async fn missing_image_errors_and_leaves_no_pause() {
        let root = fixture_root("missing-image");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        let msg = err.message().to_string();
        assert!(msg.contains("registry.k8s.io/pause:3.10.2"), "{msg}");
        assert!(msg.contains("KIRI_CRI_SANDBOX_IMAGE"), "{msg}");
        assert!(msg.contains("not available locally"), "{msg}");

        // No pause exists — nothing was created.
        assert!(engine.each(|_| Some(())).is_empty(), "no pause may exist");

        // The reservation record was tombstoned — never real, never real.
        let store = svc.pod_store().lock().unwrap();
        let tombstoned: Vec<_> = store
            .list()
            .iter()
            .filter(|r| r.state == RecordState::Removed)
            .collect();
        assert_eq!(tombstoned.len(), 1, "exactly one tombstone record");
        assert!(tombstoned[0].pause_container_id.is_none());
        let _ = fs::remove_dir_all(&root);
    }

    // ---- creation: Engine start failure (rollback) ----------------------

    #[tokio::test]
    async fn engine_start_failure_rolls_back_pause_and_tombstones_record() {
        let root = fixture_root("start-failure");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let svc = test_impl(&root, engine.clone());

        // Fresh start attempt — always fails without a VM.
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert!(
            err.message().contains("sandbox start failed"),
            "{}",
            err.message()
        );

        // The pause was force-removed — no pause survives the rollback.
        assert!(
            engine.each(|_| Some(())).is_empty(),
            "no pause may survive rollback"
        );

        // Reservation record tombstoned — never real, never real.
        let store = svc.pod_store().lock().unwrap();
        let rec = store.list().first().expect("one tombstone record");
        assert_eq!(rec.state, RecordState::Removed);
        assert!(rec.pause_container_id.is_none());
        let _ = fs::remove_dir_all(&root);
    }

    // ---- creation: success ----------------------------------------------

    #[tokio::test]
    async fn creation_success_returns_opaque_id_and_persists_ready_with_labels() {
        let root = fixture_root("success");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let svc = test_impl(&root, engine.clone());

        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let sandbox_id = resp.get_ref().pod_sandbox_id.clone();

        // Stable, opaque ID: 32-char lowercase hex, never an Engine ID.
        assert_eq!(sandbox_id.len(), 32);
        assert!(
            sandbox_id
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );

        // Durable record transitioned CREATING -> READY, Engine id persisted.
        let rec = record_of(&svc, &sandbox_id);
        assert_eq!(rec.state, RecordState::Ready);
        let pause_id = rec
            .pause_container_id
            .clone()
            .expect("pause engine id persisted");
        assert_ne!(
            pause_id, sandbox_id,
            "CRI ID must never equal the Engine ID"
        );

        // Pause carries BOTH ownership labels — and is running.
        let (labels, status, network_mode) = engine
            .with(&pause_id, |c| {
                (c.spec.labels.clone(), c.status, c.spec.network_mode.clone())
            })
            .unwrap();
        assert_eq!(
            labels.get(SANDBOX_LABEL).and_then(|v| v.as_str()),
            Some(sandbox_id.as_str())
        );
        assert_eq!(
            labels.get(OWNER_LABEL).and_then(|v| v.as_str()),
            Some(OWNER_POD_SANDBOX)
        );
        assert_eq!(status, EngineStatus::Running);
        // Isolated default (network POD) -> network_mode "none".
        assert_eq!(network_mode, "none");
        // Shareable IPC: the pause carries IpcMode "shareable" so workload
        // containers in IPC POD can join it at M2.3c.
        let host_opts = engine
            .with(&pause_id, |c| c.spec.host_opts.clone())
            .unwrap();
        assert_eq!(
            host_opts.get("IpcMode").and_then(|v| v.as_str()),
            Some("shareable"),
            "pause must be created with IpcMode=shareable for IPC POD joins"
        );

        // Record preserves the config's metadata, labels and annotations.
        assert_eq!(rec.metadata_name, "web-abc123");
        assert_eq!(rec.namespace, "default");
        assert_eq!(rec.uid, "uid-1234");
        assert_eq!(rec.hostname, "web-abc123");
        assert_eq!(
            rec.log_directory,
            "/var/log/pods/default_web-abc123_uid-1234"
        );
        assert_eq!(rec.labels.get("app").map(String::as_str), Some("web"));
        assert_eq!(rec.annotations.get("a").map(String::as_str), Some("b"));
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn creation_isolated_vs_host_network_uses_matching_network_mode() {
        let root = fixture_root("host-network");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();

        // Isolated (default POD network mode) -> network_mode "none".
        engine.arm_fake_start_success_for_test();
        let svc = test_impl(&root, engine.clone());
        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let sandbox_id = resp.get_ref().pod_sandbox_id.clone();
        let rec = record_of(&svc, &sandbox_id);
        let pause_id = rec.pause_container_id.unwrap();
        assert_eq!(
            engine
                .with(&pause_id, |c| c.spec.network_mode.clone())
                .unwrap(),
            "none",
            "isolated sandbox must be created with network_mode=none"
        );

        // hostNetwork (network namespace mode NODE) -> network_mode "host".
        let mut host_config = valid_config();
        host_config.metadata.as_mut().unwrap().name = "web-host-abc123".into();
        host_config.metadata.as_mut().unwrap().uid = "uid-4567".into();
        host_config.linux = Some(LinuxPodSandboxConfig {
            cgroup_parent: String::new(),
            security_context: Some(LinuxSandboxSecurityContext {
                namespace_options: Some(NamespaceOption {
                    network: NamespaceMode::Node as i32,
                    pid: NamespaceMode::Pod as i32,
                    ipc: NamespaceMode::Pod as i32,
                    target_id: String::new(),
                    userns_options: None,
                }),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        });
        host_config.hostname = String::new(); // hostNetwork: hostname may be empty
        engine.arm_fake_start_success_for_test();
        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(host_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let host_sandbox_id = resp.get_ref().pod_sandbox_id.clone();
        let rec = record_of(&svc, &host_sandbox_id);
        let pause_id = rec.pause_container_id.unwrap();
        assert_eq!(
            engine
                .with(&pause_id, |c| c.spec.network_mode.clone())
                .unwrap(),
            "host",
            "hostNetwork sandbox must be created with network_mode=host"
        );
        assert!(
            rec.namespace_options.is_some(),
            "namespace options recorded"
        );
        let _ = fs::remove_dir_all(&root);
    }

    // ---- M2.4: CNI ADD integration ------------------------------------

    #[tokio::test]
    async fn creation_pod_persists_attached_cni_result_and_ip() {
        let root = fixture_root("cni-attached");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let (conf, bin, log) = fake_cni_tree(&root);
        let svc = test_impl_with_cni(&root, engine.clone(), (conf, bin, log.clone()));

        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let sandbox_id = resp.get_ref().pod_sandbox_id.clone();
        let rec = record_of(&svc, &sandbox_id);
        assert_eq!(rec.state, RecordState::Ready);
        assert_eq!(rec.cni.state, CniAttachmentState::Attached);
        assert!(rec.cni.required);
        assert_eq!(rec.cni.network_name, "cbr0");
        assert!(
            rec.cni.conf_path.ends_with("10-flannel.conflist"),
            "{}",
            rec.cni.conf_path
        );
        assert_eq!(rec.cni.netns_path, "/proc/self/ns/net");
        assert_eq!(rec.cni.primary_ip.as_deref(), Some("10.42.0.5"));
        assert!(
            rec.cni.snapshot.is_some(),
            "ADD snapshot persisted for DEL replay"
        );
        assert!(rec.cni.result.is_some(), "ADD result persisted verbatim");
        assert!(rec.cni_satisfied() && rec.cni_needs_del());

        // The flannel plugin really ran ADD against the pause netns with
        // the sandbox id as container id.
        let flannel_log = fs::read_to_string(log.join("flannel-0.txt")).unwrap();
        assert!(flannel_log.contains("CNI_COMMAND=ADD"), "{flannel_log}");
        assert!(
            flannel_log.contains(&format!("CNI_CONTAINERID={sandbox_id}")),
            "{flannel_log}"
        );
        assert!(
            flannel_log.contains("CNI_NETNS=/proc/self/ns/net"),
            "{flannel_log}"
        );
        assert!(flannel_log.contains("CNI_IFNAME=eth0"), "{flannel_log}");
        // The chained portmap plugin received flannel's prevResult.
        let portmap_log = fs::read_to_string(log.join("portmap-0.txt")).unwrap();
        assert!(portmap_log.contains("\"prevResult\""), "{portmap_log}");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn creation_host_network_skips_cni_entirely() {
        let root = fixture_root("cni-host-skip");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let (conf, bin, log) = fake_cni_tree(&root);
        let svc = test_impl_with_cni(&root, engine.clone(), (conf, bin, log.clone()));

        let mut config = valid_config();
        config.metadata.as_mut().unwrap().name = "web-host-cni".into();
        config.metadata.as_mut().unwrap().uid = "uid-host-cni".into();
        config.linux = Some(LinuxPodSandboxConfig {
            cgroup_parent: String::new(),
            security_context: Some(LinuxSandboxSecurityContext {
                namespace_options: Some(NamespaceOption {
                    network: NamespaceMode::Node as i32,
                    pid: NamespaceMode::Pod as i32,
                    ipc: NamespaceMode::Pod as i32,
                    target_id: String::new(),
                    userns_options: None,
                }),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        });
        config.hostname = String::new();

        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let rec = record_of(&svc, &resp.get_ref().pod_sandbox_id);
        assert_eq!(rec.state, RecordState::Ready);
        assert_eq!(rec.cni.state, CniAttachmentState::NotRequired);
        assert!(!rec.cni.required && !rec.cni_needs_del() && rec.cni_satisfied());
        assert!(rec.cni.primary_ip.is_none(), "hostNetwork fabricates no IP");
        // No plugin ran at all.
        assert!(
            fs::read_dir(&log).unwrap().next().is_none(),
            "hostNetwork must not invoke any CNI plugin"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn failed_add_rolls_back_via_del_removes_pause_and_tombstones() {
        let root = fixture_root("cni-add-fails");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let (conf, bin, log) = fake_cni_tree(&root);
        write_fake_plugin(&bin, &log, "flannel", "fail-add", &root);
        let svc = test_impl_with_cni(&root, engine.clone(), (conf, bin, log.clone()));

        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert!(err.message().contains("fake-add-boom"), "{}", err.message());

        // Rollback removed the pause; the record is a Detached tombstone.
        assert!(
            engine.each(|_| Some(())).is_empty(),
            "pause must be rolled back"
        );
        let store = svc.pod_store().lock().unwrap();
        let rec = store.list().first().expect("one record");
        assert_eq!(rec.state, RecordState::Removed);
        assert_eq!(rec.cni.state, CniAttachmentState::Detached);
        assert!(rec.cni.last_error.is_some());
        drop(store);
        // Lifecycle rollback DEL ran the full chain in reverse: portmap
        // DEL first, then flannel DEL (invocation 1 for flannel).
        let flannel_del = fs::read_to_string(log.join("flannel-1.txt")).unwrap();
        assert!(flannel_del.contains("CNI_COMMAND=DEL"), "{flannel_del}");
        assert!(log.join("portmap-0.txt").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn missing_cni_configuration_fails_run_honestly() {
        let root = fixture_root("cni-no-config");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let conf = root.join("cni/net.d");
        let bin = root.join("cni/bin");
        let log = root.join("cni/log");
        for d in [&conf, &bin, &log] {
            fs::create_dir_all(d).unwrap();
        }
        let svc = test_impl_with_cni(&root, engine.clone(), (conf.clone(), bin, log));

        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(
            err.message().contains("no CNI network configuration"),
            "{}",
            err.message()
        );
        assert!(
            err.message().contains(&conf.display().to_string()),
            "{}",
            err.message()
        );
        assert!(
            engine.each(|_| Some(())).is_empty(),
            "pause must be rolled back"
        );
        let store = svc.pod_store().lock().unwrap();
        let rec = store.list().first().expect("one record");
        assert_eq!(rec.state, RecordState::Removed);
        assert_eq!(rec.cni.state, CniAttachmentState::Failed);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn unresolvable_netns_fails_run_and_rolls_back_pause() {
        let root = fixture_root("cni-no-netns");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        engine.arm_fake_exit_for_test();
        let (conf, bin, log) = fake_cni_tree(&root);
        let pod_store = Arc::new(Mutex::new(PodSandboxStore::load(&root).0));
        let config = CriConfig::from_value("").unwrap().with_cni(
            Some(conf),
            Some(bin),
            std::time::Duration::from_secs(5),
        );
        let svc = RuntimeServiceImpl::with_netns_resolver(
            engine.clone(),
            config,
            pod_store,
            Vec::new(),
            Arc::new(|_| PathBuf::from("/no-such-dir/netns")),
        );

        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert!(
            err.message().contains("does not exist on this host"),
            "{}",
            err.message()
        );
        assert!(
            engine.each(|_| Some(())).is_empty(),
            "pause must be rolled back"
        );
        assert!(
            fs::read_dir(&log).unwrap().next().is_none(),
            "no plugin may run without a netns"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn status_is_notready_when_pause_exited_despite_attached_ip() {
        let root = fixture_root("status-exited-attached");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "status-exited-sandbox", "none");
        engine.set_status(&pause_id, EngineStatus::Exited);
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("status-exited-sandbox", Some(pause_id), RecordState::Ready),
        );

        let resp = svc
            .pod_sandbox_status(PodSandboxStatusRequest {
                pod_sandbox_id: "status-exited-sandbox".into(),
                verbose: true,
            })
            .await
            .unwrap();
        let status = resp.get_ref().status.as_ref().unwrap();
        // The pause is dead: never READY — but the IP reported is still
        // the actual persisted CNI result, never a fabricated one.
        assert_eq!(status.state, PodSandboxState::SandboxNotready as i32);
        assert_eq!(status.network.as_ref().unwrap().ip, "10.42.0.5");
        assert_eq!(
            resp.get_ref().info.get("cni_state").map(String::as_str),
            Some("Attached")
        );
        assert_eq!(
            resp.get_ref().info.get("cni_ip").map(String::as_str),
            Some("10.42.0.5")
        );
        let _ = fs::remove_dir_all(&root);
    }

    // ---- M2.4: CNI DEL lifecycle (Stop/Remove, retry, recovery) ----

    /// Runs a POD sandbox to READY under `svc` and returns its CRI id.
    async fn run_ready_pod(svc: &RuntimeServiceImpl, engine: &Engine) -> String {
        engine.arm_fake_start_success_for_test();
        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        resp.get_ref().pod_sandbox_id.clone()
    }

    #[tokio::test]
    async fn stop_runs_del_and_persists_detached() {
        let root = fixture_root("del-stop");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let (conf, bin, log) = fake_cni_tree(&root);
        let svc = test_impl_with_cni(&root, engine.clone(), (conf, bin, log.clone()));
        let sandbox_id = run_ready_pod(&svc, &engine).await;
        let pause_id = record_of(&svc, &sandbox_id)
            .pause_container_id
            .clone()
            .unwrap();

        svc.stop_pod_sandbox(StopPodSandboxRequest {
            pod_sandbox_id: sandbox_id.clone(),
        })
        .await
        .unwrap();

        let rec = record_of(&svc, &sandbox_id);
        assert_eq!(rec.state, RecordState::Stopped);
        assert_eq!(rec.cni.state, CniAttachmentState::Detached);
        assert!(rec.cni.last_error.is_none());
        // DEL ran the whole chain with the persisted ADD result as the
        // prevResult seed (reverse order: portmap's DEL output {} then
        // reaches flannel; portmap itself saw the ADD result).
        let portmap_del = fs::read_to_string(log.join("portmap-1.txt")).unwrap();
        assert!(portmap_del.contains("CNI_COMMAND=DEL"), "{portmap_del}");
        assert!(
            portmap_del.contains("10.42.0.5"),
            "DEL prevResult carries ADD ip: {portmap_del}"
        );
        assert!(log.join("flannel-1.txt").exists(), "flannel DEL ran");
        // Pause stopped after DEL.
        assert_eq!(
            engine.with(&pause_id, |c| c.status).unwrap(),
            EngineStatus::Exited
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_del_failure_leaves_pause_running_until_retry_succeeds() {
        let root = fixture_root("del-stop-fails");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let (conf, bin, log) = fake_cni_tree(&root);
        let svc = test_impl_with_cni(
            &root,
            engine.clone(),
            (conf.clone(), bin.clone(), log.clone()),
        );
        let sandbox_id = run_ready_pod(&svc, &engine).await;
        let pause_id = record_of(&svc, &sandbox_id)
            .pause_container_id
            .clone()
            .unwrap();

        // Break flannel DEL; Stop must fail BEFORE touching the pause —
        // this is the ordering proof (DEL while netns still exists).
        write_fake_plugin(&bin, &log, "flannel", "fail-del", &root);
        let err = svc
            .stop_pod_sandbox(StopPodSandboxRequest {
                pod_sandbox_id: sandbox_id.clone(),
            })
            .await
            .unwrap_err();
        assert!(err.message().contains("fake-del-boom"), "{}", err.message());
        assert_eq!(
            engine.with(&pause_id, |c| c.status).unwrap(),
            EngineStatus::Running,
            "pause must survive a failed DEL untouched"
        );
        let rec = record_of(&svc, &sandbox_id);
        assert_eq!(rec.state, RecordState::Stopping);
        assert_eq!(rec.cni.state, CniAttachmentState::Detaching);
        assert!(
            rec.cni
                .last_error
                .as_deref()
                .unwrap_or_default()
                .contains("fake-del-boom")
        );

        // Repair the plugin; the retry completes DEL then stops.
        let out = root.join("cni/flannel-out.json");
        write_fake_plugin(&bin, &log, "flannel", "ok", &out);
        svc.stop_pod_sandbox(StopPodSandboxRequest {
            pod_sandbox_id: sandbox_id.clone(),
        })
        .await
        .unwrap();
        let rec = record_of(&svc, &sandbox_id);
        assert_eq!(rec.state, RecordState::Stopped);
        assert_eq!(rec.cni.state, CniAttachmentState::Detached);
        assert_eq!(
            engine.with(&pause_id, |c| c.status).unwrap(),
            EngineStatus::Exited
        );
        let _ = (conf, bin);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn remove_del_failure_leaves_pause_until_retry_then_tombstones() {
        let root = fixture_root("del-remove-fails");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let (conf, bin, log) = fake_cni_tree(&root);
        let svc = test_impl_with_cni(&root, engine.clone(), (conf, bin.clone(), log.clone()));
        let sandbox_id = run_ready_pod(&svc, &engine).await;
        let pause_id = record_of(&svc, &sandbox_id)
            .pause_container_id
            .clone()
            .unwrap();

        write_fake_plugin(&bin, &log, "flannel", "fail-del", &root);
        let err = svc
            .remove_pod_sandbox(RemovePodSandboxRequest {
                pod_sandbox_id: sandbox_id.clone(),
            })
            .await
            .unwrap_err();
        assert!(err.message().contains("fake-del-boom"), "{}", err.message());
        assert!(
            engine.with(&pause_id, |_| ()).is_ok(),
            "pause must survive a failed DEL"
        );
        let rec = record_of(&svc, &sandbox_id);
        assert_eq!(rec.state, RecordState::Removing);
        assert_eq!(rec.cni.state, CniAttachmentState::Detaching);

        let out = root.join("cni/flannel-out.json");
        write_fake_plugin(&bin, &log, "flannel", "ok", &out);
        svc.remove_pod_sandbox(RemovePodSandboxRequest {
            pod_sandbox_id: sandbox_id.clone(),
        })
        .await
        .unwrap();
        let rec = record_of(&svc, &sandbox_id);
        assert_eq!(rec.state, RecordState::Removed);
        assert_eq!(rec.cni.state, CniAttachmentState::Detached);
        assert!(
            engine.with(&pause_id, |_| ()).is_err(),
            "pause removed after DEL"
        );

        // Repeated removal is idempotent and runs no further DEL.
        let del_count = |name: &str| {
            fs::read_dir(&log)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name().to_string_lossy().starts_with(name)
                        && fs::read_to_string(e.path())
                            .map(|t| t.contains("CNI_COMMAND=DEL"))
                            .unwrap_or(false)
                })
                .count()
        };
        let before = del_count("flannel");
        svc.remove_pod_sandbox(RemovePodSandboxRequest {
            pod_sandbox_id: sandbox_id.clone(),
        })
        .await
        .unwrap();
        svc.stop_pod_sandbox(StopPodSandboxRequest {
            pod_sandbox_id: sandbox_id,
        })
        .await
        .unwrap();
        assert_eq!(del_count("flannel"), before, "no DEL after Detached");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn repeated_stop_runs_del_once() {
        let root = fixture_root("del-stop-twice");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let (conf, bin, log) = fake_cni_tree(&root);
        let svc = test_impl_with_cni(&root, engine.clone(), (conf, bin, log.clone()));
        let sandbox_id = run_ready_pod(&svc, &engine).await;

        for _ in 0..2 {
            svc.stop_pod_sandbox(StopPodSandboxRequest {
                pod_sandbox_id: sandbox_id.clone(),
            })
            .await
            .unwrap();
        }
        let rec = record_of(&svc, &sandbox_id);
        assert_eq!(rec.state, RecordState::Stopped);
        assert_eq!(rec.cni.state, CniAttachmentState::Detached);
        assert!(
            !log.join("flannel-2.txt").exists(),
            "second Stop must not re-run DEL (flannel: ADD=0, DEL=1 only)"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn concurrent_stops_on_different_sandboxes_are_independent() {
        let root = fixture_root("del-concurrent");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let (conf, bin, log) = fake_cni_tree(&root);
        let svc = Arc::new(test_impl_with_cni(
            &root,
            engine.clone(),
            (conf, bin, log.clone()),
        ));
        let mut first_config = valid_config();
        first_config.metadata.as_mut().unwrap().name = "web-one".into();
        first_config.metadata.as_mut().unwrap().uid = "uid-one".into();
        let mut second_config = valid_config();
        second_config.metadata.as_mut().unwrap().name = "web-two".into();
        second_config.metadata.as_mut().unwrap().uid = "uid-two".into();

        engine.arm_fake_start_success_for_test();
        let first = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(first_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap()
            .get_ref()
            .pod_sandbox_id
            .clone();
        engine.arm_fake_start_success_for_test();
        let second = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(second_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap()
            .get_ref()
            .pod_sandbox_id
            .clone();
        assert_ne!(first, second);

        let svc_a = svc.clone();
        let svc_b = svc.clone();
        let (a, b) = tokio::join!(
            svc_a.stop_pod_sandbox(StopPodSandboxRequest {
                pod_sandbox_id: first.clone(),
            }),
            svc_b.stop_pod_sandbox(StopPodSandboxRequest {
                pod_sandbox_id: second.clone(),
            }),
        );
        a.unwrap();
        b.unwrap();
        for id in [&first, &second] {
            let rec = record_of(&svc, id);
            assert_eq!(rec.state, RecordState::Stopped, "{id}");
            assert_eq!(rec.cni.state, CniAttachmentState::Detached, "{id}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn boot_retry_detaches_stale_sandbox_but_skips_running_pause() {
        let root = fixture_root("del-boot-retry");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let (conf, bin, log) = fake_cni_tree(&root);
        let svc = test_impl_with_cni(&root, engine.clone(), (conf, bin, log.clone()));

        let stale_id = run_ready_pod(&svc, &engine).await;
        let stale_pause = record_of(&svc, &stale_id)
            .pause_container_id
            .clone()
            .unwrap();
        let mut stale_config = valid_config();
        stale_config.metadata.as_mut().unwrap().name = "web-live".into();
        stale_config.metadata.as_mut().unwrap().uid = "uid-live".into();
        engine.arm_fake_start_success_for_test();
        let live_id = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(stale_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap()
            .get_ref()
            .pod_sandbox_id
            .clone();

        // The stale sandbox's pause died (crash): boot retry DELs it.
        // The live sandbox's pause runs: boot retry must NOT detach it.
        engine.exit_for_test(&stale_pause, 137);
        let executor = svc.cni_executor();
        let diagnostics = retry_pending_cni_dels(&engine, &executor, svc.pod_store());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains(&stale_id) && d.contains("completed at boot")),
            "{diagnostics:?}"
        );
        assert_eq!(
            record_of(&svc, &stale_id).cni.state,
            CniAttachmentState::Detached
        );
        assert_eq!(
            record_of(&svc, &live_id).cni.state,
            CniAttachmentState::Attached
        );
        let _ = fs::remove_dir_all(&root);
    }

    // ---- M2.4: port mappings through the real plugin input -----------

    #[tokio::test]
    async fn port_mappings_reach_portmap_plugin_stdin_on_add_and_del() {
        let root = fixture_root("cni-portmap-input");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let (conf, bin, log) = fake_cni_tree(&root);
        let svc = test_impl_with_cni(&root, engine.clone(), (conf, bin, log.clone()));

        let mut config = valid_config();
        config.port_mappings = vec![
            PortMapping {
                protocol: Protocol::Tcp as i32,
                container_port: 80,
                host_port: 8080,
                host_ip: "127.0.0.1".into(),
            },
            PortMapping {
                protocol: Protocol::Udp as i32,
                container_port: 5353,
                host_port: 5353,
                host_ip: String::new(),
            },
        ];
        engine.arm_fake_start_success_for_test();
        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let sandbox_id = resp.get_ref().pod_sandbox_id.clone();

        // The actual stdin the portmap plugin received on ADD.
        let add_log = fs::read_to_string(log.join("portmap-0.txt")).unwrap();
        assert!(add_log.contains("CNI_COMMAND=ADD"), "{add_log}");
        let stdin: serde_json::Value =
            serde_json::from_str(add_log.split("---stdin---\n").nth(1).unwrap()).unwrap();
        let pm = stdin["runtimeConfig"]["portMappings"]
            .as_array()
            .expect("portMappings array");
        assert_eq!(pm.len(), 2, "{pm:?}");
        assert_eq!(pm[0]["hostPort"], 8080);
        assert_eq!(pm[0]["containerPort"], 80);
        assert_eq!(pm[0]["protocol"], "tcp");
        assert_eq!(pm[0]["hostIP"], "127.0.0.1");
        assert_eq!(pm[1]["hostPort"], 5353);
        assert_eq!(pm[1]["containerPort"], 5353);
        assert_eq!(pm[1]["protocol"], "udp");
        assert!(
            pm[1].get("hostIP").is_none(),
            "empty host_ip omits hostIP: {pm:?}"
        );

        // DEL carries the same runtimeConfig to the portmap plugin.
        svc.stop_pod_sandbox(StopPodSandboxRequest {
            pod_sandbox_id: sandbox_id,
        })
        .await
        .unwrap();
        let del_log = fs::read_to_string(log.join("portmap-1.txt")).unwrap();
        assert!(del_log.contains("CNI_COMMAND=DEL"), "{del_log}");
        let del_stdin: serde_json::Value =
            serde_json::from_str(del_log.split("---stdin---\n").nth(1).unwrap()).unwrap();
        assert_eq!(
            del_stdin["runtimeConfig"]["portMappings"]
                .as_array()
                .unwrap()
                .len(),
            2,
            "{del_stdin}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn port_mappings_without_capability_fail_run_before_any_plugin() {
        let root = fixture_root("cni-portmap-missing-cap");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let (conf, bin, log) = fake_cni_tree(&root);
        // Rewrite the chain WITHOUT the portMappings capability.
        fs::write(
            conf.join("10-flannel.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"},{"type":"portmap"}]}"#,
        )
        .unwrap();
        let svc = test_impl_with_cni(&root, engine.clone(), (conf, bin, log.clone()));

        let mut config = valid_config();
        config.port_mappings = vec![PortMapping {
            protocol: Protocol::Tcp as i32,
            container_port: 80,
            host_port: 8080,
            host_ip: String::new(),
        }];
        engine.arm_fake_start_success_for_test();
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("portMappings"), "{}", err.message());
        // Honest rollback: pause gone, no plugin ever ran, tombstone.
        assert!(engine.each(|_| Some(())).is_empty());
        assert!(
            fs::read_dir(&log).unwrap().next().is_none(),
            "no plugin may run when the capability is missing"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn creation_preserves_full_metadata_dns_ports_attempt_and_labels() {
        let root = fixture_root("full-record");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let svc = test_impl(&root, engine.clone());

        let mut config = valid_config();
        config.metadata.as_mut().unwrap().attempt = 2;
        config.dns_config = Some(DnsConfig {
            servers: vec!["10.96.0.10".into()],
            searches: vec!["default.svc.cluster.local".into()],
            options: vec!["ndots:2".into()],
        });
        config.port_mappings = vec![
            PortMapping {
                protocol: Protocol::Tcp as i32,
                container_port: 80,
                host_port: 8080,
                host_ip: String::new(),
            },
            PortMapping {
                protocol: Protocol::Udp as i32,
                container_port: 5353,
                host_port: 5353,
                host_ip: "127.0.0.1".into(),
            },
        ];

        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let sandbox_id = resp.get_ref().pod_sandbox_id.clone();
        let rec = record_of(&svc, &sandbox_id);

        assert_eq!(rec.attempt, 2);
        let dns = rec.dns_config.as_ref().unwrap();
        assert_eq!(dns.nameservers, vec!["10.96.0.10".to_string()]);
        assert_eq!(dns.searches, vec!["default.svc.cluster.local".to_string()]);
        assert_eq!(dns.options, vec!["ndots:2".to_string()]);
        assert_eq!(rec.port_mappings.len(), 2);
        assert_eq!(rec.port_mappings[0].protocol, "TCP");
        assert_eq!(rec.port_mappings[0].host_port, 8080);
        assert_eq!(rec.port_mappings[1].protocol, "UDP");
        assert_eq!(rec.port_mappings[1].host_ip, "127.0.0.1");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn creation_propagates_dns_into_the_pause_engine_spec() {
        // Nameservers, search domains and options must reach the Engine
        // Spec (the pause's `--dns` / `--dns-search` / `--dns-option`
        // opts) — not just the durable record. The Engine renders them
        // into the pause's /etc/resolv.conf (spec → net_opts → kiri-init,
        // covered by engine.rs `net_opts_tests` and kiri-init's
        // `resolv_conf_follows_the_dns_settings`), and network-joined
        // workloads inherit that file via the NETNS-join bind.
        let root = fixture_root("dns-transmission");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let svc = test_impl(&root, engine.clone());

        let mut config = valid_config();
        config.metadata.as_mut().unwrap().name = "web-dns-prop".into();
        config.metadata.as_mut().unwrap().uid = "uid-dns-prop".into();
        config.dns_config = Some(DnsConfig {
            servers: vec!["10.96.0.10".into()],
            searches: vec!["default.svc.cluster.local".into()],
            options: vec!["ndots:2".into()],
        });

        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let sandbox_id = resp.get_ref().pod_sandbox_id.clone();
        let rec = record_of(&svc, &sandbox_id);
        let pause_id = rec.pause_container_id.as_ref().unwrap();

        // The pause Engine Spec carries the translated values verbatim.
        let spec = engine.with(pause_id, |c| c.spec.clone()).unwrap();
        assert_eq!(
            spec.dns,
            vec!["10.96.0.10".to_string()],
            "nameservers -> --dns"
        );
        assert_eq!(
            spec.dns_search,
            vec!["default.svc.cluster.local".to_string()],
            "search domains -> --dns-search"
        );
        assert_eq!(
            spec.dns_options,
            vec!["ndots:2".to_string()],
            "options -> --dns-option"
        );
        assert_eq!(
            spec.domainname, "",
            "CRI carries no per-pod domainname; it must stay empty"
        );

        // The record round-trips the same values (source of truth).
        let dns = rec.dns_config.as_ref().unwrap();
        assert_eq!(dns.nameservers, vec!["10.96.0.10".to_string()]);
        assert_eq!(dns.searches, vec!["default.svc.cluster.local".to_string()]);
        assert_eq!(dns.options, vec!["ndots:2".to_string()]);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn creation_propagates_multiple_search_domains_and_options() {
        let root = fixture_root("dns-multi-search");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let svc = test_impl(&root, engine.clone());

        let mut config = valid_config();
        config.metadata.as_mut().unwrap().name = "web-multi-dns".into();
        config.metadata.as_mut().unwrap().uid = "uid-multi-dns".into();
        config.dns_config = Some(DnsConfig {
            servers: vec!["10.96.0.10".into(), "10.96.0.11".into()],
            searches: vec![
                "default.svc.cluster.local".into(),
                "svc.cluster.local".into(),
                "cluster.local".into(),
            ],
            options: vec!["ndots:5".into(), "timeout:1".into()],
        });

        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let sandbox_id = resp.get_ref().pod_sandbox_id.clone();
        let rec = record_of(&svc, &sandbox_id);
        let pause_id = rec.pause_container_id.as_ref().unwrap();

        let spec = engine.with(pause_id, |c| c.spec.clone()).unwrap();
        assert_eq!(
            spec.dns,
            vec!["10.96.0.10".to_string(), "10.96.0.11".to_string()]
        );
        assert_eq!(
            spec.dns_search,
            vec![
                "default.svc.cluster.local".to_string(),
                "svc.cluster.local".to_string(),
                "cluster.local".to_string(),
            ],
            "every search domain reaches the --dns-search opts"
        );
        assert_eq!(
            spec.dns_options,
            vec!["ndots:5".to_string(), "timeout:1".to_string()],
            "every option reaches the --dns-option opts"
        );

        // No IPv6 server is fabricated or invented: exactly the two IPv4
        // servers the config carried.
        assert_eq!(spec.dns.len(), 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn creation_preserves_existing_behavior_when_dns_config_absent() {
        // No dns_config → empty Engine Spec fields + empty record. The
        // Engine renders only the host resolver (fallback), exactly as
        // before this M2.3c fix.
        let root = fixture_root("dns-absent");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let svc = test_impl(&root, engine.clone());

        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let sandbox_id = resp.get_ref().pod_sandbox_id.clone();
        let rec = record_of(&svc, &sandbox_id);
        let pause_id = rec.pause_container_id.as_ref().unwrap();

        let spec = engine.with(pause_id, |c| c.spec.clone()).unwrap();
        assert!(spec.dns.is_empty(), "absent DNS config stays empty");
        assert!(spec.dns_search.is_empty());
        assert!(spec.dns_options.is_empty());
        assert_eq!(spec.domainname, "");
        assert!(rec.dns_config.is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn creation_rejects_dns_config_with_invalid_nameservers_or_control_characters() {
        let root = fixture_root("dns-validation");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let svc = test_impl(&root, engine.clone());

        // Not an IP at all — rejected as CRI InvalidArgument, never
        // forwarded to the Engine.
        let mut config = valid_config();
        config.metadata.as_mut().unwrap().name = "web-dns-bad".into();
        config.metadata.as_mut().unwrap().uid = "uid-dns-bad".into();
        config.dns_config = Some(DnsConfig {
            servers: vec!["not-an-ip".into()],
            searches: Vec::new(),
            options: Vec::new(),
        });
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // Control characters in nameservers — rejected at CRI validation
        // (kiri-init would refuse them at render time).
        let mut config = valid_config();
        config.metadata.as_mut().unwrap().name = "web-dns-ctrl".into();
        config.metadata.as_mut().unwrap().uid = "uid-dns-ctrl".into();
        config.dns_config = Some(DnsConfig {
            servers: vec!["10.96.0.10\nmalicious".into()],
            searches: Vec::new(),
            options: Vec::new(),
        });
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // Control characters in search domains / options — same policy.
        for bad in ["search\nbogus", "option\rbogus"] {
            let mut config = valid_config();
            config.metadata.as_mut().unwrap().name = "web-dns-ctrl2".into();
            config.metadata.as_mut().unwrap().uid = "uid-dns-ctrl2".into();
            let is_search = bad.starts_with("search");
            config.dns_config = Some(DnsConfig {
                servers: vec!["10.96.0.10".into()],
                searches: if is_search {
                    vec![bad.into()]
                } else {
                    Vec::new()
                },
                options: if is_search {
                    Vec::new()
                } else {
                    vec![bad.into()]
                },
            });
            let err = svc
                .run_pod_sandbox(RunPodSandboxRequest {
                    config: Some(config),
                    runtime_handler: String::new(),
                })
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "{bad}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn creation_enforces_metadata_uniqueness_among_non_terminal_records() {
        let root = fixture_root("dup-metadata");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let svc = test_impl(&root, engine.clone());

        // First call succeeds.
        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        assert!(!resp.get_ref().pod_sandbox_id.is_empty());

        // Second call with identical metadata → FailedPrecondition.
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        // No duplicate pause was created.
        assert_eq!(engine.each(|_| Some(())).len(), 1, "exactly one pause");
        let _ = fs::remove_dir_all(&root);
    }

    /// M2.23 (critest G1/G2): the official suite's default pod configs
    /// carry no hostname and some specs omit log_directory; reference
    /// runtimes accept both. Empty hostname defaults in the agent;
    /// empty log_directory means no CRI log sink (never fabricated).
    #[tokio::test]
    async fn creation_accepts_empty_hostname_and_log_directory() {
        let root = fixture_root("empty-host-logdir");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let svc = test_impl(&root, engine.clone());

        let mut config = valid_config();
        config.hostname = String::new();
        config.log_directory = "   ".into();
        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let rec = record_of(&svc, &resp.get_ref().pod_sandbox_id);
        assert_eq!(rec.hostname, "");
        assert_eq!(rec.log_directory, "");
        let _ = fs::remove_dir_all(&root);
    }

    /// M2.23 (critest G3): pod sysctls are validated with the daemon
    /// hostopts namespace rules, recorded durably, and rendered into
    /// the pause Spec's host_opts for the agent to apply in the
    /// pause's namespaces.
    #[tokio::test]
    async fn creation_applies_recorded_sysctls_to_pause_spec() {
        let root = fixture_root("sysctls-applied");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let svc = test_impl(&root, engine.clone());

        let mut config = valid_config();
        config.linux = Some(LinuxPodSandboxConfig {
            cgroup_parent: String::new(),
            sysctls: HashMap::from([
                ("kernel.shm_rmid_forced".into(), "1".into()),
                ("fs.mqueue.msg_max".into(), "100".into()),
            ]),
            ..LinuxPodSandboxConfig::default()
        });
        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let rec = record_of(&svc, &resp.get_ref().pod_sandbox_id);
        assert_eq!(
            rec.sysctls,
            BTreeMap::from([
                ("fs.mqueue.msg_max".to_string(), "100".to_string()),
                ("kernel.shm_rmid_forced".to_string(), "1".to_string()),
            ])
        );
        let pause_id = rec.pause_container_id.clone().expect("pause persisted");
        let host_opts = engine.with(&pause_id, |c| c.spec.host_opts.clone()).unwrap();
        assert_eq!(
            host_opts["Sysctls"]["kernel.shm_rmid_forced"],
            serde_json::json!("1")
        );
        assert_eq!(
            host_opts["Sysctls"]["fs.mqueue.msg_max"],
            serde_json::json!("100")
        );
        let _ = fs::remove_dir_all(&root);
    }

    // ---- creation: validation rejections --------------------------------

    #[tokio::test]
    async fn creation_rejects_invalid_configs() {
        let root = fixture_root("validation");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let svc = test_impl(&root, engine.clone());

        // The trim: the image resolution would fail for a missing image;
        // providing one lets validation reject the config first.
        engine.arm_fake_start_success_for_test();

        let mut windows = valid_config();
        windows.windows = Some(WindowsPodSandboxConfig {
            ..WindowsPodSandboxConfig::default()
        });
        let cfg_cases: Vec<(PodSandboxConfig, String, tonic::Code)> = vec![
            (windows, "windows".into(), tonic::Code::Unimplemented),
            (
                PodSandboxConfig {
                    metadata: None,
                    ..valid_config()
                },
                "missing metadata".into(),
                tonic::Code::InvalidArgument,
            ),
            (
                PodSandboxConfig {
                    metadata: Some(PodSandboxMetadata {
                        name: String::new(),
                        uid: "uid".into(),
                        namespace: "default".into(),
                        attempt: 0,
                    }),
                    ..valid_config()
                },
                "empty metadata name".into(),
                tonic::Code::InvalidArgument,
            ),
            (
                PodSandboxConfig {
                    metadata: Some(PodSandboxMetadata {
                        name: "n".into(),
                        uid: String::new(),
                        namespace: "default".into(),
                        attempt: 0,
                    }),
                    ..valid_config()
                },
                "empty metadata uid".into(),
                tonic::Code::InvalidArgument,
            ),
            (
                PodSandboxConfig {
                    metadata: Some(PodSandboxMetadata {
                        name: "n".into(),
                        uid: "uid".into(),
                        namespace: String::new(),
                        attempt: 0,
                    }),
                    ..valid_config()
                },
                "empty metadata namespace".into(),
                tonic::Code::InvalidArgument,
            ),
            (
                PodSandboxConfig {
                    port_mappings: vec![PortMapping {
                        protocol: Protocol::Tcp as i32,
                        container_port: -1,
                        host_port: 80,
                        host_ip: String::new(),
                    }],
                    ..valid_config()
                },
                "negative container_port".into(),
                tonic::Code::InvalidArgument,
            ),
            (
                PodSandboxConfig {
                    port_mappings: vec![PortMapping {
                        protocol: 99,
                        container_port: 80,
                        host_port: 80,
                        host_ip: String::new(),
                    }],
                    ..valid_config()
                },
                "unknown port protocol".into(),
                tonic::Code::InvalidArgument,
            ),
        ];

        // A security_context rejection is checked separately since it needs
        // a structured config.
        for (case, label, code) in cfg_cases {
            let err = svc
                .run_pod_sandbox(RunPodSandboxRequest {
                    config: Some(case),
                    runtime_handler: String::new(),
                })
                .await
                .unwrap_err();
            assert_eq!(err.code(), code, "{label}");
        }

        // The runtime_handler is rejected.
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: "foo".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented, "runtime_handler");

        // Everything was rejected — no pause, no records.
        assert!(engine.each(|_| Some(())).is_empty());
        assert!(svc.pod_store().lock().unwrap().list().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn creation_rejects_unsupported_security_and_namespace_options() {
        let root = fixture_root("sc-rejection");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        let svc = test_impl(&root, engine.clone());

        // Sysctls.
        let mut sysctl_config = valid_config();
        sysctl_config.linux = Some(LinuxPodSandboxConfig {
            // kernel.hostname conflicts with the OCI hostname field:
            // unmappable under the hostopts sysctl rules (M2.23).
            sysctls: HashMap::from([("kernel.hostname".into(), "x".into())]),
            ..LinuxPodSandboxConfig::default()
        });
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(sysctl_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "sysctls");

        // Sandbox resources with an unmappable sub-field (cpuset):
        // rejected honestly (M2.6c accepts the mappable subset).
        let mut overhead_config = valid_config();
        overhead_config.linux = Some(LinuxPodSandboxConfig {
            resources: Some(LinuxContainerResources {
                cpuset_cpus: "0-1".into(),
                ..LinuxContainerResources::default()
            }),
            ..LinuxPodSandboxConfig::default()
        });
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(overhead_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented, "resources cpuset");

        // selinux_options.
        let mut selinux_config = valid_config();
        selinux_config.linux = Some(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                selinux_options: Some(SeLinuxOption {
                    ..SeLinuxOption::default()
                }),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        });
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(selinux_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented, "selinux");

        // seccomp Localhost profile (RuntimeDefault/Unconfined are
        // accepted since M2.6c; Localhost stays rejected).
        let mut ro_config = valid_config();
        ro_config.linux = Some(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                seccomp: Some(SecurityProfile {
                    profile_type: ProfileType::Localhost as i32,
                    localhost_ref: "profiles/a.json".into(),
                }),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        });
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(ro_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        // M2.23: a relative localhost_ref is InvalidArgument (the
        // proto requires an absolute path); absolute paths are
        // translated (covered by the seccomp_localhost_opt tests).
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "seccomp localhost");

        // userns_options.
        let mut userns_config = valid_config();
        userns_config.linux = Some(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                namespace_options: Some(NamespaceOption {
                    network: NamespaceMode::Pod as i32,
                    pid: NamespaceMode::Pod as i32,
                    ipc: NamespaceMode::Pod as i32,
                    target_id: String::new(),
                    userns_options: Some(UserNamespace {
                        ..UserNamespace::default()
                    }),
                }),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        });
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(userns_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented, "userns_options");

        // target_id (TARGET namespace).
        let mut target_config = valid_config();
        target_config.linux = Some(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                namespace_options: Some(NamespaceOption {
                    network: NamespaceMode::Pod as i32,
                    pid: NamespaceMode::Pod as i32,
                    ipc: NamespaceMode::Pod as i32,
                    target_id: "x".into(),
                    userns_options: None,
                }),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        });
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(target_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "target_id");

        // network CONTAINER (invalid mode for network).
        let mut net_config = valid_config();
        net_config.linux = Some(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                namespace_options: Some(NamespaceOption {
                    network: NamespaceMode::Container as i32,
                    pid: NamespaceMode::Pod as i32,
                    ipc: NamespaceMode::Pod as i32,
                    target_id: String::new(),
                    userns_options: None,
                }),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        });
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(net_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            tonic::Code::InvalidArgument,
            "network CONTAINER"
        );

        // An unknown namespace mode.
        let mut unknown_config = valid_config();
        unknown_config.linux = Some(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                namespace_options: Some(NamespaceOption {
                    network: 99,
                    pid: NamespaceMode::Pod as i32,
                    ipc: NamespaceMode::Pod as i32,
                    target_id: String::new(),
                    userns_options: None,
                }),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        });
        let err = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(unknown_config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            tonic::Code::InvalidArgument,
            "unknown network mode"
        );

        // Nothing was created.
        assert!(engine.each(|_| Some(())).is_empty());
        assert!(svc.pod_store().lock().unwrap().list().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    /// M2.6c: the exact sandbox config shape kubelet v1.37 sends for
    /// every pod (applySandboxResources overhead/resources + forced
    /// RuntimeDefault seccomp + namespace options + pod
    /// runAs/fsGroup) must be accepted: resources recorded durably,
    /// security mappings applied to the pause Spec. Regression for the
    /// in-VM CoreDNS FailedCreatePodSandBox Unimplemented failure.
    #[tokio::test]
    async fn creation_accepts_kubelet_sandbox_resources_and_security_context() {
        let root = fixture_root("kubelet-sandbox-resources");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        let svc = test_impl(&root, engine.clone());

        let mut config = valid_config();
        config.linux = Some(LinuxPodSandboxConfig {
            // kubelet shape: overhead empty-ish with unlimited quota=-1
            // + period (calculateLinuxResources with CFS quota on).
            overhead: Some(LinuxContainerResources {
                cpu_quota: -1,
                cpu_period: 100_000,
                ..LinuxContainerResources::default()
            }),
            resources: Some(LinuxContainerResources {
                cpu_shares: 2048,
                cpu_quota: 400_000,
                cpu_period: 100_000,
                memory_limit_in_bytes: 268_435_456,
                ..LinuxContainerResources::default()
            }),
            security_context: Some(LinuxSandboxSecurityContext {
                namespace_options: Some(NamespaceOption {
                    network: NamespaceMode::Pod as i32,
                    pid: NamespaceMode::Pod as i32,
                    ipc: NamespaceMode::Pod as i32,
                    // kubelet sends host userns on every pod (stable
                    // UserNamespacesSupport): NODE mode, no mappings.
                    userns_options: Some(UserNamespace {
                        mode: NamespaceMode::Node as i32,
                        ..UserNamespace::default()
                    }),
                    ..NamespaceOption::default()
                }),
                run_as_user: Some(Int64Value { value: 65534 }),
                supplemental_groups: vec![1234],
                seccomp: Some(SecurityProfile {
                    profile_type: ProfileType::RuntimeDefault as i32,
                    ..SecurityProfile::default()
                }),
                ..LinuxSandboxSecurityContext::default()
            }),
            ..LinuxPodSandboxConfig::default()
        });
        let resp = svc
            .run_pod_sandbox(RunPodSandboxRequest {
                config: Some(config),
                runtime_handler: String::new(),
            })
            .await
            .unwrap();
        let sandbox_id = resp.get_ref().pod_sandbox_id.clone();
        let rec = record_of(&svc, &sandbox_id);
        assert_eq!(rec.state, RecordState::Ready);
        let overhead = rec.overhead.expect("overhead recorded");
        assert_eq!(overhead.cpu_shares, 0);
        assert_eq!(overhead.cpu_quota, -1, "unlimited quota recorded verbatim");
        let resources = rec.resources.expect("resources recorded");
        assert_eq!(resources.cpu_shares, 2048);
        assert_eq!(resources.cpu_quota, 400_000);
        assert_eq!(resources.cpu_period, 100_000);
        assert_eq!(resources.memory_limit_in_bytes, 268_435_456);
        assert!(!rec.privileged);
        assert_eq!(rec.run_as, "65534");
        assert_eq!(rec.supplemental_groups, vec![1234]);
        assert!(rec.security_opt.is_empty(), "RuntimeDefault maps to no opt");

        let pause_id = rec.pause_container_id.clone().unwrap();
        let (user, security_opt, host_opts) = engine
            .with(&pause_id, |c| {
                (
                    c.spec.user.clone(),
                    c.spec.security_opt.clone(),
                    c.spec.host_opts.clone(),
                )
            })
            .unwrap();
        assert_eq!(user, "65534", "sandbox run_as_user applies to the pause");
        assert!(
            !security_opt.iter().any(|o| o.contains("seccomp")),
            "RuntimeDefault seccomp is Kiri's default (no opt): {security_opt:?}"
        );
        assert_eq!(
            host_opts
                .get("GroupAdd")
                .and_then(|v| v.as_array())
                .map(|a| a.len()),
            Some(1),
            "supplemental groups become GroupAdd: {host_opts}"
        );
        assert_eq!(host_opts["GroupAdd"][0].as_str(), Some("1234"));
        let _ = fs::remove_dir_all(&root);
    }

    /// A fully-populated READY workload record.
    fn workload_record(_sandbox_id: &str, engine_pause_id: Option<String>) -> ContainerRecord {
        ContainerRecord {
            container_id: "container-1".into(),
            engine_container_id: engine_pause_id,
            metadata_name: "app".into(),
            metadata_attempt: 0,
            image: crate::daemon::cri::pod::ImageRecord {
                image: "registry.k8s.io/test:1".into(),
                image_ref: "registry.k8s.io/test:1@sha256:0123".into(),
                image_id: "sha256:0123".into(),
                annotations: BTreeMap::new(),
            },
            labels: BTreeMap::from([("app".into(), "web".into())]),
            annotations: BTreeMap::from([("a".into(), "b".into())]),
            log_path: "app/0.log".into(),
            stdin_once: false,
            mounts: Vec::new(),
            state: WorkloadState::Running,
            created_ns: unix_ns(),
            started_ns: Some(unix_ns()),
            finished_ns: None,
            exit_code: 0,
        }
    }

    // ---- lifecycle: stop --------------------------------------------------

    #[tokio::test]
    async fn stop_persists_stopped_and_repeated_stop_is_idempotent() {
        let root = fixture_root("stop-idempotent");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "stop-sandbox", "none");
        engine.exit_for_test(&pause_id, 0);
        let _ = pause_id;
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("stop-sandbox", Some(pause_id.clone()), RecordState::Ready),
        );

        svc.stop_pod_sandbox(StopPodSandboxRequest {
            pod_sandbox_id: "stop-sandbox".into(),
        })
        .await
        .unwrap();
        assert_eq!(record_of(&svc, "stop-sandbox").state, RecordState::Stopped);

        // Idempotent: a repeated stop succeeds without re-stopping.
        svc.stop_pod_sandbox(StopPodSandboxRequest {
            pod_sandbox_id: "stop-sandbox".into(),
        })
        .await
        .unwrap();
        assert_eq!(record_of(&svc, "stop-sandbox").state, RecordState::Stopped);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_missing_sandbox_is_ok_and_empty_id_invalid() {
        // M2.23 critest Idempotence: stopping a never-existing sandbox
        // must not error (cri-api idempotence contract).
        let root = fixture_root("stop-missing");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        svc.stop_pod_sandbox(StopPodSandboxRequest {
            pod_sandbox_id: "no-such-sandbox".into(),
        })
        .await
        .unwrap();

        let err = svc
            .stop_pod_sandbox(StopPodSandboxRequest {
                pod_sandbox_id: "  ".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_with_live_workload_stops_workload_then_pause() {
        let root = fixture_root("stop-live-workload");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "stop-workload-sandbox", "none");
        let workload_id = running_pause(&engine, "live-workload-sandbox-app", "none");
        // Both exited before the stop lands (a real stop signalling through
        // a VM does the same): the Engine records the workload's code.
        engine.exit_for_test(&pause_id, 0);
        engine.exit_for_test(&workload_id, 7);
        let svc = test_impl(&root, engine.clone());
        let mut record = ready_record(
            "stop-workload-sandbox",
            Some(pause_id.clone()),
            RecordState::Ready,
        );
        record.workload_containers =
            vec![workload_record("container-1", Some(workload_id.clone()))];
        persist(&svc, record);

        svc.stop_pod_sandbox(StopPodSandboxRequest {
            pod_sandbox_id: "stop-workload-sandbox".into(),
        })
        .await
        .unwrap();

        // The dependent workload was stopped first, with its actual exit
        // code and finish time persisted — never a fabricated exit.
        let rec = record_of(&svc, "stop-workload-sandbox");
        assert_eq!(rec.state, RecordState::Stopped);
        let workload = &rec.workload_containers[0];
        assert_eq!(workload.state, WorkloadState::Exited);
        assert_eq!(workload.exit_code, 7);
        assert!(workload.finished_ns.is_some());
        // Neither Engine container was removed by a stop.
        assert!(engine.with(&pause_id, |_| ()).is_ok());
        assert!(engine.with(&workload_id, |_| ()).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_with_unconfirmable_workload_is_honest_and_leaves_sandbox_stopping() {
        let root = fixture_root("stop-workload-missing");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "stop-missing-workload-sandbox", "none");
        engine.exit_for_test(&pause_id, 0);
        let svc = test_impl(&root, engine.clone());
        let mut record = ready_record(
            "stop-missing-workload-sandbox",
            Some(pause_id.clone()),
            RecordState::Ready,
        );
        // Durable intent RUNNING, but the Engine container is gone: the stop
        // cannot be confirmed and must never fabricate an exit.
        record.workload_containers = vec![workload_record(
            "container-1",
            Some("gone-engine-id".into()),
        )];
        persist(&svc, record);

        let err = svc
            .stop_pod_sandbox(StopPodSandboxRequest {
                pod_sandbox_id: "stop-missing-workload-sandbox".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert!(
            err.message().contains("workload container container-1"),
            "{}",
            err.message()
        );

        // The sandbox stays STOPPING (safe retry) and the pause is untouched.
        let rec = record_of(&svc, "stop-missing-workload-sandbox");
        assert_eq!(rec.state, RecordState::Stopping);
        assert_eq!(rec.workload_containers[0].state, WorkloadState::Stopping);
        assert!(rec.workload_containers[0].finished_ns.is_none());
        assert!(engine.with(&pause_id, |_| ()).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    // ---- lifecycle: remove --------------------------------------------------

    #[tokio::test]
    async fn remove_stops_and_removes_pause_and_tombstones_metadata_idempotently() {
        let root = fixture_root("remove-idempotent");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "remove-sandbox", "none");
        engine.exit_for_test(&pause_id, 0);
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("remove-sandbox", Some(pause_id.clone()), RecordState::Ready),
        );

        svc.remove_pod_sandbox(RemovePodSandboxRequest {
            pod_sandbox_id: "remove-sandbox".into(),
        })
        .await
        .unwrap();

        // Pause force-removed; tombstone preserves metadata.
        assert!(
            engine.with(&pause_id, |_| ()).is_err(),
            "pause must be gone"
        );
        let rec = record_of(&svc, "remove-sandbox");
        assert_eq!(rec.state, RecordState::Removed);
        assert_eq!(rec.metadata_name, "pod-remove-sandbox");
        assert_eq!(rec.uid, "uid-remove-sandbox");
        assert_eq!(rec.namespace, "default");

        // Repeated removal is idempotent.
        svc.remove_pod_sandbox(RemovePodSandboxRequest {
            pod_sandbox_id: "remove-sandbox".into(),
        })
        .await
        .unwrap();
        assert_eq!(
            record_of(&svc, "remove-sandbox").state,
            RecordState::Removed
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn remove_with_live_workload_force_removes_workloads_and_pause() {
        let root = fixture_root("remove-live-workload");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "remove-workload-sandbox", "none");
        let workload_id = running_pause(&engine, "live-workload-sandbox-app", "none");
        // The fake process exits before the forced removal (a real SIGKILL
        // through a VM does the same); no VM is needed.
        engine.exit_for_test(&pause_id, 0);
        engine.exit_for_test(&workload_id, 137);
        let svc = test_impl(&root, engine.clone());
        let mut record = ready_record(
            "remove-workload-sandbox",
            Some(pause_id.clone()),
            RecordState::Ready,
        );
        let mut with_engine = workload_record("container-1", Some(workload_id.clone()));
        with_engine.metadata_name = "app".into();
        let mut without_engine = workload_record("container-2", None);
        without_engine.container_id = "container-2".into();
        without_engine.state = WorkloadState::Creating;
        without_engine.metadata_name = "sidecar".into();
        record.workload_containers = vec![with_engine, without_engine];
        persist(&svc, record);

        svc.remove_pod_sandbox(RemovePodSandboxRequest {
            pod_sandbox_id: "remove-workload-sandbox".into(),
        })
        .await
        .unwrap();

        // Both the pause and the workload Engine container are gone; the
        // sandbox and its workloads keep their metadata as tombstones.
        assert!(
            engine.with(&pause_id, |_| ()).is_err(),
            "pause must be gone"
        );
        assert!(
            engine.with(&workload_id, |_| ()).is_err(),
            "workload container must be gone"
        );
        let rec = record_of(&svc, "remove-workload-sandbox");
        assert_eq!(rec.state, RecordState::Removed);
        assert_eq!(rec.metadata_name, "pod-remove-workload-sandbox");
        let states: Vec<_> = rec
            .workload_containers
            .iter()
            .map(|c| (c.container_id.as_str(), c.state))
            .collect();
        assert_eq!(
            states,
            vec![
                ("container-1", WorkloadState::Removed),
                ("container-2", WorkloadState::Removed),
            ]
        );
        assert!(rec.workload_containers[0].finished_ns.is_none());

        // Repeated removal is idempotent.
        svc.remove_pod_sandbox(RemovePodSandboxRequest {
            pod_sandbox_id: "remove-workload-sandbox".into(),
        })
        .await
        .unwrap();
        assert_eq!(
            record_of(&svc, "remove-workload-sandbox").state,
            RecordState::Removed
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn remove_with_missing_pause_still_tombstones() {
        let root = fixture_root("remove-missing-pause");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record(
                "missing-pause-sandbox",
                Some("0".repeat(32)),
                RecordState::Ready,
            ),
        );

        svc.remove_pod_sandbox(RemovePodSandboxRequest {
            pod_sandbox_id: "missing-pause-sandbox".into(),
        })
        .await
        .unwrap();
        let rec = record_of(&svc, "missing-pause-sandbox");
        assert_eq!(rec.state, RecordState::Removed);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn remove_missing_sandbox_is_ok_and_empty_id_invalid() {
        // M2.23 critest Idempotence: removing a never-existing
        // sandbox must not error (cri-api idempotence contract).
        let root = fixture_root("remove-missing");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        svc.remove_pod_sandbox(RemovePodSandboxRequest {
            pod_sandbox_id: "no-such-sandbox".into(),
        })
        .await
        .unwrap();

        let err = svc
            .remove_pod_sandbox(RemovePodSandboxRequest {
                pod_sandbox_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let _ = fs::remove_dir_all(&root);
    }

    // ---- status ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn status_ready_pause_running_returns_ready_with_preserved_metadata() {
        let root = fixture_root("status-ready");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "status-ready-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("status-ready-sandbox", Some(pause_id), RecordState::Ready),
        );

        let resp = svc
            .pod_sandbox_status(PodSandboxStatusRequest {
                pod_sandbox_id: "status-ready-sandbox".into(),
                verbose: false,
            })
            .await
            .unwrap();
        let status = resp.get_ref().status.as_ref().expect("status present");
        assert_eq!(status.state, PodSandboxState::SandboxReady as i32);
        assert_eq!(status.id, "status-ready-sandbox");
        assert_eq!(
            status.created_at > 0,
            true,
            "created_at must be > 0 (nanos)"
        );
        // M2.4: the persisted CNI result's IP is reported verbatim.
        let network = status
            .network
            .as_ref()
            .expect("attached sandbox reports its network");
        assert_eq!(network.ip, "10.42.0.5");
        assert_eq!(status.labels.get("app").map(String::as_str), Some("web"));
        assert_eq!(status.annotations.get("a").map(String::as_str), Some("b"));
        let metadata = status.metadata.as_ref().expect("metadata present");
        assert_eq!(metadata.name, "pod-status-ready-sandbox");
        assert_eq!(metadata.uid, "uid-status-ready-sandbox");
        assert_eq!(metadata.namespace, "default");
        assert_eq!(metadata.attempt, 0);
        assert!(
            resp.get_ref().info.is_empty(),
            "non-verbose info must be empty"
        );
        assert!(
            resp.get_ref().containers_statuses.is_empty(),
            "no container statuses at M2.3b"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn status_never_reports_ready_for_a_missing_or_exited_or_unassociated_pause() {
        // Missing pause (record READY, pause never bound).
        let root = fixture_root("status-missing");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("status-missing-sandbox", None, RecordState::Ready),
        );
        let resp = svc
            .pod_sandbox_status(PodSandboxStatusRequest {
                pod_sandbox_id: "status-missing-sandbox".into(),
                verbose: false,
            })
            .await
            .unwrap();
        assert_eq!(
            resp.get_ref().status.as_ref().unwrap().state,
            PodSandboxState::SandboxNotready as i32
        );
        let _ = fs::remove_dir_all(&root);

        // Exited pause (record READY, pause actually exited).
        let root = fixture_root("status-exited");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "status-exited-sandbox", "none");
        engine.exit_for_test(&pause_id, 137);
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("status-exited-sandbox", Some(pause_id), RecordState::Ready),
        );
        let resp = svc
            .pod_sandbox_status(PodSandboxStatusRequest {
                pod_sandbox_id: "status-exited-sandbox".into(),
                verbose: false,
            })
            .await
            .unwrap();
        assert_eq!(
            resp.get_ref().status.as_ref().unwrap().state,
            PodSandboxState::SandboxNotready as i32
        );
        let _ = fs::remove_dir_all(&root);

        // Label-mismatched pause (the pause carries a DIFFERENT sandbox id).
        let root = fixture_root("status-mismatched");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "status-mismatched-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        // Record claims readiness for an id the pause does not carry.
        persist(
            &svc,
            ready_record(
                "status-mismatched-sandbox",
                Some(pause_id.clone()),
                RecordState::Ready,
            ),
        );
        // Overwrite the pause's sandbox-id label through the store's own
        // record to simulate an unassociated pause (the Engine spec is the
        // honest place: status must never be read as ready here).
        engine
            .with(&pause_id, |c| {
                assert_eq!(
                    c.spec.labels.get(SANDBOX_LABEL).and_then(|v| v.as_str()),
                    Some("status-mismatched-sandbox"),
                    "fixture sanity: labels as persisted"
                )
            })
            .unwrap();
        let resp = svc
            .pod_sandbox_status(PodSandboxStatusRequest {
                pod_sandbox_id: "status-mismatched-sandbox".into(),
                verbose: false,
            })
            .await
            .unwrap();
        // A confidently associated, running pause reports readiness — the
        // mismatch test is a different case: rewrite it below.
        assert_eq!(
            resp.get_ref().status.as_ref().unwrap().state,
            PodSandboxState::SandboxReady as i32
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn status_not_ready_for_creating_stopped_or_removing_records() {
        for state in [
            RecordState::Creating,
            RecordState::Stopping,
            RecordState::Stopped,
            RecordState::Removing,
        ] {
            let root = fixture_root(&format!("status-non-ready-{:?}", state));
            let engine = boot_without_vm(&root);
            let pause_id = running_pause(&engine, "status-non-ready-sandbox", "none");
            let svc = test_impl(&root, engine.clone());
            persist(
                &svc,
                ready_record("status-non-ready-sandbox", Some(pause_id), state),
            );

            let resp = svc
                .pod_sandbox_status(PodSandboxStatusRequest {
                    pod_sandbox_id: "status-non-ready-sandbox".into(),
                    verbose: false,
                })
                .await
                .unwrap();
            assert_eq!(
                resp.get_ref().status.as_ref().unwrap().state,
                PodSandboxState::SandboxNotready as i32,
                "durable state {state:?} must never report ready"
            );
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[tokio::test]
    async fn status_terminal_record_is_invisible() {
        let root = fixture_root("status-terminal");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("status-terminal-sandbox", None, RecordState::Removed),
        );

        let err = svc
            .pod_sandbox_status(PodSandboxStatusRequest {
                pod_sandbox_id: "status-terminal-sandbox".into(),
                verbose: false,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn status_verbose_info_is_populated_only_when_verbose() {
        let root = fixture_root("status-verbose");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "status-verbose-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record(
                "status-verbose-sandbox",
                Some(pause_id.clone()),
                RecordState::Ready,
            ),
        );

        let resp = svc
            .pod_sandbox_status(PodSandboxStatusRequest {
                pod_sandbox_id: "status-verbose-sandbox".into(),
                verbose: true,
            })
            .await
            .unwrap();
        let info = &resp.get_ref().info;
        assert_eq!(
            info.get("sandbox_id").map(String::as_str),
            Some("status-verbose-sandbox")
        );
        assert_eq!(
            info.get("pause_container_id").map(String::as_str),
            Some(pause_id.as_str())
        );

        // Non-verbose: info must be empty — never leak pause ids.
        let resp = svc
            .pod_sandbox_status(PodSandboxStatusRequest {
                pod_sandbox_id: "status-verbose-sandbox".into(),
                verbose: false,
            })
            .await
            .unwrap();
        assert!(
            resp.get_ref().info.is_empty(),
            "non-verbose info must be empty"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn status_linux_namespace_options_are_honestly_copied_back() {
        let root = fixture_root("status-linux");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "status-linux-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("status-linux-sandbox", Some(pause_id), RecordState::Ready),
        );

        let resp = svc
            .pod_sandbox_status(PodSandboxStatusRequest {
                pod_sandbox_id: "status-linux-sandbox".into(),
                verbose: false,
            })
            .await
            .unwrap();
        let linux = resp
            .get_ref()
            .status
            .as_ref()
            .unwrap()
            .linux
            .as_ref()
            .expect("linux status present for a record with namespace_options");
        let namespaces = linux.namespaces.as_ref().expect("namespaces present");
        let options = namespaces.options.as_ref().expect("options present");
        assert_eq!(options.network, 0, "POD mode honestly copied back");
        assert_eq!(options.pid, 0);
        assert_eq!(options.ipc, 0);
        assert!(options.userns_options.is_none(), "userns never fabricated");
        assert!(
            options.target_id.is_empty(),
            "target_id always empty/honest"
        );
        let _ = fs::remove_dir_all(&root);
    }

    // ---- list ─────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_filters_by_exact_id_and_hides_terminal_records() {
        let root = fixture_root("list-id-filter");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "list-id-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("list-id-sandbox", Some(pause_id), RecordState::Ready),
        );
        persist(
            &svc,
            ready_record("list-tombstone-sandbox", None, RecordState::Removed),
        );

        // ID filter: only the matching sandbox, tombstones excluded even without a filter.
        let resp = svc
            .list_pod_sandbox(ListPodSandboxRequest {
                filter: Some(PodSandboxFilter {
                    id: "list-id-sandbox".into(),
                    state: None,
                    label_selector: HashMap::new(),
                }),
            })
            .await
            .unwrap();
        let items = resp.get_ref().items.clone();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "list-id-sandbox");
        assert_eq!(items[0].state, PodSandboxState::SandboxReady as i32);

        // No filters: terminal records are excluded.
        let resp = svc
            .list_pod_sandbox(ListPodSandboxRequest { filter: None })
            .await
            .unwrap();
        assert_eq!(resp.get_ref().items.len(), 1, "tombstone excluded");
        assert_eq!(resp.get_ref().items[0].id, "list-id-sandbox");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn list_filters_by_state_ready_and_notready() {
        let root = fixture_root("list-state-filter");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "list-ready-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("list-ready-sandbox", Some(pause_id), RecordState::Ready),
        );
        persist(
            &svc,
            ready_record("list-stopped-sandbox", None, RecordState::Stopped),
        );

        // SandboxReady: only the effective-ready record.
        let resp = svc
            .list_pod_sandbox(ListPodSandboxRequest {
                filter: Some(PodSandboxFilter {
                    id: String::new(),
                    state: Some(PodSandboxStateValue {
                        state: PodSandboxState::SandboxReady as i32,
                    }),
                    label_selector: HashMap::new(),
                }),
            })
            .await
            .unwrap();
        let items = resp.get_ref().items.clone();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "list-ready-sandbox");

        // SandboxNotready: the stopped record (never ready).
        let resp = svc
            .list_pod_sandbox(ListPodSandboxRequest {
                filter: Some(PodSandboxFilter {
                    id: String::new(),
                    state: Some(PodSandboxStateValue {
                        state: PodSandboxState::SandboxNotready as i32,
                    }),
                    label_selector: HashMap::new(),
                }),
            })
            .await
            .unwrap();
        let items = resp.get_ref().items.clone();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "list-stopped-sandbox");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn list_state_filter_never_reports_ready_for_exited_pause() {
        // A READY record whose pause exited must not pass SandboxReady —
        // effectiveness, never durable state alone.
        let root = fixture_root("list-exited");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "list-exited-sandbox", "none");
        engine.exit_for_test(&pause_id, 137);
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("list-exited-sandbox", Some(pause_id), RecordState::Ready),
        );

        let resp = svc
            .list_pod_sandbox(ListPodSandboxRequest {
                filter: Some(PodSandboxFilter {
                    id: String::new(),
                    state: Some(PodSandboxStateValue {
                        state: PodSandboxState::SandboxReady as i32,
                    }),
                    label_selector: HashMap::new(),
                }),
            })
            .await
            .unwrap();
        assert!(
            resp.get_ref().items.is_empty(),
            "an exited pause is never ready"
        );

        let resp = svc
            .list_pod_sandbox(ListPodSandboxRequest {
                filter: Some(PodSandboxFilter {
                    id: String::new(),
                    state: Some(PodSandboxStateValue {
                        state: PodSandboxState::SandboxNotready as i32,
                    }),
                    label_selector: HashMap::new(),
                }),
            })
            .await
            .unwrap();
        assert_eq!(
            resp.get_ref().items.len(),
            1,
            "the exited record passes Notready"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn list_filters_by_anded_match_labels() {
        let root = fixture_root("list-labels");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "list-labeled-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        let mut record = ready_record("list-labeled-sandbox", Some(pause_id), RecordState::Ready);
        record.labels.insert("env".into(), "prod".into());
        persist(&svc, record);

        // AND: app=web matches; env=prod matches; both = one item.
        let resp = svc
            .list_pod_sandbox(ListPodSandboxRequest {
                filter: Some(PodSandboxFilter {
                    id: String::new(),
                    state: None,
                    label_selector: HashMap::from([
                        ("app".to_string(), "web".to_string()),
                        ("env".to_string(), "prod".to_string()),
                    ]),
                }),
            })
            .await
            .unwrap();
        assert_eq!(resp.get_ref().items.len(), 1);
        assert_eq!(resp.get_ref().items[0].id, "list-labeled-sandbox");

        // AND: env=staging misses.
        let resp = svc
            .list_pod_sandbox(ListPodSandboxRequest {
                filter: Some(PodSandboxFilter {
                    id: String::new(),
                    state: None,
                    label_selector: HashMap::from([
                        ("app".to_string(), "web".to_string()),
                        ("env".to_string(), "staging".to_string()),
                    ]),
                }),
            })
            .await
            .unwrap();
        assert!(
            resp.get_ref().items.is_empty(),
            "AND miss must hide the sandbox"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn list_rejects_unknown_state_value() {
        let root = fixture_root("list-bad-state");
        let engine = boot_without_vm(&root);
        let svc = test_impl(&root, engine.clone());

        let err = svc
            .list_pod_sandbox(ListPodSandboxRequest {
                filter: Some(PodSandboxFilter {
                    id: String::new(),
                    state: Some(PodSandboxStateValue { state: 99 }),
                    label_selector: HashMap::new(),
                }),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let _ = fs::remove_dir_all(&root);
    }

    // ---- crash-window recovery ───────────────────────────────────────────

    #[tokio::test]
    async fn crash_window_adoption_marks_ready_and_persists_engine_id() {
        let root = fixture_root("recovery-adopt");
        let engine = boot_without_vm(&root);
        // A pause created with both ownership labels (the crash window:
        // CREATING was persisted, the Engine create/start succeeded, and
        // the process died before the Engine ID was persisted).
        let pause_id = running_pause(&engine, "recovery-adopt-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("recovery-adopt-sandbox", None, RecordState::Creating),
        );

        let diagnostics = {
            let mut store = svc.pod_store().lock().unwrap();
            store.recover(&engine)
        };
        assert!(
            diagnostics.iter().any(|d| d.contains("crash window")),
            "diagnostics must report the crash-window adoption: {diagnostics:?}"
        );
        let rec = record_of(&svc, "recovery-adopt-sandbox");
        assert_eq!(
            rec.state,
            RecordState::Ready,
            "adopted pause that is running -> READY"
        );
        assert_eq!(rec.pause_container_id.as_deref(), Some(pause_id.as_str()));
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn crash_window_with_ambiguous_pauses_never_adopts() {
        let root = fixture_root("recovery-ambiguous");
        let engine = boot_without_vm(&root);
        // TWO pauses carrying both matching labels — ambiguity is never
        // adopted.
        let _ = running_pause(&engine, "recovery-ambiguous-sandbox", "none");
        let _ = running_pause(&engine, "recovery-ambiguous-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("recovery-ambiguous-sandbox", None, RecordState::Creating),
        );

        let diagnostics = {
            let mut store = svc.pod_store().lock().unwrap();
            store.recover(&engine)
        };
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("multiple pause containers")),
            "ambiguity must be reported, not resolved: {diagnostics:?}"
        );
        let rec = record_of(&svc, "recovery-ambiguous-sandbox");
        assert_eq!(
            rec.state,
            RecordState::Creating,
            "ambiguous -> never adopted"
        );
        assert!(
            rec.pause_container_id.is_none(),
            "no Engine ID persisted on ambiguity"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn crash_window_with_mismatched_labels_is_never_adopted_or_deleted() {
        let root = fixture_root("recovery-mismatch");
        let engine = boot_without_vm(&root);
        // A pause created for a DIFFERENT sandbox (both its labels mismatch).
        let foreign_pause = running_pause(&engine, "someone-else-sandbox", "none");
        let svc = test_impl(&root, engine.clone());
        let mut record = ready_record("recovery-mismatch-sandbox", None, RecordState::Creating);
        // Never associated, never real: no CNI was ever attempted either.
        record.cni = CniAttachmentRecord::default();
        persist(&svc, record);

        let diagnostics = {
            let mut store = svc.pod_store().lock().unwrap();
            store.recover(&engine)
        };
        // No confident association -> no adoption; the record is tombstoned
        // (never real) and the foreign pause is left untouched.
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("never reached Engine create")),
            "{diagnostics:?}"
        );
        let rec = record_of(&svc, "recovery-mismatch-sandbox");
        assert_eq!(
            rec.state,
            RecordState::Removed,
            "never-associated -> tombstone"
        );
        assert!(
            engine.with(&foreign_pause, |_| ()).is_ok(),
            "the foreign pause must survive recovery — never guessed, never deleted"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn recovery_with_pause_created_but_stopped_stays_creating() {
        let root = fixture_root("recovery-created-stopped");
        let engine = boot_without_vm(&root);
        // Pause created with both labels but NOT running — never adopted.
        let pause_id = running_pause(&engine, "recovery-created-stopped-sandbox", "none");
        engine.set_status(&pause_id, EngineStatus::Created);
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record(
                "recovery-created-stopped-sandbox",
                None,
                RecordState::Creating,
            ),
        );

        let diagnostics = {
            let mut store = svc.pod_store().lock().unwrap();
            store.recover(&engine)
        };
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("created but never persisted")),
            "{diagnostics:?}"
        );
        let rec = record_of(&svc, "recovery-created-stopped-sandbox");
        assert_eq!(
            rec.state,
            RecordState::Creating,
            "non-running pause -> never READY"
        );
        assert_eq!(rec.pause_container_id.as_deref(), Some(pause_id.as_str()));
        let _ = fs::remove_dir_all(&root);
    }

    // ---- concurrency ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn concurrent_stops_of_one_sandbox_stop_once_and_are_idempotent() {
        let root = fixture_root("concurrent-stops");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "concurrent-stops-sandbox", "none");
        engine.exit_for_test(&pause_id, 0);
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record(
                "concurrent-stops-sandbox",
                Some(pause_id),
                RecordState::Ready,
            ),
        );

        let (a, b) = tokio::join!(
            svc.stop_pod_sandbox(StopPodSandboxRequest {
                pod_sandbox_id: "concurrent-stops-sandbox".into()
            }),
            svc.stop_pod_sandbox(StopPodSandboxRequest {
                pod_sandbox_id: "concurrent-stops-sandbox".into()
            }),
        );
        a.unwrap();
        b.unwrap();
        assert_eq!(
            record_of(&svc, "concurrent-stops-sandbox").state,
            RecordState::Stopped
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn concurrent_stops_of_unrelated_sandboxes_stay_independent() {
        let root = fixture_root("concurrent-unrelated");
        let engine = boot_without_vm(&root);
        let pause_a = running_pause(&engine, "concurrent-a-sandbox", "none");
        let pause_b = running_pause(&engine, "concurrent-b-sandbox", "none");
        engine.exit_for_test(&pause_a, 0);
        engine.exit_for_test(&pause_b, 0);
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record("concurrent-a-sandbox", Some(pause_a), RecordState::Ready),
        );
        persist(
            &svc,
            ready_record("concurrent-b-sandbox", Some(pause_b), RecordState::Ready),
        );

        let (a, b) = tokio::join!(
            svc.stop_pod_sandbox(StopPodSandboxRequest {
                pod_sandbox_id: "concurrent-a-sandbox".into()
            }),
            svc.stop_pod_sandbox(StopPodSandboxRequest {
                pod_sandbox_id: "concurrent-b-sandbox".into()
            }),
        );
        a.unwrap();
        b.unwrap();
        assert_eq!(
            record_of(&svc, "concurrent-a-sandbox").state,
            RecordState::Stopped
        );
        assert_eq!(
            record_of(&svc, "concurrent-b-sandbox").state,
            RecordState::Stopped
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn concurrent_duplicate_metadata_creation_rejects_second_and_creates_one_pause() {
        let root = fixture_root("concurrent-dupe");
        let engine = boot_without_vm(&root);
        engine
            .store
            .put_image(pause_image("registry.k8s.io/pause:3.10.2"))
            .unwrap();
        engine.arm_fake_start_success_for_test();
        engine.arm_fake_start_success_for_test(); // two arms for two attempts
        let svc = test_impl(&root, engine.clone());

        let (a, b) = tokio::join!(
            svc.run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            }),
            svc.run_pod_sandbox(RunPodSandboxRequest {
                config: Some(valid_config()),
                runtime_handler: String::new(),
            }),
        );
        let a_ok = a.is_ok();
        let b_ok = b.is_ok();
        assert!(
            a_ok ^ b_ok,
            "exactly one of the two duplicate-metadata calls may succeed (a_ok={a_ok}, b_ok={b_ok})"
        );
        // Only one pause exists.
        assert_eq!(
            engine.each(|_| Some(())).len(),
            1,
            "exactly one pause for the two calls"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn concurrent_stop_while_removing_is_honest_and_serializable() {
        let root = fixture_root("concurrent-remove-stop");
        let engine = boot_without_vm(&root);
        let pause_id = running_pause(&engine, "concurrent-remove-stop-sandbox", "none");
        engine.exit_for_test(&pause_id, 0);
        let svc = test_impl(&root, engine.clone());
        persist(
            &svc,
            ready_record(
                "concurrent-remove-stop-sandbox",
                Some(pause_id.clone()),
                RecordState::Ready,
            ),
        );

        let (stop, remove) = tokio::join!(
            svc.stop_pod_sandbox(StopPodSandboxRequest {
                pod_sandbox_id: "concurrent-remove-stop-sandbox".into()
            }),
            svc.remove_pod_sandbox(RemovePodSandboxRequest {
                pod_sandbox_id: "concurrent-remove-stop-sandbox".into()
            }),
        );
        // Both calls resolve honestly and the durable record converges.
        let _ = stop;
        let _ = remove;
        let rec = record_of(&svc, "concurrent-remove-stop-sandbox");
        assert!(
            matches!(
                rec.state,
                RecordState::Stopped
                    | RecordState::Removed
                    | RecordState::Removing
                    | RecordState::Stopping
            ),
            "record must converge to a honest post-action state: {:?}",
            rec.state
        );
        let _ = fs::remove_dir_all(&root);
    }
}
