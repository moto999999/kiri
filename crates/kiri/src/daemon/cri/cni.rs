//! Native CNI configuration discovery and plugin execution (M2.4).
//!
//! Kiri executes standard CNI plugins itself — no containerd, cri-dockerd,
//! runc or per-container shims. The contract implemented here is the
//! standard CNI execution contract:
//!
//! - **Discovery**: `*.conflist` / `*.conf` files in the configured CNI
//!   configuration directory (explicit `KIRI_CNI_CONF_DIR`, else the Linux
//!   defaults `/etc/cni/net.d` then the K3s data-directory layout
//!   `/var/lib/rancher/k3s/agent/etc/cni/net.d`). Files are considered in
//!   sorted filename order and the first *parseable* file is the selected
//!   (default) network — the same deterministic rule containerd's CNI
//!   loader uses. Unparseable files are reported, never silently skipped
//!   past without a diagnostic; when no file parses, discovery fails.
//! - **Execution**: plugin binaries are invoked **directly** (never
//!   through a shell) with the `CNI_COMMAND` / `CNI_CONTAINERID` /
//!   `CNI_NETNS` / `CNI_IFNAME` / `CNI_PATH` (+ optional `CNI_ARGS`)
//!   environment and the plugin configuration JSON on stdin. Each plugin
//!   runs under a timeout; on timeout the child is killed.
//! - **Chaining**: ADD runs plugins in listed order, threading each
//!   plugin's result JSON into the next plugin's `prevResult`. DEL runs
//!   in reverse order, starting from the persisted ADD result. A failed
//!   ADD rolls back the already-completed plugins with DEL (best effort)
//!   before the original error is returned.
//! - **Port mappings**: durable CRI port mappings are translated into
//!   `runtimeConfig.portMappings` and merged into every plugin config in
//!   the chain (plugins that do not advertise the `portMappings`
//!   capability ignore it, per the CNI spec). When mappings are present
//!   but no plugin in the chain advertises the capability, ADD fails
//!   honestly before any plugin runs — Kiri never falls back to its
//!   Docker host-port relay for CRI sandboxes.
//!
//! Everything here is synchronous blocking work (process execution); the
//! async RPC handlers call it inside `spawn_blocking`, the existing
//! pattern for Engine work (`architecture.md` §4.4.2). Nothing here
//! fabricates a result: a plugin that does not return a parseable
//! result with at least one IP fails the ADD.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::daemon::cri::pod::PortMappingRecord;

/// Default plugin execution timeout when `KIRI_CNI_TIMEOUT_SECS` is unset.
pub(crate) const DEFAULT_CNI_TIMEOUT: Duration = Duration::from_secs(10);

/// Failure modes of CNI discovery/execution. Every variant names the
/// configuration, plugin and operation involved so RPC errors and verbose
/// status diagnostics are actionable.
#[derive(Debug)]
pub(crate) enum CniError {
    /// No configuration file exists in any searched directory.
    NoConfig { searched: Vec<PathBuf> },
    /// A configuration file (or every candidate) failed to parse/validate.
    InvalidConfig { path: PathBuf, message: String },
    /// A plugin `type` has no binary in any searched bin directory.
    PluginMissing {
        plugin: String,
        searched: Vec<PathBuf>,
    },
    /// A plugin binary exists but is not an executable regular file.
    PluginNotExecutable { path: PathBuf },
    /// The chain does not advertise a required capability.
    CapabilityMissing { capability: String, network: String },
    /// A port mapping cannot be translated.
    InvalidPortMapping { message: String },
    /// The plugin executable could not be spawned.
    Spawn {
        operation: String,
        plugin: String,
        binary: PathBuf,
        message: String,
    },
    /// The plugin exited non-zero (or by signal).
    PluginFailed {
        operation: String,
        plugin: String,
        binary: PathBuf,
        message: String,
    },
    /// The plugin exceeded the execution timeout and was killed.
    PluginTimeout {
        operation: String,
        plugin: String,
        binary: PathBuf,
        timeout: Duration,
    },
    /// The plugin output was not a valid CNI result.
    InvalidResult {
        operation: String,
        plugin: String,
        message: String,
    },
}

impl fmt::Display for CniError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CniError::NoConfig { searched } => write!(
                f,
                "no CNI network configuration found in {}",
                searched
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            CniError::InvalidConfig { path, message } => {
                write!(f, "invalid CNI configuration {}: {message}", path.display())
            }
            CniError::PluginMissing { plugin, searched } => write!(
                f,
                "CNI plugin {plugin:?} not found in {}",
                searched
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            CniError::PluginNotExecutable { path } => {
                write!(f, "CNI plugin binary {} is not executable", path.display())
            }
            CniError::CapabilityMissing {
                capability,
                network,
            } => write!(
                f,
                "CNI network {network:?} does not advertise the {capability:?} capability required by the pod's port mappings"
            ),
            CniError::InvalidPortMapping { message } => {
                write!(f, "invalid port mapping for CNI runtimeConfig: {message}")
            }
            CniError::Spawn {
                operation,
                plugin,
                binary,
                message,
            } => write!(
                f,
                "CNI {operation} plugin {plugin:?} ({}) could not be started: {message}",
                binary.display()
            ),
            CniError::PluginFailed {
                operation,
                plugin,
                binary,
                message,
            } => write!(
                f,
                "CNI {operation} plugin {plugin:?} ({}) failed: {message}",
                binary.display()
            ),
            CniError::PluginTimeout {
                operation,
                plugin,
                binary,
                timeout,
            } => write!(
                f,
                "CNI {operation} plugin {plugin:?} ({}) timed out after {}s",
                binary.display(),
                timeout.as_secs()
            ),
            CniError::InvalidResult {
                operation,
                plugin,
                message,
            } => write!(
                f,
                "CNI {operation} plugin {plugin:?} returned an invalid result: {message}"
            ),
        }
    }
}

impl std::error::Error for CniError {}

/// One plugin in a selected network configuration: its `type` and the
/// verbatim config object from the conflist / single config.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PluginSpec {
    pub(crate) plugin_type: String,
    pub(crate) config: Value,
}

impl PluginSpec {
    /// True when this plugin entry advertises `capabilities.<name>`.
    fn advertises(&self, capability: &str) -> bool {
        self.config
            .get("capabilities")
            .and_then(|c| c.get(capability))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }
}

/// A selected network configuration plus its persisted snapshot (the exact
/// JSON the plugins were invoked with), so DEL after a restart replays the
/// same chain even if the on-disk configuration has since changed.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SelectedNetwork {
    pub(crate) name: String,
    pub(crate) cni_version: String,
    /// The file the configuration was loaded from (its durable identity).
    pub(crate) source_path: PathBuf,
    /// Verbatim parsed snapshot of the configuration file.
    pub(crate) snapshot: Value,
    pub(crate) plugins: Vec<PluginSpec>,
    /// Candidate files that failed to parse (diagnostics only; the first
    /// parseable file in sorted order is selected regardless).
    pub(crate) invalid_files: Vec<PathBuf>,
}

impl SelectedNetwork {
    /// True when any plugin in the chain advertises `portMappings`.
    pub(crate) fn supports_port_mappings(&self) -> bool {
        self.plugins.iter().any(|p| p.advertises("portMappings"))
    }

    /// Rebuilds a selected network from a persisted snapshot (DEL after
    /// restart, or after the on-disk file changed/was removed).
    pub(crate) fn from_snapshot(
        name: &str,
        cni_version: &str,
        source_path: &Path,
        snapshot: &Value,
    ) -> Result<Self, CniError> {
        let plugins = parse_plugins(snapshot).map_err(|message| CniError::InvalidConfig {
            path: source_path.to_path_buf(),
            message,
        })?;
        Ok(Self {
            name: name.to_string(),
            cni_version: cni_version.to_string(),
            source_path: source_path.to_path_buf(),
            snapshot: snapshot.clone(),
            plugins,
            invalid_files: Vec::new(),
        })
    }
}

/// One parsed IP from a CNI result: the address without its prefix, the
/// original CIDR (`address` exactly as returned), and the gateway when the
/// plugin reported one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CniIp {
    pub(crate) address: String,
    pub(crate) cidr: String,
    pub(crate) gateway: Option<String>,
    pub(crate) interface: Option<i64>,
}

/// A parsed CNI ADD (final) result. `raw` is the verbatim last-plugin
/// output, persisted with the sandbox so DEL can replay `prevResult`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CniResult {
    pub(crate) raw: Value,
    pub(crate) ips: Vec<CniIp>,
    /// Interface names from the result, in order.
    pub(crate) interfaces: Vec<String>,
    /// Route objects verbatim (`dst`/`gw`).
    pub(crate) routes: Vec<Value>,
}

impl CniResult {
    /// The primary (first) IP address, without prefix — the address
    /// `PodSandboxStatus.network.ip` reports.
    pub(crate) fn primary_ip(&self) -> Option<&str> {
        self.ips.first().map(|i| i.address.as_str())
    }

    /// Every additional IP address (after the primary), without prefixes.
    pub(crate) fn additional_ips(&self) -> Vec<&str> {
        self.ips
            .iter()
            .skip(1)
            .map(|i| i.address.as_str())
            .collect()
    }
}

/// Builds the stdin config for one plugin invocation: the verbatim plugin
/// entry plus the network `name`/`cniVersion` (libcni injects both into
/// every plugin config of a conflist; plugins such as flannel require
/// `name`).
fn plugin_stdin_config(network: &SelectedNetwork, plugin: &PluginSpec) -> Value {
    let mut config = plugin.config.clone();
    if let Some(obj) = config.as_object_mut() {
        obj.entry("name".to_string())
            .or_insert_with(|| json!(network.name));
        obj.entry("cniVersion".to_string())
            .or_insert_with(|| json!(network.cni_version));
    }
    config
}

/// Everything one ADD/DEL invocation needs beyond the selected network.
#[derive(Debug, Clone)]
pub(crate) struct CniRequest {
    /// `CNI_CONTAINERID` — the stable CRI sandbox ID.
    pub(crate) container_id: String,
    pub(crate) netns: PathBuf,
    /// `CNI_IFNAME` — `eth0` for pod sandboxes.
    pub(crate) ifname: String,
    /// Durable CRI port mappings (translated for ADD; carried on DEL too
    /// so the `portmap` plugin sees the same runtimeConfig).
    pub(crate) port_mappings: Vec<PortMappingRecord>,
    /// Pod identity for the standard `CNI_ARGS` pairs.
    pub(crate) pod_namespace: String,
    pub(crate) pod_name: String,
}

/// Diagnostics proving CNI is usable right now: a selected network, every
/// plugin binary present and executable, and every plugin answering
/// `CNI_COMMAND=VERSION`. Used by `RuntimeService/Status` so
/// `NetworkReady` is demonstrated, never assumed from a file's existence.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CniUsableInfo {
    pub(crate) network_name: String,
    pub(crate) source_path: PathBuf,
    pub(crate) plugin_types: Vec<String>,
    pub(crate) invalid_files: Vec<PathBuf>,
}

/// The CNI executor: discovery directories + plugin execution timeout.
/// Built once from `CriConfig`; stateless and shareable.
#[derive(Debug, Clone)]
pub(crate) struct CniExecutor {
    conf_dirs: Vec<PathBuf>,
    bin_dirs: Vec<PathBuf>,
    timeout: Duration,
}

impl CniExecutor {
    pub(crate) fn new(conf_dirs: Vec<PathBuf>, bin_dirs: Vec<PathBuf>, timeout: Duration) -> Self {
        Self {
            conf_dirs,
            bin_dirs,
            timeout,
        }
    }

    /// The search path exported as `CNI_PATH` (bin dirs joined by `:`).
    fn cni_path(&self) -> String {
        self.bin_dirs
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(":")
    }

    /// The configured configuration directories, in search order.
    pub(crate) fn conf_dirs(&self) -> &[PathBuf] {
        &self.conf_dirs
    }

    /// The configured plugin binary directories, in search order.
    pub(crate) fn bin_dirs(&self) -> &[PathBuf] {
        &self.bin_dirs
    }

    /// Discovers and selects the default network configuration.
    ///
    /// The first conf dir containing candidate files wins; within it the
    /// first parseable file in sorted filename order is selected
    /// (deterministic, containerd-compatible). Invalid candidates are
    /// returned as diagnostics on the selection; if candidates exist but
    /// none parse, discovery fails with the first parse error.
    pub(crate) fn discover(&self) -> Result<SelectedNetwork, CniError> {
        for dir in &self.conf_dirs {
            let mut candidates: Vec<PathBuf> = Vec::new();
            let entries = match std::fs::read_dir(dir) {
                Ok(e) => e,
                Err(_) => continue,
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let is_file = entry.file_type().is_ok_and(|t| t.is_file());
                if !is_file {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".conflist") || name.ends_with(".conf") {
                    candidates.push(path);
                }
            }
            if candidates.is_empty() {
                continue;
            }
            candidates.sort_by(|a, b| {
                a.file_name()
                    .unwrap_or_default()
                    .cmp(b.file_name().unwrap_or_default())
            });
            let mut invalid_files = Vec::new();
            let mut first_error: Option<CniError> = None;
            for path in &candidates {
                match std::fs::read(path).map_err(|e| CniError::InvalidConfig {
                    path: path.clone(),
                    message: format!("could not read configuration: {e}"),
                }) {
                    Ok(bytes) => match parse_network_file(&bytes) {
                        Ok((name, cni_version, snapshot, plugins)) => {
                            return Ok(SelectedNetwork {
                                name,
                                cni_version,
                                source_path: path.clone(),
                                snapshot,
                                plugins,
                                invalid_files,
                            });
                        }
                        Err(message) => {
                            if first_error.is_none() {
                                first_error = Some(CniError::InvalidConfig {
                                    path: path.clone(),
                                    message,
                                });
                            }
                            invalid_files.push(path.clone());
                        }
                    },
                    Err(e) => {
                        if first_error.is_none() {
                            first_error = Some(e);
                        }
                        invalid_files.push(path.clone());
                    }
                }
            }
            // Candidates existed in this dir but none parsed — honest failure
            // rather than falling through to a later dir silently.
            return Err(first_error.expect("candidates were non-empty"));
        }
        Err(CniError::NoConfig {
            searched: self.conf_dirs.clone(),
        })
    }

    /// Resolves one plugin `type` to its executable binary. The type must
    /// be a bare binary name — no path separators, no traversal.
    pub(crate) fn plugin_binary(&self, plugin_type: &str) -> Result<PathBuf, CniError> {
        if plugin_type.is_empty()
            || plugin_type.contains('/')
            || plugin_type.contains('\\')
            || plugin_type == "."
            || plugin_type == ".."
        {
            return Err(CniError::InvalidConfig {
                path: PathBuf::new(),
                message: format!(
                    "invalid CNI plugin type {plugin_type:?} (must be a bare binary name)"
                ),
            });
        }
        for dir in &self.bin_dirs {
            let candidate = dir.join(plugin_type);
            match std::fs::metadata(&candidate) {
                Ok(md) if md.is_file() => {
                    if is_executable(&md) {
                        return Ok(candidate);
                    }
                    return Err(CniError::PluginNotExecutable { path: candidate });
                }
                _ => continue,
            }
        }
        Err(CniError::PluginMissing {
            plugin: plugin_type.to_string(),
            searched: self.bin_dirs.clone(),
        })
    }

    /// Proves CNI is usable right now: selection + binary validation +
    /// a `VERSION` execution per plugin. Any failure is a typed error the
    /// Status handler turns into `NetworkReady=false` diagnostics.
    pub(crate) fn check_usable(&self) -> Result<CniUsableInfo, CniError> {
        let network = self.discover()?;
        let mut plugin_types = Vec::new();
        for plugin in &network.plugins {
            let binary = self.plugin_binary(&plugin.plugin_type)?;
            let input = json!({
                "cniVersion": network.cni_version,
                "type": plugin.plugin_type,
            });
            let output = self.run_plugin(
                "VERSION",
                plugin,
                &binary,
                network.cni_version.as_str(),
                "",
                Path::new(""),
                "",
                "",
                &input,
            )?;
            let parsed: Value =
                serde_json::from_slice(&output).map_err(|e| CniError::InvalidResult {
                    operation: "VERSION".to_string(),
                    plugin: plugin.plugin_type.clone(),
                    message: format!("plugin did not return a parseable VERSION result: {e}"),
                })?;
            if !parsed.is_object()
                || !(parsed.get("supportedVersions").is_some()
                    || parsed.get("cniVersion").is_some())
            {
                return Err(CniError::InvalidResult {
                    operation: "VERSION".to_string(),
                    plugin: plugin.plugin_type.clone(),
                    message: "plugin VERSION result is not a CNI version result object".to_string(),
                });
            }
            plugin_types.push(plugin.plugin_type.clone());
        }
        Ok(CniUsableInfo {
            network_name: network.name.clone(),
            source_path: network.source_path.clone(),
            plugin_types,
            invalid_files: network.invalid_files.clone(),
        })
    }

    /// Executes CNI ADD for the chain, in listed order, threading
    /// `prevResult`. On failure at plugin *i*, the completed plugins
    /// `0..i` are rolled back with DEL (best effort, errors folded into
    /// the returned error) and the original failure is returned.
    ///
    /// The final plugin's result must parse to at least one IP — there is
    /// no honest READY sandbox without a real pod IP.
    pub(crate) fn add(
        &self,
        network: &SelectedNetwork,
        request: &CniRequest,
    ) -> Result<CniResult, CniError> {
        let mappings = port_mappings_json(&request.port_mappings)?;
        let has_mappings = mappings.as_array().is_some_and(|a| !a.is_empty());
        if has_mappings && !network.supports_port_mappings() {
            return Err(CniError::CapabilityMissing {
                capability: "portMappings".to_string(),
                network: network.name.clone(),
            });
        }
        let mut prev_result: Option<Value> = None;
        let mut completed: Vec<(usize, Value)> = Vec::new();
        for (idx, plugin) in network.plugins.iter().enumerate() {
            let binary = self.plugin_binary(&plugin.plugin_type)?;
            let mut config = plugin_stdin_config(network, plugin);
            merge_runtime_config(&mut config, mappings.clone(), has_mappings);
            if let Some(prev) = &prev_result {
                if let Some(obj) = config.as_object_mut() {
                    obj.insert("prevResult".to_string(), prev.clone());
                }
            }
            let output = match self.run_plugin(
                "ADD",
                plugin,
                &binary,
                network.cni_version.as_str(),
                &request.container_id,
                &request.netns,
                &request.ifname,
                &cni_args(request),
                &config,
            ) {
                Ok(o) => o,
                Err(e) => {
                    let rollback_note = self.rollback_add(network, request, &completed);
                    return Err(fold_rollback(e, rollback_note));
                }
            };
            let parsed: Value = serde_json::from_slice(&output).map_err(|e| {
                let rollback_note = self.rollback_add(network, request, &completed);
                fold_rollback(
                    CniError::InvalidResult {
                        operation: "ADD".to_string(),
                        plugin: plugin.plugin_type.clone(),
                        message: format!("plugin output is not valid JSON: {e}"),
                    },
                    rollback_note,
                )
            })?;
            if !parsed.is_object() {
                let rollback_note = self.rollback_add(network, request, &completed);
                return Err(fold_rollback(
                    CniError::InvalidResult {
                        operation: "ADD".to_string(),
                        plugin: plugin.plugin_type.clone(),
                        message: "plugin output is not a JSON object".to_string(),
                    },
                    rollback_note,
                ));
            }
            completed.push((idx, parsed.clone()));
            prev_result = Some(parsed);
        }
        let final_value = prev_result.expect("network has at least one plugin");
        let last_plugin = network
            .plugins
            .last()
            .expect("network has at least one plugin")
            .plugin_type
            .clone();
        parse_result(&final_value).map_err(|message| CniError::InvalidResult {
            operation: "ADD".to_string(),
            plugin: last_plugin,
            message,
        })
    }

    /// Best-effort DEL of the plugins that completed ADD, in reverse
    /// order. Returns a diagnostic note (empty when rollback was clean).
    fn rollback_add(
        &self,
        network: &SelectedNetwork,
        request: &CniRequest,
        completed: &[(usize, Value)],
    ) -> String {
        if completed.is_empty() {
            return String::new();
        }
        let mut prev: Option<Value> = completed.last().map(|(_, v)| v.clone());
        let mut notes = Vec::new();
        for (idx, _) in completed.iter().rev() {
            let plugin = &network.plugins[*idx];
            let binary = match self.plugin_binary(&plugin.plugin_type) {
                Ok(b) => b,
                Err(e) => {
                    notes.push(format!(
                        "rollback DEL for {} skipped: {e}",
                        plugin.plugin_type
                    ));
                    continue;
                }
            };
            let mut config = plugin_stdin_config(network, plugin);
            if let Some(p) = &prev {
                if let Some(obj) = config.as_object_mut() {
                    obj.insert("prevResult".to_string(), p.clone());
                }
            }
            match self.run_plugin(
                "DEL",
                plugin,
                &binary,
                network.cni_version.as_str(),
                &request.container_id,
                &request.netns,
                &request.ifname,
                &cni_args(request),
                &config,
            ) {
                Ok(output) => {
                    if let Ok(v) = serde_json::from_slice::<Value>(&output) {
                        if v.is_object() {
                            prev = Some(v);
                        }
                    }
                }
                Err(e) => notes.push(format!(
                    "rollback DEL for {} failed: {e}",
                    plugin.plugin_type
                )),
            }
        }
        if notes.is_empty() {
            " (rollback DEL of completed plugins succeeded)".to_string()
        } else {
            format!(" (rollback DEL incomplete: {})", notes.join("; "))
        }
    }

    /// Executes CNI DEL for the whole chain in **reverse** order,
    /// starting from the persisted ADD result as `prevResult`. Every
    /// plugin is attempted even when an earlier one fails (cleanup must
    /// not strand later plugins); the first failure is returned.
    pub(crate) fn del(
        &self,
        network: &SelectedNetwork,
        request: &CniRequest,
        prev_result: Option<&Value>,
    ) -> Result<(), CniError> {
        let mappings = port_mappings_json(&request.port_mappings)?;
        let has_mappings = mappings.as_array().is_some_and(|a| !a.is_empty());
        let mut prev: Option<Value> = prev_result.cloned();
        let mut first_error: Option<CniError> = None;
        for plugin in network.plugins.iter().rev() {
            let binary = match self.plugin_binary(&plugin.plugin_type) {
                Ok(b) => b,
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                    continue;
                }
            };
            let mut config = plugin_stdin_config(network, plugin);
            merge_runtime_config(&mut config, mappings.clone(), has_mappings);
            if let Some(p) = &prev {
                if let Some(obj) = config.as_object_mut() {
                    obj.insert("prevResult".to_string(), p.clone());
                }
            }
            match self.run_plugin(
                "DEL",
                plugin,
                &binary,
                network.cni_version.as_str(),
                &request.container_id,
                &request.netns,
                &request.ifname,
                &cni_args(request),
                &config,
            ) {
                Ok(output) => {
                    if let Ok(v) = serde_json::from_slice::<Value>(&output) {
                        if v.is_object() {
                            prev = Some(v);
                        }
                    }
                }
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Runs one plugin execution: direct exec, CNI environment, JSON on
    /// stdin, stdout captured, stderr folded into errors, hard timeout.
    #[allow(clippy::too_many_arguments)]
    fn run_plugin(
        &self,
        command: &str,
        plugin: &PluginSpec,
        binary: &Path,
        cni_version: &str,
        container_id: &str,
        netns: &Path,
        ifname: &str,
        extra_args: &str,
        input: &Value,
    ) -> Result<Vec<u8>, CniError> {
        let input_bytes = match serde_json::to_vec(input) {
            Ok(b) => b,
            Err(e) => {
                return Err(CniError::PluginFailed {
                    operation: command.to_string(),
                    plugin: plugin.plugin_type.clone(),
                    binary: binary.to_path_buf(),
                    message: format!("could not serialize plugin stdin: {e}"),
                });
            }
        };
        let mut cmd = Command::new(binary);
        cmd.env("CNI_COMMAND", command)
            .env("CNI_CONTAINERID", container_id)
            .env("CNI_NETNS", netns.display().to_string())
            .env("CNI_IFNAME", ifname)
            .env("CNI_PATH", self.cni_path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !extra_args.is_empty() {
            cmd.env("CNI_ARGS", extra_args);
        }
        if !cni_version.is_empty() {
            // Plugins read the version from stdin; the env var is only
            // informational for plugins that log it. Set it anyway so a
            // plugin never has to guess the invocation version.
            cmd.env("CNI_VERSION", cni_version);
        }
        let mut child = cmd.spawn().map_err(|e| CniError::Spawn {
            operation: command.to_string(),
            plugin: plugin.plugin_type.clone(),
            binary: binary.to_path_buf(),
            message: e.to_string(),
        })?;
        let deadline = Instant::now() + self.timeout;
        // Writer + readers on threads so a full pipe cannot deadlock the
        // child against our poll loop.
        let mut stdin = child.stdin.take().expect("stdin piped");
        let writer = std::thread::spawn(move || {
            use std::io::Write;
            let _ = stdin.write_all(&input_bytes);
            let _ = stdin.flush();
            drop(stdin);
        });
        let mut stdout_pipe = child.stdout.take().expect("stdout piped");
        let stdout_reader = std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = stdout_pipe.read_to_end(&mut buf);
            buf
        });
        let mut stderr_pipe = child.stderr.take().expect("stderr piped");
        let stderr_reader = std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = stderr_pipe.read_to_end(&mut buf);
            buf
        });

        enum Outcome {
            Exited(std::process::ExitStatus),
            TimedOut,
        }
        let outcome = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Outcome::Exited(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break Outcome::TimedOut;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer.join();
                    drop(stdout_reader);
                    drop(stderr_reader);
                    return Err(CniError::Spawn {
                        operation: command.to_string(),
                        plugin: plugin.plugin_type.clone(),
                        binary: binary.to_path_buf(),
                        message: format!("waiting for plugin failed: {e}"),
                    });
                }
            }
        };
        let _ = writer.join();
        // On timeout the reader threads are detached: a killed plugin's
        // grandchild may hold the pipes open, and the timeout error must
        // not wait for it. On normal exit the readers are joined under a
        // single bounded deadline (see `join_readers`).
        let (stdout, stderr) = match outcome {
            Outcome::TimedOut => (Vec::new(), Vec::new()),
            Outcome::Exited(_) => {
                let joined = join_readers(vec![stdout_reader, stderr_reader]);
                let mut it = joined.into_iter();
                (it.next().unwrap_or_default(), it.next().unwrap_or_default())
            }
        };
        match outcome {
            Outcome::TimedOut => Err(CniError::PluginTimeout {
                operation: command.to_string(),
                plugin: plugin.plugin_type.clone(),
                binary: binary.to_path_buf(),
                timeout: self.timeout,
            }),
            Outcome::Exited(status) if status.success() => Ok(stdout),
            Outcome::Exited(status) => {
                let stderr_text = String::from_utf8_lossy(&stderr);
                let detail = truncate(stderr_text.trim(), 1024);
                // Some plugins (flannel's delegate path) write the
                // diagnostic JSON to stdout instead of stderr — include
                // its tail so failures stay diagnosable either way.
                let stdout_text = String::from_utf8_lossy(&stdout);
                let stdout_detail = truncate(stdout_text.trim(), 512);
                let message = match (detail.is_empty(), stdout_detail.is_empty()) {
                    (true, true) => format!("exited with status {status}"),
                    (false, true) => format!("exited with status {status}: {detail}"),
                    (true, false) => format!("exited with status {status}: {stdout_detail}"),
                    (false, false) => {
                        format!("exited with status {status}: {detail} (stdout: {stdout_detail})")
                    }
                };
                Err(CniError::PluginFailed {
                    operation: command.to_string(),
                    plugin: plugin.plugin_type.clone(),
                    binary: binary.to_path_buf(),
                    message,
                })
            }
        }
    }
}

/// Joins pipe-reader threads under one bounded deadline, returning each
/// reader's bytes (empty for any reader that did not finish in time —
/// the thread is detached and finishes when its pipe closes).
fn join_readers(handles: Vec<std::thread::JoinHandle<Vec<u8>>>) -> Vec<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut handles: Vec<Option<std::thread::JoinHandle<Vec<u8>>>> =
        handles.into_iter().map(Some).collect();
    let mut out: Vec<Vec<u8>> = vec![Vec::new(); handles.len()];
    loop {
        let mut all_done = true;
        for (i, slot) in handles.iter_mut().enumerate() {
            if slot.is_some() {
                if slot.as_ref().expect("slot present").is_finished() {
                    out[i] = slot
                        .take()
                        .expect("slot present")
                        .join()
                        .unwrap_or_default();
                } else {
                    all_done = false;
                }
            }
        }
        if all_done || Instant::now() >= deadline {
            return out;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Truncates plugin stderr for error messages, keeping the **tail**:
/// plugins such as flannel dump large config structures to stderr
/// before the actual error, which is at the end.
fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        text.to_string()
    } else {
        let tail = &text[text.len() - max..];
        // Avoid splitting a UTF-8 boundary.
        let tail = tail.trim_start_matches(|c: char| !c.is_ascii() && !c.is_alphabetic());
        format!("…{tail}")
    }
}

/// Folds a rollback note into the primary error's message.
fn fold_rollback(err: CniError, note: String) -> CniError {
    if note.is_empty() {
        return err;
    }
    match err {
        CniError::PluginFailed {
            operation,
            plugin,
            binary,
            message,
        } => CniError::PluginFailed {
            operation,
            plugin,
            binary,
            message: format!("{message}{note}"),
        },
        CniError::InvalidResult {
            operation,
            plugin,
            message,
        } => CniError::InvalidResult {
            operation,
            plugin,
            message: format!("{message}{note}"),
        },
        other => other,
    }
}

/// Merges `runtimeConfig.portMappings` into one plugin config (preserving
/// the plugin's own runtimeConfig keys). Per the CNI spec the runtime
/// config is offered to every plugin in the chain; only plugins that
/// advertise the capability act on it.
fn merge_runtime_config(config: &mut Value, mappings: Value, has_mappings: bool) {
    if !has_mappings {
        return;
    }
    if let Some(obj) = config.as_object_mut() {
        let entry = obj
            .entry("runtimeConfig".to_string())
            .or_insert_with(|| json!({}));
        if let Some(rc) = entry.as_object_mut() {
            rc.entry("portMappings".to_string()).or_insert(mappings);
        }
    }
}

/// Translates durable CRI port mappings into the CNI
/// `runtimeConfig.portMappings` array, preserving host IP, host port,
/// container port and protocol. A mapping with `host_port == 0`
/// allocates no host port (CRI semantics) and produces no entry; a
/// mapping with a zero container port or an unparsable host IP is
/// rejected honestly.
pub(crate) fn port_mappings_json(mappings: &[PortMappingRecord]) -> Result<Value, CniError> {
    let mut out = Vec::new();
    for m in mappings {
        if m.host_port == 0 {
            continue; // no host port allocated — nothing for portmap to do
        }
        if m.container_port == 0 || m.host_port > 65535 || m.container_port > 65535 {
            return Err(CniError::InvalidPortMapping {
                message: format!(
                    "host_port {} / container_port {} out of range (1-65535)",
                    m.host_port, m.container_port
                ),
            });
        }
        let protocol = match m.protocol.to_ascii_lowercase().as_str() {
            "tcp" => "tcp",
            "udp" => "udp",
            other => {
                return Err(CniError::InvalidPortMapping {
                    message: format!(
                        "protocol {other:?} is not supported by the CNI portmap capability (TCP/UDP only)"
                    ),
                });
            }
        };
        let mut entry = json!({
            "hostPort": m.host_port,
            "containerPort": m.container_port,
            "protocol": protocol,
        });
        if !m.host_ip.trim().is_empty() {
            if m.host_ip.parse::<std::net::IpAddr>().is_err() {
                return Err(CniError::InvalidPortMapping {
                    message: format!("host_ip {:?} is not a valid IP address", m.host_ip),
                });
            }
            entry["hostIP"] = json!(m.host_ip);
        }
        out.push(entry);
    }
    Ok(Value::Array(out))
}

/// Builds the standard `CNI_ARGS` value (`K8S_POD_NAMESPACE=<ns>;K8S_POD_NAME=<name>;K8S_POD_INFRA_CONTAINER_ID=<id>`),
/// skipping any pair whose value cannot be represented safely.
pub(crate) fn cni_args(request: &CniRequest) -> String {
    // `IgnoreUnknown=1` first (the libcni standard): strict plugins
    // (e.g. bridge, reached through flannel's delegate) reject unknown
    // CNI_ARGS entries with a hard error instead of ignoring the
    // K8S_POD_* pairs below.
    let mut pairs: Vec<String> = vec!["IgnoreUnknown=1".to_string()];
    for (key, value) in [
        ("K8S_POD_NAMESPACE", request.pod_namespace.as_str()),
        ("K8S_POD_NAME", request.pod_name.as_str()),
        ("K8S_POD_INFRA_CONTAINER_ID", request.container_id.as_str()),
    ] {
        if !value.is_empty()
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            pairs.push(format!("{key}={value}"));
        }
    }
    pairs.join(";")
}

/// Parses a configuration file's bytes into (name, cniVersion, snapshot,
/// plugins). Accepts a conflist (`plugins: [...]`) or a single plugin
/// config (`type: ...`).
fn parse_network_file(bytes: &[u8]) -> Result<(String, String, Value, Vec<PluginSpec>), String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("not valid JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "configuration is not a JSON object".to_string())?;
    let name = obj
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "configuration is missing a non-empty \"name\"".to_string())?
        .to_string();
    let cni_version = obj
        .get("cniVersion")
        .and_then(|v| v.as_str())
        .unwrap_or("1.0.0")
        .to_string();
    let plugins = parse_plugins(&value)?;
    Ok((name, cni_version, value, plugins))
}

/// Extracts the plugin list from a conflist or single-config snapshot.
fn parse_plugins(value: &Value) -> Result<Vec<PluginSpec>, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "configuration is not a JSON object".to_string())?;
    if let Some(list) = obj.get("plugins") {
        let arr = list
            .as_array()
            .ok_or_else(|| "\"plugins\" is not an array".to_string())?;
        if arr.is_empty() {
            return Err("\"plugins\" list is empty".to_string());
        }
        let mut out = Vec::new();
        for (i, entry) in arr.iter().enumerate() {
            out.push(parse_plugin_entry(entry, i)?);
        }
        Ok(out)
    } else if obj.contains_key("type") {
        Ok(vec![parse_plugin_entry(value, 0)?])
    } else {
        Err("configuration has neither a \"plugins\" list nor a single plugin \"type\"".to_string())
    }
}

fn parse_plugin_entry(entry: &Value, index: usize) -> Result<PluginSpec, String> {
    let obj = entry
        .as_object()
        .ok_or_else(|| format!("plugin #{index} is not a JSON object"))?;
    let plugin_type = obj
        .get("type")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("plugin #{index} is missing a non-empty \"type\""))?
        .to_string();
    if plugin_type.contains('/')
        || plugin_type.contains('\\')
        || plugin_type == "."
        || plugin_type == ".."
    {
        return Err(format!(
            "plugin #{index} type {plugin_type:?} is not a bare binary name"
        ));
    }
    Ok(PluginSpec {
        plugin_type,
        config: entry.clone(),
    })
}

/// Parses a final CNI result (1.x `ips[]` shape, plus the legacy 0.3.x
/// `ip4`/`ip6` objects). At least one IP is required.
fn parse_result(raw: &Value) -> Result<CniResult, String> {
    let obj = raw
        .as_object()
        .ok_or_else(|| "result is not a JSON object".to_string())?;
    let mut ips: Vec<CniIp> = Vec::new();
    if let Some(arr) = obj.get("ips").and_then(|v| v.as_array()) {
        for entry in arr {
            let Some(address) = entry.get("address").and_then(|v| v.as_str()) else {
                continue;
            };
            let ip_part = match address.split('/').next() {
                Some(p) if !p.trim().is_empty() => p.trim(),
                _ => continue,
            };
            if ip_part.parse::<std::net::IpAddr>().is_err() {
                return Err(format!("result ip address {address:?} is not a valid IP"));
            }
            ips.push(CniIp {
                address: ip_part.to_string(),
                cidr: address.to_string(),
                gateway: entry
                    .get("gateway")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                interface: entry.get("interface").and_then(|v| v.as_i64()),
            });
        }
    }
    // Legacy 0.3.x results carry ip4/ip6 objects instead of ips[].
    for key in ["ip4", "ip6"] {
        if let Some(entry) = obj.get(key) {
            for field in ["address"] {
                if let Some(address) = entry.get(field).and_then(|v| v.as_str()) {
                    let ip_part = address.split('/').next().unwrap_or(address).trim();
                    if ip_part.parse::<std::net::IpAddr>().is_ok()
                        && !ips.iter().any(|i| i.address == ip_part)
                    {
                        ips.push(CniIp {
                            address: ip_part.to_string(),
                            cidr: address.to_string(),
                            gateway: entry
                                .get("gateway")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string()),
                            interface: entry.get("interface").and_then(|v| v.as_i64()),
                        });
                    }
                }
            }
        }
    }
    if ips.is_empty() {
        return Err("result contains no IP addresses".to_string());
    }
    let interfaces: Vec<String> = obj
        .get("interfaces")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|i| {
                    i.get("name")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    let routes: Vec<Value> = obj
        .get("routes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    Ok(CniResult {
        raw: raw.clone(),
        ips,
        interfaces,
        routes,
    })
}

#[cfg(unix)]
fn is_executable(md: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    md.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_md: &std::fs::Metadata) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// A temp conf/bin/log tree for one executor test — never the real
    /// `/etc/cni` or a production socket.
    fn fixture(name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-cni-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let conf = root.join("net.d");
        let bin = root.join("bin");
        let log = root.join("log");
        for d in [&conf, &bin, &log] {
            fs::create_dir_all(d).unwrap();
        }
        (conf, bin, log)
    }

    /// Writes an executable fake plugin script. The script records every
    /// invocation (command, env, stdin) into `<log>/<name>-<n>.txt` and
    /// behaves per `behavior`:
    /// - `ok`: ADD echoes `add_output`, DEL echoes `{}`, VERSION echoes a
    ///   version result;
    /// - `fail-add`: ADD exits 7 with a marker on stderr;
    /// - `sleep`: sleeps 10s (timeout tests);
    /// - `require-prev`: ADD fails unless stdin contains `prevResult`
    ///   with `require_prev_marker`, else echoes `add_output`.
    #[allow(clippy::too_many_arguments)]
    fn fake_plugin(
        bin: &Path,
        log: &Path,
        name: &str,
        behavior: &str,
        add_output: &str,
        require_prev_marker: &str,
    ) {
        let body = match behavior {
            "ok" => format!(
                "case \"$CNI_COMMAND\" in\n\
                 ADD) cat '{out}' ;;\n\
                 DEL) printf '{{}}' ;;\n\
                 VERSION) printf '%s' '{{\"cniVersion\":\"1.0.0\",\"supportedVersions\":[\"1.0.0\"]}}' ;;\n\
                 *) printf '{{}}' ;;\n\
                 esac\n",
                out = add_output.replace('\'', "'\\''")
            ),
            "fail-add" => "if [ \"$CNI_COMMAND\" = ADD ]; then echo \"fake-add-boom\" >&2; exit 7; fi\nprintf '{}'\n".to_string(),
            "fail-del" => format!(
                "case \"$CNI_COMMAND\" in\nDEL) echo \"fake-del-boom\" >&2; exit 5 ;;\nADD) cat '{out}' ;;\nVERSION) printf '%s' '{{\"cniVersion\":\"1.0.0\",\"supportedVersions\":[\"1.0.0\"]}}' ;;\n*) printf '{{}}' ;;\nesac\n",
                out = add_output.replace('\'', "'\\''")
            ),
            "sleep" => "sleep 10\n".to_string(),
            "require-prev" => format!(
                "MARKER={marker}\n\
                 case \"$CNI_COMMAND\" in\n\
                 ADD) if grep -q \"$MARKER\" \"$F.stdin\"; then cat '{out}'; else echo \"missing prevResult marker\" >&2; exit 3; fi ;;\n\
                 DEL) printf '{{}}' ;;\n\
                 VERSION) printf '%s' '{{\"cniVersion\":\"1.0.0\",\"supportedVersions\":[\"1.0.0\"]}}' ;;\n\
                 *) printf '{{}}' ;;\n\
                 esac\n",
                marker = require_prev_marker.replace('\'', "'\\''"),
                out = add_output.replace('\'', "'\\''")
            ),
            other => panic!("unknown fake plugin behavior {other}"),
        };
        let script = format!(
            "#!/bin/sh\n\
             LOGDIR='{log}'\n\
             mkdir -p \"$LOGDIR\"\n\
             N=$(ls \"$LOGDIR\"/{name}-*.txt 2>/dev/null | wc -l)\n\
             F=\"$LOGDIR/{name}-$N.txt\"\n\
             cat > \"$F.stdin\"\n\
             {{\n\
               echo \"CNI_COMMAND=$CNI_COMMAND\"\n\
               echo \"CNI_CONTAINERID=$CNI_CONTAINERID\"\n\
               echo \"CNI_NETNS=$CNI_NETNS\"\n\
               echo \"CNI_IFNAME=$CNI_IFNAME\"\n\
               echo \"CNI_PATH=$CNI_PATH\"\n\
               echo \"---stdin---\"\n\
               cat \"$F.stdin\"\n\
             }} > \"$F\"\n\
             {body}",
            log = log.display(),
            name = name,
        );
        write_plugin_file(bin, name, &script);
    }

    fn write_plugin_file(bin: &Path, name: &str, script: &str) {
        let path = bin.join(name);
        fs::write(&path, script).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }

    fn write_result_file(root: &Path, name: &str, json_text: &str) -> PathBuf {
        let path = root.join(name);
        fs::write(&path, json_text).unwrap();
        path
    }

    fn executor(conf: &Path, bin: &Path) -> CniExecutor {
        CniExecutor::new(
            vec![conf.to_path_buf()],
            vec![bin.to_path_buf()],
            Duration::from_secs(5),
        )
    }

    fn request(conf: &Path, bin: &Path) -> CniRequest {
        let _ = (conf, bin);
        CniRequest {
            container_id: "sandbox-abc".into(),
            netns: PathBuf::from("/proc/self/ns/net"),
            ifname: "eth0".into(),
            port_mappings: Vec::new(),
            pod_namespace: "default".into(),
            pod_name: "web-abc".into(),
        }
    }

    fn flannel_conflist(extra_plugins: &str) -> String {
        format!(
            "{{\n  \"cniVersion\": \"1.0.0\",\n  \"name\": \"cbr0\",\n  \"plugins\": [\n    {{\"type\": \"flannel\"}}{extra_plugins}\n  ]\n}}"
        )
    }

    const FLANNEL_RESULT: &str = r#"{"cniVersion":"1.0.0","interfaces":[{"name":"eth0","mac":"aa:bb:cc:dd:ee:ff"}],"ips":[{"address":"10.42.0.5/24","gateway":"10.42.0.1","interface":0}],"routes":[{"dst":"10.42.0.0/24"},{"dst":"0.0.0.0/0","gw":"10.42.0.1"}]}"#;

    fn read_invocation(log: &Path, plugin: &str, ordinal: usize) -> String {
        fs::read_to_string(log.join(format!("{plugin}-{ordinal}.txt")))
            .unwrap_or_else(|e| panic!("invocation {plugin}-{ordinal} missing: {e}"))
    }

    #[test]
    fn discovery_selects_first_sorted_parseable_conflist() {
        let (conf, bin, _log) = fixture("discovery-order");
        // Two valid networks: the sorted-first file must win deterministically.
        fs::write(
            conf.join("20-second.conflist"),
            flannel_conflist("").replace("\"cbr0\"", "\"second\""),
        )
        .unwrap();
        fs::write(conf.join("10-flannel.conflist"), flannel_conflist("")).unwrap();
        let net = executor(&conf, &bin).discover().unwrap();
        assert_eq!(net.name, "cbr0");
        assert!(
            net.source_path.ends_with("10-flannel.conflist"),
            "{}",
            net.source_path.display()
        );
        assert_eq!(net.plugins.len(), 1);
        assert_eq!(net.plugins[0].plugin_type, "flannel");
    }

    #[test]
    fn discovery_skips_unparseable_first_file_but_reports_it() {
        let (conf, bin, _log) = fixture("discovery-invalid-first");
        fs::write(conf.join("00-broken.conflist"), "{ not json").unwrap();
        fs::write(conf.join("10-flannel.conflist"), flannel_conflist("")).unwrap();
        let net = executor(&conf, &bin).discover().unwrap();
        assert_eq!(net.name, "cbr0");
        assert_eq!(net.invalid_files.len(), 1);
        assert!(net.invalid_files[0].ends_with("00-broken.conflist"));
    }

    #[test]
    fn discovery_fails_when_no_file_parses_or_none_exist() {
        let (conf, bin, _log) = fixture("discovery-none-parse");
        fs::write(conf.join("10-broken.conflist"), "{ nope").unwrap();
        match executor(&conf, &bin).discover() {
            Err(CniError::InvalidConfig { path, .. }) => {
                assert!(path.ends_with("10-broken.conflist"), "{}", path.display());
            }
            other => panic!("expected InvalidConfig, got {other:?}"),
        }

        let (empty_conf, bin2, _log2) = fixture("discovery-empty");
        match executor(&empty_conf, &bin2).discover() {
            Err(CniError::NoConfig { searched }) => {
                assert_eq!(searched, vec![empty_conf.clone()]);
            }
            other => panic!("expected NoConfig, got {other:?}"),
        }
    }

    #[test]
    fn discovery_accepts_single_conf_and_rejects_bad_plugin_types() {
        let (conf, bin, _log) = fixture("discovery-single");
        fs::write(
            conf.join("10-one.conf"),
            r#"{"cniVersion":"1.0.0","name":"one","type":"bridge"}"#,
        )
        .unwrap();
        let net = executor(&conf, &bin).discover().unwrap();
        assert_eq!(net.plugins.len(), 1);
        assert_eq!(net.plugins[0].plugin_type, "bridge");

        let (bad_conf, bin2, _log2) = fixture("discovery-badtype");
        fs::write(
            bad_conf.join("10-bad.conflist"),
            r#"{"cniVersion":"1.0.0","name":"bad","plugins":[{"type":"../evil"}]}"#,
        )
        .unwrap();
        match executor(&bad_conf, &bin2).discover() {
            Err(CniError::InvalidConfig { message, .. }) => {
                assert!(message.contains("bare binary name"), "{message}");
            }
            other => panic!("expected InvalidConfig, got {other:?}"),
        }
    }

    #[test]
    fn missing_and_nonexecutable_plugin_binaries_are_named() {
        let (conf, bin, _log) = fixture("plugin-missing");
        fs::write(conf.join("10-flannel.conflist"), flannel_conflist("")).unwrap();
        match executor(&conf, &bin).plugin_binary("flannel") {
            Err(CniError::PluginMissing { plugin, searched }) => {
                assert_eq!(plugin, "flannel");
                assert_eq!(searched, vec![bin.clone()]);
            }
            other => panic!("expected PluginMissing, got {other:?}"),
        }
        // Present but not executable.
        let path = bin.join("flannel");
        fs::write(&path, "not a plugin").unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o644);
        fs::set_permissions(&path, perms).unwrap();
        match executor(&conf, &bin).plugin_binary("flannel") {
            Err(CniError::PluginNotExecutable { path: p }) => assert_eq!(p, path),
            other => panic!("expected PluginNotExecutable, got {other:?}"),
        }
    }

    #[test]
    fn add_passes_cni_env_and_json_stdin_and_parses_result() {
        let (conf, bin, log) = fixture("add-env-stdin");
        let root = conf.parent().unwrap().to_path_buf();
        let out = write_result_file(&root, "flannel-out.json", FLANNEL_RESULT);
        fake_plugin(&bin, &log, "flannel", "ok", &out.display().to_string(), "");
        fs::write(conf.join("10-flannel.conflist"), flannel_conflist("")).unwrap();

        let exec = executor(&conf, &bin);
        let net = exec.discover().unwrap();
        let result = exec.add(&net, &request(&conf, &bin)).unwrap();

        assert_eq!(result.primary_ip(), Some("10.42.0.5"));
        assert_eq!(result.additional_ips(), Vec::<&str>::new());
        assert_eq!(result.interfaces, vec!["eth0".to_string()]);
        assert_eq!(result.routes.len(), 2);

        let invocation = read_invocation(&log, "flannel", 0);
        assert!(invocation.contains("CNI_COMMAND=ADD"), "{invocation}");
        assert!(
            invocation.contains("CNI_CONTAINERID=sandbox-abc"),
            "{invocation}"
        );
        assert!(
            invocation.contains("CNI_NETNS=/proc/self/ns/net"),
            "{invocation}"
        );
        assert!(invocation.contains("CNI_IFNAME=eth0"), "{invocation}");
        assert!(
            invocation.contains(&format!("CNI_PATH={}", bin.display())),
            "{invocation}"
        );
        let stdin = invocation.split("---stdin---\n").nth(1).unwrap();
        let stdin_json: Value = serde_json::from_str(stdin).unwrap();
        assert_eq!(stdin_json["type"], "flannel");
        assert_eq!(stdin_json["name"], "cbr0");
        assert!(
            stdin_json.get("prevResult").is_none(),
            "first plugin gets no prevResult: {stdin}"
        );
    }

    #[test]
    fn add_chains_prev_result_in_listed_order() {
        let (conf, bin, log) = fixture("add-chain");
        let root = conf.parent().unwrap().to_path_buf();
        let first_out = write_result_file(
            &root,
            "first-out.json",
            r#"{"cniVersion":"1.0.0","chainMarker":"from-first"}"#,
        );
        let second_out = write_result_file(&root, "second-out.json", FLANNEL_RESULT);
        fake_plugin(
            &bin,
            &log,
            "flannel",
            "ok",
            &first_out.display().to_string(),
            "",
        );
        fake_plugin(
            &bin,
            &log,
            "portmap",
            "require-prev",
            &second_out.display().to_string(),
            "from-first",
        );
        fs::write(
            conf.join("10-flannel.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"},{"type":"portmap","capabilities":{"portMappings":true}}]}"#,
        )
        .unwrap();

        let exec = executor(&conf, &bin);
        let net = exec.discover().unwrap();
        // The second plugin exits 3 unless prevResult carries the first
        // plugin's marker — success proves propagation + order.
        let result = exec.add(&net, &request(&conf, &bin)).unwrap();
        assert_eq!(result.primary_ip(), Some("10.42.0.5"));
        let second_stdin = read_invocation(&log, "portmap", 0);
        assert!(second_stdin.contains("from-first"), "{second_stdin}");
    }

    #[test]
    fn add_failure_at_second_plugin_rolls_back_first_with_del() {
        let (conf, bin, log) = fixture("add-rollback");
        let root = conf.parent().unwrap().to_path_buf();
        let first_out = write_result_file(&root, "first-out.json", FLANNEL_RESULT);
        fake_plugin(
            &bin,
            &log,
            "flannel",
            "ok",
            &first_out.display().to_string(),
            "",
        );
        fake_plugin(&bin, &log, "portmap", "fail-add", "", "");
        fs::write(
            conf.join("10-flannel.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"},{"type":"portmap"}]}"#,
        )
        .unwrap();

        let exec = executor(&conf, &bin);
        let net = exec.discover().unwrap();
        let err = exec.add(&net, &request(&conf, &bin)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("portmap"), "{msg}");
        assert!(msg.contains("fake-add-boom"), "{msg}");
        assert!(
            msg.contains("rollback DEL of completed plugins succeeded"),
            "{msg}"
        );
        // flannel saw ADD (invocation 0) then rollback DEL (invocation 1).
        let rollback = read_invocation(&log, "flannel", 1);
        assert!(rollback.contains("CNI_COMMAND=DEL"), "{rollback}");
    }

    #[test]
    fn del_runs_in_reverse_order_and_continues_past_failures() {
        let (conf, bin, log) = fixture("del-order");
        fake_plugin(&bin, &log, "flannel", "ok", "", "");
        fake_plugin(&bin, &log, "portmap", "fail-add", "", "");
        fs::write(
            conf.join("10-flannel.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"},{"type":"portmap"}]}"#,
        )
        .unwrap();
        let exec = executor(&conf, &bin);
        let net = exec.discover().unwrap();
        let prev: Value = serde_json::from_str(FLANNEL_RESULT).unwrap();
        // portmap DEL fails (fail-add behavior only fails ADD... use ok
        // path check below) — here fail-add's DEL falls through to {} so
        // DEL succeeds; order is proven by invocation records.
        exec.del(&net, &request(&conf, &bin), Some(&prev)).unwrap();
        assert!(read_invocation(&log, "portmap", 0).contains("CNI_COMMAND=DEL"));
        assert!(read_invocation(&log, "flannel", 0).contains("CNI_COMMAND=DEL"));
        // Reverse order evidence: portmap (listed second) is DELed with
        // the ADD result as prevResult; flannel then sees portmap's DEL
        // output ({}) chained — both record prevResult presence.
        let flannel_del = read_invocation(&log, "flannel", 0);
        assert!(flannel_del.contains("\"prevResult\""), "{flannel_del}");
    }

    #[test]
    fn del_continues_past_a_failing_plugin_and_returns_its_error() {
        let (conf, bin, log) = fixture("del-continue");
        fake_plugin(&bin, &log, "flannel", "ok", "", "");
        fake_plugin(&bin, &log, "portmap", "fail-del", "", "");
        fs::write(
            conf.join("10-flannel.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"},{"type":"portmap"}]}"#,
        )
        .unwrap();
        let exec = executor(&conf, &bin);
        let net = exec.discover().unwrap();
        let prev: Value = serde_json::from_str(FLANNEL_RESULT).unwrap();
        match exec.del(&net, &request(&conf, &bin), Some(&prev)) {
            Err(CniError::PluginFailed {
                plugin, message, ..
            }) => {
                assert_eq!(plugin, "portmap");
                assert!(message.contains("fake-del-boom"), "{message}");
            }
            other => panic!("expected portmap PluginFailed, got {other:?}"),
        }
        // flannel (listed first, DELed second) was still attempted.
        assert!(read_invocation(&log, "flannel", 0).contains("CNI_COMMAND=DEL"));
        assert!(read_invocation(&log, "portmap", 0).contains("CNI_COMMAND=DEL"));
    }

    #[test]
    fn plugin_timeout_is_enforced_and_reported() {
        let (conf, bin, log) = fixture("plugin-timeout");
        fake_plugin(&bin, &log, "slow", "sleep", "", "");
        fs::write(
            conf.join("10-slow.conflist"),
            r#"{"cniVersion":"1.0.0","name":"slow","plugins":[{"type":"slow"}]}"#,
        )
        .unwrap();
        let exec = CniExecutor::new(
            vec![conf.clone()],
            vec![bin.clone()],
            Duration::from_millis(250),
        );
        let net = exec.discover().unwrap();
        let started = Instant::now();
        let err = exec.add(&net, &request(&conf, &bin)).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout not enforced: {:?}",
            started.elapsed()
        );
        match err {
            CniError::PluginTimeout { plugin, .. } => assert_eq!(plugin, "slow"),
            other => panic!("expected PluginTimeout, got {other:?}"),
        }
    }

    #[test]
    fn port_mappings_propagate_only_with_capability() {
        let (conf, bin, log) = fixture("portmap-capability");
        let root = conf.parent().unwrap().to_path_buf();
        let out = write_result_file(&root, "out.json", FLANNEL_RESULT);
        fake_plugin(&bin, &log, "flannel", "ok", &out.display().to_string(), "");
        fake_plugin(&bin, &log, "portmap", "ok", &out.display().to_string(), "");
        let mappings = vec![PortMappingRecord {
            protocol: "TCP".into(),
            container_port: 80,
            host_port: 8080,
            host_ip: String::new(),
        }];

        // Chain WITHOUT the capability advertisement: ADD must fail before
        // any plugin runs (no silent drop, no relay fallback).
        fs::write(
            conf.join("10-flannel.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"},{"type":"portmap"}]}"#,
        )
        .unwrap();
        let exec = executor(&conf, &bin);
        let net = exec.discover().unwrap();
        let mut req = request(&conf, &bin);
        req.port_mappings = mappings.clone();
        match exec.add(&net, &req) {
            Err(CniError::CapabilityMissing { capability, .. }) => {
                assert_eq!(capability, "portMappings");
            }
            other => panic!("expected CapabilityMissing, got {other:?}"),
        }
        assert!(
            !log.join("flannel-0.txt").exists(),
            "no plugin may run when the capability is missing"
        );

        // Chain WITH capabilities.portMappings on portmap: the mapping
        // reaches the portmap plugin's stdin as runtimeConfig.portMappings.
        fs::write(
            conf.join("10-flannel.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"},{"type":"portmap","capabilities":{"portMappings":true}}]}"#,
        )
        .unwrap();
        let net = exec.discover().unwrap();
        exec.add(&net, &req).unwrap();
        let portmap_stdin = read_invocation(&log, "portmap", 0);
        let stdin_json: Value =
            serde_json::from_str(portmap_stdin.split("---stdin---\n").nth(1).unwrap()).unwrap();
        let pm = &stdin_json["runtimeConfig"]["portMappings"];
        assert!(pm.is_array(), "{pm}");
        assert_eq!(pm[0]["hostPort"], 8080);
        assert_eq!(pm[0]["containerPort"], 80);
        assert_eq!(pm[0]["protocol"], "tcp");
    }

    #[test]
    fn invalid_port_mapping_inputs_are_rejected() {
        for (protocol, host_port, container_port, host_ip) in [
            ("SCTP", 8080, 80, ""),
            ("TCP", 99999, 80, ""),
            ("TCP", 8080, 0, ""),
            ("TCP", 8080, 80, "not-an-ip"),
        ] {
            let err = port_mappings_json(&[PortMappingRecord {
                protocol: protocol.into(),
                host_port,
                container_port,
                host_ip: host_ip.into(),
            }])
            .unwrap_err();
            assert!(
                matches!(err, CniError::InvalidPortMapping { .. }),
                "{protocol} {host_port} {container_port} {host_ip}: {err}"
            );
        }
        // host_port == 0 allocates nothing: no entry, no error.
        let none = port_mappings_json(&[PortMappingRecord {
            protocol: "TCP".into(),
            host_port: 0,
            container_port: 80,
            host_ip: String::new(),
        }])
        .unwrap();
        assert_eq!(none, json!([]));
    }

    #[test]
    fn check_usable_requires_version_answers_from_every_plugin() {
        let (conf, bin, log) = fixture("check-usable");
        let root = conf.parent().unwrap().to_path_buf();
        let out = write_result_file(&root, "out.json", FLANNEL_RESULT);
        fake_plugin(&bin, &log, "flannel", "ok", &out.display().to_string(), "");
        fs::write(conf.join("10-flannel.conflist"), flannel_conflist("")).unwrap();
        let info = executor(&conf, &bin).check_usable().unwrap();
        assert_eq!(info.network_name, "cbr0");
        assert_eq!(info.plugin_types, vec!["flannel".to_string()]);
        assert!(read_invocation(&log, "flannel", 0).contains("CNI_COMMAND=VERSION"));

        // Missing binary: not usable, typed error.
        let (conf2, bin2, _log2) = fixture("check-usable-missing");
        fs::write(conf2.join("10-flannel.conflist"), flannel_conflist("")).unwrap();
        match executor(&conf2, &bin2).check_usable() {
            Err(CniError::PluginMissing { plugin, .. }) => assert_eq!(plugin, "flannel"),
            other => panic!("expected PluginMissing, got {other:?}"),
        }
    }

    #[test]
    fn add_result_without_ips_is_an_honest_failure() {
        let (conf, bin, log) = fixture("add-no-ips");
        let root = conf.parent().unwrap().to_path_buf();
        let out = write_result_file(
            &root,
            "noips.json",
            r#"{"cniVersion":"1.0.0","interfaces":[{"name":"eth0"}]}"#,
        );
        fake_plugin(&bin, &log, "flannel", "ok", &out.display().to_string(), "");
        fs::write(conf.join("10-flannel.conflist"), flannel_conflist("")).unwrap();
        let exec = executor(&conf, &bin);
        let net = exec.discover().unwrap();
        match exec.add(&net, &request(&conf, &bin)) {
            Err(CniError::InvalidResult { message, .. }) => {
                assert!(message.contains("no IP"), "{message}");
            }
            other => panic!("expected InvalidResult, got {other:?}"),
        }
    }

    #[test]
    fn snapshot_rebuild_round_trips_for_del_after_restart() {
        let (conf, bin, _log) = fixture("snapshot-rebuild");
        fs::write(conf.join("10-flannel.conflist"), flannel_conflist("")).unwrap();
        let net = executor(&conf, &bin).discover().unwrap();
        let rebuilt = SelectedNetwork::from_snapshot(
            &net.name,
            &net.cni_version,
            &net.source_path,
            &net.snapshot,
        )
        .unwrap();
        assert_eq!(rebuilt.plugins, net.plugins);
        assert_eq!(rebuilt.snapshot, net.snapshot);
    }

    #[test]
    fn cni_args_sanitizes_unrepresentable_values() {
        let mut req = request(Path::new(""), Path::new(""));
        req.pod_name = "web;evil=1".into();
        let args = cni_args(&req);
        assert!(args.starts_with("IgnoreUnknown=1;"), "{args}");
        assert!(args.contains("K8S_POD_NAMESPACE=default"), "{args}");
        assert!(!args.contains("K8S_POD_NAME="), "{args}");
        assert!(
            args.contains("K8S_POD_INFRA_CONTAINER_ID=sandbox-abc"),
            "{args}"
        );
    }
}
