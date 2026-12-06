//! `POST /kiri/build`: `kiri build` on the standalone `kiri-forge worker`
//! daemon over Unix sockets + `SCM_RIGHTS` (`crate::forge_mgr`, `crate::forge_rpc`).
//!
//! The answer is JSON lines: `{"stream": text}` for progress, then
//! `{"aux": {"ID": id}}` or `{"error": text, "source": text}`. When the native
//! builder does not cover the build, is not installed, or is switched off, the
//! first and only line says so (`{"fallback": reason}`, `{"native": "off"}`)
//! and nothing has been done: the CLI then runs the build Kiri has always run.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufReader};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::{Value, json};

use crate::forge_mgr::{self, ConnectError};
use crate::forge_rpc::{self, Caller, Cancel, Ulimit};

use super::api::{self, Next};
use super::buildports::{Network, Platform, Ports, extra_platforms};
use super::engine::{Engine, Error};
use super::http::{self, Request};

/// Named `--build-context` validated before dispatching to `kiri-forge worker`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NamedContext {
    Image(String),
    Local(PathBuf),
    Url(String),
}

/// Validated `kiri build` request metadata on Kiri's side.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Default)]
struct Ask {
    raw: Value,
    context: PathBuf,
    dockerfile: String,
    dockerfile_name: String,
    dockerfile_text: Option<String>,
    context_url: Option<String>,
    target: String,
    build_args: BTreeMap<String, String>,
    labels: BTreeMap<String, String>,
    tags: Vec<String>,
    no_cache: bool,
    no_cache_filter: Vec<String>,
    platform: Option<String>,
    secrets: BTreeMap<String, Vec<u8>>,
    named_contexts: BTreeMap<String, NamedContext>,
    rewrite_timestamp: bool,
    exporter_epoch: Option<String>,
    verify_layers: bool,
    network: Network,
    entitlements: BTreeSet<String>,
    shm_size: i64,
    ulimits: Vec<Ulimit>,
    copy_context_binds: bool,
    timing: bool,
    ssh_session: Option<String>,
}

fn parse(body: &[u8]) -> Result<Ask, Error> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let context = v["context"]
        .as_str()
        .filter(|c| c.starts_with('/'))
        .ok_or_else(|| Error::BadRequest("context must be an absolute path".into()))?;
    let pairs = |k: &str| -> BTreeMap<String, String> {
        v[k].as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
            .collect()
    };
    let strings = |k: &str| -> Vec<String> {
        v[k].as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect()
    };
    let dockerfile = v["dockerfile"]
        .as_str()
        .filter(|d| !d.is_empty())
        .unwrap_or("Dockerfile")
        .to_owned();
    let mut tags = Vec::new();
    for t in strings("tags") {
        let r = kiri_image::Reference::parse(&t)
            .map_err(|_| Error::BadRequest(format!("invalid reference format: {t}")))?;
        if r.is_digest() {
            return Err(Error::BadRequest(
                "build tag cannot contain a digest".into(),
            ));
        }
        tags.push(format!("{}/{}:{}", r.registry, r.repository, r.reference));
    }
    let name = Path::new(&dockerfile)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Dockerfile")
        .to_owned();
    let entitlements = granted(&strings("allow"), &engine_entitlements())?;
    let network = match v["network"].as_str().unwrap_or_default() {
        "" | "default" | "sandbox" => Network::Default,
        "none" => Network::None,
        "host" => Network::Host,
        n => return Err(Error::BadRequest(format!("invalid netmode {n}"))),
    };
    let secrets = secrets(&v)?;
    let named_contexts = named_contexts(&v)?;
    let ulimits = ulimits(&v)?;
    let dockerfile_name = if v["dockerfile_text"].is_string() {
        "Dockerfile".into()
    } else {
        name
    };
    Ok(Ask {
        raw: v.clone(),
        context: PathBuf::from(context),
        dockerfile_text: v["dockerfile_text"].as_str().map(str::to_owned),
        context_url: v["context_url"]
            .as_str()
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            .map(str::to_owned),
        target: v["target"].as_str().unwrap_or_default().to_owned(),
        build_args: pairs("build_args"),
        labels: pairs("labels"),
        tags,
        no_cache: v["no_cache"].as_bool().unwrap_or(false),
        no_cache_filter: strings("no_cache_filter"),
        platform: v["platform"]
            .as_str()
            .filter(|p| !p.is_empty())
            .map(str::to_owned),
        dockerfile_name,
        secrets,
        named_contexts,
        rewrite_timestamp: v["rewrite_timestamp"].as_bool().unwrap_or(false),
        exporter_epoch: v["exporter_epoch"].as_str().map(str::to_owned),
        verify_layers: matches!(
            std::env::var("KIRI_BUILD_VERIFY").as_deref(),
            Ok("1" | "true")
        ),
        network,
        entitlements,
        shm_size: v["shm_size"].as_i64().unwrap_or(0),
        ulimits,
        copy_context_binds: !hard_links_protected(
            std::fs::read_to_string("/proc/sys/fs/protected_hardlinks")
                .ok()
                .as_deref(),
        ),
        timing: v["timing"].as_bool().unwrap_or(false),
        ssh_session: v["ssh"]["session"].as_str().map(str::to_owned),
        dockerfile,
    })
}

fn hard_links_protected(sysctl: Option<&str>) -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    sysctl.map(str::trim) == Some("1")
}

fn engine_entitlements() -> Vec<String> {
    let mut out = vec!["network.host".to_owned()];
    match std::env::var("KIRI_BUILD_ENTITLEMENTS") {
        Ok(v) => out.extend(
            v.split(',')
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(str::to_owned),
        ),
        Err(_) => out.extend(super::builder::entitlements_setting()),
    }
    out
}

fn granted(asked: &[String], allowed: &[String]) -> Result<BTreeSet<String>, Error> {
    let mut out = BTreeSet::new();
    for e in asked {
        if !matches!(e.as_str(), "network.host" | "security.insecure") {
            return Err(Error::BadRequest(format!("invalid entitlement: {e}")));
        }
        if !allowed.contains(e) {
            return Err(Error::BadRequest(format!(
                "granting entitlement {e} is not allowed by build daemon configuration"
            )));
        }
        out.insert(e.clone());
    }
    Ok(out)
}

fn secrets(v: &Value) -> Result<BTreeMap<String, Vec<u8>>, Error> {
    let mut out = BTreeMap::new();
    for (id, data) in v["secrets"].as_object().into_iter().flatten() {
        let bytes = data
            .as_str()
            .and_then(kiri_image::b64::decode)
            .ok_or_else(|| Error::BadRequest(format!("secret {id}: not base64")))?;
        if bytes.len() > 256 << 10 {
            return Err(Error::BadRequest(format!(
                "secret {id}: larger than 256 KiB"
            )));
        }
        out.insert(id.clone(), bytes);
    }
    Ok(out)
}

fn ulimits(v: &Value) -> Result<Vec<Ulimit>, Error> {
    let mut out = Vec::new();
    for u in v["ulimits"].as_array().into_iter().flatten() {
        match (u["name"].as_str(), u["soft"].as_i64(), u["hard"].as_i64()) {
            (Some(name), Some(soft), Some(hard)) => out.push(Ulimit {
                name: name.to_owned(),
                soft,
                hard,
            }),
            _ => return Err(Error::BadRequest(format!("invalid ulimit {u}"))),
        }
    }
    Ok(out)
}

fn named_contexts(v: &Value) -> Result<BTreeMap<String, NamedContext>, Error> {
    let mut out = BTreeMap::new();
    for (name, c) in v["build_contexts"].as_object().into_iter().flatten() {
        let nc = match (c["image"].as_str(), c["local"].as_str(), c["url"].as_str()) {
            (Some(r), None, None) => NamedContext::Image(r.to_owned()),
            (None, Some(p), None) if p.starts_with('/') => NamedContext::Local(PathBuf::from(p)),
            (None, None, Some(u))
                if forge_rpc::is_http_source(u)
                    && matches!(forge_rpc::parse_git_ref(u), Ok(None)) =>
            {
                NamedContext::Url(u.to_owned())
            }
            _ => {
                return Err(Error::BadRequest(format!(
                    "build context {name}: an image, a URL or an absolute path"
                )));
            }
        };
        out.insert(name.clone(), nc);
    }
    Ok(out)
}

fn host_platform() -> Platform {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    Platform {
        os: "linux".into(),
        architecture: arch.into(),
        variant: if arch == "arm64" {
            "v8".into()
        } else {
            String::new()
        },
    }
}

/// Checks whether `root` resolves to `/proc`, `/dev`, `/sys`, or any folder
/// holding or inside `refused` before streaming begins.
fn check_context_root(root: &Path, refused: &[PathBuf]) -> Option<PathBuf> {
    let real = std::fs::canonicalize(root).ok()?;
    let always = ["/proc", "/dev", "/sys"].map(PathBuf::from);
    let hit = always.iter().chain(refused).any(|r| {
        let r = std::fs::canonicalize(r).unwrap_or_else(|_| r.clone());
        real.starts_with(&r) || r.starts_with(&real)
    });
    hit.then_some(real)
}

/// Whether the native builder takes a build.
pub fn enabled(asked: Option<bool>) -> bool {
    choose(
        asked,
        std::env::var("KIRI_NATIVE_BUILD").ok().as_deref(),
        super::builder::native_setting,
    )
}

fn choose(asked: Option<bool>, env: Option<&str>, setting: impl FnOnce() -> bool) -> bool {
    match (asked, env) {
        (Some(a), _) => a,
        (None, Some("0" | "false" | "off")) => false,
        (None, Some(_)) => true,
        (None, None) => setting(),
    }
}

fn asked(body: &[u8]) -> Option<bool> {
    let v: Value = serde_json::from_slice(body).ok()?;
    match v["builder"].as_str()? {
        "kiri" | "forge" => Some(true),
        "buildkit" => Some(false),
        _ => None,
    }
}

fn build_dir() -> io::Result<PathBuf> {
    Ok(super::state_dir()?.join("build"))
}

fn git_fallback(body: &[u8]) -> Option<&'static str> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let git = |u: &str| !matches!(forge_rpc::parse_git_ref(u), Ok(None));
    if v["context_url"].as_str().is_some_and(git) {
        return Some("a remote context");
    }
    v["build_contexts"]
        .as_object()
        .into_iter()
        .flatten()
        .any(|(_, c)| c["url"].as_str().is_some_and(git))
        .then_some("--build-context")
}

/// `POST /kiri/build`.
pub fn build(
    req: &Request,
    engine: &Arc<Engine>,
    caller: &super::caller::Caller,
    w: &mut UnixStream,
    _r: &mut BufReader<UnixStream>,
) -> io::Result<Next> {
    if caller.wsl_distro().is_some() {
        return api::reply(w, Ok(json!({"fallback": "integrated WSL distro"})), 200);
    }
    let body = &req.body;
    let ran = std::thread::scope(|s| {
        std::thread::Builder::new()
            .name("kiri-build".into())
            .stack_size(BUILD_STACK)
            .spawn_scoped(s, || build_on_thread(body, engine, w))
            .map(|t| t.join())
    });
    match ran {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => Err(io::Error::other("the build stopped on an internal error")),
        Err(e) => api::reply(w, Err(Error::Io(e)), 200),
    }
}

const BUILD_STACK: usize = 64 << 20;

fn build_on_thread(body: &[u8], engine: &Arc<Engine>, w: &mut UnixStream) -> io::Result<Next> {
    let state = super::state_dir()?;
    build_on_thread_in(body, &state, engine, w)
}

fn build_on_thread_in(
    body: &[u8],
    state: &Path,
    engine: &Arc<Engine>,
    w: &mut UnixStream,
) -> io::Result<Next> {
    let _awake = engine.hold_awake();
    let client_asked = asked(body);
    if !enabled(client_asked) {
        return api::reply(w, Ok(json!({"native": "off"})), 200);
    }
    if let Some(reason) = git_fallback(body) {
        return api::reply(w, Ok(json!({"fallback": reason})), 200);
    }
    let ask = match parse(body) {
        Ok(a) => a,
        Err(e) => return api::reply(w, Err(e), 200),
    };
    sweep_once();
    build_in(&ask, client_asked, state, engine, w)
}

#[cfg(test)]
fn private_dir(base: &Path, prefix: &str) -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::create_dir_all(base)?;
    let dir = base.join(format!("{prefix}-{}", super::engine::random_hex(8)));
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

pub(super) fn sweep_at_start() {
    let _ = std::thread::Builder::new()
        .name("kiri-build-sweep".into())
        .spawn(sweep_once);
}

fn sweep_once() {
    static SWEPT: std::sync::Once = std::sync::Once::new();
    SWEPT.call_once(|| {
        if let Ok(d) = build_dir() {
            sweep_build_folders(&d);
        }
    });
}

fn sweep_build_folders(build: &Path) {
    use std::os::unix::fs::MetadataExt as _;
    for sub in ["tmp", "ephemeral"] {
        let dir = build.join(sub);
        if let (Ok(top), Ok(rd)) = (std::fs::symlink_metadata(&dir), std::fs::read_dir(&dir)) {
            for e in rd.flatten() {
                let p = e.path();
                let Ok(m) = p.symlink_metadata() else {
                    continue;
                };
                if m.is_dir() && m.dev() != top.dev() {
                    detach(&p);
                    if p.symlink_metadata().is_ok_and(|n| n.dev() != top.dev()) {
                        continue;
                    }
                }
                let _ = if m.is_dir() {
                    remove_tree_on(&p, top.dev())
                } else {
                    std::fs::remove_file(&p)
                };
            }
        }
    }
    let binds = build.join("binds");
    if let Ok(rd) = std::fs::read_dir(&binds) {
        for e in rd.flatten() {
            let p = e.path();
            if !e.file_name().to_string_lossy().starts_with("bind-") {
                continue;
            }
            detach(&p);
            let _ = std::fs::remove_dir(&p).or_else(|_| match p.symlink_metadata() {
                Ok(m) if !m.is_dir() => std::fs::remove_file(&p),
                _ => Ok(()),
            });
        }
    }
}

fn detach(p: &Path) {
    #[cfg(target_os = "linux")]
    if let Ok(c) = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(p.as_os_str())) {
        // SAFETY: `c` is a NUL-terminated path; return value is only checked for 0.
        while unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) } == 0 {}
    }
    #[cfg(not(target_os = "linux"))]
    let _ = p;
}

fn remove_tree_on(dir: &Path, dev: u64) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let mut todo = vec![(dir.to_path_buf(), false)];
    while let Some((d, listed)) = todo.pop() {
        if listed {
            let _ = std::fs::remove_dir(&d);
            continue;
        }
        todo.push((d.clone(), true));
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            match p.symlink_metadata() {
                Ok(m) if m.is_dir() && m.dev() == dev => todo.push((p, false)),
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    let _ = std::fs::remove_file(&p);
                }
                Err(_) => {}
            }
        }
    }
    if dir.exists() {
        Err(io::Error::other("not all removed"))
    } else {
        Ok(())
    }
}

fn connect_or_auto_install(
    state: &Path,
    client_asked: Option<bool>,
) -> Result<UnixStream, Result<Value, Error>> {
    match forge_mgr::connect_worker(state) {
        Ok(s) => Ok(s),
        Err(ConnectError::NotInstalled) => {
            if forge_mgr::auto_install_enabled()
                && std::env::var_os("KIRI_FORGE_BIN").is_none_or(|v| v.is_empty())
            {
                match forge_mgr::ensure_installed() {
                    Ok(bin) => {
                        crate::diag::info!(
                            "auto-installed kiri-forge",
                            version = bin.version,
                            path = bin.path.display()
                        );
                        return match forge_mgr::connect_worker(state) {
                            Ok(s) => Ok(s),
                            Err(ConnectError::NotInstalled) => {
                                Err(Ok(json!({"fallback": "kiri-forge is not installed"})))
                            }
                            Err(ConnectError::Io(e)) => Err(Err(Error::Io(e))),
                        };
                    }
                    Err(e) => {
                        crate::diag::warn!("kiri-forge auto-install failed", error = e);
                        let reason = if client_asked == Some(true) {
                            format!(
                                "kiri-forge is not installed and automatic download failed ({e}; run `kiri builder update`)"
                            )
                        } else {
                            format!("kiri-forge is not installed ({e})")
                        };
                        return Err(Ok(json!({"fallback": reason})));
                    }
                }
            }
            let reason = if client_asked == Some(true) {
                "kiri-forge is not installed (run `kiri builder update` to download it)"
            } else {
                "kiri-forge is not installed"
            };
            Err(Ok(json!({"fallback": reason})))
        }
        Err(ConnectError::Io(e)) => Err(Err(Error::Io(e))),
    }
}

fn build_in(
    ask: &Ask,
    client_asked: Option<bool>,
    state: &Path,
    engine: &Arc<Engine>,
    w: &mut UnixStream,
) -> io::Result<Next> {
    let state_buf = state.to_path_buf();
    if ask.context_url.is_none()
        && let Some(p) = check_context_root(&ask.context, std::slice::from_ref(&state_buf))
    {
        return api::reply(
            w,
            Err(Error::BadRequest(format!(
                "{} cannot be a build context",
                p.display()
            ))),
            200,
        );
    }
    let caller = match known_caller(peer_cred(w)) {
        Ok(c) => c,
        Err(e) => return api::reply(w, Err(e), 200),
    };
    let ssh_ids = match &ask.ssh_session {
        Some(session) => {
            match super::buildssh::session_ids(session, caller.as_ref().map(|c| c.uid)) {
                Ok(ids) => Some(ids),
                Err(m) => return api::reply(w, Err(Error::BadRequest(m)), 200),
            }
        }
        None => None,
    };

    let worker_sock = match connect_or_auto_install(state, client_asked) {
        Ok(s) => s,
        Err(reply) => return api::reply(w, reply, 200),
    };

    let (cancel_r, cancel_w) = UnixStream::pair()?;
    http::begin_stream(w, 200, "application/json")?;

    let mut ports = Ports::new(Arc::clone(engine));
    ports.ssh_session = ask.ssh_session.clone();
    ports.state_dir = Some(state_buf);

    let _watch = ClientWatch::start(w, ports.cancel.clone(), Some(cancel_w));
    let mut out = Lines { w, broken: false };
    match run_on_worker(
        ask,
        state,
        caller,
        ssh_ids,
        &ports,
        worker_sock,
        cancel_r,
        &mut out,
    ) {
        Ok(Done::Built(id)) => out.line(json!({"aux": {"ID": id}})),
        Ok(Done::Fallback(reason)) => {
            crate::diag::info!("build handed to BuildKit", reason = reason);
            out.line(json!({"fallback": reason}));
        }
        Err(Failed { message, source }) => {
            crate::diag::warn!("native build failed", error = message);
            out.line(json!({"error": message, "source": source}));
        }
    }
    if !out.broken {
        http::end(out.w)?;
    }
    Ok(Next::KeepAlive)
}

#[allow(clippy::too_many_arguments)]
fn run_on_worker(
    ask: &Ask,
    state: &Path,
    caller: Option<Caller>,
    ssh_ids: Option<Vec<String>>,
    ports: &Ports,
    worker_sock: UnixStream,
    cancel_r: UnixStream,
    out: &mut Lines<'_>,
) -> Result<Done, Failed> {
    let began = Instant::now();
    let host = host_platform();
    let extra: Vec<Value> = extra_platforms()
        .into_iter()
        .map(|p| json!({"os": p.os, "architecture": p.architecture, "variant": p.variant}))
        .collect();
    let caller_json = match caller {
        Some(c) => json!({"uid": c.uid, "gid": c.gid, "groups": c.groups}),
        None => Value::Null,
    };
    let op_req = json!({
        "op": "build",
        "ask": ask.raw,
        "caller": caller_json,
        "refused": [state.to_string_lossy()],
        "allowed_entitlements": engine_entitlements(),
        "ssh_ids": ssh_ids,
        "host": {
            "os": host.os,
            "architecture": host.architecture,
            "variant": host.variant,
        },
        "extra_platforms": extra,
        "copy_context_binds": ask.copy_context_binds,
        "verify_layers": ask.verify_layers,
        "ephemeral_layer_files": true,
    });
    forge_rpc::send_frame(&worker_sock, &op_req, &[cancel_r.as_raw_fd()])
        .map_err(|e| Failed::from(format!("could not send build to kiri-forge worker: {e}")))?;
    drop(cancel_r);

    let done = ports
        .serve_stream(worker_sock, &mut |ev| match ev["event"].as_str() {
            Some("stream") => {
                if let Some(text) = ev["text"].as_str().filter(|t| !t.is_empty()) {
                    out.line(json!({"stream": text}));
                }
            }
            Some("warnings") => {
                if let Some(arr) = ev.get("warnings").filter(|a| a.is_array()) {
                    out.line(json!({"warnings": arr}));
                }
            }
            _ => {}
        })
        .map_err(Failed::from)?;

    match done["done"].as_str() {
        Some("built") => {
            let id = done["id"].as_str().unwrap_or_default().to_owned();
            let _ = record_path_in(&state.join("build"), &id, "native");
            crate::diag::info!(
                "image built natively",
                tags = ask.tags.join(","),
                ms = began.elapsed().as_millis()
            );
            Ok(Done::Built(id))
        }
        Some("fallback") => Ok(Done::Fallback(
            done["reason"].as_str().unwrap_or("unsupported").to_owned(),
        )),
        Some("error") => Err(Failed {
            message: done["message"]
                .as_str()
                .unwrap_or("build failed")
                .to_owned(),
            source: done["source"].as_str().unwrap_or_default().to_owned(),
        }),
        other => Err(Failed::from(format!(
            "unexpected worker completion {other:?}"
        ))),
    }
}

struct Failed {
    message: String,
    source: String,
}

impl From<String> for Failed {
    fn from(message: String) -> Failed {
        Failed {
            message,
            source: String::new(),
        }
    }
}

enum Done {
    Built(String),
    Fallback(String),
}

/// Watches the client's end of a build's stream and cancels both Kiri's `Ports`
/// and `kiri-forge worker`'s `cancel_fd` when the client hangs up.
struct ClientWatch {
    done: Arc<std::sync::atomic::AtomicBool>,
    cancel_pipe: Arc<Mutex<Option<UnixStream>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ClientWatch {
    fn start(
        w: &UnixStream,
        cancel: Cancel,
        cancel_pipe: Option<UnixStream>,
    ) -> Option<ClientWatch> {
        let sock = w.try_clone().ok()?;
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::clone(&done);
        let pipe = Arc::new(Mutex::new(cancel_pipe));
        let pipe_w = Arc::clone(&pipe);
        let thread = std::thread::Builder::new()
            .name("build-client-watch".into())
            .spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let mut p = libc::pollfd {
                        fd: sock.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: one valid pollfd for a descriptor this thread holds.
                    let n = unsafe { libc::poll(&mut p, 1, 200) };
                    if n <= 0 {
                        continue;
                    }
                    let mut b = 0u8;
                    // SAFETY: peeks at most one byte into a local.
                    let got = unsafe {
                        libc::recv(
                            sock.as_raw_fd(),
                            (&raw mut b).cast(),
                            1,
                            libc::MSG_PEEK | libc::MSG_DONTWAIT,
                        )
                    };
                    if got == 0 || p.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                        crate::diag::info!("build client went away: cancelling the build");
                        cancel.cancel();
                        let _ = pipe_w.lock().unwrap_or_else(|e| e.into_inner()).take();
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            })
            .ok()?;
        Some(ClientWatch {
            done,
            cancel_pipe: pipe,
            thread: Some(thread),
        })
    }
}

impl Drop for ClientWatch {
    fn drop(&mut self) {
        self.done.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = self
            .cancel_pipe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }
}

struct Lines<'a> {
    w: &'a mut UnixStream,
    broken: bool,
}

impl Lines<'_> {
    fn line(&mut self, v: Value) {
        if !self.broken && http::chunk(self.w, format!("{v}\n").as_bytes()).is_err() {
            self.broken = true;
        }
    }
}

// --- Build-path records ---------------------------------------------------

fn record_file_in(build_dir: &Path, id: &str) -> io::Result<PathBuf> {
    let hex = id
        .strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| io::Error::other(format!("not an image id: {id}")))?;
    Ok(build_dir.join("paths").join(hex))
}

fn record_path_in(build_dir: &Path, id: &str, path: &str) -> io::Result<()> {
    let f = record_file_in(build_dir, id)?;
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = f.with_extension("tmp");
    std::fs::write(&tmp, format!("{path}\n"))?;
    std::fs::rename(&tmp, &f)
}

pub fn record_path(id: &str, path: &str) -> io::Result<()> {
    record_path_in(&build_dir()?, id, path)
}

pub fn get_path(req: &Request, engine: &Engine, w: &mut UnixStream) -> io::Result<Next> {
    get_path_in(req, engine, &build_dir()?, w)
}

fn get_path_in(
    req: &Request,
    engine: &Engine,
    bdir: &Path,
    w: &mut UnixStream,
) -> io::Result<Next> {
    let asked = req.query("image").unwrap_or_default();
    let images = engine.store.images().unwrap_or_default();
    let ids: Vec<&str> = images.iter().map(|i| i.config_digest.as_str()).collect();
    let by_name = engine
        .store
        .find(asked)
        .ok()
        .flatten()
        .map(|i| i.config_digest);
    match resolve_id(asked, &ids, by_name.as_deref()).and_then(|id| {
        record_file_in(bdir, &id)
            .and_then(std::fs::read_to_string)
            .ok()
    }) {
        Some(text) => http::respond(w, 200, "text/plain; charset=utf-8", text.as_bytes())?,
        None => api::error(
            w,
            Error::NotFound(format!("no build-path record for {asked}")),
        )?,
    }
    Ok(Next::KeepAlive)
}

fn resolve_id(asked: &str, ids: &[&str], by_name: Option<&str>) -> Option<String> {
    let hex = asked.strip_prefix("sha256:").unwrap_or(asked);
    if !hex.is_empty() && hex.len() <= 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        let found: Vec<&&str> = ids
            .iter()
            .filter(|i| {
                i.strip_prefix("sha256:")
                    .is_some_and(|h| h.starts_with(hex))
            })
            .collect();
        if let [one] = found.as_slice() {
            return Some((**one).to_owned());
        }
    }
    by_name.filter(|id| ids.contains(id)).map(str::to_owned)
}

pub fn post_path(req: &Request) -> Result<Value, Error> {
    let v: Value = serde_json::from_slice(&req.body)
        .map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let (Some(id), Some(path)) = (v["image"].as_str(), v["path"].as_str()) else {
        return Err(Error::BadRequest("image and path are required".into()));
    };
    if !path.starts_with("fallback ") || path.contains('\n') {
        return Err(Error::BadRequest(
            "path must be one line starting with \"fallback \"".into(),
        ));
    }
    record_path(id, path).map_err(Error::Io)?;
    Ok(Value::Null)
}

// --- Peer credentials ------------------------------------------------------

#[cfg(target_os = "linux")]
pub(super) fn peer_cred(conn: &UnixStream) -> Option<Caller> {
    // SAFETY: zeroed storage for the credentials of a connected socket.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the pointers are valid and the buffer is the stated size.
    let r = unsafe {
        libc::getsockopt(
            conn.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if r != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return None;
    }
    let groups = peer_groups(conn)
        .or_else(|| proc_groups(cred.pid, cred.uid, cred.gid))
        .unwrap_or_default();
    Some(Caller {
        uid: cred.uid,
        gid: cred.gid,
        groups,
    })
}

fn known_caller(cred: Option<Caller>) -> Result<Option<Caller>, Error> {
    if cfg!(target_os = "linux") && cred.is_none() {
        return Err(Error::Unauthorized(
            "the engine cannot tell which user asked for this build".into(),
        ));
    }
    Ok(cred)
}

#[cfg(target_os = "linux")]
fn peer_groups(conn: &UnixStream) -> Option<Vec<u32>> {
    const SO_PEERGROUPS: libc::c_int = 59;
    let mut g: Vec<libc::gid_t> = vec![0; 64];
    loop {
        let mut len = (g.len() * std::mem::size_of::<libc::gid_t>()) as libc::socklen_t;
        // SAFETY: g is valid for len bytes; the kernel writes at most that.
        let r = unsafe {
            libc::getsockopt(
                conn.as_raw_fd(),
                libc::SOL_SOCKET,
                SO_PEERGROUPS,
                g.as_mut_ptr().cast(),
                &mut len,
            )
        };
        let n = len as usize / std::mem::size_of::<libc::gid_t>();
        if r == 0 {
            g.truncate(n);
            return Some(g);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ERANGE) || n <= g.len() {
            return None;
        }
        g.resize(n, 0);
    }
}

#[cfg(target_os = "linux")]
fn proc_groups(pid: libc::pid_t, uid: u32, gid: u32) -> Option<Vec<u32>> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |k: &str| {
        text.lines().find_map(|l| l.strip_prefix(k)).map(|v| {
            v.split_whitespace()
                .filter_map(|n| n.parse::<u32>().ok())
                .collect::<Vec<_>>()
        })
    };
    if field("Uid:")?.get(1) != Some(&uid) || field("Gid:")?.get(1) != Some(&gid) {
        return None;
    }
    field("Groups:")
}

#[cfg(not(target_os = "linux"))]
pub(super) fn peer_cred(_conn: &UnixStream) -> Option<Caller> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_caller_is_refused_on_linux() {
        let c = Caller {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };
        assert_eq!(known_caller(Some(c)).unwrap().map(|c| c.uid), Some(1000));
        assert_eq!(known_caller(None).is_err(), cfg!(target_os = "linux"));
    }

    #[test]
    fn a_client_that_goes_away_cancels_its_build() {
        let (server, client) = UnixStream::pair().unwrap();
        let (cancel_r, cancel_w) = UnixStream::pair().unwrap();
        let cancel = Cancel::default();
        let watch = ClientWatch::start(&server, cancel.clone(), Some(cancel_w)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!cancel.is_cancelled());
        drop(client);
        let t = Instant::now();
        while !cancel.is_cancelled() && t.elapsed() < std::time::Duration::from_secs(2) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(cancel.is_cancelled(), "not cancelled after the client went");
        // The worker's cancel_r must also see EOF immediately.
        let mut buf = [0u8; 1];
        assert_eq!(io::Read::read(&mut &cancel_r, &mut buf).unwrap(), 0);
        drop(watch);
    }

    #[test]
    fn a_client_that_goes_away_closes_its_builds_context_fetch() {
        use super::super::buildfetch::hostile::{self, Stall};
        for stall in [Stall::Body, Stall::Trickle] {
            let s = hostile::serve(stall, 0);
            let (server, client) = UnixStream::pair().unwrap();
            let cancel = Cancel::default();
            let watch = ClientWatch::start(&server, cancel.clone(), None).unwrap();
            let outer = private_dir(&std::env::temp_dir(), "kiri-linger-context").unwrap();
            let url = format!("http://127.0.0.1:{}/r/ctx.tar", s.port);
            let c2 = cancel.clone();
            let fetch = std::thread::spawn(move || {
                let mut sink = Vec::new();
                super::super::buildfetch::get_bounded(
                    &url,
                    &mut sink,
                    64 << 20,
                    std::time::Duration::from_secs(30),
                    std::time::Duration::from_secs(10),
                    &c2,
                )
            });
            s.stalling();
            let gone = Instant::now();
            drop(client);
            let what = format!("URL context stalled at {stall:?}");
            let end = s.ended().unwrap_or_else(|| {
                panic!("{what}: the fetch's connection was still open after the client went")
            });
            let after = end.at.saturating_duration_since(gone);
            assert!(
                end.reset,
                "{what}: the engine's end of the connection was left half open"
            );
            assert!(
                after < std::time::Duration::from_secs(1),
                "{what}: closed {after:?} after the client went"
            );
            let r = fetch.join().unwrap();
            assert!(
                r.as_ref()
                    .is_err_and(|e| e.to_string().ends_with("context canceled")),
                "{what}: {r:?}"
            );
            drop(watch);
            let _ = std::fs::remove_dir_all(&outer);
        }
    }

    #[test]
    fn a_tag_with_a_digest_is_refused_as_moby_does() {
        let body = format!(
            r#"{{"context":"/","tags":["x@sha256:{}"]}}"#,
            "0".repeat(64)
        );
        match parse(body.as_bytes()) {
            Err(Error::BadRequest(m)) => assert_eq!(m, "build tag cannot contain a digest"),
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("taken"),
        }
    }

    #[test]
    fn an_entitlement_is_granted_only_when_the_engine_allows_it() {
        let asked = |e: &[&str]| e.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let engine = asked(&["network.host"]);
        assert_eq!(
            granted(&asked(&["network.host"]), &engine).unwrap().len(),
            1
        );
        let e = granted(&asked(&["security.insecure"]), &engine).unwrap_err();
        assert!(format!("{e:?}").contains("granting entitlement security.insecure is not allowed by build daemon configuration"), "{e:?}");
        let engine = asked(&["network.host", "security.insecure"]);
        assert!(
            granted(&asked(&["security.insecure"]), &engine)
                .unwrap()
                .contains("security.insecure")
        );
        assert!(granted(&[], &engine).unwrap().is_empty());
    }

    #[test]
    fn context_binds_are_live_only_where_hard_links_are_protected() {
        assert!(hard_links_protected(Some("1\n")));
        if cfg!(target_os = "linux") {
            assert!(!hard_links_protected(Some("0\n")));
            assert!(!hard_links_protected(None), "not known: the safe side");
        }
    }

    #[test]
    fn an_image_is_found_by_id_short_id_or_name() {
        let a = format!("sha256:{}", "a".repeat(64));
        let b = format!("sha256:5ecd{}", "b".repeat(60));
        let ids = [a.as_str(), b.as_str()];
        assert_eq!(resolve_id(&b, &ids, None).as_deref(), Some(b.as_str()));
        assert_eq!(resolve_id("5ecd", &ids, None).as_deref(), Some(b.as_str()));
        assert_eq!(
            resolve_id("sha256:aaaa", &ids, None).as_deref(),
            Some(a.as_str())
        );
        assert_eq!(
            resolve_id("hello:native", &ids, Some(&b)).as_deref(),
            Some(b.as_str())
        );
        assert_eq!(resolve_id("gone:1", &ids, None), None);
        assert_eq!(resolve_id("hello:native", &ids, Some("sha256:other")), None);
    }

    #[test]
    fn the_builder_is_chosen_by_flag_then_environment_then_setting() {
        let unused = || panic!("the setting is not read when something else decided");
        assert!(choose(Some(true), Some("0"), unused));
        assert!(!choose(Some(false), Some("1"), unused));
        assert!(!choose(Some(false), None, unused));
        assert!(!choose(None, Some("0"), unused));
        assert!(!choose(None, Some("off"), unused));
        assert!(choose(None, Some("1"), unused));
        assert!(choose(None, None, || true));
        assert!(!choose(None, None, || false));
        assert_eq!(asked(br#"{"context":"/w","builder":"kiri"}"#), Some(true));
        assert_eq!(asked(br#"{"context":"/w","builder":"forge"}"#), Some(true));
        assert_eq!(
            asked(br#"{"context":"/w","builder":"buildkit"}"#),
            Some(false)
        );
        assert_eq!(
            asked(br#"{"context":"/w"}"#),
            None,
            "an older kiri build asks nothing"
        );
        assert_eq!(asked(br#"{"context":"/w","builder":"other"}"#), None);
        assert_eq!(asked(b"not json"), None);
    }

    #[test]
    fn reads_the_ask() {
        let a = parse(br#"{"context":"/w/app","dockerfile":"sub/Dockerfile.dev","tags":["app"],"build_args":{"A":"1"},"labels":{"l":"v"},"target":"t","no_cache":true}"#).unwrap();
        assert_eq!(a.context, PathBuf::from("/w/app"));
        assert_eq!(a.dockerfile_name, "Dockerfile.dev");
        assert_eq!(a.tags, ["docker.io/library/app:latest"]);
        assert_eq!(a.build_args["A"], "1");
        assert_eq!(a.labels["l"], "v");
        assert_eq!(a.target, "t");
        assert!(a.no_cache);
        let f = parse(br#"{"context":"/w","no_cache_filter":["a","B"]}"#).unwrap();
        assert_eq!(f.no_cache_filter, ["a", "B"]);
        assert!(parse(br#"{"context":"rel"}"#).is_err());
        let _ = (
            &a.dockerfile,
            &a.dockerfile_text,
            &a.platform,
            a.rewrite_timestamp,
            &a.exporter_epoch,
            a.timing,
            &a.secrets,
        );
    }

    #[test]
    fn reads_the_build_wide_run_options() {
        let a = parse(br#"{"context":"/w","network":"host","allow":["network.host"],"shm_size":134217728,"ulimits":[{"name":"nofile","soft":1062,"hard":-1}]}"#).unwrap();
        assert_eq!(a.network, Network::Host);
        assert!(a.entitlements.contains("network.host"));
        assert_eq!(a.shm_size, 134_217_728);
        assert_eq!(
            a.ulimits,
            [Ulimit {
                name: "nofile".into(),
                soft: 1062,
                hard: -1
            }]
        );
        assert_eq!(
            parse(br#"{"context":"/w","network":"none"}"#)
                .unwrap()
                .network,
            Network::None
        );
        assert_eq!(
            parse(br#"{"context":"/w"}"#).unwrap().network,
            Network::Default
        );
        assert!(parse(br#"{"context":"/w","network":"bridge"}"#).is_err());
        assert!(parse(br#"{"context":"/w","ulimits":[{"name":"nofile"}]}"#).is_err());
        let a =
            parse(br#"{"context":"/w","build_contexts":{"s":{"url":"http://h/s.tar"}}}"#).unwrap();
        assert_eq!(
            a.named_contexts["s"],
            NamedContext::Url("http://h/s.tar".into())
        );
        assert!(
            parse(br#"{"context":"/w","build_contexts":{"s":{"url":"file:///etc"}}}"#).is_err()
        );
    }

    #[test]
    fn a_git_address_as_a_context_goes_to_buildkit() {
        let gits = [
            "https://example.invalid/o/r.git",
            "http://example.invalid/o/r.git#main",
            "https://example.invalid/o/r.git#v1.0:sub/dir",
            "https://example.invalid/o/r.git?ref=main&subdir=sub",
            "http://h:8999/repo.git?tag=v0.0.2#refs/tags/v0.0.2",
            "http://h/repo.git?invalid=1",
            "git@example.invalid:o/r.git",
            "ssh://git@example.invalid/o/r.git",
            "git://example.invalid/o/r.git",
            "github.com/o/r",
        ];
        for u in gits {
            for args in [json!({}), json!({"SOURCE_DATE_EPOCH": "context"})] {
                let body =
                    json!({"context": "/", "context_url": u, "build_args": args}).to_string();
                assert_eq!(
                    git_fallback(body.as_bytes()),
                    Some("a remote context"),
                    "{u}"
                );
            }
            let body = json!({"context": "/w", "build_contexts": {"n": {"url": u}}}).to_string();
            assert_eq!(
                git_fallback(body.as_bytes()),
                Some("--build-context"),
                "{u}"
            );
            assert!(
                parse(body.as_bytes()).is_err(),
                "never a URL to download: {u}"
            );
        }
        for u in ["http://h/ctx.tar", "https://h/Dockerfile"] {
            let body =
                json!({"context": "/", "context_url": u, "build_contexts": {"n": {"url": u}}})
                    .to_string();
            assert_eq!(git_fallback(body.as_bytes()), None, "{u}");
        }
    }

    #[test]
    fn the_sweep_removes_everything_a_killed_build_left() {
        let base = std::env::temp_dir().join(format!("kiri-sweep-all-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (mine, other, outside) = (
            base.join("a/build"),
            base.join("b/build"),
            base.join("outside"),
        );
        for d in [
            mine.join("tmp"),
            mine.join("ephemeral"),
            mine.join("binds"),
            other.join("tmp"),
            outside.clone(),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(outside.join("keep"), b"x").unwrap();
        let eph_left = private_dir(&mine.join("ephemeral"), "eph").unwrap();
        std::fs::write(eph_left.join("deadbeef.tar"), b"tar").unwrap();
        let bodies = private_dir(&mine.join("tmp"), "kiri-build-bodies").unwrap();
        let mut deep = bodies.clone();
        for _ in 0..50 {
            deep = deep.join("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("body"), b"b").unwrap();
        std::fs::write(mine.join("tmp/kiri-epoch-download-0123"), vec![0u8; 4096]).unwrap();
        std::fs::write(mine.join("tmp/kiri-layer-spool-77"), b"spool").unwrap();
        std::os::unix::fs::symlink(&outside, mine.join("tmp/kiri-link")).unwrap();
        std::os::unix::fs::symlink(&outside, bodies.join("link")).unwrap();
        let url = private_dir(&mine.join("tmp"), "kiri-url-context").unwrap();
        std::fs::write(url.join("Dockerfile"), b"FROM scratch\n").unwrap();
        let bind = mine.join("binds/bind-00aa11bb22cc");
        std::fs::create_dir(&bind).unwrap();
        std::fs::write(mine.join("binds/bind-file0011"), b"").unwrap();
        #[cfg(target_os = "linux")]
        // SAFETY: plain calls with NUL-terminated paths.
        let mounted = unsafe { libc::geteuid() } == 0 && {
            let (from, to) = (
                std::ffi::CString::new(outside.to_str().unwrap()).unwrap(),
                std::ffi::CString::new(bind.to_str().unwrap()).unwrap(),
            );
            unsafe {
                libc::mount(
                    from.as_ptr(),
                    to.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                ) == 0
            }
        };
        #[cfg(not(target_os = "linux"))]
        let mounted = false;
        let theirs = private_dir(&other.join("tmp"), "kiri-build-bodies").unwrap();
        sweep_build_folders(&mine);
        let left: Vec<_> = std::fs::read_dir(mine.join("tmp"))
            .unwrap()
            .chain(std::fs::read_dir(mine.join("ephemeral")).unwrap())
            .chain(std::fs::read_dir(mine.join("binds")).unwrap())
            .flatten()
            .map(|e| e.path())
            .collect();
        assert!(
            left.is_empty(),
            "left behind: {left:?} (bind mounted: {mounted})"
        );
        assert_eq!(
            std::fs::read(outside.join("keep")).unwrap(),
            b"x",
            "a link or a bind was followed"
        );
        assert!(theirs.exists(), "another engine's folder was swept");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn url_contexts_live_in_the_engines_folder_and_the_sweep_touches_no_other() {
        let base = std::env::temp_dir().join(format!("kiri-sweep-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (mine, other) = (base.join("engine-a/tmp"), base.join("engine-b/tmp"));
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let live = private_dir(&other, "kiri-url-context").unwrap();
        let left = private_dir(&mine, "kiri-url-context").unwrap();
        assert!(left.starts_with(&mine), "{}", left.display());
        sweep_build_folders(mine.parent().unwrap());
        assert!(!left.exists(), "this engine's leftover is swept");
        assert!(live.exists(), "another engine's live context was removed");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn live_worker_builds_from_scratch_caches_and_prunes() {
        use std::io::Read as _;
        let _env_guard = crate::forge_mgr::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let fallback_bin = Path::new("/private/tmp/kiri-target-forge-bin/release/kiri-forge");
        let forge_bin = match std::env::var("KIRI_FORGE_BIN")
            .ok()
            .filter(|s| !s.is_empty())
        {
            Some(p) if Path::new(&p).is_file() => PathBuf::from(p),
            _ if fallback_bin.is_file() => fallback_bin.to_path_buf(),
            _ => return,
        };
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|_| std::env::temp_dir())
            .join(format!(
                "kiri-live-forge-e2e-{}",
                super::super::engine::random_hex(8)
            ));
        let state_dir = base.join("state");
        let engine_root = base.join("engine");
        let ctx = base.join("ctx");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&ctx).unwrap();
        std::fs::write(ctx.join("stage.txt"), b"intermediate stage bytes\n").unwrap();
        std::fs::write(
            ctx.join("hello.txt"),
            b"hello from standalone kiri-forge!\n",
        )
        .unwrap();
        std::fs::write(
            ctx.join("Dockerfile"),
            b"FROM scratch AS stage1\nCOPY stage.txt /stage.txt\nFROM scratch\nCOPY --from=stage1 /stage.txt /from_stage1.txt\nCOPY hello.txt /hello.txt\nLABEL org.example.test=ok\n",
        )
        .unwrap();

        let prev_bin = std::env::var_os("KIRI_FORGE_BIN");
        // SAFETY: serialized under TEST_ENV_LOCK without touching HOME.
        unsafe {
            std::env::set_var("KIRI_FORGE_BIN", &forge_bin);
        }

        let engine = super::super::engine::boot_without_vm(&engine_root);

        let do_build = || -> String {
            let body = serde_json::to_vec(&json!({
                "context": ctx,
                "builder": "forge",
                "tags": ["forge-e2e:1"],
            }))
            .unwrap();
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let eng = Arc::clone(&engine);
            let st = state_dir.clone();
            let t = std::thread::spawn(move || {
                build_on_thread_in(&body, &st, &eng, &mut server).unwrap();
            });
            let mut raw = String::new();
            client.read_to_string(&mut raw).unwrap();
            t.join().unwrap();
            raw
        };

        let first = do_build();
        assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first}");
        assert!(first.contains("\"aux\":{\"ID\":\"sha256:"), "{first}");
        let second = do_build();
        assert!(second.contains("CACHED"), "{second}");

        let img = engine
            .store
            .find("forge-e2e:1")
            .unwrap()
            .expect("built image recorded in store");
        assert_eq!(img.layers.len(), 2);
        let layer_path = engine.store.blob_path(&img.layers[1].digest).unwrap();
        let mut archive = tar::Archive::new(std::fs::File::open(layer_path).unwrap());
        let mut saw_hello = false;
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            if entry.path_bytes().as_ref() == b"hello.txt" {
                let mut content = Vec::new();
                entry.read_to_end(&mut content).unwrap();
                assert_eq!(content, b"hello from standalone kiri-forge!\n");
                saw_hello = true;
            }
        }
        assert!(saw_hello, "hello.txt missing from COPY layer tar");

        // Verify GET /kiri/build-path?image=forge-e2e:1 reports `native\n`.
        let (mut pc, mut ps) = UnixStream::pair().unwrap();
        let path_req = Request::internal(
            "GET",
            "/kiri/build-path",
            &[("image", "forge-e2e:1")],
            Vec::new(),
        );
        get_path_in(&path_req, &engine, &state_dir.join("build"), &mut ps).unwrap();
        drop(ps);
        let mut path_resp = String::new();
        pc.read_to_string(&mut path_resp).unwrap();
        assert!(path_resp.ends_with("\r\n\r\nnative\n"), "{path_resp}");

        // Verify step-cache records & prune over RPC (`buildcache::WorkerSteps`).
        // Stage 1's COPY layer is not in `forge-e2e:1`'s final manifest, so it is
        // unshared (`Shared == false`) and pruning reclaims its blob bytes!
        let steps = super::super::buildcache::WorkerSteps {
            state_dir: state_dir.clone(),
        };
        let caches = super::super::buildcache::Caches {
            steps: &steps,
            store: &engine.store,
            mounts: None,
        };
        let rows = super::super::buildcache::rows(&caches);
        assert_eq!(rows.len(), 3, "expected 3 cached COPY steps: {rows:?}");
        assert!(
            rows.iter()
                .any(|r| r["Shared"] == false && r["Size"].as_u64().unwrap_or(0) > 0),
            "{rows:?}"
        );
        let (deleted, reclaimed) = super::super::buildcache::prune(
            &caches,
            &super::super::buildcache::Selection {
                all: true,
                ..Default::default()
            },
        );
        assert_eq!(
            deleted.len(),
            3,
            "expected cache prune to delete all 3 step records"
        );
        assert!(
            reclaimed > 0,
            "expected cache prune to reclaim unshared stage1 layer bytes"
        );

        forge_mgr::shutdown_worker_in(&state_dir);
        drop(engine);
        // SAFETY: restoring test env var under TEST_ENV_LOCK.
        unsafe {
            match prev_bin {
                Some(v) => std::env::set_var("KIRI_FORGE_BIN", v),
                None => std::env::remove_var("KIRI_FORGE_BIN"),
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn not_installed_respects_no_auto_install_and_returns_fallback() {
        let _env_guard = crate::forge_mgr::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev_bin = std::env::var_os("KIRI_FORGE_BIN");
        let prev_no = std::env::var_os("KIRI_FORGE_NO_AUTO_INSTALL");
        let base = std::env::temp_dir().join(format!(
            "kiri-no-autoinstall-{}",
            super::super::engine::random_hex(6)
        ));
        std::fs::create_dir_all(&base).unwrap();
        // SAFETY: serialized under TEST_ENV_LOCK.
        unsafe {
            std::env::set_var("KIRI_FORGE_BIN", base.join("missing-kiri-forge"));
            std::env::set_var("KIRI_FORGE_NO_AUTO_INSTALL", "1");
        }
        let Err(Ok(v)) = connect_or_auto_install(&base, Some(true)) else {
            panic!("expected fallback JSON when kiri-forge is missing and auto-install disabled");
        };
        assert_eq!(
            v["fallback"].as_str(),
            Some("kiri-forge is not installed (run `kiri builder update` to download it)")
        );
        unsafe {
            match prev_bin {
                Some(v) => std::env::set_var("KIRI_FORGE_BIN", v),
                None => std::env::remove_var("KIRI_FORGE_BIN"),
            }
            match prev_no {
                Some(v) => std::env::set_var("KIRI_FORGE_NO_AUTO_INSTALL", v),
                None => std::env::remove_var("KIRI_FORGE_NO_AUTO_INSTALL"),
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn worker_build_request_advertises_ephemeral_layer_files() {
        let base = std::env::temp_dir().join(format!(
            "kiri-op-req-{}",
            super::super::engine::random_hex(6)
        ));
        let state_dir = base.join("state");
        let engine_root = base.join("engine");
        std::fs::create_dir_all(&state_dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&engine_root);
        let mut ports = Ports::new(engine);
        ports.state_dir = Some(state_dir.clone());

        let ask = parse(br#"{"context":"/w"}"#).unwrap();
        let (worker_client, worker_server) = UnixStream::pair().unwrap();
        let (cancel_r, _cancel_w) = UnixStream::pair().unwrap();
        let (mut http_w, _http_r) = UnixStream::pair().unwrap();
        let mut out = Lines {
            w: &mut http_w,
            broken: true,
        };
        let want_id = format!("sha256:{}", "cd".repeat(32));
        let reply_id = want_id.clone();

        let peer = std::thread::spawn(move || {
            let (frame, fds) = forge_rpc::recv_frame(&worker_server).unwrap().unwrap();
            assert_eq!(fds.len(), 1);
            assert_eq!(frame["op"].as_str(), Some("build"));
            assert_eq!(frame["ephemeral_layer_files"].as_bool(), Some(true));
            forge_rpc::send_frame(
                &worker_server,
                &json!({"done": "built", "id": reply_id}),
                &[],
            )
            .unwrap();
        });

        let done = run_on_worker(
            &ask,
            &state_dir,
            None,
            None,
            &ports,
            worker_client,
            cancel_r,
            &mut out,
        )
        .unwrap_or_else(|e| panic!("run_on_worker failed: {}", e.message));
        peer.join().unwrap();
        match done {
            Done::Built(id) => assert_eq!(id, want_id),
            Done::Fallback(r) => panic!("unexpected fallback {r}"),
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
