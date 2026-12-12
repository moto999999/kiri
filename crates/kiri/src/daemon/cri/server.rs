//! CRI gRPC server lifecycle: bind, permissions, stale-cleanup, and the
//! dedicated Tokio thread that serves. No Docker accept loop is touched; the
//! listener is independent and the CRI server never depends on Docker
//! binding.
//!
//! Lifecycle (`docs/native-cri/architecture.md` §4.2/§4.5):
//! 1. `start` — binds the socket synchronously on the caller's thread (stale
//!    file removed, parent dir created, 0660 + `KIRI_SOCKET_GROUP`-style
//!    group access — the exact same discipline as the Docker socket), then
//!    spawns a dedicated Tokio thread to serve. The thread is deliberately
//!    separate from the Docker HTTP accept loop and from any other thread.
//!    The runtime configuration (`config.rs`; `KIRI_CRI_SANDBOX_IMAGE` and
//!    the pause-image default) is captured and validated once by the caller
//!    (`daemon::run`) and passed in — nothing in this module reads the
//!    environment.
//! 2. `shutdown` — signals the serve loop to stop, joins the thread with a
//!    bounded wait, and removes the socket file **only if it is still the
//!    socket this server bound** (dev+inode recorded at bind): a successor
//!    daemon that re-bound the path while this server was shutting down
//!    must not have its live socket unlinked by its predecessor (observed
//!    in the M2.6b lab, where a slow shutdown removed the next daemon's
//!    `cri.sock` path and kubelet could no longer connect).
//!
//! Socket path (`cri_socket_path`): `KIRI_CRI_SOCKET` env override, else
//! `/run/kiri/cri.sock` for the root daemon, else `~/.kiri/run/cri.sock`
//! beside the Docker home socket — the same convention the Docker socket
//! follows.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tokio::sync::oneshot;

use crate::daemon;
use crate::daemon::cri::config::CriConfig;
use crate::daemon::cri::generated::runtime_v1::{image_service_server, runtime_service_server};
use crate::daemon::cri::image::ImageServiceImpl;
use crate::daemon::cri::pod::PodSandboxStore;
use crate::daemon::cri::runtime::RuntimeServiceImpl;
use crate::daemon::engine::Engine;
use crate::diag;

/// `KIRI_CRI_SOCKET` env override, else `/run/kiri/cri.sock` (root daemon), else
/// `~/.kiri/run/cri.sock` beside the Docker home socket. Same convention as
/// the Docker socket (`socket_path_for`).
pub(crate) fn cri_socket_path() -> io::Result<PathBuf> {
    if let Some(s) = std::env::var_os("KIRI_CRI_SOCKET") {
        return Ok(PathBuf::from(s));
    }
    // SAFETY: geteuid cannot fail.
    let linux_root = cfg!(target_os = "linux") && unsafe { libc::geteuid() } == 0;
    if linux_root {
        return Ok(PathBuf::from("/run/kiri/cri.sock"));
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("HOME is not set"))?;
    Ok(home.join(crate::flavor::STATE.get()).join("run/cri.sock"))
}

impl std::fmt::Debug for CriServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CriServer")
            .field("path", &self.path)
            .field("running", &self.thread.is_some())
            .finish()
    }
}

/// RAII handle on the CRI gRPC listener. Dropping it shuts the server down.
pub(crate) struct CriServer {
    path: PathBuf,
    /// (dev, inode) of the socket file as bound by `start`, so shutdown
    /// removes only *our* socket file — never a successor's (see the
    /// module docs). `None` only if the identity could not be read
    /// right after binding, in which case shutdown falls back to the
    /// historical unconditional removal.
    socket_id: Option<(u64, u64)>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// The (device, inode) identity of the file at `path`, on Unix.
fn socket_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// Removes the socket file at `path` only when it is still the file
/// identified by `expected` (or unconditionally when `expected` is
/// `None`, the bind-identity-unavailable fallback).
fn remove_own_socket(path: &Path, expected: Option<(u64, u64)>) {
    match expected {
        Some(id) if socket_identity(path) != Some(id) => {}
        _ => {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl CriServer {
    /// Binds the socket synchronously and spawns the serving thread.
    ///
    /// The runtime configuration (`CriConfig`, captured and validated once
    /// by the caller — see `daemon::run` — and never re-read per RPC) is
    /// moved into the serving thread. Binding errors propagate before any
    /// thread is spawned, so a bind failure never leaves a half-started
    /// server. If the serving thread cannot be spawned, the freshly-bound
    /// socket file is removed.
    pub(crate) fn start(
        path: &Path,
        access_group: Option<&std::ffi::OsStr>,
        engine: Arc<Engine>,
        config: CriConfig,
    ) -> io::Result<Self> {
        // Resolve the streaming advertise host before binding anything:
        // an unspecified bind with no advertised host is a config error
        // (see `cri/config.rs`), surfaced here as a startup failure.
        let stream_advertise = config.stream_advertise_host()?;
        let listener = daemon::bind_daemon_socket(path, access_group)?;
        let socket_id = socket_identity(path);
        // M2.7b: bind the HTTP streaming endpoint synchronously too, so
        // a bind failure fails CRI startup deterministically (instead
        // of serving gRPC with streaming RPCs that can only fail). The
        // advertised base URL uses the real bound port.
        let stream_listener = match std::net::TcpListener::bind(config.stream_bind()) {
            Ok(listener) => listener,
            Err(e) => {
                remove_own_socket(path, socket_id);
                return Err(e);
            }
        };
        let stream_base_url = match stream_listener.local_addr() {
            Ok(addr) => format!("http://{}:{}", url_host(&stream_advertise), addr.port()),
            Err(e) => {
                remove_own_socket(path, socket_id);
                return Err(e);
            }
        };
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let thread = match std::thread::Builder::new()
            .name("kiri-cri".into())
            .spawn(move || {
                run_serving(
                    listener,
                    stream_listener,
                    stream_base_url,
                    engine,
                    config,
                    shutdown_rx,
                );
            }) {
            Ok(thread) => thread,
            Err(e) => {
                remove_own_socket(path, socket_id);
                return Err(e);
            }
        };
        Ok(Self {
            path: path.to_path_buf(),
            socket_id,
            shutdown_tx: Some(shutdown_tx),
            thread: Some(thread),
        })
    }

    /// Removes the socket file (only if it is still ours) and joins the
    /// serving thread (bounded). Idempotent.
    pub(crate) fn shutdown(&mut self) {
        let path = self.path.clone();
        let tx = self.shutdown_tx.take();
        let thread = self.thread.take();
        if let Some(tx) = tx {
            // Signal the serve loop to return; an already-closed sender just
            // means the loop already exited.
            let _ = tx.send(());
        }
        if let Some(thread) = thread {
            bounded_join(thread);
        }
        remove_own_socket(&path, self.socket_id);
    }

    #[cfg(test)]
    pub(crate) fn socket_path(&self) -> &Path {
        &self.path
    }
}

impl Drop for CriServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn bounded_join(thread: std::thread::JoinHandle<()>) {
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = thread.join();
        let _ = done_tx.send(());
    });
    let _ = done_rx.recv_timeout(std::time::Duration::from_secs(5));
}

/// Formats an advertised host for a URL authority: IPv6 literals get
/// brackets, everything else (IPv4, hostnames) is used verbatim.
fn url_host(advertise: &str) -> String {
    if advertise.contains(':') {
        format!("[{advertise}]")
    } else {
        advertise.to_string()
    }
}

async fn serve_until_shutdown(
    std_listener: std::os::unix::net::UnixListener,
    stream_listener: std::net::TcpListener,
    stream_base_url: String,
    engine: Arc<Engine>,
    config: CriConfig,
    shutdown: oneshot::Receiver<()>,
) -> Result<(), String> {
    // `UnixListener::from_std` requires a non-blocking listener.
    std_listener
        .set_nonblocking(true)
        .map_err(|e| e.to_string())?;
    let listener = tokio::net::UnixListener::from_std(std_listener).map_err(|e| e.to_string())?;

    // M2.3a — reconcile the durable CRI sandbox records with actual Engine
    // state once, before the listener accepts requests. Never per-RPC.
    // `load` never fails hard: a missing or corrupt file yields a fresh,
    // diagnostically-labelled store.
    let (mut pod_store, load_damage) = PodSandboxStore::load(engine.store.root());
    let recovery_diagnostics = pod_store.recover(&engine);
    let mut all_diagnostics = load_damage;
    all_diagnostics.extend(recovery_diagnostics.iter().cloned());
    for d in all_diagnostics {
        diag::warn!("CRI sandbox recovery", diagnostic = &d);
    }
    let pod_store = Arc::new(Mutex::new(pod_store));

    // M2.4: retry CNI DELs left pending by a crash (records whose pause
    // is no longer running). Runs before the listener accepts requests;
    // plugin execution is bounded by the executor timeout.
    {
        let executor = config.cni_executor();
        let engine_retry = engine.clone();
        let store_retry = pod_store.clone();
        let retry_diagnostics = tokio::task::spawn_blocking(move || {
            crate::daemon::cri::lifecycle::retry_pending_cni_dels(
                &engine_retry,
                &executor,
                &store_retry,
            )
        })
        .await
        .unwrap_or_else(|e| vec![format!("CNI DEL retry did not run: {e}")]);
        for d in retry_diagnostics {
            diag::warn!("CRI CNI DEL retry", diagnostic = &d);
        }
    }

    // M2.7b: the HTTP streaming endpoint (Exec/Attach/PortForward
    // sessions) starts and stops with this CRI server, on the same
    // Tokio runtime. It shares the RuntimeServiceImpl's session
    // manager; the advertised base URL carries the bound port.
    let streaming_manager = Arc::new(crate::daemon::cri::streaming::SessionManager::new());
    let mut streaming_server = crate::daemon::cri::streaming::StreamingServer::start(
        stream_listener,
        streaming_manager.clone(),
        crate::daemon::cri::remotecommand::session_handler(
            engine.clone(),
            streaming_manager.clone(),
        ),
    )
    .map_err(|e| format!("starting CRI streaming server: {e}"))?;
    diag::info!("CRI streaming server ready", bind = stream_base_url.clone());

    let image_service = image_service_server::ImageServiceServer::new(ImageServiceImpl::new(
        engine.clone(),
        config.clone(),
        pod_store.clone(),
    ));
    let runtime_service = runtime_service_server::RuntimeServiceServer::new(
        RuntimeServiceImpl::new(engine.clone(), config, pod_store, recovery_diagnostics)
            .with_streaming(streaming_manager, Some(stream_base_url)),
    );
    let served = tonic::transport::Server::builder()
        .add_service(runtime_service)
        .add_service(image_service)
        .serve_with_incoming_shutdown(
            tokio_stream::wrappers::UnixListenerStream::new(listener),
            async {
                // Complete when the shutdown signal arrives, whether or
                // not it was already sent before the loop started.
                let _ = shutdown.await;
            },
        )
        .await
        .map_err(|e| e.to_string());
    // Shutdown order: gRPC stops accepting first (above), then every
    // streaming session is aborted and cleared deterministically.
    streaming_server.shutdown().await;
    served
}

fn run_serving(
    listener: std::os::unix::net::UnixListener,
    stream_listener: std::net::TcpListener,
    stream_base_url: String,
    engine: Arc<Engine>,
    config: CriConfig,
    shutdown: oneshot::Receiver<()>,
) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("CRI tokio runtime: {e}"));
    if let Err(e) = rt.block_on(serve_until_shutdown(
        listener,
        stream_listener,
        stream_base_url,
        engine,
        config,
        shutdown,
    )) {
        diag::error!("CRI server thread stopped", error = e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::generated::runtime_v1::{
        CgroupDriver, CheckpointContainerRequest, CheckpointPodRequest, RunPodSandboxRequest,
        RuntimeConfigRequest,
        StatusRequest, VersionRequest, runtime_service_client,
    };
    use crate::daemon::engine::boot_without_vm;
    use tonic::Request;

    /// The default runtime configuration, for the lifecycle tests that do
    /// not exercise configuration (capture + validation live in `config.rs`
    /// and in `daemon::run`).
    fn default_config() -> CriConfig {
        // Deterministic CNI state on any host: empty search dirs, so
        // NetworkReady is false (no config) regardless of host installs.
        CriConfig::from_value("").unwrap().with_cni(
            Some(PathBuf::from("/nonexistent-kiri-test-cni-conf")),
            Some(PathBuf::from("/nonexistent-kiri-test-cni-bin")),
            std::time::Duration::from_secs(5),
        )
    }

    /// A temp socket path plus a booted (VM-free) engine, never the
    /// production `/run/kiri/cri.sock`.
    fn socket_fixture(name: &str) -> (PathBuf, PathBuf, Arc<Engine>) {
        let root =
            std::env::temp_dir().join(format!("kiri-cri-server-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::create_dir_all(&root);
        let sock = root.join("cri.sock");
        let engine = boot_without_vm(&root);
        (root, sock, engine)
    }

    #[tokio::test]
    async fn version_answers_over_unix_socket() {
        let (_root, sock, engine) = socket_fixture("version");
        let server = CriServer::start(&sock, None, engine, default_config()).unwrap();

        let mut client = runtime_service_client::RuntimeServiceClient::connect(format!(
            "unix://{}",
            sock.display()
        ))
        .await
        .unwrap();
        let resp = client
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

        drop(client);
        drop(server);
        assert!(!sock.exists());
    }

    #[tokio::test]
    async fn runtime_config_and_status_answer_over_unix_socket() {
        let (_root, sock, engine) = socket_fixture("config_status");
        let server = CriServer::start(&sock, None, engine, default_config()).unwrap();

        let mut client = runtime_service_client::RuntimeServiceClient::connect(format!(
            "unix://{}",
            sock.display()
        ))
        .await
        .unwrap();

        let resp = client
            .runtime_config(Request::new(RuntimeConfigRequest {}))
            .await
            .unwrap();
        let linux = resp.get_ref().linux.as_ref().unwrap();
        assert_eq!(linux.cgroup_driver, CgroupDriver::Cgroupfs as i32);

        let resp = client
            .status(Request::new(StatusRequest { verbose: false }))
            .await
            .unwrap();
        let got = resp.get_ref();
        let cond = &got.status.as_ref().unwrap().conditions;
        assert_eq!(cond.len(), 2);
        assert_eq!(cond[0].r#type, "RuntimeReady");
        assert!(cond[0].status);
        assert_eq!(cond[1].r#type, "NetworkReady");
        assert!(!cond[1].status);
        assert!(got.info.is_empty());

        drop(client);
        drop(server);
        assert!(!sock.exists());
    }

    #[tokio::test]
    async fn unsupported_rpc_is_unimplemented_over_unix_socket() {
        let (_root, sock, engine) = socket_fixture("unimplemented_wire");
        let server = CriServer::start(&sock, None, engine, default_config()).unwrap();

        let mut client = runtime_service_client::RuntimeServiceClient::connect(format!(
            "unix://{}",
            sock.display()
        ))
        .await
        .unwrap();
        // RunPodSandbox is implemented (M2.3b) — the five lifecycle RPCs are
        // not UNIMPLEMENTED stubs, and the ImageService RPCs are implemented
        // (M2.5). CheckpointContainer landed at M2.15; a still-unimplemented
        // RPC over a real unix socket is covered by CheckpointPod below
        // (pod checkpoint/restore stays out of scope).
        let err = client
            .checkpoint_pod(Request::new(CheckpointPodRequest {
                pod_sandbox_id: "anything".into(),
                output_path: "/tmp/nowhere".into(),
                container_ids: vec!["anything".into()],
                options: Default::default(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);

        drop(client);
        drop(server);
        assert!(!sock.exists());
    }

    /// M2.15 disposable-VM client: run the built test binary inside a
    /// guest VM against a real daemon+agent+CRIU. Env-driven:
    /// `KIRI_CKPT_SOCK` (default `/run/kiri/cri.sock`),
    /// `KIRI_CKPT_CONTAINER`, `KIRI_CKPT_LOCATION` (required),
    /// `KIRI_CKPT_TIMEOUT` (seconds, default 0 = CRI default),
    /// `KIRI_CKPT_EXPECT` (`ok` or a tonic `Code` debug name such as
    /// `FailedPrecondition`). Ignored in normal test runs.
    #[tokio::test]
    #[ignore = "M2.15 disposable-VM integration client (see checkpoint-capture-report.md)"]
    async fn checkpoint_container_vm_client() {
        let sock = std::env::var("KIRI_CKPT_SOCK")
            .unwrap_or_else(|_| "/run/kiri/cri.sock".to_string());
        let container_id = std::env::var("KIRI_CKPT_CONTAINER")
            .expect("KIRI_CKPT_CONTAINER is required");
        let location =
            std::env::var("KIRI_CKPT_LOCATION").expect("KIRI_CKPT_LOCATION is required");
        let timeout: i64 = std::env::var("KIRI_CKPT_TIMEOUT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let expect = std::env::var("KIRI_CKPT_EXPECT").unwrap_or_else(|_| "ok".to_string());
        let mut client = runtime_service_client::RuntimeServiceClient::connect(format!(
            "unix://{sock}"
        ))
        .await
        .expect("connect to CRI socket");
        let result = client
            .checkpoint_container(Request::new(CheckpointContainerRequest {
                container_id,
                location,
                timeout,
            }))
            .await;
        match (result, expect.as_str()) {
            (Ok(_), "ok") => println!("CKPT_OK"),
            (Ok(_), other) => panic!("expected error {other}, got success"),
            (Err(e), "ok") => panic!("expected success, got {:?}: {}", e.code(), e.message()),
            (Err(e), other) => {
                assert_eq!(
                    format!("{:?}", e.code()),
                    other,
                    "unexpected error: {}",
                    e.message()
                );
                println!("CKPT_ERR {:?} {}", e.code(), e.message());
            }
        }
    }

    #[test]
    fn start_cleans_stale_socket_file() {
        let (_root, sock, engine) = socket_fixture("stale");
        // Stale file left by a daemon that died: bind must not refuse it.
        std::fs::write(&sock, b"").unwrap();
        let server = CriServer::start(&sock, None, engine, default_config()).unwrap();
        assert!(sock.exists());
        drop(server);
        assert!(!sock.exists());
    }

    #[test]
    fn socket_mode_matches_bind_daemon_socket_behavior() {
        // Tests run as a non-root user (non-linux root): the shared
        // `bind_daemon_socket` keeps the socket at 0600 — never world-
        // writable — exactly like the Docker socket.
        let (_root, sock, engine) = socket_fixture("mode");
        let server = CriServer::start(&sock, None, engine, default_config()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode should be 0600 for a non-root daemon");
        drop(server);
        assert!(!sock.exists());
    }

    #[test]
    fn socket_path_prefers_explicit_env_override() {
        // `cri_socket_path` reads the `KIRI_CRI_SOCKET` override before
        // falling back to the platform default. The env var is set and
        // restored within this single test only; no other test reads it,
        // and restoration happens before the test returns.
        let prev = std::env::var_os("KIRI_CRI_SOCKET");
        // SAFETY: no other test reads or writes `KIRI_CRI_SOCKET` concurrently
        // and the value is restored before this test returns.
        unsafe { std::env::set_var("KIRI_CRI_SOCKET", "/tmp/kiri-cri-override-test.sock") };
        assert_eq!(
            cri_socket_path().unwrap(),
            PathBuf::from("/tmp/kiri-cri-override-test.sock")
        );
        // SAFETY: restoring the previous value, which is only disturbed
        // within this test.
        unsafe {
            match prev {
                Some(v) => std::env::set_var("KIRI_CRI_SOCKET", v),
                None => std::env::remove_var("KIRI_CRI_SOCKET"),
            }
        }
    }

    #[test]
    fn shutdown_does_not_unlink_a_successor_socket() {
        // M2.6b lab finding: a slow-shutting-down daemon unlinked the
        // socket path a successor daemon had just bound, leaving the
        // successor listening on an unlinked inode with no path for
        // kubelet to connect to. Shutdown must remove only its own
        // socket file (recorded dev+inode at bind).
        let (_root, sock, engine) = socket_fixture("successor");
        let mut server = CriServer::start(&sock, None, engine, default_config()).unwrap();
        assert!(sock.exists());
        // A successor re-binds the same path (unlink + bind, the same
        // thing bind_daemon_socket does for a stale file).
        std::fs::remove_file(&sock).unwrap();
        let successor = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        server.shutdown();
        assert!(
            sock.exists(),
            "shutdown removed a successor's socket file; clients can no longer connect by path"
        );
        drop(successor);
        let _ = std::fs::remove_file(&sock);
    }

    /// M2.6b regression: a Go gRPC client dialing a Unix socket without
    /// setting an authority (k3s's CRI readiness probe,
    /// `cri.Connection`/`WaitForService`) sends an **empty**
    /// `:authority` pseudo-header. Upstream h2 resets such streams with
    /// PROTOCOL_ERROR ("malformed authority"); our vendored h2 patch
    /// (vendor/h2/PATCH.md) treats it as absent. This test speaks raw
    /// HTTP/2 frames by hand — the `h2` client API cannot express an
    /// empty authority — against a real CRI server and asserts the
    /// Version RPC answers.
    #[test]
    fn version_answers_with_empty_authority_pseudo_header() {
        use std::io::{Read, Write};
        let (_root, sock, engine) = socket_fixture("empty-authority");
        let server = CriServer::start(&sock, None, engine, default_config()).unwrap();

        fn frame(out: &mut Vec<u8>, ty: u8, flags: u8, stream: u32, payload: &[u8]) {
            out.extend_from_slice(&[
                ((payload.len() >> 16) as u8),
                ((payload.len() >> 8) as u8),
                payload.len() as u8,
            ]);
            out.push(ty);
            out.push(flags);
            out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
            out.extend_from_slice(payload);
        }
        // HPACK literal-without-indexing (0x00) fields, short lengths.
        fn lit(out: &mut Vec<u8>, name: &str, value: &str) {
            out.push(0x00);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
            out.push(value.len() as u8);
            out.extend_from_slice(value.as_bytes());
        }

        let mut req = Vec::new();
        req.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        frame(&mut req, 0x4, 0x0, 0, &[]); // SETTINGS (empty)
        let mut hpack = Vec::new();
        hpack.push(0x83); // :method: POST (indexed 3)
        hpack.push(0x86); // :scheme: http (indexed 6)
        lit(&mut hpack, ":authority", ""); // <-- the k3s-probe shape
        lit(&mut hpack, ":path", "/runtime.v1.RuntimeService/Version");
        lit(&mut hpack, "content-type", "application/grpc");
        lit(&mut hpack, "te", "trailers");
        frame(&mut req, 0x1, 0x4, 1, &hpack); // HEADERS, END_HEADERS
        frame(&mut req, 0x0, 0x1, 1, &[0, 0, 0, 0, 0]); // DATA, END_STREAM: empty VersionRequest

        let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        stream.write_all(&req).unwrap();

        // Read frames until stream 1 ends; collect DATA payloads.
        let mut data = Vec::new();
        let mut saw_headers = false;
        let mut ended = false;
        let mut buf = [0u8; 16384];
        let mut pending: Vec<u8> = Vec::new();
        while !ended {
            if pending.len() < 9 {
                let n = stream.read(&mut buf).expect("server closed connection");
                assert!(n > 0, "connection closed before stream 1 completed");
                pending.extend_from_slice(&buf[..n]);
                continue;
            }
            let len =
                ((pending[0] as usize) << 16) | ((pending[1] as usize) << 8) | pending[2] as usize;
            let ty = pending[3];
            let flags = pending[4];
            let stream_id =
                u32::from_be_bytes([pending[5], pending[6], pending[7], pending[8]]) & 0x7fff_ffff;
            if pending.len() < 9 + len {
                let n = stream.read(&mut buf).expect("server closed connection");
                assert!(n > 0, "connection closed mid-frame");
                pending.extend_from_slice(&buf[..n]);
                continue;
            }
            let payload: Vec<u8> = pending.drain(..9 + len).skip(9).collect();
            if stream_id == 1 && ty == 0x3 {
                panic!("stream 1 was reset (payload: {payload:02x?}) — empty :authority regressed");
            }
            if stream_id == 1 && ty == 0x1 {
                saw_headers = true;
            }
            if stream_id == 1 && ty == 0x0 {
                data.extend_from_slice(&payload);
            }
            if stream_id == 1 && flags & 0x1 != 0 {
                ended = true;
            }
        }
        assert!(saw_headers, "no response HEADERS for stream 1");
        // VersionResponse proto bytes: contains "0.1.0" and "Kiri".
        let text = String::from_utf8_lossy(&data);
        assert!(
            text.contains("0.1.0"),
            "response DATA lacks version: {text:?}"
        );
        assert!(
            text.contains("Kiri"),
            "response DATA lacks runtime name: {text:?}"
        );

        drop(stream);
        drop(server);
        assert!(!sock.exists());
    }
}
