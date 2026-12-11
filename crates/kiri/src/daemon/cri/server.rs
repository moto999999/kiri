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
//!    bounded wait, and removes the socket file (same as the Docker socket).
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
    shutdown_tx: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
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
        let listener = daemon::bind_daemon_socket(path, access_group)?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let thread = match std::thread::Builder::new()
            .name("kiri-cri".into())
            .spawn(move || {
                run_serving(listener, engine, config, shutdown_rx);
            }) {
            Ok(thread) => thread,
            Err(e) => {
                let _ = std::fs::remove_file(path);
                return Err(e);
            }
        };
        Ok(Self {
            path: path.to_path_buf(),
            shutdown_tx: Some(shutdown_tx),
            thread: Some(thread),
        })
    }

    /// Removes the socket file and joins the serving thread (bounded).
    /// Idempotent.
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
        let _ = std::fs::remove_file(&path);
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

async fn serve_until_shutdown(
    std_listener: std::os::unix::net::UnixListener,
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

    let image_service = image_service_server::ImageServiceServer::new(ImageServiceImpl::new(
        engine.clone(),
        config.clone(),
    ));
    let runtime_service = runtime_service_server::RuntimeServiceServer::new(
        RuntimeServiceImpl::new(engine.clone(), config, pod_store, recovery_diagnostics),
    );
    tonic::transport::Server::builder()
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
        .map_err(|e| e.to_string())
}

fn run_serving(
    listener: std::os::unix::net::UnixListener,
    engine: Arc<Engine>,
    config: CriConfig,
    shutdown: oneshot::Receiver<()>,
) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("CRI tokio runtime: {e}"));
    if let Err(e) = rt.block_on(serve_until_shutdown(listener, engine, config, shutdown)) {
        diag::error!("CRI server thread stopped", error = e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::generated::runtime_v1::{
        CgroupDriver, ImageSpec, RemoveImageRequest, RunPodSandboxRequest, RuntimeConfigRequest,
        StatusRequest, VersionRequest, image_service_client, runtime_service_client,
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
        // not UNIMPLEMENTED stubs, and ListImages is implemented (M2.5a).
        // A still-unimplemented RPC over a real unix socket is covered by
        // the ImageService RemoveImage stub below (M2.5b implements it).

        let mut image_client =
            image_service_client::ImageServiceClient::connect(format!("unix://{}", sock.display()))
                .await
                .unwrap();
        let err = image_client
            .remove_image(Request::new(RemoveImageRequest {
                image: Some(ImageSpec {
                    image: "example/app:v1".into(),
                    ..Default::default()
                }),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);

        drop(client);
        drop(image_client);
        drop(server);
        assert!(!sock.exists());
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
}
