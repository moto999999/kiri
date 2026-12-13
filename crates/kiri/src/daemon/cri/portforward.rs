//! CRI `PortForward` (M2.7d): pod-network port forwarding over SPDY.
//!
//! The gRPC handler validates the sandbox and the requested port list
//! and mints a streaming session pinning the sandbox; each SPDY
//! subrequest pair (data + error streams, paired by `requestID`) then
//! dials its port **inside the sandbox's network namespace** — the
//! established CRI way (containerd/CRI-O enter the pod netns), because
//! a pod may bind a service on loopback only, which is unreachable via
//! the pod IP from the host namespace. Connecting to the pod IP from
//! the host would silently fail those cases, so it is not used.
//!
//! Namespace entry is done on a dedicated short-lived OS thread
//! ([`connect_in_netns`]): `setns` is per-thread, never process-wide,
//! and never runs on a Tokio worker. The connected socket is handed
//! back and copied asynchronously; the thread restores its own
//! namespace and exits immediately. hostNetwork sandboxes dial
//! loopback in the host namespace directly (no entry needed).
//!
//! No host listener is created per port: the SPDY endpoint is the
//! listener, each subrequest creates one outbound connection.

use std::collections::HashMap;
use std::io;
use std::net::TcpStream as StdTcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tonic::{Response, Status};

use crate::daemon::cri::generated::runtime_v1::NamespaceMode;
use crate::daemon::cri::generated::runtime_v1::*;
use crate::daemon::cri::pod::RecordState;
use crate::daemon::cri::runtime::RuntimeServiceImpl;
use crate::daemon::cri::spdy::{InboundStream, SpdyConnection, StreamHandle};
use crate::daemon::cri::streaming::{PortForwardSession, SessionKind};
use crate::daemon::engine::{Engine, Status as EngineStatus};
use crate::diag;

const STREAM_CREATION_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

// ---- connect backend seam -----------------------------------------------------

/// Dials one forwarded port for a session and returns the connected
/// socket. Production enters the sandbox netns; tests dial a loopback
/// echo server (or fail on purpose).
pub(crate) trait PortForwardBackend: Send + Sync {
    fn connect(&self, session: &PortForwardSession, port: u16) -> Result<StdTcpStream, String>;
}

/// The Engine-backed backend: resolves the pause's live pid per
/// connection (never a stale path pinned at RPC time) and dials
/// inside its network namespace.
pub(crate) struct EnginePortForwardBackend {
    pub(crate) engine: Arc<Engine>,
}

impl PortForwardBackend for EnginePortForwardBackend {
    fn connect(&self, session: &PortForwardSession, port: u16) -> Result<StdTcpStream, String> {
        let (running, pid) = self
            .engine
            .with(&session.pause_engine_id, |c| {
                (c.status == EngineStatus::Running, c.pid)
            })
            .map_err(|e| format!("sandbox pause is gone: {e:?}"))?;
        if !running {
            return Err("sandbox is not running".into());
        }
        if session.host_network {
            let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
            return StdTcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
                .map_err(|e| format!("connecting to 127.0.0.1:{port}: {e}"));
        }
        if pid == 0 {
            return Err("sandbox pause has no host pid".into());
        }
        let netns = format!("/proc/{pid}/ns/net");
        connect_in_netns(Path::new(&netns), port)
            .map_err(|e| format!("connecting to 127.0.0.1:{port} in the sandbox namespace: {e}"))
    }
}

/// Connects to `127.0.0.1:port` inside the network namespace at
/// `netns`, on a dedicated OS thread (see module docs). The thread
/// restores its original namespace before returning; the connected
/// socket stays attached to the target namespace.
pub(crate) fn connect_in_netns(netns: &Path, port: u16) -> io::Result<StdTcpStream> {
    let netns = netns.to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("kiri-cri-pf-dial".into())
        .spawn(move || {
            let result = connect_in_netns_on_thread(&netns, port);
            let _ = tx.send(result);
        })?;
    rx.recv()
        .map_err(|_| io::Error::other("dial thread died"))?
}

fn connect_in_netns_on_thread(netns: &Path, port: u16) -> io::Result<StdTcpStream> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let original = std::fs::File::open("/proc/self/ns/net")
            .map_err(|e| io::Error::other(format!("open own netns: {e}")))?;
        let target = std::fs::File::open(netns).map_err(|e| {
            io::Error::other(format!("open sandbox netns {}: {e}", netns.display()))
        })?;
        // SAFETY: setns on this dedicated thread only, with fds we own;
        // CLONE_NEWNET changes this thread's network namespace.
        let entered = unsafe { libc::setns(target.as_raw_fd(), libc::CLONE_NEWNET) };
        if entered != 0 {
            return Err(io::Error::last_os_error());
        }
        let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
        let stream = StdTcpStream::connect_timeout(&addr, CONNECT_TIMEOUT);
        // Restore our own namespace whatever the outcome (process
        // hygiene; this thread exits right after anyway).
        // SAFETY: same reasoning as above.
        unsafe {
            libc::setns(original.as_raw_fd(), libc::CLONE_NEWNET);
        }
        return stream;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (netns, port);
        Err(io::Error::other(
            "network-namespace entry is only available on Linux",
        ))
    }
}

// ---- SPDY session handling ------------------------------------------------------

struct Pair<W: tokio::io::AsyncWrite + Unpin + Send + 'static> {
    data: Option<StreamHandle<W>>,
    error: Option<StreamHandle<W>>,
    created: Instant,
}

fn parse_port(headers: &[(String, String)]) -> Option<u16> {
    headers
        .iter()
        .find(|(n, _)| n == "port")
        .and_then(|(_, v)| v.trim().parse::<u16>().ok())
        .filter(|p| *p >= 1)
}

fn request_id<W: tokio::io::AsyncWrite + Unpin + Send + 'static>(
    handle: &StreamHandle<W>,
) -> String {
    if let Some(id) = handle.header("requestID") {
        return id.to_string();
    }
    // Legacy clients without requestID (pre-2019 client-go): the
    // upstream server derives the pairing key from the stream id —
    // error streams use their own id, data streams id-2.
    let stream_type = handle.header("streamType").unwrap_or("");
    let id = handle.id();
    if stream_type == "data" {
        (id.saturating_sub(2)).to_string()
    } else {
        id.to_string()
    }
}

/// Runs one PortForward session until the connection closes or the
/// server shuts down (the handler future is aborted; live pairs are
/// aborted with it via the JoinSet).
pub(crate) async fn run_portforward<W>(
    conn: SpdyConnection<W>,
    mut new_streams: tokio::sync::mpsc::Receiver<InboundStream<W>>,
    session: PortForwardSession,
    backend: Arc<dyn PortForwardBackend>,
) where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut pairs: HashMap<String, Pair<W>> = HashMap::new();
    let mut running = tokio::task::JoinSet::new();

    'session: loop {
        tokio::select! {
            biased;
            inbound = new_streams.recv() => {
                let Some(inbound) = inbound else { break 'session };
                let handle = inbound.handle;
                let stream_type = handle.header("streamType").unwrap_or("").to_string();
                if stream_type != "data" && stream_type != "error" {
                    handle.reset().await;
                    continue 'session;
                }
                if parse_port(handle.headers()).is_none() {
                    handle.reset().await;
                    continue 'session;
                }
                let key = request_id(&handle);
                let complete = {
                    let pair = pairs.entry(key.clone()).or_insert(Pair {
                        data: None,
                        error: None,
                        created: Instant::now(),
                    });
                    let slot = if stream_type == "data" {
                        &mut pair.data
                    } else {
                        &mut pair.error
                    };
                    if slot.is_some() {
                        handle.reset().await;
                        continue 'session;
                    }
                    *slot = Some(handle);
                    pair.data.is_some() && pair.error.is_some()
                };
                if complete {
                    let pair = pairs.remove(&key).unwrap();
                    let data = pair.data.unwrap();
                    let error = pair.error.unwrap();
                    let port = parse_port(data.headers()).unwrap();
                    let backend = backend.clone();
                    let session = session.clone();
                    running.spawn(async move {
                        run_pair(data, error, port, session, backend).await;
                    });
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(250)) => {
                // Expire half-open pairs (upstream: error to the
                // error stream if present, then drop both).
                let now = Instant::now();
                let expired: Vec<String> = pairs
                    .iter()
                    .filter(|(_, p)| now.duration_since(p.created) >= STREAM_CREATION_TIMEOUT)
                    .map(|(k, _)| k.clone())
                    .collect();
                for key in expired {
                    if let Some(pair) = pairs.remove(&key) {
                        diag::warn!("CRI PortForward stream pair timed out waiting for its other half");
                        if let Some(error) = &pair.error {
                            let _ = error
                                .write_all(b"timed out waiting for port-forward streams")
                                .await;
                        }
                        if let Some(data) = &pair.data {
                            data.reset().await;
                        }
                        if let Some(error) = &pair.error {
                            error.reset().await;
                        }
                    }
                }
                if conn.is_closed() {
                    break 'session;
                }
            }
        }
    }

    running.abort_all();
    while running.join_next().await.is_some() {}
    conn.close().await;
}

/// One forwarded connection: dial, then copy both ways with proper
/// half-close propagation. Errors are reported on the error stream
/// exactly once, then both streams are reset (upstream semantics).
async fn run_pair<W>(
    data: StreamHandle<W>,
    error: StreamHandle<W>,
    port: u16,
    session: PortForwardSession,
    backend: Arc<dyn PortForwardBackend>,
) where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if !session.ports.is_empty() && !session.ports.contains(&port) {
        let _ = error
            .write_all(format!("port {port} was not in the PortForward request").as_bytes())
            .await;
        data.reset().await;
        error.reset().await;
        return;
    }
    let connected = tokio::task::spawn_blocking(move || backend.connect(&session, port)).await;
    let tcp = match connected {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            let _ = error
                .write_all(format!("error forwarding port {port}: {e}").as_bytes())
                .await;
            data.reset().await;
            error.reset().await;
            return;
        }
        Err(e) => {
            let _ = error
                .write_all(format!("error forwarding port {port}: {e}").as_bytes())
                .await;
            data.reset().await;
            error.reset().await;
            return;
        }
    };

    // Connected: EOF on the error stream with no bytes is the
    // client's success signal (it waits for exactly this).
    let _ = error.close_write().await;

    // Tokio requires the std socket in nonblocking mode (the
    // connect-timeout socket from the dial thread is blocking).
    let _ = tcp.set_nonblocking(true);
    let tcp = match tokio::net::TcpStream::from_std(tcp) {
        Ok(tcp) => tcp,
        Err(_) => {
            data.reset().await;
            return;
        }
    };
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let mut data = data;
    // One task, two directions (see module docs on half-close):
    // client EOF shuts down our write to the pod and keeps reading
    // its replies; pod EOF FINs the data stream (once) and keeps
    // forwarding client bytes until the client also ends.
    let mut client_done = false;
    let mut pod_done = false;
    let mut read_buf = vec![0u8; 16 * 1024];
    loop {
        if client_done && pod_done {
            break;
        }
        tokio::select! {
            biased;
            chunk = async {
                if client_done {
                    std::future::pending::<Option<Vec<u8>>>().await
                } else {
                    data.recv().await
                }
            } => {
                match chunk {
                    Some(bytes) => {
                        if tcp_write.write_all(&bytes).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        client_done = true;
                        let _ = tcp_write.shutdown().await;
                    }
                }
            }
            read = async {
                if pod_done {
                    std::future::pending::<io::Result<usize>>().await
                } else {
                    tcp_read.read(&mut read_buf).await
                }
            } => {
                match read {
                    Ok(0) | Err(_) => {
                        if !pod_done {
                            pod_done = true;
                            let _ = data.close_write().await;
                        }
                    }
                    Ok(n) => {
                        if data.write_all(&read_buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = data.close_write().await;
}

// ---- RPC handler ------------------------------------------------------------

impl RuntimeServiceImpl {
    /// `PortForward` (M2.7d): validates the sandbox (real, ready,
    /// usable netns) and port list, mints the streaming session. The
    /// per-connection dials happen in the SPDY handler.
    pub(crate) async fn port_forward(
        &self,
        request: PortForwardRequest,
    ) -> Result<Response<PortForwardResponse>, Status> {
        let sandbox_id = request.pod_sandbox_id.trim().to_string();
        if sandbox_id.is_empty() {
            return Err(Status::invalid_argument("pod_sandbox_id is required"));
        }
        // The kubelet sends an empty port list here (verified in-VM:
        // its GetPortForward passes no ports; each SPDY subrequest
        // carries its own port header, and the upstream cri-streaming
        // server accepts the empty list). Validate every requested
        // port that IS present; an empty list authorizes any valid
        // subrequest port, a non-empty list is enforced per subrequest.
        let mut ports: Vec<u16> = Vec::with_capacity(request.port.len());
        for p in &request.port {
            if !(1..=65535).contains(p) {
                return Err(Status::invalid_argument(format!(
                    "invalid port {p}: must be between 1 and 65535"
                )));
            }
            ports.push(*p as u16);
        }
        let lock = self.sandbox_lock(&sandbox_id);
        let _guard = lock.lock().await;
        let record = {
            let store = self
                .pod_store()
                .lock()
                .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
            store
                .get(&sandbox_id)
                .cloned()
                .ok_or_else(|| Status::not_found(format!("no such pod sandbox {sandbox_id}")))?
        };
        if record.state.is_terminal() {
            return Err(Status::not_found(format!(
                "no such pod sandbox {sandbox_id}"
            )));
        }
        if record.state != RecordState::Ready || !self.is_ready(&record).await {
            return Err(Status::failed_precondition(format!(
                "pod sandbox {sandbox_id} is not ready"
            )));
        }
        let pause_engine_id = record.pause_container_id.clone().ok_or_else(|| {
            Status::failed_precondition(format!("pod sandbox {sandbox_id} has no pause container"))
        })?;
        let net_mode = record
            .namespace_options
            .as_ref()
            .map(|ns| ns.network)
            .unwrap_or(NamespaceMode::Pod as i32);
        let host_network = net_mode == NamespaceMode::Node as i32;
        // The netns path is re-resolved per connection from the live
        // pause pid (portforward backend); record the RPC-time path
        // for shape only.
        let netns_path = if host_network {
            std::path::PathBuf::new()
        } else {
            match tokio::task::spawn_blocking({
                let engine = self.engine();
                let pause = pause_engine_id.clone();
                move || engine.with(&pause, |c| c.pid)
            })
            .await
            {
                Ok(Ok(pid)) if pid > 0 => self.netns_path_for_pid(pid),
                _ => std::path::PathBuf::new(),
            }
        };
        let kind = SessionKind::PortForward(PortForwardSession {
            cri_sandbox_id: sandbox_id,
            pause_engine_id,
            host_network,
            netns_path,
            ports,
        });
        let token = self
            .streaming()
            .create(kind.clone())
            .map_err(|()| Status::resource_exhausted("too many pending streaming sessions"))?;
        let url = self
            .streaming_url(&kind, &token)
            .ok_or_else(|| Status::internal("CRI streaming endpoint unavailable"))?;
        Ok(Response::new(PortForwardResponse { url }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_in_own_netns_loopback_or_skip_on_eperm() {
        // Echo server on loopback.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::{Read, Write};
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf) {
                    let _ = stream.write_all(&buf[..n]);
                }
            }
        });
        let own_netns = std::path::Path::new("/proc/self/ns/net");
        if !own_netns.exists() {
            return;
        }
        match connect_in_netns(own_netns, port) {
            Ok(mut stream) => {
                use std::io::{Read, Write};
                stream.write_all(b"ping").unwrap();
                let mut buf = [0u8; 4];
                stream.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"ping");
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                // Unprivileged dev host without CAP_SYS_ADMIN: the
                // VM (root) exercises this path for real.
                eprintln!("skipping netns-entry test (EPERM): {e}");
            }
            Err(e) => panic!("connect in own netns failed: {e}"),
        }
        // Detach the echo thread: on the EPERM path it is still
        // blocked in accept() with nobody coming; joining would hang.
        drop(server);
    }

    // ---- integration over the SPDY pair protocol (fake backend) ----

    struct FakePfBackend {
        echo_port: u16,
        refuse_port: u16,
    }

    impl PortForwardBackend for FakePfBackend {
        fn connect(
            &self,
            _session: &PortForwardSession,
            port: u16,
        ) -> Result<StdTcpStream, String> {
            if port == self.refuse_port {
                return Err("connect: connection refused (fake)".into());
            }
            StdTcpStream::connect(("127.0.0.1", self.echo_port)).map_err(|e| format!("{e}"))
        }
    }

    fn spawn_echo_server() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut buf = [0u8; 8192];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        port
    }

    fn pf_session(ports: Vec<u16>) -> PortForwardSession {
        PortForwardSession {
            cri_sandbox_id: "cri-sb1".into(),
            pause_engine_id: "pause-eng".into(),
            host_network: false,
            netns_path: PathBufStub::new(),
            ports,
        }
    }

    // (PathBuf without importing std::path in the test module header.)
    struct PathBufStub;
    impl PathBufStub {
        fn new() -> std::path::PathBuf {
            std::path::PathBuf::from("/proc/123/ns/net")
        }
    }

    async fn open_pair(
        client: &mut crate::daemon::cri::spdy::test_client::RawClient,
        data_id: u32,
        error_id: u32,
        port: u16,
        request_id: &str,
    ) {
        let headers = |stream_type: &str| {
            vec![
                ("streamtype".to_string(), stream_type.to_string()),
                ("port".to_string(), port.to_string()),
                ("requestid".to_string(), request_id.to_string()),
            ]
        };
        client.open_stream_headers(data_id, &headers("data")).await;
        client
            .open_stream_headers(error_id, &headers("error"))
            .await;
        for _ in 0..2 {
            client
                .read_until("syn reply", |kind, _, _, _| kind == "control 2")
                .await;
        }
    }

    #[tokio::test]
    async fn portforward_echo_concurrent_refused_and_unlisted() {
        use crate::daemon::cri::spdy::FLAG_FIN;
        use crate::daemon::cri::spdy::test_client::RawClient;
        let echo_port = spawn_echo_server();
        let refuse_port: u16 = 18080;
        let backend: Arc<dyn PortForwardBackend> = Arc::new(FakePfBackend {
            echo_port,
            refuse_port,
        });
        let session = pf_session(vec![echo_port, refuse_port]);
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (conn, rx) = SpdyConnection::new(server_read, server_write);
        let mut client = RawClient::new(client_io);
        let runner = tokio::spawn(async move { run_portforward(conn, rx, session, backend).await });

        // Pair 1: echo round trip on the data stream; the error
        // stream sees a clean FIN (success) right after connect.
        open_pair(&mut client, 1, 3, echo_port, "0").await;
        let (_, fid, flags, payload) = client
            .read_until("error fin", |kind, fid, flags, _| {
                kind == "data" && fid == 3 && flags & FLAG_FIN != 0
            })
            .await;
        assert_eq!(fid, 3);
        assert!(payload.is_empty(), "success error stream carries no bytes");
        let _ = flags;
        client.send_data(1, b"hello-pf", false).await;
        assert_eq!(client.read_data_on(1).await, b"hello-pf");

        // Pair 2 concurrently on the same session/port.
        open_pair(&mut client, 5, 7, echo_port, "1").await;
        client
            .read_until("error2 fin", |kind, fid, flags, _| {
                kind == "data" && fid == 7 && flags & FLAG_FIN != 0
            })
            .await;
        client.send_data(5, b"second-conn", false).await;
        assert_eq!(client.read_data_on(5).await, b"second-conn");

        // Half-close pair 1: echo server sees EOF and closes; the
        // data stream gets a FIN from the server.
        client.send_data(1, b"", true).await;
        client
            .read_until("data fin", |kind, fid, flags, _| {
                kind == "data" && fid == 1 && flags & FLAG_FIN != 0
            })
            .await;

        // Refused port: message on the error stream, then RSTs.
        open_pair(&mut client, 9, 11, refuse_port, "2").await;
        let msg = client.read_data_on(11).await;
        assert!(
            String::from_utf8_lossy(&msg).contains("error forwarding port 18080"),
            "{}",
            String::from_utf8_lossy(&msg)
        );
        client
            .read_until("rst", |kind, fid, _, _| kind == "control 3" && fid == 9)
            .await;

        // Port not in the RPC-authorized list: refused per-stream.
        open_pair(&mut client, 13, 15, 9999, "3").await;
        let msg = client.read_data_on(15).await;
        assert!(
            String::from_utf8_lossy(&msg).contains("was not in the PortForward request"),
            "{}",
            String::from_utf8_lossy(&msg)
        );

        drop(client);
        tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .unwrap()
            .unwrap();
    }

    // ---- RPC validation ----

    fn rpc_fixture(
        name: &str,
        network_mode: i32,
        with_pause: bool,
    ) -> (std::path::PathBuf, RuntimeServiceImpl) {
        use crate::daemon::cri::pod::{
            CniAttachmentRecord, NamespaceOptionsRecord, OWNER_LABEL, OWNER_POD_SANDBOX,
            PodSandboxRecord, PodSandboxStore, RecordState, SANDBOX_LABEL,
        };
        use crate::daemon::engine::boot_without_vm;
        use std::collections::BTreeMap;
        let root = std::env::temp_dir().join(format!("kiri-cri-pf-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::create_dir_all(&root);
        let engine = boot_without_vm(&root);
        let pause_id = if with_pause {
            let image = kiri_image::Image {
                mirror: None,
                name: "registry.k8s.io/pause:3.10.2".into(),
                digest: "sha256:pause".into(),
                index_digest: None,
                config_digest: "sha256:pause".into(),
                layers: Vec::new(),
                size: 0,
                platform: "linux/amd64".into(),
                created: String::new(),
                pulled_at: 0,
                config: Default::default(),
            };
            let spec: crate::daemon::engine::Spec = serde_json::from_value(serde_json::json!({
                "image": "registry.k8s.io/pause:3.10.2", "image_id": "sha256:pause",
                "entrypoint": [], "cmd": ["sleep", "60"], "env": [], "cwd": "/", "user": "",
                "auto_remove": false, "network_mode": "none",
                "labels": { SANDBOX_LABEL: "sb1", OWNER_LABEL: OWNER_POD_SANDBOX },
                "restart": {"name": "no", "max_retries": 0},
                "host_opts": {"IpcMode": "shareable"}
            }))
            .unwrap();
            let id = engine
                .create(Some("pause-sb1".into()), spec, &image)
                .unwrap();
            engine.set_status(&id, EngineStatus::Running);
            Some(id)
        } else {
            None
        };
        let store = Arc::new(std::sync::Mutex::new(PodSandboxStore::load(&root).0));
        let config = crate::daemon::cri::config::CriConfig::from_value("").unwrap();
        let manager = Arc::new(crate::daemon::cri::streaming::SessionManager::new());
        let svc = RuntimeServiceImpl::new(engine, config, store.clone(), Vec::new())
            .with_streaming(manager, Some("http://127.0.0.1:9999".into()));
        let host_network = network_mode == NamespaceMode::Node as i32;
        let mut cni = CniAttachmentRecord::default();
        if !host_network {
            cni.state = crate::daemon::cri::pod::CniAttachmentState::Attached;
            cni.required = true;
            cni.primary_ip = Some("10.42.0.9".into());
        }
        let record = PodSandboxRecord {
            sandbox_id: "sb1".into(),
            pause_container_id: pause_id,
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
            created_ns: 1,
            runtime_handler: String::new(),
            cgroup_parent: String::new(),
            namespace_options: Some(NamespaceOptionsRecord {
                network: network_mode,
                pid: 0,
                ipc: 0,
            }),
            workload_containers: Vec::new(),
            cni,
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
        };
        svc.pod_store().lock().unwrap().add_sandbox(record).unwrap();
        (root, svc)
    }

    #[tokio::test]
    async fn portforward_rpc_validates_and_mints() {
        // Validation branches (no ready sandbox needed).
        let (root, svc) = rpc_fixture("validate", 0, false);
        for (req, code) in [
            (
                PortForwardRequest {
                    pod_sandbox_id: " ".into(),
                    port: vec![80],
                },
                tonic::Code::InvalidArgument,
            ),
            (
                // Empty port list is accepted by the kubelet contract;
                // it reaches readiness validation (no pause here).
                PortForwardRequest {
                    pod_sandbox_id: "sb1".into(),
                    port: vec![],
                },
                tonic::Code::FailedPrecondition,
            ),
            (
                PortForwardRequest {
                    pod_sandbox_id: "sb1".into(),
                    port: vec![0],
                },
                tonic::Code::InvalidArgument,
            ),
            (
                PortForwardRequest {
                    pod_sandbox_id: "sb1".into(),
                    port: vec![70000],
                },
                tonic::Code::InvalidArgument,
            ),
            (
                PortForwardRequest {
                    pod_sandbox_id: "nope".into(),
                    port: vec![80],
                },
                tonic::Code::NotFound,
            ),
            // sb1 exists but is not effectively ready (no pause).
            (
                PortForwardRequest {
                    pod_sandbox_id: "sb1".into(),
                    port: vec![8080],
                },
                tonic::Code::FailedPrecondition,
            ),
        ] {
            let err = svc.port_forward(req).await.unwrap_err();
            assert_eq!(err.code(), code, "{err}");
        }
        let _ = std::fs::remove_dir_all(&root);

        // Ready hostNetwork sandbox: URL minted, host session.
        let (root, svc) = rpc_fixture("hostnet", NamespaceMode::Node as i32, true);
        let resp = svc
            .port_forward(PortForwardRequest {
                pod_sandbox_id: "sb1".into(),
                port: vec![8080, 9090],
            })
            .await
            .unwrap()
            .into_inner();
        assert!(
            resp.url.starts_with("http://127.0.0.1:9999/portforward/"),
            "{}",
            resp.url
        );
        let token = resp.url.rsplit('/').next().unwrap().to_string();
        let mgr = svc.streaming();
        let claimed = mgr.take(&token).unwrap();
        match claimed.kind {
            SessionKind::PortForward(s) => {
                assert!(s.host_network);
                assert_eq!(s.ports, vec![8080, 9090]);
            }
            other => panic!("wrong kind: {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_port_validates() {
        let h = |v: &str| vec![("port".to_string(), v.to_string())];
        assert_eq!(parse_port(&h("8080")), Some(8080));
        assert_eq!(parse_port(&h("0")), None);
        assert_eq!(parse_port(&h("70000")), None);
        assert_eq!(parse_port(&h("http")), None);
        assert_eq!(parse_port(&[]), None);
    }
}
