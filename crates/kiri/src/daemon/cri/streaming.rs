//! CRI HTTP streaming endpoint and secure session manager (M2.7b).
//!
//! The Exec/Attach/PortForward RPCs are two-phase: the gRPC call validates
//! the request and returns a URL; the kubelet then dials that URL over
//! HTTP and upgrades to SPDY (RemoteCommand / PortForward protocols).
//! This module owns everything before the upgraded connection exists:
//!
//! - [`SessionManager`]: one-time, high-entropy capability tokens. A
//!   session created by an RPC is immutable (the HTTP request cannot
//!   change the command, container, sandbox or ports), expires if the
//!   client never connects, is consumed exactly once on upgrade for
//!   Exec/Attach, and for PortForward stays alive for the whole upgraded
//!   connection (one session carries many subrequests) until the
//!   handler finishes it. The number of live sessions is bounded.
//! - [`StreamingServer`]: the HTTP listener, bound next to the CRI gRPC
//!   server inside the same Tokio runtime and shut down with it. It
//!   validates the upgrade request and the protocol negotiation, writes
//!   the `101 Switching Protocols` response, and hands the upgraded
//!   connection plus the claimed session to the session handler. The
//!   handler implementations live with the RPCs in slices M2.7c/d; here
//!   a placeholder handler is wired in `server.rs`.
//!
//! The bind/advertise split (`cri/config.rs`): the listener binds
//! `KIRI_CRI_STREAM_BIND` (loopback-only ephemeral by default) and the
//! URLs returned to the kubelet advertise `KIRI_CRI_STREAM_ADVERTISE`
//! (or the bind IP). The endpoint is plain HTTP: safety comes from the
//! one-time tokens, so it must never be bound to an untrusted interface
//! by accident — the default is loopback and an unspecified bind
//! without an explicit advertised host is refused at config capture.
//!
//! Tokens are 32 bytes from `/dev/urandom`, hex-encoded (64 chars). They
//! are capabilities: never logged (neither token nor URL) anywhere.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, tcp::OwnedReadHalf, tcp::OwnedWriteHalf};

use crate::diag;

/// How long a created-but-never-connected session stays valid. The
/// kubelet dials the returned URL immediately; two minutes is generous
/// headroom that still bounds abandoned sessions.
pub(crate) const SESSION_TTL: Duration = Duration::from_secs(120);

/// Maximum number of live sessions (pending + active PortForward).
pub(crate) const MAX_SESSIONS: usize = 256;

/// Bounded time to read one HTTP upgrade request head.
const UPGRADE_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum HTTP upgrade request head size (request line + headers).
const MAX_HEAD_BYTES: usize = 16 * 1024;

/// RemoteCommand SPDY subprotocols, in server preference order (M2.7c
/// implements these; the kubelet offers v5 first, then v4..v1, and the
/// server selects the best it supports — v4). Protocol negotiation
/// happens here so an unsupported offer is rejected before the session
/// is consumed.
pub(crate) const REMOTE_COMMAND_PROTOCOLS: &[&str] = &[
    "v4.channel.k8s.io",
    "v3.channel.k8s.io",
    "v2.channel.k8s.io",
    "channel.k8s.io",
];

/// PortForward SPDY subprotocol. The v1.37.3 kubelet (client-go
/// `tools/portforward`) offers and requires exactly
/// `portforward.k8s.io`; `v1.portforward.k8s.io` is accepted as an
/// alias for clients that offer it and echoed back.
pub(crate) const PORT_FORWARD_PROTOCOLS: &[&str] = &["portforward.k8s.io", "v1.portforward.k8s.io"];

// ---- session payloads ---------------------------------------------------

/// Immutable Exec session data, captured by the Exec RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExecSession {
    pub cri_container_id: String,
    pub engine_container_id: String,
    pub cmd: Vec<String>,
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
    pub tty: bool,
}

/// Immutable Attach session data, captured by the Attach RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttachSession {
    pub cri_container_id: String,
    pub engine_container_id: String,
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
    pub tty: bool,
}

/// Immutable PortForward session data, captured by the PortForward RPC.
/// Ports are validated per subrequest by the SPDY handler (M2.7d); the
/// session pins *which* sandbox network namespace to dial into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortForwardSession {
    pub cri_sandbox_id: String,
    /// The pause container backing the sandbox (Engine id).
    pub pause_engine_id: String,
    /// hostNetwork sandbox: dial in the host namespace directly.
    pub host_network: bool,
    /// `/proc/<pause-pid>/ns/net` for a pod-network sandbox; empty for
    /// hostNetwork. Re-resolved by the handler at subrequest time from
    /// the pause pid when needed, so a stale path cannot be pinned.
    pub netns_path: PathBuf,
}

/// What a streaming session authorizes. The HTTP request can add
/// nothing to this: no command, container, sandbox or port comes from
/// the URL or headers beyond the token itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionKind {
    Exec(ExecSession),
    Attach(AttachSession),
    PortForward(PortForwardSession),
}

impl SessionKind {
    /// The URL path segment for this kind.
    pub(crate) fn path_segment(&self) -> &'static str {
        match self {
            SessionKind::Exec(_) => "exec",
            SessionKind::Attach(_) => "attach",
            SessionKind::PortForward(_) => "portforward",
        }
    }

    /// Supported SPDY subprotocols for this kind, best first.
    pub(crate) fn supported_protocols(&self) -> &'static [&'static str] {
        match self {
            SessionKind::Exec(_) | SessionKind::Attach(_) => REMOTE_COMMAND_PROTOCOLS,
            SessionKind::PortForward(_) => PORT_FORWARD_PROTOCOLS,
        }
    }

    fn is_port_forward(&self) -> bool {
        matches!(self, SessionKind::PortForward(_))
    }
}

/// A claimed streaming session: its immutable payload plus the token
/// that claimed it (for PortForward cleanup via
/// [`SessionManager::finish`]; never logged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Session {
    pub kind: SessionKind,
    token: String,
}

impl Session {
    /// The capability token (for session bookkeeping only; never log).
    pub(crate) fn token(&self) -> &str {
        &self.token
    }
}

// ---- session manager ----------------------------------------------------

#[derive(Debug)]
struct Entry {
    kind: SessionKind,
    /// Pending sessions expire at this instant; active PortForward
    /// sessions (`active == true`) live until `finish`.
    expires_at: Instant,
    active: bool,
}

/// Why a session could not be claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TakeError {
    /// Unknown (or already consumed/finished) token.
    NotFound,
    /// The pending session outlived its TTL and was removed.
    Expired,
    /// A PortForward session that is already serving a connection.
    AlreadyActive,
}

/// The streaming session store. All operations are short lock holds;
/// expiry pruning is lazy (on every operation), so no background task
/// is needed and shutdown has nothing extra to stop.
pub(crate) struct SessionManager {
    entries: Mutex<HashMap<String, Entry>>,
    ttl: Duration,
    max_sessions: usize,
}

impl std::fmt::Debug for SessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionManager")
            .field("live", &self.entries.lock().map(|e| e.len()).unwrap_or(0))
            .finish_non_exhaustive()
    }
}

impl SessionManager {
    pub(crate) fn new() -> Self {
        Self::with_limits(SESSION_TTL, MAX_SESSIONS)
    }

    pub(crate) fn with_limits(ttl: Duration, max_sessions: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            ttl,
            max_sessions,
        }
    }

    /// Allocates a session and returns its capability token. `Err(())`
    /// when the live-session bound is reached (the RPC layer maps it
    /// to `ResourceExhausted`).
    pub(crate) fn create(&self, kind: SessionKind) -> Result<String, ()> {
        let token = new_token().map_err(|e| {
            diag::warn!("CRI streaming token generation failed", error = e);
        })?;
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        self.prune_locked(&mut entries, Instant::now());
        if entries.len() >= self.max_sessions {
            return Err(());
        }
        entries.insert(
            token.clone(),
            Entry {
                kind,
                expires_at: Instant::now() + self.ttl,
                active: false,
            },
        );
        Ok(token)
    }

    /// The kind behind `token` without consuming it (used to check the
    /// URL path segment matches before claiming). `None` for unknown
    /// or expired tokens (expired entries are pruned here too).
    pub(crate) fn peek_kind(&self, token: &str) -> Option<SessionKind> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        self.prune_locked(&mut entries, Instant::now());
        entries.get(token).map(|e| e.kind.clone())
    }

    /// Claims a session for one HTTP upgrade.
    ///
    /// Exec/Attach sessions are removed by the claim (one-time: a
    /// replayed token is `NotFound`). PortForward sessions are marked
    /// active and stay until [`finish`](Self::finish); a second claim
    /// while active is `AlreadyActive`.
    pub(crate) fn take(&self, token: &str) -> Result<Session, TakeError> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        // Expiry is reported for the claimed token itself, distinct
        // from unknown, so check it before the generic prune.
        if let Some(entry) = entries.get(token)
            && !entry.active
            && entry.expires_at <= now
        {
            entries.remove(token);
            self.prune_locked(&mut entries, now);
            return Err(TakeError::Expired);
        }
        self.prune_locked(&mut entries, now);
        let Some(entry) = entries.get(token) else {
            return Err(TakeError::NotFound);
        };
        if entry.kind.is_port_forward() {
            if entry.active {
                return Err(TakeError::AlreadyActive);
            }
            let kind = entry.kind.clone();
            entries.get_mut(token).expect("checked above").active = true;
            Ok(Session {
                kind,
                token: token.to_string(),
            })
        } else {
            let entry = entries.remove(token).expect("checked above");
            Ok(Session {
                kind: entry.kind,
                token: token.to_string(),
            })
        }
    }

    /// Ends a session (PortForward disconnect, handler cleanup,
    /// shutdown). Idempotent; unknown tokens are a no-op.
    pub(crate) fn finish(&self, token: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(token);
    }

    /// Drops every session (server shutdown).
    pub(crate) fn clear_all(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Live session count (diagnostics/tests).
    pub(crate) fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn prune_locked(&self, entries: &mut HashMap<String, Entry>, now: Instant) {
        entries.retain(|_, e| e.active || e.expires_at > now);
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

/// A fresh capability token: 32 bytes from `/dev/urandom`, hex-encoded.
/// The CRI streaming endpoint is Linux-only (the whole CRI server is),
/// so the OS RNG device is always available there.
fn new_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("open /dev/urandom: {e}"))?
        .read_exact(&mut bytes)
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Parses a capability token from a URL path segment: exactly 64
/// lowercase hex chars. Anything else (uppercase, separators, traversal
/// spellings, length tricks) is rejected before any map lookup.
fn parse_token(segment: &str) -> Option<String> {
    if segment.len() != 64
        || !segment
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some(segment.to_string())
}

// ---- HTTP upgrade server ------------------------------------------------

/// A successfully upgraded connection, handed to the session handler.
/// `reader` is buffered: any bytes past the HTTP head the client
/// pipelined stay inside it for the SPDY reader.
pub(crate) struct UpgradedStream {
    pub reader: BufReader<OwnedReadHalf>,
    pub writer: OwnedWriteHalf,
    /// The negotiated SPDY subprotocol (one of the session kind's
    /// supported list).
    pub protocol: String,
}

/// Runs one claimed session. Returned future must clean up its session
/// (for PortForward: [`SessionManager::finish`]) when it completes or
/// is dropped (server shutdown aborts the task; drop follows).
pub(crate) type SessionHandler = Arc<
    dyn Fn(UpgradedStream, Session) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// The HTTP streaming listener. Bound synchronously by the caller
/// (so a bind failure fails CRI startup deterministically), then
/// served as a task on the CRI runtime; [`shutdown`](Self::shutdown)
/// aborts the accept task and every live session handler.
pub(crate) struct StreamingServer {
    manager: Arc<SessionManager>,
    local_addr: std::net::SocketAddr,
    accept_task: Option<tokio::task::AbortHandle>,
    session_tasks: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl std::fmt::Debug for StreamingServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingServer")
            .field("local_addr", &self.local_addr)
            .field("sessions", &self.manager.len())
            .finish_non_exhaustive()
    }
}

impl StreamingServer {
    /// Starts serving on an already-bound std listener (converted to
    /// Tokio here). `advertise_host` is only for the debug/log line;
    /// the advertised URL is built by the RPC layer from the same
    /// value plus `local_addr`.
    pub(crate) fn start(
        std_listener: std::net::TcpListener,
        manager: Arc<SessionManager>,
        handler: SessionHandler,
    ) -> std::io::Result<Self> {
        let local_addr = std_listener.local_addr()?;
        std_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std_listener)?;
        let session_tasks: Arc<Mutex<Vec<tokio::task::AbortHandle>>> =
            Arc::new(Mutex::new(Vec::new()));
        let accept_task = {
            let manager = manager.clone();
            let tasks = session_tasks.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _peer)) = listener.accept().await else {
                        diag::warn!("CRI streaming accept failed; listener stopped");
                        break;
                    };
                    let manager = manager.clone();
                    let handler = handler.clone();
                    let tasks = tasks.clone();
                    let handle = tokio::spawn(async move {
                        handle_connection(stream, manager, handler).await;
                    });
                    let abort = handle.abort_handle();
                    let mut tasks = tasks.lock().unwrap_or_else(|e| e.into_inner());
                    tasks.retain(|h| !h.is_finished());
                    tasks.push(abort);
                }
            })
            .abort_handle()
        };
        Ok(Self {
            manager,
            local_addr,
            accept_task: Some(accept_task),
            session_tasks,
        })
    }

    /// The bound local address (with the real ephemeral port).
    pub(crate) fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }

    /// Stops accepting, aborts every live session handler (their drop
    /// runs session cleanup), and drops all pending sessions.
    pub(crate) async fn shutdown(&mut self) {
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
        let tasks: Vec<_> = self
            .session_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        for task in &tasks {
            task.abort();
        }
        self.manager.clear_all();
    }
}

/// Selects the best mutually supported protocol: the first server
/// preference the client offered. Client offers arrive as one or more
/// `X-Stream-Protocol-Version` header values, each possibly a
/// comma-separated list.
fn negotiate(offered_values: &[String], supported: &[&str]) -> Option<String> {
    let offered: HashSet<&str> = offered_values
        .iter()
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .collect();
    supported
        .iter()
        .find(|proto| offered.contains(**proto))
        .map(|proto| proto.to_string())
}

struct Request {
    method: String,
    target: String,
    /// Lower-cased header name → values (in arrival order).
    headers: HashMap<String, Vec<String>>,
}

impl Request {
    fn header_values(&self, name: &str) -> &[String] {
        self.headers.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    fn header_contains(&self, name: &str, needle: &str) -> bool {
        let needle = needle.to_ascii_lowercase();
        self.header_values(name)
            .iter()
            .any(|v| v.to_ascii_lowercase().contains(&needle))
    }
}

/// Reads one HTTP request head (request line + headers) from `reader`,
/// bounded in size and time. Reads byte-wise through the caller's
/// `BufReader`, so it stops exactly at the head terminator and any
/// pipelined SPDY bytes stay buffered in `reader` for the next layer.
async fn read_request(reader: &mut BufReader<OwnedReadHalf>) -> Result<Request, String> {
    let read_head = async {
        let mut buf: Vec<u8> = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = reader
                .read(&mut byte)
                .await
                .map_err(|e| format!("reading request head: {e}"))?;
            if n == 0 {
                return Err("connection closed before request head".to_string());
            }
            buf.extend_from_slice(&byte);
            if buf.ends_with(b"\r\n\r\n") {
                return Ok(buf);
            }
            if buf.len() > MAX_HEAD_BYTES {
                return Err("request head too large".to_string());
            }
        }
    };
    let buf = tokio::time::timeout(UPGRADE_READ_TIMEOUT, read_head)
        .await
        .map_err(|_| "timed out reading request head".to_string())??;
    let head = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/") {
        return Err("malformed request line".into());
    }
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err("malformed header line".into());
        };
        headers
            .entry(name.trim().to_ascii_lowercase())
            .or_default()
            .push(value.trim().to_string());
    }
    Ok(Request {
        method: parts[0].to_string(),
        target: parts[1].to_string(),
        headers,
    })
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// Handles one HTTP connection: parse + validate the upgrade request,
/// claim the session, answer 101, dispatch to the session handler.
/// Never logs the token or any URL containing it.
async fn handle_connection(
    stream: TcpStream,
    manager: Arc<SessionManager>,
    handler: SessionHandler,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    async fn reject(writer: &mut OwnedWriteHalf, status: u16, reason: &str, extra: &str) {
        diag::warn!(
            "CRI streaming request rejected",
            status = status.to_string(),
            reason = reason.to_string()
        );
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n{extra}\r\n"
        );
        let _ = writer.write_all(response.as_bytes()).await;
        let _ = writer.shutdown().await;
    }

    let request = match read_request(&mut reader).await {
        Ok(v) => v,
        Err(_e) => {
            reject(&mut write_half, 400, "Bad Request", "").await;
            return;
        }
    };

    // Method: the kubelet's SPDY dialer uses GET; client-go's SPDY
    // executor historically POSTs. Accept both (no request body is
    // allowed either way — see the Content-Length check).
    if request.method != "GET" && request.method != "POST" {
        reject(&mut write_half, 405, "Method Not Allowed", "").await;
        return;
    }
    if request
        .header_values("content-length")
        .iter()
        .any(|v| v.trim() != "0")
    {
        reject(&mut write_half, 400, "Bad Request", "").await;
        return;
    }

    // Path: /<kind>/<token> exactly. Query strings are not part of the
    // URL form we mint; reject them rather than guess.
    let path = request.target.split('?').next().unwrap_or_default();
    if request.target.contains('?') {
        reject(&mut write_half, 400, "Bad Request", "").await;
        return;
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() != 3 || segments[0] != "" {
        reject(&mut write_half, 400, "Bad Request", "").await;
        return;
    }
    let (kind_segment, token_segment) = (segments[1], segments[2]);
    let Some(token) = parse_token(token_segment) else {
        reject(&mut write_half, 400, "Bad Request", "").await;
        return;
    };

    // The path segment must name the session kind the token was minted
    // for; check before claiming so a mismatch does not consume it.
    let Some(kind) = manager.peek_kind(&token) else {
        reject(&mut write_half, 404, "Not Found", "").await;
        return;
    };
    if kind.path_segment() != kind_segment {
        reject(&mut write_half, 400, "Bad Request", "").await;
        return;
    }

    // Upgrade headers (the upstream httpstream handshake shape):
    // Connection must contain Upgrade, Upgrade must contain SPDY/3.1.
    if !request.header_contains("connection", "upgrade")
        || !request.header_contains("upgrade", "SPDY/3.1")
    {
        reject(&mut write_half, 400, "Bad Request", "").await;
        return;
    }

    // Protocol negotiation: X-Stream-Protocol-Version is required
    // (upstream Handshake behaviour) and must intersect the kind's
    // supported list.
    let offered = request.header_values("x-stream-protocol-version");
    if offered.is_empty() {
        reject(&mut write_half, 400, "Bad Request", "").await;
        return;
    }
    let Some(protocol) = negotiate(offered, kind.supported_protocols()) else {
        let extra: String = kind
            .supported_protocols()
            .iter()
            .map(|p| format!("X-Stream-Protocol-Version: {p}\r\n"))
            .collect();
        reject(&mut write_half, 403, "Forbidden", &extra).await;
        return;
    };

    // Claim the session (one-time for Exec/Attach, activating for
    // PortForward). Only now — every validation passed — is it spent.
    let session = match manager.take(&token) {
        Ok(session) => session,
        Err(TakeError::NotFound) => {
            reject(&mut write_half, 404, "Not Found", "").await;
            return;
        }
        Err(TakeError::Expired) => {
            reject(&mut write_half, 410, "Gone", "").await;
            return;
        }
        Err(TakeError::AlreadyActive) => {
            reject(&mut write_half, 409, "Conflict", "").await;
            return;
        }
    };

    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Connection: Upgrade\r\n\
         Upgrade: SPDY/3.1\r\n\
         X-Stream-Protocol-Version: {protocol}\r\n\
         \r\n"
    );
    if write_half.write_all(response.as_bytes()).await.is_err() {
        // The client vanished mid-upgrade: for PortForward the session
        // is marked active, so finish it rather than strand it.
        manager.finish(session.token());
        return;
    }

    handler(
        UpgradedStream {
            reader,
            writer: write_half,
            protocol,
        },
        session,
    )
    .await;
}

/// Placeholder session handler wired until the M2.7c/d handlers land:
/// logs (without any token) and closes the upgraded connection.
pub(crate) fn pending_handler() -> SessionHandler {
    Arc::new(|_upgraded, session| {
        Box::pin(async move {
            let kind = match &session.kind {
                SessionKind::Exec(_) => "exec",
                SessionKind::Attach(_) => "attach",
                SessionKind::PortForward(_) => "portforward",
            };
            diag::warn!(
                "CRI streaming session claimed but no handler is installed yet; closing",
                kind = kind.to_string()
            );
            // UpgradedStream dropped here closes both halves.
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec_kind() -> SessionKind {
        SessionKind::Exec(ExecSession {
            cri_container_id: "cri-c1".into(),
            engine_container_id: "eng-c1".into(),
            cmd: vec!["echo".into(), "hi".into()],
            stdin: true,
            stdout: true,
            stderr: true,
            tty: false,
        })
    }

    fn pf_kind() -> SessionKind {
        SessionKind::PortForward(PortForwardSession {
            cri_sandbox_id: "cri-sb1".into(),
            pause_engine_id: "eng-pause".into(),
            host_network: false,
            netns_path: PathBuf::from("/proc/123/ns/net"),
        })
    }

    #[test]
    fn tokens_are_64_lower_hex_and_unique() {
        let mut seen = HashSet::new();
        for _ in 0..512 {
            let token = new_token().unwrap();
            assert_eq!(token.len(), 64);
            assert!(parse_token(&token).is_some(), "{token}");
            assert!(seen.insert(token), "duplicate token");
        }
    }

    #[test]
    fn token_parsing_rejects_nonconforming_segments() {
        let good = "a".repeat(64);
        assert_eq!(parse_token(&good).unwrap(), good);
        for bad in [
            "",
            "abc",
            &"a".repeat(63),
            &"a".repeat(65),
            &"A".repeat(64),
            &"g".repeat(64),
            "../etc/passwd",
            "a/b",
        ] {
            assert!(parse_token(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn exec_session_is_claimed_exactly_once() {
        let manager = SessionManager::new();
        let token = manager.create(exec_kind()).unwrap();
        let session = manager.take(&token).unwrap();
        assert!(matches!(session.kind, SessionKind::Exec(_)));
        // Replay: gone.
        assert_eq!(manager.take(&token), Err(TakeError::NotFound));
        assert_eq!(manager.len(), 0);
    }

    #[test]
    fn wrong_token_claims_nothing() {
        let manager = SessionManager::new();
        let _token = manager.create(exec_kind()).unwrap();
        let wrong = "0".repeat(64);
        assert_eq!(manager.take(&wrong), Err(TakeError::NotFound));
        // The real session is untouched by the failed claim.
        assert_eq!(manager.len(), 1);
    }

    #[test]
    fn portforward_session_survives_claim_until_finish() {
        let manager = SessionManager::new();
        let token = manager.create(pf_kind()).unwrap();
        let session = manager.take(&token).unwrap();
        // A second concurrent claim is refused while active...
        assert_eq!(manager.take(&token), Err(TakeError::AlreadyActive));
        // ...and the session stays until explicitly finished.
        assert_eq!(manager.len(), 1);
        manager.finish(session.token());
        assert_eq!(manager.len(), 0);
        assert_eq!(manager.take(&token), Err(TakeError::NotFound));
        // finish is idempotent.
        manager.finish(session.token());
    }

    #[tokio::test]
    async fn pending_sessions_expire() {
        let manager = SessionManager::with_limits(Duration::from_millis(30), 8);
        let token = manager.create(exec_kind()).unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(manager.take(&token), Err(TakeError::Expired));
        assert_eq!(manager.len(), 0);
    }

    #[test]
    fn session_bound_is_enforced() {
        let manager = SessionManager::with_limits(Duration::from_secs(60), 2);
        assert!(manager.create(exec_kind()).is_ok());
        assert!(manager.create(exec_kind()).is_ok());
        assert!(manager.create(exec_kind()).is_err());
        assert_eq!(manager.len(), 2);
    }

    #[test]
    fn negotiated_protocol_prefers_server_order() {
        let offered = vec!["v5.channel.k8s.io, v4.channel.k8s.io".to_string()];
        assert_eq!(
            negotiate(&offered, REMOTE_COMMAND_PROTOCOLS).as_deref(),
            Some("v4.channel.k8s.io")
        );
        let offered = vec![
            "v2.channel.k8s.io".to_string(),
            "v3.channel.k8s.io".to_string(),
        ];
        assert_eq!(
            negotiate(&offered, REMOTE_COMMAND_PROTOCOLS).as_deref(),
            Some("v3.channel.k8s.io")
        );
        let offered = vec!["v9.channel.k8s.io".to_string()];
        assert_eq!(negotiate(&offered, REMOTE_COMMAND_PROTOCOLS), None);
        let offered = vec!["portforward.k8s.io".to_string()];
        assert_eq!(
            negotiate(&offered, PORT_FORWARD_PROTOCOLS).as_deref(),
            Some("portforward.k8s.io")
        );
    }

    /// A recording session handler for the HTTP tests: notes each
    /// claimed session kind + negotiated protocol, then optionally
    /// waits forever (shutdown test) or returns at once.
    fn recording_handler(
        seen: Arc<Mutex<Vec<(String, String)>>>,
        gate: Option<Arc<tokio::sync::Notify>>,
    ) -> SessionHandler {
        Arc::new(move |upgraded: UpgradedStream, session: Session| {
            let seen = seen.clone();
            let gate = gate.clone();
            Box::pin(async move {
                let kind = match &session.kind {
                    SessionKind::Exec(_) => "exec",
                    SessionKind::Attach(_) => "attach",
                    SessionKind::PortForward(_) => "portforward",
                }
                .to_string();
                seen.lock().unwrap().push((kind, upgraded.protocol.clone()));
                if let Some(gate) = gate {
                    gate.notified().await;
                }
            })
        })
    }

    async fn start_test_server(
        manager: Arc<SessionManager>,
        handler: SessionHandler,
    ) -> StreamingServer {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        StreamingServer::start(listener, manager, handler).unwrap()
    }

    async fn raw_request(addr: std::net::SocketAddr, request: &str) -> String {
        use tokio::io::AsyncReadExt as _;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        // Read until the head terminator (101/error responses end the
        // head; the handler may then keep the connection, which is
        // fine — we only assert on the head).
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                .await
                .expect("timeout waiting for response head")
                .unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if find_head_end(&buf).is_some() {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn upgrade_request(path: &str, protocols: &str) -> String {
        format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: {protocols}\r\n\r\n"
        )
    }

    #[tokio::test]
    async fn upgrade_claims_session_once_and_rejects_replay() {
        let manager = Arc::new(SessionManager::new());
        let token = manager.create(exec_kind()).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut server =
            start_test_server(manager.clone(), recording_handler(seen.clone(), None)).await;
        let addr = server.local_addr();

        let path = format!("/exec/{token}");
        let resp = raw_request(
            addr,
            &upgrade_request(&path, "v5.channel.k8s.io, v4.channel.k8s.io"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 101"), "{resp}");
        assert!(
            resp.contains("X-Stream-Protocol-Version: v4.channel.k8s.io\r\n"),
            "{resp}"
        );
        assert!(resp.contains("Upgrade: SPDY/3.1\r\n"), "{resp}");
        // The handler ran with the claimed exec session.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            [("exec".to_string(), "v4.channel.k8s.io".to_string())]
        );

        // Replay of the same one-time URL is refused and reaches no handler.
        let resp = raw_request(addr, &upgrade_request(&path, "v4.channel.k8s.io")).await;
        assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(seen.lock().unwrap().len(), 1);

        server.shutdown().await;
    }

    #[tokio::test]
    async fn upgrade_rejects_wrong_token_bad_path_and_bad_protocol() {
        let manager = Arc::new(SessionManager::new());
        let token = manager.create(exec_kind()).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut server =
            start_test_server(manager.clone(), recording_handler(seen.clone(), None)).await;
        let addr = server.local_addr();

        // Wrong token.
        let resp = raw_request(
            addr,
            &upgrade_request(&format!("/exec/{}", "0".repeat(64)), "v4.channel.k8s.io"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
        // Wrong kind segment for a real token: refused, not consumed.
        let resp = raw_request(
            addr,
            &upgrade_request(&format!("/attach/{token}"), "v4.channel.k8s.io"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
        // Unsupported protocol only: 403 with the accepted list, not consumed.
        let resp = raw_request(
            addr,
            &upgrade_request(&format!("/exec/{token}"), "v9.channel.k8s.io"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains("v4.channel.k8s.io"), "{resp}");
        // Missing upgrade headers: 400, not consumed.
        let resp = raw_request(
            addr,
            &format!("GET /exec/{token} HTTP/1.1\r\nHost: x\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
        assert_eq!(manager.len(), 1, "no failure above consumed the session");
        assert!(seen.lock().unwrap().is_empty());

        // The session is still claimable with a correct request.
        let resp = raw_request(
            addr,
            &upgrade_request(&format!("/exec/{token}"), "v4.channel.k8s.io"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 101"), "{resp}");
        server.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_aborts_live_sessions_and_clears_pending() {
        let manager = Arc::new(SessionManager::new());
        let _pending = manager.create(exec_kind()).unwrap();
        let live_token = manager.create(pf_kind()).unwrap();
        let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Handler that waits forever; its drop flips the flag.
        struct Guard(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let handler: SessionHandler = {
            let dropped = dropped.clone();
            let gate = gate.clone();
            let seen = seen.clone();
            Arc::new(move |_upgraded: UpgradedStream, _session: Session| {
                let dropped = dropped.clone();
                let gate = gate.clone();
                let seen = seen.clone();
                Box::pin(async move {
                    let _guard = Guard(dropped);
                    seen.lock()
                        .unwrap()
                        .push(("pf".to_string(), "portforward.k8s.io".to_string()));
                    gate.notified().await;
                })
            })
        };
        let mut server = start_test_server(manager.clone(), handler).await;
        let addr = server.local_addr();
        let resp = raw_request(
            addr,
            &upgrade_request(&format!("/portforward/{live_token}"), "portforward.k8s.io"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 101"), "{resp}:{resp}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(seen.lock().unwrap().len(), 1);

        // Shutdown completes promptly despite the forever-handler, and
        // the handler task is dropped.
        tokio::time::timeout(Duration::from_secs(5), server.shutdown())
            .await
            .expect("shutdown hung");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            dropped.load(std::sync::atomic::Ordering::SeqCst),
            "handler was not dropped at shutdown"
        );
        assert_eq!(
            manager.len(),
            0,
            "pending sessions cleared, active finished"
        );
    }
}
