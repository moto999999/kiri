//! Interactive Exec and Attach RPCs + RemoteCommand session runners
//! (M2.7c).
//!
//! The gRPC handlers validate and mint a one-time streaming session
//! ([`crate::daemon::cri::streaming`]); the actual work happens when
//! the kubelet upgrades the returned URL to SPDY, at which point
//! [`session_handler`] dispatches by session kind. Exec processes are
//! created only once the streaming session is established (all
//! expected client streams received), through the Engine's own exec
//! machinery — never a shell or another runtime.
//!
//! Stream expectations follow the kubelet's RemoteCommand client
//! (client-go v2/v3/v4 handlers): the error stream is always created;
//! stdin/stdout/stderr only when requested (stderr never in TTY mode);
//! the resize stream only in TTY mode on protocol v3+. Exit status
//! semantics per negotiated protocol:
//!
//! - v4 (`v4.channel.k8s.io`): JSON `metav1.Status`-shaped object on
//!   the error stream — Success, or Failure/NonZeroExitCode with an
//!   `ExitCode` cause carrying the real exit code.
//! - v1–v3: plain text on the error stream (nothing on success, a
//!   message on failure); exit codes are not carried (that is what v4
//!   added), exactly like the upstream client decoders expect.
//!
//! I/O threading: Engine output/input are blocking `std` channels, so
//! two `spawn_blocking` threads per session bridge them to bounded
//! Tokio channels (64 items); every buffer on the path is bounded and
//! a client disconnect propagates: output pump send-failure and the
//! command-channel close both terminate the exec through
//! `Engine::terminate_exec` (M2.7a), idempotently.

use std::sync::Arc;
use std::time::Duration;

use tonic::{Response, Status};

use crate::daemon::cri::containers::find_container;
use crate::daemon::cri::generated::runtime_v1::*;
use crate::daemon::cri::pod::WorkloadState;
use crate::daemon::cri::runtime::RuntimeServiceImpl;
use crate::daemon::cri::spdy::{InboundStream, SpdyConnection, StreamHandle};
use crate::daemon::cri::streaming::{AttachSession, ExecSession, Session, SessionKind};
use crate::daemon::engine::{Engine, Error as EngineError};
use crate::diag;

// ---- backend seam ---------------------------------------------------------

type BoxFn<T> = Arc<dyn Fn() -> T + Send + Sync>;
type BoxFnArg<A, T> = Arc<dyn Fn(A) -> T + Send + Sync>;

/// A started exec's host-side machinery, as the session runner needs
/// it. The Engine implementation wraps `Engine::exec_*`; tests use a
/// fake (no VM).
pub(crate) struct BackendExec {
    pub output: std::sync::mpsc::Receiver<(kiri_proto::Stream, Vec<u8>)>,
    pub input: BoxFnArg<Vec<u8>, Result<(), String>>,
    pub close_stdin: BoxFn<Result<(), String>>,
    pub resize: BoxFnArg<(u16, u16), Result<(), String>>,
    pub exit_code: BoxFn<Option<i32>>,
    /// Terminates the guest process tree and, once the exit is
    /// confirmed, forgets the Engine record. Idempotent.
    pub terminate: BoxFn<()>,
    pub forget: BoxFn<()>,
}

/// A live attachment's host-side machinery.
pub(crate) struct BackendAttach {
    pub output: std::sync::mpsc::Receiver<(kiri_proto::Stream, Vec<u8>)>,
    pub input: BoxFnArg<Vec<u8>, Result<(), String>>,
    pub close_stdin: BoxFn<Result<(), String>>,
    pub resize: BoxFnArg<(u16, u16), Result<(), String>>,
}

/// Creates execs / attachments. Production: the Engine. Tests: fakes.
pub(crate) trait RemoteBackend: Send + Sync {
    fn start_exec(&self, session: &ExecSession) -> Result<BackendExec, String>;
    fn attach(&self, session: &AttachSession) -> Result<BackendAttach, String>;
}

/// The Engine-backed [`RemoteBackend`].
pub(crate) struct EngineBackend {
    engine: Arc<Engine>,
}

impl RemoteBackend for EngineBackend {
    fn start_exec(&self, session: &ExecSession) -> Result<BackendExec, String> {
        let engine = self.engine.clone();
        let config = crate::daemon::engine::ExecConfig {
            console_size: None,
            argv: session.cmd.clone(),
            env: Vec::new(),
            cwd: "/".into(),
            user: String::new(),
            tty: session.tty,
            stdin: session.stdin,
            privileged: false,
            internal: false,
        };
        let exec_id = engine
            .exec_create(&session.engine_container_id, config)
            .map_err(|e| format!("{e:?}"))?;
        let (_tty, rx) = match engine.exec_start(&exec_id) {
            Ok(v) => v,
            Err(e) => {
                engine.forget_exec(&exec_id);
                return Err(format!("{e:?}"));
            }
        };
        let input_engine = engine.clone();
        let input_id = exec_id.clone();
        let close_engine = engine.clone();
        let close_id = exec_id.clone();
        let resize_engine = engine.clone();
        let resize_id = exec_id.clone();
        let exit_engine = engine.clone();
        let exit_id = exec_id.clone();
        let term_engine = engine.clone();
        let term_id = exec_id.clone();
        let forget_engine = engine.clone();
        let forget_id = exec_id.clone();
        Ok(BackendExec {
            output: rx,
            input: Arc::new(move |data: Vec<u8>| {
                input_engine
                    .input(&input_id, &data)
                    .map_err(|e| format!("{e}"))
            }),
            close_stdin: Arc::new(move || {
                close_engine
                    .close_stdin(&close_id)
                    .map_err(|e| format!("{e}"))
            }),
            resize: Arc::new(move |(rows, cols): (u16, u16)| {
                resize_engine
                    .resize(&resize_id, rows, cols)
                    .map_err(|e| format!("{e:?}"))
            }),
            exit_code: Arc::new(move || {
                exit_engine
                    .with_exec(&exit_id, |e| e.exit_code)
                    .ok()
                    .flatten()
            }),
            terminate: Arc::new(move || {
                match term_engine.terminate_exec(
                    &term_id,
                    Duration::from_secs(2),
                    Duration::from_secs(5),
                ) {
                    Ok(_) => term_engine.forget_exec(&term_id),
                    Err(e) => {
                        diag::warn!(
                            "streaming exec could not be terminated; its record is retained",
                            error = format!("{e:?}")
                        );
                    }
                }
            }),
            forget: Arc::new(move || forget_engine.forget_exec(&forget_id)),
        })
    }

    fn attach(&self, session: &AttachSession) -> Result<BackendAttach, String> {
        let engine = self.engine.clone();
        // Engine::attach subscribes to live output only (no replay, no
        // log files): chunks arrive exactly as the process emits them.
        let (full_id, _tty, rx) = engine
            .attach(&session.engine_container_id)
            .map_err(|e| format!("{e:?}"))?;
        let input_engine = engine.clone();
        let input_id = full_id.clone();
        let close_engine = engine.clone();
        let close_id = full_id.clone();
        let resize_engine = engine.clone();
        let resize_id = full_id;
        Ok(BackendAttach {
            output: rx,
            input: Arc::new(move |data: Vec<u8>| {
                input_engine
                    .input(&input_id, &data)
                    .map_err(|e| format!("{e}"))
            }),
            close_stdin: Arc::new(move || {
                close_engine
                    .close_stdin(&close_id)
                    .map_err(|e| format!("{e}"))
            }),
            resize: Arc::new(move |(rows, cols): (u16, u16)| {
                resize_engine
                    .resize(&resize_id, rows, cols)
                    .map_err(|e| format!("{e:?}"))
            }),
        })
    }
}

// ---- command channel between the async main loop and the blocking thread --

enum Cmd {
    Input(Vec<u8>),
    Resize(u16, u16),
    CloseInput,
}

const CHANNEL_CAPACITY: usize = 64;
/// How long to wait for the client to create all expected streams
/// (matches the upstream cri-streaming default).
const STREAM_CREATION_TIMEOUT: Duration = Duration::from_secs(30);

fn protocol_rank(protocol: &str) -> u8 {
    match protocol {
        "v4.channel.k8s.io" => 4,
        "v3.channel.k8s.io" => 3,
        "v2.channel.k8s.io" => 2,
        _ => 1,
    }
}

struct Collected<W: tokio::io::AsyncWrite + Unpin + Send + 'static> {
    error: Option<StreamHandle<W>>,
    stdin: Option<StreamHandle<W>>,
    stdout: Option<StreamHandle<W>>,
    stderr: Option<StreamHandle<W>>,
    resize: Option<StreamHandle<W>>,
}

/// Waits for exactly the expected client streams (by `streamType`
/// header), resetting anything unexpected. `None` on timeout or when
/// the client goes away first — callers must not have created any
/// process yet in that case.
async fn collect_streams<W: tokio::io::AsyncWrite + Unpin + Send + 'static>(
    rx: &mut tokio::sync::mpsc::Receiver<InboundStream<W>>,
    want_stdin: bool,
    want_stdout: bool,
    want_stderr: bool,
    want_resize: bool,
) -> Option<Collected<W>> {
    let expected = 1
        + want_stdin as usize
        + want_stdout as usize
        + want_stderr as usize
        + want_resize as usize;
    let mut got = Collected {
        error: None,
        stdin: None,
        stdout: None,
        stderr: None,
        resize: None,
    };
    let mut received = 0usize;
    let collecting = async {
        while received < expected {
            let Some(inbound) = rx.recv().await else {
                return None;
            };
            let stream_type = inbound
                .handle
                .header("streamType")
                .unwrap_or("")
                .to_string();
            let slot = match stream_type.as_str() {
                "error" => &mut got.error,
                "stdin" if want_stdin => &mut got.stdin,
                "stdout" if want_stdout => &mut got.stdout,
                "stderr" if want_stderr => &mut got.stderr,
                "resize" if want_resize => &mut got.resize,
                _ => {
                    inbound.handle.reset().await;
                    continue;
                }
            };
            if slot.is_some() {
                // Duplicate stream of a kind we already have.
                inbound.handle.reset().await;
                continue;
            }
            *slot = Some(inbound.handle);
            received += 1;
        }
        Some(())
    };
    match tokio::time::timeout(STREAM_CREATION_TIMEOUT, collecting).await {
        Ok(Some(())) => Some(got),
        _ => None,
    }
}

/// Writes the terminal status to the error stream in the negotiated
/// protocol's format (see module docs). Best effort: a dead error
/// stream just truncates the session like any other stream error.
async fn write_status<W: tokio::io::AsyncWrite + Unpin + Send + 'static>(
    error: &Option<StreamHandle<W>>,
    protocol: &str,
    outcome: &StatusOutcome,
) {
    let Some(handle) = error else { return };
    let message: Option<Vec<u8>> = if protocol_rank(protocol) >= 4 {
        let body = match outcome {
            StatusOutcome::Success => serde_json::json!({ "status": "Success" }),
            StatusOutcome::ExitCode(code) => serde_json::json!({
                "status": "Failure",
                "message": format!("command terminated with exit code {code}"),
                "reason": "NonZeroExitCode",
                "details": { "causes": [ { "reason": "ExitCode", "message": code.to_string() } ] },
                "code": 1,
            }),
            StatusOutcome::Failure(message) => serde_json::json!({
                "status": "Failure",
                "message": message,
                "reason": "InternalError",
                "code": 500,
            }),
        };
        Some(serde_json::to_vec(&body).unwrap_or_default())
    } else {
        match outcome {
            StatusOutcome::Success => None,
            StatusOutcome::ExitCode(code) => {
                Some(format!("command terminated with exit code {code}").into_bytes())
            }
            StatusOutcome::Failure(message) => Some(message.clone().into_bytes()),
        }
    };
    if let Some(bytes) = message {
        let _ = handle.write_all(&bytes).await;
    }
}

enum StatusOutcome {
    Success,
    ExitCode(i32),
    Failure(String),
}

/// Parses one resize line (`{"width":W,"height":H}` as the Go client
/// encodes it) into (rows, cols). Malformed lines are skipped by the
/// caller, never fatal to the session.
fn parse_resize_line(line: &[u8]) -> Option<(u16, u16)> {
    let value: serde_json::Value = serde_json::from_slice(line).ok()?;
    let width = value.get("width")?.as_u64()?;
    let height = value.get("height")?.as_u64()?;
    Some((u16::try_from(height).ok()?, u16::try_from(width).ok()?))
}

// ---- Exec runner ------------------------------------------------------------

/// Runs one Exec session to completion over an upgraded SPDY
/// connection. Generic over the writer halves so tests can drive it
/// over an in-memory duplex.
pub(crate) async fn run_exec<W>(
    conn: SpdyConnection<W>,
    mut new_streams: tokio::sync::mpsc::Receiver<InboundStream<W>>,
    session: ExecSession,
    protocol: String,
    backend: Arc<dyn RemoteBackend>,
) where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let rank = protocol_rank(&protocol);
    let want_stderr = session.stderr && !session.tty;
    let want_resize = session.tty && rank >= 3;
    let Some(mut streams) = collect_streams(
        &mut new_streams,
        session.stdin,
        session.stdout,
        want_stderr,
        want_resize,
    )
    .await
    else {
        diag::warn!("CRI exec client did not create the expected streams; closing");
        conn.close().await;
        return;
    };

    let mut exec = match backend.start_exec(&session) {
        Ok(exec) => exec,
        Err(e) => {
            diag::warn!("CRI exec could not start", error = &e);
            write_status(&streams.error, &protocol, &StatusOutcome::Failure(e)).await;
            close_all(&streams).await;
            conn.close().await;
            return;
        }
    };

    let (out_tx, mut out_rx) =
        tokio::sync::mpsc::channel::<(kiri_proto::Stream, Vec<u8>)>(CHANNEL_CAPACITY);
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<Cmd>(CHANNEL_CAPACITY);

    // Output pump: Engine exec receiver -> bounded async channel.
    // A send failure means the client side is gone: terminate the
    // process tree (idempotent with the command thread's cleanup).
    {
        let terminate = exec.terminate.clone();
        let want_stdout = session.stdout;
        let want_stderr = session.stderr && !session.tty;
        let output = std::mem::replace(&mut exec.output, std::sync::mpsc::channel().1);
        tokio::task::spawn_blocking(move || {
            while let Ok((stream, data)) = output.recv() {
                let wanted = match stream {
                    kiri_proto::Stream::Stdout => want_stdout,
                    kiri_proto::Stream::Stderr => want_stderr,
                };
                if !wanted {
                    continue;
                }
                if out_tx.blocking_send((stream, data)).is_err() {
                    terminate();
                    return;
                }
            }
        });
    }

    // Command thread: stdin/resize/close into the Engine. When the
    // channel closes (async side done or dropped), terminate the exec
    // if it is somehow still running, then forget its record.
    {
        let input = exec.input.clone();
        let close_stdin = exec.close_stdin.clone();
        let resize = exec.resize.clone();
        let terminate = exec.terminate.clone();
        let forget = exec.forget.clone();
        let mut cmd_rx = cmd_rx;
        tokio::task::spawn_blocking(move || {
            let mut stdin_closed = false;
            while let Some(cmd) = cmd_rx.blocking_recv() {
                match cmd {
                    Cmd::Input(data) => {
                        if stdin_closed {
                            continue;
                        }
                        if input(data).is_err() {
                            break;
                        }
                    }
                    Cmd::Resize(rows, cols) => {
                        let _ = resize((rows, cols));
                    }
                    Cmd::CloseInput => {
                        if !stdin_closed {
                            stdin_closed = true;
                            let _ = close_stdin();
                        }
                    }
                }
            }
            terminate();
            forget();
        });
    }

    let mut resize_buf: Vec<u8> = Vec::new();

    'main: loop {
        tokio::select! {
            biased;
            item = out_rx.recv() => {
                match item {
                    Some((stream, data)) => {
                        let target = match stream {
                            kiri_proto::Stream::Stdout => streams.stdout.as_ref(),
                            kiri_proto::Stream::Stderr => streams.stderr.as_ref(),
                        };
                        if let Some(handle) = target
                            && handle.write_all(&data).await.is_err() {
                                break 'main;
                            }
                    }
                    None => {
                        break 'main;
                    }
                }
            }
            chunk = async {
                match &mut streams.stdin {
                    Some(handle) => handle.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match chunk {
                    Some(bytes) => {
                        if cmd_tx.send(Cmd::Input(bytes)).await.is_err() {
                            break 'main;
                        }
                    }
                    None => {
                        streams.stdin = None;
                        if conn.is_closed() {
                            break 'main;
                        }
                        // stdin FIN: close the process's stdin (once)
                        // and keep running output to completion.
                        let _ = cmd_tx.send(Cmd::CloseInput).await;
                    }
                }
            }
            chunk = async {
                match &mut streams.resize {
                    Some(handle) => handle.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match chunk {
                    Some(bytes) => {
                        resize_buf.extend_from_slice(&bytes);
                        while let Some(pos) = resize_buf.iter().position(|&b| b == b'\n') {
                            let line: Vec<u8> = resize_buf.drain(..=pos).collect();
                            if let Some((rows, cols)) = parse_resize_line(&line[..line.len()-1]) {
                                let _ = cmd_tx.send(Cmd::Resize(rows, cols)).await;
                            }
                        }
                        // Bound a single partial line.
                        if resize_buf.len() > 4096 {
                            resize_buf.clear();
                        }
                    }
                    None => {
                        streams.resize = None;
                    }
                }
            }
        }
    }
    // Resolve the exit: normally recorded already; if we broke out
    // because the client went away, terminate for real (the blocking
    // threads race the same idempotent call) and re-read.
    let exit_code_fn = exec.exit_code.clone();
    let terminate_fn = exec.terminate.clone();
    let forget_fn = exec.forget.clone();
    let code = tokio::task::spawn_blocking(move || {
        if exit_code_fn().is_none() {
            terminate_fn();
        }
        let code = exit_code_fn();
        forget_fn();
        code
    })
    .await
    .unwrap_or(None);

    let outcome = match code {
        Some(0) => StatusOutcome::Success,
        Some(c) if (0..=255).contains(&c) => StatusOutcome::ExitCode(c),
        Some(c) => StatusOutcome::Failure(format!("command terminated with exit code {c}")),
        None => StatusOutcome::Failure("command terminated without an exit status".to_string()),
    };
    write_status(&streams.error, &protocol, &outcome).await;
    close_all(&streams).await;
    conn.close().await;
}

/// Closes the write side of every collected stream (FIN). The error
/// stream is closed last so the status write above is not truncated.
async fn close_all<W: tokio::io::AsyncWrite + Unpin + Send + 'static>(streams: &Collected<W>) {
    if let Some(handle) = &streams.stdin {
        let _ = handle.close_write().await;
    }
    if let Some(handle) = &streams.resize {
        let _ = handle.close_write().await;
    }
    if let Some(handle) = &streams.stdout {
        let _ = handle.close_write().await;
    }
    if let Some(handle) = &streams.stderr {
        let _ = handle.close_write().await;
    }
    if let Some(handle) = &streams.error {
        let _ = handle.close_write().await;
    }
}

// ---- Attach runner ------------------------------------------------------------

/// Runs one Attach session. Ends when the container's output ends
/// (container exited — success status) or the client disconnects
/// (workload left running; its stdin is *not* closed on disconnect).
pub(crate) async fn run_attach<W>(
    conn: SpdyConnection<W>,
    mut new_streams: tokio::sync::mpsc::Receiver<InboundStream<W>>,
    session: AttachSession,
    protocol: String,
    backend: Arc<dyn RemoteBackend>,
) where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let rank = protocol_rank(&protocol);
    let want_stderr = session.stderr && !session.tty;
    let want_resize = session.tty && rank >= 3;
    let Some(mut streams) = collect_streams(
        &mut new_streams,
        session.stdin,
        session.stdout,
        want_stderr,
        want_resize,
    )
    .await
    else {
        diag::warn!("CRI attach client did not create the expected streams; closing");
        conn.close().await;
        return;
    };

    let mut attach = match backend.attach(&session) {
        Ok(attach) => attach,
        Err(e) => {
            diag::warn!("CRI attach could not start", error = &e);
            write_status(&streams.error, &protocol, &StatusOutcome::Failure(e)).await;
            close_all(&streams).await;
            conn.close().await;
            return;
        }
    };

    let (out_tx, mut out_rx) =
        tokio::sync::mpsc::channel::<(kiri_proto::Stream, Vec<u8>)>(CHANNEL_CAPACITY);
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<Cmd>(CHANNEL_CAPACITY);

    {
        let want_stdout = session.stdout;
        let want_stderr = session.stderr && !session.tty;
        let output = std::mem::replace(&mut attach.output, std::sync::mpsc::channel().1);
        tokio::task::spawn_blocking(move || {
            while let Ok((stream, data)) = output.recv() {
                let wanted = match stream {
                    kiri_proto::Stream::Stdout => want_stdout,
                    kiri_proto::Stream::Stderr => want_stderr,
                };
                if !wanted {
                    continue;
                }
                if out_tx.blocking_send((stream, data)).is_err() {
                    return;
                }
            }
        });
    }

    {
        let input = attach.input.clone();
        let close_stdin = attach.close_stdin.clone();
        let resize = attach.resize.clone();
        let mut cmd_rx = cmd_rx;
        tokio::task::spawn_blocking(move || {
            let mut stdin_closed = false;
            while let Some(cmd) = cmd_rx.blocking_recv() {
                match cmd {
                    Cmd::Input(data) => {
                        if stdin_closed {
                            continue;
                        }
                        if input(data).is_err() {
                            break;
                        }
                    }
                    Cmd::Resize(rows, cols) => {
                        let _ = resize((rows, cols));
                    }
                    Cmd::CloseInput => {
                        if !stdin_closed {
                            stdin_closed = true;
                            let _ = close_stdin();
                        }
                    }
                }
            }
            // Disconnect: detach only — never close the workload's
            // stdin or signal its process here.
        });
    }

    let mut resize_buf: Vec<u8> = Vec::new();
    // Distinguishes "container exited on its own" (success status)
    // from a client disconnect (no status, nothing to write to).
    let mut container_exited = false;

    'main: loop {
        tokio::select! {
            biased;
            item = out_rx.recv() => {
                match item {
                    Some((stream, data)) => {
                        let target = match stream {
                            kiri_proto::Stream::Stdout => streams.stdout.as_ref(),
                            kiri_proto::Stream::Stderr => streams.stderr.as_ref(),
                        };
                        if let Some(handle) = target
                            && handle.write_all(&data).await.is_err() {
                                break 'main;
                            }
                    }
                    None => {
                        container_exited = true;
                        break 'main;
                    }
                }
            }
            chunk = async {
                match &mut streams.stdin {
                    Some(handle) => handle.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match chunk {
                    Some(bytes) => {
                        if cmd_tx.send(Cmd::Input(bytes)).await.is_err() {
                            break 'main;
                        }
                    }
                    None => {
                        streams.stdin = None;
                        if conn.is_closed() {
                            break 'main;
                        }
                        // Explicit stdin FIN from the client: EOF to
                        // the container process, session continues.
                        let _ = cmd_tx.send(Cmd::CloseInput).await;
                    }
                }
            }
            chunk = async {
                match &mut streams.resize {
                    Some(handle) => handle.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match chunk {
                    Some(bytes) => {
                        resize_buf.extend_from_slice(&bytes);
                        while let Some(pos) = resize_buf.iter().position(|&b| b == b'\n') {
                            let line: Vec<u8> = resize_buf.drain(..=pos).collect();
                            if let Some((rows, cols)) = parse_resize_line(&line[..line.len()-1]) {
                                let _ = cmd_tx.send(Cmd::Resize(rows, cols)).await;
                            }
                        }
                        if resize_buf.len() > 4096 {
                            resize_buf.clear();
                        }
                    }
                    None => {
                        streams.resize = None;
                    }
                }
            }
        }
    }

    if container_exited {
        write_status(&streams.error, &protocol, &StatusOutcome::Success).await;
    }
    close_all(&streams).await;
    conn.close().await;
}

// ---- session dispatch ---------------------------------------------------------

/// The production session handler: Exec/Attach run their RemoteCommand
/// runners over the Engine backend; PortForward is implemented in
/// M2.7d (until then its handler just finishes the session).
pub(crate) fn session_handler(
    engine: Arc<Engine>,
    manager: Arc<crate::daemon::cri::streaming::SessionManager>,
) -> crate::daemon::cri::streaming::SessionHandler {
    let backend: Arc<dyn RemoteBackend> = Arc::new(EngineBackend { engine });
    Arc::new(
        move |upgraded: crate::daemon::cri::streaming::UpgradedStream, session: Session| {
            let backend = backend.clone();
            let manager = manager.clone();
            Box::pin(async move {
                let token = session.token().to_string();
                let is_port_forward = matches!(session.kind, SessionKind::PortForward(_));
                match session.kind.clone() {
                    SessionKind::Exec(exec_session) => {
                        let (conn, rx) = SpdyConnection::new(upgraded.reader, upgraded.writer);
                        run_exec(conn, rx, exec_session, upgraded.protocol, backend).await;
                    }
                    SessionKind::Attach(attach_session) => {
                        let (conn, rx) = SpdyConnection::new(upgraded.reader, upgraded.writer);
                        run_attach(conn, rx, attach_session, upgraded.protocol, backend).await;
                    }
                    SessionKind::PortForward(_) => {
                        // Implemented in M2.7d; the session is finished by
                        // the shared cleanup below and the socket drops.
                        diag::warn!("CRI PortForward session claimed before M2.7d; closing");
                    }
                }
                if is_port_forward {
                    manager.finish(&token);
                }
            })
        },
    )
}

// ---- RPC handlers -------------------------------------------------------------

/// Shared Exec/Attach validation: resolve the container record, require
/// the RUNNING durable state with an Engine id, and return the Engine
/// container id. Mirrors the ExecSync precedent, plus the explicit
/// running-state requirement for interactive sessions.
async fn resolve_running_container(
    svc: &RuntimeServiceImpl,
    container_id: &str,
) -> Result<String, Status> {
    let lock = svc.sandbox_lock_for_container(container_id).await?;
    let _guard = lock.lock().await;
    let record = {
        let store = svc
            .pod_store()
            .lock()
            .map_err(|e| Status::internal(format!("sandbox records probe failed: {e}")))?;
        find_container(&store, container_id)?.1
    };
    if record.state == WorkloadState::Removed {
        return Err(Status::not_found(format!(
            "no such container {container_id}"
        )));
    }
    let engine_id = record.engine_container_id.clone().ok_or_else(|| {
        Status::failed_precondition(format!(
            "container {container_id} is still being created; cannot stream yet"
        ))
    })?;
    if record.state != WorkloadState::Running {
        return Err(Status::failed_precondition(format!(
            "container {container_id} is not running"
        )));
    }
    Ok(engine_id)
}

fn require_any_stream(stdin: bool, stdout: bool, stderr: bool) -> Result<(), Status> {
    if !stdin && !stdout && !stderr {
        return Err(Status::invalid_argument(
            "at least one of stdin, stdout, stderr must be true",
        ));
    }
    Ok(())
}

impl RuntimeServiceImpl {
    /// `Exec` (M2.7c): validates and mints the streaming session; the
    /// process itself is created when the kubelet upgrades the URL.
    pub(crate) async fn exec(
        &self,
        request: ExecRequest,
    ) -> Result<Response<ExecResponse>, Status> {
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }
        if request.cmd.is_empty() {
            return Err(Status::invalid_argument("cmd is required"));
        }
        require_any_stream(request.stdin, request.stdout, request.stderr)?;
        let engine_container_id = resolve_running_container(self, &container_id).await?;
        let kind = SessionKind::Exec(ExecSession {
            cri_container_id: container_id,
            engine_container_id,
            cmd: request.cmd,
            stdin: request.stdin,
            stdout: request.stdout,
            stderr: request.stderr,
            tty: request.tty,
        });
        let token = self
            .streaming()
            .create(kind.clone())
            .map_err(|()| Status::resource_exhausted("too many pending streaming sessions"))?;
        let url = self
            .streaming_url(&kind, &token)
            .ok_or_else(|| Status::internal("CRI streaming endpoint unavailable"))?;
        Ok(Response::new(ExecResponse { url }))
    }

    /// `Attach` (M2.7c): validates and mints the streaming session for
    /// the container's existing process (no new process is created).
    pub(crate) async fn attach(
        &self,
        request: AttachRequest,
    ) -> Result<Response<AttachResponse>, Status> {
        let container_id = request.container_id.trim().to_string();
        if container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }
        require_any_stream(request.stdin, request.stdout, request.stderr)?;
        let engine_container_id = resolve_running_container(self, &container_id).await?;
        let kind = SessionKind::Attach(AttachSession {
            cri_container_id: container_id,
            engine_container_id,
            stdin: request.stdin,
            stdout: request.stdout,
            stderr: request.stderr,
            tty: request.tty,
        });
        let token = self
            .streaming()
            .create(kind.clone())
            .map_err(|()| Status::resource_exhausted("too many pending streaming sessions"))?;
        let url = self
            .streaming_url(&kind, &token)
            .ok_or_else(|| Status::internal("CRI streaming endpoint unavailable"))?;
        Ok(Response::new(AttachResponse { url }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::cri::spdy::{
        FLAG_FIN, FRAME_SYN_STREAM, build_header_block, compress_block, control_header, data_header,
    };
    use std::sync::Mutex as StdMutex;
    use tokio::io::AsyncWriteExt as _;

    // ---- fake guest process ----

    enum FakeIn {
        Input(Vec<u8>),
        Close,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum FakeMode {
        /// Echo each stdin chunk to stdout; exit 0 on stdin close.
        Echo,
        /// Write stdout+stderr, exit 7 immediately.
        Exit7,
        /// Never produce output or exit until terminate() sets 137.
        Hang,
    }

    #[derive(Default)]
    struct FakeState {
        events: StdMutex<Vec<String>>,
        exit_code: StdMutex<Option<i32>>,
    }

    struct FakeBackend {
        state: Arc<FakeState>,
        mode: FakeMode,
    }

    impl FakeBackend {
        fn new(mode: FakeMode) -> (Arc<Self>, Arc<FakeState>) {
            let state = Arc::new(FakeState::default());
            (
                Arc::new(Self {
                    state: state.clone(),
                    mode,
                }),
                state,
            )
        }

        fn spawn_process(
            &self,
        ) -> (
            std::sync::mpsc::Receiver<(kiri_proto::Stream, Vec<u8>)>,
            std::sync::mpsc::Sender<FakeIn>,
        ) {
            use kiri_proto::Stream;
            let (out_tx, out_rx) = std::sync::mpsc::channel();
            let (in_tx, in_rx) = std::sync::mpsc::channel::<FakeIn>();
            let state = self.state.clone();
            let mode = self.mode;
            std::thread::spawn(move || {
                let set_code = |code: i32| {
                    let mut slot = state.exit_code.lock().unwrap();
                    if slot.is_none() {
                        *slot = Some(code);
                    }
                };
                match mode {
                    FakeMode::Echo => {
                        let _ = out_tx.send((Stream::Stderr, b"err-line\n".to_vec()));
                        while let Ok(input) = in_rx.recv() {
                            match input {
                                FakeIn::Input(data) => {
                                    if out_tx.send((Stream::Stdout, data)).is_err() {
                                        break;
                                    }
                                }
                                FakeIn::Close => {
                                    set_code(0);
                                    break;
                                }
                            }
                        }
                    }
                    FakeMode::Exit7 => {
                        let _ = out_tx.send((Stream::Stdout, b"out7\n".to_vec()));
                        let _ = out_tx.send((Stream::Stderr, b"err7\n".to_vec()));
                        set_code(7);
                    }
                    FakeMode::Hang => loop {
                        match in_rx.recv_timeout(Duration::from_millis(5)) {
                            Ok(FakeIn::Close) => {
                                set_code(0);
                                break;
                            }
                            Ok(FakeIn::Input(_)) => {}
                            Err(_) => {
                                if state.exit_code.lock().unwrap().is_some() {
                                    break;
                                }
                            }
                        }
                    },
                }
            });
            (out_rx, in_tx)
        }
    }

    impl RemoteBackend for FakeBackend {
        fn start_exec(&self, _session: &ExecSession) -> Result<BackendExec, String> {
            let (output, in_tx) = self.spawn_process();
            let state = self.state.clone();
            let input_state = self.state.clone();
            let close_state = self.state.clone();
            let resize_state = self.state.clone();
            let exit_state = self.state.clone();
            let term_state = self.state.clone();
            let forget_state = self.state.clone();
            let close_in_tx = in_tx.clone();
            Ok(BackendExec {
                output,
                input: Arc::new(move |data: Vec<u8>| {
                    input_state
                        .events
                        .lock()
                        .unwrap()
                        .push(format!("input:{}", String::from_utf8_lossy(&data)));
                    in_tx.send(FakeIn::Input(data)).map_err(|e| format!("{e}"))
                }),
                close_stdin: Arc::new(move || {
                    close_state
                        .events
                        .lock()
                        .unwrap()
                        .push("close_stdin".into());
                    let _ = close_in_tx.send(FakeIn::Close);
                    Ok(())
                }),
                resize: Arc::new(move |(rows, cols): (u16, u16)| {
                    resize_state
                        .events
                        .lock()
                        .unwrap()
                        .push(format!("resize:{rows}x{cols}"));
                    Ok(())
                }),
                exit_code: Arc::new(move || *exit_state.exit_code.lock().unwrap()),
                terminate: Arc::new(move || {
                    term_state.events.lock().unwrap().push("terminate".into());
                    let mut slot = term_state.exit_code.lock().unwrap();
                    if slot.is_none() {
                        *slot = Some(137);
                    }
                }),
                forget: Arc::new(move || {
                    forget_state.events.lock().unwrap().push("forget".into());
                }),
            })
        }

        fn attach(&self, _session: &AttachSession) -> Result<BackendAttach, String> {
            let (output, in_tx) = self.spawn_process();
            let state = self.state.clone();
            let input_state = self.state.clone();
            let close_state = self.state.clone();
            let resize_state = self.state.clone();
            let close_in_tx = in_tx.clone();
            Ok(BackendAttach {
                output,
                input: Arc::new(move |data: Vec<u8>| {
                    input_state
                        .events
                        .lock()
                        .unwrap()
                        .push(format!("input:{}", String::from_utf8_lossy(&data)));
                    in_tx.send(FakeIn::Input(data)).map_err(|e| format!("{e}"))
                }),
                close_stdin: Arc::new(move || {
                    close_state
                        .events
                        .lock()
                        .unwrap()
                        .push("close_stdin".into());
                    let _ = close_in_tx.send(FakeIn::Close);
                    Ok(())
                }),
                resize: Arc::new(move |(rows, cols): (u16, u16)| {
                    resize_state
                        .events
                        .lock()
                        .unwrap()
                        .push(format!("resize:{rows}x{cols}"));
                    Ok(())
                }),
            })
        }
    }

    fn has_event(state: &FakeState, needle: &str) -> bool {
        state.events.lock().unwrap().iter().any(|e| e == needle)
    }

    async fn wait_event(state: &FakeState, needle: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if has_event(state, needle) {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "event {needle:?} never happened; events: {:?}",
                state.events.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // ---- raw SPDY client over the duplex other end ----

    struct RawClient {
        read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
        write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
        compressor: crate::daemon::cri::spdy::HeaderCompressor,
        pending: Vec<(String, u32, u8, Vec<u8>)>,
    }

    impl RawClient {
        fn new(io: tokio::io::DuplexStream) -> Self {
            let (read, write) = tokio::io::split(io);
            Self {
                read,
                write,
                compressor: crate::daemon::cri::spdy::header_compressor(),
                pending: Vec::new(),
            }
        }

        async fn open_stream(&mut self, id: u32, stream_type: &str) {
            let plain = build_header_block(&[("streamtype".to_string(), stream_type.to_string())]);
            let compressed = compress_block(&mut self.compressor, &plain).unwrap();
            let mut payload = Vec::new();
            payload.extend_from_slice(&id.to_be_bytes());
            payload.extend_from_slice(&0u32.to_be_bytes());
            payload.push(0); // priority
            payload.push(0); // slot
            payload.extend_from_slice(&compressed);
            self.write
                .write_all(&control_header(FRAME_SYN_STREAM, 0, payload.len()))
                .await
                .unwrap();
            self.write.write_all(&payload).await.unwrap();
            self.write.flush().await.unwrap();
        }

        async fn send_data(&mut self, id: u32, data: &[u8], fin: bool) {
            let flags = if fin { FLAG_FIN } else { 0 };
            self.write
                .write_all(&data_header(id, flags, data.len()))
                .await
                .unwrap();
            self.write.write_all(data).await.unwrap();
            self.write.flush().await.unwrap();
        }

        /// Reads frames until `pred` matches; returns (kind, id, flags, payload).
        /// Non-matching frames are stashed (streams interleave), never dropped.
        async fn read_until<F: Fn(&str, u32, u8, &[u8]) -> bool>(
            &mut self,
            what: &str,
            pred: F,
        ) -> (String, u32, u8, Vec<u8>) {
            loop {
                if let Some(pos) = self
                    .pending
                    .iter()
                    .position(|(k, id, flags, payload)| pred(k, *id, *flags, payload))
                {
                    return self.pending.remove(pos);
                }
                let frame = tokio::time::timeout(Duration::from_secs(10), self.read_frame())
                    .await
                    .unwrap_or_else(|_| panic!("timeout waiting for {what}"))
                    .unwrap();
                self.pending.push(frame);
            }
        }

        async fn read_frame(&mut self) -> Result<(String, u32, u8, Vec<u8>), std::io::Error> {
            use tokio::io::AsyncReadExt as _;
            let mut header = [0u8; 8];
            self.read.read_exact(&mut header).await?;
            let len =
                ((header[5] as usize) << 16) | ((header[6] as usize) << 8) | header[7] as usize;
            let mut payload = vec![0u8; len];
            self.read.read_exact(&mut payload).await?;
            if header[0] & 0x80 != 0 {
                let frame_type = ((header[2] as u16) << 8) | header[3] as u16;
                let id = if payload.len() >= 4 {
                    u32::from_be_bytes(payload[0..4].try_into().unwrap()) & 0x7fff_ffff
                } else {
                    0
                };
                Ok((format!("control {frame_type}"), id, header[4], payload))
            } else {
                let id = u32::from_be_bytes(header[0..4].try_into().unwrap()) & 0x7fff_ffff;
                Ok(("data".to_string(), id, header[4], payload))
            }
        }

        async fn read_data_on(&mut self, id: u32) -> Vec<u8> {
            let (_, fid, _, payload) = self
                .read_until("data", |kind, fid, _, _| kind == "data" && fid == id)
                .await;
            assert_eq!(fid, id);
            payload
        }
    }

    fn exec_session(stdin: bool, tty: bool) -> ExecSession {
        ExecSession {
            cri_container_id: "cri-c1".into(),
            engine_container_id: "eng-c1".into(),
            cmd: vec!["cat".into()],
            stdin,
            stdout: true,
            stderr: true,
            tty,
        }
    }

    fn attach_session() -> AttachSession {
        AttachSession {
            cri_container_id: "cri-c1".into(),
            engine_container_id: "eng-c1".into(),
            stdin: true,
            stdout: true,
            stderr: true,
            tty: false,
        }
    }

    async fn open_exec_streams(client: &mut RawClient, session: &ExecSession) {
        // Error stream first (ids 1,3,5,7 like the Go client order).
        client.open_stream(1, "error").await;
        if session.stdin {
            client.open_stream(3, "stdin").await;
        }
        client.open_stream(5, "stdout").await;
        if session.stderr && !session.tty {
            client.open_stream(7, "stderr").await;
        }
        if session.tty {
            client.open_stream(9, "resize").await;
        }
        // Drain SYN_REPLYs.
        let streams = 1
            + session.stdin as usize
            + 1
            + (session.stderr && !session.tty) as usize
            + session.tty as usize;
        for _ in 0..streams {
            client
                .read_until("syn reply", |kind, _, _, _| kind == "control 2")
                .await;
        }
    }

    #[tokio::test]
    async fn exec_echo_round_trip_and_success_status() {
        let (backend, state) = FakeBackend::new(FakeMode::Echo);
        let session = exec_session(true, false);
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (conn, rx) = SpdyConnection::new(server_read, server_write);
        let mut client = RawClient::new(client_io);
        let runner = tokio::spawn(async move {
            let backend: Arc<dyn RemoteBackend> = backend;
            run_exec(conn, rx, session, "v4.channel.k8s.io".to_string(), backend).await
        });

        open_exec_streams(&mut client, &exec_session(true, false)).await;
        client.send_data(3, b"ping\n", false).await;
        // Echoed on stdout (id 5), fake stderr line on id 7.
        assert_eq!(client.read_data_on(5).await, b"ping\n");
        assert_eq!(client.read_data_on(7).await, b"err-line\n");
        // stdin FIN closes the process stdin; echo process exits 0.
        client.send_data(3, b"", true).await;
        let status = client.read_data_on(1).await;
        let value: serde_json::Value = serde_json::from_slice(&status).unwrap();
        assert_eq!(value["status"], "Success", "{value}");
        wait_event(&state, "close_stdin").await;
        assert!(
            has_event(&state, "input:ping\n"),
            "{:?}",
            state.events.lock().unwrap()
        );
        tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn exec_exit_code_is_carried_on_v4_error_stream() {
        let (backend, _state) = FakeBackend::new(FakeMode::Exit7);
        let session = exec_session(false, false);
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (conn, rx) = SpdyConnection::new(server_read, server_write);
        let mut client = RawClient::new(client_io);
        let runner = tokio::spawn(async move {
            let backend: Arc<dyn RemoteBackend> = backend;
            run_exec(conn, rx, session, "v4.channel.k8s.io".to_string(), backend).await
        });

        open_exec_streams(&mut client, &exec_session(false, false)).await;
        assert_eq!(client.read_data_on(5).await, b"out7\n");
        assert_eq!(client.read_data_on(7).await, b"err7\n");
        let status = client.read_data_on(1).await;
        let value: serde_json::Value = serde_json::from_slice(&status).unwrap();
        assert_eq!(value["status"], "Failure");
        assert_eq!(value["reason"], "NonZeroExitCode");
        assert_eq!(value["details"]["causes"][0]["reason"], "ExitCode");
        assert_eq!(value["details"]["causes"][0]["message"], "7");
        tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn exec_tty_resize_is_forwarded() {
        let (backend, state) = FakeBackend::new(FakeMode::Echo);
        let session = exec_session(true, true);
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (conn, rx) = SpdyConnection::new(server_read, server_write);
        let mut client = RawClient::new(client_io);
        let runner = tokio::spawn(async move {
            let backend: Arc<dyn RemoteBackend> = backend;
            run_exec(conn, rx, session, "v4.channel.k8s.io".to_string(), backend).await
        });

        open_exec_streams(&mut client, &exec_session(true, true)).await;
        // Resize JSON split across two chunks, newline-terminated.
        client.send_data(9, b"{\"width\":11", false).await;
        client.send_data(9, b"1,\"height\":33}\n", false).await;
        wait_event(&state, "resize:33x111").await;
        client.send_data(3, b"", true).await;
        let status = client.read_data_on(1).await;
        let value: serde_json::Value = serde_json::from_slice(&status).unwrap();
        assert_eq!(value["status"], "Success");
        tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn exec_client_disconnect_terminates_the_process() {
        let (backend, state) = FakeBackend::new(FakeMode::Hang);
        let session = exec_session(true, false);
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (conn, rx) = SpdyConnection::new(server_read, server_write);
        let mut client = RawClient::new(client_io);
        let runner = tokio::spawn(async move {
            let backend: Arc<dyn RemoteBackend> = backend;
            run_exec(conn, rx, session, "v4.channel.k8s.io".to_string(), backend).await
        });

        open_exec_streams(&mut client, &exec_session(true, false)).await;
        // Abrupt disconnect: drop the client end entirely.
        drop(client);
        wait_event(&state, "terminate").await;
        assert_eq!(*state.exit_code.lock().unwrap(), Some(137));
        tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn attach_streams_live_output_and_eof() {
        let (backend, state) = FakeBackend::new(FakeMode::Echo);
        let session = attach_session();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (conn, rx) = SpdyConnection::new(server_read, server_write);
        let mut client = RawClient::new(client_io);
        let runner = tokio::spawn(async move {
            let backend: Arc<dyn RemoteBackend> = backend;
            run_attach(conn, rx, session, "v4.channel.k8s.io".to_string(), backend).await
        });

        client.open_stream(1, "error").await;
        client.open_stream(3, "stdin").await;
        client.open_stream(5, "stdout").await;
        client.open_stream(7, "stderr").await;
        for _ in 0..4 {
            client
                .read_until("syn reply", |kind, _, _, _| kind == "control 2")
                .await;
        }
        client.send_data(3, b"hello\n", false).await;
        assert_eq!(client.read_data_on(5).await, b"hello\n");
        assert_eq!(client.read_data_on(7).await, b"err-line\n");
        // Stdin FIN -> container stdin EOF -> fake process exits ->
        // output ends -> success status. Attach never terminates it.
        client.send_data(3, b"", true).await;
        let status = client.read_data_on(1).await;
        let value: serde_json::Value = serde_json::from_slice(&status).unwrap();
        assert_eq!(value["status"], "Success");
        assert!(has_event(&state, "close_stdin"));
        assert!(!has_event(&state, "terminate"));
        tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn attach_disconnect_leaves_workload_and_stdin_alone() {
        let (backend, state) = FakeBackend::new(FakeMode::Echo);
        let session = attach_session();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (conn, rx) = SpdyConnection::new(server_read, server_write);
        let mut client = RawClient::new(client_io);
        let runner = tokio::spawn(async move {
            let backend: Arc<dyn RemoteBackend> = backend;
            run_attach(conn, rx, session, "v4.channel.k8s.io".to_string(), backend).await
        });

        client.open_stream(1, "error").await;
        client.open_stream(3, "stdin").await;
        client.open_stream(5, "stdout").await;
        client.open_stream(7, "stderr").await;
        for _ in 0..4 {
            client
                .read_until("syn reply", |kind, _, _, _| kind == "control 2")
                .await;
        }
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .unwrap()
            .unwrap();
        // Give any (incorrect) cleanup a chance to run, then assert
        // the workload was left entirely alone.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !has_event(&state, "close_stdin"),
            "{:?}",
            state.events.lock().unwrap()
        );
        assert!(!has_event(&state, "terminate"));
        assert_eq!(*state.exit_code.lock().unwrap(), None);
    }

    // ---- RPC validation ----

    fn svc_with_workload(
        name: &str,
        state: WorkloadState,
        streaming: bool,
    ) -> (
        std::path::PathBuf,
        RuntimeServiceImpl,
        Arc<crate::daemon::cri::streaming::SessionManager>,
    ) {
        use crate::daemon::cri::pod::{
            ContainerRecord, ImageRecord, PodSandboxRecord, PodSandboxStore, RecordState,
        };
        use std::collections::BTreeMap;
        let root = std::env::temp_dir().join(format!("kiri-cri-rc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::create_dir_all(&root);
        let engine = crate::daemon::engine::boot_without_vm(&root);
        let store = Arc::new(std::sync::Mutex::new(PodSandboxStore::load(&root).0));
        let config = crate::daemon::cri::config::CriConfig::from_value("").unwrap();
        let manager = Arc::new(crate::daemon::cri::streaming::SessionManager::new());
        let svc = RuntimeServiceImpl::new(engine, config, store.clone(), Vec::new());
        let svc = if streaming {
            svc.with_streaming(manager.clone(), Some("http://127.0.0.1:9999".into()))
        } else {
            svc.with_streaming(manager.clone(), None)
        };
        let record = PodSandboxRecord {
            sandbox_id: "sb1".into(),
            pause_container_id: Some("pause-eng".into()),
            metadata_name: "web".into(),
            namespace: "default".into(),
            uid: "uid1".into(),
            attempt: 0,
            hostname: "web".into(),
            log_directory: "/tmp/logs".into(),
            dns_config: None,
            port_mappings: Vec::new(),
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            state: RecordState::Ready,
            created_ns: 1,
            runtime_handler: String::new(),
            cgroup_parent: String::new(),
            namespace_options: None,
            workload_containers: vec![ContainerRecord {
                container_id: "cri-c1".into(),
                engine_container_id: Some("eng-c1".into()),
                metadata_name: "main".into(),
                metadata_attempt: 0,
                image: ImageRecord {
                    image: "app:1".into(),
                    image_ref: String::new(),
                    image_id: "sha256:x".into(),
                    annotations: BTreeMap::new(),
                },
                labels: BTreeMap::new(),
                annotations: BTreeMap::new(),
                log_path: "main/0.log".into(),
                mounts: Vec::new(),
                state,
                created_ns: 1,
                started_ns: Some(2),
                finished_ns: None,
                exit_code: 0,
            }],
            cni: crate::daemon::cri::pod::CniAttachmentRecord::default(),
            overhead: None,
            resources: None,
            privileged: false,
            readonly_rootfs: false,
            run_as: String::new(),
            supplemental_groups: Vec::new(),
            security_opt: Vec::new(),
        };
        svc.pod_store().lock().unwrap().add_sandbox(record).unwrap();
        (root, svc, manager)
    }

    #[tokio::test]
    async fn exec_and_attach_validate_and_mint_sessions() {
        let (root, svc, manager) = svc_with_workload("running", WorkloadState::Running, true);
        // Empty id / empty cmd / no streams.
        for req in [
            ExecRequest {
                container_id: " ".into(),
                cmd: vec!["true".into()],
                ..Default::default()
            },
            ExecRequest {
                container_id: "cri-c1".into(),
                cmd: Vec::new(),
                ..Default::default()
            },
            ExecRequest {
                container_id: "cri-c1".into(),
                cmd: vec!["true".into()],
                ..Default::default()
            },
        ] {
            let err = svc.exec(req).await.unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
        }
        // Unknown container.
        let err = svc
            .exec(ExecRequest {
                container_id: "nope".into(),
                cmd: vec!["true".into()],
                stdout: true,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        // Running container: a URL with a fresh token, session stored.
        let resp = svc
            .exec(ExecRequest {
                container_id: "cri-c1".into(),
                cmd: vec!["true".into()],
                stdout: true,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(
            resp.url.starts_with("http://127.0.0.1:9999/exec/"),
            "{}",
            resp.url
        );
        let token = resp.url.rsplit('/').next().unwrap();
        assert_eq!(token.len(), 64);
        let resp2 = svc
            .attach(AttachRequest {
                container_id: "cri-c1".into(),
                stdout: true,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(
            resp2.url.starts_with("http://127.0.0.1:9999/attach/"),
            "{}",
            resp2.url
        );
        assert_ne!(token, resp2.url.rsplit('/').next().unwrap());
        assert_eq!(manager.len(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn exec_rejects_non_running_and_unavailable_streaming() {
        for (state, code) in [
            (WorkloadState::Created, tonic::Code::FailedPrecondition),
            (WorkloadState::Exited, tonic::Code::FailedPrecondition),
            (WorkloadState::Removed, tonic::Code::NotFound),
        ] {
            let (root, svc, _m) = svc_with_workload("st", state, true);
            let err = svc
                .exec(ExecRequest {
                    container_id: "cri-c1".into(),
                    cmd: vec!["true".into()],
                    stdout: true,
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert_eq!(err.code(), code, "{err}");
            let _ = std::fs::remove_dir_all(&root);
        }
        // No streaming base wired: honest Internal, no fabricated URL.
        let (root, svc, _m) = svc_with_workload("nourl", WorkloadState::Running, false);
        let err = svc
            .exec(ExecRequest {
                container_id: "cri-c1".into(),
                cmd: vec!["true".into()],
                stdout: true,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        // Attach validates the same way.
        let err = svc
            .attach(AttachRequest {
                container_id: "cri-c1".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resize_line_parses_go_json_shape() {
        assert_eq!(
            parse_resize_line(br#"{"width":80,"height":24}"#),
            Some((24, 80))
        );
        assert_eq!(parse_resize_line(b"not json"), None);
        assert_eq!(parse_resize_line(br#"{"width":70000,"height":24}"#), None);
    }
}
