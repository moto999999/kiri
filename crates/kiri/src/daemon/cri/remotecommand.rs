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

/// Detaches the Engine subscription when dropped. Held by the
/// session runner so that even task cancellation (the runner future
/// dropped mid-flight, before its explicit detach) removes the
/// registration promptly instead of leaving a sender parked until
/// some future output. Idempotent: the explicit detach calls and
/// the relay worker's exit detach beat it to the same removal.
struct DetachGuard {
    detach: BoxFn<()>,
}

impl Drop for DetachGuard {
    fn drop(&mut self) {
        (self.detach)();
    }
}

/// A live attachment's host-side machinery.
///
/// `output` is a *bounded* subscription (M2.10b): the Engine feeds it
/// with `try_send` into a fixed-capacity queue and drops the
/// subscriber — recording [`crate::daemon::engine::attach_end::OVERFLOW`]
/// in `end` — rather than buffering without bound behind a slow
/// client. `end` distinguishes a real container exit
/// ([`EXITED`](crate::daemon::engine::attach_end::EXITED), the only
/// end that may be reported as a successful completion) from overflow,
/// shutdown/loss and client detach. `detach` removes the Engine-side
/// subscription immediately; both the relay worker and the session
/// runner call it (idempotently) on every exit path so no sender,
/// worker or buffered chunk outlives the session.
///
/// `permit` is the session's global admission permit (M2.10.1): the
/// runner and both blocking workers each hold a clone, so the
/// Engine's 16-session slot is released only when the last owner —
/// ultimately both workers, which the runner joins before returning
/// — is gone. `guard` runs the same detach on drop, covering
/// cancellation.
pub(crate) struct BackendAttach {
    pub output: std::sync::mpsc::Receiver<(kiri_proto::Stream, Vec<u8>)>,
    pub end: Arc<std::sync::atomic::AtomicU8>,
    pub permit: Arc<crate::daemon::engine::AttachPermit>,
    /// The container's per-container checkpoint-activity permit
    /// (M2.14): cloned into both blocking workers exactly like
    /// `permit`, so checkpoint admission keeps seeing this attach
    /// as active until relay/command teardown has finished.
    pub activity_permit: Arc<crate::daemon::engine::AttachPermit>,
    pub detach: BoxFn<()>,
    guard: DetachGuard,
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
        // A bounded subscription (see `BackendAttach`): live output
        // only (no replay, no log files), chunks exactly as the
        // process emits them, but a slow client is dropped at the
        // queue bound instead of buffering without limit. Docker's
        // `Engine::attach` keeps its established unbounded behaviour.
        let (full_id, _tty, subscription) = engine
            .attach_bounded(&session.engine_container_id)
            .map_err(|e| format!("{e:?}"))?;
        let sub_id = subscription.sub_id;
        let end = subscription.end.clone();
        let permit = subscription.permit.clone();
        let activity_permit = subscription.activity_permit.clone();
        let input_engine = engine.clone();
        let input_id = full_id.clone();
        let close_engine = engine.clone();
        let close_id = full_id.clone();
        let resize_engine = engine.clone();
        let resize_id = full_id.clone();
        let detach_engine = engine.clone();
        let detach_id = full_id.clone();
        let detach: BoxFn<()> =
            Arc::new(move || detach_engine.detach_bounded_attach(&detach_id, sub_id));
        Ok(BackendAttach {
            output: subscription.receiver,
            end,
            permit,
            activity_permit,
            // The guard runs the idempotent detach on drop, so even
            // cancelling the runner future unregisters promptly.
            guard: DetachGuard {
                detach: detach.clone(),
            },
            detach,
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

/// Items in the Attach relay channel (Engine subscription → SPDY
/// writer), on top of the Engine-side bounded ingress queue
/// (`BOUNDED_ATTACH_CAPACITY` chunks). Output-payload accounting per
/// session (chunks ≤ `MAX_OUTPUT_CHUNK` = 64 KiB each): ingress 16 +
/// relay 16 + one chunk in flight in the relay worker + one in
/// flight in this runner's SPDY write = 34 chunks ≈ 2.125 MiB; at
/// the Engine's 16-session admission cap that is 34 MiB of output
/// payload system-wide (an output-payload budget, not a total-RSS
/// bound — bookkeeping, SPDY state, inbound buffers and kernel
/// socket buffers are excluded and separately bounded). 16 relay
/// items (vs the Exec runner's 64) keeps the whole Attach path
/// symmetric: neither queue dominates the budget.
const ATTACH_RELAY_CAPACITY: usize = 16;
/// How long one Attach output/status write to the client may stall
/// before the session is torn down as a slow-consumer disconnect
/// (workload untouched). The SPDY writer has no flow-control window,
/// so without this a client that stops reading could park the
/// session runner in `write_all` indefinitely — bounded memory, but
/// a stuck session and worker. Exec writes are unchanged.
const ATTACH_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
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

/// Parses one resize line into (rows, cols). The kubelet's cri-streaming
/// `TerminalSize` struct has no JSON tags, so it marshals capitalized
/// keys (`{"Width":80,"Height":24}` — verified in-VM); client-go's
/// remotecommand variant uses lowercase. Accept both. Malformed lines
/// are skipped by the caller, never fatal to the session.
fn parse_resize_line(line: &[u8]) -> Option<(u16, u16)> {
    let value: serde_json::Value = serde_json::from_slice(line).ok()?;
    let width = value
        .get("width")
        .or_else(|| value.get("Width"))?
        .as_u64()?;
    let height = value
        .get("height")
        .or_else(|| value.get("Height"))?
        .as_u64()?;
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
                                diag::info!(
                                    "CRI exec resize received",
                                    rows = rows.to_string(),
                                    cols = cols.to_string()
                                );
                                let _ = cmd_tx.send(Cmd::Resize(rows, cols)).await;
                            } else {
                                diag::warn!(
                                    "CRI exec resize line could not be parsed; ignoring",
                                    line = String::from_utf8_lossy(&line).into_owned()
                                );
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

/// Runs one Attach session over a bounded subscription (M2.10b).
/// Ends when the container exits (success status — the only success),
/// when the bounded queues overflow behind a slow client (failure
/// status where writable, workload left running), when the client
/// disconnects (no status; workload left running, its stdin *not*
/// closed), or when the engine/VM goes away (failure status). Every
/// path detaches the Engine subscription promptly.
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

    // The peer may already be gone (disconnect raced stream
    // collection): never take an Engine subscription (or admission
    // slot) for a dead connection.
    if conn.is_closed() {
        diag::warn!("CRI attach client disconnected before attach started; closing");
        conn.close().await;
        return;
    }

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
        tokio::sync::mpsc::channel::<(kiri_proto::Stream, Vec<u8>)>(ATTACH_RELAY_CAPACITY);
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<Cmd>(CHANNEL_CAPACITY);
    // Why the subscription ended, shared with the Engine-side sender
    // record. Read only once the relay channel closes (all queued
    // output drained to the client or the session torn down).
    let attach_end = attach.end.clone();
    let detach = attach.detach.clone();

    // Worker handles are kept so the runner can observe both blocking
    // workers' termination on its exit path (M2.10.1): dropping
    // `cmd_tx`/`out_rx` and detaching unblock them deterministically.
    let relay_handle;
    {
        let want_stdout = session.stdout;
        let want_stderr = session.stderr && !session.tty;
        let output = std::mem::replace(&mut attach.output, std::sync::mpsc::channel().1);
        let detach = attach.detach.clone();
        // The permit clone keeps the admission slot held until this
        // worker has actually exited (M2.10.1), however the runner
        // ends — normal, overflow, disconnect or cancellation.
        let _permit = attach.permit.clone();
        let _activity_permit = attach.activity_permit.clone();
        relay_handle = tokio::task::spawn_blocking(move || {
            // Held (and named) so both permits provably outlive the worker.
            let _held_permits = (_permit, _activity_permit);
            while let Ok((stream, data)) = output.recv() {
                let wanted = match stream {
                    kiri_proto::Stream::Stdout => want_stdout,
                    kiri_proto::Stream::Stderr => want_stderr,
                };
                if !wanted {
                    continue;
                }
                if out_tx.blocking_send((stream, data)).is_err() {
                    break;
                }
            }
            // Relay over (subscription ended, queue overflowed and the
            // Engine dropped us, or the async side went away): remove
            // the Engine registration now, not at the next output.
            // Idempotent with the runner's own detach below.
            detach();
        });
    }

    let cmd_handle;
    {
        let input = attach.input.clone();
        let close_stdin = attach.close_stdin.clone();
        let resize = attach.resize.clone();
        let mut cmd_rx = cmd_rx;
        let _permit = attach.permit.clone();
        let _activity_permit = attach.activity_permit.clone();
        cmd_handle = tokio::task::spawn_blocking(move || {
            let _held_permits = (_permit, _activity_permit);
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
    // Distinguishes "the subscription ended" (the end code decides
    // what, if anything, is reported) from a client disconnect (no
    // status, nothing to write to) and from a stalled write (a slow
    // consumer; the session is failed, the workload untouched).
    let mut output_ended = false;
    let mut slow_write = false;
    let mut peer_disconnected = false;

    'main: loop {
        tokio::select! {
            biased;
            // Connection-level peer closure (M2.10.1): wakes even when
            // the workload is idle, no stdin was requested, and no
            // stream has traffic — the cases output/stdin/resize arms
            // can never observe. A stream FIN/RST does not complete
            // this; only the connection closing does.
            _ = conn.wait_closed() => {
                peer_disconnected = true;
                diag::warn!(
                    "CRI attach client disconnected; ending the attach session (workload untouched)",
                    container = session.cri_container_id
                );
                break 'main;
            }
            item = out_rx.recv() => {
                match item {
                    Some((stream, data)) => {
                        let target = match stream {
                            kiri_proto::Stream::Stdout => streams.stdout.as_ref(),
                            kiri_proto::Stream::Stderr => streams.stderr.as_ref(),
                        };
                        if let Some(handle) = target {
                            match tokio::time::timeout(
                                ATTACH_WRITE_TIMEOUT,
                                handle.write_all(&data),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(_)) => break 'main,
                                Err(_) => {
                                    // The client stopped reading: fail
                                    // this session promptly (bounded
                                    // memory already caps the queues;
                                    // do not park here indefinitely).
                                    diag::warn!(
                                        "CRI attach client stalled reads for too long; ending the attach session (workload untouched)",
                                        container = session.cri_container_id
                                    );
                                    slow_write = true;
                                    break 'main;
                                }
                            }
                        }
                    }
                    None => {
                        output_ended = true;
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
                                diag::info!(
                                    "CRI exec resize received",
                                    rows = rows.to_string(),
                                    cols = cols.to_string()
                                );
                                let _ = cmd_tx.send(Cmd::Resize(rows, cols)).await;
                            } else {
                                diag::warn!(
                                    "CRI exec resize line could not be parsed; ignoring",
                                    line = String::from_utf8_lossy(&line).into_owned()
                                );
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

    // Detach promptly on every path: dropping the sender unblocks
    // the relay worker's recv (it then stops and detaches again,
    // harmlessly), and no Engine registration outlives the session.
    // The workload is never signalled and its stdin is never closed
    // from here — disconnect is not exit.
    detach();
    drop(out_rx);
    drop(cmd_tx);
    // Observe both blocking workers terminating before this runner
    // returns (M2.10.1): detach dropped the relay's sender (its recv
    // errors) and dropping `out_rx` fails its blocking_send; dropping
    // `cmd_tx` ends the command worker's recv. The waits are bounded
    // so a wedged worker (e.g. parked in a guest input write) cannot
    // park the runner forever — normally both finish immediately.
    let _ = tokio::time::timeout(ATTACH_WRITE_TIMEOUT, relay_handle).await;
    let _ = tokio::time::timeout(ATTACH_WRITE_TIMEOUT, cmd_handle).await;

    // stdin_once (M2.23): the first attach session consumes the
    // container's stdin — however this session ended (disconnect
    // included), close it now. A repeated close is a no-op at the
    // agent, so a client stdin-EOF that already closed it above is
    // harmless. Containers without stdin_once keep the established
    // detach-leaves-stdin-alone semantics.
    if session.stdin_once {
        let close_stdin = attach.close_stdin.clone();
        let _ = close_stdin();
    }

    // Report the truth about how the subscription ended. Only a real
    // container exit is a success; overflow and shutdown/loss are
    // failures (attempted on the error stream, themselves time-boxed
    // so a stalled client cannot park teardown); a client disconnect
    // has nobody to report to. The workload keeps running through
    // all of them except the first.
    use crate::daemon::engine::attach_end;
    let outcome: Option<StatusOutcome> = if slow_write {
        Some(StatusOutcome::Failure(
            "attach client too slow: output exceeded buffered capacity".to_string(),
        ))
    } else if output_ended {
        match attach_end.load(std::sync::atomic::Ordering::SeqCst) {
            attach_end::EXITED => Some(StatusOutcome::Success),
            attach_end::OVERFLOW => Some(StatusOutcome::Failure(
                "attach client too slow: output exceeded buffered capacity".to_string(),
            )),
            attach_end::SHUTDOWN => Some(StatusOutcome::Failure(
                "attach ended: engine or VM unavailable".to_string(),
            )),
            // DETACHED (the client went away) or UNKNOWN (the
            // subscription vanished with its container): no fabricated
            // success, and no status a dead peer could read anyway.
            _ => None,
        }
    } else if peer_disconnected {
        // The peer is gone: no status is attempted (there is nobody
        // to read it, and a dead peer must not park teardown).
        None
    } else {
        None
    };
    if let Some(outcome) = &outcome {
        let _ = tokio::time::timeout(
            ATTACH_WRITE_TIMEOUT,
            write_status(&streams.error, &protocol, outcome),
        )
        .await;
    }
    let _ = tokio::time::timeout(ATTACH_WRITE_TIMEOUT, close_all(&streams)).await;
    let _ = tokio::time::timeout(ATTACH_WRITE_TIMEOUT, conn.close()).await;
}

// ---- session dispatch ---------------------------------------------------------

/// The production session handler: Exec/Attach run their RemoteCommand
/// runners over the Engine backend; PortForward is implemented in
/// M2.7d (until then its handler just finishes the session).
pub(crate) fn session_handler(
    engine: Arc<Engine>,
    manager: Arc<crate::daemon::cri::streaming::SessionManager>,
) -> crate::daemon::cri::streaming::SessionHandler {
    let backend: Arc<dyn RemoteBackend> = Arc::new(EngineBackend {
        engine: engine.clone(),
    });
    let pf_backend: Arc<dyn crate::daemon::cri::portforward::PortForwardBackend> =
        Arc::new(crate::daemon::cri::portforward::EnginePortForwardBackend { engine });
    Arc::new(
        move |upgraded: crate::daemon::cri::streaming::UpgradedStream, session: Session| {
            let backend = backend.clone();
            let pf_backend = pf_backend.clone();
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
                    SessionKind::PortForward(pf_session) => {
                        let (conn, rx) = SpdyConnection::new(upgraded.reader, upgraded.writer);
                        crate::daemon::cri::portforward::run_portforward(
                            conn, rx, pf_session, pf_backend,
                        )
                        .await;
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
) -> Result<(String, bool), Status> {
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
    Ok((engine_id, record.stdin_once))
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
        let (engine_container_id, _) = resolve_running_container(self, &container_id).await?;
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
        let (engine_container_id, stdin_once) =
            resolve_running_container(self, &container_id).await?;
        let kind = SessionKind::Attach(AttachSession {
            cri_container_id: container_id,
            engine_container_id,
            stdin: request.stdin,
            stdout: request.stdout,
            stderr: request.stderr,
            tty: request.tty,
            stdin_once,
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
        /// Emit one line, then end the subscription as a bounded-queue
        /// overflow (the Engine dropped this subscriber for a slow
        /// client) while the workload itself never exits.
        Overflow,
    }

    #[derive(Default)]
    struct FakeState {
        events: StdMutex<Vec<String>>,
        exit_code: StdMutex<Option<i32>>,
    }

    struct FakeBackend {
        state: Arc<FakeState>,
        mode: FakeMode,
        /// Admission counter for the real `AttachPermit`s this fake
        /// hands out, so tests can prove permit lifetime (held
        /// through teardown/cancellation, released exactly once).
        permits: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl FakeBackend {
        fn new(mode: FakeMode) -> (Arc<Self>, Arc<FakeState>) {
            let state = Arc::new(FakeState::default());
            (
                Arc::new(Self {
                    state: state.clone(),
                    mode,
                    permits: Arc::default(),
                }),
                state,
            )
        }

        fn spawn_process(
            &self,
        ) -> (
            std::sync::mpsc::Receiver<(kiri_proto::Stream, Vec<u8>)>,
            std::sync::mpsc::Sender<FakeIn>,
            Arc<std::sync::atomic::AtomicU8>,
            Arc<std::sync::atomic::AtomicBool>,
        ) {
            use kiri_proto::Stream;
            let (out_tx, out_rx) = std::sync::mpsc::channel();
            let (in_tx, in_rx) = std::sync::mpsc::channel::<FakeIn>();
            let end = Arc::new(std::sync::atomic::AtomicU8::new(
                crate::daemon::engine::attach_end::UNKNOWN,
            ));
            // Set by the fake detach: models the real Engine dropping
            // its sender on detach (the relay's recv then errors and
            // the relay worker exits), without touching the workload.
            let output_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let thread_closed = output_closed.clone();
            let thread_end = end.clone();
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
                        loop {
                            if thread_closed.load(std::sync::atomic::Ordering::SeqCst) {
                                break;
                            }
                            match in_rx.recv_timeout(Duration::from_millis(5)) {
                                Ok(FakeIn::Input(data)) => {
                                    if out_tx.send((Stream::Stdout, data)).is_err() {
                                        break;
                                    }
                                }
                                Ok(FakeIn::Close) => {
                                    set_code(0);
                                    break;
                                }
                                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                            }
                        }
                    }
                    FakeMode::Exit7 => {
                        let _ = out_tx.send((Stream::Stdout, b"out7\n".to_vec()));
                        let _ = out_tx.send((Stream::Stderr, b"err7\n".to_vec()));
                        set_code(7);
                    }
                    FakeMode::Overflow => {
                        let _ = out_tx.send((Stream::Stdout, b"before-overflow\n".to_vec()));
                        // The workload did not exit; its attach
                        // subscription was dropped for a slow client.
                        thread_end.store(
                            crate::daemon::engine::attach_end::OVERFLOW,
                            std::sync::atomic::Ordering::SeqCst,
                        );
                    }
                    FakeMode::Hang => loop {
                        match in_rx.recv_timeout(Duration::from_millis(5)) {
                            Ok(FakeIn::Close) => {
                                set_code(0);
                                break;
                            }
                            Ok(FakeIn::Input(_)) => {}
                            Err(_) => {
                                if thread_closed.load(std::sync::atomic::Ordering::SeqCst)
                                    || state.exit_code.lock().unwrap().is_some()
                                {
                                    break;
                                }
                            }
                        }
                    },
                }
                // The fake process's output ended on its own (exit,
                // stdin close): record a normal end unless the mode
                // already recorded overflow — or the output was merely
                // detached (the workload itself keeps running).
                if !thread_closed.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = thread_end.compare_exchange(
                        crate::daemon::engine::attach_end::UNKNOWN,
                        crate::daemon::engine::attach_end::EXITED,
                        std::sync::atomic::Ordering::SeqCst,
                        std::sync::atomic::Ordering::SeqCst,
                    );
                }
            });
            (out_rx, in_tx, end, output_closed)
        }
    }

    impl RemoteBackend for FakeBackend {
        fn start_exec(&self, _session: &ExecSession) -> Result<BackendExec, String> {
            let (output, in_tx, _end, _closed) = self.spawn_process();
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
            let (output, in_tx, end, output_closed) = self.spawn_process();
            let detach_state = self.state.clone();
            let input_state = self.state.clone();
            let close_state = self.state.clone();
            let resize_state = self.state.clone();
            let close_in_tx = in_tx.clone();
            let permit = crate::daemon::engine::AttachPermit::try_acquire(
                &self.permits,
                crate::daemon::engine::MAX_BOUNDED_ATTACH_SESSIONS,
            )
            .ok_or_else(|| "too many attach sessions".to_string())?;
            let detach: BoxFn<()> = Arc::new(move || {
                detach_state.events.lock().unwrap().push("detach".into());
                // Model the Engine dropping its sender on detach.
                output_closed.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            Ok(BackendAttach {
                output,
                end,
                permit,
                activity_permit: crate::daemon::engine::AttachPermit::inert(),
                guard: DetachGuard {
                    detach: detach.clone(),
                },
                detach,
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

    use crate::daemon::cri::spdy::test_client::RawClient;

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
            stdin_once: false,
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
        assert!(
            has_event(&state, "detach"),
            "{:?}",
            state.events.lock().unwrap()
        );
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
        // The subscription was detached promptly (no sender left
        // registered in the Engine, no worker parked on recv).
        assert!(
            has_event(&state, "detach"),
            "{:?}",
            state.events.lock().unwrap()
        );
    }

    /// M2.23: with stdin_once, the first attach session closing
    /// (disconnect) closes the workload's stdin — unlike the
    /// detach-leaves-stdin-alone semantics asserted above.
    #[tokio::test]
    async fn attach_disconnect_with_stdin_once_closes_stdin() {
        let (backend, state) = FakeBackend::new(FakeMode::Echo);
        let mut session = attach_session();
        session.stdin_once = true;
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
        assert!(
            has_event(&state, "close_stdin"),
            "{:?}",
            state.events.lock().unwrap()
        );
        assert!(!has_event(&state, "terminate"));
    }

    #[tokio::test]
    async fn attach_cancellation_detaches_and_releases_permit() {
        // M2.10.1: aborting the runner task mid-session (the
        // cancellation path no explicit cleanup branch runs on) must
        // still detach the subscription via the guard and release
        // the admission permit once the workers it unblocks exit.
        let (backend, state) = FakeBackend::new(FakeMode::Hang);
        let permits = backend.permits.clone();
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
        // Barrier: the backend session (and its permit) exists.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while permits.load(std::sync::atomic::Ordering::SeqCst) != 1 {
            assert!(
                std::time::Instant::now() < deadline,
                "attach never acquired its permit"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        runner.abort();
        // The dropped runner future runs the detach guard and drops
        // the channel ends; workers exit and the last permit clone
        // releases the slot. Poll the counter itself (deadline is
        // only the failure bound).
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while permits.load(std::sync::atomic::Ordering::SeqCst) != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "permit leaked after cancellation"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            has_event(&state, "detach"),
            "{:?}",
            state.events.lock().unwrap()
        );
        assert!(!has_event(&state, "close_stdin"));
        assert!(!has_event(&state, "terminate"));
        assert_eq!(*state.exit_code.lock().unwrap(), None);
        drop(client);
    }

    #[tokio::test]
    async fn attach_overflow_is_failure_not_success() {
        // The subscription ends as a bounded-queue overflow while the
        // workload itself never exits: the client must see a Failure
        // status, never the Success a real exit would produce.
        let (backend, state) = FakeBackend::new(FakeMode::Overflow);
        let permits = backend.permits.clone();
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
        assert_eq!(client.read_data_on(5).await, b"before-overflow\n");
        let status = client.read_data_on(1).await;
        let value: serde_json::Value = serde_json::from_slice(&status).unwrap();
        assert_eq!(value["status"], "Failure", "{value}");
        assert_eq!(value["reason"], "InternalError", "{value}");
        tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .unwrap()
            .unwrap();
        // Overflow teardown detaches but never touches the workload:
        // no stdin close, no termination, no recorded exit.
        assert!(
            has_event(&state, "detach"),
            "{:?}",
            state.events.lock().unwrap()
        );
        assert!(!has_event(&state, "close_stdin"));
        assert!(!has_event(&state, "terminate"));
        assert_eq!(*state.exit_code.lock().unwrap(), None);
        // Overflow released the registration early, but the permit
        // was held through teardown and released exactly once by
        // the time the runner (workers joined) returned.
        assert_eq!(permits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// M2.10.1: an idle Attach session (no output, whatever streams
    /// were requested) must notice the peer connection closing and
    /// terminate promptly — detaching, without touching the workload
    /// or its stdin, and without any success status. The runner is
    /// awaited with a timeout: with the pre-1.1 code (no
    /// connection-close arm) the stdin-less/idle cases hung here.
    async fn idle_disconnect_terminates(session: AttachSession) {
        let (backend, state) = FakeBackend::new(FakeMode::Hang);
        let permits = backend.permits.clone();
        let duplex_session = session.clone();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (conn, rx) = SpdyConnection::new(server_read, server_write);
        let mut client = RawClient::new(client_io);
        let runner = tokio::spawn(async move {
            let backend: Arc<dyn RemoteBackend> = backend;
            run_attach(
                conn,
                rx,
                duplex_session,
                "v4.channel.k8s.io".to_string(),
                backend,
            )
            .await
        });

        client.open_stream(1, "error").await;
        let mut opened = 1;
        if session.stdin {
            client.open_stream(3, "stdin").await;
            opened += 1;
        }
        client.open_stream(5, "stdout").await;
        opened += 1;
        if session.stderr && !session.tty {
            client.open_stream(7, "stderr").await;
            opened += 1;
        }
        if session.tty {
            client.open_stream(9, "resize").await;
            opened += 1;
        }
        for _ in 0..opened {
            client
                .read_until("syn reply", |kind, _, _, _| kind == "control 2")
                .await;
        }
        // Idle from here: no output (Hang), no stdin traffic, no
        // resize. Killing the client end is the only event.
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .expect("idle attach must terminate promptly on peer disconnect")
            .unwrap();
        assert!(
            has_event(&state, "detach"),
            "{:?}",
            state.events.lock().unwrap()
        );
        assert!(
            !has_event(&state, "close_stdin"),
            "workload stdin untouched"
        );
        assert!(!has_event(&state, "terminate"));
        assert_eq!(
            *state.exit_code.lock().unwrap(),
            None,
            "workload still running"
        );
        // The runner has returned (workers joined there), so every
        // permit clone is gone: the slot is released, exactly once.
        assert_eq!(permits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn attach_idle_disconnect_without_stdin_terminates() {
        idle_disconnect_terminates(AttachSession {
            stdin: false,
            ..attach_session()
        })
        .await;
    }

    #[tokio::test]
    async fn attach_idle_disconnect_with_stdin_terminates() {
        idle_disconnect_terminates(attach_session()).await;
    }

    #[tokio::test]
    async fn attach_idle_disconnect_with_resize_terminates() {
        idle_disconnect_terminates(AttachSession {
            tty: true,
            ..attach_session()
        })
        .await;
    }

    #[tokio::test]
    async fn attach_after_idle_disconnect_works() {
        // First an idle session dies on disconnect...
        idle_disconnect_terminates(AttachSession {
            stdin: false,
            ..attach_session()
        })
        .await;
        // ...then a fresh Attach to a live workload streams and
        // completes normally (Success only on real exit).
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
        client.send_data(3, b"again\n", false).await;
        assert_eq!(client.read_data_on(5).await, b"again\n");
        client.send_data(3, b"", true).await;
        let status = client.read_data_on(1).await;
        let value: serde_json::Value = serde_json::from_slice(&status).unwrap();
        assert_eq!(value["status"], "Success");
        tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .unwrap()
            .unwrap();
        assert!(has_event(&state, "detach"));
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
            sysctls: BTreeMap::new(),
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
                stdin_once: false,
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

    /// M2.14: a CRI streaming token minted *before* checkpoint
    /// admission closed must not become active underneath the gate.
    /// The token holds no Engine activity: activation goes through
    /// `EngineBackend::start_exec`/`attach`, i.e. the gated Engine
    /// paths, so claiming the pending session during the gate fails
    /// at the Engine and succeeds (past the gate) after it drops.
    #[tokio::test]
    async fn pending_cri_tokens_cannot_activate_under_checkpoint_gate() {
        use crate::daemon::engine::Spec;
        use kiri_image::Image;
        let root =
            std::env::temp_dir().join(format!("kiri-cri-rc-gate-pending-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = crate::daemon::engine::boot_without_vm(&root);
        let image = Image {
            mirror: None,
            name: "test:local".into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:test".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let engine_id = engine
            .create(Some("gate-pending".into()), spec, &image)
            .unwrap();
        engine.set_status(&engine_id, crate::daemon::engine::Status::Running);

        let manager = crate::daemon::cri::streaming::SessionManager::new();
        let exec_session = ExecSession {
            cri_container_id: "cri-c1".into(),
            engine_container_id: engine_id.clone(),
            cmd: vec!["true".into()],
            stdin: false,
            stdout: true,
            stderr: false,
            tty: false,
        };
        let attach_session = AttachSession {
            cri_container_id: "cri-c1".into(),
            engine_container_id: engine_id.clone(),
            stdin: false,
            stdout: true,
            stderr: false,
            tty: false,
            stdin_once: false,
        };
        // Both tokens are minted before the gate closes.
        let exec_token = manager
            .create(SessionKind::Exec(exec_session.clone()))
            .unwrap();
        let attach_token = manager
            .create(SessionKind::Attach(attach_session.clone()))
            .unwrap();

        let (guard, _) = engine.acquire_checkpoint_gate(&engine_id).unwrap();
        let backend = EngineBackend {
            engine: engine.clone(),
        };
        // Claiming pending tokens during the gate works (the HTTP
        // layer knows nothing of the gate), but activation at the
        // Engine is refused for exec and attach alike.
        let claimed = manager.take(&exec_token).unwrap();
        assert!(matches!(claimed.kind, SessionKind::Exec(_)));
        let err = match backend.start_exec(&exec_session) {
            Ok(_) => panic!("exec must not start under the gate"),
            Err(e) => e,
        };
        assert!(err.contains("checkpoint admission is closed"), "{err}");
        let claimed = manager.take(&attach_token).unwrap();
        assert!(matches!(claimed.kind, SessionKind::Attach(_)));
        let err = match backend.attach(&attach_session) {
            Ok(_) => panic!("attach must not start under the gate"),
            Err(e) => e,
        };
        assert!(err.contains("checkpoint admission is closed"), "{err}");
        assert_eq!(manager.len(), 0, "claimed one-time tokens are spent");

        drop(guard);
        // Past the gate, activation proceeds to the (absent) VM and
        // fails there — not at the gate.
        let err = match backend.start_exec(&exec_session) {
            Ok(_) => panic!("no VM in tests: exec start must fail past the gate"),
            Err(e) => e,
        };
        assert!(!err.contains("checkpoint admission is closed"), "{err}");
        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resize_line_parses_go_json_shape() {
        assert_eq!(
            parse_resize_line(br#"{"width":80,"height":24}"#),
            Some((24, 80))
        );
        // The kubelet's cri-streaming struct marshals capitalized keys.
        assert_eq!(
            parse_resize_line(br#"{"Width":80,"Height":24}"#),
            Some((24, 80))
        );
        assert_eq!(parse_resize_line(b"not json"), None);
        assert_eq!(parse_resize_line(br#"{"width":70000,"height":24}"#), None);
    }
}
