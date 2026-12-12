//! CRIU 4.3.1 `swrk` RPC restore client (M2.20 §4).
//!
//! The production agent is the RPC client; CRIU is spawned by the
//! guardian as `criu swrk <fd>` (the standalone `criu service`
//! rejects `rst_sibling`/`inherit_fd` — verified in M2.17 against
//! 4.3.1). The wire format is the exact 4.3.1 `rpc.proto` (proto2),
//! encoded/decoded here with bounded hand-rolled protobuf: request
//! and response sizes, notification count and every string are
//! capped, unknown response fields are skipped by wire type, and
//! anything malformed is an error — never a guess.
//!
//! Notification ordering is a strict state machine over the
//! sequence verified live against CRIU 4.3.1 in M2.17:
//! `pre-restore → setup-namespaces → post-setup-namespaces →
//! post-restore → network-unlock → pre-resume → post-resume →
//! final`. Only `setup-namespaces` and `post-restore` carry a pid
//! in 4.3.1; `pre-resume` deliberately does not (the agent
//! identifies the root from its post-restore registration and a
//! fresh frozen census). Unexpected, reordered or duplicate
//! notifications fail closed.

use std::io;
use std::os::unix::io::AsRawFd as _;
use std::os::unix::net::UnixStream;

/// Largest CRIU RPC message accepted (restore responses are tiny;
/// anything bigger is not a 4.3.1 restore response we can trust).
pub const MAX_RPC_MESSAGE: usize = 64 * 1024;
/// Largest request we will build.
pub const MAX_RPC_REQUEST: usize = 64 * 1024;
/// Notifications expected for one restore; a hard cap on top of the
/// strict sequence (defence in depth against a peer loop).
pub const MAX_NOTIFICATIONS: usize = 16;

// criu_req_type values (rpc.proto, CRIU 4.3.1).
pub const REQ_RESTORE: u32 = 2;
pub const REQ_NOTIFY: u32 = 6;

// criu_cg_mode.
pub const CG_IGNORE: u32 = 0;

/// Parameters of one RESTORE request, all derived by the agent from
/// validated descriptor facts + prepared state. No artifact-supplied
/// argv, mount source or host path can enter here: `external`
/// entries are built by the caller as `mnt[label]:<agent path>`.
#[derive(Debug, Clone)]
pub struct RestoreRequestParams {
    /// Staged CRIU images directory (absolute, agent-owned).
    pub images_dir: String,
    /// CRIU log file basename (no subdirs — CRIU restricts it);
    /// the CRIU child chdirs into the staging dir first.
    pub log_file: String,
    /// Prepared overlay rootfs (absolute, agent-owned).
    pub root: String,
    /// `mnt[<label>]:<path>` external mappings (Kiri-managed /etc).
    pub external: Vec<String>,
    /// `(fd in the CRIU process, key)` inherit mappings: the fd is
    /// the descriptor number the CRIU child inherited (11/12), the
    /// key is `pipe:[<original inode>]`.
    pub inherit_fd: Vec<(i32, String)>,
    /// AppArmor profile name for CRIU `lsm_profile` (field 53),
    /// derived by the agent from the recorded label; `None` for
    /// proven-none. CRIU applies it during restore.
    pub lsm_profile: Option<String>,
    /// `file_locks=true` iff the artifact proves locks present
    /// (the initial eligible subset is `absent_proven`, where the
    /// option is still passed — harmless, M2.17 — and required
    /// when present for a faithful restore).
    pub file_locks: bool,
}

/// Why one RPC step failed. The restore transaction maps every
/// variant fail-closed (freeze → kill → prove empty → rollback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcError {
    /// Peer closed the socket (EOF) before a final response.
    Eof,
    /// Malformed protobuf / oversized message / bad wire type.
    Malformed(String),
    /// A notification that breaks the strict sequence.
    Unexpected(String),
    /// Socket I/O error other than would-block/EOF.
    Io(String),
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::Eof => write!(f, "CRIU RPC peer EOF"),
            RpcError::Malformed(why) => write!(f, "malformed CRIU RPC message: {why}"),
            RpcError::Unexpected(why) => write!(f, "unexpected CRIU RPC notification: {why}"),
            RpcError::Io(why) => write!(f, "CRIU RPC I/O: {why}"),
        }
    }
}

impl std::error::Error for RpcError {}

// ------------------------------------------------------------ encode

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        if v < 0x80 {
            out.push(v as u8);
            return;
        }
        out.push(((v & 0x7f) as u8) | 0x80);
        v >>= 7;
    }
}

fn put_tag(out: &mut Vec<u8>, field: u32, wire: u32) {
    put_varint(out, ((field as u64) << 3) | wire as u64);
}

fn put_int32(out: &mut Vec<u8>, field: u32, v: i32) {
    put_tag(out, field, 0);
    // int32 negatives are sign-extended to 64 bits in proto2.
    put_varint(out, v as i64 as u64);
}

fn put_bool(out: &mut Vec<u8>, field: u32, v: bool) {
    put_tag(out, field, 0);
    put_varint(out, u64::from(v));
}

fn put_len_delim(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    put_tag(out, field, 2);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn put_str(out: &mut Vec<u8>, field: u32, s: &str) {
    put_len_delim(out, field, s.as_bytes());
}

/// Builds the RESTORE `criu_req`. Required proto2 field
/// `opts.images_dir_fd = -1` is always present (the string path is
/// used because the fd is -1 — the exact M2.17-verified shape).
pub fn encode_restore_request(p: &RestoreRequestParams) -> Result<Vec<u8>, RpcError> {
    let mut opts = Vec::new();
    put_int32(&mut opts, 1, -1); // images_dir_fd (required)
    put_bool(&mut opts, 8, p.file_locks);
    put_int32(&mut opts, 9, 4); // log_level
    put_str(&mut opts, 10, &p.log_file);
    put_bool(&mut opts, 12, true); // notify_scripts
    put_str(&mut opts, 13, &p.root);
    put_bool(&mut opts, 26, true); // rst_sibling (swrk only)
    for (fd, key) in &p.inherit_fd {
        let mut ih = Vec::new();
        put_str(&mut ih, 1, key);
        put_int32(&mut ih, 2, *fd);
        put_len_delim(&mut opts, 27, &ih);
    }
    put_int32(&mut opts, 34, CG_IGNORE as i32); // manage_cgroups_mode
    for ext in &p.external {
        put_str(&mut opts, 37, ext);
    }
    if let Some(profile) = &p.lsm_profile {
        put_str(&mut opts, 53, profile);
    }
    put_str(&mut opts, 68, &p.images_dir);
    if opts.len() > MAX_RPC_REQUEST {
        return Err(RpcError::Malformed("restore request oversized".into()));
    }
    let mut req = Vec::new();
    put_varint(&mut req, ((1u64) << 3) | 0);
    put_varint(&mut req, REQ_RESTORE as u64);
    put_len_delim(&mut req, 2, &opts);
    Ok(req)
}

/// Builds the NOTIFY answer `criu_req{type=NOTIFY, notify_success}`.
pub fn encode_notify_response(success: bool) -> Vec<u8> {
    let mut req = Vec::new();
    put_varint(&mut req, ((1u64) << 3) | 0);
    put_varint(&mut req, REQ_NOTIFY as u64);
    put_bool(&mut req, 3, success);
    req
}

// ------------------------------------------------------------ decode

/// One decoded `criu_resp` (only the fields restore needs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resp {
    pub typ: u32,
    pub success: bool,
    pub cr_errno: Option<i32>,
    pub cr_errmsg: Option<String>,
    /// `restore.pid` on the final RESTORE response.
    pub restore_pid: Option<i32>,
    /// `notify.script` on a NOTIFY response.
    pub notify_script: Option<String>,
    /// `notify.pid` when the notification carries one.
    pub notify_pid: Option<i32>,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Result<u64, RpcError> {
        let mut v: u64 = 0;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.buf.len() || shift > 63 {
                return Err(RpcError::Malformed("truncated/overlong varint".into()));
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
            shift += 7;
            if shift >= 64 {
                return Err(RpcError::Malformed("varint too long".into()));
            }
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], RpcError> {
        if self.pos + n > self.buf.len() {
            return Err(RpcError::Malformed("field overruns message".into()));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn len_delim(&mut self) -> Result<&'a [u8], RpcError> {
        let n = self.varint()? as usize;
        if n > MAX_RPC_MESSAGE {
            return Err(RpcError::Malformed(
                "length-delimited field too large".into(),
            ));
        }
        self.take(n)
    }

    fn skip(&mut self, wire: u32) -> Result<(), RpcError> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => {
                self.take(8)?;
            }
            2 => {
                self.len_delim()?;
            }
            5 => {
                self.take(4)?;
            }
            _ => return Err(RpcError::Malformed(format!("bad wire type {wire}"))),
        }
        Ok(())
    }

    fn tag(&mut self) -> Result<(u32, u32), RpcError> {
        let t = self.varint()?;
        let field = (t >> 3) as u32;
        if field == 0 {
            return Err(RpcError::Malformed("field number 0".into()));
        }
        Ok((field, (t & 7) as u32))
    }
}

/// Decodes one `criu_resp` message (bounded). Unknown fields are
/// skipped by wire type; wrong wire types for known fields and any
/// truncation are `Malformed`.
pub fn decode_resp(bytes: &[u8]) -> Result<Resp, RpcError> {
    if bytes.len() > MAX_RPC_MESSAGE {
        return Err(RpcError::Malformed("message too large".into()));
    }
    let mut r = Reader { buf: bytes, pos: 0 };
    let mut resp = Resp {
        typ: 0,
        success: false,
        cr_errno: None,
        cr_errmsg: None,
        restore_pid: None,
        notify_script: None,
        notify_pid: None,
    };
    let mut have_type = false;
    let mut have_success = false;
    while r.pos < r.buf.len() {
        let (field, wire) = r.tag()?;
        match field {
            1 if wire == 0 => {
                resp.typ = r.varint()? as u32;
                have_type = true;
            }
            2 if wire == 0 => {
                resp.success = r.varint()? != 0;
                have_success = true;
            }
            4 if wire == 2 => {
                // criu_restore_resp { required int32 pid = 1 }
                let sub = r.len_delim()?;
                let mut sr = Reader { buf: sub, pos: 0 };
                while sr.pos < sr.buf.len() {
                    let (f, w) = sr.tag()?;
                    if f == 1 && w == 0 {
                        resp.restore_pid = Some(sr.varint()? as i64 as i32);
                    } else {
                        sr.skip(w)?;
                    }
                }
            }
            5 if wire == 2 => {
                // criu_notify { optional string script = 1; optional int32 pid = 2 }
                let sub = r.len_delim()?;
                let mut sr = Reader { buf: sub, pos: 0 };
                while sr.pos < sr.buf.len() {
                    let (f, w) = sr.tag()?;
                    match (f, w) {
                        (1, 2) => {
                            let b = sr.len_delim()?;
                            resp.notify_script =
                                Some(String::from_utf8(b.to_vec()).map_err(|_| {
                                    RpcError::Malformed("notify script not UTF-8".into())
                                })?);
                        }
                        (2, 0) => resp.notify_pid = Some(sr.varint()? as i64 as i32),
                        _ => sr.skip(w)?,
                    }
                }
            }
            7 if wire == 0 => resp.cr_errno = Some(r.varint()? as i64 as i32),
            9 if wire == 2 => {
                let b = r.len_delim()?;
                if b.len() > 4096 {
                    return Err(RpcError::Malformed("cr_errmsg too large".into()));
                }
                resp.cr_errmsg = Some(
                    String::from_utf8(b.to_vec())
                        .map_err(|_| RpcError::Malformed("cr_errmsg not UTF-8".into()))?,
                );
            }
            _ => r.skip(wire)?,
        }
    }
    if !have_type || !have_success {
        return Err(RpcError::Malformed("missing required type/success".into()));
    }
    Ok(resp)
}

// ------------------------------------------------- notification FSM

/// The verified CRIU 4.3.1 restore notify sequence (M2.17 §5.2).
pub const NOTIFY_SEQUENCE: [&str; 7] = [
    "pre-restore",
    "setup-namespaces",
    "post-setup-namespaces",
    "post-restore",
    "network-unlock",
    "pre-resume",
    "post-resume",
];

/// Strict notification tracker: each notification must be exactly
/// the next expected script. Duplicates, reordering and unknown
/// scripts are `Unexpected` (fail-closed).
#[derive(Debug, Clone)]
pub struct NotifyTracker {
    next: usize,
    count: usize,
}

impl Default for NotifyTracker {
    fn default() -> Self {
        NotifyTracker { next: 0, count: 0 }
    }
}

impl NotifyTracker {
    /// Validates `script` as the next expected notification.
    /// Returns its index in [`NOTIFY_SEQUENCE`].
    pub fn on(&mut self, script: &str) -> Result<usize, RpcError> {
        self.count += 1;
        if self.count > MAX_NOTIFICATIONS {
            return Err(RpcError::Unexpected(
                "notification count exceeds bound".into(),
            ));
        }
        if self.next >= NOTIFY_SEQUENCE.len() {
            return Err(RpcError::Unexpected(format!(
                "notification {script:?} after sequence completed"
            )));
        }
        let want = NOTIFY_SEQUENCE[self.next];
        if script != want {
            return Err(RpcError::Unexpected(format!(
                "expected {want:?}, got {script:?}"
            )));
        }
        let idx = self.next;
        self.next += 1;
        Ok(idx)
    }

    /// Whether every notification in the sequence has been seen.
    pub fn complete(&self) -> bool {
        self.next >= NOTIFY_SEQUENCE.len()
    }

    pub fn count(&self) -> usize {
        self.count
    }
}

/// Index constants into [`NOTIFY_SEQUENCE`].
pub mod notify {
    pub const PRE_RESTORE: usize = 0;
    pub const SETUP_NAMESPACES: usize = 1;
    pub const POST_SETUP_NAMESPACES: usize = 2;
    pub const POST_RESTORE: usize = 3;
    pub const NETWORK_UNLOCK: usize = 4;
    pub const PRE_RESUME: usize = 5;
    pub const POST_RESUME: usize = 6;
}

// ------------------------------------------------------------ client

/// The agent-side CRIU RPC client over a `SOCK_SEQPACKET` socketpair
/// (the shape CRIU `swrk` speaks, M2.17). The socket is set
/// non-blocking by the owner (the agent event loop polls it);
/// sends are short and use blocking-with-timeout semantics set by
/// the owner too — in practice the peer always drains instantly.
pub struct CriuRpc {
    stream: UnixStream,
}

impl CriuRpc {
    pub fn new(stream: UnixStream) -> Self {
        CriuRpc { stream }
    }

    pub fn fd(&self) -> std::os::unix::io::RawFd {
        self.stream.as_raw_fd()
    }

    pub fn into_stream(self) -> UnixStream {
        self.stream
    }

    pub fn send_request(&mut self, bytes: &[u8]) -> Result<(), RpcError> {
        use std::io::Write as _;
        if bytes.len() > MAX_RPC_REQUEST {
            return Err(RpcError::Malformed("request too large".into()));
        }
        self.stream
            .write_all(bytes)
            .and_then(|_| self.stream.flush())
            .map_err(|e| RpcError::Io(e.to_string()))
    }

    pub fn respond_notify(&mut self, success: bool) -> Result<(), RpcError> {
        self.send_request(&encode_notify_response(success))
    }

    /// Tries to read one whole response message. `Ok(None)` = would
    /// block (no message yet); `Err(Eof)` = peer closed.
    pub fn try_recv(&mut self) -> Result<Option<Resp>, RpcError> {
        use std::io::Read as _;
        let mut buf = vec![0u8; MAX_RPC_MESSAGE];
        match self.stream.read(&mut buf) {
            Ok(0) => Err(RpcError::Eof),
            Ok(n) => Ok(Some(decode_resp(&buf[..n])?)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(RpcError::Io(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};

    fn pair() -> (UnixStream, UnixStream) {
        // SAFETY: socketpair into a valid fd array.
        let mut fds = [0; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        (
            // SAFETY: fresh descriptors.
            unsafe { UnixStream::from_raw_fd(fds[0]) },
            // SAFETY: fresh descriptors.
            unsafe { UnixStream::from_raw_fd(fds[1]) },
        )
    }

    use std::os::unix::io::FromRawFd as _;

    fn test_params() -> RestoreRequestParams {
        RestoreRequestParams {
            images_dir: "/staging/criu".into(),
            log_file: "restore.log".into(),
            root: "/base/rootfs".into(),
            external: vec![
                "mnt[hostname]:/run/kiri/c1/hostname".into(),
                "mnt[hosts]:/run/kiri/c1/hosts".into(),
                "mnt[resolvconf]:/run/kiri/c1/resolv.conf".into(),
            ],
            inherit_fd: vec![(11, "pipe:[31277]".into()), (12, "pipe:[31278]".into())],
            lsm_profile: None,
            file_locks: true,
        }
    }

    #[test]
    fn notify_response_encoding_is_exact() {
        // criu_req{type=6 field1 varint, notify_success field3 varint}
        assert_eq!(encode_notify_response(true), vec![0x08, 0x06, 0x18, 0x01]);
        assert_eq!(encode_notify_response(false), vec![0x08, 0x06, 0x18, 0x00]);
    }

    #[test]
    fn restore_request_carries_required_fields() {
        let req = encode_restore_request(&test_params()).unwrap();
        let mut r = Reader { buf: &req, pos: 0 };
        // type = RESTORE(2)
        let (f, w) = r.tag().unwrap();
        assert_eq!((f, w), (1, 0));
        assert_eq!(r.varint().unwrap(), REQ_RESTORE as u64);
        // opts
        let (f, w) = r.tag().unwrap();
        assert_eq!((f, w), (2, 2));
        let opts = r.len_delim().unwrap();
        let mut o = Reader { buf: opts, pos: 0 };
        let mut seen = Vec::new();
        while o.pos < o.buf.len() {
            let (f, w) = o.tag().unwrap();
            seen.push(f);
            match f {
                1 => {
                    assert_eq!(w, 0);
                    assert_eq!(
                        o.varint().unwrap() as i64 as i32,
                        -1,
                        "images_dir_fd required -1"
                    );
                }
                27 => {
                    let sub = o.len_delim().unwrap();
                    let mut s = Reader { buf: sub, pos: 0 };
                    let _ = s.tag().unwrap();
                    let _ = s.len_delim().unwrap();
                    let _ = s.tag().unwrap();
                    let _ = s.varint().unwrap();
                }
                10 | 13 | 68 | 37 => {
                    assert_eq!(w, 2);
                    o.len_delim().unwrap();
                }
                34 => {
                    assert_eq!(o.varint().unwrap(), 0, "manage_cgroups_mode IGNORE");
                }
                _ => o.skip(w).unwrap(),
            }
        }
        for want in [1u32, 8, 9, 10, 12, 13, 26, 27, 34, 37, 68] {
            assert!(
                seen.contains(&want),
                "missing opts field {want}; saw {seen:?}"
            );
        }
    }

    fn resp_bytes(
        typ: u32,
        success: bool,
        notify: Option<(&str, Option<i32>)>,
        restore_pid: Option<i32>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        put_varint(&mut out, (1 << 3) | 0);
        put_varint(&mut out, typ as u64);
        put_varint(&mut out, (2 << 3) | 0);
        put_varint(&mut out, u64::from(success));
        if let Some((script, pid)) = notify {
            let mut sub = Vec::new();
            put_str(&mut sub, 1, script);
            if let Some(p) = pid {
                put_int32(&mut sub, 2, p);
            }
            put_len_delim(&mut out, 5, &sub);
        }
        if let Some(pid) = restore_pid {
            let mut sub = Vec::new();
            put_int32(&mut sub, 1, pid);
            put_len_delim(&mut out, 4, &sub);
        }
        out
    }

    #[test]
    fn decode_final_and_notify_responses() {
        let fin = decode_resp(&resp_bytes(2, true, None, Some(14871))).unwrap();
        assert_eq!(fin.typ, 2);
        assert!(fin.success);
        assert_eq!(fin.restore_pid, Some(14871));
        let n = decode_resp(&resp_bytes(
            6,
            false,
            Some(("post-restore", Some(14871))),
            None,
        ))
        .unwrap();
        assert_eq!(n.typ, 6);
        assert_eq!(n.notify_script.as_deref(), Some("post-restore"));
        assert_eq!(n.notify_pid, Some(14871));
        let n2 = decode_resp(&resp_bytes(6, false, Some(("pre-resume", None)), None)).unwrap();
        assert_eq!(n2.notify_pid, None, "pre-resume carries no pid in 4.3.1");
    }

    #[test]
    fn decode_rejects_malformed_and_missing_required() {
        assert!(decode_resp(&[]).is_err());
        assert!(decode_resp(&[0x08]).is_err(), "truncated varint");
        assert!(
            decode_resp(&[0x08, 0x02]).is_err(),
            "missing required success"
        );
        assert!(decode_resp(&[0x0f, 0x00]).is_err(), "wire type 7 invalid");
        let mut big = resp_bytes(2, true, None, None);
        big.extend(std::iter::repeat(0xa0u8).take(MAX_RPC_MESSAGE));
        assert!(decode_resp(&big).is_err(), "oversized");
    }

    #[test]
    fn tracker_enforces_exact_sequence() {
        let mut t = NotifyTracker::default();
        for (i, s) in NOTIFY_SEQUENCE.iter().enumerate() {
            assert_eq!(t.on(s).unwrap(), i);
        }
        assert!(t.complete());
        assert!(t.on("post-resume").is_err(), "duplicate after completion");
    }

    #[test]
    fn tracker_rejects_reorder_duplicate_and_unknown() {
        let mut t = NotifyTracker::default();
        assert!(t.on("setup-namespaces").is_err(), "skipped pre-restore");
        let mut t = NotifyTracker::default();
        assert_eq!(t.on("pre-restore").unwrap(), 0);
        assert!(t.on("pre-restore").is_err(), "duplicate");
        assert!(t.on("frobnicate").is_err(), "unknown");
        let mut t = NotifyTracker::default();
        for s in &NOTIFY_SEQUENCE[..5] {
            t.on(s).unwrap();
        }
        assert!(t.on("post-resume").is_err(), "pre-resume skipped");
    }

    #[test]
    fn scripted_peer_full_sequence_and_request() {
        let (client_end, mut peer) = pair();
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let n = peer.read(&mut buf).unwrap();
            assert!(n > 0, "request received");
            // Answer each expected notification, with root pid on
            // setup-namespaces + post-restore only.
            for (i, script) in NOTIFY_SEQUENCE.iter().enumerate() {
                let pid = if script == &"setup-namespaces" || script == &"post-restore" {
                    Some(14871)
                } else {
                    None
                };
                peer.write_all(&resp_bytes(6, true, Some((script, pid)), None))
                    .unwrap();
                peer.flush().unwrap();
                let mut resp = [0u8; 64];
                let m = peer.read(&mut resp).unwrap();
                assert_eq!(&resp[..m], &encode_notify_response(true), "step {i} answer");
            }
            peer.write_all(&resp_bytes(2, true, None, Some(14871)))
                .unwrap();
            peer.flush().unwrap();
        });
        let mut rpc = CriuRpc::new(client_end);
        rpc.stream.set_nonblocking(true).unwrap();
        rpc.send_request(&encode_restore_request(&test_params()).unwrap())
            .unwrap();
        let mut tracker = NotifyTracker::default();
        let mut final_resp = None;
        for _ in 0..10_000 {
            match rpc.try_recv().unwrap() {
                Some(resp) if resp.typ == REQ_NOTIFY => {
                    let idx = tracker.on(resp.notify_script.as_deref().unwrap()).unwrap();
                    if idx == notify::POST_RESTORE {
                        assert_eq!(resp.notify_pid, Some(14871));
                    }
                    if idx == notify::PRE_RESUME {
                        assert_eq!(resp.notify_pid, None);
                    }
                    rpc.respond_notify(true).unwrap();
                }
                Some(resp) => {
                    final_resp = Some(resp);
                    break;
                }
                None => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }
        handle.join().unwrap();
        let fin = final_resp.expect("final response");
        assert!(fin.success && fin.restore_pid == Some(14871));
        assert!(tracker.complete());
    }

    #[test]
    fn scripted_peer_eof_and_malformed_are_errors() {
        let (client_end, mut peer) = pair();
        let h = std::thread::spawn(move || {
            peer.write_all(&[0xff, 0xff]).unwrap();
            peer.flush().unwrap();
        });
        let mut rpc = CriuRpc::new(client_end);
        rpc.stream.set_nonblocking(true).unwrap();
        h.join().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        match rpc.try_recv() {
            Err(RpcError::Malformed(_)) | Err(RpcError::Eof) => {}
            other => panic!("expected malformed/EOF, got {other:?}"),
        }
        // Clean EOF with no message at all.
        let (client_end2, peer2) = pair();
        drop(peer2);
        let mut rpc2 = CriuRpc::new(client_end2);
        rpc2.stream.set_nonblocking(true).unwrap();
        assert_eq!(rpc2.try_recv(), Err(RpcError::Eof));
    }
}
