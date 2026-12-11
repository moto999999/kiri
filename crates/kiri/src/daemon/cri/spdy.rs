//! Minimal SPDY/3.1 server framing for the CRI streaming endpoint
//! (M2.7c), interoperating with the Kubernetes Go SPDY implementation
//! (`k8s.io/streaming/pkg/httpstream/spdy` over `moby/spdystream`,
//! verified against v1.37.3 vendored sources — no suitable maintained
//! Rust SPDY crate exists for the Tokio 1 stack, and the frame format
//! here is the documented SPDY/3.1 wire format, not a guess):
//!
//! - Control frames: SYN_STREAM (client-initiated streams, odd ids),
//!   SYN_REPLY (our acceptance), RST_STREAM, PING (reply), GOAWAY,
//!   HEADERS (consumed to keep the header dictionary in sync).
//! - Header blocks use the SPDY name/value format compressed with one
//!   continuous zlib stream per direction (sync-flushed per block).
//! - Flow control: the Go implementation neither sends nor enforces
//!   WINDOW_UPDATE/SETTINGS (verified in the vendored frame dispatch:
//!   no WINDOW_UPDATE case, writes are unbounded). We mirror that: our
//!   backpressure is bounded per-stream channels plus TCP, and
//!   WINDOW_UPDATE/SETTINGS frames are parsed and ignored rather than
//!   deadlocking a peer that never sends updates. Every application
//!   buffer in this layer is bounded.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use flate2::{Compress, Decompress, FlushCompress, FlushDecompress, Status as ZStatus};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc, watch};

// ---- frame constants (SPDY/3.1) ------------------------------------------

pub(crate) const FRAME_SYN_STREAM: u16 = 0x0001;
pub(crate) const FRAME_SYN_REPLY: u16 = 0x0002;
pub(crate) const FRAME_RST_STREAM: u16 = 0x0003;
const FRAME_SETTINGS: u16 = 0x0004;
pub(crate) const FRAME_PING: u16 = 0x0006;
const FRAME_GOAWAY: u16 = 0x0007;
const FRAME_HEADERS: u16 = 0x0008;
const FRAME_WINDOW_UPDATE: u16 = 0x0009;

pub(crate) const FLAG_FIN: u8 = 0x01;

/// RST_STREAM status codes.
const RST_PROTOCOL_ERROR: u32 = 1;
const RST_CANCEL: u32 = 5;

/// Hard caps so a hostile/broken peer cannot force huge allocations.
/// The kubelet is a trusted local peer, but the endpoint is a network
/// listener — bounds are cheap insurance.
const MAX_CONTROL_PAYLOAD: usize = 1 << 20;
const MAX_DATA_PAYLOAD: usize = 16 << 20;
/// Per-stream inbound chunks buffered for the application.
const INBOUND_CAPACITY: usize = 64;
/// New-stream notifications buffered for the application.
const NEW_STREAM_CAPACITY: usize = 64;
/// Largest DATA frame we emit.
const OUT_CHUNK: usize = 16 * 1024;

pub(crate) fn control_header(frame_type: u16, flags: u8, len: usize) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[0] = 0x80; // control bit + version 3 (high bits zero)
    h[1] = 0x03;
    h[2] = (frame_type >> 8) as u8;
    h[3] = (frame_type & 0xff) as u8;
    h[4] = flags;
    h[5] = (len >> 16) as u8;
    h[6] = (len >> 8) as u8;
    h[7] = (len & 0xff) as u8;
    h
}

pub(crate) fn data_header(stream_id: u32, flags: u8, len: usize) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[0..4].copy_from_slice(&stream_id.to_be_bytes());
    h[4] = flags;
    h[5] = (len >> 16) as u8;
    h[6] = (len >> 8) as u8;
    h[7] = (len & 0xff) as u8;
    h
}

// ---- header block compression --------------------------------------------

/// The SPDY header-block preset dictionary (SPDY/3.1 spec, Appendix A;
/// byte-identical to the value the Go implementation uses via
/// `zlib.NewReaderDict`). Without it the client's header blocks —
/// which reference dictionary strings (e.g. "streamType" values) —
/// do not decompress. Data table from the SPDY specification.
pub(crate) const HEADER_DICTIONARY: &[u8] = &[
    0x00, 0x00, 0x00, 0x07, 0x6f, 0x70, 0x74, 0x69, 0x6f, 0x6e, 0x73, 0x00, 0x00, 0x00, 0x04, 0x68,
    0x65, 0x61, 0x64, 0x00, 0x00, 0x00, 0x04, 0x70, 0x6f, 0x73, 0x74, 0x00, 0x00, 0x00, 0x03, 0x70,
    0x75, 0x74, 0x00, 0x00, 0x00, 0x06, 0x64, 0x65, 0x6c, 0x65, 0x74, 0x65, 0x00, 0x00, 0x00, 0x05,
    0x74, 0x72, 0x61, 0x63, 0x65, 0x00, 0x00, 0x00, 0x06, 0x61, 0x63, 0x63, 0x65, 0x70, 0x74, 0x00,
    0x00, 0x00, 0x0e, 0x61, 0x63, 0x63, 0x65, 0x70, 0x74, 0x2d, 0x63, 0x68, 0x61, 0x72, 0x73, 0x65,
    0x74, 0x00, 0x00, 0x00, 0x0f, 0x61, 0x63, 0x63, 0x65, 0x70, 0x74, 0x2d, 0x65, 0x6e, 0x63, 0x6f,
    0x64, 0x69, 0x6e, 0x67, 0x00, 0x00, 0x00, 0x0f, 0x61, 0x63, 0x63, 0x65, 0x70, 0x74, 0x2d, 0x6c,
    0x61, 0x6e, 0x67, 0x75, 0x61, 0x67, 0x65, 0x00, 0x00, 0x00, 0x0d, 0x61, 0x63, 0x63, 0x65, 0x70,
    0x74, 0x2d, 0x72, 0x61, 0x6e, 0x67, 0x65, 0x73, 0x00, 0x00, 0x00, 0x03, 0x61, 0x67, 0x65, 0x00,
    0x00, 0x00, 0x05, 0x61, 0x6c, 0x6c, 0x6f, 0x77, 0x00, 0x00, 0x00, 0x0d, 0x61, 0x75, 0x74, 0x68,
    0x6f, 0x72, 0x69, 0x7a, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x00, 0x00, 0x00, 0x0d, 0x63, 0x61, 0x63,
    0x68, 0x65, 0x2d, 0x63, 0x6f, 0x6e, 0x74, 0x72, 0x6f, 0x6c, 0x00, 0x00, 0x00, 0x0a, 0x63, 0x6f,
    0x6e, 0x6e, 0x65, 0x63, 0x74, 0x69, 0x6f, 0x6e, 0x00, 0x00, 0x00, 0x0c, 0x63, 0x6f, 0x6e, 0x74,
    0x65, 0x6e, 0x74, 0x2d, 0x62, 0x61, 0x73, 0x65, 0x00, 0x00, 0x00, 0x10, 0x63, 0x6f, 0x6e, 0x74,
    0x65, 0x6e, 0x74, 0x2d, 0x65, 0x6e, 0x63, 0x6f, 0x64, 0x69, 0x6e, 0x67, 0x00, 0x00, 0x00, 0x10,
    0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x6c, 0x61, 0x6e, 0x67, 0x75, 0x61, 0x67, 0x65,
    0x00, 0x00, 0x00, 0x0e, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x6c, 0x65, 0x6e, 0x67,
    0x74, 0x68, 0x00, 0x00, 0x00, 0x10, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x6c, 0x6f,
    0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x00, 0x00, 0x00, 0x0b, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e,
    0x74, 0x2d, 0x6d, 0x64, 0x35, 0x00, 0x00, 0x00, 0x0d, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74,
    0x2d, 0x72, 0x61, 0x6e, 0x67, 0x65, 0x00, 0x00, 0x00, 0x0c, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e,
    0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x00, 0x00, 0x00, 0x04, 0x64, 0x61, 0x74, 0x65, 0x00, 0x00,
    0x00, 0x04, 0x65, 0x74, 0x61, 0x67, 0x00, 0x00, 0x00, 0x06, 0x65, 0x78, 0x70, 0x65, 0x63, 0x74,
    0x00, 0x00, 0x00, 0x07, 0x65, 0x78, 0x70, 0x69, 0x72, 0x65, 0x73, 0x00, 0x00, 0x00, 0x04, 0x66,
    0x72, 0x6f, 0x6d, 0x00, 0x00, 0x00, 0x04, 0x68, 0x6f, 0x73, 0x74, 0x00, 0x00, 0x00, 0x08, 0x69,
    0x66, 0x2d, 0x6d, 0x61, 0x74, 0x63, 0x68, 0x00, 0x00, 0x00, 0x11, 0x69, 0x66, 0x2d, 0x6d, 0x6f,
    0x64, 0x69, 0x66, 0x69, 0x65, 0x64, 0x2d, 0x73, 0x69, 0x6e, 0x63, 0x65, 0x00, 0x00, 0x00, 0x0d,
    0x69, 0x66, 0x2d, 0x6e, 0x6f, 0x6e, 0x65, 0x2d, 0x6d, 0x61, 0x74, 0x63, 0x68, 0x00, 0x00, 0x00,
    0x08, 0x69, 0x66, 0x2d, 0x72, 0x61, 0x6e, 0x67, 0x65, 0x00, 0x00, 0x00, 0x13, 0x69, 0x66, 0x2d,
    0x75, 0x6e, 0x6d, 0x6f, 0x64, 0x69, 0x66, 0x69, 0x65, 0x64, 0x2d, 0x73, 0x69, 0x6e, 0x63, 0x65,
    0x00, 0x00, 0x00, 0x0d, 0x6c, 0x61, 0x73, 0x74, 0x2d, 0x6d, 0x6f, 0x64, 0x69, 0x66, 0x69, 0x65,
    0x64, 0x00, 0x00, 0x00, 0x08, 0x6c, 0x6f, 0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x00, 0x00, 0x00,
    0x0c, 0x6d, 0x61, 0x78, 0x2d, 0x66, 0x6f, 0x72, 0x77, 0x61, 0x72, 0x64, 0x73, 0x00, 0x00, 0x00,
    0x06, 0x70, 0x72, 0x61, 0x67, 0x6d, 0x61, 0x00, 0x00, 0x00, 0x12, 0x70, 0x72, 0x6f, 0x78, 0x79,
    0x2d, 0x61, 0x75, 0x74, 0x68, 0x65, 0x6e, 0x74, 0x69, 0x63, 0x61, 0x74, 0x65, 0x00, 0x00, 0x00,
    0x13, 0x70, 0x72, 0x6f, 0x78, 0x79, 0x2d, 0x61, 0x75, 0x74, 0x68, 0x6f, 0x72, 0x69, 0x7a, 0x61,
    0x74, 0x69, 0x6f, 0x6e, 0x00, 0x00, 0x00, 0x05, 0x72, 0x61, 0x6e, 0x67, 0x65, 0x00, 0x00, 0x00,
    0x07, 0x72, 0x65, 0x66, 0x65, 0x72, 0x65, 0x72, 0x00, 0x00, 0x00, 0x0b, 0x72, 0x65, 0x74, 0x72,
    0x79, 0x2d, 0x61, 0x66, 0x74, 0x65, 0x72, 0x00, 0x00, 0x00, 0x06, 0x73, 0x65, 0x72, 0x76, 0x65,
    0x72, 0x00, 0x00, 0x00, 0x02, 0x74, 0x65, 0x00, 0x00, 0x00, 0x07, 0x74, 0x72, 0x61, 0x69, 0x6c,
    0x65, 0x72, 0x00, 0x00, 0x00, 0x11, 0x74, 0x72, 0x61, 0x6e, 0x73, 0x66, 0x65, 0x72, 0x2d, 0x65,
    0x6e, 0x63, 0x6f, 0x64, 0x69, 0x6e, 0x67, 0x00, 0x00, 0x00, 0x07, 0x75, 0x70, 0x67, 0x72, 0x61,
    0x64, 0x65, 0x00, 0x00, 0x00, 0x0a, 0x75, 0x73, 0x65, 0x72, 0x2d, 0x61, 0x67, 0x65, 0x6e, 0x74,
    0x00, 0x00, 0x00, 0x04, 0x76, 0x61, 0x72, 0x79, 0x00, 0x00, 0x00, 0x03, 0x76, 0x69, 0x61, 0x00,
    0x00, 0x00, 0x07, 0x77, 0x61, 0x72, 0x6e, 0x69, 0x6e, 0x67, 0x00, 0x00, 0x00, 0x10, 0x77, 0x77,
    0x77, 0x2d, 0x61, 0x75, 0x74, 0x68, 0x65, 0x6e, 0x74, 0x69, 0x63, 0x61, 0x74, 0x65, 0x00, 0x00,
    0x00, 0x06, 0x6d, 0x65, 0x74, 0x68, 0x6f, 0x64, 0x00, 0x00, 0x00, 0x03, 0x67, 0x65, 0x74, 0x00,
    0x00, 0x00, 0x06, 0x73, 0x74, 0x61, 0x74, 0x75, 0x73, 0x00, 0x00, 0x00, 0x06, 0x32, 0x30, 0x30,
    0x20, 0x4f, 0x4b, 0x00, 0x00, 0x00, 0x07, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x00, 0x00,
    0x00, 0x08, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x31, 0x2e, 0x31, 0x00, 0x00, 0x00, 0x03, 0x75, 0x72,
    0x6c, 0x00, 0x00, 0x00, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0x00, 0x00, 0x00, 0x0a, 0x73,
    0x65, 0x74, 0x2d, 0x63, 0x6f, 0x6f, 0x6b, 0x69, 0x65, 0x00, 0x00, 0x00, 0x0a, 0x6b, 0x65, 0x65,
    0x70, 0x2d, 0x61, 0x6c, 0x69, 0x76, 0x65, 0x00, 0x00, 0x00, 0x06, 0x6f, 0x72, 0x69, 0x67, 0x69,
    0x6e, 0x31, 0x30, 0x30, 0x31, 0x30, 0x31, 0x32, 0x30, 0x31, 0x32, 0x30, 0x32, 0x32, 0x30, 0x35,
    0x32, 0x30, 0x36, 0x33, 0x30, 0x30, 0x33, 0x30, 0x32, 0x33, 0x30, 0x33, 0x33, 0x30, 0x34, 0x33,
    0x30, 0x35, 0x33, 0x30, 0x36, 0x33, 0x30, 0x37, 0x34, 0x30, 0x32, 0x34, 0x30, 0x35, 0x34, 0x30,
    0x36, 0x34, 0x30, 0x37, 0x34, 0x30, 0x38, 0x34, 0x30, 0x39, 0x34, 0x31, 0x30, 0x34, 0x31, 0x31,
    0x34, 0x31, 0x32, 0x34, 0x31, 0x33, 0x34, 0x31, 0x34, 0x34, 0x31, 0x35, 0x34, 0x31, 0x36, 0x34,
    0x31, 0x37, 0x35, 0x30, 0x32, 0x35, 0x30, 0x34, 0x35, 0x30, 0x35, 0x32, 0x30, 0x33, 0x20, 0x4e,
    0x6f, 0x6e, 0x2d, 0x41, 0x75, 0x74, 0x68, 0x6f, 0x72, 0x69, 0x74, 0x61, 0x74, 0x69, 0x76, 0x65,
    0x20, 0x49, 0x6e, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x32, 0x30, 0x34, 0x20,
    0x4e, 0x6f, 0x20, 0x43, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x33, 0x30, 0x31, 0x20, 0x4d, 0x6f,
    0x76, 0x65, 0x64, 0x20, 0x50, 0x65, 0x72, 0x6d, 0x61, 0x6e, 0x65, 0x6e, 0x74, 0x6c, 0x79, 0x34,
    0x30, 0x30, 0x20, 0x42, 0x61, 0x64, 0x20, 0x52, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74, 0x34, 0x30,
    0x31, 0x20, 0x55, 0x6e, 0x61, 0x75, 0x74, 0x68, 0x6f, 0x72, 0x69, 0x7a, 0x65, 0x64, 0x34, 0x30,
    0x33, 0x20, 0x46, 0x6f, 0x72, 0x62, 0x69, 0x64, 0x64, 0x65, 0x6e, 0x34, 0x30, 0x34, 0x20, 0x4e,
    0x6f, 0x74, 0x20, 0x46, 0x6f, 0x75, 0x6e, 0x64, 0x35, 0x30, 0x30, 0x20, 0x49, 0x6e, 0x74, 0x65,
    0x72, 0x6e, 0x61, 0x6c, 0x20, 0x53, 0x65, 0x72, 0x76, 0x65, 0x72, 0x20, 0x45, 0x72, 0x72, 0x6f,
    0x72, 0x35, 0x30, 0x31, 0x20, 0x4e, 0x6f, 0x74, 0x20, 0x49, 0x6d, 0x70, 0x6c, 0x65, 0x6d, 0x65,
    0x6e, 0x74, 0x65, 0x64, 0x35, 0x30, 0x33, 0x20, 0x53, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x20,
    0x55, 0x6e, 0x61, 0x76, 0x61, 0x69, 0x6c, 0x61, 0x62, 0x6c, 0x65, 0x4a, 0x61, 0x6e, 0x20, 0x46,
    0x65, 0x62, 0x20, 0x4d, 0x61, 0x72, 0x20, 0x41, 0x70, 0x72, 0x20, 0x4d, 0x61, 0x79, 0x20, 0x4a,
    0x75, 0x6e, 0x20, 0x4a, 0x75, 0x6c, 0x20, 0x41, 0x75, 0x67, 0x20, 0x53, 0x65, 0x70, 0x74, 0x20,
    0x4f, 0x63, 0x74, 0x20, 0x4e, 0x6f, 0x76, 0x20, 0x44, 0x65, 0x63, 0x20, 0x30, 0x30, 0x3a, 0x30,
    0x30, 0x3a, 0x30, 0x30, 0x20, 0x4d, 0x6f, 0x6e, 0x2c, 0x20, 0x54, 0x75, 0x65, 0x2c, 0x20, 0x57,
    0x65, 0x64, 0x2c, 0x20, 0x54, 0x68, 0x75, 0x2c, 0x20, 0x46, 0x72, 0x69, 0x2c, 0x20, 0x53, 0x61,
    0x74, 0x2c, 0x20, 0x53, 0x75, 0x6e, 0x2c, 0x20, 0x47, 0x4d, 0x54, 0x63, 0x68, 0x75, 0x6e, 0x6b,
    0x65, 0x64, 0x2c, 0x74, 0x65, 0x78, 0x74, 0x2f, 0x68, 0x74, 0x6d, 0x6c, 0x2c, 0x69, 0x6d, 0x61,
    0x67, 0x65, 0x2f, 0x70, 0x6e, 0x67, 0x2c, 0x69, 0x6d, 0x61, 0x67, 0x65, 0x2f, 0x6a, 0x70, 0x67,
    0x2c, 0x69, 0x6d, 0x61, 0x67, 0x65, 0x2f, 0x67, 0x69, 0x66, 0x2c, 0x61, 0x70, 0x70, 0x6c, 0x69,
    0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2f, 0x78, 0x6d, 0x6c, 0x2c, 0x61, 0x70, 0x70, 0x6c, 0x69,
    0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2f, 0x78, 0x68, 0x74, 0x6d, 0x6c, 0x2b, 0x78, 0x6d, 0x6c,
    0x2c, 0x74, 0x65, 0x78, 0x74, 0x2f, 0x70, 0x6c, 0x61, 0x69, 0x6e, 0x2c, 0x74, 0x65, 0x78, 0x74,
    0x2f, 0x6a, 0x61, 0x76, 0x61, 0x73, 0x63, 0x72, 0x69, 0x70, 0x74, 0x2c, 0x70, 0x75, 0x62, 0x6c,
    0x69, 0x63, 0x70, 0x72, 0x69, 0x76, 0x61, 0x74, 0x65, 0x6d, 0x61, 0x78, 0x2d, 0x61, 0x67, 0x65,
    0x3d, 0x67, 0x7a, 0x69, 0x70, 0x2c, 0x64, 0x65, 0x66, 0x6c, 0x61, 0x74, 0x65, 0x2c, 0x73, 0x64,
    0x63, 0x68, 0x63, 0x68, 0x61, 0x72, 0x73, 0x65, 0x74, 0x3d, 0x75, 0x74, 0x66, 0x2d, 0x38, 0x63,
    0x68, 0x61, 0x72, 0x73, 0x65, 0x74, 0x3d, 0x69, 0x73, 0x6f, 0x2d, 0x38, 0x38, 0x35, 0x39, 0x2d,
    0x31, 0x2c, 0x75, 0x74, 0x66, 0x2d, 0x2c, 0x2a, 0x2c, 0x65, 0x6e, 0x71, 0x3d, 0x30, 0x2e,
];

/// Adler-32 of `data` (for the zlib FDICT dictionary checksum).
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b): (u32, u32) = (1, 0);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// One raw-deflate stored block (BTYPE=00, not final) carrying `data`
/// — used to prime a decompressor's window with the dictionary.
fn stored_block(data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() <= 0xffff);
    let mut out = Vec::with_capacity(data.len() + 5);
    out.push(0x00); // BFINAL=0, BTYPE=00, padded to a byte boundary
    let len = data.len() as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(data);
    out
}

/// Decompressor for peer SPDY header blocks. The peer (Go) sends one
/// continuous zlib stream created with the SPDY preset dictionary:
/// a 2-byte zlib header with FDICT set, the dictionary Adler-32, then
/// the deflate body (sync-flushed per block). We decode it with a raw
/// deflate decoder whose window is primed with the same dictionary
/// via a synthetic stored block, so dictionary back-references
/// resolve identically — byte-for-byte the same window Go's
/// `NewReaderDict` decoder sees. (flate2's `set_dictionary` is
/// backend-gated and unreliable pre-header; priming is not.)
pub(crate) struct HeaderDecompressor {
    inner: Decompress,
    primed: bool,
}

/// A zlib decompressor primed with the SPDY header dictionary.
pub(crate) fn header_decompressor() -> HeaderDecompressor {
    HeaderDecompressor {
        inner: Decompress::new(false),
        primed: false,
    }
}

/// Compressor for SPDY header blocks: a raw deflate stream whose
/// window is primed with the dictionary (compressing the dictionary
/// bytes first, discarding that output), prefixed on the first block
/// with a real zlib+FDICT header — byte-compatible with what Go's
/// `zlib.NewWriterDict` produces and accepts. Used for SYN_REPLY
/// empty blocks and by tests simulating a Go client.
pub(crate) struct HeaderCompressor {
    inner: Compress,
    /// Whether the zlib header (with FDICT + dictionary Adler-32) has
    /// been emitted yet; it prefixes the first block's output.
    started: bool,
}

/// A compressor primed with the SPDY header dictionary.
pub(crate) fn header_compressor() -> HeaderCompressor {
    let mut inner = Compress::new(flate2::Compression::default(), false);
    // Prime: run the dictionary through the compressor (sync flush)
    // and discard the emitted literal bytes; the window now holds
    // the dictionary exactly as a Go `NewWriterDict` stream's does.
    let mut scratch = [0u8; 8192];
    let mut offset = 0usize;
    // Bounded: consume the dictionary, then a couple of sync-flush
    // calls to drain the tail. (Some backends emit a flush marker on
    // every empty sync call; looping on `produced` alone would spin.)
    for _ in 0..64 {
        if offset < HEADER_DICTIONARY.len() {
            let before = inner.total_in();
            let _ = inner.compress(
                &HEADER_DICTIONARY[offset..],
                &mut scratch,
                FlushCompress::Sync,
            );
            offset += (inner.total_in() - before) as usize;
        } else {
            let before_out = inner.total_out();
            let _ = inner.compress(&[], &mut scratch, FlushCompress::Sync);
            if inner.total_out() == before_out {
                break;
            }
        }
    }
    HeaderCompressor {
        inner,
        started: false,
    }
}

/// Parses one decompressed SPDY name/value block:
/// `u32 count`, then per entry `u32 name_len, name, u32 value_len,
/// value`. Multi-valued headers (values joined by NUL on the wire)
/// become repeated entries. Names are lower-cased.
pub(crate) fn parse_header_block(block: &[u8]) -> Result<Vec<(String, String)>, String> {
    let mut pos = 0usize;
    let take_u32 = |pos: &mut usize| -> Result<usize, String> {
        if block.len() < *pos + 4 {
            return Err("truncated header block".into());
        }
        let v = u32::from_be_bytes(block[*pos..*pos + 4].try_into().unwrap()) as usize;
        *pos += 4;
        Ok(v)
    };
    let count = take_u32(&mut pos)?;
    if count > 1000 {
        return Err("too many headers".into());
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let name_len = take_u32(&mut pos)?;
        if block.len() < pos + name_len {
            return Err("truncated header name".into());
        }
        let name = String::from_utf8_lossy(&block[pos..pos + name_len]).to_ascii_lowercase();
        pos += name_len;
        let value_len = take_u32(&mut pos)?;
        if block.len() < pos + value_len {
            return Err("truncated header value".into());
        }
        let raw = &block[pos..pos + value_len];
        pos += value_len;
        for value in raw.split(|&b| b == 0) {
            out.push((name.clone(), String::from_utf8_lossy(value).into_owned()));
        }
        if raw.is_empty() {
            out.push((name, String::new()));
        }
    }
    Ok(out)
}

/// Serializes headers into a plain SPDY name/value block.
pub(crate) fn build_header_block(headers: &[(String, String)]) -> Vec<u8> {
    // Merge repeated names with NUL separators (the wire form Go uses).
    let mut merged: Vec<(String, Vec<&str>)> = Vec::new();
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        match merged.iter_mut().find(|(n, _)| *n == name) {
            Some((_, values)) => values.push(value.as_str()),
            None => merged.push((name, vec![value.as_str()])),
        }
    }
    let mut block = Vec::new();
    block.extend_from_slice(&(merged.len() as u32).to_be_bytes());
    for (name, values) in &merged {
        block.extend_from_slice(&(name.len() as u32).to_be_bytes());
        block.extend_from_slice(name.as_bytes());
        let joined = values.join("\0");
        block.extend_from_slice(&(joined.len() as u32).to_be_bytes());
        block.extend_from_slice(joined.as_bytes());
    }
    block
}

/// Feeds `input` through a continuous zlib compressor, sync-flushing
/// at the end (one call per header block, dictionary persists).
pub(crate) fn compress_block(
    compressor: &mut HeaderCompressor,
    input: &[u8],
) -> Result<Vec<u8>, String> {
    let mut prefix: Vec<u8> = Vec::new();
    if !compressor.started {
        // zlib header with FDICT set (0x78f9: CM=8, FDICT=1, valid
        // FCHECK) + Adler-32 of the preset dictionary — exactly what
        // Go's zlib.NewWriterDict emits first.
        prefix.extend_from_slice(&[0x78, 0xf9]);
        prefix.extend_from_slice(&adler32(HEADER_DICTIONARY).to_be_bytes());
        compressor.started = true;
    }
    let compressor = &mut compressor.inner;
    let mut out: Vec<u8> = Vec::new();
    let mut offset = 0usize;
    let mut sync_passes = 0usize;
    loop {
        let before_in = compressor.total_in();
        let before_out = compressor.total_out();
        let mut buf = [0u8; 8192];
        let flush = if offset == input.len() {
            FlushCompress::Sync
        } else {
            FlushCompress::None
        };
        let status = compressor
            .compress(&input[offset..], &mut buf, flush)
            .map_err(|e| format!("zlib compress: {e}"))?;
        offset += (compressor.total_in() - before_in) as usize;
        let produced = (compressor.total_out() - before_out) as usize;
        out.extend_from_slice(&buf[..produced]);
        if status == ZStatus::StreamEnd {
            return Err("zlib stream ended unexpectedly".into());
        }
        if offset == input.len() && flush == FlushCompress::Sync && produced == 0 {
            break;
        }
        if produced == 0 && offset == input.len() && flush != FlushCompress::Sync {
            // Loop back around to emit the sync flush.
            continue;
        }
        // Safety bound against backends that emit a marker per empty
        // sync call: a header block needs only a few passes.
        sync_passes += 1;
        if sync_passes > 16 {
            break;
        }
    }
    let mut all = prefix;
    all.extend_from_slice(&out);
    Ok(all)
}

/// Feeds one compressed header block through the continuous header
/// decompressor (see [`HeaderDecompressor`]). Blocks are sync-flushed
/// by the sender, so each call consumes exactly its input; the first
/// call also strips the peer's zlib/FDICT header and primes the
/// window (the priming bytes are consumed and discarded).
pub(crate) fn decompress_block(
    state: &mut HeaderDecompressor,
    input: &[u8],
) -> Result<Vec<u8>, String> {
    let priming = !state.primed;
    let mut primed_input: Vec<u8> = Vec::new();
    let input: &[u8] = if priming {
        // Strip the zlib header (2 bytes, +4 Adler-32 when FDICT set),
        // identified by CM=8 in the first header byte.
        let start = if input.len() >= 2 && input[0] & 0x0f == 8 {
            2 + if input[1] & 0x20 != 0 { 4 } else { 0 }
        } else {
            0
        };
        primed_input.extend_from_slice(&stored_block(HEADER_DICTIONARY));
        primed_input.extend_from_slice(&input[start.min(input.len())..]);
        &primed_input
    } else {
        input
    };
    let decompressor = &mut state.inner;
    let mut out: Vec<u8> = Vec::new();
    let mut offset = 0usize;
    loop {
        let before_in = decompressor.total_in();
        let before_out = decompressor.total_out();
        let mut buf = [0u8; 8192];
        let status = decompressor
            .decompress(&input[offset..], &mut buf, FlushDecompress::None)
            .map_err(|e| format!("zlib decompress: {e}"))?;
        offset += (decompressor.total_in() - before_in) as usize;
        let produced = (decompressor.total_out() - before_out) as usize;
        out.extend_from_slice(&buf[..produced]);
        if status == ZStatus::StreamEnd {
            return Err("zlib stream ended unexpectedly".into());
        }
        if offset == input.len() && produced < buf.len() {
            break;
        }
        if produced == 0 && offset == input.len() {
            break;
        }
    }
    if priming {
        // The synthetic stored block emitted exactly the dictionary;
        // it is history, not peer output.
        if out.len() < HEADER_DICTIONARY.len()
            || out[..HEADER_DICTIONARY.len()] != *HEADER_DICTIONARY
        {
            return Err("header dictionary priming mismatch".into());
        }
        out.drain(..HEADER_DICTIONARY.len());
        state.primed = true;
    }
    Ok(out)
}

// ---- connection -----------------------------------------------------------

struct WriteState<W> {
    writer: W,
    compressor: HeaderCompressor,
}

struct ConnInner<W: AsyncWrite + Unpin + Send + 'static> {
    write: Mutex<WriteState<W>>,
    /// stream id → inbound sender (taken/dropped on FIN/RST).
    inbound: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
    closed: AtomicBool,
    close_tx: watch::Sender<bool>,
}

impl<W: AsyncWrite + Unpin + Send + 'static> ConnInner<W> {
    /// Publishes connection closure to every waiter, once, through
    /// the one shared state: the atomic flag behind `is_closed()`
    /// and the watch value behind `wait_closed()`. `send_modify`
    /// always stores (unlike `send`, which errors without touching
    /// the value when nobody is subscribed yet), so a waiter that
    /// subscribes afterwards still observes `true` — no lost wakeup
    /// in either order. Idempotent.
    fn publish_closed(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close_tx.send_modify(|v| *v = true);
    }

    async fn write_frame(&self, header: [u8; 8], payload: &[u8]) -> io::Result<()> {
        let mut state = self.write.lock().await;
        state.writer.write_all(&header).await?;
        state.writer.write_all(payload).await?;
        state.writer.flush().await
    }

    async fn send_data(&self, stream_id: u32, payload: &[u8], fin: bool) -> io::Result<()> {
        let flags = if fin { FLAG_FIN } else { 0 };
        self.write_frame(data_header(stream_id, flags, payload.len()), payload)
            .await
    }

    async fn send_control(&self, frame_type: u16, flags: u8, payload: &[u8]) -> io::Result<()> {
        self.write_frame(control_header(frame_type, flags, payload.len()), payload)
            .await
    }

    async fn send_rst(&self, stream_id: u32, code: u32) -> io::Result<()> {
        let mut payload = [0u8; 8];
        payload[0..4].copy_from_slice(&stream_id.to_be_bytes());
        payload[4..8].copy_from_slice(&code.to_be_bytes());
        self.send_control(FRAME_RST_STREAM, 0, &payload).await
    }

    async fn send_syn_reply(&self, stream_id: u32) -> io::Result<()> {
        // Go's reader always decompresses a header block from
        // SYN_REPLY (compression is on): an empty block (header count
        // 0) compressed on this connection's dictionary stream.
        let empty = build_header_block(&[]);
        let mut state = self.write.lock().await;
        let compressed = compress_block(&mut state.compressor, &empty).map_err(io::Error::other)?;
        let mut payload = Vec::with_capacity(4 + compressed.len());
        payload.extend_from_slice(&stream_id.to_be_bytes());
        payload.extend_from_slice(&compressed);
        state
            .writer
            .write_all(&control_header(FRAME_SYN_REPLY, 0, payload.len()))
            .await?;
        state.writer.write_all(&payload).await?;
        state.writer.flush().await
    }
}

/// One SPDY connection (server side). Clone handles outlive it via
/// [`StreamHandle`]s, which share the same inner state.
pub(crate) struct SpdyConnection<W: AsyncWrite + Unpin + Send + 'static> {
    inner: Arc<ConnInner<W>>,
}

impl<W: AsyncWrite + Unpin + Send + 'static> SpdyConnection<W> {
    /// Starts the frame reader task. Returns the connection and the
    /// channel of newly accepted client streams.
    pub(crate) fn new<R>(reader: R, writer: W) -> (Self, mpsc::Receiver<InboundStream<W>>)
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        let (close_tx, close_rx) = watch::channel(false);
        let inner = Arc::new(ConnInner {
            write: Mutex::new(WriteState {
                writer,
                compressor: header_compressor(),
            }),
            inbound: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            close_tx,
        });
        let (new_streams_tx, new_streams_rx) = mpsc::channel(NEW_STREAM_CAPACITY);
        let reader_inner = inner.clone();
        tokio::spawn(async move {
            run_reader(reader, reader_inner, close_rx, new_streams_tx).await;
        });
        (Self { inner }, new_streams_rx)
    }

    /// True once the peer has closed the connection (EOF, GOAWAY or a
    /// fatal frame error) or [`close`](Self::close) was called.
    pub(crate) fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    /// Waits until the connection is closed — locally
    /// ([`close`](Self::close)) or by the peer (EOF, GOAWAY, a fatal
    /// frame/read error, all published by the reader task when it
    /// exits). Race-safe: subscribing snapshots the shared value and
    /// version atomically, so a waiter created after closure returns
    /// immediately, one created before cannot miss the notification,
    /// and any number of waiters observe the same close. An
    /// individual stream's FIN/RST never completes this.
    pub(crate) async fn wait_closed(&self) {
        let mut rx = self.inner.close_tx.subscribe();
        loop {
            if *rx.borrow() {
                return;
            }
            if rx.changed().await.is_err() {
                // Every sender is gone (the connection state itself
                // dropped): closed by any measure that matters.
                return;
            }
        }
    }

    /// Sends GOAWAY and stops the reader. Idempotent. Stream handles
    /// keep a writer half alive until dropped by their owners; the
    /// socket itself closes when the last handle drops.
    pub(crate) async fn close(&self) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.inner.publish_closed();
        // lastGoodStreamId = 0, status = OK.
        let _ = self.inner.send_control(FRAME_GOAWAY, 0, &[0u8; 8]).await;
        let mut state = self.inner.write.lock().await;
        let _ = state.writer.shutdown().await;
    }
}

/// A client-initiated stream accepted by the connection.
pub(crate) struct InboundStream<W: AsyncWrite + Unpin + Send + 'static> {
    pub handle: StreamHandle<W>,
}

impl<W: AsyncWrite + Unpin + Send + 'static> InboundStream<W> {
    /// First value of header `name` (names stored lower-cased).
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.handle.header(name)
    }
}

/// The application's handle to one stream: receive data chunks the
/// client sent, and write data / FIN / RST back.
pub(crate) struct StreamHandle<W: AsyncWrite + Unpin + Send + 'static> {
    inner: Arc<ConnInner<W>>,
    id: u32,
    headers: Vec<(String, String)>,
    inbound_rx: Option<mpsc::Receiver<Vec<u8>>>,
    fin_sent: AtomicBool,
}

impl<W: AsyncWrite + Unpin + Send + 'static> StreamHandle<W> {
    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    /// First value of header `name` (case-insensitive).
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Next data chunk from the client; `None` at stream FIN, RST,
    /// connection close, or after the handle's receiver was taken.
    pub(crate) async fn recv(&mut self) -> Option<Vec<u8>> {
        let rx = self.inbound_rx.as_mut()?;
        match rx.recv().await {
            Some(chunk) => Some(chunk),
            None => {
                self.inbound_rx = None;
                None
            }
        }
    }

    /// Writes all of `data` as DATA frames (≤16 KiB each). Empty writes
    /// are no-ops (close the stream with `close_write` instead).
    pub(crate) async fn write_all(&self, data: &[u8]) -> io::Result<()> {
        if self.fin_sent.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "write on closed stream",
            ));
        }
        for chunk in data.chunks(OUT_CHUNK) {
            if self.inner.is_closed_conn() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "spdy connection closed",
                ));
            }
            self.inner.send_data(self.id, chunk, false).await?;
        }
        Ok(())
    }

    /// Closes our write side with an empty FIN DATA frame. Idempotent.
    pub(crate) async fn close_write(&self) -> io::Result<()> {
        if self.fin_sent.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.inner.send_data(self.id, &[], true).await
    }

    /// Resets the stream (RST_STREAM, CANCEL). Best effort.
    pub(crate) async fn reset(&self) {
        let _ = self.inner.send_rst(self.id, RST_CANCEL).await;
        self.fin_sent.store(true, Ordering::SeqCst);
    }
}

impl<W: AsyncWrite + Unpin + Send + 'static> ConnInner<W> {
    fn is_closed_conn(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

// ---- frame reader -----------------------------------------------------------

enum Frame {
    SynStream {
        id: u32,
        fin: bool,
        header_block: Vec<u8>,
    },
    Data {
        id: u32,
        fin: bool,
        payload: Vec<u8>,
    },
    Rst {
        id: u32,
    },
    Headers {
        id: u32,
        header_block: Vec<u8>,
    },
    Ping {
        id: u32,
    },
    Other(u16),
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame, String> {
    let mut header = [0u8; 8];
    reader
        .read_exact(&mut header)
        .await
        .map_err(|e| format!("read frame header: {e}"))?;
    let len = ((header[5] as usize) << 16) | ((header[6] as usize) << 8) | header[7] as usize;
    if header[0] & 0x80 != 0 {
        let version = (((header[0] & 0x7f) as u16) << 8) | header[1] as u16;
        if version != 3 {
            return Err(format!("unsupported spdy version {version}"));
        }
        let frame_type = ((header[2] as u16) << 8) | header[3] as u16;
        let flags = header[4];
        if len > MAX_CONTROL_PAYLOAD {
            return Err("control frame too large".into());
        }
        let mut payload = vec![0u8; len];
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("read control payload: {e}"))?;
        match frame_type {
            FRAME_SYN_STREAM => {
                // The Go implementation writes stream-id, associated-id,
                // a priority byte and a slot byte (10 bytes; the SPDY
                // spec packs slot+priority into one — the kubelet peer
                // is Go, so we parse Go's form, verified in-VM against
                // the vendored moby/spdystream frame code).
                if payload.len() < 10 {
                    return Err("short SYN_STREAM".into());
                }
                let id = u32::from_be_bytes(payload[0..4].try_into().unwrap()) & 0x7fff_ffff;
                Ok(Frame::SynStream {
                    id,
                    fin: flags & FLAG_FIN != 0,
                    header_block: payload[10..].to_vec(),
                })
            }
            FRAME_RST_STREAM => {
                if payload.len() < 4 {
                    return Err("short RST_STREAM".into());
                }
                let id = u32::from_be_bytes(payload[0..4].try_into().unwrap()) & 0x7fff_ffff;
                Ok(Frame::Rst { id })
            }
            FRAME_HEADERS => {
                if payload.len() < 4 {
                    return Err("short HEADERS".into());
                }
                let id = u32::from_be_bytes(payload[0..4].try_into().unwrap()) & 0x7fff_ffff;
                Ok(Frame::Headers {
                    id,
                    header_block: payload[4..].to_vec(),
                })
            }
            FRAME_PING => {
                if payload.len() < 4 {
                    return Err("short PING".into());
                }
                let id = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                Ok(Frame::Ping { id })
            }
            FRAME_GOAWAY => Ok(Frame::Other(FRAME_GOAWAY)),
            _ => Ok(Frame::Other(frame_type)),
        }
    } else {
        let id = u32::from_be_bytes(header[0..4].try_into().unwrap()) & 0x7fff_ffff;
        let flags = header[4];
        if len > MAX_DATA_PAYLOAD {
            return Err("data frame too large".into());
        }
        let mut payload = vec![0u8; len];
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("read data payload: {e}"))?;
        Ok(Frame::Data {
            id,
            fin: flags & FLAG_FIN != 0,
            payload,
        })
    }
}

async fn run_reader<R, W>(
    mut reader: R,
    inner: Arc<ConnInner<W>>,
    mut close_rx: watch::Receiver<bool>,
    new_streams_tx: mpsc::Sender<InboundStream<W>>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut decompressor = header_decompressor();
    loop {
        let frame = tokio::select! {
            biased;
            _ = close_rx.changed() => {
                break;
            }
            frame = read_frame(&mut reader) => match frame {
                Ok(frame) => frame,
                Err(_e) => break,
            },
        };
        match frame {
            Frame::SynStream {
                id,
                fin,
                header_block,
            } => {
                // Client-initiated streams must use odd ids (the
                // server's own would be even); reject others the way
                // the Go implementation does.
                if id == 0 || id % 2 == 0 {
                    let _ = inner.send_rst(id, RST_PROTOCOL_ERROR).await;
                    continue;
                }
                let headers = match decompress_block(&mut decompressor, &header_block) {
                    Ok(plain) if !header_block.is_empty() => match parse_header_block(&plain) {
                        Ok(headers) => headers,
                        Err(_) => {
                            let _ = inner.send_rst(id, RST_PROTOCOL_ERROR).await;
                            continue;
                        }
                    },
                    Ok(_) => Vec::new(),
                    Err(_) => {
                        let _ = inner.send_rst(id, RST_PROTOCOL_ERROR).await;
                        continue;
                    }
                };
                if inner.inbound.lock().await.contains_key(&id) {
                    let _ = inner.send_rst(id, RST_PROTOCOL_ERROR).await;
                    continue;
                }
                let (tx, rx) = mpsc::channel(INBOUND_CAPACITY);
                inner.inbound.lock().await.insert(id, tx);
                if inner.send_syn_reply(id).await.is_err() {
                    inner.inbound.lock().await.remove(&id);
                    break;
                }
                let handle = StreamHandle {
                    inner: inner.clone(),
                    id,
                    headers,
                    inbound_rx: Some(rx),
                    fin_sent: AtomicBool::new(false),
                };
                if fin {
                    // Unidirectional/FIN stream: no data will follow.
                    inner.inbound.lock().await.remove(&id);
                }
                if new_streams_tx.send(InboundStream { handle }).await.is_err() {
                    break;
                }
            }
            Frame::Data { id, fin, payload } => {
                let tx = inner.inbound.lock().await.get(&id).cloned();
                let Some(tx) = tx else {
                    let _ = inner.send_rst(id, RST_PROTOCOL_ERROR).await;
                    continue;
                };
                if !payload.is_empty() && tx.send(payload).await.is_err() {
                    // Application dropped the stream.
                    inner.inbound.lock().await.remove(&id);
                    let _ = inner.send_rst(id, RST_CANCEL).await;
                    continue;
                }
                if fin {
                    inner.inbound.lock().await.remove(&id);
                }
            }
            Frame::Rst { id } => {
                inner.inbound.lock().await.remove(&id);
            }
            Frame::Headers { header_block, .. } => {
                // Consume for dictionary sync; trailers carry nothing
                // the application needs on these protocols.
                let _ = decompress_block(&mut decompressor, &header_block);
            }
            Frame::Ping { id } => {
                if id % 2 == 1 {
                    let mut payload = [0u8; 4];
                    payload[0..4].copy_from_slice(&(id + 1).to_be_bytes());
                    let _ = inner.send_control(FRAME_PING, 0, &payload).await;
                }
            }
            Frame::Other(FRAME_GOAWAY) => break,
            Frame::Other(_) => {
                // SETTINGS / WINDOW_UPDATE / SYN_REPLY / NOOP / unknown:
                // payload already consumed to stay in sync; ignored
                // (see module docs on flow control).
            }
        }
    }
    // Every reader exit path reaches here: EOF, GOAWAY, a fatal
    // frame/read error, or local shutdown via the watch above (which
    // `close()` already published). Publish closure to waiters
    // (M2.10.1) before dropping the inbound senders.
    inner.publish_closed();
    // Dropping every inbound sender gives each application reader its
    // EOF; handles keep the writer alive until their owners drop them.
    inner.inbound.lock().await.clear();
}

#[cfg(test)]
pub(crate) mod test_client {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt as _;

    // ---- raw SPDY client over the duplex other end ----

    pub(crate) struct RawClient {
        read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
        write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
        compressor: crate::daemon::cri::spdy::HeaderCompressor,
        pending: Vec<(String, u32, u8, Vec<u8>)>,
    }

    impl RawClient {
        pub(crate) fn new(io: tokio::io::DuplexStream) -> Self {
            let (read, write) = tokio::io::split(io);
            Self {
                read,
                write,
                compressor: crate::daemon::cri::spdy::header_compressor(),
                pending: Vec::new(),
            }
        }

        pub(crate) async fn open_stream(&mut self, id: u32, stream_type: &str) {
            self.open_stream_headers(id, &[("streamtype".to_string(), stream_type.to_string())])
                .await;
        }

        pub(crate) async fn open_stream_headers(&mut self, id: u32, headers: &[(String, String)]) {
            let plain = build_header_block(headers);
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

        pub(crate) async fn send_data(&mut self, id: u32, data: &[u8], fin: bool) {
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
        pub(crate) async fn read_until<F: Fn(&str, u32, u8, &[u8]) -> bool>(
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

        pub(crate) async fn read_frame(
            &mut self,
        ) -> Result<(String, u32, u8, Vec<u8>), std::io::Error> {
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

        /// Sends a bare GOAWAY control frame (`lastGoodStreamId` 0).
        pub(crate) async fn send_goaway(&mut self) {
            self.write
                .write_all(&control_header(FRAME_GOAWAY, 0, 8))
                .await
                .unwrap();
            self.write.write_all(&[0u8; 8]).await.unwrap();
            self.write.flush().await.unwrap();
        }

        /// Sends a bare RST_STREAM for `id` (CANCEL).
        pub(crate) async fn send_rst(&mut self, id: u32) {
            let mut payload = [0u8; 8];
            payload[0..4].copy_from_slice(&id.to_be_bytes());
            payload[4..8].copy_from_slice(&RST_CANCEL.to_be_bytes());
            self.write
                .write_all(&control_header(FRAME_RST_STREAM, 0, payload.len()))
                .await
                .unwrap();
            self.write.write_all(&payload).await.unwrap();
            self.write.flush().await.unwrap();
        }

        /// Sends a PING with client-owned (odd) `id`; the server's
        /// reply proves its reader processed everything sent before.
        pub(crate) async fn send_ping(&mut self, id: u32) {
            self.write
                .write_all(&control_header(FRAME_PING, 0, 4))
                .await
                .unwrap();
            self.write.write_all(&id.to_be_bytes()).await.unwrap();
            self.write.flush().await.unwrap();
        }

        /// Writes raw bytes (a fatal-frame probe).
        pub(crate) async fn write_raw(&mut self, bytes: &[u8]) {
            self.write.write_all(bytes).await.unwrap();
            self.write.flush().await.unwrap();
        }

        pub(crate) async fn read_data_on(&mut self, id: u32) -> Vec<u8> {
            let (_, fid, _, payload) = self
                .read_until("data", |kind, fid, _, _| kind == "data" && fid == id)
                .await;
            assert_eq!(fid, id);
            payload
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt as _;

    /// Writes one pinned SYN_STREAM frame exactly as a Go client would
    /// (header block compressed with a fresh zlib stream starting the
    /// connection dictionary; subsequent blocks reuse it).
    async fn client_syn_stream<W: AsyncWrite + Unpin>(
        writer: &mut W,
        compressor: &mut HeaderCompressor,
        id: u32,
        headers: &[(String, String)],
        attached_fin: bool,
    ) {
        let plain = build_header_block(headers);
        let compressed = compress_block(compressor, &plain).unwrap();
        let mut payload = Vec::new();
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes()); // associated-to
        payload.push(0); // priority byte (Go form: separate from slot)
        payload.push(0); // slot byte
        payload.extend_from_slice(&compressed);
        let flags = if attached_fin { FLAG_FIN } else { 0 };
        writer
            .write_all(&control_header(FRAME_SYN_STREAM, flags, payload.len()))
            .await
            .unwrap();
        writer.write_all(&payload).await.unwrap();
        writer.flush().await.unwrap();
    }

    async fn client_data<W: AsyncWrite + Unpin>(writer: &mut W, id: u32, data: &[u8], fin: bool) {
        let flags = if fin { FLAG_FIN } else { 0 };
        writer
            .write_all(&data_header(id, flags, data.len()))
            .await
            .unwrap();
        writer.write_all(data).await.unwrap();
        writer.flush().await.unwrap();
    }

    /// Reads one raw server frame: (kind, stream id, flags, payload).
    async fn client_read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> (String, u32, u8, Vec<u8>) {
        let mut header = [0u8; 8];
        reader.read_exact(&mut header).await.unwrap();
        let len = ((header[5] as usize) << 16) | ((header[6] as usize) << 8) | header[7] as usize;
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await.unwrap();
        if header[0] & 0x80 != 0 {
            let frame_type = ((header[2] as u16) << 8) | header[3] as u16;
            let id = if payload.len() >= 4 {
                u32::from_be_bytes(payload[0..4].try_into().unwrap()) & 0x7fff_ffff
            } else {
                0
            };
            (format!("control {frame_type}"), id, header[4], payload)
        } else {
            let id = u32::from_be_bytes(header[0..4].try_into().unwrap()) & 0x7fff_ffff;
            ("data".to_string(), id, header[4], payload)
        }
    }

    #[tokio::test]
    async fn streams_headers_data_and_fin_round_trip() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (_conn, mut new_streams) = SpdyConnection::new(server_read, server_write);
        let (mut client_read, mut client_write) = tokio::io::split(client_io);
        let mut compressor = header_compressor();

        client_syn_stream(
            &mut client_write,
            &mut compressor,
            1,
            &[
                ("streamtype".into(), "stdin".into()),
                ("x-multi".into(), "a".into()),
                ("x-multi".into(), "b".into()),
            ],
            false,
        )
        .await;
        client_data(&mut client_write, 1, b"hello ", false).await;
        client_data(&mut client_write, 1, b"world", true).await;

        // The server accepted the stream with a SYN_REPLY.
        let (kind, id, _, _) = client_read_frame(&mut client_read).await;
        assert_eq!((kind.as_str(), id), ("control 2", 1));

        let mut inbound = new_streams.recv().await.unwrap();
        assert_eq!(inbound.handle.id(), 1);
        assert_eq!(inbound.handle.header("streamType"), Some("stdin"));
        // Multi-valued header preserved as repeated entries.
        let multi: Vec<&str> = inbound
            .handle
            .headers()
            .iter()
            .filter(|(n, _)| n == "x-multi")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(multi, ["a", "b"]);

        assert_eq!(inbound.handle.recv().await.unwrap(), b"hello ");
        assert_eq!(inbound.handle.recv().await.unwrap(), b"world");
        assert_eq!(inbound.handle.recv().await, None, "FIN ends reads");

        // Server writes data + FIN; the client parses both frames.
        inbound.handle.write_all(b"reply-data").await.unwrap();
        inbound.handle.close_write().await.unwrap();
        inbound.handle.close_write().await.unwrap(); // idempotent
        let (kind, id, flags, payload) = client_read_frame(&mut client_read).await;
        assert_eq!((kind.as_str(), id, flags), ("data", 1, 0));
        assert_eq!(payload, b"reply-data");
        let (kind, id, flags, payload) = client_read_frame(&mut client_read).await;
        assert_eq!((kind.as_str(), id, flags), ("data", 1, FLAG_FIN));
        assert!(payload.is_empty());
    }

    #[tokio::test]
    async fn second_stream_reuses_header_dictionary() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (_conn, mut new_streams) = SpdyConnection::new(server_read, server_write);
        let (mut client_read, mut client_write) = tokio::io::split(client_io);
        let mut compressor = header_compressor();

        // Two streams on one connection: the second header block is
        // compressed against the first block's dictionary.
        client_syn_stream(
            &mut client_write,
            &mut compressor,
            1,
            &[("streamtype".into(), "error".into())],
            false,
        )
        .await;
        client_syn_stream(
            &mut client_write,
            &mut compressor,
            3,
            &[("streamtype".into(), "stdout".into())],
            false,
        )
        .await;

        let a = new_streams.recv().await.unwrap();
        let b = new_streams.recv().await.unwrap();
        assert_eq!(a.header("streamtype"), Some("error"));
        assert_eq!(b.header("streamtype"), Some("stdout"));
        // Drain the two SYN_REPLYs.
        let _ = client_read_frame(&mut client_read).await;
        let _ = client_read_frame(&mut client_read).await;
    }

    #[tokio::test]
    async fn ping_is_answered_and_rst_ends_reads() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (_conn, mut new_streams) = SpdyConnection::new(server_read, server_write);
        let (mut client_read, mut client_write) = tokio::io::split(client_io);
        let mut compressor = header_compressor();

        client_syn_stream(
            &mut client_write,
            &mut compressor,
            1,
            &[("streamtype".into(), "stdin".into())],
            false,
        )
        .await;
        let mut inbound = new_streams.recv().await.unwrap();
        // SYN_REPLY first.
        let _ = client_read_frame(&mut client_read).await;

        // Client PING id 7 (odd) -> server PING id 8.
        let mut payload = [0u8; 4];
        payload[0..4].copy_from_slice(&7u32.to_be_bytes());
        client_write
            .write_all(&control_header(FRAME_PING, 0, 4))
            .await
            .unwrap();
        client_write.write_all(&payload).await.unwrap();
        client_write.flush().await.unwrap();
        let (kind, _, _, payload) = client_read_frame(&mut client_read).await;
        assert_eq!(kind, "control 6");
        assert_eq!(u32::from_be_bytes(payload[0..4].try_into().unwrap()), 8);

        // Client RST -> application reads end.
        let mut rst = [0u8; 8];
        rst[0..4].copy_from_slice(&1u32.to_be_bytes());
        rst[4..8].copy_from_slice(&RST_CANCEL.to_be_bytes());
        client_write
            .write_all(&control_header(FRAME_RST_STREAM, 0, 8))
            .await
            .unwrap();
        client_write.write_all(&rst).await.unwrap();
        client_write.flush().await.unwrap();
        assert_eq!(inbound.handle.recv().await, None);
    }

    #[test]
    fn go_produced_header_block_decodes() {
        // Captured from a real client-go v0.37.3 SPDY dialer
        // (NewSPDYExecutor) SYN_STREAM for the error stream:
        // zlib+FDICT header, one sync-flushed deflate block.
        let hex = "78f9e3c6a7c26260606004a7b392a2d4c45c6851c29a5a54945f04000000ffff";
        let block: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut decompressor = header_decompressor();
        let plain = decompress_block(&mut decompressor, &block).unwrap();
        let headers = parse_header_block(&plain).unwrap();
        assert_eq!(
            headers,
            vec![("streamtype".to_string(), "error".to_string())]
        );
    }

    #[tokio::test]
    async fn even_stream_id_and_unknown_stream_data_are_reset() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (_conn, mut new_streams) = SpdyConnection::new(server_read, server_write);
        let (mut client_read, mut client_write) = tokio::io::split(client_io);
        let mut compressor = header_compressor();

        // Even id: protocol error reset, no stream delivered.
        client_syn_stream(
            &mut client_write,
            &mut compressor,
            2,
            &[("streamtype".into(), "stdin".into())],
            false,
        )
        .await;
        let (kind, id, _, payload) = client_read_frame(&mut client_read).await;
        assert_eq!((kind.as_str(), id), ("control 3", 2));
        assert_eq!(
            u32::from_be_bytes(payload[4..8].try_into().unwrap()),
            RST_PROTOCOL_ERROR
        );
        assert!(new_streams.try_recv().is_err());

        // DATA on a never-opened stream: reset as well.
        client_data(&mut client_write, 9, b"boo", false).await;
        let (kind, id, _, _) = client_read_frame(&mut client_read).await;
        assert_eq!((kind.as_str(), id), ("control 3", 9));
    }

    #[tokio::test]
    async fn header_block_round_trips_through_zlib() {
        let headers = vec![
            ("streamtype".to_string(), "resize".to_string()),
            ("port".to_string(), "8080".to_string()),
            ("requestid".to_string(), "3".to_string()),
        ];
        let plain = build_header_block(&headers);
        let mut compressor = header_compressor();
        let compressed = compress_block(&mut compressor, &plain).unwrap();
        let mut decompressor = header_decompressor();
        let decoded = decompress_block(&mut decompressor, &compressed).unwrap();
        assert_eq!(decoded, plain);
        assert_eq!(parse_header_block(&decoded).unwrap(), headers);
    }

    // ---- M2.10.1: connection-close notification -------------------------

    fn conn_pair() -> (
        std::sync::Arc<SpdyConnection<tokio::io::WriteHalf<tokio::io::DuplexStream>>>,
        test_client::RawClient,
        mpsc::Receiver<InboundStream<tokio::io::WriteHalf<tokio::io::DuplexStream>>>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (conn, new_streams) = SpdyConnection::new(server_read, server_write);
        (
            std::sync::Arc::new(conn),
            test_client::RawClient::new(client_io),
            new_streams,
        )
    }

    async fn assert_waiter_wakes(
        conn: &std::sync::Arc<SpdyConnection<tokio::io::WriteHalf<tokio::io::DuplexStream>>>,
    ) {
        tokio::time::timeout(Duration::from_secs(5), conn.wait_closed())
            .await
            .expect("close waiter must wake promptly");
        assert!(conn.is_closed());
    }

    #[tokio::test]
    async fn peer_eof_wakes_all_waiters() {
        let (conn, client, _new_streams) = conn_pair();
        let w1 = {
            let c = conn.clone();
            tokio::spawn(async move { c.wait_closed().await })
        };
        let w2 = {
            let c = conn.clone();
            tokio::spawn(async move { c.wait_closed().await })
        };
        drop(client); // EOF on the reader
        tokio::time::timeout(Duration::from_secs(5), w1)
            .await
            .expect("waiter 1 wakes on EOF")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), w2)
            .await
            .expect("waiter 2 wakes on EOF")
            .unwrap();
        assert!(conn.is_closed());
        // A waiter created after closure returns immediately.
        assert_waiter_wakes(&conn).await;
    }

    #[tokio::test]
    async fn peer_goaway_wakes_waiter() {
        let (conn, mut client, _new_streams) = conn_pair();
        let waiter = {
            let c = conn.clone();
            tokio::spawn(async move { c.wait_closed().await })
        };
        client.send_goaway().await;
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("waiter wakes on GOAWAY")
            .unwrap();
        assert!(conn.is_closed());
    }

    #[tokio::test]
    async fn fatal_frame_wakes_waiter() {
        let (conn, mut client, _new_streams) = conn_pair();
        let waiter = {
            let c = conn.clone();
            tokio::spawn(async move { c.wait_closed().await })
        };
        // Control frame with an unsupported SPDY version (2): the
        // reader treats it as fatal and exits.
        client
            .write_raw(&[0x82, 0x00, 0x00, 0x06, 0, 0, 0, 0])
            .await;
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("waiter wakes on fatal frame")
            .unwrap();
        assert!(conn.is_closed());
    }

    #[tokio::test]
    async fn local_close_wakes_waiter_and_late_waiter_returns_immediately() {
        let (conn, _client, _new_streams) = conn_pair();
        let waiter = {
            let c = conn.clone();
            tokio::spawn(async move { c.wait_closed().await })
        };
        conn.close().await;
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("waiter wakes on local close")
            .unwrap();
        assert_waiter_wakes(&conn).await;
    }

    #[tokio::test]
    async fn stream_fin_and_rst_do_not_close_the_connection() {
        use test_client::RawClient;
        let (conn, mut client, _new_streams) = conn_pair();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        {
            let c = conn.clone();
            tokio::spawn(async move {
                c.wait_closed().await;
                let _ = tx.send(());
            });
        }
        client.open_stream(1, "stdin").await;
        client
            .read_until("syn reply", |kind, _, _, _| kind == "control 2")
            .await;
        // Stream FIN, then RST, then a PING round-trip: the reply
        // proves the reader processed everything before it, in order.
        client.send_data(1, b"bye", true).await;
        client.send_rst(1).await;
        client.send_ping(1).await;
        let (_, id, _, _) = client
            .read_until("ping reply", |kind, _, _, _| kind == "control 6")
            .await;
        assert_eq!(id, 2, "ping reply to client ping 1");
        assert!(
            !conn.is_closed(),
            "stream FIN/RST is not a connection close"
        );
        assert!(
            rx.try_recv().is_err(),
            "close waiter must not have woken on stream FIN/RST"
        );
        // And the connection really does close on EOF afterwards.
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("waiter wakes on later EOF")
            .unwrap();
    }
}
