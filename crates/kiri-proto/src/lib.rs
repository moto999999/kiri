//! Wire protocol between the Kiri host and the guest agent.
//!
//! Every frame is `len: u32 LE | kind: u16 LE | request_id: u64 LE |
//! payload`, where `len` counts `kind`, `request_id` and `payload`.
//! Encoding writes into a caller-owned buffer and decoding borrows from
//! one, so steady-state traffic never allocates. `request_id` is 0 for
//! unsolicited/fire-and-forget frames and for the plain [`Msg::encode`]
//! default; a correlated request carries a non-zero id that its reply
//! echoes (protocol 21, see [`PROTOCOL`]).
//!
//! Strings are `u32 len | bytes`; string lists are `u32 count | strings`.
//! A [`Msg::LayerBegin`] frame is followed by exactly `size` raw bytes of the
//! layer blob, outside any frame, so bulk data is never copied into frames.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

/// Formats `err` together with its [`core::error::Error::source`] chain so
/// wrapper errors (such as `tar::Entry::unpack_in`'s `"failed to unpack \`...\`"`)
/// preserve the underlying OS error (`"No space left on device (os error 28)"`,
/// `"Read-only file system (os error 30)"`) without repeating text already
/// present in the outer message (#1143).
pub fn fmt_err_chain(err: &(dyn core::error::Error + 'static)) -> String {
    let mut out = alloc::format!("{err}");
    let mut cur = err.source();
    for _ in 0..16 {
        let Some(src) = cur else { break };
        let part = alloc::format!("{src}");
        let trimmed = part.trim();
        if !trimmed.is_empty() && !out.contains(trimmed) {
            out.push_str(": ");
            out.push_str(trimmed);
        }
        cur = src.source();
    }
    out
}

/// vsock port the host listens on; the guest dials it once it is ready.
pub const HOST_PORT: u32 = 1024;

/// Largest frame either side will accept. Anything bigger is a protocol error,
/// which keeps a misbehaving peer from making us allocate without bound.
pub const MAX_FRAME: usize = 1 << 20;

/// Bytes before the payload: length (4) plus kind (2) plus the
/// correlation request id (8, protocol 21).
pub const HEADER: usize = 14;

/// Largest frame body a sender may emit so the whole frame stays within
/// `MAX_FRAME`. A reply built from guest- or container-controlled content (a
/// directory listing, a `top` table) is capped to this; otherwise one huge
/// reply overflows `MAX_FRAME`, the peer rejects the frame, and the whole VM
/// is declared lost and restarted.
pub const MAX_BODY: usize = MAX_FRAME - HEADER;

/// Largest `Output` chunk; keeps frames well under `MAX_FRAME`.
pub const MAX_OUTPUT_CHUNK: usize = 64 * 1024;
/// Stdin bytes the host may have sent a process beyond what the guest has
/// reported consumed (`InputConsumed`). The guest buffers at most this much
/// for a process that is not reading; the host blocks the client instead.
pub const INPUT_WINDOW: usize = 4 << 20;

/// The wire version. The host refuses an agent with another one: 3 added
/// `InputConsumed`, which the host waits on, so an older agent would leave
/// a client's stdin blocked after `INPUT_WINDOW` bytes. 4 added
/// `UsageQuery`, which has no reply: an older agent's "unexpected" error
/// would be taken as the reply to the next request. 5 added `RunSpec::seccomp`,
/// the container's own seccomp program: an older agent would ignore it and
/// run the container under the default filter instead of its profile. 6
/// added `Started::starting` and `AwaitStart`: an older host would read a
/// start still filling a new volume as started, and let an exec in before
/// the container's root is in place. 7 added `CancelStart`, which has no
/// reply: an older agent's "unexpected" error would be taken as the reply
/// to the next request. 8 added `DnsRename`, another no-reply message, for
/// the same reason. 9 added `Limits::swap_max`: an older agent would read
/// the limits one field short. 10 added a payload on `MemoryPressure`
/// (MemAvailable and PSI full avg10): an older agent's bare `MemoryPressure`
/// has neither field, so decode rejects it as truncated. 11 added
/// `SetEgressRoutes`, another no-reply message (sent on every VM boot): an
/// older agent's "unexpected" error would be taken as the reply to the next
/// request. 12 added the build step's run flag (`run_flags::STEP`), copy ops
/// 8 to 12 (`STEP_LAYER` to `LAYER_XATTRS`) and the step mount words
/// (`layers=`, `lower`, `mkdir=`, `seed=`, `secret=`, `ssh=`, `within=`): an
/// older agent would take a `layers=` line for a plain bind of the path it
/// names and mount that path of its own root into the step. 13 added
/// `run_flags::HOLD_EXEC` and `StartExec`. 14 removed `media_type` from
/// `LayerBegin` (both host and guest sniff format from the blob's first bytes)
/// and added verified `diff_id` to `LayerStatus` and `LayerStored` so the host
/// verifies unpacked guest layers. 15 appended an availability mask to
/// `ContainerStats` (see [`avail`]): an older agent's stat frames carry no
/// mask, and decoding one must not be read as "every measurement available",
/// so the mask defaults to 0 and an older agent is refused at the handshake
/// anyway. 16 added `CriuProbeQuery`/`CriuProbeReport`: a request the
/// host only sends when a checkpoint capability probe is asked for,
/// answered by the agent running the bounded prober in its own
/// kernel (the one that owns the container processes); an older
/// agent's "unexpected" error would be taken as the next request's
/// reply, hence the bump. 17 added the checkpoint capture exchange
/// (`CheckpointFactsQuery`/`Report`, `CheckpointCaptureQuery`/`Report`,
/// `CheckpointFileQuery`/`Data`, `CheckpointDiscard`): bounded facts and
/// a capture report from the agent that owns the processes, with
/// checkpoint payload bytes moving only as ≤60 KiB pull chunks — never
/// inside a report frame; an older agent's "unexpected" error would be
/// taken as the next reply. 19 (M2.19) appended the file-lock absence
/// fact to `CheckpointCaptureReport` and added the restore-preparation
/// exchange (`RestorePrepareQuery`/`Report`,
/// `RestorePrepareDiscard`/`Report`, kinds 99–102): a bounded,
/// daemon-validated preparation descriptor (facts only, never payload
/// bytes or secrets) bound to the exact manifest by SHA-256, answered
/// by a structured report with stable error codes. 20 (M2.20)
/// appended the recorded security-context *values* and the three
/// `/etc` CRIU external labels plus the artifact's required CRIU
/// restore capabilities to the preparation descriptor (adoption
/// verification needs the values, not only their presence mask),
/// and added the agent-internal restore-execution exchange
/// (`RestoreExecuteQuery`/`Report`, kinds 103–104). 21 (M2.22) added a
/// `u64` correlation `request_id` to every frame header (after `kind`, so
/// the kind offset is unchanged): a host request sent with a non-zero id
/// gets its reply — including `Error` — stamped with the same id, so the
/// host can match replies to pending requests by id instead of by arrival
/// order. This matters once the agent answers one request asynchronously
/// (restore execution, the `Usage` job) while serving others meanwhile:
/// positional matching delivered a `Stats` reply to the restore caller
/// (M2.21 VM finding). Unsolicited frames (`Output`, `Exited`,
/// `MemoryPressure`, `InputConsumed`, `Hello`) keep id 0. An older agent
/// never stamps an id, and an older host would misread the header, so the
/// strict version handshake refuses it rather than guessing. 22
/// (M2.22) appended the agent-reported destination cgroup identity
/// (`cgroup_path`, `cgroup_ino`, `cgroup_dev`) to
/// `RestorePrepareReport`: the daemon persists it in the restore
/// intent so its link-loss recovery supervisor can prove a cgroup
/// still belongs to the exact attempt before freezing or killing
/// it, instead of trusting a derived path.
pub const PROTOCOL: u16 = 22;

/// Most warning lines a `CriuProbeReport` may carry (probe output is
/// bounded at the source; decoding enforces the same bound).
pub const MAX_CRIU_PROBE_WARNINGS: usize = 8;

/// Most names a `DnsRename` may carry: a name, its aliases and a hostname.
pub const MAX_DNS_NAMES: usize = 256;

/// Most inventory lines a `CheckpointCaptureReport` may carry (`path␉size`
/// per staged file; decoding enforces the same bound).
pub const MAX_CHECKPOINT_FILES: usize = 4096;

/// Largest reply payload of one `CheckpointFileData` chunk.
pub const MAX_CHECKPOINT_CHUNK: usize = 256 * 1024;

/// The host's check of the agent's `Hello`: the same version or nothing.
/// Every older version misreads something a newer host sends (see
/// [`PROTOCOL`]), and a newer agent's host would misread its replies, so
/// the connection ends here with a message rather than running containers
/// on a misunderstanding.
pub fn check_protocol(agent: u16) -> Result<(), ProtocolMismatch> {
    if agent == PROTOCOL { Ok(()) } else { Err(ProtocolMismatch { agent }) }
}

/// An agent of another protocol version (see [`check_protocol`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolMismatch {
    pub agent: u16,
}

impl core::fmt::Display for ProtocolMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the VM agent speaks protocol {}, this Kiri speaks {PROTOCOL}: quit Kiri and open it again", self.agent)
    }
}

/// How a layer blob is packed, decided strictly from its own magic bytes and
/// never from a manifest's declared media type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LayerFormat {
    Gzip,
    Zstd,
    Tar,
}

impl LayerFormat {
    /// Sniffs the format from `head` (the blob's first 4 bytes, or fewer if shorter).
    pub fn sniff(head: &[u8]) -> LayerFormat {
        match head {
            [0x1f, 0x8b, ..] => LayerFormat::Gzip,
            // Standard zstd data frame or skippable frame (`0x184D2A50..=0x184D2A5F`).
            [0x28, 0xb5, 0x2f, 0xfd, ..] | [0x50..=0x5f, 0x2a, 0x4d, 0x18, ..] => LayerFormat::Zstd,
            _ => LayerFormat::Tar,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            LayerFormat::Gzip => "gzip",
            LayerFormat::Zstd => "zstd",
            LayerFormat::Tar => "tar",
        }
    }

    pub fn from_name(name: &str) -> Option<LayerFormat> {
        [LayerFormat::Gzip, LayerFormat::Zstd, LayerFormat::Tar].into_iter().find(|f| f.name() == name)
    }
}

/// Maximum unpacked size of any single layer (64 GiB).
pub const LAYER_UNPACK_MAX: u64 = 64 << 30;

/// Maximum total unpacked size across all layers of an image (64 GiB).
pub const MAX_IMAGE_UNPACK_BYTES: u64 = 64 << 30;

/// Maximum bytes a layer of `format` may unpack to given `compressed` bytes read so far:
/// - `Gzip`: `2048 * read` clamped to `[1 GiB, 64 GiB]`
/// - `Zstd`: `32768 * read` clamped to `[1 GiB, 64 GiB]`
/// - `Tar`: `read` (capped at `64 GiB`)
pub const fn layer_unpack_cap(format: LayerFormat, compressed: u64) -> u64 {
    match format {
        LayerFormat::Gzip => {
            let scaled = compressed.saturating_mul(2048);
            if scaled < (1 << 30) {
                1 << 30
            } else if scaled > LAYER_UNPACK_MAX {
                LAYER_UNPACK_MAX
            } else {
                scaled
            }
        }
        LayerFormat::Zstd => {
            let scaled = compressed.saturating_mul(32768);
            if scaled < (1 << 30) {
                1 << 30
            } else if scaled > LAYER_UNPACK_MAX {
                LAYER_UNPACK_MAX
            } else {
                scaled
            }
        }
        LayerFormat::Tar => {
            if compressed > LAYER_UNPACK_MAX {
                LAYER_UNPACK_MAX
            } else {
                compressed
            }
        }
    }
}

/// Tracks compressed bytes read vs decompressed tar bytes produced against [`layer_unpack_cap`].
#[derive(Debug)]
pub struct UnpackMeter {
    read: core::cell::Cell<u64>,
    out: core::cell::Cell<u64>,
    over: core::cell::Cell<bool>,
    cap: Cap,
}

#[derive(Debug)]
enum Cap {
    Format(LayerFormat),
    Other(fn(u64) -> u64),
}

impl UnpackMeter {
    pub fn new(format: LayerFormat) -> UnpackMeter {
        UnpackMeter { read: 0.into(), out: 0.into(), over: false.into(), cap: Cap::Format(format) }
    }

    pub fn with_cap(cap: fn(u64) -> u64) -> UnpackMeter {
        UnpackMeter { read: 0.into(), out: 0.into(), over: false.into(), cap: Cap::Other(cap) }
    }

    pub fn packed(&self, n: usize) {
        self.read.set(self.read.get().saturating_add(n as u64));
    }

    #[must_use]
    pub fn unpacked(&self, n: usize) -> bool {
        self.out.set(self.out.get().saturating_add(n as u64));
        if self.out.get() > self.cap() {
            self.over.set(true);
        }
        !self.over.get()
    }

    pub fn over_cap(&self) -> bool {
        self.over.get()
    }

    pub fn cap(&self) -> u64 {
        match self.cap {
            Cap::Format(f) => layer_unpack_cap(f, self.read.get()),
            Cap::Other(cap) => cap(self.read.get()),
        }
    }
}

// `Run` is the one big message and is built and read once per container.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Msg<'a> {
    /// Guest → host, sent once on connect.
    Hello(Hello),
    /// Either direction; the peer answers with `Pong` carrying the same value.
    Ping(u64),
    Pong(u64),
    /// Host → guest: flush and power off.
    Shutdown,
    /// Guest → host: a human-readable failure.
    Error(&'a str),
    /// Host → guest: report current resource use.
    StatsRequest,
    /// Guest → host: answer to `StatsRequest`.
    Stats(Stats),
    /// Host → guest: is this layer already unpacked? Answered by `LayerStatus`.
    LayerQuery(&'a str),
    /// Guest → host: whether the layer is unpacked whole and the `diff_id`
    /// recorded in its `.done` marker (empty if missing or legacy).
    LayerStatus { present: bool, diff_id: &'a str },
    /// Host → guest: the next `size` raw bytes on the stream are this layer's
    /// blob. Answered by `LayerStored` or `Error`.
    LayerBegin(LayerBegin<'a>),
    LayerStored(LayerStored<'a>),
    /// Host → guest: start a container. Answered by `Started` (or `Error`),
    /// then any number of `Output`, then `Exited`.
    Run(RunSpec<'a>),
    /// `starting`: the container's process is running but its root is not
    /// in place yet (a new volume is still being filled); ask `AwaitStart`
    /// until it is. Always false for an exec, and from older agents.
    Started { id: &'a str, pid: u32, starting: bool },
    /// Host → guest: is the root of a container that started `starting` in
    /// place now? Answered by `Started` for that container (`starting`
    /// false once it is), or `Error` when it is not running.
    AwaitStart { id: &'a str },
    /// Host → guest: the container is being stopped or removed while its
    /// start has not finished. A child still making its root (one that has
    /// not begun filling a volume) is killed at once, and its start fails;
    /// one filling a volume is killed as soon as the fill is done. No reply;
    /// nothing happens to a container whose root is in place.
    CancelStart { id: &'a str },
    Output { id: &'a str, stream: Stream, data: &'a [u8] },
    Exited(Exited<'a>),
    /// Host → guest: send `signal` to the container's process. No reply;
    /// the effect shows up as `Exited`.
    Kill { id: &'a str, signal: u32 },
    /// Host → guest: delete a stopped container's writable layer. No reply.
    Remove { id: &'a str },
    /// Host → guest: set the wall clock (Unix nanoseconds). No reply. Sent
    /// on connect; the guest has no other source of real time.
    SetTime(u64),
    /// Host → guest: bytes for a process's stdin (container or exec). No reply.
    Input { id: &'a str, data: &'a [u8] },
    /// Host → guest: end of stdin. No reply.
    CloseStdin { id: &'a str },
    /// Host → guest: terminal size for a TTY process. No reply.
    Resize { id: &'a str, rows: u16, cols: u16 },
    /// Guest → host: the process took `bytes` more of its stdin, so the
    /// host may send that much more (see `INPUT_WINDOW`). Unsolicited.
    InputConsumed { id: &'a str, bytes: u32 },
    /// Host → guest: forward a published port in the kernel (nftables
    /// DNAT) instead of relaying it. Answered by `Ack` or `Error`. In the VM
    /// TCP only, and only from the uplink's gateway (see `UplinkQuery`).
    Publish(Publish<'a>),
    /// Host → guest: drop every `Publish` for this id. No reply.
    Unpublish { id: &'a str },
    /// Host → guest: run another process inside a running container.
    /// Answered like `Run`: `Started`, `Output`…, `Exited`, all with `exec_id`.
    Exec(ExecSpec<'a>),
    /// Host → guest: delete every stopped container's files except these.
    /// Sent once after connecting. No reply.
    Retain(StrList<'a>),
    /// Host → guest: delete every unpacked layer except these (by blob
    /// digest), and any left half-written. Sent on connect and after images
    /// or containers stop referencing layers. No reply.
    RetainLayers(StrList<'a>),
    /// Asks how much disk the guest's layers, containers and volumes use.
    UsageQuery,
    /// The reply: one `KIND NAME BYTES` line per entry, KIND `l` (an
    /// unpacked layer, by blob hex), `c` (a container's writable layer, by
    /// id) or `v` (a volume, by name). BYTES is what it takes on disk.
    Usage(StrList<'a>),
    /// Host → guest: metadata of a path inside a running container's root
    /// (symlinks are not followed). Answered by `FsStat` or `Error`.
    FsStatRequest { id: &'a str, path: &'a str },
    FsStat(FsEntry<'a>),
    /// Host → guest: a directory's entries. Answered by `FsList` or `Error`.
    FsListRequest { id: &'a str, path: &'a str },
    /// Entries, each encoded as an `FsEntry`; iterate with [`fs_entries`].
    FsList { count: u32, raw: &'a [u8] },
    /// Host → guest: up to `len` bytes from `offset`. Answered by `FsData` or `Error`.
    FsRead { id: &'a str, path: &'a str, offset: u64, len: u32 },
    FsData(&'a [u8]),
    /// Host → guest: where a link inside a running container's root points,
    /// as the link says it. Answered by `FsData` or `Error`.
    FsReadLink { id: &'a str, path: &'a str },
    /// Guest → host: memory is tight right now (a PSI trigger fired); grow
    /// the VM's memory, and carry the readings that go with a memory kill.
    /// No reply.
    MemoryPressure(MemoryPressure),
    /// Host → guest: delete a named volume's data. No reply.
    RemoveVolume { name: &'a str },
    /// Host → guest, first frame on a connection to [`COPY_PORT`]: copy
    /// files into or out of a container (`docker cp`). `layers` lets the
    /// guest mount a container that is not running. For `copy_op::IN` raw
    /// tar bytes follow until the host shuts its side, then the guest answers
    /// `CopyDone` or `Error`. For `OUT` and `STAT` the guest answers
    /// `CopyStat` or `Error`; for `OUT` raw tar bytes follow until it closes.
    Copy(CopySpec<'a>),
    /// Guest → host: the copied path's metadata, and its target if a link.
    CopyStat { entry: FsEntry<'a>, link: &'a str },
    CopyDone,
    /// Host → guest: change a running container's limits. Answered by `Ack` or `Error`.
    Update { id: &'a str, limits: Limits },
    /// Host → guest: freeze (pause) or thaw a container. Answered by `Ack` or `Error`.
    Freeze { id: &'a str, frozen: bool },
    /// Host → guest: a container's resource use. Answered by `ContainerStats` or `Error`.
    StatsQuery { id: &'a str },
    ContainerStats(ContainerStats),
    /// Host → guest: the container's processes. Answered by `Top` or `Error`.
    TopQuery { id: &'a str },
    /// Tab-separated `user pid ppid c stime tty time comm stat rss vsz %cpu
    /// %mem etime-secs time-secs uid f priority nice sz cmd`, one process
    /// each (cmd last; an older agent sent fewer fields before cmd).
    Top(StrList<'a>),
    /// Host → guest: plug a running container into another bridge network
    /// as `ifname`. Answered by `Ack` or `Error`.
    NetAttach { id: &'a str, ifname: &'a str, net: NetSpec<'a> },
    /// Host → guest: unplug it again. Answered by `Ack` or `Error`.
    NetDetach { id: &'a str, ifname: &'a str, bridge: &'a str, ip: [u8; 4] },
    /// Host → guest: the TCP sockets a running container listens on.
    /// Answered by `Listening` or `Error`; an older agent answers `Error`.
    ListenQuery { id: &'a str },
    /// The container's `/proc/net/tcp` and `tcp6` lines in state LISTEN, as
    /// the kernel writes them.
    Listening(StrList<'a>),
    /// Host → guest: where the USB devices passed through to the VM show
    /// up. Answered by `UsbNodes` or `Error`; an older agent answers `Error`.
    UsbNodesQuery,
    /// One `PORT\tPATH\tWHAT` line per device node: PORT is the vhci port
    /// the device was attached on (the agent's answer to it), PATH the node
    /// (`/dev/ttyUSB0`, or a network interface's name), WHAT what it is
    /// (`serial port`, `raw USB`, …).
    UsbNodes(StrList<'a>),
    /// Host → guest: route `dst/prefix` through `via` in the VM (or remove
    /// that route), so the host's relay can reach addresses that live behind
    /// a container, such as a Kubernetes node's pods and services. Answered
    /// by `Ack` or `Error`; an older agent answers `Error`.
    Route { dst: [u8; 4], prefix: u8, via: [u8; 4], add: bool },
    /// Host → guest, in the VM: the uplink's address and the gateway it
    /// leased from (the Mac's side of the NAT network). Answered by `Uplink`,
    /// or `Error` with no lease yet; an older agent answers `Error`.
    UplinkQuery,
    Uplink { ip: [u8; 4], gateway: [u8; 4] },
    /// Host → guest, in the VM: configure the uplink (`eth0`) directly when
    /// DHCP did not answer. Ignored (still answered `Ack`) if the guest
    /// already obtained a DHCP lease. `dns` of `[0; 4]` leaves DNS unset.
    /// Answered by `Ack` or `Error`; an older agent answers `Error`.
    SetUplink { ip: [u8; 4], prefix: u8, gateway: [u8; 4], dns: [u8; 4] },
    /// Host → guest: container `id` on `bridge` was renamed. Its old DNS
    /// names are dropped and `names` registered to the same address (A
    /// records only when `v4`: a network without IPv4 addresses keeps the
    /// address only as the container's key). `ip6` is either empty or 16
    /// bytes, and `names` has at most `MAX_DNS_NAMES`. No reply, hence the
    /// protocol bump to 8: an older agent answers an unknown frame with an
    /// error, which would be read as the next request's reply.
    DnsRename { id: &'a str, bridge: &'a str, ip: [u8; 4], ip6: &'a [u8], v4: bool, names: StrList<'a> },
    /// Host → guest: a network was removed; delete its bridge, and with it
    /// the bridge's addresses and routes, its DNS server and, with the last
    /// IPv6 network, the IPv6 NAT table. No reply; an older agent ignores it.
    RemoveBridge { bridge: &'a str },
    /// Host → guest, in the VM: files the Mac changed under bind mounts, one
    /// `OP\tPATH` line each: OP is `C` (created), `M` (modified), `A`
    /// (attributes changed) or `D` (deleted), PATH the file's path in the VM
    /// (under /mnt/mac). The agent raises the inotify events Linux would for
    /// a change made in the VM. No reply. An older agent answers an unknown
    /// kind with an `Error`, which would be taken as the reply to the next
    /// request; the VM runs inside the daemon process today, so the two
    /// versions cannot differ.
    FsEvents(StrList<'a>),
    /// Host → guest: IPv4 CIDR prefixes (`a.b.c.d/prefix`) whose outbound
    /// container TCP connections are redirected to the agent and relayed over
    /// [`EGRESS_TCP_PORT`] for the host to dial (split-tunnel VPN routes,
    /// security network extensions, or `0.0.0.0/0` under host egress). Empty
    /// clears the redirect rules. No reply.
    SetEgressRoutes(StrList<'a>),
    /// Host → guest: query the guest data disk's (`DATA`) filesystem usage via
    /// `statvfs`. Answered by `DiskUsage` or `Error`; an older agent answers `Error`.
    DiskUsageQuery,
    /// Guest → host: data disk bytes currently in use (`(blocks - bavail) * frsize`)
    /// and total capacity (`blocks * frsize`).
    DiskUsage { in_use: u64, capacity: u64 },
    /// Host → guest: run `FITRIM` immediately on the guest data disk (`DATA`).
    /// Answered by `DiskTrimmed` or `Error`; an older agent answers `Error`.
    TrimDisk,
    /// Guest → host: bytes discarded by `FITRIM`, plus updated `statvfs` usage.
    DiskTrimmed { trimmed: u64, in_use: u64, capacity: u64 },
    /// Host → guest: run the bounded, read-only CRIU capability probe
    /// in the agent's kernel (the kernel that owns the container
    /// processes, in the VM guest and as a Linux host process alike).
    /// Answered by `CriuProbeReport` or `Error`; an older agent
    /// answers `Error` (protocol 16 refuses the handshake anyway).
    CriuProbeQuery,
    /// Guest → host: the probe's structured report (see
    /// [`CriuProbeReport`]). Facts only — the host applies the CRIU
    /// version floor and required-capability policy.
    CriuProbeReport(CriuProbeReport<'a>),
    /// Host → guest: read-only checkpoint preflight facts for one running
    /// container (process identity, namespace ownership by inode, mount
    /// classification, upperdir pre-scan). Answered by
    /// `CheckpointFactsReport` or `Error`. Stops nothing.
    CheckpointFactsQuery {
        container_id: &'a str,
    },
    /// Guest → host: the preflight facts (see [`CheckpointFactsReport`]).
    CheckpointFactsReport(CheckpointFactsReport<'a>),
    /// Host → guest: run the agent-side CRIU capture for one container
    /// into agent-local staging under `checkpoint_id`, resuming the
    /// original tree before replying. `timeout_secs` bounds the agent's
    /// dump+snapshot work. Answered by `CheckpointCaptureReport` or
    /// `Error` (link loss is the fatal case: resumption unconfirmable).
    CheckpointCaptureQuery {
        checkpoint_id: &'a str,
        container_id: &'a str,
        root_pid: u32,
        root_starttime: u64,
        timeout_secs: u32,
    },
    /// Guest → host: the capture outcome + staged-file inventory (see
    /// [`CheckpointCaptureReport`]). Payload bytes never ride this frame.
    CheckpointCaptureReport(CheckpointCaptureReport<'a>),
    /// Host → guest: pull one staged file's bytes at `offset` (≤60 KiB
    /// expected). Answered by `CheckpointFileData` or `Error`.
    CheckpointFileQuery {
        checkpoint_id: &'a str,
        path: &'a str,
        offset: u64,
        len: u32,
    },
    /// Guest → host: one chunk of a staged checkpoint file.
    CheckpointFileData(&'a [u8]),
    /// Host → guest: remove one agent-local capture staging tree.
    /// Answered by `Ack` or `Error`.
    CheckpointDiscard {
        checkpoint_id: &'a str,
    },
    /// Host → guest: prepare (never execute) a restore of one
    /// verified v2 artifact into a fresh container identity: stage
    /// and verify payloads under the daemon's artifact lease,
    /// reconstruct rootfs/cgroup/stdio, arm the guardian foundation.
    /// No CRIU restore runs. Answered by `RestorePrepareReport`.
    RestorePrepareQuery(RestorePrepareRequest<'a>),
    /// Guest → host: the preparation outcome (see
    /// [`RestorePrepareReport`]).
    RestorePrepareReport(RestorePrepareReport<'a>),
    /// Host → guest: discard one prepared attempt (idempotent
    /// rollback in reverse dependency order). Answered by
    /// `RestorePrepareDiscardReport`.
    RestorePrepareDiscard {
        attempt_id: &'a str,
    },
    /// Guest → host: the discard outcome.
    RestorePrepareDiscardReport(RestorePrepareDiscardReport<'a>),
    /// Host → guest (M2.20, agent-internal only — no public/daemon
    /// restore API): execute the CRIU restore of one *prepared*
    /// attempt and adopt the restored root as a normal agent
    /// process. Answered by `RestoreExecuteReport` when the
    /// restore transaction finishes (the agent stays responsive
    /// meanwhile; see `linux/restore_exec.rs`).
    RestoreExecuteQuery {
        attempt_id: &'a str,
        timeout_secs: u32,
    },
    /// Guest → host: the restore-execution outcome.
    RestoreExecuteReport(RestoreExecuteReport<'a>),
    /// Host → guest: release a container started with [`run_flags::HOLD_EXEC`]
    /// to exec its program once secondary networks are attached. Answered by
    /// `Ack` or `Error`.
    StartExec {
        id: &'a str,
    },
    /// Success, for requests with nothing else to say.
    Ack,
}

/// vsock port of the guest's copy service: one connection per copy.
pub const COPY_PORT: u32 = 1028;

/// vsock port of the host's DNS relay (VM only). The agent sends a lookup
/// the VM's gateway resolver didn't answer as `u16 len | query`, as DNS over
/// TCP frames it, and gets `u16 len | reply` back: one lookup per connection.
pub const DNS_RELAY_PORT: u32 = 1037;

/// vsock port of the host's outbound TCP relay. The agent sends `ip[4] port[2]`
/// for a connection redirected from a container, and the host dials it and
/// relays bytes both ways.
pub const EGRESS_TCP_PORT: u32 = 1038;

/// vsock port of the guest's USB passthrough: one connection per device,
/// `speed u32 | devid u32` then USB/IP (crates/kiri-init/src/linux/usb.rs).
pub const USB_PORT: u32 = 1040;

/// vsock port of the host's relay for a build step's ssh agent socket
/// (`RUN --mount=type=ssh`): one connection per connection the step makes,
/// `<step token, 32 hex digits>\n`, then the agent protocol both ways.
pub const BUILD_SSH_PORT: u32 = 1041;

pub mod layertar;

pub mod copy_op {
    pub const IN: u8 = 1;
    pub const OUT: u8 = 2;
    pub const STAT: u8 = 3;
    /// The next three answer `CopyDone` (or `Error`), then send raw data
    /// until the connection closes.
    /// `docker diff`: lines of `A path`, `C path`, `D path`.
    pub const DIFF: u8 = 4;
    /// `docker export`: the whole filesystem, without mounts, as a tar.
    pub const EXPORT: u8 = 5;
    /// `docker commit`: the writable layer as an OCI layer tar (whiteouts as
    /// `.wh.` files).
    pub const COMMIT: u8 = 6;
    /// `kiri import`: a writable layer brought from another engine, as an
    /// OCI layer tar (whiteouts as `.wh.` files) sent like `IN`'s archive,
    /// becomes the writable layer of a container that is not running and
    /// has none yet. Answers `CopyDone` (or `Error`) once it is in place.
    pub const UPPER: u8 = 7;
    /// A build step's layer: the stopped step container's writable layer
    /// on `layers` (top first), as the tar BuildKit writes for the same
    /// change; `path` lists the step's mount targets, one per line, whose
    /// empty stubs stay out of the layer. Answers `CopyDone` (or `Error`), then the tar as chunks of
    /// `len: u32 LE | bytes`, the empty chunk, then in chunks the same way
    /// the folders the tar leaves out whose mtime the step changed (records
    /// of `len: u32 LE | path | sec: i64 LE | nsec: u32 LE`), the empty
    /// chunk, and `CopyDone` once the whole layer was written or `Error` if
    /// it could not be: a tar cut short is never taken for a layer. An
    /// `Error` text that starts `refused: ` is content the step must not
    /// put in a layer.
    pub const STEP_LAYER: u8 = 8;
    /// A build step's writable folder, its layer sent already with
    /// `STEP_LAYER`, kept as the unpacked layer whose digest is `path`: the
    /// next step on it needs no copy of it from the host. Answers
    /// `CopyDone` or `Error`.
    pub const STEP_ADOPT: u8 = 9;
    /// A layer made in the guest from one it has: `path` is
    /// `<base digest>\n<new digest>`, `layers` the paths of `base` that
    /// `new` does not have, and the delta tar (every folder entry, every new
    /// or changed entry, in tar order) follows as `copy_flags::CHUNKED`
    /// chunks. The guest hard-links every other file of `base` and unpacks
    /// the delta over it, then answers `CopyDone` or `Error`.
    pub const LAYER_DELTA: u8 = 10;
    /// A layer unpacked while it is pulled: `path` is `<blob digest>\n<media
    /// type>`, the blob follows as `copy_flags::CHUNKED` chunks. The guest
    /// checks the blob's digest and unpacks it in the same pass, then
    /// answers `CopyDone` and one line: the tar's digest (diff_id), or
    /// `present` when it had the layer already. The host then sends one
    /// byte, `y` to keep the layer (its diff_id is the config's) or `n` to
    /// drop it, and the guest answers `CopyDone` or `Error`. A layer is
    /// never there unless both digests were right.
    pub const LAYER_UNPACK: u8 = 11;
    /// Extended attributes the layer tar does not carry (BuildKit's keeps
    /// only `security.capability`), set on the guest's unpacked copy of
    /// the layer `path`, as BuildKit's snapshot keeps them: `layers` holds
    /// `<path in the layer>\t<name>\t<value, hex>` lines. Answers
    /// `CopyDone` or `Error`.
    pub const LAYER_XATTRS: u8 = 12;
    /// Commits staged build layers (`+digest`) with a single `syncfs` barrier
    /// and deletes ephemeral builder layers (`-digest`) when a build finishes.
    /// Answers `CopyDone` or `Error`.
    pub const SYNC_LAYERS: u8 = 13;
    /// Adopts an unexported `--no-cache` builder step's `upper` folder directly
    /// into `layers/<digest>` (`id` = step container id, `path` = `<digest>\n<mount_targets>`,
    /// `layers` = lower layers top-first): validates `.wh.` / overlay xattrs,
    /// cleans mount stubs, records `folder_times`, and renames `upper` in place
    /// without reading file bodies or generating a tar stream.
    /// Answers `CopyDone`, `folder_times` chunks, empty chunk, `CopyDone`.
    pub const STEP_ADOPT_EPHEMERAL: u8 = 14;
}

pub mod copy_flags {
    /// `docker cp -a` (`copyUIDGID`): chown unpacked entries to the
    /// container's `Config.User` when one is set (Moby's
    /// `applyTarCopyUserOptions`), sent as `"<path>\0<user>"` in
    /// `CopySpec::path`. Without `-a`, or when `Config.User` is empty, the
    /// archive's header UID/GID are kept.
    pub const KEEP_OWNERS: u32 = 1;
    /// Refuse to replace a directory with a file or the reverse.
    pub const NO_OVERWRITE_DIR_NON_DIR: u32 = 2;
    /// `IN`: the archive comes as chunks, each `len: u32 LE | bytes`, and an
    /// empty one ends it. The guest then knows where it ends without the
    /// host half-closing the connection: Virtualization.framework on an
    /// Intel Mac with macOS 14 passes a half-close on as a full one, and the
    /// guest's answer fails with EPIPE.
    pub const CHUNKED: u32 = 4;
    /// `IN`: the container has `--read-only` (`HostConfig.ReadonlyRootfs`), so
    /// writes outside writable mounts are refused.
    pub const READONLY_ROOTFS: u32 = 8;
    /// `OUT` / `EXPORT`: the guest sends the archive in `<= 64 KiB` chunks
    /// (`len: u32 LE | bytes`, ending with an empty chunk), waiting for a
    /// 1-byte credit ack from the host before sending each chunk, so
    /// `COPY_PORT` is never left unread while the host writes to
    /// `ENGINE_API_PORT` (#874).
    pub const PACED: u32 = 16;
    /// Defer `syncfs` / `fsync` on intermediate build layer installs (`STEP_ADOPT`,
    /// `LAYER_DELTA`, `LAYER_UNPACK`), writing `<hex>.staging` until `SYNC_LAYERS`
    /// flushes the filesystem once and promotes markers to `<hex>.done` before
    /// `images.json` is updated.
    pub const NO_SYNC: u32 = 32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopySpec<'a> {
    pub op: u8,
    pub id: &'a str,
    pub path: &'a str,
    pub flags: u32,
    pub layers: StrList<'a>,
    /// The container's mounts (`source\ttarget\tflags[\t…]`, as in
    /// [`RunSpec::mounts`]). Empty from an older daemon, and empty for
    /// `EXPORT`, `DIFF`, `COMMIT` and `UPPER`.
    pub mounts: StrList<'a>,
}

/// Encodes a `Copy` frame from the sender's side.
pub fn encode_copy<S: AsRef<str>>(out: &mut Vec<u8>, op: u8, id: &str, path: &str, flags: u32, layers: &[S], mounts: &[S]) {
    frame(out, kind::COPY, |o| {
        o.push(op);
        put_str(o, id);
        put_str(o, path);
        put_u32(o, flags);
        StrList::put(o, layers);
        StrList::put(o, mounts);
    });
}

/// One file's metadata, as the file browser needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsEntry<'a> {
    pub name: &'a str,
    /// `st_mode`: type and permission bits.
    pub mode: u32,
    pub size: u64,
    /// Seconds since the Unix epoch.
    pub mtime: i64,
    /// Nanoseconds past `mtime`: same-second rewrites still look changed.
    pub mtime_nsec: u32,
    /// Inode number, unique within the container's filesystems.
    pub ino: u64,
}

fn put_entry(out: &mut Vec<u8>, e: &FsEntry<'_>) {
    put_str(out, e.name);
    put_u32(out, e.mode);
    put_u64(out, e.size);
    put_u64(out, e.mtime as u64);
    put_u32(out, e.mtime_nsec);
    put_u64(out, e.ino);
}

/// Encodes an `FsList` reply from entries.
pub fn encode_fs_list(out: &mut Vec<u8>, entries: &[FsEntry<'_>]) {
    frame(out, kind::FS_LIST, |o| {
        // Cap the reply at MAX_BODY, dropping trailing entries: a directory
        // with thousands of long names would otherwise overflow MAX_FRAME and
        // make the peer lose the whole VM.
        let start = o.len();
        put_u32(o, 0);
        let mut n: u32 = 0;
        for e in entries {
            // Encoded entry: 4+name | mode u32 | size u64 | mtime u64 | nsec u32 | ino u64.
            let entry_len = 4 + e.name.len() + 4 + 8 + 8 + 4 + 8;
            if o.len() - start + entry_len > MAX_BODY {
                break;
            }
            put_entry(o, e);
            n += 1;
        }
        o[start..start + 4].copy_from_slice(&n.to_le_bytes());
    });
}

/// The entries of an `FsList`, without allocating.
pub fn fs_entries<'a>(count: u32, raw: &'a [u8]) -> impl Iterator<Item = FsEntry<'a>> + 'a {
    let mut r = Reader { buf: raw, pos: 0 };
    (0..count).map_while(move |_| read_entry(&mut r).ok())
}

fn read_entry<'a>(r: &mut Reader<'a>) -> Result<FsEntry<'a>, DecodeError> {
    Ok(FsEntry { name: r.str()?, mode: r.u32()?, size: r.u64()?, mtime: r.u64()? as i64, mtime_nsec: r.u32()?, ino: r.u64()? })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecSpec<'a> {
    pub container_id: &'a str,
    pub exec_id: &'a str,
    pub argv: StrList<'a>,
    pub env: StrList<'a>,
    pub cwd: &'a str,
    pub user: &'a str,
    /// `run_flags::TTY` and `run_flags::STDIN` apply.
    pub flags: u32,
    /// As for the container: 0 means Docker's default set.
    pub caps: u64,
    /// The container's `HostOpts` lines; an exec uses `rlimit` and `group`.
    pub opts: StrList<'a>,
}

/// CRIU probe outcome codes (the `state` of a [`CriuProbeReport`]).
/// The agent classifies what it ran; the host additionally applies
/// the checkpoint CRIU version floor and required-capability policy
/// when it consumes a report, so `Ready` from an agent whose version
/// is below the floor is downgraded host-side, never trusted blindly.
pub mod criu_probe_state {
    /// Version parsed, `criu check` passed, advertised capabilities seen.
    pub const READY: u8 = 1;
    /// No trusted CRIU executable exists in the agent's kernel.
    pub const NOT_INSTALLED: u8 = 2;
    /// Parsed version is below the host's security floor.
    pub const VERSION_TOO_OLD: u8 = 3;
    /// `criu check` ran and failed (kernel prerequisites unmet).
    pub const KERNEL_CHECK_FAILED: u8 = 4;
    /// A required build capability could not be established.
    pub const CAPABILITY_MISSING: u8 = 5;
    /// The probe was refused for lack of permission.
    pub const PERMISSION_DENIED: u8 = 6;
    /// A probe command exceeded its bounded timeout (and was killed/reaped).
    pub const TIMED_OUT: u8 = 7;
    /// Probe output did not parse (e.g. no version triple).
    pub const INVALID_OUTPUT: u8 = 8;
    /// A probe command failed to execute or exited unexpectedly.
    pub const EXECUTION_ERROR: u8 = 9;
    /// CRIU cannot be probed in this agent's environment at all.
    pub const UNSUPPORTED_PLATFORM: u8 = 10;
}

/// CRIU probe fact flags (the `flags` of a [`CriuProbeReport`]). A set
/// flag means the agent *established* the fact in its kernel; an
/// absent flag means not established (failed, unprobed, or unknown) —
/// consumers must fail closed on required facts, never read absence
/// as support.
pub mod criu_probe_flags {
    /// `criu check` passed.
    pub const CHECK_PASSED: u32 = 1 << 0;
    /// `criu dump --help` advertises `--external` mappings.
    pub const EXTERNAL_MOUNTS: u32 = 1 << 1;
    /// `criu restore --help` advertises `--inherit-fd`.
    pub const INHERIT_FD: u32 = 1 << 2;
    /// The default (ptrace-seize) dump collection exists in this build.
    pub const PTRACE_COLLECTION: u32 = 1 << 3;
    /// `criu dump --help` advertises `--freeze-cgroup`.
    pub const FREEZE_CGROUP_COLLECTION: u32 = 1 << 4;
    /// `criu check` passed, which validates the checkpoint/restore
    /// kernel features it tests (modelled as this kernel fact).
    pub const KERNEL_CHECKPOINT_RESTORE: u32 = 1 << 5;
    /// A cgroup v2 hierarchy is present (`cgroup.controllers` exists).
    pub const CGROUP_V2: u32 = 1 << 6;
    /// The build advertises libnftables support (optional feature:
    /// absence is a warning, never a capability proof either way).
    pub const LIBNFTABLES: u32 = 1 << 7;
}

/// One CRIU capability probe report, borrowed form (decoded frames).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CriuProbeReport<'a> {
    /// One of [`criu_probe_state`].
    pub state: u8,
    /// Parsed version triple; meaningful only with `has_version`.
    pub version: [u32; 3],
    pub has_version: bool,
    /// Established facts, [`criu_probe_flags`].
    pub flags: u32,
    /// `uname -r` of the agent's kernel (bounded by the sender).
    pub kernel_release: &'a str,
    /// Machine architecture of the agent (`x86_64`, `aarch64`, …).
    pub architecture: &'a str,
    /// Bounded warning lines from the probe commands (sanitized).
    pub warnings: StrList<'a>,
    /// One bounded human-readable detail line (sanitized).
    pub detail: &'a str,
}

impl CriuProbeReport<'_> {
    /// Copies this borrowed report into owned storage (the form
    /// long-lived consumers keep after the frame buffer is reused).
    pub fn to_owned(&self) -> CriuProbeReportOwned {
        CriuProbeReportOwned {
            state: self.state,
            version: self.version,
            has_version: self.has_version,
            flags: self.flags,
            kernel_release: String::from(self.kernel_release),
            architecture: String::from(self.architecture),
            warnings: self.warnings.iter().map(String::from).collect(),
            detail: String::from(self.detail),
        }
    }
}

/// Owned [`CriuProbeReport`]: what the agent builds and what the
/// host keeps after decoding. Strings are bounded by construction
/// at the producer and re-bounded at decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriuProbeReportOwned {
    pub state: u8,
    /// `[major, minor, patch]` when `has_version`.
    pub version: [u32; 3],
    pub has_version: bool,
    pub flags: u32,
    pub kernel_release: String,
    pub architecture: String,
    pub warnings: Vec<String>,
    pub detail: String,
}

/// Checkpoint preflight/capture outcome codes (the `state` fields of
/// [`CheckpointFactsReport`]/[`CheckpointCaptureReport`]).
pub mod checkpoint_state {
    /// Facts gathered / capture completed and original tree verified resumed.
    pub const OK: u8 = 0;
    /// The container root is not the process the caller pinned (identity
    /// changed, exited, or not agent-owned): nothing was stopped.
    pub const IDENTITY_CHANGED: u8 = 1;
    /// No such live container process in the agent.
    pub const NOT_FOUND: u8 = 2;
    /// CRIU dump failed, timed out, or was killed (tree resumed if stopped).
    pub const CRIU_FAILED: u8 = 3;
    /// Writable-layer snapshot or etc-payload copy failed (tree resumed).
    pub const SNAPSHOT_FAILED: u8 = 4;
    /// The original tree could not be verified running afterwards. Fatal:
    /// the host must never report success or health for this container.
    pub const RESUME_FAILED: u8 = 5;
    /// The capture exceeded its agent-side timeout (tree resumed).
    pub const TIMED_OUT: u8 = 6;
    /// Any other agent-side failure (missing binaries, I/O).
    pub const INTERNAL: u8 = 7;
}

/// Per-namespace ownership codes in checkpoint facts (order: pid, net,
/// ipc, mnt, uts, cgroup, user), proven by inode comparison in the agent.
pub mod checkpoint_ns {
    pub const OWN: u8 = 0;
    /// Shares the inode with another container's root process.
    pub const SHARED: u8 = 1;
    /// Same inode as the agent's own namespace (the host's).
    pub const HOST: u8 = 2;
    /// Not established.
    pub const UNKNOWN: u8 = 3;
}

/// Checkpoint facts mount-classification flags (the `mount_flags` of a
/// [`CheckpointFactsReport`]).
pub mod checkpoint_mounts {
    /// A mount that is neither the root overlay, a runtime mount
    /// (proc/sysfs/tmpfs/devpts/cgroup), nor a Kiri-managed `/etc` file.
    pub const BIND: u32 = 1 << 0;
    /// Runtime-created tmpfs mounts (`/dev/shm`, `/run`) are present.
    pub const RUNTIME_TMPFS: u32 = 1 << 1;
    /// A mount the classifier could not place.
    pub const UNKNOWN: u32 = 1 << 2;
    /// `/etc/hostname` is bound from the Kiri runtime dir.
    pub const ETC_HOSTNAME: u32 = 1 << 3;
    /// `/etc/hosts` is bound from the Kiri runtime dir.
    pub const ETC_HOSTS: u32 = 1 << 4;
    /// `/etc/resolv.conf` is bound from the Kiri runtime dir.
    pub const ETC_RESOLV: u32 = 1 << 5;
    /// The upperdir pre-scan found a socket (tar cannot represent it).
    pub const UPPER_SOCKET: u32 = 1 << 6;
    /// The container has no upperdir (read-only rootfs shape).
    pub const UPPER_MISSING: u32 = 1 << 7;
}

/// Stdio kinds in checkpoint facts (`stdin_kind`/`stdout_kind`/`stderr_kind`).
pub mod checkpoint_stdio {
    pub const DEV_NULL: u8 = 0;
    pub const PIPE: u8 = 1;
    pub const TTY: u8 = 2;
    pub const OTHER: u8 = 3;
    /// The fd is closed/absent.
    pub const ABSENT: u8 = 4;
    /// The fd's identity could not be proven (vanished, unreadable, or
    /// inconsistent sampled link). Distinct from ABSENT/OTHER so a
    /// consumer fails closed instead of treating unknown as safe.
    pub const UNKNOWN: u8 = 5;
}

/// Presence bits for the stopped-window security facts appended to a
/// [`CheckpointCaptureReport`]: a field is on the wire iff its bit is set.
pub mod checkpoint_sec {
    pub const UID: u32 = 1 << 0;
    pub const GID: u32 = 1 << 1;
    pub const GROUPS: u32 = 1 << 2;
    pub const CAP_EFF: u32 = 1 << 3;
    pub const CAP_PRM: u32 = 1 << 4;
    pub const CAP_INH: u32 = 1 << 5;
    pub const CAP_BND: u32 = 1 << 6;
    pub const CAP_AMB: u32 = 1 << 7;
    pub const NO_NEW_PRIVS: u32 = 1 << 8;
    pub const SECCOMP_MODE: u32 = 1 << 9;
    pub const SECCOMP_FILTERS: u32 = 1 << 10;
    pub const APPARMOR: u32 = 1 << 11;
    pub const SELINUX: u32 = 1 << 12;
    pub const ALL: u32 = (1 << 13) - 1;
    /// Seccomp mode codes (status `Seccomp:` value).
    pub const SECCOMP_DISABLED: u8 = 0;
    pub const SECCOMP_STRICT: u8 = 1;
    pub const SECCOMP_FILTER: u8 = 2;
}

/// Established-TCP tri-state in a capture report's stopped-window facts.
pub mod checkpoint_tcp {
    pub const UNKNOWN: u8 = 0;
    pub const PRESENT: u8 = 1;
    pub const ABSENT_PROVEN: u8 = 2;
}

/// File-lock tri-state sampled in the stopped window (protocol 19):
/// the agent's complete FD-inventory × global `/proc/locks` proof
/// (M2.19 §3.1). `PRESENT` means a lock on an inventoried inode was
/// observed; `ABSENT_PROVEN` means the proof completed with no match;
/// `UNKNOWN` is every incomplete/error case (fail closed).
pub mod checkpoint_lock {
    pub const UNKNOWN: u8 = 0;
    pub const PRESENT: u8 = 1;
    pub const ABSENT_PROVEN: u8 = 2;
}

/// Restore-preparation descriptor/report codes (protocol 19, kinds
/// 99–102). The descriptor carries *facts extracted by the daemon
/// from its strictly validated v2 manifest* — never payload bytes,
/// never argv/env or other secret-bearing spec values — bound to
/// the exact manifest bytes by `manifest_sha256_hex`, which the
/// agent re-verifies against `manifest.json` in the shared registry
/// before trusting any fact. The agent recomputes eligibility from
/// these facts (the persisted verdict boolean is never sent) and
/// independently re-verifies every payload checksum on disk.
pub mod restore_prep {
    // Namespace ownership codes (descriptor facts).
    pub const NS_OWN: u8 = 0;
    pub const NS_SHARED: u8 = 1;
    pub const NS_HOST: u8 = 2;
    pub const NS_JOINED: u8 = 3;
    pub const NS_UNKNOWN: u8 = 4;
    // Explicit configured network mode codes.
    pub const NET_NONE: u8 = 0;
    pub const NET_BRIDGE: u8 = 1;
    pub const NET_HOST: u8 = 2;
    pub const NET_CONTAINER: u8 = 3;
    pub const NET_CUSTOM: u8 = 4;
    pub const NET_OTHER: u8 = 5;
    // Stream/stdin kinds (manifest stdio facts).
    pub const STREAM_DEV_NULL: u8 = 0;
    pub const STREAM_PIPE: u8 = 1;
    pub const STREAM_TTY: u8 = 2;
    pub const STREAM_OTHER: u8 = 3;
    pub const STREAM_CLOSED: u8 = 4;
    pub const STREAM_UNKNOWN: u8 = 5;
    pub const STREAM_UNSUPPORTED: u8 = 6;
    // Optional network-shape facts present-bits in the descriptor.
    pub const SHAPE_INTERFACE_COUNT: u32 = 1 << 0;
    pub const SHAPE_LOOPBACK_ONLY: u32 = 1 << 1;
    /// `destination_spec.init` tri-state.
    pub const INIT_ABSENT: u8 = 0;
    pub const INIT_FALSE: u8 = 1;
    pub const INIT_TRUE: u8 = 2;
    // Transaction stages (report `stage` on failure).
    pub const STAGE_NONE: u8 = 0;
    pub const STAGE_VALIDATE: u8 = 1;
    pub const STAGE_STAGE_COPY: u8 = 2;
    pub const STAGE_VERIFY: u8 = 3;
    pub const STAGE_LAYERS: u8 = 4;
    pub const STAGE_EXTRACT: u8 = 5;
    pub const STAGE_MOUNT: u8 = 6;
    pub const STAGE_ETC: u8 = 7;
    pub const STAGE_CGROUP: u8 = 8;
    pub const STAGE_PIPES: u8 = 9;
    pub const STAGE_GUARDIAN: u8 = 10;
    pub const STAGE_COMMIT: u8 = 11;
    pub const STAGE_MAX: u8 = 11;
    // Restore-execution stages (M2.20, protocol 20).
    pub const STAGE_EXEC_SPAWN: u8 = 12;
    pub const STAGE_EXEC_RPC: u8 = 13;
    pub const STAGE_EXEC_POST_RESTORE: u8 = 14;
    pub const STAGE_EXEC_PRE_RESUME: u8 = 15;
    pub const STAGE_EXEC_CRIU_EXIT: u8 = 16;
    pub const STAGE_EXEC_COMMIT: u8 = 17;
    pub const STAGE_EXEC_MAX: u8 = 17;
    // Stable structured error codes (report `error_code`; "" = ok).
    pub const ERR_FORMAT_UNSUPPORTED: &str = "restore_format_unsupported";
    pub const ERR_ARTIFACT_MISSING: &str = "restore_artifact_missing";
    pub const ERR_ARTIFACT_CORRUPT: &str = "restore_artifact_corrupt";
    pub const ERR_PROVENANCE_MISMATCH: &str = "restore_provenance_mismatch";
    pub const ERR_INELIGIBLE: &str = "restore_ineligible";
    pub const ERR_IMAGE_MISMATCH: &str = "restore_image_mismatch";
    pub const ERR_UNSUPPORTED_HOST: &str = "restore_unsupported_host";
    pub const ERR_PREPARATION_FAILED: &str = "restore_preparation_failed";
    /// CRIU restore execution failed (M2.20): the stage field says
    /// where; the workload was terminated and proven gone before
    /// this outcome (or `degraded` says cleanup is incomplete).
    pub const ERR_EXECUTION_FAILED: &str = "restore_execution_failed";
    pub const ERR_EXECUTION_TIMEOUT: &str = "restore_timeout";
    // Descriptor bounds (decoding enforces them).
    pub const MAX_FILES: usize = 4096;
    pub const MAX_LAYERS: usize = 64;
    pub const MAX_ID_LEN: usize = 128;
    pub const MAX_PATH_LEN: usize = 512;
    pub const MAX_REGISTRY_ROOT_LEN: usize = 1024;
    pub const MAX_DETAIL_LEN: usize = 512;
}

/// One checkpoint preflight report, borrowed form (decoded frames).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointFactsReport<'a> {
    /// One of [`checkpoint_state`].
    pub state: u8,
    /// Host-kernel pid of the container root process (agent kernel).
    pub root_pid: u32,
    /// `/proc` starttime (field 22) of the root: pid-reuse evidence.
    pub root_starttime: u64,
    /// Parent pid of the root (the agent, for a container root).
    pub root_ppid: u32,
    /// Processes in the root's tree right now (census).
    pub tree_count: u32,
    /// Agent processes owned as execs of this container, still live.
    pub exec_count: u32,
    /// `/proc` state char of the root (`R`, `S`, `T`, …) as a byte.
    pub root_state: u8,
    /// The container runs on a TTY.
    pub tty: bool,
    /// Per-namespace ownership codes, [`checkpoint_ns`], in pid, net,
    /// ipc, mnt, uts, cgroup, user order.
    pub ns_codes: [u8; 7],
    /// Mount classification, [`checkpoint_mounts`].
    pub mount_flags: u32,
    /// Apparent bytes of regular files in the upperdir pre-scan.
    pub upper_size: u64,
    /// Entries in the upperdir pre-scan.
    pub upper_files: u32,
    /// Sizes of the Kiri-managed etc payloads (hostname, hosts,
    /// resolv.conf); 0 when missing.
    pub etc_sizes: [u64; 3],
    pub stdin_kind: u8,
    pub stdout_kind: u8,
    pub stderr_kind: u8,
    /// Root process `comm` (bounded).
    pub comm: &'a str,
    /// Bounded human-readable detail (never secrets in v1: counts/paths
    /// inside the agent only).
    pub detail: &'a str,
}

/// Owned [`CheckpointFactsReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointFactsReportOwned {
    pub state: u8,
    pub root_pid: u32,
    pub root_starttime: u64,
    pub root_ppid: u32,
    pub tree_count: u32,
    pub exec_count: u32,
    pub root_state: u8,
    pub tty: bool,
    pub ns_codes: [u8; 7],
    pub mount_flags: u32,
    pub upper_size: u64,
    pub upper_files: u32,
    pub etc_sizes: [u64; 3],
    pub stdin_kind: u8,
    pub stdout_kind: u8,
    pub stderr_kind: u8,
    pub comm: String,
    pub detail: String,
}

impl CheckpointFactsReport<'_> {
    pub fn to_owned(&self) -> CheckpointFactsReportOwned {
        CheckpointFactsReportOwned {
            state: self.state,
            root_pid: self.root_pid,
            root_starttime: self.root_starttime,
            root_ppid: self.root_ppid,
            tree_count: self.tree_count,
            exec_count: self.exec_count,
            root_state: self.root_state,
            tty: self.tty,
            ns_codes: self.ns_codes,
            mount_flags: self.mount_flags,
            upper_size: self.upper_size,
            upper_files: self.upper_files,
            etc_sizes: self.etc_sizes,
            stdin_kind: self.stdin_kind,
            stdout_kind: self.stdout_kind,
            stderr_kind: self.stderr_kind,
            comm: String::from(self.comm),
            detail: String::from(self.detail),
        }
    }
}

/// One checkpoint capture report, borrowed form (decoded frames).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointCaptureReport<'a> {
    /// One of [`checkpoint_state`].
    pub state: u8,
    /// The original tree was verified running again (root identity +
    /// no stopped tasks). False is fatal host-side.
    pub resumed: bool,
    pub root_pid: u32,
    pub root_starttime: u64,
    /// Tree census count at dump time.
    pub tree_count: u32,
    pub criu_file_count: u32,
    pub criu_total_bytes: u64,
    pub upper_size: u64,
    pub upper_files: u32,
    /// Staged inventory: `path␉size` lines, artifact-relative
    /// (`criu/…`, `rootfs/upper.tar`, `external/…`).
    pub inventory: StrList<'a>,
    pub detail: &'a str,
    // Stopped-window sampled facts (protocol 18), appended on the wire.
    pub sampled_stdin_kind: u8,
    pub sampled_stdout_kind: u8,
    pub sampled_stderr_kind: u8,
    pub stdin_inode: u64,
    pub stdout_inode: u64,
    pub stderr_inode: u64,
    pub sec_present: u32,
    pub sec_uid: u32,
    pub sec_gid: u32,
    pub sec_groups: StrList<'a>,
    pub sec_cap_eff: u64,
    pub sec_cap_prm: u64,
    pub sec_cap_inh: u64,
    pub sec_cap_bnd: u64,
    pub sec_cap_amb: u64,
    pub sec_no_new_privs: bool,
    pub sec_seccomp_mode: u8,
    pub sec_seccomp_filters: u32,
    pub apparmor_label: &'a str,
    pub selinux_label: &'a str,
    pub net_present: u8,
    pub net_interface_count: u32,
    pub net_loopback_only: bool,
    pub established_tcp: u8,
    /// `checkpoint_lock` code (protocol 19, appended on the wire).
    pub lock_absence: u8,
}

/// Owned [`CheckpointCaptureReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointCaptureReportOwned {
    pub state: u8,
    pub resumed: bool,
    pub root_pid: u32,
    pub root_starttime: u64,
    pub tree_count: u32,
    pub criu_file_count: u32,
    pub criu_total_bytes: u64,
    pub upper_size: u64,
    pub upper_files: u32,
    /// Decoded inventory lines (`path␉size`).
    pub inventory: Vec<String>,
    pub detail: String,
    // Stopped-window sampled facts (protocol 18). Kinds are
    // `checkpoint_stdio` codes; inodes are 0 when none was proven.
    // Security fields are `None` when unproven (missing/malformed/
    // permission-denied /proc data) — never zero-filled defaults.
    pub sampled_stdin_kind: u8,
    pub sampled_stdout_kind: u8,
    pub sampled_stderr_kind: u8,
    pub stdin_inode: u64,
    pub stdout_inode: u64,
    pub stderr_inode: u64,
    pub sec_uid: Option<u32>,
    pub sec_gid: Option<u32>,
    pub sec_groups: Option<Vec<u32>>,
    pub sec_cap_eff: Option<u64>,
    pub sec_cap_prm: Option<u64>,
    pub sec_cap_inh: Option<u64>,
    pub sec_cap_bnd: Option<u64>,
    pub sec_cap_amb: Option<u64>,
    pub sec_no_new_privs: Option<bool>,
    /// `checkpoint_sec::SECCOMP_*` code when proven.
    pub sec_seccomp_mode: Option<u8>,
    pub sec_seccomp_filters: Option<u32>,
    /// `None` = unknown; `Some("")` = known unconfined/none.
    pub apparmor_label: Option<String>,
    pub selinux_label: Option<String>,
    pub net_interface_count: Option<u32>,
    pub net_loopback_only: Option<bool>,
    /// `checkpoint_tcp` code.
    pub established_tcp: u8,
    /// `checkpoint_lock` code: stopped-window lock-absence proof
    /// outcome (protocol 19). `UNKNOWN` unless the complete proof ran.
    pub lock_absence: u8,
}

impl CheckpointCaptureReport<'_> {
    pub fn to_owned(&self) -> CheckpointCaptureReportOwned {
        let has = |bit: u32| self.sec_present & bit != 0;
        CheckpointCaptureReportOwned {
            state: self.state,
            resumed: self.resumed,
            root_pid: self.root_pid,
            root_starttime: self.root_starttime,
            tree_count: self.tree_count,
            criu_file_count: self.criu_file_count,
            criu_total_bytes: self.criu_total_bytes,
            upper_size: self.upper_size,
            upper_files: self.upper_files,
            inventory: self.inventory.iter().map(String::from).collect(),
            detail: String::from(self.detail),
            sampled_stdin_kind: self.sampled_stdin_kind,
            sampled_stdout_kind: self.sampled_stdout_kind,
            sampled_stderr_kind: self.sampled_stderr_kind,
            stdin_inode: self.stdin_inode,
            stdout_inode: self.stdout_inode,
            stderr_inode: self.stderr_inode,
            sec_uid: has(checkpoint_sec::UID).then_some(self.sec_uid),
            sec_gid: has(checkpoint_sec::GID).then_some(self.sec_gid),
            sec_groups: has(checkpoint_sec::GROUPS).then(|| {
                self.sec_groups
                    .iter()
                    .map(|g| g.parse().unwrap_or(0))
                    .collect()
            }),
            sec_cap_eff: has(checkpoint_sec::CAP_EFF).then_some(self.sec_cap_eff),
            sec_cap_prm: has(checkpoint_sec::CAP_PRM).then_some(self.sec_cap_prm),
            sec_cap_inh: has(checkpoint_sec::CAP_INH).then_some(self.sec_cap_inh),
            sec_cap_bnd: has(checkpoint_sec::CAP_BND).then_some(self.sec_cap_bnd),
            sec_cap_amb: has(checkpoint_sec::CAP_AMB).then_some(self.sec_cap_amb),
            sec_no_new_privs: has(checkpoint_sec::NO_NEW_PRIVS)
                .then_some(self.sec_no_new_privs),
            sec_seccomp_mode: has(checkpoint_sec::SECCOMP_MODE)
                .then_some(self.sec_seccomp_mode),
            sec_seccomp_filters: has(checkpoint_sec::SECCOMP_FILTERS)
                .then_some(self.sec_seccomp_filters),
            apparmor_label: has(checkpoint_sec::APPARMOR)
                .then(|| String::from(self.apparmor_label)),
            selinux_label: has(checkpoint_sec::SELINUX)
                .then(|| String::from(self.selinux_label)),
            net_interface_count: (self.net_present & 1 != 0)
                .then_some(self.net_interface_count),
            net_loopback_only: (self.net_present & 2 != 0)
                .then_some(self.net_loopback_only),
            established_tcp: self.established_tcp,
            lock_absence: self.lock_absence,
        }
    }
}

/// One CRIU image inventory entry in a restore-preparation
/// descriptor (owned form): artifact-relative path under `criu/`,
/// exact size, bare lowercase sha256 hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePrepareFileOwned {
    pub path: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
}

/// One checksummed payload in a preparation descriptor (owned
/// form): the upper archive and the three `/etc` payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePreparePayloadOwned {
    pub path: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
}

/// The restore-preparation request descriptor (owned form), built by
/// the daemon from its strictly validated v2 manifest under an
/// artifact lease and bound to the exact manifest bytes by
/// `manifest_sha256_hex`. Facts only: no payload bytes, no argv/env
/// or other secret-bearing spec values, and no persisted eligibility
/// boolean (the agent recomputes from these facts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePrepareRequestOwned {
    pub checkpoint_id: String,
    pub new_container_id: String,
    /// Per-attempt token generated by the daemon; the agent's
    /// preparation record is keyed by it (discard addresses it).
    pub attempt_id: String,
    pub timeout_secs: u32,
    /// Absolute registry root the daemon verified the artifact
    /// under; empty means the agent derives `<data>/checkpoints`.
    pub registry_root: String,
    /// The daemon instance the agent must match provenance against.
    pub expected_origin_instance_id: String,
    /// `origin_instance_id` recorded in the manifest (descriptor).
    pub manifest_origin_instance_id: String,
    /// Bare lowercase sha256 hex of the exact `manifest.json` bytes.
    pub manifest_sha256_hex: String,
    pub kernel_release: String,
    pub architecture: String,
    /// `restore_prep` cgroup-mode fact is carried as the manifest's
    /// enum string instead: "v2" is the only eligible value.
    pub cgroup_mode: String,
    pub criu_version: String,
    pub format_version: u32,
    pub ns_pid: u8,
    pub ns_net: u8,
    pub ns_ipc: u8,
    pub net_mode: u8,
    pub net_shape_ns: u8,
    /// `restore_prep::SHAPE_*` present-bits for the two Option facts.
    pub shape_present: u32,
    pub interface_count: u32,
    pub loopback_only: bool,
    /// `checkpoint_tcp` code.
    pub established_tcp: u8,
    pub stdin_kind: u8,
    pub stdin_pipe_inode: u64,
    pub stdout_kind: u8,
    pub stdout_pipe_inode: u64,
    pub stderr_kind: u8,
    pub stderr_pipe_inode: u64,
    pub tty: bool,
    /// Presence bits for the 13 security facts (`checkpoint_sec`
    /// bit meanings): eligibility needs every bit set, recomputed
    /// by the agent from this mask.
    pub sec_present: u32,
    /// `checkpoint_lock` code recorded at capture.
    pub file_locks: u8,
    pub privileged: bool,
    pub dest_init: u8,
    pub has_bind_mount: bool,
    pub has_volume: bool,
    pub has_device: bool,
    pub has_init_resource: bool,
    pub has_tty_resource: bool,
    pub limits: Limits,
    pub criu_files: Vec<RestorePrepareFileOwned>,
    pub upper: RestorePreparePayloadOwned,
    /// `[hostname, hosts, resolv.conf]` payloads, in that order.
    pub etc: [RestorePreparePayloadOwned; 3],
    /// Ordered lower-layer digests (`sha256:<hex>` or bare hex).
    pub layer_digests: Vec<String>,
    // ---- appended in protocol 20 (M2.20) ---------------------------
    // Recorded security-context *values* (the `sec_present` mask
    // above says which are proven). Adoption verifies the restored
    // process against these exactly; `None` = unproven at capture.
    pub sec_uid: Option<u32>,
    pub sec_gid: Option<u32>,
    pub sec_groups: Option<Vec<u32>>,
    pub sec_cap_eff: Option<u64>,
    pub sec_cap_prm: Option<u64>,
    pub sec_cap_inh: Option<u64>,
    pub sec_cap_bnd: Option<u64>,
    pub sec_cap_amb: Option<u64>,
    pub sec_no_new_privs: Option<bool>,
    /// `checkpoint_sec::SECCOMP_*` code when proven.
    pub sec_seccomp_mode: Option<u8>,
    pub sec_seccomp_filters: Option<u32>,
    /// `None` = unknown; `Some("")` = proven none (protocol-19 LSM
    /// semantics: proven unconfined or proven not-enabled).
    pub apparmor_label: Option<String>,
    pub selinux_label: Option<String>,
    /// CRIU external-mount labels of the three managed `/etc`
    /// resources, in [hostname, hosts, resolv.conf] order, exactly
    /// as recorded at capture. These are identifiers for the CRIU
    /// `mnt[<label>]:<path>` mapping only — never host paths; the
    /// paths are agent-chosen staged payloads.
    pub ext_labels: [String; 3],
    /// Artifact-required CRIU restore capability tokens (capture
    /// facts). Restore validates the *live host probe* against
    /// these; they are never treated as the host's capabilities.
    pub required_criu_caps: Vec<String>,
}

/// Borrowed restore-preparation request (decoded frames). The file
/// inventory rides as a `StrList` of `path␉size␉sha256hex` lines
/// (the capture-inventory convention), keeping `Msg: Copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestorePrepareRequest<'a> {
    pub checkpoint_id: &'a str,
    pub new_container_id: &'a str,
    pub attempt_id: &'a str,
    pub timeout_secs: u32,
    pub registry_root: &'a str,
    pub expected_origin_instance_id: &'a str,
    pub manifest_origin_instance_id: &'a str,
    pub manifest_sha256_hex: &'a str,
    pub kernel_release: &'a str,
    pub architecture: &'a str,
    pub cgroup_mode: &'a str,
    pub criu_version: &'a str,
    pub format_version: u32,
    pub ns_pid: u8,
    pub ns_net: u8,
    pub ns_ipc: u8,
    pub net_mode: u8,
    pub net_shape_ns: u8,
    pub shape_present: u32,
    pub interface_count: u32,
    pub loopback_only: bool,
    pub established_tcp: u8,
    pub stdin_kind: u8,
    pub stdin_pipe_inode: u64,
    pub stdout_kind: u8,
    pub stdout_pipe_inode: u64,
    pub stderr_kind: u8,
    pub stderr_pipe_inode: u64,
    pub tty: bool,
    pub sec_present: u32,
    pub file_locks: u8,
    pub privileged: bool,
    pub dest_init: u8,
    pub has_bind_mount: bool,
    pub has_volume: bool,
    pub has_device: bool,
    pub has_init_resource: bool,
    pub has_tty_resource: bool,
    pub limits: Limits,
    /// `path␉size␉sha256hex` lines.
    pub criu_files: StrList<'a>,
    pub upper_path: &'a str,
    pub upper_size: u64,
    pub upper_sha256_hex: &'a str,
    pub etc_paths: [&'a str; 3],
    pub etc_sizes: [u64; 3],
    pub etc_sha256_hex: [&'a str; 3],
    pub layer_digests: StrList<'a>,
    // ---- appended in protocol 20 (M2.20) ---------------------------
    // Security values in `sec_present` bit order (zero/absent when
    // the bit is clear); `sec_groups` rides as decimal strings.
    pub sec_uid: u32,
    pub sec_gid: u32,
    pub sec_groups: StrList<'a>,
    pub sec_cap_eff: u64,
    pub sec_cap_prm: u64,
    pub sec_cap_inh: u64,
    pub sec_cap_bnd: u64,
    pub sec_cap_amb: u64,
    pub sec_no_new_privs: bool,
    pub sec_seccomp_mode: u8,
    pub sec_seccomp_filters: u32,
    pub apparmor_label: &'a str,
    pub selinux_label: &'a str,
    /// CRIU external labels [hostname, hosts, resolv.conf].
    pub ext_labels: [&'a str; 3],
    /// Artifact-required CRIU restore capability tokens.
    pub required_criu_caps: StrList<'a>,
}

/// One parsed `path␉size␉sha256hex` inventory line; `None` when
/// malformed (decoding already rejects malformed lines, so the
/// agent-side reparse is defense in depth).
fn parse_prepare_file_line(line: &str) -> Option<(String, u64, String)> {
    let mut parts = line.split('\t');
    let path = parts.next()?;
    let size: u64 = parts.next()?.parse().ok()?;
    let hash = parts.next()?;
    if parts.next().is_some() || path.is_empty() || !is_sha256_hex(hash) {
        return None;
    }
    Some((String::from(path), size, String::from(hash)))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl RestorePrepareRequest<'_> {
    pub fn to_owned(&self) -> RestorePrepareRequestOwned {
        RestorePrepareRequestOwned {
            checkpoint_id: String::from(self.checkpoint_id),
            new_container_id: String::from(self.new_container_id),
            attempt_id: String::from(self.attempt_id),
            timeout_secs: self.timeout_secs,
            registry_root: String::from(self.registry_root),
            expected_origin_instance_id: String::from(self.expected_origin_instance_id),
            manifest_origin_instance_id: String::from(self.manifest_origin_instance_id),
            manifest_sha256_hex: String::from(self.manifest_sha256_hex),
            kernel_release: String::from(self.kernel_release),
            architecture: String::from(self.architecture),
            cgroup_mode: String::from(self.cgroup_mode),
            criu_version: String::from(self.criu_version),
            format_version: self.format_version,
            ns_pid: self.ns_pid,
            ns_net: self.ns_net,
            ns_ipc: self.ns_ipc,
            net_mode: self.net_mode,
            net_shape_ns: self.net_shape_ns,
            shape_present: self.shape_present,
            interface_count: self.interface_count,
            loopback_only: self.loopback_only,
            established_tcp: self.established_tcp,
            stdin_kind: self.stdin_kind,
            stdin_pipe_inode: self.stdin_pipe_inode,
            stdout_kind: self.stdout_kind,
            stdout_pipe_inode: self.stdout_pipe_inode,
            stderr_kind: self.stderr_kind,
            stderr_pipe_inode: self.stderr_pipe_inode,
            tty: self.tty,
            sec_present: self.sec_present,
            file_locks: self.file_locks,
            privileged: self.privileged,
            dest_init: self.dest_init,
            has_bind_mount: self.has_bind_mount,
            has_volume: self.has_volume,
            has_device: self.has_device,
            has_init_resource: self.has_init_resource,
            has_tty_resource: self.has_tty_resource,
            limits: self.limits,
            criu_files: self
                .criu_files
                .iter()
                .filter_map(parse_prepare_file_line)
                .map(|(path, size_bytes, sha256_hex)| RestorePrepareFileOwned {
                    path,
                    size_bytes,
                    sha256_hex,
                })
                .collect(),
            upper: RestorePreparePayloadOwned {
                path: String::from(self.upper_path),
                size_bytes: self.upper_size,
                sha256_hex: String::from(self.upper_sha256_hex),
            },
            etc: [
                RestorePreparePayloadOwned {
                    path: String::from(self.etc_paths[0]),
                    size_bytes: self.etc_sizes[0],
                    sha256_hex: String::from(self.etc_sha256_hex[0]),
                },
                RestorePreparePayloadOwned {
                    path: String::from(self.etc_paths[1]),
                    size_bytes: self.etc_sizes[1],
                    sha256_hex: String::from(self.etc_sha256_hex[1]),
                },
                RestorePreparePayloadOwned {
                    path: String::from(self.etc_paths[2]),
                    size_bytes: self.etc_sizes[2],
                    sha256_hex: String::from(self.etc_sha256_hex[2]),
                },
            ],
            layer_digests: self.layer_digests.iter().map(String::from).collect(),
            sec_uid: (self.sec_present & checkpoint_sec::UID != 0).then_some(self.sec_uid),
            sec_gid: (self.sec_present & checkpoint_sec::GID != 0).then_some(self.sec_gid),
            sec_groups: (self.sec_present & checkpoint_sec::GROUPS != 0).then(|| {
                self.sec_groups
                    .iter()
                    .filter_map(|g| g.parse().ok())
                    .collect()
            }),
            sec_cap_eff: (self.sec_present & checkpoint_sec::CAP_EFF != 0).then_some(self.sec_cap_eff),
            sec_cap_prm: (self.sec_present & checkpoint_sec::CAP_PRM != 0).then_some(self.sec_cap_prm),
            sec_cap_inh: (self.sec_present & checkpoint_sec::CAP_INH != 0).then_some(self.sec_cap_inh),
            sec_cap_bnd: (self.sec_present & checkpoint_sec::CAP_BND != 0).then_some(self.sec_cap_bnd),
            sec_cap_amb: (self.sec_present & checkpoint_sec::CAP_AMB != 0).then_some(self.sec_cap_amb),
            sec_no_new_privs: (self.sec_present & checkpoint_sec::NO_NEW_PRIVS != 0)
                .then_some(self.sec_no_new_privs),
            sec_seccomp_mode: (self.sec_present & checkpoint_sec::SECCOMP_MODE != 0)
                .then_some(self.sec_seccomp_mode),
            sec_seccomp_filters: (self.sec_present & checkpoint_sec::SECCOMP_FILTERS != 0)
                .then_some(self.sec_seccomp_filters),
            apparmor_label: (self.sec_present & checkpoint_sec::APPARMOR != 0)
                .then(|| String::from(self.apparmor_label)),
            selinux_label: (self.sec_present & checkpoint_sec::SELINUX != 0)
                .then(|| String::from(self.selinux_label)),
            ext_labels: [
                String::from(self.ext_labels[0]),
                String::from(self.ext_labels[1]),
                String::from(self.ext_labels[2]),
            ],
            required_criu_caps: self.required_criu_caps.iter().map(String::from).collect(),
        }
    }
}

/// Restore-preparation outcome (owned form): identity/fact summary
/// only — never payloads or workload values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePrepareReportOwned {
    pub ok: bool,
    /// One of the `restore_prep::ERR_*` codes; "" when `ok`.
    pub error_code: String,
    /// One of the `restore_prep::STAGE_*` codes (failure stage).
    pub stage: u8,
    /// Stable eligibility reason code on ineligibility (e.g.
    /// `file_locks_unknown`); "" otherwise. Codes only, no values.
    pub reason_code: String,
    pub detail: String,
    /// Cleanup/rollback did not fully succeed; state may be degraded.
    pub degraded: bool,
    pub attempt_id: String,
    pub checkpoint_id: String,
    pub new_container_id: String,
    pub criu_files_verified: u32,
    pub staged_bytes: u64,
    /// Fresh destination cgroup leaf name (agent-generated).
    pub cgroup_name: String,
    /// Inodes of the fresh runtime pipes (0 when not prepared).
    pub new_stdout_pipe_inode: u64,
    pub new_stderr_pipe_inode: u64,
    /// Mapped stdin kind code (dev_null/closed) when prepared.
    pub stdin_kind: u8,
    /// Agent-reported absolute path of the destination cgroup
    /// (protocol 22; "" when preparation failed before creating it).
    /// Daemon-persisted recovery identity — never taken from the
    /// artifact or the caller.
    pub cgroup_path: String,
    /// `stat` inode/device of that cgroup directory at preparation
    /// (0 when not created/reported). A recreated directory at the
    /// same path will not carry this identity.
    pub cgroup_ino: u64,
    pub cgroup_dev: u64,
}

/// Borrowed restore-preparation outcome (decoded frames).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestorePrepareReport<'a> {
    pub ok: bool,
    pub error_code: &'a str,
    pub stage: u8,
    pub reason_code: &'a str,
    pub detail: &'a str,
    pub degraded: bool,
    pub attempt_id: &'a str,
    pub checkpoint_id: &'a str,
    pub new_container_id: &'a str,
    pub criu_files_verified: u32,
    pub staged_bytes: u64,
    pub cgroup_name: &'a str,
    pub new_stdout_pipe_inode: u64,
    pub new_stderr_pipe_inode: u64,
    pub stdin_kind: u8,
    /// Protocol 22 appends; see [`RestorePrepareReportOwned`].
    pub cgroup_path: &'a str,
    pub cgroup_ino: u64,
    pub cgroup_dev: u64,
}

impl RestorePrepareReport<'_> {
    pub fn to_owned(&self) -> RestorePrepareReportOwned {
        RestorePrepareReportOwned {
            ok: self.ok,
            error_code: String::from(self.error_code),
            stage: self.stage,
            reason_code: String::from(self.reason_code),
            detail: String::from(self.detail),
            degraded: self.degraded,
            attempt_id: String::from(self.attempt_id),
            checkpoint_id: String::from(self.checkpoint_id),
            new_container_id: String::from(self.new_container_id),
            criu_files_verified: self.criu_files_verified,
            staged_bytes: self.staged_bytes,
            cgroup_name: String::from(self.cgroup_name),
            new_stdout_pipe_inode: self.new_stdout_pipe_inode,
            new_stderr_pipe_inode: self.new_stderr_pipe_inode,
            stdin_kind: self.stdin_kind,
            cgroup_path: String::from(self.cgroup_path),
            cgroup_ino: self.cgroup_ino,
            cgroup_dev: self.cgroup_dev,
        }
    }
}

/// Restore-preparation discard outcome (owned form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePrepareDiscardReportOwned {
    pub ok: bool,
    pub error_code: String,
    pub detail: String,
    /// Cleanup incomplete; leftover state remains and is reported,
    /// never hidden.
    pub degraded: bool,
    pub attempt_id: String,
}

/// Borrowed discard outcome (decoded frames).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestorePrepareDiscardReport<'a> {
    pub ok: bool,
    pub error_code: &'a str,
    pub detail: &'a str,
    pub degraded: bool,
    pub attempt_id: &'a str,
}

impl RestorePrepareDiscardReport<'_> {
    pub fn to_owned(&self) -> RestorePrepareDiscardReportOwned {
        RestorePrepareDiscardReportOwned {
            ok: self.ok,
            error_code: String::from(self.error_code),
            detail: String::from(self.detail),
            degraded: self.degraded,
            attempt_id: String::from(self.attempt_id),
        }
    }
}

/// Restore-execution outcome (owned form, M2.20).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreExecuteReportOwned {
    pub ok: bool,
    /// `restore_prep::ERR_*` code; "" when `ok`.
    pub error_code: String,
    /// `restore_prep::STAGE_EXEC_*` code (failure stage).
    pub stage: u8,
    /// Bounded human-readable detail (codes/ids only, never values).
    pub detail: String,
    /// Cleanup did not complete to proof; leftovers may remain and
    /// are reported, never hidden.
    pub degraded: bool,
    pub attempt_id: String,
    pub checkpoint_id: String,
    pub new_container_id: String,
    /// Adopted root identity (0 until post-restore registration).
    pub root_pid: u32,
    pub root_starttime: u64,
    /// CRIU process identity (0 until spawned).
    pub criu_pid: u32,
    pub criu_exit_code: i32,
    /// CRIU helpers tracked and killed during cleanup/commit.
    pub helpers_killed: u32,
    /// The final CRIU RPC `success` flag as observed. Informational
    /// only: never authoritative after a pre-resume safety failure.
    pub criu_success: bool,
}

/// Restore-execution outcome (borrowed form, M2.20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreExecuteReport<'a> {
    pub ok: bool,
    pub error_code: &'a str,
    pub stage: u8,
    pub detail: &'a str,
    pub degraded: bool,
    pub attempt_id: &'a str,
    pub checkpoint_id: &'a str,
    pub new_container_id: &'a str,
    pub root_pid: u32,
    pub root_starttime: u64,
    pub criu_pid: u32,
    pub criu_exit_code: i32,
    pub helpers_killed: u32,
    pub criu_success: bool,
}

impl RestoreExecuteReport<'_> {
    pub fn to_owned(&self) -> RestoreExecuteReportOwned {
        RestoreExecuteReportOwned {
            ok: self.ok,
            error_code: String::from(self.error_code),
            stage: self.stage,
            detail: String::from(self.detail),
            degraded: self.degraded,
            attempt_id: String::from(self.attempt_id),
            checkpoint_id: String::from(self.checkpoint_id),
            new_container_id: String::from(self.new_container_id),
            root_pid: self.root_pid,
            root_starttime: self.root_starttime,
            criu_pid: self.criu_pid,
            criu_exit_code: self.criu_exit_code,
            helpers_killed: self.helpers_killed,
            criu_success: self.criu_success,
        }
    }
}

/// Live guest resource use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// CLOCK_BOOTTIME when sampled, in nanoseconds.
    pub uptime_ns: u64,
    pub mem_total_kib: u64,
    pub mem_available_kib: u64,
    /// Resident memory of the guest agent (PID 1) itself.
    pub agent_rss_kib: u64,
    /// What the guest holds and cannot give back: anonymous, shared and
    /// kernel memory, from cgroup v2 accounting, which leaves out the page
    /// cache and the balloon's own pages. 0 from an agent that cannot tell.
    pub mem_used_kib: u64,
    /// Share of the last 10 s in which every task waited on memory (PSI
    /// "full avg10"), in hundredths of a percent: high means the guest is
    /// thrashing, out of memory in all but name. 0 from an older agent.
    pub mem_stall: u64,
    /// Processes the kernel has killed for memory since boot (/proc/vmstat oom_kill).
    pub oom_kills: u64,
    /// Pages held by the memory balloon, in KiB. None from an agent or
    /// kernel that does not report it.
    pub mem_balloon_kib: Option<u64>,
    /// Committed address space (`Committed_AS` from `/proc/meminfo`: writable
    /// `VM_ACCOUNT` mappings, excluding `MAP_NORESERVE` virtual arenas), in
    /// KiB. None from an older agent or kernel that does not report it.
    pub mem_committed_kib: Option<u64>,
}

/// What the guest knows about its own boot, in nanoseconds of CLOCK_BOOTTIME.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    pub protocol: u16,
    /// When PID 1 started running.
    pub init_start_ns: u64,
    /// When the agent was ready to serve requests.
    pub ready_ns: u64,
    /// MemTotal and MemAvailable from /proc/meminfo, in KiB.
    pub mem_total_kib: u64,
    pub mem_available_kib: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerBegin<'a> {
    pub digest: &'a str,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerStored<'a> {
    pub unpacked_bytes: u64,
    pub elapsed_ns: u64,
    pub diff_id: &'a str,
}

pub mod run_flags {
    /// Remove the container's writable layer and cgroup once it exits.
    pub const REMOVE: u32 = 1;
    /// Give the container its own network namespace with only loopback.
    pub const NET_NONE: u32 = 2;
    /// Run on a pseudo-terminal created inside the container; output arrives
    /// as `Stdout` only, and `Resize` applies.
    pub const TTY: u32 = 4;
    /// Keep stdin open for `Input` (otherwise it is /dev/null).
    pub const STDIN: u32 = 8;
    /// Point /etc/resolv.conf at the bridge gateway (the agent's DNS for
    /// user-defined networks) instead of the VM's upstream resolver.
    pub const DNS_GATEWAY: u32 = 16;
    /// Share the VM's network namespace (`--network host`).
    pub const NET_HOST: u32 = 32;
    /// `--privileged`: every capability, the VM's devices, writable /sys and cgroups.
    pub const PRIVILEGED: u32 = 64;
    /// `--security-opt seccomp=unconfined`: no default syscall filter, only
    /// the host boundary (no vsock sockets, no io_uring), as with `PRIVILEGED`.
    pub const NO_SECCOMP: u32 = 128;
    /// `--security-opt no-new-privileges`.
    pub const NO_NEW_PRIVS: u32 = 256;
    /// `--read-only`: the root filesystem is mounted read-only.
    pub const READONLY_ROOTFS: u32 = 512;
    /// `--init`: PID 1 is a small init (the agent's own code) that runs the
    /// program as its child, forwards signals to it, reaps orphans and exits
    /// with the program's status, as tini does for Docker.
    pub const INIT: u32 = 1 << 16;
    /// `--pid host`: no PID namespace of its own; the container sees the
    /// VM's processes (on a Linux host, the host's).
    pub const PID_HOST: u32 = 1 << 17;
    /// A build step, run as BuildKit runs a RUN rather than as `docker run`:
    /// no `HOSTNAME` variable, /etc/hosts and /etc/resolv.conf read-only,
    /// /etc/hosts as BuildKit writes it (`localhost <hostname>`, the
    /// IPv6 line, no address of its own), and a program that cannot start
    /// ends with exit code 1 (golden run vectors). A step that cannot be
    /// started at all (an unknown USER) says why on a stderr line starting
    /// `kiri: cannot start step: ` and ends with 127.
    pub const STEP: u32 = 1 << 18;
    /// Hold the container's process right before exec until [`super::Msg::StartExec`]
    /// releases it, so `spec.extra_networks` are attached before PID 1 runs.
    pub const HOLD_EXEC: u32 = 1 << 19;
}

/// A container's network, as `Run` carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetSpec<'a> {
    /// Bridge to join; empty for `none` or `host` (see the flags).
    pub bridge: &'a str,
    pub ip: [u8; 4],
    pub prefix: u8,
    pub gateway: [u8; 4],
    /// Extra /etc/hosts lines (`host.docker.internal`, `--add-host`, links).
    pub extra_hosts: StrList<'a>,
    /// Names other containers on this network can resolve it by (its name,
    /// aliases, short id). Empty on the default bridge, as with Docker.
    pub dns_names: StrList<'a>,
    /// More settings, each `key=value` (see [`net_opts`]). Sent last in the
    /// frame, so an agent that predates them reads an empty list.
    pub opts: StrList<'a>,
}

/// Keys of [`NetSpec::opts`].
pub mod net_opts {
    /// `netns=<container id>`: join that running container's network
    /// namespace instead of getting one (`--network container:<id>`).
    pub const NETNS: &str = "netns";
    /// `pidns=<container id>`: join that running container's PID namespace
    /// instead of getting one (`--pid container:<id>`).
    pub const PIDNS: &str = "pidns";
    /// `mac=02:42:ac:11:00:02`: the container side's MAC address.
    pub const MAC: &str = "mac";
    /// `nameserver=1.1.1.1` (`--dns`): with `DNS_GATEWAY` the gateway's DNS
    /// forwards this container's queries there; otherwise it goes into
    /// resolv.conf.
    pub const NAMESERVER: &str = "nameserver";
    /// `search=example.com` (`--dns-search`), one per domain.
    pub const SEARCH: &str = "search";
    /// `option=ndots:2` (`--dns-option`), one per option.
    pub const OPTION: &str = "option";
    /// `domainname=example.com` (`--domainname`).
    pub const DOMAINNAME: &str = "domainname";
    /// `ip6=fd00:1::2/64`: the container's IPv6 address and prefix on an
    /// IPv6 network (`--ipv6`), given with [`GW6`].
    pub const IP6: &str = "ip6";
    /// `gw6=fd00:1::1`: that network's IPv6 gateway, the bridge's address.
    pub const GW6: &str = "gw6";
    /// `internal=1`: the network is `--internal`: no default route, so
    /// nothing beyond it is reached (and fails at once).
    pub const INTERNAL: &str = "internal";
    /// `noipv4=1`: an IPv6-only network. The container's IPv4 address is
    /// only the name the guest keeps it by: neither it nor the bridge gets
    /// one, and DNS has no A record for it.
    pub const NO_IPV4: &str = "noipv4";
    /// `nogw4=1`: the bridge has no IPv4 address (`gateway_mode_ipv4=isolated`
    /// on an internal network), so the host isn't on the network. The
    /// container keeps its own address; it has no default route anyway, and
    /// asks Kiri's resolver at 127.0.0.11, as nothing listens on the gateway.
    pub const NO_GATEWAY4: &str = "nogw4";
    /// `noicc=1`: the network has `com.docker.network.bridge.enable_icc=false`:
    /// the container's bridge port is isolated, so it reaches no other
    /// container on that network (#213).
    pub const NO_ICC: &str = "noicc";
    /// `dnsbridge=kiri3`, one per network: a user network the container
    /// joins once it runs (`NetAttach`). Its embedded DNS answers that
    /// network's names from the start, as Docker's does with every network
    /// joined before the program runs.
    pub const DNS_BRIDGE: &str = "dnsbridge";
    /// `network=frontend`: the Docker network's name. The guest only knows
    /// bridges (`kiri3`); a container's embedded DNS searches its networks
    /// in this name's order, as Docker does, not in the order it joined.
    pub const NETWORK: &str = "network";

    /// The values given for `key`, in order.
    pub fn values<'a>(opts: super::StrList<'a>, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        let mut r = super::Reader { buf: opts.raw, pos: 0 };
        (0..opts.count).map_while(move |_| r.str().ok()).filter_map(move |o| o.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunSpec<'a> {
    pub id: &'a str,
    /// Layer digests from the top layer down to the base.
    pub layers: StrList<'a>,
    pub argv: StrList<'a>,
    pub env: StrList<'a>,
    pub cwd: &'a str,
    /// `user`, `uid`, `user:group` or `uid:gid`; empty means root.
    pub user: &'a str,
    pub hostname: &'a str,
    pub flags: u32,
    pub net: NetSpec<'a>,
    /// Bind mounts, each `source\ttarget\tflags`: `source` is a path in the
    /// guest; `flags` is a comma list (`ro`).
    pub mounts: StrList<'a>,
    pub limits: Limits,
    /// Capabilities to keep, one bit each; 0 means Docker's default set.
    pub caps: u64,
    /// HostConfig settings applied at start, one per line, tab-separated:
    /// `rlimit res soft hard`, `sysctl ns path value`, `device host
    /// container perms`, `devrule type major minor perms`, `group name`,
    /// `masked path…`, `readonly path…`, `cgroupns host`.
    /// Empty from an older daemon.
    pub opts: StrList<'a>,
    /// The container's own seccomp profile, compiled by the daemon to a
    /// classic-BPF program for the guest's architecture: instructions of
    /// eight bytes each (code u16, jt u8, jf u8, k u32; little-endian). Empty
    /// for the guest's built-in default. Execs run under the same program;
    /// the guest keeps it with the container.
    pub seccomp: &'a [u8],
}

/// cgroup limits (`--memory`, `--memory-swap`, `--cpus`, `--cpu-shares`,
/// `--pids-limit`). Zero means no limit, except `swap_max` where `0` means no
/// swap and [`NO_LIMIT`] means no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub memory_max: u64,
    /// CPU time allowed per `cpu_period` microseconds (`--cpus 1.5` is 150000/100000).
    pub cpu_quota: u64,
    pub cpu_period: u32,
    /// cgroup v2 `cpu.weight`, 1–10000 (Docker's shares, converted).
    pub cpu_weight: u32,
    pub pids_max: u32,
    /// `--shm-size` in bytes; 0 means 64 MiB.
    pub shm_size: u64,
    /// cgroup v2 `memory.swap.max` in bytes, [`NO_LIMIT`] for `max`.
    pub swap_max: u64,
}

/// A limit of `max`.
pub const NO_LIMIT: u64 = u64::MAX;

impl Default for Limits {
    fn default() -> Self {
        Self { memory_max: 0, cpu_quota: 0, cpu_period: 0, cpu_weight: 0, pids_max: 0, shm_size: 0, swap_max: NO_LIMIT }
    }
}

fn put_limits(out: &mut Vec<u8>, l: &Limits) {
    put_u64(out, l.memory_max);
    put_u64(out, l.cpu_quota);
    put_u32(out, l.cpu_period);
    put_u32(out, l.cpu_weight);
    put_u32(out, l.pids_max);
    put_u64(out, l.shm_size);
    put_u64(out, l.swap_max);
}

fn read_limits(r: &mut Reader<'_>) -> Result<Limits, DecodeError> {
    Ok(Limits {
        memory_max: r.u64()?,
        cpu_quota: r.u64()?,
        cpu_period: r.u32()?,
        cpu_weight: r.u32()?,
        pids_max: r.u32()?,
        shm_size: r.u64()?,
        swap_max: r.u64()?,
    })
}

/// Availability bits for [`ContainerStats::available`] (protocol 15).
///
/// Each bit means the guest *successfully read and parsed* that one
/// measurement for this sample — not merely that a controller directory
/// exists. A bit that is clear means the value in the matching field is
/// not a measurement at all (typically 0) and must not be reported,
/// summed, or exported as a genuine zero. A set bit with a zero value is
/// a genuine zero measurement.
pub mod avail {
    /// `cpu_usage_usec` was read from `cpu.stat`.
    pub const CPU_USAGE: u64 = 1 << 0;
    /// `cpu_user_usec` was read from `cpu.stat`.
    pub const CPU_USER: u64 = 1 << 1;
    /// `cpu_system_usec` was read from `cpu.stat`.
    pub const CPU_SYSTEM: u64 = 1 << 2;
    /// `cpu_periods` (`nr_periods`) was read from `cpu.stat`.
    pub const CPU_PERIODS: u64 = 1 << 3;
    /// `cpu_throttled_periods` (`nr_throttled`) was read from `cpu.stat`.
    pub const CPU_THROTTLED_PERIODS: u64 = 1 << 4;
    /// `cpu_throttled_usec` was read from `cpu.stat` (`throttled_usec`,
    /// or the cgroup v1 `throttled_time` converted from nanoseconds).
    pub const CPU_THROTTLED_USEC: u64 = 1 << 5;
    /// `mem_current` was read and parsed from `memory.current`.
    pub const MEM_CURRENT: u64 = 1 << 6;
    /// `mem_inactive_file` (`inactive_file`) was read from `memory.stat`.
    pub const MEM_INACTIVE_FILE: u64 = 1 << 7;
    /// The `memory.max` limit was successfully determined: a finite
    /// value in `mem_max`, or unlimited (`mem_max == 0`) when the file
    /// read `max`. Clear means the limit is unknown — distinct from
    /// unlimited.
    pub const MEM_LIMIT: u64 = 1 << 8;
    /// `pids` was read and parsed from `pids.current`.
    pub const PIDS: u64 = 1 << 10;
    /// `io_read_bytes` is a complete aggregate over `io.stat`.
    pub const IO_READ: u64 = 1 << 11;
    /// `io_write_bytes` is a complete aggregate over `io.stat`.
    pub const IO_WRITE: u64 = 1 << 12;
    /// `rx_bytes` was aggregated from the network namespace's interfaces.
    pub const NET_RX_BYTES: u64 = 1 << 13;
    /// `rx_packets` was aggregated from the network namespace's interfaces.
    pub const NET_RX_PACKETS: u64 = 1 << 14;
    /// `tx_bytes` was aggregated from the network namespace's interfaces.
    pub const NET_TX_BYTES: u64 = 1 << 15;
    /// `tx_packets` was aggregated from the network namespace's interfaces.
    pub const NET_TX_PACKETS: u64 = 1 << 16;

    /// Every defined availability bit.
    pub const ALL: u64 = CPU_USAGE
        | CPU_USER
        | CPU_SYSTEM
        | CPU_PERIODS
        | CPU_THROTTLED_PERIODS
        | CPU_THROTTLED_USEC
        | MEM_CURRENT
        | MEM_INACTIVE_FILE
        | MEM_LIMIT
        | PIDS
        | IO_READ
        | IO_WRITE
        | NET_RX_BYTES
        | NET_RX_PACKETS
        | NET_TX_BYTES
        | NET_TX_PACKETS;
}

/// One container's resource use, read from its cgroup and network namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ContainerStats {
    /// CLOCK_BOOTTIME when sampled, in nanoseconds.
    pub read_ns: u64,
    pub mem_current: u64,
    /// 0 when unlimited.
    pub mem_max: u64,
    /// `inactive_file` from memory.stat: page cache Docker leaves out of usage.
    pub mem_inactive_file: u64,
    pub cpu_usage_usec: u64,
    pub cpu_user_usec: u64,
    pub cpu_system_usec: u64,
    /// Whole-VM CPU time from /proc/stat, in clock ticks (USER_HZ).
    pub system_ticks: u64,
    pub online_cpus: u32,
    pub pids: u32,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub cpu_periods: u64,
    pub cpu_throttled_periods: u64,
    pub cpu_throttled_usec: u64,
    /// Which of the fields above were successfully obtained and parsed
    /// for this sample (see [`avail`]). 0 from an older agent or a sample
    /// in which nothing could be read — never evidence that every field
    /// was measured.
    pub available: u64,
}

impl ContainerStats {
    /// Whether `flag` (one [`avail`] bit) says this field was measured.
    pub fn has(&self, flag: u64) -> bool {
        self.available & flag != 0
    }

    /// Whether every flag in `flags` is set.
    pub fn has_all(&self, flags: u64) -> bool {
        self.available & flags == flags
    }
}

fn put_container_stats(o: &mut Vec<u8>, s: &ContainerStats) {
    for v in [
        s.read_ns,
        s.mem_current,
        s.mem_max,
        s.mem_inactive_file,
        s.cpu_usage_usec,
        s.cpu_user_usec,
        s.cpu_system_usec,
        s.system_ticks,
    ] {
        put_u64(o, v);
    }
    put_u32(o, s.online_cpus);
    put_u32(o, s.pids);
    for v in [
        s.rx_bytes,
        s.rx_packets,
        s.tx_bytes,
        s.tx_packets,
        s.io_read_bytes,
        s.io_write_bytes,
    ] {
        put_u64(o, v);
    }
    for v in [s.cpu_periods, s.cpu_throttled_periods, s.cpu_throttled_usec] {
        put_u64(o, v);
    }
    // Protocol 15: appended availability mask (see `avail`).
    put_u64(o, s.available);
}

fn read_container_stats(r: &mut Reader<'_>) -> Result<ContainerStats, DecodeError> {
    let mut stats = ContainerStats {
        read_ns: r.u64()?,
        mem_current: r.u64()?,
        mem_max: r.u64()?,
        mem_inactive_file: r.u64()?,
        cpu_usage_usec: r.u64()?,
        cpu_user_usec: r.u64()?,
        cpu_system_usec: r.u64()?,
        system_ticks: r.u64()?,
        online_cpus: r.u32()?,
        pids: r.u32()?,
        rx_bytes: r.u64()?,
        rx_packets: r.u64()?,
        tx_bytes: r.u64()?,
        tx_packets: r.u64()?,
        io_read_bytes: r.u64()?,
        io_write_bytes: r.u64()?,
        ..Default::default()
    };
    // Older agents end the message after the block I/O counters.
    if r.remaining() != 0 {
        stats.cpu_periods = r.u64()?;
        stats.cpu_throttled_periods = r.u64()?;
        stats.cpu_throttled_usec = r.u64()?;
    }
    // Protocol 15 appended the availability mask. A frame ending here is
    // a legacy frame: its mask stays 0 (nothing claimed available). A
    // partial mask is a truncated extension and is rejected; a full
    // trailing word is the mask. Anything beyond is also rejected below
    // via the remaining-bytes check in the caller-facing decode path is
    // not needed: extra trailing bytes mean a newer-than-known layout,
    // which the protocol handshake already excludes — reject them here
    // as truncated rather than silently ignoring.
    match r.remaining() {
        0 => {}
        8 => {
            stats.available = r.u64()?;
        }
        _ => return Err(DecodeError::Truncated),
    }
    Ok(stats)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout = 1,
    Stderr = 2,
}

/// One published port to forward in the kernel: `host_ip:host_port` (host
/// ip 0.0.0.0 = every local address) to `to_ip:to_port` in a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Publish<'a> {
    pub id: &'a str,
    pub udp: bool,
    pub host_ip: [u8; 4],
    pub host_port: u16,
    pub to_ip: [u8; 4],
    pub to_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exited<'a> {
    pub id: &'a str,
    /// Exit status, or 128 + signal number if it was killed.
    pub code: i32,
    /// Guest-side time from receiving `Run` until the process was cloned.
    pub setup_ns: u64,
    /// Guest-side time from clone until the exit was reaped.
    pub run_ns: u64,
    /// The kernel killed a process in the container's cgroup for memory.
    pub oom_killed: bool,
}

/// What the guest sends with [`Msg::MemoryPressure`]: the readings behind a
/// memory kill, so the host can log the numbers in the same event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPressure {
    /// MemAvailable from /proc/meminfo, in KiB.
    pub mem_available_kib: u64,
    /// PSI "full avg10" in hundredths of a percent (see `Stats::mem_stall`).
    pub mem_stall: u64,
}

/// A list of strings borrowed from a frame. Iterate it; it never allocates.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct StrList<'a> {
    count: u32,
    /// The encoded strings, each `u32 len | bytes`.
    raw: &'a [u8],
}

impl core::fmt::Debug for StrList<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> StrList<'a> {
    pub fn len(&self) -> usize {
        self.count as usize
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &'a str> + 'a {
        let mut r = Reader { buf: self.raw, pos: 0 };
        (0..self.count).map_while(move |_| r.str().ok())
    }

    /// Encodes `items` as a list. Used by senders, which hold plain slices.
    pub fn put<S: AsRef<str>>(out: &mut Vec<u8>, items: &[S]) {
        out.extend_from_slice(&(items.len() as u32).to_le_bytes());
        for s in items {
            put_str(out, s.as_ref());
        }
    }

    /// Like `put`, but keeps the encoded list within `budget` bytes, dropping
    /// trailing items (and truncating a single over-long item on a char
    /// boundary) so the frame cannot exceed `MAX_FRAME`. The count written is
    /// the number actually encoded. Use for replies whose size the sender does
    /// not control, such as `top` or a directory listing.
    pub fn put_capped<S: AsRef<str>>(out: &mut Vec<u8>, items: &[S], budget: usize) {
        let start = out.len();
        out.extend_from_slice(&0u32.to_le_bytes());
        let mut n: u32 = 0;
        for s in items {
            // Leave headroom so at least a truncated first item fits: the
            // 4-byte count already written plus a 4-byte length prefix.
            let s = s.as_ref();
            let s = &s[..s.floor_char_boundary(budget.saturating_sub(8))];
            if out.len() - start + 4 + s.len() > budget {
                break;
            }
            put_str(out, s);
            n += 1;
        }
        out[start..start + 4].copy_from_slice(&n.to_le_bytes());
    }
}

pub mod kind {
    pub const HELLO: u16 = 1;
    pub const PING: u16 = 2;
    pub const PONG: u16 = 3;
    pub const SHUTDOWN: u16 = 4;
    pub const ERROR: u16 = 5;
    pub const STATS_REQUEST: u16 = 6;
    pub const STATS: u16 = 7;
    pub const LAYER_QUERY: u16 = 8;
    pub const LAYER_STATUS: u16 = 9;
    pub const LAYER_BEGIN: u16 = 10;
    pub const LAYER_STORED: u16 = 11;
    pub const RUN: u16 = 12;
    pub const STARTED: u16 = 13;
    pub const OUTPUT: u16 = 14;
    pub const EXITED: u16 = 15;
    pub const KILL: u16 = 16;
    pub const REMOVE: u16 = 17;
    pub const SET_TIME: u16 = 18;
    pub const INPUT: u16 = 19;
    pub const CLOSE_STDIN: u16 = 20;
    pub const RESIZE: u16 = 21;
    pub const EXEC: u16 = 22;
    pub const RETAIN: u16 = 23;
    pub const FS_STAT_REQUEST: u16 = 24;
    pub const FS_STAT: u16 = 25;
    pub const FS_LIST_REQUEST: u16 = 26;
    pub const FS_LIST: u16 = 27;
    pub const FS_READ: u16 = 28;
    pub const FS_DATA: u16 = 29;
    pub const MEMORY_PRESSURE: u16 = 30;
    pub const REMOVE_VOLUME: u16 = 31;
    pub const COPY: u16 = 32;
    pub const COPY_STAT: u16 = 33;
    pub const COPY_DONE: u16 = 34;
    pub const UPDATE: u16 = 35;
    pub const FREEZE: u16 = 36;
    pub const STATS_QUERY: u16 = 37;
    pub const CONTAINER_STATS: u16 = 38;
    pub const TOP_QUERY: u16 = 39;
    pub const TOP: u16 = 40;
    pub const NET_ATTACH: u16 = 41;
    pub const NET_DETACH: u16 = 42;
    pub const ACK: u16 = 43;
    pub const INPUT_CONSUMED: u16 = 44;
    pub const PUBLISH: u16 = 45;
    pub const UNPUBLISH: u16 = 46;
    pub const LISTEN_QUERY: u16 = 47;
    pub const LISTENING: u16 = 48;
    pub const ROUTE: u16 = 49;
    pub const UPLINK_QUERY: u16 = 70;
    pub const UPLINK: u16 = 71;
    pub const REMOVE_BRIDGE: u16 = 72;
    pub const RETAIN_LAYERS: u16 = 73;
    pub const USAGE_QUERY: u16 = 74;
    pub const USAGE: u16 = 75;
    pub const USB_NODES_QUERY: u16 = 76;
    pub const USB_NODES: u16 = 77;
    pub const FS_EVENTS: u16 = 78;
    pub const AWAIT_START: u16 = 79;
    pub const CANCEL_START: u16 = 80;
    pub const DNS_RENAME: u16 = 81;
    pub const FS_READ_LINK: u16 = 82;
    pub const SET_UPLINK: u16 = 83;
    pub const SET_EGRESS_ROUTES: u16 = 84;
    pub const DISK_USAGE_QUERY: u16 = 85;
    pub const DISK_USAGE: u16 = 86;
    pub const TRIM_DISK: u16 = 87;
    pub const DISK_TRIMMED: u16 = 88;
    pub const START_EXEC: u16 = 89;
    pub const CRIU_PROBE_QUERY: u16 = 90;
    pub const CRIU_PROBE_REPORT: u16 = 91;
    pub const CHECKPOINT_FACTS_QUERY: u16 = 92;
    pub const CHECKPOINT_FACTS_REPORT: u16 = 93;
    pub const CHECKPOINT_CAPTURE_QUERY: u16 = 94;
    pub const CHECKPOINT_CAPTURE_REPORT: u16 = 95;
    pub const CHECKPOINT_FILE_QUERY: u16 = 96;
    pub const CHECKPOINT_FILE_DATA: u16 = 97;
    pub const CHECKPOINT_DISCARD: u16 = 98;
    pub const RESTORE_PREPARE_QUERY: u16 = 99;
    pub const RESTORE_PREPARE_REPORT: u16 = 100;
    pub const RESTORE_PREPARE_DISCARD: u16 = 101;
    pub const RESTORE_PREPARE_DISCARD_REPORT: u16 = 102;
    /// M2.20: agent-internal restore execution for one prepared
    /// attempt. Host -> guest query, guest -> host report (103/104).
    pub const RESTORE_EXECUTE_QUERY: u16 = 103;
    pub const RESTORE_EXECUTE_REPORT: u16 = 104;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    TooLarge(usize),
    UnknownKind(u16),
    Truncated,
    BadUtf8,
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

/// Encodes an `Exec` frame straight from the sender's slices.
#[allow(clippy::too_many_arguments)]
pub fn encode_exec<S: AsRef<str>>(
    out: &mut Vec<u8>,
    container_id: &str,
    exec_id: &str,
    argv: &[S],
    env: &[S],
    cwd: &str,
    user: &str,
    flags: u32,
    caps: u64,
    opts: &[S],
) {
    frame(out, kind::EXEC, |out| {
        put_str(out, container_id);
        put_str(out, exec_id);
        StrList::put(out, argv);
        StrList::put(out, env);
        put_str(out, cwd);
        put_str(out, user);
        put_u32(out, flags);
        put_u64(out, caps);
        StrList::put(out, opts);
    });
}

/// Encodes a `NetAttach` frame from the sender's side.
#[allow(clippy::too_many_arguments)]
pub fn encode_net_attach<S: AsRef<str>>(out: &mut Vec<u8>, id: &str, ifname: &str, bridge: &str, ip: [u8; 4], prefix: u8, gateway: [u8; 4], dns_names: &[S], opts: &[S]) {
    frame(out, kind::NET_ATTACH, |o| {
        put_str(o, id);
        put_str(o, ifname);
        put_str(o, bridge);
        put_net_tail(o, ip, prefix, gateway);
        StrList::put::<&str>(o, &[]);
        StrList::put(o, dns_names);
        StrList::put(o, opts);
    });
}

/// Whether `frame` is of a kind the host sends without waiting for a reply:
/// one that doesn't decode is then dropped, not answered with an `Error` the
/// host would read as the next request's reply.
///
/// Every kind the host writes with `send` (and never reads an answer for)
/// belongs here, not only the ones added after a protocol bump: a frame
/// truncated in flight of any of them would otherwise answer the *next*
/// request.
pub fn takes_no_reply(frame: &[u8]) -> bool {
    frame.len() >= HEADER
        && matches!(
            u16::from_le_bytes([frame[4], frame[5]]),
            kind::SHUTDOWN
                | kind::KILL
                | kind::REMOVE
                | kind::SET_TIME
                | kind::INPUT
                | kind::CLOSE_STDIN
                | kind::RESIZE
                | kind::RETAIN
                | kind::REMOVE_VOLUME
                | kind::UNPUBLISH
                | kind::REMOVE_BRIDGE
                | kind::RETAIN_LAYERS
                | kind::USAGE_QUERY
                | kind::FS_EVENTS
                | kind::CANCEL_START
                | kind::DNS_RENAME
                | kind::SET_EGRESS_ROUTES
        )
}

/// Encodes a `SetEgressRoutes` frame from the sender's CIDR strings.
pub fn encode_set_egress_routes<S: AsRef<str>>(out: &mut Vec<u8>, routes: &[S]) {
    frame(out, kind::SET_EGRESS_ROUTES, |out| StrList::put_capped(out, routes, MAX_BODY));
}

/// Encodes a `DnsRename` frame from the sender's slices.
pub fn encode_dns_rename<S: AsRef<str>>(out: &mut Vec<u8>, id: &str, bridge: &str, ip: [u8; 4], ip6: Option<[u8; 16]>, v4: bool, names: &[S]) {
    frame(out, kind::DNS_RENAME, |o| {
        put_str(o, id);
        put_str(o, bridge);
        o.extend_from_slice(&ip);
        put_bytes(o, ip6.as_ref().map_or(&[][..], |a| &a[..]));
        o.push(v4 as u8);
        StrList::put(o, names);
    });
}

/// Encodes a `Usage` reply from the sender's lines.
fn put_criu_probe_report(
    out: &mut Vec<u8>,
    state: u8,
    version: [u32; 3],
    has_version: bool,
    flags: u32,
    kernel_release: &str,
    architecture: &str,
    warnings_count: u32,
    warnings_raw: &[u8],
    detail: &str,
) {
    out.push(state);
    out.push(u8::from(has_version));
    for component in version {
        put_u32(out, component);
    }
    put_u32(out, flags);
    put_str(out, kernel_release);
    put_str(out, architecture);
    put_u32(out, warnings_count);
    out.extend_from_slice(warnings_raw);
    put_str(out, detail);
}

/// Encodes an owned [`CriuProbeReportOwned`] as one
/// `CriuProbeReport` frame (the agent's side of the probe).
pub fn encode_criu_probe_report(out: &mut Vec<u8>, report: &CriuProbeReportOwned) {
    let mut warnings_raw = Vec::new();
    StrList::put(&mut warnings_raw, &report.warnings);
    frame(out, kind::CRIU_PROBE_REPORT, |o| {
        put_criu_probe_report(
            o,
            report.state,
            report.version,
            report.has_version,
            report.flags,
            &report.kernel_release,
            &report.architecture,
            report.warnings.len() as u32,
            &warnings_raw[4..],
            &report.detail,
        )
    });
}

fn put_checkpoint_facts_report(out: &mut Vec<u8>, r: &CheckpointFactsReportOwned) {
    out.push(r.state);
    put_u32(out, r.root_pid);
    put_u64(out, r.root_starttime);
    put_u32(out, r.root_ppid);
    put_u32(out, r.tree_count);
    put_u32(out, r.exec_count);
    out.push(r.root_state);
    out.push(u8::from(r.tty));
    out.extend_from_slice(&r.ns_codes);
    put_u32(out, r.mount_flags);
    put_u64(out, r.upper_size);
    put_u32(out, r.upper_files);
    for size in r.etc_sizes {
        put_u64(out, size);
    }
    out.push(r.stdin_kind);
    out.push(r.stdout_kind);
    out.push(r.stderr_kind);
    put_str(out, &r.comm[..r.comm.floor_char_boundary(64)]);
    put_str(out, &r.detail[..r.detail.floor_char_boundary(512)]);
}

/// Encodes an owned [`CheckpointFactsReportOwned`] as one frame.
pub fn encode_checkpoint_facts_report(out: &mut Vec<u8>, report: &CheckpointFactsReportOwned) {
    frame(out, kind::CHECKPOINT_FACTS_REPORT, |o| {
        put_checkpoint_facts_report(o, report)
    });
}

fn put_checkpoint_capture_report(
    out: &mut Vec<u8>,
    r: &CheckpointCaptureReportOwned,
    inventory_count: u32,
    inventory_raw: &[u8],
) {
    out.push(r.state);
    out.push(u8::from(r.resumed));
    put_u32(out, r.root_pid);
    put_u64(out, r.root_starttime);
    put_u32(out, r.tree_count);
    put_u32(out, r.criu_file_count);
    put_u64(out, r.criu_total_bytes);
    put_u64(out, r.upper_size);
    put_u32(out, r.upper_files);
    put_u32(out, inventory_count);
    out.extend_from_slice(inventory_raw);
    put_str(out, &r.detail[..r.detail.floor_char_boundary(512)]);
    // Stopped-window sampled facts (protocol 18), appended so the
    // pre-18 prefix layout is preserved within the version.
    out.push(r.sampled_stdin_kind);
    out.push(r.sampled_stdout_kind);
    out.push(r.sampled_stderr_kind);
    put_u64(out, r.stdin_inode);
    put_u64(out, r.stdout_inode);
    put_u64(out, r.stderr_inode);
    let mut present: u32 = 0;
    if r.sec_uid.is_some() { present |= checkpoint_sec::UID; }
    if r.sec_gid.is_some() { present |= checkpoint_sec::GID; }
    if r.sec_groups.is_some() { present |= checkpoint_sec::GROUPS; }
    if r.sec_cap_eff.is_some() { present |= checkpoint_sec::CAP_EFF; }
    if r.sec_cap_prm.is_some() { present |= checkpoint_sec::CAP_PRM; }
    if r.sec_cap_inh.is_some() { present |= checkpoint_sec::CAP_INH; }
    if r.sec_cap_bnd.is_some() { present |= checkpoint_sec::CAP_BND; }
    if r.sec_cap_amb.is_some() { present |= checkpoint_sec::CAP_AMB; }
    if r.sec_no_new_privs.is_some() { present |= checkpoint_sec::NO_NEW_PRIVS; }
    if r.sec_seccomp_mode.is_some() { present |= checkpoint_sec::SECCOMP_MODE; }
    if r.sec_seccomp_filters.is_some() { present |= checkpoint_sec::SECCOMP_FILTERS; }
    if r.apparmor_label.is_some() { present |= checkpoint_sec::APPARMOR; }
    if r.selinux_label.is_some() { present |= checkpoint_sec::SELINUX; }
    put_u32(out, present);
    if let Some(v) = r.sec_uid { put_u32(out, v); }
    if let Some(v) = r.sec_gid { put_u32(out, v); }
    if let Some(groups) = &r.sec_groups {
        // StrList convention (as for the inventory): count, then body.
        put_u32(out, groups.len() as u32);
        let strs: Vec<String> = groups.iter().map(|g| alloc::format!("{g}")).collect();
        let mut raw = Vec::new();
        StrList::put(&mut raw, &strs);
        out.extend_from_slice(&raw[4..]);
    }
    if let Some(v) = r.sec_cap_eff { put_u64(out, v); }
    if let Some(v) = r.sec_cap_prm { put_u64(out, v); }
    if let Some(v) = r.sec_cap_inh { put_u64(out, v); }
    if let Some(v) = r.sec_cap_bnd { put_u64(out, v); }
    if let Some(v) = r.sec_cap_amb { put_u64(out, v); }
    if let Some(v) = r.sec_no_new_privs { out.push(u8::from(v)); }
    if let Some(v) = r.sec_seccomp_mode { out.push(v); }
    if let Some(v) = r.sec_seccomp_filters { put_u32(out, v); }
    if let Some(v) = &r.apparmor_label {
        put_str(out, &v[..v.floor_char_boundary(256)]);
    }
    if let Some(v) = &r.selinux_label {
        put_str(out, &v[..v.floor_char_boundary(256)]);
    }
    let mut net_present: u8 = 0;
    if r.net_interface_count.is_some() { net_present |= 1; }
    if r.net_loopback_only.is_some() { net_present |= 2; }
    out.push(net_present);
    if let Some(v) = r.net_interface_count { put_u32(out, v); }
    if let Some(v) = r.net_loopback_only { out.push(u8::from(v)); }
    out.push(r.established_tcp);
    // File-lock absence proof outcome (protocol 19), appended.
    out.push(r.lock_absence);
}

/// Encodes an owned [`CheckpointCaptureReportOwned`] as one frame.
pub fn encode_checkpoint_capture_report(out: &mut Vec<u8>, report: &CheckpointCaptureReportOwned) {
    let mut raw = Vec::new();
    StrList::put(&mut raw, &report.inventory);
    frame(out, kind::CHECKPOINT_CAPTURE_REPORT, |o| {
        put_checkpoint_capture_report(o, report, report.inventory.len() as u32, &raw[4..])
    });
}

fn capped_str(s: &str, max: usize) -> &str {
    &s[..s.floor_char_boundary(max)]
}

fn put_restore_prepare_request(out: &mut Vec<u8>, r: &RestorePrepareRequestOwned) {
    put_str(out, &r.checkpoint_id);
    put_str(out, &r.new_container_id);
    put_str(out, &r.attempt_id);
    put_u32(out, r.timeout_secs);
    put_str(out, &r.registry_root);
    put_str(out, &r.expected_origin_instance_id);
    put_str(out, &r.manifest_origin_instance_id);
    put_str(out, &r.manifest_sha256_hex);
    put_str(out, &r.kernel_release);
    put_str(out, &r.architecture);
    put_str(out, &r.cgroup_mode);
    put_str(out, &r.criu_version);
    put_u32(out, r.format_version);
    out.push(r.ns_pid);
    out.push(r.ns_net);
    out.push(r.ns_ipc);
    out.push(r.net_mode);
    out.push(r.net_shape_ns);
    put_u32(out, r.shape_present);
    put_u32(out, r.interface_count);
    out.push(u8::from(r.loopback_only));
    out.push(r.established_tcp);
    out.push(r.stdin_kind);
    put_u64(out, r.stdin_pipe_inode);
    out.push(r.stdout_kind);
    put_u64(out, r.stdout_pipe_inode);
    out.push(r.stderr_kind);
    put_u64(out, r.stderr_pipe_inode);
    out.push(u8::from(r.tty));
    put_u32(out, r.sec_present);
    out.push(r.file_locks);
    out.push(u8::from(r.privileged));
    out.push(r.dest_init);
    out.push(u8::from(r.has_bind_mount));
    out.push(u8::from(r.has_volume));
    out.push(u8::from(r.has_device));
    out.push(u8::from(r.has_init_resource));
    out.push(u8::from(r.has_tty_resource));
    put_limits(out, &r.limits);
    // File inventory as StrList of `path␉size␉sha256hex` lines.
    let lines: Vec<String> = r
        .criu_files
        .iter()
        .map(|f| alloc::format!("{}\t{}\t{}", f.path, f.size_bytes, f.sha256_hex))
        .collect();
    put_u32(out, lines.len() as u32);
    let mut raw = Vec::new();
    StrList::put(&mut raw, &lines);
    out.extend_from_slice(&raw[4..]);
    put_str(out, &r.upper.path);
    put_u64(out, r.upper.size_bytes);
    put_str(out, &r.upper.sha256_hex);
    for payload in &r.etc {
        put_str(out, &payload.path);
        put_u64(out, payload.size_bytes);
        put_str(out, &payload.sha256_hex);
    }
    put_u32(out, r.layer_digests.len() as u32);
    let mut raw = Vec::new();
    StrList::put(&mut raw, &r.layer_digests);
    out.extend_from_slice(&raw[4..]);
    // ---- appended in protocol 20: security values for the bits
    // set in `sec_present`, fixed order; absent bits carry neutral
    // placeholders the decoder ignores beyond the mask.
    let has = |bit: u32| r.sec_present & bit != 0;
    put_u32(out, r.sec_uid.unwrap_or(0));
    put_u32(out, r.sec_gid.unwrap_or(0));
    if has(checkpoint_sec::GROUPS) {
        let groups: Vec<String> = match &r.sec_groups {
            Some(gs) => gs.iter().map(|g| alloc::format!("{g}")).collect(),
            None => Vec::new(),
        };
        put_u32(out, groups.len() as u32);
        let mut raw = Vec::new();
        StrList::put(&mut raw, &groups);
        out.extend_from_slice(&raw[4..]);
    } else {
        put_u32(out, 0);
    }
    put_u64(out, r.sec_cap_eff.unwrap_or(0));
    put_u64(out, r.sec_cap_prm.unwrap_or(0));
    put_u64(out, r.sec_cap_inh.unwrap_or(0));
    put_u64(out, r.sec_cap_bnd.unwrap_or(0));
    put_u64(out, r.sec_cap_amb.unwrap_or(0));
    out.push(u8::from(r.sec_no_new_privs.unwrap_or(false)));
    out.push(r.sec_seccomp_mode.unwrap_or(0));
    put_u32(out, r.sec_seccomp_filters.unwrap_or(0));
    put_str(out, r.apparmor_label.as_deref().unwrap_or(""));
    put_str(out, r.selinux_label.as_deref().unwrap_or(""));
    for label in &r.ext_labels {
        put_str(out, label);
    }
    put_u32(out, r.required_criu_caps.len() as u32);
    let mut raw = Vec::new();
    StrList::put(&mut raw, &r.required_criu_caps);
    out.extend_from_slice(&raw[4..]);
}

/// Encodes an owned [`RestorePrepareRequestOwned`] as one frame.
pub fn encode_restore_prepare_request(
    out: &mut Vec<u8>,
    request: &RestorePrepareRequestOwned,
) {
    frame(out, kind::RESTORE_PREPARE_QUERY, |o| {
        put_restore_prepare_request(o, request)
    });
}

fn put_restore_prepare_report(out: &mut Vec<u8>, r: &RestorePrepareReportOwned) {
    out.push(u8::from(r.ok));
    put_str(out, &r.error_code);
    out.push(r.stage);
    put_str(out, &r.reason_code);
    put_str(out, capped_str(&r.detail, restore_prep::MAX_DETAIL_LEN));
    out.push(u8::from(r.degraded));
    put_str(out, &r.attempt_id);
    put_str(out, &r.checkpoint_id);
    put_str(out, &r.new_container_id);
    put_u32(out, r.criu_files_verified);
    put_u64(out, r.staged_bytes);
    put_str(out, &r.cgroup_name);
    put_u64(out, r.new_stdout_pipe_inode);
    put_u64(out, r.new_stderr_pipe_inode);
    out.push(r.stdin_kind);
    // Protocol 22 appends: destination cgroup recovery identity.
    put_str(out, &r.cgroup_path);
    put_u64(out, r.cgroup_ino);
    put_u64(out, r.cgroup_dev);
}

/// Encodes an owned [`RestorePrepareReportOwned`] as one frame.
pub fn encode_restore_prepare_report(out: &mut Vec<u8>, report: &RestorePrepareReportOwned) {
    frame(out, kind::RESTORE_PREPARE_REPORT, |o| {
        put_restore_prepare_report(o, report)
    });
}

fn put_restore_prepare_discard_report(
    out: &mut Vec<u8>,
    r: &RestorePrepareDiscardReportOwned,
) {
    out.push(u8::from(r.ok));
    put_str(out, &r.error_code);
    put_str(out, capped_str(&r.detail, restore_prep::MAX_DETAIL_LEN));
    out.push(u8::from(r.degraded));
    put_str(out, &r.attempt_id);
}

/// Encodes an owned [`RestorePrepareDiscardReportOwned`] as one frame.
pub fn encode_restore_prepare_discard_report(
    out: &mut Vec<u8>,
    report: &RestorePrepareDiscardReportOwned,
) {
    frame(out, kind::RESTORE_PREPARE_DISCARD_REPORT, |o| {
        put_restore_prepare_discard_report(o, report)
    });
}

fn put_restore_execute_report(out: &mut Vec<u8>, r: &RestoreExecuteReportOwned) {
    out.push(u8::from(r.ok));
    put_str(out, &r.error_code);
    out.push(r.stage);
    put_str(out, capped_str(&r.detail, restore_prep::MAX_DETAIL_LEN));
    out.push(u8::from(r.degraded));
    put_str(out, &r.attempt_id);
    put_str(out, &r.checkpoint_id);
    put_str(out, &r.new_container_id);
    put_u32(out, r.root_pid);
    put_u64(out, r.root_starttime);
    put_u32(out, r.criu_pid);
    put_u32(out, r.criu_exit_code as u32);
    put_u32(out, r.helpers_killed);
    out.push(u8::from(r.criu_success));
}

/// Encodes an owned [`RestoreExecuteReportOwned`] as one frame.
pub fn encode_restore_execute_report(out: &mut Vec<u8>, report: &RestoreExecuteReportOwned) {
    frame(out, kind::RESTORE_EXECUTE_REPORT, |o| {
        put_restore_execute_report(o, report)
    });
}

pub fn encode_usage<S: AsRef<str>>(out: &mut Vec<u8>, lines: &[S]) {
    frame(out, kind::USAGE, |out| {
        StrList::put_capped(out, lines, MAX_BODY)
    });
}

/// Encodes a `Top` reply from the sender's lines.
pub fn encode_top<S: AsRef<str>>(out: &mut Vec<u8>, lines: &[S]) {
    frame(out, kind::TOP, |out| {
        StrList::put_capped(out, lines, MAX_BODY)
    });
}

/// Encodes a `UsbNodes` reply from the sender's lines.
pub fn encode_usb_nodes<S: AsRef<str>>(out: &mut Vec<u8>, lines: &[S]) {
    frame(out, kind::USB_NODES, |out| {
        StrList::put_capped(out, lines, MAX_BODY)
    });
}

/// Encodes an `FsEvents` frame from the sender's `OP\tPATH` lines.
pub fn encode_fs_events<S: AsRef<str>>(out: &mut Vec<u8>, lines: &[S]) {
    frame(out, kind::FS_EVENTS, |out| {
        StrList::put_capped(out, lines, MAX_BODY)
    });
}

/// Encodes a `Listening` reply from the sender's lines.
pub fn encode_listening<S: AsRef<str>>(out: &mut Vec<u8>, lines: &[S]) {
    frame(out, kind::LISTENING, |out| {
        StrList::put_capped(out, lines, MAX_BODY)
    });
}

/// Encodes a `Retain` frame from the sender's ids.
pub fn encode_retain<S: AsRef<str>>(out: &mut Vec<u8>, ids: &[S]) {
    frame(out, kind::RETAIN, |out| StrList::put(out, ids));
}

/// Encodes a `RetainLayers` frame from the sender's layer digests.
pub fn encode_retain_layers<S: AsRef<str>>(out: &mut Vec<u8>, digests: &[S]) {
    frame(out, kind::RETAIN_LAYERS, |out| StrList::put(out, digests));
}

/// A container's network, from the sender's side.
#[derive(Debug, Clone, Copy)]
pub struct Net<'a, S> {
    pub bridge: &'a str,
    pub ip: [u8; 4],
    pub prefix: u8,
    pub gateway: [u8; 4],
    pub extra_hosts: &'a [S],
    pub dns_names: &'a [S],
    /// `key=value` settings; see [`net_opts`].
    pub opts: &'a [S],
}

fn put_net_tail(out: &mut Vec<u8>, ip: [u8; 4], prefix: u8, gateway: [u8; 4]) {
    out.extend_from_slice(&ip);
    out.push(prefix);
    out.extend_from_slice(&gateway);
}

/// Encodes a `Run` frame straight from the sender's slices, without first
/// building a `RunSpec` (whose lists borrow from an encoded frame).
#[allow(clippy::too_many_arguments)]
pub fn encode_run<S: AsRef<str>>(
    out: &mut Vec<u8>,
    id: &str,
    layers: &[S],
    argv: &[S],
    env: &[S],
    cwd: &str,
    user: &str,
    hostname: &str,
    flags: u32,
    net: Net<'_, S>,
    mounts: &[S],
    limits: &Limits,
    caps: u64,
    opts: &[S],
    seccomp: &[u8],
) {
    frame(out, kind::RUN, |out| {
        put_str(out, id);
        StrList::put(out, layers);
        StrList::put(out, argv);
        StrList::put(out, env);
        put_str(out, cwd);
        put_str(out, user);
        put_str(out, hostname);
        put_u32(out, flags);
        put_str(out, net.bridge);
        put_net_tail(out, net.ip, net.prefix, net.gateway);
        StrList::put(out, net.extra_hosts);
        StrList::put(out, net.dns_names);
        StrList::put(out, mounts);
        put_limits(out, limits);
        put_u64(out, caps);
        StrList::put(out, net.opts);
        StrList::put(out, opts);
        put_bytes(out, seccomp);
    });
}

fn frame(out: &mut Vec<u8>, kind: u16, body: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    out.extend_from_slice(&[0; HEADER]);
    body(out);
    let len = (out.len() - start - 4) as u32;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
    out[start + 4..start + 6].copy_from_slice(&kind.to_le_bytes());
    // Bytes 6..HEADER are the request id: zero here, stamped by the
    // sender's transport (`stamp_request_id`) when the frame correlates
    // a reply to a request.
}

/// The correlation id of one encoded frame: 0 when the frame has no
/// complete header, or when it is unsolicited/fire-and-forget. Readable
/// even when the payload fails to decode, so a bad reply can still be
/// delivered (as an error) to its own request only.
pub fn request_id(frame: &[u8]) -> u64 {
    if frame.len() < HEADER {
        return 0;
    }
    u64::from_le_bytes(frame[6..HEADER].try_into().unwrap_or([0; 8]))
}

/// Stamps `id` into the header of the frame just encoded at the start of
/// `out` (the transports encode exactly one frame per buffer). A no-op
/// for id 0 and for a buffer too short to hold a header.
pub fn stamp_request_id(out: &mut Vec<u8>, id: u64) {
    if id != 0 && out.len() >= HEADER {
        out[6..HEADER].copy_from_slice(&id.to_le_bytes());
    }
}

/// Decodes one complete frame, returning its correlation id alongside.
pub fn decode_with_id(frame: &[u8]) -> Result<(u64, Msg<'_>), DecodeError> {
    Ok((request_id(frame), decode(frame)?))
}

impl Msg<'_> {
    /// Appends one encoded frame to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match *self {
            Msg::Hello(h) => frame(out, kind::HELLO, |o| {
                o.extend_from_slice(&h.protocol.to_le_bytes());
                for v in [h.init_start_ns, h.ready_ns, h.mem_total_kib, h.mem_available_kib] {
                    put_u64(o, v);
                }
            }),
            Msg::Ping(v) => frame(out, kind::PING, |o| put_u64(o, v)),
            Msg::Pong(v) => frame(out, kind::PONG, |o| put_u64(o, v)),
            Msg::Shutdown => frame(out, kind::SHUTDOWN, |_| {}),
            Msg::Error(s) => frame(out, kind::ERROR, |o| {
                let s = &s[..s.floor_char_boundary(MAX_BODY)];
                o.extend_from_slice(s.as_bytes());
            }),
            Msg::StatsRequest => frame(out, kind::STATS_REQUEST, |_| {}),
            Msg::Stats(st) => frame(out, kind::STATS, |o| {
                for v in [st.uptime_ns, st.mem_total_kib, st.mem_available_kib, st.agent_rss_kib, st.mem_used_kib, st.mem_stall, st.oom_kills] {
                    put_u64(o, v);
                }
                // Always emit the 8th and 9th words (u64::MAX for None) so any
                // future trailing fields stay at fixed offsets.
                put_u64(o, st.mem_balloon_kib.unwrap_or(u64::MAX));
                put_u64(o, st.mem_committed_kib.unwrap_or(u64::MAX));
            }),
            Msg::LayerQuery(d) => frame(out, kind::LAYER_QUERY, |o| put_str(o, d)),
            Msg::LayerStatus { present, diff_id } => frame(out, kind::LAYER_STATUS, |o| {
                o.push(u8::from(present));
                put_str(o, diff_id);
            }),
            Msg::LayerBegin(l) => frame(out, kind::LAYER_BEGIN, |o| {
                put_str(o, l.digest);
                put_u64(o, l.size);
            }),
            Msg::LayerStored(l) => frame(out, kind::LAYER_STORED, |o| {
                put_u64(o, l.unpacked_bytes);
                put_u64(o, l.elapsed_ns);
                put_str(o, l.diff_id);
            }),
            Msg::Run(r) => frame(out, kind::RUN, |o| {
                put_str(o, r.id);
                for list in [r.layers, r.argv, r.env] {
                    put_u32(o, list.count);
                    o.extend_from_slice(list.raw);
                }
                put_str(o, r.cwd);
                put_str(o, r.user);
                put_str(o, r.hostname);
                put_u32(o, r.flags);
                put_str(o, r.net.bridge);
                put_net_tail(o, r.net.ip, r.net.prefix, r.net.gateway);
                for list in [r.net.extra_hosts, r.net.dns_names, r.mounts] {
                    put_u32(o, list.count);
                    o.extend_from_slice(list.raw);
                }
                put_limits(o, &r.limits);
                put_u64(o, r.caps);
                put_u32(o, r.net.opts.count);
                o.extend_from_slice(r.net.opts.raw);
                put_u32(o, r.opts.count);
                o.extend_from_slice(r.opts.raw);
                put_bytes(o, r.seccomp);
            }),
            Msg::Started { id, pid, starting } => frame(out, kind::STARTED, |o| {
                put_str(o, id);
                put_u32(o, pid);
                // Only when set: a normal start's frame stays as it was.
                if starting {
                    o.push(1);
                }
            }),
            Msg::AwaitStart { id } => frame(out, kind::AWAIT_START, |o| put_str(o, id)),
            Msg::CancelStart { id } => frame(out, kind::CANCEL_START, |o| put_str(o, id)),
            Msg::Output { id, stream, data } => frame(out, kind::OUTPUT, |o| {
                put_str(o, id);
                o.push(stream as u8);
                put_bytes(o, data);
            }),
            Msg::Kill { id, signal } => frame(out, kind::KILL, |o| {
                put_str(o, id);
                put_u32(o, signal);
            }),
            Msg::Remove { id } => frame(out, kind::REMOVE, |o| put_str(o, id)),
            Msg::SetTime(ns) => frame(out, kind::SET_TIME, |o| put_u64(o, ns)),
            Msg::Input { id, data } => frame(out, kind::INPUT, |o| {
                put_str(o, id);
                put_bytes(o, data);
            }),
            Msg::CloseStdin { id } => frame(out, kind::CLOSE_STDIN, |o| put_str(o, id)),
            Msg::Resize { id, rows, cols } => frame(out, kind::RESIZE, |o| {
                put_str(o, id);
                o.extend_from_slice(&rows.to_le_bytes());
                o.extend_from_slice(&cols.to_le_bytes());
            }),
            Msg::Exec(e) => frame(out, kind::EXEC, |o| {
                put_str(o, e.container_id);
                put_str(o, e.exec_id);
                for list in [e.argv, e.env] {
                    put_u32(o, list.count);
                    o.extend_from_slice(list.raw);
                }
                put_str(o, e.cwd);
                put_str(o, e.user);
                put_u32(o, e.flags);
                put_u64(o, e.caps);
                put_u32(o, e.opts.count);
                o.extend_from_slice(e.opts.raw);
            }),
            Msg::Retain(ids) => frame(out, kind::RETAIN, |o| {
                put_u32(o, ids.count);
                o.extend_from_slice(ids.raw);
            }),
            Msg::UsageQuery => frame(out, kind::USAGE_QUERY, |_| {}),
            Msg::Usage(lines) => frame(out, kind::USAGE, |o| {
                put_u32(o, lines.count);
                o.extend_from_slice(lines.raw);
            }),
            Msg::RetainLayers(ids) => frame(out, kind::RETAIN_LAYERS, |o| {
                put_u32(o, ids.count);
                o.extend_from_slice(ids.raw);
            }),
            Msg::FsStatRequest { id, path } => frame(out, kind::FS_STAT_REQUEST, |o| {
                put_str(o, id);
                put_str(o, path);
            }),
            Msg::FsStat(e) => frame(out, kind::FS_STAT, |o| put_entry(o, &e)),
            Msg::FsListRequest { id, path } => frame(out, kind::FS_LIST_REQUEST, |o| {
                put_str(o, id);
                put_str(o, path);
            }),
            Msg::FsList { count, raw } => frame(out, kind::FS_LIST, |o| {
                put_u32(o, count);
                o.extend_from_slice(raw);
            }),
            Msg::FsRead { id, path, offset, len } => frame(out, kind::FS_READ, |o| {
                put_str(o, id);
                put_str(o, path);
                put_u64(o, offset);
                put_u32(o, len);
            }),
            Msg::FsData(d) => frame(out, kind::FS_DATA, |o| put_bytes(o, d)),
            Msg::FsReadLink { id, path } => frame(out, kind::FS_READ_LINK, |o| {
                put_str(o, id);
                put_str(o, path);
            }),
            Msg::MemoryPressure(p) => frame(out, kind::MEMORY_PRESSURE, |o| {
                put_u64(o, p.mem_available_kib);
                put_u64(o, p.mem_stall);
            }),
            Msg::RemoveVolume { name } => frame(out, kind::REMOVE_VOLUME, |o| put_str(o, name)),
            Msg::RemoveBridge { bridge } => frame(out, kind::REMOVE_BRIDGE, |o| put_str(o, bridge)),
            Msg::DnsRename { id, bridge, ip, ip6, v4, names } => frame(out, kind::DNS_RENAME, |o| {
                put_str(o, id);
                put_str(o, bridge);
                o.extend_from_slice(&ip);
                put_bytes(o, ip6);
                o.push(v4 as u8);
                put_u32(o, names.count);
                o.extend_from_slice(names.raw);
            }),
            Msg::Copy(c) => frame(out, kind::COPY, |o| {
                o.push(c.op);
                put_str(o, c.id);
                put_str(o, c.path);
                put_u32(o, c.flags);
                put_u32(o, c.layers.count);
                o.extend_from_slice(c.layers.raw);
                put_u32(o, c.mounts.count);
                o.extend_from_slice(c.mounts.raw);
            }),
            Msg::CopyStat { entry, link } => frame(out, kind::COPY_STAT, |o| {
                put_entry(o, &entry);
                put_str(o, link);
            }),
            Msg::CopyDone => frame(out, kind::COPY_DONE, |_| {}),
            Msg::Update { id, limits } => frame(out, kind::UPDATE, |o| {
                put_str(o, id);
                put_limits(o, &limits);
            }),
            Msg::Freeze { id, frozen } => frame(out, kind::FREEZE, |o| {
                put_str(o, id);
                o.push(u8::from(frozen));
            }),
            Msg::StatsQuery { id } => frame(out, kind::STATS_QUERY, |o| put_str(o, id)),
            Msg::ContainerStats(st) => frame(out, kind::CONTAINER_STATS, |o| put_container_stats(o, &st)),
            Msg::TopQuery { id } => frame(out, kind::TOP_QUERY, |o| put_str(o, id)),
            Msg::Top(lines) => frame(out, kind::TOP, |o| {
                put_u32(o, lines.count);
                o.extend_from_slice(lines.raw);
            }),
            Msg::ListenQuery { id } => frame(out, kind::LISTEN_QUERY, |o| put_str(o, id)),
            Msg::UsbNodesQuery => frame(out, kind::USB_NODES_QUERY, |_| {}),
            Msg::UsbNodes(lines) => frame(out, kind::USB_NODES, |o| {
                put_u32(o, lines.count);
                o.extend_from_slice(lines.raw);
            }),
            Msg::FsEvents(lines) => frame(out, kind::FS_EVENTS, |o| {
                put_u32(o, lines.count);
                o.extend_from_slice(lines.raw);
            }),
            Msg::SetEgressRoutes(routes) => frame(out, kind::SET_EGRESS_ROUTES, |o| {
                put_u32(o, routes.count);
                o.extend_from_slice(routes.raw);
            }),
            Msg::DiskUsageQuery => frame(out, kind::DISK_USAGE_QUERY, |_| {}),
            Msg::DiskUsage { in_use, capacity } => frame(out, kind::DISK_USAGE, |o| {
                put_u64(o, in_use);
                put_u64(o, capacity);
            }),
            Msg::TrimDisk => frame(out, kind::TRIM_DISK, |_| {}),
            Msg::DiskTrimmed { trimmed, in_use, capacity } => frame(out, kind::DISK_TRIMMED, |o| {
                put_u64(o, trimmed);
                put_u64(o, in_use);
                put_u64(o, capacity);
            }),
            Msg::CriuProbeQuery => frame(out, kind::CRIU_PROBE_QUERY, |_| {}),
            Msg::CriuProbeReport(r) => frame(out, kind::CRIU_PROBE_REPORT, |o| {
                put_criu_probe_report(
                    o,
                    r.state,
                    r.version,
                    r.has_version,
                    r.flags,
                    r.kernel_release,
                    r.architecture,
                    r.warnings.count,
                    r.warnings.raw,
                    r.detail,
                )
            }),
            Msg::CheckpointFactsQuery { container_id } => {
                frame(out, kind::CHECKPOINT_FACTS_QUERY, |o| {
                    put_str(o, container_id)
                })
            }
            Msg::CheckpointFactsReport(r) => frame(out, kind::CHECKPOINT_FACTS_REPORT, |o| {
                put_checkpoint_facts_report(
                    o,
                    &CheckpointFactsReportOwned {
                        state: r.state,
                        root_pid: r.root_pid,
                        root_starttime: r.root_starttime,
                        root_ppid: r.root_ppid,
                        tree_count: r.tree_count,
                        exec_count: r.exec_count,
                        root_state: r.root_state,
                        tty: r.tty,
                        ns_codes: r.ns_codes,
                        mount_flags: r.mount_flags,
                        upper_size: r.upper_size,
                        upper_files: r.upper_files,
                        etc_sizes: r.etc_sizes,
                        stdin_kind: r.stdin_kind,
                        stdout_kind: r.stdout_kind,
                        stderr_kind: r.stderr_kind,
                        comm: String::from(r.comm),
                        detail: String::from(r.detail),
                    },
                )
            }),
            Msg::CheckpointCaptureQuery {
                checkpoint_id,
                container_id,
                root_pid,
                root_starttime,
                timeout_secs,
            } => frame(out, kind::CHECKPOINT_CAPTURE_QUERY, |o| {
                put_str(o, checkpoint_id);
                put_str(o, container_id);
                put_u32(o, root_pid);
                put_u64(o, root_starttime);
                put_u32(o, timeout_secs);
            }),
            Msg::CheckpointCaptureReport(r) => frame(out, kind::CHECKPOINT_CAPTURE_REPORT, |o| {
                put_checkpoint_capture_report(o, &r.to_owned(), r.inventory.count, r.inventory.raw)
            }),
            Msg::CheckpointFileQuery {
                checkpoint_id,
                path,
                offset,
                len,
            } => frame(out, kind::CHECKPOINT_FILE_QUERY, |o| {
                put_str(o, checkpoint_id);
                put_str(o, path);
                put_u64(o, offset);
                put_u32(o, len);
            }),
            Msg::CheckpointFileData(data) => {
                frame(out, kind::CHECKPOINT_FILE_DATA, |o| put_bytes(o, data))
            }
            Msg::CheckpointDiscard { checkpoint_id } => {
                frame(out, kind::CHECKPOINT_DISCARD, |o| put_str(o, checkpoint_id))
            }
            Msg::RestorePrepareQuery(r) => frame(out, kind::RESTORE_PREPARE_QUERY, |o| {
                put_restore_prepare_request(o, &r.to_owned())
            }),
            Msg::RestorePrepareReport(r) => {
                frame(out, kind::RESTORE_PREPARE_REPORT, |o| {
                    put_restore_prepare_report(o, &r.to_owned())
                })
            }
            Msg::RestorePrepareDiscard { attempt_id } => {
                frame(out, kind::RESTORE_PREPARE_DISCARD, |o| put_str(o, attempt_id))
            }
            Msg::RestorePrepareDiscardReport(r) => {
                frame(out, kind::RESTORE_PREPARE_DISCARD_REPORT, |o| {
                    put_restore_prepare_discard_report(o, &r.to_owned())
                })
            }
            Msg::RestoreExecuteQuery {
                attempt_id,
                timeout_secs,
            } => frame(out, kind::RESTORE_EXECUTE_QUERY, |o| {
                put_str(o, attempt_id);
                put_u32(o, timeout_secs);
            }),
            Msg::RestoreExecuteReport(r) => {
                frame(out, kind::RESTORE_EXECUTE_REPORT, |o| {
                    put_restore_execute_report(o, &r.to_owned())
                })
            }
            Msg::StartExec { id } => frame(out, kind::START_EXEC, |o| put_str(o, id)),
            Msg::Listening(lines) => frame(out, kind::LISTENING, |o| {
                put_u32(o, lines.count);
                o.extend_from_slice(lines.raw);
            }),
            Msg::NetAttach { id, ifname, net } => frame(out, kind::NET_ATTACH, |o| {
                put_str(o, id);
                put_str(o, ifname);
                put_str(o, net.bridge);
                put_net_tail(o, net.ip, net.prefix, net.gateway);
                for list in [net.extra_hosts, net.dns_names, net.opts] {
                    put_u32(o, list.count);
                    o.extend_from_slice(list.raw);
                }
            }),
            Msg::NetDetach { id, ifname, bridge, ip } => frame(out, kind::NET_DETACH, |o| {
                put_str(o, id);
                put_str(o, ifname);
                put_str(o, bridge);
                o.extend_from_slice(&ip);
            }),
            Msg::Route { dst, prefix, via, add } => frame(out, kind::ROUTE, |o| {
                o.extend_from_slice(&dst);
                o.push(prefix);
                o.extend_from_slice(&via);
                o.push(add as u8);
            }),
            Msg::UplinkQuery => frame(out, kind::UPLINK_QUERY, |_| {}),
            Msg::Uplink { ip, gateway } => frame(out, kind::UPLINK, |o| {
                o.extend_from_slice(&ip);
                o.extend_from_slice(&gateway);
            }),
            Msg::SetUplink { ip, prefix, gateway, dns } => frame(out, kind::SET_UPLINK, |o| {
                o.extend_from_slice(&ip);
                o.push(prefix);
                o.extend_from_slice(&gateway);
                o.extend_from_slice(&dns);
            }),
            Msg::Ack => frame(out, kind::ACK, |_| {}),
            Msg::InputConsumed { id, bytes } => frame(out, kind::INPUT_CONSUMED, |o| {
                put_str(o, id);
                put_u32(o, bytes);
            }),
            Msg::Publish(p) => frame(out, kind::PUBLISH, |o| {
                put_str(o, p.id);
                put_u32(o, u32::from(p.udp));
                put_u32(o, u32::from_be_bytes(p.host_ip));
                put_u32(o, u32::from(p.host_port));
                put_u32(o, u32::from_be_bytes(p.to_ip));
                put_u32(o, u32::from(p.to_port));
            }),
            Msg::Unpublish { id } => frame(out, kind::UNPUBLISH, |o| put_str(o, id)),
            Msg::Exited(e) => frame(out, kind::EXITED, |o| {
                put_str(o, e.id);
                put_u32(o, e.code as u32);
                put_u64(o, e.setup_ns);
                put_u64(o, e.run_ns);
                o.push(e.oom_killed as u8);
            }),
        }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().map_err(|_| DecodeError::Truncated)?))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(|_| DecodeError::Truncated)?))
    }

    fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    fn str(&mut self) -> Result<&'a str, DecodeError> {
        core::str::from_utf8(self.bytes()?).map_err(|_| DecodeError::BadUtf8)
    }

    /// Validates a list and returns it as a borrowed view.
    fn list(&mut self) -> Result<StrList<'a>, DecodeError> {
        let count = self.u32()?;
        let start = self.pos;
        for _ in 0..count {
            self.str()?;
        }
        Ok(StrList { count, raw: &self.buf[start..self.pos] })
    }

    fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

/// Returns the total size of the frame at the start of `buf` once its header
/// is available, so readers can size exactly one read for the body.
pub fn frame_len(header: &[u8; 4]) -> Result<usize, DecodeError> {
    let len = u32::from_le_bytes(*header) as usize;
    // `len` counts kind (2) + request_id (8) + payload.
    if len < HEADER - 4 || len + 4 > MAX_FRAME {
        return Err(DecodeError::TooLarge(len));
    }
    Ok(len + 4)
}

/// Decodes one complete frame (header included).
pub fn decode(frame: &[u8]) -> Result<Msg<'_>, DecodeError> {
    if frame.len() < HEADER {
        return Err(DecodeError::Truncated);
    }
    let kind = u16::from_le_bytes([frame[4], frame[5]]);
    let mut r = Reader { buf: &frame[HEADER..], pos: 0 };
    Ok(match kind {
        kind::HELLO => Msg::Hello(Hello {
            protocol: r.u16()?,
            init_start_ns: r.u64()?,
            ready_ns: r.u64()?,
            mem_total_kib: r.u64()?,
            mem_available_kib: r.u64()?,
        }),
        kind::PING => Msg::Ping(r.u64()?),
        kind::PONG => Msg::Pong(r.u64()?),
        kind::SHUTDOWN => Msg::Shutdown,
        kind::ERROR => Msg::Error(core::str::from_utf8(r.rest()).map_err(|_| DecodeError::BadUtf8)?),
        kind::STATS_REQUEST => Msg::StatsRequest,
        kind::STATS => Msg::Stats(Stats {
            uptime_ns: r.u64()?,
            mem_total_kib: r.u64()?,
            mem_available_kib: r.u64()?,
            agent_rss_kib: r.u64()?,
            // An agent from before the field sends four words.
            mem_used_kib: if r.remaining() >= 8 { r.u64()? } else { 0 },
            mem_stall: if r.remaining() >= 8 { r.u64()? } else { 0 },
            oom_kills: if r.remaining() >= 8 { r.u64()? } else { 0 },
            mem_balloon_kib: if r.remaining() >= 8 {
                let v = r.u64()?;
                (v != u64::MAX).then_some(v)
            } else {
                None
            },
            mem_committed_kib: if r.remaining() >= 8 {
                let v = r.u64()?;
                (v != u64::MAX).then_some(v)
            } else {
                None
            },
        }),
        kind::LAYER_QUERY => Msg::LayerQuery(r.str()?),
        kind::LAYER_STATUS => Msg::LayerStatus { present: r.u8()? != 0, diff_id: r.str()? },
        kind::LAYER_BEGIN => Msg::LayerBegin(LayerBegin { digest: r.str()?, size: r.u64()? }),
        kind::LAYER_STORED => Msg::LayerStored(LayerStored { unpacked_bytes: r.u64()?, elapsed_ns: r.u64()?, diff_id: r.str()? }),
        kind::RUN => Msg::Run({
            let mut run = RunSpec {
                id: r.str()?,
                layers: r.list()?,
                argv: r.list()?,
                env: r.list()?,
                cwd: r.str()?,
                user: r.str()?,
                hostname: r.str()?,
                flags: r.u32()?,
                net: NetSpec {
                    bridge: r.str()?,
                    ip: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
                    prefix: r.u8()?,
                    gateway: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
                    extra_hosts: r.list()?,
                    dns_names: r.list()?,
                    opts: StrList::default(),
                },
                mounts: r.list()?,
                limits: read_limits(&mut r)?,
                caps: r.u64()?,
                opts: StrList::default(),
                seccomp: &[],
            };
            // Last, and absent from an older daemon.
            if r.remaining() >= 4 {
                run.net.opts = r.list()?;
            }
            if r.remaining() >= 4 {
                run.opts = r.list()?;
            }
            if r.remaining() >= 4 {
                run.seccomp = r.bytes()?;
            }
            run
        }),
        kind::STARTED => Msg::Started {
            id: r.str()?,
            pid: r.u32()?,
            // An older agent doesn't say: its root was in place.
            starting: r.remaining() >= 1 && r.u8()? != 0,
        },
        kind::AWAIT_START => Msg::AwaitStart { id: r.str()? },
        kind::CANCEL_START => Msg::CancelStart { id: r.str()? },
        kind::OUTPUT => {
            let id = r.str()?;
            let stream = match r.u8()? {
                1 => Stream::Stdout,
                _ => Stream::Stderr,
            };
            Msg::Output { id, stream, data: r.bytes()? }
        }
        kind::EXITED => Msg::Exited(Exited {
            id: r.str()?,
            code: r.u32()? as i32,
            setup_ns: r.u64()?,
            run_ns: r.u64()?,
            // An older agent doesn't say.
            oom_killed: r.remaining() >= 1 && r.u8()? != 0,
        }),
        kind::KILL => Msg::Kill { id: r.str()?, signal: r.u32()? },
        kind::REMOVE => Msg::Remove { id: r.str()? },
        kind::SET_TIME => Msg::SetTime(r.u64()?),
        kind::INPUT => Msg::Input { id: r.str()?, data: r.bytes()? },
        kind::CLOSE_STDIN => Msg::CloseStdin { id: r.str()? },
        kind::RESIZE => Msg::Resize { id: r.str()?, rows: r.u16()?, cols: r.u16()? },
        kind::EXEC => Msg::Exec(ExecSpec {
            container_id: r.str()?,
            exec_id: r.str()?,
            argv: r.list()?,
            env: r.list()?,
            cwd: r.str()?,
            user: r.str()?,
            flags: r.u32()?,
            caps: r.u64()?,
            opts: if r.remaining() >= 4 { r.list()? } else { StrList { count: 0, raw: &[] } },
        }),
        kind::RETAIN => Msg::Retain(r.list()?),
        kind::RETAIN_LAYERS => Msg::RetainLayers(r.list()?),
        kind::USAGE_QUERY => Msg::UsageQuery,
        kind::USAGE => Msg::Usage(r.list()?),
        kind::FS_STAT_REQUEST => Msg::FsStatRequest { id: r.str()?, path: r.str()? },
        kind::FS_STAT => Msg::FsStat(read_entry(&mut r)?),
        kind::FS_LIST_REQUEST => Msg::FsListRequest { id: r.str()?, path: r.str()? },
        kind::FS_READ_LINK => Msg::FsReadLink { id: r.str()?, path: r.str()? },
        kind::FS_LIST => {
            let count = r.u32()?;
            let start = r.pos;
            for _ in 0..count {
                read_entry(&mut r)?;
            }
            Msg::FsList { count, raw: &r.buf[start..r.pos] }
        }
        kind::FS_READ => Msg::FsRead { id: r.str()?, path: r.str()?, offset: r.u64()?, len: r.u32()? },
        kind::FS_DATA => Msg::FsData(r.bytes()?),
        kind::MEMORY_PRESSURE => Msg::MemoryPressure(MemoryPressure {
            mem_available_kib: r.u64()?,
            mem_stall: r.u64()?,
        }),
        kind::REMOVE_VOLUME => Msg::RemoveVolume { name: r.str()? },
        kind::REMOVE_BRIDGE => Msg::RemoveBridge { bridge: r.str()? },
        kind::DNS_RENAME => {
            let id = r.str()?;
            let bridge = r.str()?;
            let ip = r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?;
            let ip6 = r.bytes()?;
            let v4 = r.u8()? != 0;
            let names = r.list()?;
            // The address is empty or a whole IPv6 address, and the list is
            // bounded, so the guest never reads a half address or a frame of
            // endless names.
            if !(ip6.is_empty() || ip6.len() == 16) || names.len() > MAX_DNS_NAMES {
                return Err(DecodeError::Truncated);
            }
            Msg::DnsRename { id, bridge, ip, ip6, v4, names }
        }
        kind::COPY => Msg::Copy(CopySpec {
            op: r.u8()?,
            id: r.str()?,
            path: r.str()?,
            flags: r.u32()?,
            layers: r.list()?,
            // Trailing list; absent from an older daemon.
            mounts: if r.remaining() >= 4 { r.list()? } else { StrList::default() },
        }),
        kind::COPY_STAT => Msg::CopyStat { entry: read_entry(&mut r)?, link: r.str()? },
        kind::COPY_DONE => Msg::CopyDone,
        kind::UPDATE => Msg::Update { id: r.str()?, limits: read_limits(&mut r)? },
        kind::FREEZE => Msg::Freeze { id: r.str()?, frozen: r.u8()? != 0 },
        kind::STATS_QUERY => Msg::StatsQuery { id: r.str()? },
        kind::CONTAINER_STATS => Msg::ContainerStats(read_container_stats(&mut r)?),
        kind::TOP_QUERY => Msg::TopQuery { id: r.str()? },
        kind::TOP => Msg::Top(r.list()?),
        kind::LISTEN_QUERY => Msg::ListenQuery { id: r.str()? },
        kind::LISTENING => Msg::Listening(r.list()?),
        kind::USB_NODES_QUERY => Msg::UsbNodesQuery,
        kind::USB_NODES => Msg::UsbNodes(r.list()?),
        kind::FS_EVENTS => Msg::FsEvents(r.list()?),
        kind::SET_EGRESS_ROUTES => Msg::SetEgressRoutes(r.list()?),
        kind::DISK_USAGE_QUERY => Msg::DiskUsageQuery,
        kind::DISK_USAGE => Msg::DiskUsage { in_use: r.u64()?, capacity: r.u64()? },
        kind::TRIM_DISK => Msg::TrimDisk,
        kind::DISK_TRIMMED => Msg::DiskTrimmed { trimmed: r.u64()?, in_use: r.u64()?, capacity: r.u64()? },
        kind::CRIU_PROBE_QUERY => Msg::CriuProbeQuery,
        kind::CRIU_PROBE_REPORT => {
            let state = r.u8()?;
            let has_version = r.u8()? != 0;
            let version = [r.u32()?, r.u32()?, r.u32()?];
            let flags = r.u32()?;
            let kernel_release = r.str()?;
            let architecture = r.str()?;
            let warnings = r.list()?;
            let detail = r.str()?;
            // Producer bounds, re-enforced: a hostile peer cannot
            // smuggle unbounded strings through a probe report.
            if kernel_release.len() > 128
                || architecture.len() > 64
                || detail.len() > 512
                || warnings.count as usize > MAX_CRIU_PROBE_WARNINGS
            {
                return Err(DecodeError::Truncated);
            }
            Msg::CriuProbeReport(CriuProbeReport {
                state,
                version,
                has_version,
                flags,
                kernel_release,
                architecture,
                warnings,
                detail,
            })
        }
        kind::CHECKPOINT_FACTS_QUERY => Msg::CheckpointFactsQuery {
            container_id: r.str()?,
        },
        kind::CHECKPOINT_FACTS_REPORT => {
            let state = r.u8()?;
            let root_pid = r.u32()?;
            let root_starttime = r.u64()?;
            let root_ppid = r.u32()?;
            let tree_count = r.u32()?;
            let exec_count = r.u32()?;
            let root_state = r.u8()?;
            let tty = r.u8()? != 0;
            let ns_raw = r.take(7)?;
            let mut ns_codes = [0u8; 7];
            ns_codes.copy_from_slice(ns_raw);
            let mount_flags = r.u32()?;
            let upper_size = r.u64()?;
            let upper_files = r.u32()?;
            let etc_sizes = [r.u64()?, r.u64()?, r.u64()?];
            let stdin_kind = r.u8()?;
            let stdout_kind = r.u8()?;
            let stderr_kind = r.u8()?;
            let comm = r.str()?;
            let detail = r.str()?;
            if comm.len() > 64 || detail.len() > 512 {
                return Err(DecodeError::Truncated);
            }
            Msg::CheckpointFactsReport(CheckpointFactsReport {
                state,
                root_pid,
                root_starttime,
                root_ppid,
                tree_count,
                exec_count,
                root_state,
                tty,
                ns_codes,
                mount_flags,
                upper_size,
                upper_files,
                etc_sizes,
                stdin_kind,
                stdout_kind,
                stderr_kind,
                comm,
                detail,
            })
        }
        kind::CHECKPOINT_CAPTURE_QUERY => Msg::CheckpointCaptureQuery {
            checkpoint_id: r.str()?,
            container_id: r.str()?,
            root_pid: r.u32()?,
            root_starttime: r.u64()?,
            timeout_secs: r.u32()?,
        },
        kind::CHECKPOINT_CAPTURE_REPORT => {
            let state = r.u8()?;
            let resumed = r.u8()? != 0;
            let root_pid = r.u32()?;
            let root_starttime = r.u64()?;
            let tree_count = r.u32()?;
            let criu_file_count = r.u32()?;
            let criu_total_bytes = r.u64()?;
            let upper_size = r.u64()?;
            let upper_files = r.u32()?;
            let inventory = r.list()?;
            let detail = r.str()?;
            if detail.len() > 512 || inventory.count as usize > MAX_CHECKPOINT_FILES {
                return Err(DecodeError::Truncated);
            }
            let sampled_stdin_kind = r.u8()?;
            let sampled_stdout_kind = r.u8()?;
            let sampled_stderr_kind = r.u8()?;
            if sampled_stdin_kind > checkpoint_stdio::UNKNOWN
                || sampled_stdout_kind > checkpoint_stdio::UNKNOWN
                || sampled_stderr_kind > checkpoint_stdio::UNKNOWN
            {
                return Err(DecodeError::Truncated);
            }
            let stdin_inode = r.u64()?;
            let stdout_inode = r.u64()?;
            let stderr_inode = r.u64()?;
            let sec_present = r.u32()?;
            if sec_present & !checkpoint_sec::ALL != 0 {
                return Err(DecodeError::Truncated);
            }
            let has = |bit: u32| sec_present & bit != 0;
            let sec_uid = if has(checkpoint_sec::UID) { r.u32()? } else { 0 };
            let sec_gid = if has(checkpoint_sec::GID) { r.u32()? } else { 0 };
            let sec_groups = if has(checkpoint_sec::GROUPS) {
                let groups = r.list()?;
                if groups.count > 256 {
                    return Err(DecodeError::Truncated);
                }
                for g in groups.iter() {
                    if g.parse::<u32>().is_err() {
                        return Err(DecodeError::Truncated);
                    }
                }
                groups
            } else {
                StrList::default()
            };
            let sec_cap_eff = if has(checkpoint_sec::CAP_EFF) { r.u64()? } else { 0 };
            let sec_cap_prm = if has(checkpoint_sec::CAP_PRM) { r.u64()? } else { 0 };
            let sec_cap_inh = if has(checkpoint_sec::CAP_INH) { r.u64()? } else { 0 };
            let sec_cap_bnd = if has(checkpoint_sec::CAP_BND) { r.u64()? } else { 0 };
            let sec_cap_amb = if has(checkpoint_sec::CAP_AMB) { r.u64()? } else { 0 };
            let sec_no_new_privs = has(checkpoint_sec::NO_NEW_PRIVS) && r.u8()? != 0;
            if has(checkpoint_sec::NO_NEW_PRIVS) {
                // value already consumed above
            }
            let sec_seccomp_mode = if has(checkpoint_sec::SECCOMP_MODE) {
                let mode = r.u8()?;
                if mode > checkpoint_sec::SECCOMP_FILTER {
                    return Err(DecodeError::Truncated);
                }
                mode
            } else { 0 };
            let sec_seccomp_filters = if has(checkpoint_sec::SECCOMP_FILTERS) { r.u32()? } else { 0 };
            let apparmor_label = if has(checkpoint_sec::APPARMOR) {
                let label = r.str()?;
                if label.len() > 256 { return Err(DecodeError::Truncated); }
                label
            } else { "" };
            let selinux_label = if has(checkpoint_sec::SELINUX) {
                let label = r.str()?;
                if label.len() > 256 { return Err(DecodeError::Truncated); }
                label
            } else { "" };
            let net_present = r.u8()?;
            if net_present & !0b11 != 0 {
                return Err(DecodeError::Truncated);
            }
            let net_interface_count = if net_present & 1 != 0 { r.u32()? } else { 0 };
            let net_loopback_only = net_present & 2 != 0 && r.u8()? != 0;
            let established_tcp = r.u8()?;
            if established_tcp > checkpoint_tcp::ABSENT_PROVEN {
                return Err(DecodeError::Truncated);
            }
            let lock_absence = r.u8()?;
            if lock_absence > checkpoint_lock::ABSENT_PROVEN {
                return Err(DecodeError::Truncated);
            }
            Msg::CheckpointCaptureReport(CheckpointCaptureReport {
                state,
                resumed,
                root_pid,
                root_starttime,
                tree_count,
                criu_file_count,
                criu_total_bytes,
                upper_size,
                upper_files,
                inventory,
                detail,
                sampled_stdin_kind,
                sampled_stdout_kind,
                sampled_stderr_kind,
                stdin_inode,
                stdout_inode,
                stderr_inode,
                sec_present,
                sec_uid,
                sec_gid,
                sec_groups,
                sec_cap_eff,
                sec_cap_prm,
                sec_cap_inh,
                sec_cap_bnd,
                sec_cap_amb,
                sec_no_new_privs,
                sec_seccomp_mode,
                sec_seccomp_filters,
                apparmor_label,
                selinux_label,
                net_present,
                net_interface_count,
                net_loopback_only,
                established_tcp,
                lock_absence,
            })
        }
        kind::CHECKPOINT_FILE_QUERY => Msg::CheckpointFileQuery {
            checkpoint_id: r.str()?,
            path: r.str()?,
            offset: r.u64()?,
            len: r.u32()?,
        },
        kind::CHECKPOINT_FILE_DATA => {
            let data = r.bytes()?;
            if data.len() > MAX_CHECKPOINT_CHUNK {
                return Err(DecodeError::Truncated);
            }
            Msg::CheckpointFileData(data)
        }
        kind::CHECKPOINT_DISCARD => Msg::CheckpointDiscard {
            checkpoint_id: r.str()?,
        },
        kind::RESTORE_PREPARE_QUERY => {
            let checkpoint_id = r.str()?;
            let new_container_id = r.str()?;
            let attempt_id = r.str()?;
            let timeout_secs = r.u32()?;
            let registry_root = r.str()?;
            let expected_origin_instance_id = r.str()?;
            let manifest_origin_instance_id = r.str()?;
            let manifest_sha256_hex = r.str()?;
            let kernel_release = r.str()?;
            let architecture = r.str()?;
            let cgroup_mode = r.str()?;
            let criu_version = r.str()?;
            let format_version = r.u32()?;
            let ns_pid = r.u8()?;
            let ns_net = r.u8()?;
            let ns_ipc = r.u8()?;
            let net_mode = r.u8()?;
            let net_shape_ns = r.u8()?;
            let shape_present = r.u32()?;
            let interface_count = r.u32()?;
            let loopback_only = r.u8()? != 0;
            let established_tcp = r.u8()?;
            let stdin_kind = r.u8()?;
            let stdin_pipe_inode = r.u64()?;
            let stdout_kind = r.u8()?;
            let stdout_pipe_inode = r.u64()?;
            let stderr_kind = r.u8()?;
            let stderr_pipe_inode = r.u64()?;
            let tty = r.u8()? != 0;
            let sec_present = r.u32()?;
            let file_locks = r.u8()?;
            let privileged = r.u8()? != 0;
            let dest_init = r.u8()?;
            let has_bind_mount = r.u8()? != 0;
            let has_volume = r.u8()? != 0;
            let has_device = r.u8()? != 0;
            let has_init_resource = r.u8()? != 0;
            let has_tty_resource = r.u8()? != 0;
            let limits = read_limits(&mut r)?;
            let criu_files = r.list()?;
            let upper_path = r.str()?;
            let upper_size = r.u64()?;
            let upper_sha256_hex = r.str()?;
            let mut etc_paths = [""; 3];
            let mut etc_sizes = [0u64; 3];
            let mut etc_sha256_hex = [""; 3];
            for i in 0..3 {
                etc_paths[i] = r.str()?;
                etc_sizes[i] = r.u64()?;
                etc_sha256_hex[i] = r.str()?;
            }
            let layer_digests = r.list()?;
            // Protocol 20 appends: security values (fixed order),
            // the three `/etc` CRIU labels, required-cap tokens.
            let sec_uid = r.u32()?;
            let sec_gid = r.u32()?;
            let sec_groups = r.list()?;
            let sec_cap_eff = r.u64()?;
            let sec_cap_prm = r.u64()?;
            let sec_cap_inh = r.u64()?;
            let sec_cap_bnd = r.u64()?;
            let sec_cap_amb = r.u64()?;
            let sec_no_new_privs = r.u8()? != 0;
            let sec_seccomp_mode = r.u8()?;
            let sec_seccomp_filters = r.u32()?;
            let apparmor_label = r.str()?;
            let selinux_label = r.str()?;
            let ext_labels = [r.str()?, r.str()?, r.str()?];
            let required_criu_caps = r.list()?;
            // Bounds: every string bounded, codes in range, hashes
            // well-formed, inventories within their caps.
            let ids_ok = checkpoint_id.len() <= restore_prep::MAX_ID_LEN
                && new_container_id.len() <= restore_prep::MAX_ID_LEN
                && attempt_id.len() <= restore_prep::MAX_ID_LEN
                && registry_root.len() <= restore_prep::MAX_REGISTRY_ROOT_LEN
                && expected_origin_instance_id.len() <= restore_prep::MAX_ID_LEN
                && manifest_origin_instance_id.len() <= restore_prep::MAX_ID_LEN
                && kernel_release.len() <= 128
                && architecture.len() <= 32
                && cgroup_mode.len() <= 16
                && criu_version.len() <= 32
                && upper_path.len() <= restore_prep::MAX_PATH_LEN
                && etc_paths.iter().all(|p| p.len() <= restore_prep::MAX_PATH_LEN);
            let hashes_ok = is_sha256_hex(manifest_sha256_hex)
                && is_sha256_hex(upper_sha256_hex)
                && etc_sha256_hex.iter().all(|h| is_sha256_hex(h));
            let codes_ok = ns_pid <= restore_prep::NS_UNKNOWN
                && ns_net <= restore_prep::NS_UNKNOWN
                && ns_ipc <= restore_prep::NS_UNKNOWN
                && net_shape_ns <= restore_prep::NS_UNKNOWN
                && net_mode <= restore_prep::NET_OTHER
                && established_tcp <= checkpoint_tcp::ABSENT_PROVEN
                && stdin_kind <= restore_prep::STREAM_UNSUPPORTED
                && stdout_kind <= restore_prep::STREAM_UNSUPPORTED
                && stderr_kind <= restore_prep::STREAM_UNSUPPORTED
                && file_locks <= checkpoint_lock::ABSENT_PROVEN
                && dest_init <= restore_prep::INIT_TRUE
                && shape_present & !(restore_prep::SHAPE_INTERFACE_COUNT
                    | restore_prep::SHAPE_LOOPBACK_ONLY) == 0
                && sec_present & !checkpoint_sec::ALL == 0;
            let files_ok = criu_files.count as usize <= restore_prep::MAX_FILES
                && criu_files
                    .iter()
                    .all(|line| line.len() <= 640 && parse_prepare_file_line(line).is_some());
            let layers_ok = layer_digests.count as usize <= restore_prep::MAX_LAYERS
                && layer_digests.iter().all(|d| !d.is_empty() && d.len() <= 128);
            let sec_ok = apparmor_label.len() <= 256
                && selinux_label.len() <= 256
                && sec_seccomp_mode <= checkpoint_sec::SECCOMP_FILTER
                && sec_groups.count as usize <= 64
                && sec_groups.iter().all(|g| !g.is_empty() && g.len() <= 10 && g.bytes().all(|b| b.is_ascii_digit()))
                && ext_labels.iter().all(|l| l.len() <= 64)
                && required_criu_caps.count as usize <= 32
                && required_criu_caps
                    .iter()
                    .all(|c| !c.is_empty() && c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
            if !ids_ok || !hashes_ok || !codes_ok || !files_ok || !layers_ok || !sec_ok {
                return Err(DecodeError::Truncated);
            }
            Msg::RestorePrepareQuery(RestorePrepareRequest {
                checkpoint_id,
                new_container_id,
                attempt_id,
                timeout_secs,
                registry_root,
                expected_origin_instance_id,
                manifest_origin_instance_id,
                manifest_sha256_hex,
                kernel_release,
                architecture,
                cgroup_mode,
                criu_version,
                format_version,
                ns_pid,
                ns_net,
                ns_ipc,
                net_mode,
                net_shape_ns,
                shape_present,
                interface_count,
                loopback_only,
                established_tcp,
                stdin_kind,
                stdin_pipe_inode,
                stdout_kind,
                stdout_pipe_inode,
                stderr_kind,
                stderr_pipe_inode,
                tty,
                sec_present,
                file_locks,
                privileged,
                dest_init,
                has_bind_mount,
                has_volume,
                has_device,
                has_init_resource,
                has_tty_resource,
                limits,
                criu_files,
                upper_path,
                upper_size,
                upper_sha256_hex,
                etc_paths,
                etc_sizes,
                etc_sha256_hex,
                layer_digests,
                sec_uid,
                sec_gid,
                sec_groups,
                sec_cap_eff,
                sec_cap_prm,
                sec_cap_inh,
                sec_cap_bnd,
                sec_cap_amb,
                sec_no_new_privs,
                sec_seccomp_mode,
                sec_seccomp_filters,
                apparmor_label,
                selinux_label,
                ext_labels,
                required_criu_caps,
            })
        }
        kind::RESTORE_PREPARE_REPORT => {
            let ok = r.u8()? != 0;
            let error_code = r.str()?;
            let stage = r.u8()?;
            let reason_code = r.str()?;
            let detail = r.str()?;
            let degraded = r.u8()? != 0;
            let attempt_id = r.str()?;
            let checkpoint_id = r.str()?;
            let new_container_id = r.str()?;
            let criu_files_verified = r.u32()?;
            let staged_bytes = r.u64()?;
            let cgroup_name = r.str()?;
            let new_stdout_pipe_inode = r.u64()?;
            let new_stderr_pipe_inode = r.u64()?;
            let stdin_kind = r.u8()?;
            // Protocol 22 appends: destination cgroup identity.
            let cgroup_path = r.str()?;
            let cgroup_ino = r.u64()?;
            let cgroup_dev = r.u64()?;
            if stage > restore_prep::STAGE_MAX
                || detail.len() > restore_prep::MAX_DETAIL_LEN
                || error_code.len() > 64
                || reason_code.len() > 64
                || attempt_id.len() > restore_prep::MAX_ID_LEN
                || checkpoint_id.len() > restore_prep::MAX_ID_LEN
                || new_container_id.len() > restore_prep::MAX_ID_LEN
                || cgroup_name.len() > restore_prep::MAX_ID_LEN
                || cgroup_path.len() > 512
                || stdin_kind > restore_prep::STREAM_UNSUPPORTED
            {
                return Err(DecodeError::Truncated);
            }
            Msg::RestorePrepareReport(RestorePrepareReport {
                ok,
                error_code,
                stage,
                reason_code,
                detail,
                degraded,
                attempt_id,
                checkpoint_id,
                new_container_id,
                criu_files_verified,
                staged_bytes,
                cgroup_name,
                new_stdout_pipe_inode,
                new_stderr_pipe_inode,
                stdin_kind,
                cgroup_path,
                cgroup_ino,
                cgroup_dev,
            })
        }
        kind::RESTORE_PREPARE_DISCARD => Msg::RestorePrepareDiscard {
            attempt_id: r.str()?,
        },
        kind::RESTORE_PREPARE_DISCARD_REPORT => {
            let ok = r.u8()? != 0;
            let error_code = r.str()?;
            let detail = r.str()?;
            let degraded = r.u8()? != 0;
            let attempt_id = r.str()?;
            if detail.len() > restore_prep::MAX_DETAIL_LEN
                || error_code.len() > 64
                || attempt_id.len() > restore_prep::MAX_ID_LEN
            {
                return Err(DecodeError::Truncated);
            }
            Msg::RestorePrepareDiscardReport(RestorePrepareDiscardReport {
                ok,
                error_code,
                detail,
                degraded,
                attempt_id,
            })
        }
        kind::RESTORE_EXECUTE_QUERY => {
            let attempt_id = r.str()?;
            let timeout_secs = r.u32()?;
            if attempt_id.len() > restore_prep::MAX_ID_LEN {
                return Err(DecodeError::Truncated);
            }
            Msg::RestoreExecuteQuery {
                attempt_id,
                timeout_secs,
            }
        }
        kind::RESTORE_EXECUTE_REPORT => {
            let ok = r.u8()? != 0;
            let error_code = r.str()?;
            let stage = r.u8()?;
            let detail = r.str()?;
            let degraded = r.u8()? != 0;
            let attempt_id = r.str()?;
            let checkpoint_id = r.str()?;
            let new_container_id = r.str()?;
            let root_pid = r.u32()?;
            let root_starttime = r.u64()?;
            let criu_pid = r.u32()?;
            let criu_exit_code = r.u32()? as i32;
            let helpers_killed = r.u32()?;
            let criu_success = r.u8()? != 0;
            if stage > restore_prep::STAGE_EXEC_MAX
                || detail.len() > restore_prep::MAX_DETAIL_LEN
                || error_code.len() > 64
                || attempt_id.len() > restore_prep::MAX_ID_LEN
                || checkpoint_id.len() > restore_prep::MAX_ID_LEN
                || new_container_id.len() > restore_prep::MAX_ID_LEN
            {
                return Err(DecodeError::Truncated);
            }
            Msg::RestoreExecuteReport(RestoreExecuteReport {
                ok,
                error_code,
                stage,
                detail,
                degraded,
                attempt_id,
                checkpoint_id,
                new_container_id,
                root_pid,
                root_starttime,
                criu_pid,
                criu_exit_code,
                helpers_killed,
                criu_success,
            })
        }
        kind::START_EXEC => Msg::StartExec { id: r.str()? },
        kind::NET_ATTACH => Msg::NetAttach {
            id: r.str()?,
            ifname: r.str()?,
            net: NetSpec {
                bridge: r.str()?,
                ip: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
                prefix: r.u8()?,
                gateway: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
                extra_hosts: r.list()?,
                dns_names: r.list()?,
                opts: if r.remaining() >= 4 { r.list()? } else { StrList::default() },
            },
        },
        kind::ROUTE => Msg::Route {
            dst: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
            prefix: r.u8()?,
            via: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
            add: r.u8()? != 0,
        },
        kind::NET_DETACH => Msg::NetDetach { id: r.str()?, ifname: r.str()?, bridge: r.str()?, ip: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)? },
        kind::UPLINK_QUERY => Msg::UplinkQuery,
        kind::UPLINK => Msg::Uplink { ip: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?, gateway: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)? },
        kind::SET_UPLINK => Msg::SetUplink {
            ip: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
            prefix: r.u8()?,
            gateway: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
            dns: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
        },
        kind::ACK => Msg::Ack,
        kind::INPUT_CONSUMED => Msg::InputConsumed { id: r.str()?, bytes: r.u32()? },
        kind::PUBLISH => Msg::Publish(Publish {
            id: r.str()?,
            udp: r.u32()? != 0,
            host_ip: r.u32()?.to_be_bytes(),
            host_port: r.u32()? as u16,
            to_ip: r.u32()?.to_be_bytes(),
            to_port: r.u32()? as u16,
        }),
        kind::UNPUBLISH => Msg::Unpublish { id: r.str()? },
        other => return Err(DecodeError::UnknownKind(other)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(m: Msg<'_>) {
        let mut buf = Vec::new();
        m.encode(&mut buf);
        assert_eq!(frame_len(buf[..4].try_into().unwrap()).unwrap(), buf.len());
        assert_eq!(decode(&buf).unwrap(), m);
    }

    #[test]
    fn cpu_throttling_stats() {
        let stats = ContainerStats {
            cpu_periods: 8,
            cpu_throttled_periods: 3,
            cpu_throttled_usec: 1200,
            available: avail::CPU_PERIODS
                | avail::CPU_THROTTLED_PERIODS
                | avail::CPU_THROTTLED_USEC
                | avail::CPU_USAGE,
            ..Default::default()
        };
        round(Msg::ContainerStats(stats));
        assert!(stats.has(avail::CPU_PERIODS));
        assert!(!stats.has(avail::MEM_CURRENT));
        assert!(stats.has_all(avail::CPU_PERIODS | avail::CPU_USAGE));
        let mut frame = Vec::new();
        Msg::ContainerStats(stats).encode(&mut frame);
        // An older agent omits the trailing throttling words and the
        // availability mask: the frame ends after the block I/O
        // counters and decodes with every field zero *and no
        // availability claimed*.
        let mut old = frame[..frame.len() - 32].to_vec();
        let len = (old.len() - 4) as u32;
        old[..4].copy_from_slice(&len.to_le_bytes());
        let decoded_old = decode(&old).unwrap();
        assert_eq!(decoded_old, Msg::ContainerStats(ContainerStats::default()));
        // A frame with the throttling words but no mask (protocol 14)
        // keeps the throttling values and still claims no availability.
        let mut mid = frame[..frame.len() - 8].to_vec();
        let len = (mid.len() - 4) as u32;
        mid[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(
            decode(&mid).unwrap(),
            Msg::ContainerStats(ContainerStats {
                cpu_periods: 8,
                cpu_throttled_periods: 3,
                cpu_throttled_usec: 1200,
                ..Default::default()
            })
        );
        // A truncated trailing section is rejected rather than partially decoded.
        let mut partial = frame[..frame.len() - 4].to_vec();
        let len = (partial.len() - 4) as u32;
        partial[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&partial), Err(DecodeError::Truncated));
        // Trailing garbage beyond the mask is also rejected.
        let mut extra = frame.clone();
        extra.extend_from_slice(&[0u8; 8]);
        let len = (extra.len() - 4) as u32;
        extra[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&extra), Err(DecodeError::Truncated));
    }

    #[test]
    fn protocol_mismatch_is_reported() {
        assert!(check_protocol(PROTOCOL).is_ok());
        assert_eq!(
            check_protocol(PROTOCOL - 1),
            Err(ProtocolMismatch {
                agent: PROTOCOL - 1
            })
        );
        assert_eq!(
            check_protocol(PROTOCOL + 1),
            Err(ProtocolMismatch {
                agent: PROTOCOL + 1
            })
        );
    }

    #[test]
    fn criu_probe_report_round_trips_and_bounds() {
        // The owned encoder (agent side) and the borrowed decoder
        // (host side) agree field-for-field, warnings included.
        let owned = CriuProbeReportOwned {
            state: criu_probe_state::READY,
            version: [4, 3, 1],
            has_version: true,
            flags: criu_probe_flags::CHECK_PASSED
                | criu_probe_flags::EXTERNAL_MOUNTS
                | criu_probe_flags::INHERIT_FD
                | criu_probe_flags::CGROUP_V2,
            kernel_release: "6.8.0-147-generic".to_string(),
            architecture: "x86_64".to_string(),
            warnings: vec!["CRIU was built without libnftables support".to_string()],
            detail: "criu check passed".to_string(),
        };
        let mut buf = Vec::new();
        encode_criu_probe_report(&mut buf, &owned);
        let decoded = decode(&buf).unwrap();
        let Msg::CriuProbeReport(report) = decoded else {
            panic!("expected CriuProbeReport, got {decoded:?}");
        };
        assert_eq!(report.to_owned(), owned);
        // The query is an empty frame.
        round(Msg::CriuProbeQuery);
        // An over-long detail is refused at decode, not truncated silently.
        let mut bad = owned.clone();
        bad.detail = "x".repeat(513);
        let mut buf = Vec::new();
        encode_criu_probe_report(&mut buf, &bad);
        assert_eq!(decode(&buf), Err(DecodeError::Truncated));
        // More warnings than the bound is refused too.
        let mut bad = owned;
        bad.warnings = (0..(MAX_CRIU_PROBE_WARNINGS + 1))
            .map(|n| format!("warning {n}"))
            .collect();
        let mut buf = Vec::new();
        encode_criu_probe_report(&mut buf, &bad);
        assert_eq!(decode(&buf), Err(DecodeError::Truncated));
        // Protocol 22 is current (21: frame correlation id; 22: prepare
        // report cgroup identity): a pre-22 agent is refused at the
        // handshake, and its unstamped replies never reach a caller.
        assert_eq!(PROTOCOL, 22);
        assert!(check_protocol(21).is_err());
        assert!(check_protocol(20).is_err());
        assert!(check_protocol(18).is_err());
        assert!(check_protocol(17).is_err());
        assert!(check_protocol(16).is_err());
        assert!(check_protocol(15).is_err());
    }

    #[test]
    fn checkpoint_exchange_round_trips_and_bounds() {
        let facts = CheckpointFactsReportOwned {
            state: checkpoint_state::OK,
            root_pid: 4242,
            root_starttime: 987_654,
            root_ppid: 7,
            tree_count: 3,
            exec_count: 0,
            root_state: b'S',
            tty: false,
            ns_codes: [0, 0, 0, 0, 0, 0, 2],
            mount_flags: checkpoint_mounts::RUNTIME_TMPFS
                | checkpoint_mounts::ETC_HOSTNAME
                | checkpoint_mounts::ETC_HOSTS
                | checkpoint_mounts::ETC_RESOLV,
            upper_size: 1_234,
            upper_files: 9,
            etc_sizes: [11, 22, 33],
            stdin_kind: checkpoint_stdio::DEV_NULL,
            stdout_kind: checkpoint_stdio::PIPE,
            stderr_kind: checkpoint_stdio::PIPE,
            comm: "counter".to_string(),
            detail: "ok".to_string(),
        };
        let mut buf = Vec::new();
        encode_checkpoint_facts_report(&mut buf, &facts);
        let decoded = decode(&buf).unwrap();
        let Msg::CheckpointFactsReport(r) = decoded else {
            panic!("expected facts report, got {decoded:?}");
        };
        assert_eq!(r.to_owned(), facts);

        let capture = CheckpointCaptureReportOwned {
            state: checkpoint_state::OK,
            resumed: true,
            root_pid: 4242,
            root_starttime: 987_654,
            tree_count: 3,
            criu_file_count: 2,
            criu_total_bytes: 300,
            upper_size: 1_234,
            upper_files: 9,
            inventory: vec![
                "criu/core-1.img\t200".to_string(),
                "criu/pstree.img\t100".to_string(),
                "rootfs/upper.tar\t1234".to_string(),
            ],
            detail: "ok".to_string(),
                   sampled_stdin_kind: checkpoint_stdio::DEV_NULL,
            sampled_stdout_kind: checkpoint_stdio::PIPE,
            sampled_stderr_kind: checkpoint_stdio::PIPE,
            stdin_inode: 0,
            stdout_inode: 31_277,
            stderr_inode: 31_278,
            sec_uid: Some(0),
            sec_gid: Some(0),
            sec_groups: Some(vec![0]),
            sec_cap_eff: Some(0x3fff_ffff),
            sec_cap_prm: Some(0x3fff_ffff),
            sec_cap_inh: Some(0),
            sec_cap_bnd: Some(0x3fff_ffff),
            sec_cap_amb: Some(0),
            sec_no_new_privs: Some(true),
            sec_seccomp_mode: Some(checkpoint_sec::SECCOMP_FILTER),
            sec_seccomp_filters: Some(1),
            apparmor_label: Some(String::new()),
            selinux_label: None,
            net_interface_count: Some(1),
            net_loopback_only: Some(true),
            established_tcp: checkpoint_tcp::ABSENT_PROVEN,
            lock_absence: checkpoint_lock::ABSENT_PROVEN,
        };
        let mut buf = Vec::new();
        encode_checkpoint_capture_report(&mut buf, &capture);
        let decoded = decode(&buf).unwrap();
        let Msg::CheckpointCaptureReport(r) = decoded else {
            panic!("expected capture report, got {decoded:?}");
        };
        assert_eq!(r.to_owned(), capture);

        round(Msg::CheckpointFactsQuery {
            container_id: "abc",
        });
        round(Msg::CheckpointCaptureQuery {
            checkpoint_id: "ckpt-1",
            container_id: "abc",
            root_pid: 4242,
            root_starttime: 987_654,
            timeout_secs: 120,
        });
        round(Msg::CheckpointFileQuery {
            checkpoint_id: "ckpt-1",
            path: "criu/core-1.img",
            offset: 60_000,
            len: 60_000,
        });
        round(Msg::CheckpointFileData(b"chunk"));
        round(Msg::CheckpointDiscard {
            checkpoint_id: "ckpt-1",
        });

        // Bounds re-enforced at decode: excess inventory is refused.
        let mut bad = capture.clone();
        bad.inventory = (0..(MAX_CHECKPOINT_FILES + 1))
            .map(|i| format!("criu/f{i}.img\t1"))
            .collect();
        let mut buf = Vec::new();
        encode_checkpoint_capture_report(&mut buf, &bad);
        assert_eq!(decode(&buf), Err(DecodeError::Truncated));
        // An over-long detail is refused at decode, not truncated silently
        // (the encoder truncates; hand-build via facts instead).
        let mut bad = facts.clone();
        bad.detail = "x".repeat(600);
        let mut buf = Vec::new();
        // Encoder truncates to 512, so this stays decodable; the bound is
        // on the wire form. Assert the wire detail fits.
        encode_checkpoint_facts_report(&mut buf, &bad);
        let decoded = decode(&buf).unwrap();
        let Msg::CheckpointFactsReport(r) = decoded else {
            panic!("expected facts report, got {decoded:?}");
        };
        assert!(r.detail.len() <= 512);
    }

    #[test]
    fn restore_prepare_round_trips_and_bounds() {
        let hash = "a".repeat(64);
        let request = RestorePrepareRequestOwned {
            checkpoint_id: "ckpt-1".into(),
            new_container_id: "new-1".into(),
            attempt_id: "attempt-1".into(),
            timeout_secs: 120,
            registry_root: "/var/lib/kiri/checkpoints".into(),
            expected_origin_instance_id: "inst-1".into(),
            manifest_origin_instance_id: "inst-1".into(),
            manifest_sha256_hex: hash.clone(),
            kernel_release: "6.8.0-test".into(),
            architecture: "x86_64".into(),
            cgroup_mode: "v2".into(),
            criu_version: "4.3.1".into(),
            format_version: 2,
            ns_pid: restore_prep::NS_OWN,
            ns_net: restore_prep::NS_OWN,
            ns_ipc: restore_prep::NS_OWN,
            net_mode: restore_prep::NET_NONE,
            net_shape_ns: restore_prep::NS_OWN,
            shape_present: restore_prep::SHAPE_INTERFACE_COUNT
                | restore_prep::SHAPE_LOOPBACK_ONLY,
            interface_count: 1,
            loopback_only: true,
            established_tcp: checkpoint_tcp::ABSENT_PROVEN,
            stdin_kind: restore_prep::STREAM_DEV_NULL,
            stdin_pipe_inode: 0,
            stdout_kind: restore_prep::STREAM_PIPE,
            stdout_pipe_inode: 31_277,
            stderr_kind: restore_prep::STREAM_PIPE,
            stderr_pipe_inode: 31_278,
            tty: false,
            sec_present: checkpoint_sec::ALL,
            file_locks: checkpoint_lock::ABSENT_PROVEN,
            privileged: false,
            dest_init: restore_prep::INIT_ABSENT,
            has_bind_mount: false,
            has_volume: false,
            has_device: false,
            has_init_resource: false,
            has_tty_resource: false,
            limits: Limits::default(),
            criu_files: vec![RestorePrepareFileOwned {
                path: "criu/core-1.img".into(),
                size_bytes: 200,
                sha256_hex: hash.clone(),
            }],
            upper: RestorePreparePayloadOwned {
                path: "rootfs/upper.tar".into(),
                size_bytes: 1_234,
                sha256_hex: hash.clone(),
            },
            etc: [
                RestorePreparePayloadOwned {
                    path: "external/etc-hostname".into(),
                    size_bytes: 3,
                    sha256_hex: hash.clone(),
                },
                RestorePreparePayloadOwned {
                    path: "external/etc-hosts".into(),
                    size_bytes: 4,
                    sha256_hex: hash.clone(),
                },
                RestorePreparePayloadOwned {
                    path: "external/etc-resolv.conf".into(),
                    size_bytes: 5,
                    sha256_hex: hash.clone(),
                },
            ],
            layer_digests: vec![format!("sha256:{}", "b".repeat(64))],
            sec_uid: Some(1000),
            sec_gid: Some(1000),
            sec_groups: Some(vec![1000, 27]),
            sec_cap_eff: Some(0),
            sec_cap_prm: Some(0x800001fb),
            sec_cap_inh: Some(0x800001fb),
            sec_cap_bnd: Some(0x800001fb),
            sec_cap_amb: Some(0),
            sec_no_new_privs: Some(true),
            sec_seccomp_mode: Some(checkpoint_sec::SECCOMP_FILTER),
            sec_seccomp_filters: Some(1),
            apparmor_label: Some("kiri-default (enforce)".into()),
            selinux_label: Some(String::new()),
            ext_labels: ["hostname".into(), "hosts".into(), "resolvconf".into()],
            required_criu_caps: vec![
                "swrk-restore-sibling".into(),
                "inherit-fd".into(),
                "external-mounts".into(),
            ],
        };
        let mut buf = Vec::new();
        encode_restore_prepare_request(&mut buf, &request);
        assert!(buf.len() <= MAX_FRAME);
        let Msg::RestorePrepareQuery(r) = decode(&buf).unwrap() else {
            panic!("expected prepare query");
        };
        assert_eq!(r.to_owned(), request);
        // Msg::encode round-trips the borrowed form too.
        round(Msg::RestorePrepareQuery(RestorePrepareRequest {
            checkpoint_id: "ckpt-1",
            new_container_id: "new-1",
            attempt_id: "attempt-1",
            timeout_secs: 1,
            registry_root: "",
            expected_origin_instance_id: "i",
            manifest_origin_instance_id: "i",
            manifest_sha256_hex: &"a".repeat(64),
            kernel_release: "k",
            architecture: "x86_64",
            cgroup_mode: "v2",
            criu_version: "4.3.1",
            format_version: 2,
            ns_pid: 0,
            ns_net: 0,
            ns_ipc: 0,
            net_mode: 0,
            net_shape_ns: 0,
            shape_present: 0,
            interface_count: 0,
            loopback_only: false,
            established_tcp: 0,
            stdin_kind: 0,
            stdin_pipe_inode: 0,
            stdout_kind: 1,
            stdout_pipe_inode: 9,
            stderr_kind: 1,
            stderr_pipe_inode: 10,
            tty: false,
            sec_present: 0,
            file_locks: 0,
            privileged: false,
            dest_init: 0,
            has_bind_mount: false,
            has_volume: false,
            has_device: false,
            has_init_resource: false,
            has_tty_resource: false,
            limits: Limits::default(),
            criu_files: StrList::default(),
            upper_path: "rootfs/upper.tar",
            upper_size: 1,
            upper_sha256_hex: &"a".repeat(64),
            etc_paths: ["external/a", "external/b", "external/c"],
            etc_sizes: [1, 1, 1],
            etc_sha256_hex: [&"a".repeat(64), &"a".repeat(64), &"a".repeat(64)],
            layer_digests: StrList::default(),
            sec_uid: 0,
            sec_gid: 0,
            sec_groups: StrList::default(),
            sec_cap_eff: 0,
            sec_cap_prm: 0,
            sec_cap_inh: 0,
            sec_cap_bnd: 0,
            sec_cap_amb: 0,
            sec_no_new_privs: false,
            sec_seccomp_mode: 0,
            sec_seccomp_filters: 0,
            apparmor_label: "",
            selinux_label: "",
            ext_labels: ["hostname", "hosts", "resolvconf"],
            required_criu_caps: StrList::default(),
        }));

        let report = RestorePrepareReportOwned {
            ok: true,
            error_code: String::new(),
            stage: restore_prep::STAGE_NONE,
            reason_code: String::new(),
            detail: "prepared".into(),
            degraded: false,
            attempt_id: "attempt-1".into(),
            checkpoint_id: "ckpt-1".into(),
            new_container_id: "new-1".into(),
            criu_files_verified: 1,
            staged_bytes: 1_434,
            cgroup_name: "restore-attempt-1".into(),
            new_stdout_pipe_inode: 99,
            new_stderr_pipe_inode: 100,
            stdin_kind: restore_prep::STREAM_DEV_NULL,
            cgroup_path: "/sys/fs/cgroup/kiri/restore-attempt-1".into(),
            cgroup_ino: 424242,
            cgroup_dev: 99,
        };
        let mut buf = Vec::new();
        encode_restore_prepare_report(&mut buf, &report);
        let Msg::RestorePrepareReport(r) = decode(&buf).unwrap() else {
            panic!("expected prepare report");
        };
        assert_eq!(r.to_owned(), report);

        round(Msg::RestorePrepareDiscard {
            attempt_id: "attempt-1",
        });
        let discard = RestorePrepareDiscardReportOwned {
            ok: false,
            error_code: restore_prep::ERR_PREPARATION_FAILED.into(),
            detail: "cgroup not empty".into(),
            degraded: true,
            attempt_id: "attempt-1".into(),
        };
        let mut buf = Vec::new();
        encode_restore_prepare_discard_report(&mut buf, &discard);
        let Msg::RestorePrepareDiscardReport(r) = decode(&buf).unwrap() else {
            panic!("expected discard report");
        };
        assert_eq!(r.to_owned(), discard);

        // M2.20 execute exchange round-trips.
        round(Msg::RestoreExecuteQuery {
            attempt_id: "attempt-1",
            timeout_secs: 120,
        });
        let exec_report = RestoreExecuteReportOwned {
            ok: true,
            error_code: String::new(),
            stage: restore_prep::STAGE_EXEC_COMMIT,
            detail: "adopted".into(),
            degraded: false,
            attempt_id: "attempt-1".into(),
            checkpoint_id: "ckpt-1".into(),
            new_container_id: "new-1".into(),
            root_pid: 4242,
            root_starttime: 99,
            criu_pid: 4241,
            criu_exit_code: 0,
            helpers_killed: 0,
            criu_success: true,
        };
        let mut buf = Vec::new();
        encode_restore_execute_report(&mut buf, &exec_report);
        let Msg::RestoreExecuteReport(r) = decode(&buf).unwrap() else {
            panic!("expected execute report");
        };
        assert_eq!(r.to_owned(), exec_report);

        // Bounds: excess files, malformed hashes and bad codes are
        // refused at decode.
        let mut bad = request.clone();
        bad.criu_files = (0..(restore_prep::MAX_FILES + 1))
            .map(|_| RestorePrepareFileOwned {
                path: "criu/x.img".into(),
                size_bytes: 1,
                sha256_hex: hash.clone(),
            })
            .collect();
        let mut buf = Vec::new();
        encode_restore_prepare_request(&mut buf, &bad);
        assert_eq!(decode(&buf), Err(DecodeError::Truncated));
        let mut bad = request.clone();
        bad.manifest_sha256_hex = "zz".into();
        let mut buf = Vec::new();
        encode_restore_prepare_request(&mut buf, &bad);
        assert_eq!(decode(&buf), Err(DecodeError::Truncated));
        let mut bad = request.clone();
        bad.file_locks = 99;
        let mut buf = Vec::new();
        encode_restore_prepare_request(&mut buf, &bad);
        assert_eq!(decode(&buf), Err(DecodeError::Truncated));
        let mut bad = request.clone();
        bad.sec_present = u32::MAX;
        let mut buf = Vec::new();
        encode_restore_prepare_request(&mut buf, &bad);
        assert_eq!(decode(&buf), Err(DecodeError::Truncated));
    }

    #[test]
    fn round_trip() {
        round(Msg::Hello(Hello {
            protocol: PROTOCOL,
            init_start_ns: 1,
            ready_ns: 2,
            mem_total_kib: 3,
            mem_available_kib: 4,
        }));
        round(Msg::Ping(7));
        round(Msg::Pong(7));
        round(Msg::Shutdown);
        round(Msg::Error("boom"));
        round(Msg::StatsRequest);
        let full = Stats {
            uptime_ns: 5,
            mem_total_kib: 6,
            mem_available_kib: 7,
            agent_rss_kib: 8,
            mem_used_kib: 9,
            mem_stall: 9173,
            oom_kills: 2,
            mem_balloon_kib: Some(4096),
            mem_committed_kib: Some(2_097_152),
        };
        round(Msg::Stats(full));
        round(Msg::Stats(Stats {
            mem_balloon_kib: Some(0),
            mem_committed_kib: Some(0),
            ..full
        }));
        round(Msg::Stats(Stats {
            mem_balloon_kib: None,
            ..full
        }));
        round(Msg::Stats(Stats {
            mem_committed_kib: None,
            ..full
        }));
        round(Msg::Stats(Stats {
            mem_balloon_kib: None,
            mem_committed_kib: None,
            ..full
        }));
        round(Msg::DiskUsageQuery);
        round(Msg::DiskUsage {
            in_use: 17_300_000_000,
            capacity: 68_719_476_736,
        });
        round(Msg::TrimDisk);
        round(Msg::DiskTrimmed {
            trimmed: 12_100_000_000,
            in_use: 17_300_000_000,
            capacity: 68_719_476_736,
        });
        // Older agents' Stats, without the later words, still decode.
        let mut buf = Vec::new();
        Msg::Stats(full).encode(&mut buf);
        let no_committed = Stats {
            mem_committed_kib: None,
            ..full
        };
        assert_eq!(
            decode(&buf[..buf.len() - 8]).unwrap(),
            Msg::Stats(no_committed)
        );
        let no_balloon = Stats {
            mem_balloon_kib: None,
            ..no_committed
        };
        assert_eq!(
            decode(&buf[..buf.len() - 16]).unwrap(),
            Msg::Stats(no_balloon)
        );
        let no_memory_words = Stats {
            mem_stall: 0,
            oom_kills: 0,
            ..no_balloon
        };
        assert_eq!(
            decode(&buf[..buf.len() - 32]).unwrap(),
            Msg::Stats(no_memory_words)
        );
        assert_eq!(
            decode(&buf[..buf.len() - 40]).unwrap(),
            Msg::Stats(Stats {
                mem_used_kib: 0,
                ..no_memory_words
            })
        );
        round(Msg::LayerQuery("sha256:ab"));
        round(Msg::StartExec { id: "ctr-123" });
        round(Msg::LayerStatus {
            present: false,
            diff_id: "",
        });
        round(Msg::LayerStatus {
            present: true,
            diff_id: "sha256:cd",
        });
        round(Msg::LayerBegin(LayerBegin {
            digest: "sha256:ab",
            size: 9,
        }));
        round(Msg::LayerStored(LayerStored {
            unpacked_bytes: 1,
            elapsed_ns: 2,
            diff_id: "sha256:cd",
        }));
        round(Msg::Started {
            id: "c1",
            pid: 42,
            starting: false,
        });
        round(Msg::Started {
            id: "c1",
            pid: 42,
            starting: true,
        });
        // A normal start's frame is the one older agents send; and an older
        // agent's Started, without the flag, reads as root in place.
        let mut buf = Vec::new();
        Msg::Started {
            id: "c1",
            pid: 42,
            starting: true,
        }
        .encode(&mut buf);
        let mut old = buf[..buf.len() - 1].to_vec();
        let len = (old.len() - 4) as u32;
        old[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(
            decode(&old).unwrap(),
            Msg::Started {
                id: "c1",
                pid: 42,
                starting: false
            }
        );
        let mut normal = Vec::new();
        Msg::Started {
            id: "c1",
            pid: 42,
            starting: false,
        }
        .encode(&mut normal);
        assert_eq!(normal, old, "a normal start's frame is unchanged");
        round(Msg::AwaitStart { id: "c1" });
        round(Msg::CancelStart { id: "c1" });
        round(Msg::Output {
            id: "c1",
            stream: Stream::Stderr,
            data: b"hi\n",
        });
        round(Msg::Exited(Exited {
            id: "c1",
            code: -1,
            setup_ns: 3,
            run_ns: 4,
            oom_killed: false,
        }));
        round(Msg::Exited(Exited {
            id: "c1",
            code: 137,
            setup_ns: 3,
            run_ns: 4,
            oom_killed: true,
        }));
        // An older agent's Exited, without the flag, reads as not killed for memory.
        let mut buf = Vec::new();
        Msg::Exited(Exited {
            id: "c1",
            code: 137,
            setup_ns: 3,
            run_ns: 4,
            oom_killed: true,
        })
        .encode(&mut buf);
        assert_eq!(
            decode(&buf[..buf.len() - 1]).unwrap(),
            Msg::Exited(Exited {
                id: "c1",
                code: 137,
                setup_ns: 3,
                run_ns: 4,
                oom_killed: false
            })
        );
        round(Msg::Kill {
            id: "c1",
            signal: 15,
        });
        round(Msg::Remove { id: "c1" });
        round(Msg::SetTime(1_792_800_000_000_000_000));
        round(Msg::Input {
            id: "c1",
            data: b"ls\n",
        });
        round(Msg::CloseStdin { id: "c1" });
        round(Msg::Resize {
            id: "c1",
            rows: 40,
            cols: 120,
        });
        round(Msg::InputConsumed {
            id: "c1",
            bytes: 65_536,
        });
        round(Msg::Publish(Publish {
            id: "c1",
            udp: true,
            host_ip: [0, 0, 0, 0],
            host_port: 8080,
            to_ip: [172, 17, 0, 2],
            to_port: 80,
        }));
        round(Msg::Unpublish { id: "c1" });
    }

    #[test]
    fn stats_none_balloon_keeps_wire_offset() {
        let base = Stats {
            uptime_ns: 5,
            mem_total_kib: 6,
            mem_available_kib: 7,
            agent_rss_kib: 8,
            mem_used_kib: 9,
            mem_stall: 10,
            oom_kills: 1,
            mem_balloon_kib: Some(4096),
            mem_committed_kib: Some(8192),
        };
        let no_balloon_with_commit = Stats {
            mem_balloon_kib: None,
            ..base
        };
        round(Msg::Stats(no_balloon_with_commit));
        let absent = Stats {
            mem_balloon_kib: None,
            mem_committed_kib: None,
            ..base
        };
        let mut with_optional = Vec::new();
        let mut without_optional = Vec::new();
        Msg::Stats(base).encode(&mut with_optional);
        Msg::Stats(absent).encode(&mut without_optional);
        assert_eq!(without_optional.len(), with_optional.len());
        // Appending a future 10th word must not be decoded into mem_balloon_kib or mem_committed_kib.
        let mut extended = without_optional.clone();
        extended.extend_from_slice(&42u64.to_le_bytes());
        let len = (extended.len() - 4) as u32;
        extended[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&extended).unwrap(), Msg::Stats(absent));
        // An older 8-word agent omitting mem_committed_kib decodes it as None while preserving mem_balloon_kib.
        let mut eight_word = with_optional[..with_optional.len() - 8].to_vec();
        let len = (eight_word.len() - 4) as u32;
        eight_word[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&eight_word).unwrap(), Msg::Stats(Stats { mem_committed_kib: None, ..base }));
        // An older 7-word agent omitting both optional words still decodes both as None.
        let mut old = without_optional[..without_optional.len() - 16].to_vec();
        let len = (old.len() - 4) as u32;
        old[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&old).unwrap(), Msg::Stats(absent));
    }

    #[test]
    fn run_spec_lists_survive_encoding() {
        let mut buf = Vec::new();
        let net = Net { bridge: "kiri0", ip: [172, 17, 0, 2], prefix: 16, gateway: [172, 17, 0, 1], extra_hosts: &["1.2.3.4 x"], dns_names: &["web"], opts: &["netns=c0", "nameserver=8.8.8.8"] };
        let limits = Limits { memory_max: 256 << 20, cpu_quota: 150_000, cpu_period: 100_000, cpu_weight: 100, pids_max: 64, shm_size: 1 << 20, swap_max: 512 << 20 };
        encode_run(&mut buf, "c1", &["sha256:top", "sha256:base"], &["echo", "hi"], &["A=1"], "/", "", "c1", 3, net, &["/a\t/b\tro"], &limits, 0b101, &["rlimit\t7\t1024\t2048"], &[]);
        let Msg::Run(r) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(r.id, "c1");
        assert_eq!(r.limits, limits);
        assert_eq!(r.layers.iter().collect::<Vec<_>>(), ["sha256:top", "sha256:base"]);
        assert_eq!(r.argv.iter().collect::<Vec<_>>(), ["echo", "hi"]);
        assert_eq!(r.env.len(), 1);
        assert_eq!((r.cwd, r.user, r.hostname, r.flags), ("/", "", "c1", 3));
        assert_eq!((r.net.bridge, r.net.ip, r.net.prefix, r.net.gateway), ("kiri0", [172, 17, 0, 2], 16, [172, 17, 0, 1]));
        assert_eq!(r.net.extra_hosts.iter().collect::<Vec<_>>(), ["1.2.3.4 x"]);
        assert_eq!(r.mounts.iter().collect::<Vec<_>>(), ["/a\t/b\tro"]);
        assert_eq!(r.net.opts.iter().collect::<Vec<_>>(), ["netns=c0", "nameserver=8.8.8.8"]);
        assert_eq!(net_opts::values(r.net.opts, net_opts::NAMESERVER).collect::<Vec<_>>(), ["8.8.8.8"]);
        assert_eq!(r.opts.iter().collect::<Vec<_>>(), ["rlimit\t7\t1024\t2048"]);
        assert!(r.seccomp.is_empty());
        // Re-encoding the borrowed view gives identical bytes.
        let mut again = Vec::new();
        Msg::Run(r).encode(&mut again);
        assert_eq!(buf, again);
    }

    /// An agent from before the build steps (7, as on main before them)
    /// is refused at its Hello, before any step is sent, with a message;
    /// one that speaks this version is taken. 8 is above every version
    /// main has used.
    #[test]
    fn an_agent_of_another_protocol_is_refused_at_its_hello() {
        const { assert!(PROTOCOL >= 8) };
        for old in [0, 6, 7, PROTOCOL + 1] {
            let mut buf = Vec::new();
            Msg::Hello(Hello { protocol: old, init_start_ns: 1, ready_ns: 2, mem_total_kib: 3, mem_available_kib: 4 }).encode(&mut buf);
            let Msg::Hello(h) = decode(&buf).unwrap() else { panic!() };
            let e = check_protocol(h.protocol).unwrap_err().to_string();
            assert!(e.contains(&format!("protocol {old}")) && e.contains(&format!("speaks {PROTOCOL}")), "{e}");
        }
        assert_eq!(check_protocol(PROTOCOL), Ok(()));
    }

    #[test]
    fn the_protocol_version_covers_cancel_start() {
        // An agent from before `CancelStart` answers it with an error that
        // the host would take as the reply to its next request.
        const { assert!(PROTOCOL >= 7) };
    }

    #[test]
    fn the_protocol_version_covers_starting() {
        // A host from before `Started::starting` would take a start still
        // filling a new volume for started and never ask `AwaitStart`; it
        // speaks 5, and refuses this agent (and this host refuses an agent
        // that speaks 5, which never answers `starting`).
        const { assert!(PROTOCOL >= 6) };
        let mut buf = Vec::new();
        Msg::Hello(Hello { protocol: PROTOCOL, init_start_ns: 1, ready_ns: 2, mem_total_kib: 3, mem_available_kib: 4 }).encode(&mut buf);
        let Msg::Hello(h) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(h.protocol, PROTOCOL);
    }

    #[test]
    fn the_protocol_version_covers_the_seccomp_field() {
        // An agent from before `RunSpec::seccomp` says 4, and the host refuses
        // it (guest.rs compares the Hello's version with this one).
        const { assert!(PROTOCOL >= 5) };
        let mut buf = Vec::new();
        Msg::Hello(Hello { protocol: PROTOCOL, init_start_ns: 1, ready_ns: 2, mem_total_kib: 3, mem_available_kib: 4 }).encode(&mut buf);
        let Msg::Hello(h) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(h.protocol, PROTOCOL);
    }

    #[test]
    fn run_spec_carries_a_seccomp_program() {
        let net = Net { bridge: "", ip: [0; 4], prefix: 0, gateway: [0; 4], extra_hosts: &[] as &[&str], dns_names: &[], opts: &[] };
        // Two instructions of eight bytes: a binary blob, not text.
        let program: Vec<u8> = vec![0x20, 0, 0, 0, 4, 0, 0, 0, 0x06, 0, 0, 0, 0, 0, 0xff, 0x7f];
        let mut buf = Vec::new();
        encode_run(&mut buf, "c1", &[], &["sh"], &[], "/", "", "c1", 0, net, &[], &Limits::default(), 0, &["group\tvideo"], &program);
        let Msg::Run(r) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(r.seccomp, &program[..]);
        assert_eq!(r.opts.iter().collect::<Vec<_>>(), ["group\tvideo"]);
        let mut again = Vec::new();
        Msg::Run(r).encode(&mut again);
        assert_eq!(buf, again);
        // A daemon from before the field sends none: the default applies.
        let Msg::Run(old) = decode(&buf[..buf.len() - 4 - program.len()]).unwrap() else { panic!() };
        assert!(old.seccomp.is_empty());
        assert_eq!(old.opts.len(), 1);
    }

    #[test]
    fn exec_and_retain_survive_encoding() {
        let mut buf = Vec::new();
        encode_exec(&mut buf, "c1", "e1", &["sh", "-c", "id"], &["A=1"], "/", "root", run_flags::TTY, 0, &["group\tvideo"]);
        let Msg::Exec(e) = decode(&buf).unwrap() else { panic!() };
        assert_eq!((e.container_id, e.exec_id, e.cwd, e.user, e.flags), ("c1", "e1", "/", "root", run_flags::TTY));
        assert_eq!(e.argv.iter().collect::<Vec<_>>(), ["sh", "-c", "id"]);
        assert_eq!(e.opts.iter().collect::<Vec<_>>(), ["group\tvideo"]);
        // An older daemon's Exec, without the list, decodes with none.
        let Msg::Exec(old) = decode(&buf[..buf.len() - 4 - 4 - "group\tvideo".len()]).unwrap() else { panic!() };
        assert!(old.opts.is_empty());
        let mut again = Vec::new();
        Msg::Exec(e).encode(&mut again);
        assert_eq!(buf, again);

        buf.clear();
        encode_retain(&mut buf, &["a", "b"]);
        let Msg::Retain(ids) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(ids.iter().collect::<Vec<_>>(), ["a", "b"]);

        buf.clear();
        encode_retain_layers(&mut buf, &["sha256:aa"]);
        let Msg::RetainLayers(ids) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(ids.iter().collect::<Vec<_>>(), ["sha256:aa"]);
        let mut again = Vec::new();
        Msg::RetainLayers(ids).encode(&mut again);
        assert_eq!(buf, again);
    }

    #[test]
    fn dns_rename_survives_encoding() {
        let mut buf = Vec::new();
        encode_dns_rename(&mut buf, "c1", "br0", [10, 5, 0, 2], Some([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), false, &["web", "alias"]);
        let Msg::DnsRename { id, bridge, ip, ip6, v4, names } = decode(&buf).unwrap() else { panic!("not a dns rename") };
        assert_eq!((id, bridge, ip, v4), ("c1", "br0", [10, 5, 0, 2], false));
        assert_eq!(ip6.len(), 16);
        assert_eq!(names.iter().collect::<Vec<_>>(), ["web", "alias"]);
        let mut again = Vec::new();
        Msg::DnsRename { id, bridge, ip, ip6, v4, names }.encode(&mut again);
        assert_eq!(buf, again);
    }

    #[test]
    fn dns_rename_with_a_bad_address_or_too_many_names_is_refused() {
        let mut buf = Vec::new();
        frame(&mut buf, kind::DNS_RENAME, |o| {
            put_str(o, "c1");
            put_str(o, "kiri1");
            o.extend_from_slice(&[10, 5, 0, 2]);
            put_bytes(o, &[1, 2, 3]); // neither none nor a whole address
            o.push(1);
            StrList::put(o, &["web"]);
        });
        assert!(decode(&buf).is_err());
        let names: Vec<String> = (0..=MAX_DNS_NAMES).map(|i| format!("n{i}")).collect();
        let mut buf = Vec::new();
        encode_dns_rename(&mut buf, "c1", "kiri1", [10, 5, 0, 2], None, true, &names);
        assert!(decode(&buf).is_err());
        let mut buf = Vec::new();
        encode_dns_rename(&mut buf, "c1", "kiri1", [10, 5, 0, 2], None, true, &names[..MAX_DNS_NAMES]);
        assert!(decode(&buf).is_ok());
    }

    /// A `DnsRename` the guest can't decode is still one it answers with
    /// nothing; frames that get replies are answered as before.
    #[test]
    fn a_bad_dns_rename_is_known_to_take_no_reply() {
        let names: Vec<String> = (0..=MAX_DNS_NAMES).map(|i| format!("n{i}")).collect();
        let mut buf = Vec::new();
        encode_dns_rename(&mut buf, "c1", "kiri1", [10, 5, 0, 2], None, true, &names);
        assert!(decode(&buf).is_err());
        assert!(takes_no_reply(&buf));
        let mut ping = Vec::new();
        Msg::Ping(1).encode(&mut ping);
        assert!(!takes_no_reply(&ping));
        assert!(!takes_no_reply(&buf[..3]));
    }

    #[test]
    fn the_protocol_version_covers_dns_rename() {
        // An agent from before `DnsRename` answers it with an error that the
        // host would take as the reply to its next request.
        const { assert!(PROTOCOL >= 8) };
    }

    #[test]
    fn the_protocol_version_covers_set_egress_routes() {
        // An agent from before `SetEgressRoutes` answers it with an error
        // that the host would take as the reply to its next request.
        const { assert!(PROTOCOL >= 11) };
        let mut buf = Vec::new();
        encode_set_egress_routes(&mut buf, &["10.0.5.0/24"]);
        assert!(takes_no_reply(&buf));
    }

    /// Every kind the host writes without waiting for a reply is dropped when
    /// it doesn't decode, not answered: an answer would be read as the next
    /// request's reply. A kind that does get a reply still does.
    #[test]
    fn every_fire_and_forget_frame_is_known_to_take_no_reply() {
        let one_way = [
            kind::SHUTDOWN,
            kind::KILL,
            kind::REMOVE,
            kind::SET_TIME,
            kind::INPUT,
            kind::CLOSE_STDIN,
            kind::RESIZE,
            kind::RETAIN,
            kind::REMOVE_VOLUME,
            kind::UNPUBLISH,
            kind::REMOVE_BRIDGE,
            kind::RETAIN_LAYERS,
            kind::USAGE_QUERY,
            kind::FS_EVENTS,
            kind::CANCEL_START,
            kind::DNS_RENAME,
            kind::SET_EGRESS_ROUTES,
        ];
        let request_reply = [
            kind::PING,
            kind::STATS_REQUEST,
            kind::LAYER_QUERY,
            kind::LAYER_BEGIN,
            kind::RUN,
            kind::EXEC,
            kind::FS_STAT_REQUEST,
            kind::FS_LIST_REQUEST,
            kind::FS_READ,
            kind::COPY,
            kind::UPDATE,
            kind::FREEZE,
            kind::STATS_QUERY,
            kind::TOP_QUERY,
            kind::NET_ATTACH,
            kind::NET_DETACH,
            kind::PUBLISH,
            kind::LISTEN_QUERY,
            kind::ROUTE,
            kind::UPLINK_QUERY,
            kind::USB_NODES_QUERY,
            kind::AWAIT_START,
            kind::FS_READ_LINK,
            kind::SET_UPLINK,
            kind::DISK_USAGE_QUERY,
            kind::TRIM_DISK,
            kind::START_EXEC,
        ];
        let guest_to_host = [
            kind::HELLO,
            kind::PONG,
            kind::ERROR,
            kind::STATS,
            kind::LAYER_STATUS,
            kind::LAYER_STORED,
            kind::STARTED,
            kind::OUTPUT,
            kind::EXITED,
            kind::FS_STAT,
            kind::FS_LIST,
            kind::FS_DATA,
            kind::MEMORY_PRESSURE,
            kind::COPY_STAT,
            kind::COPY_DONE,
            kind::CONTAINER_STATS,
            kind::TOP,
            kind::ACK,
            kind::INPUT_CONSUMED,
            kind::LISTENING,
            kind::UPLINK,
            kind::USAGE,
            kind::USB_NODES,
            kind::DISK_USAGE,
            kind::DISK_TRIMMED,
        ];
        let mut seen = std::collections::HashSet::new();
        for k in one_way {
            assert!(seen.insert(k), "duplicate kind {k}");
            let mut cut = vec![0u8; HEADER];
            cut[0..4].copy_from_slice(&((HEADER - 4) as u32).to_le_bytes());
            cut[4..6].copy_from_slice(&k.to_le_bytes());
            assert!(takes_no_reply(&cut), "kind {k} must take no reply");
        }
        for k in request_reply.into_iter().chain(guest_to_host) {
            assert!(seen.insert(k), "duplicate kind {k}");
            let mut cut = vec![0u8; HEADER];
            cut[0..4].copy_from_slice(&((HEADER - 4) as u32).to_le_bytes());
            cut[4..6].copy_from_slice(&k.to_le_bytes());
            assert!(!takes_no_reply(&cut), "kind {k} gets a reply");
        }
        assert_eq!(seen.len(), 69, "every defined protocol kind must be classified");
        assert!(!takes_no_reply(&[]), "a frame shorter than its header has no kind");
        assert!(!takes_no_reply(&[0u8; HEADER - 1]), "a partial header has no kind");
    }

    #[test]
    fn layer_format_and_unpack_caps() {
        use LayerFormat::{Gzip, Tar, Zstd};
        const { assert!(PROTOCOL >= 12) };
        assert_eq!(LayerFormat::sniff(&[0x1f, 0x8b, 8, 0]), Gzip);
        assert_eq!(LayerFormat::sniff(&[0x28, 0xb5, 0x2f, 0xfd]), Zstd);
        assert_eq!(LayerFormat::sniff(&[0x50, 0x2a, 0x4d, 0x18]), Zstd);
        assert_eq!(LayerFormat::sniff(&[0x5f, 0x2a, 0x4d, 0x18]), Zstd);
        assert_eq!(LayerFormat::sniff(&[0x60, 0x2a, 0x4d, 0x18]), Tar);
        assert_eq!(LayerFormat::sniff(b"etc/"), Tar);

        assert_eq!(layer_unpack_cap(Gzip, 0), 1 << 30);
        assert_eq!(layer_unpack_cap(Gzip, 1 << 20), 2 << 30);
        assert_eq!(layer_unpack_cap(Zstd, 0), 1 << 30);
        assert_eq!(layer_unpack_cap(Zstd, 64 << 10), 2 << 30);
        assert_eq!(layer_unpack_cap(Tar, 0), 0);
        assert_eq!(layer_unpack_cap(Tar, 5 << 30), 5 << 30);
        for f in [Gzip, Zstd, Tar] {
            assert_eq!(layer_unpack_cap(f, u64::MAX), LAYER_UNPACK_MAX);
        }

        fn double(read: u64) -> u64 {
            read * 2
        }
        let meter = UnpackMeter::with_cap(double);
        meter.packed(8);
        assert_eq!(meter.cap(), 16);
        assert!(meter.unpacked(16) && !meter.over_cap());
        assert!(!meter.unpacked(1) && meter.over_cap());
    }

    #[test]
    fn the_protocol_version_covers_swap_max() {
        // An agent from before `Limits::swap_max` reads the limits one field short.
        const { assert!(PROTOCOL >= 9) };
        assert_eq!(Limits::default().swap_max, NO_LIMIT);
    }

    #[test]
    fn memory_pressure_payload_survives_encoding_and_covers_protocol() {
        // An agent from before `MemoryPressure`'s payload sends a bare frame
        // with neither field; the host rejects it on `Hello`.
        const { assert!(PROTOCOL >= 10) };
        round(Msg::MemoryPressure(MemoryPressure { mem_available_kib: 0, mem_stall: 0 }));
        round(Msg::MemoryPressure(MemoryPressure { mem_available_kib: 524_288, mem_stall: 1234 }));
        let mut bare = Vec::new();
        frame(&mut bare, kind::MEMORY_PRESSURE, |_| {});
        assert_eq!(decode(&bare), Err(DecodeError::Truncated));
        let mut half = Vec::new();
        frame(&mut half, kind::MEMORY_PRESSURE, |o| put_u64(o, 4096));
        assert_eq!(decode(&half), Err(DecodeError::Truncated));
    }

    #[test]
    fn fs_messages_survive_encoding() {
        round(Msg::FsStatRequest { id: "c1", path: "/etc" });
        round(Msg::FsStat(FsEntry { name: "etc", mode: 0o40755, size: 4096, mtime: 1_700_000_000, mtime_nsec: 5, ino: 77 }));
        round(Msg::FsRead { id: "c1", path: "/etc/os-release", offset: 10, len: 4096 });
        round(Msg::FsData(b"NAME=Alpine"));
        round(Msg::FsReadLink { id: "c1", path: "/usr/bin/X11" });
        round(Msg::MemoryPressure(MemoryPressure { mem_available_kib: 1, mem_stall: 2 }));
        round(Msg::RemoveVolume { name: "pgdata" });
        round(Msg::RemoveBridge { bridge: "kiri3" });
        round(Msg::CopyStat { entry: FsEntry { name: "hosts", mode: 0o100644, size: 9, mtime: 3, mtime_nsec: 4, ino: 5 }, link: "" });
        round(Msg::CopyDone);
        round(Msg::Update { id: "c1", limits: Limits { memory_max: 1, cpu_quota: 2, cpu_period: 3, cpu_weight: 4, pids_max: 5, shm_size: 6, swap_max: NO_LIMIT } });
        round(Msg::Freeze { id: "c1", frozen: true });
        round(Msg::StatsQuery { id: "c1" });
        round(Msg::ContainerStats(ContainerStats { read_ns: 1, mem_current: 2, online_cpus: 4, rx_bytes: 9, io_write_bytes: 11, available: avail::MEM_CURRENT | avail::NET_RX_BYTES | avail::IO_WRITE, ..Default::default() }));
        round(Msg::TopQuery { id: "c1" });
        round(Msg::UsageQuery);
        let mut buf = Vec::new();
        encode_usage(&mut buf, &["l 0a1b 4096", "c c1 0", "v data 12288"]);
        let Msg::Usage(lines) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(lines.iter().collect::<Vec<_>>(), ["l 0a1b 4096", "c c1 0", "v data 12288"]);
        round(Msg::ListenQuery { id: "c1" });
        round(Msg::UsbNodesQuery);
        let mut buf = Vec::new();
        encode_usb_nodes(&mut buf, &["0\t/dev/ttyUSB0\tserial port", "0\t/dev/bus/usb/003/002\traw USB"]);
        let Msg::UsbNodes(lines) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(lines.iter().collect::<Vec<_>>(), ["0\t/dev/ttyUSB0\tserial port", "0\t/dev/bus/usb/003/002\traw USB"]);
        let mut buf = Vec::new();
        encode_fs_events(&mut buf, &["M\t/mnt/mac/Users/a/app/main.js", "D\t/mnt/mac/Users/a/app/old.js"]);
        let Msg::FsEvents(lines) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(lines.iter().collect::<Vec<_>>(), ["M\t/mnt/mac/Users/a/app/main.js", "D\t/mnt/mac/Users/a/app/old.js"]);
        let mut buf = Vec::new();
        encode_set_egress_routes(&mut buf, &["10.0.5.0/24", "198.18.0.0/15"]);
        let Msg::SetEgressRoutes(routes) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(routes.iter().collect::<Vec<_>>(), ["10.0.5.0/24", "198.18.0.0/15"]);
        assert!(takes_no_reply(&buf));
        let mut buf = Vec::new();
        encode_listening(&mut buf, &["   0: 00000000:11D7 00000000:0000 0A"]);
        let Msg::Listening(lines) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(lines.iter().collect::<Vec<_>>(), ["   0: 00000000:11D7 00000000:0000 0A"]);
        round(Msg::NetDetach { id: "c1", ifname: "eth1", bridge: "kiri2", ip: [172, 18, 0, 2] });
        let mut buf = Vec::new();
        encode_net_attach(&mut buf, "c1", "eth1", "kiri2", [10, 5, 0, 9], 24, [10, 5, 0, 1], &["web"], &["mac=02:42:0a:05:00:09"]);
        let Msg::NetAttach { net, .. } = decode(&buf).unwrap() else { panic!() };
        assert_eq!(net.opts.iter().collect::<Vec<_>>(), ["mac=02:42:0a:05:00:09"]);
        let mut again = Vec::new();
        decode(&buf).unwrap().encode(&mut again);
        assert_eq!(buf, again);
        // A frame without the list, as an older sender writes it.
        let mut old = Vec::new();
        encode_net_attach::<&str>(&mut old, "c1", "eth1", "kiri2", [10, 5, 0, 9], 24, [10, 5, 0, 1], &[], &[]);
        old.truncate(old.len() - 4);
        let len = (old.len() - 4) as u32;
        old[..4].copy_from_slice(&len.to_le_bytes());
        let Msg::NetAttach { net, .. } = decode(&old).unwrap() else { panic!() };
        assert!(net.opts.is_empty());
        round(Msg::Route { dst: [10, 43, 0, 0], prefix: 16, via: [172, 17, 0, 4], add: true });
        round(Msg::UplinkQuery);
        round(Msg::Uplink { ip: [192, 168, 64, 18], gateway: [192, 168, 64, 1] });
        round(Msg::SetUplink { ip: [192, 168, 64, 2], prefix: 24, gateway: [192, 168, 64, 1], dns: [192, 168, 64, 1] });
        round(Msg::SetUplink { ip: [10, 0, 0, 5], prefix: 16, gateway: [10, 0, 0, 1], dns: [0, 0, 0, 0] });
        round(Msg::Ack);
        let mut buf = Vec::new();
        let mounts = ["/var/lib/kiri/volumes/pg/_data\t/var/lib/postgresql/data\tcreate,copyup", "/host/cfg\t/etc/app\tro"];
        encode_copy(&mut buf, copy_op::IN, "c1", "/etc", copy_flags::KEEP_OWNERS | copy_flags::READONLY_ROOTFS, &["sha256:a", "sha256:b"], &mounts);
        let Msg::Copy(c) = decode(&buf).unwrap() else { panic!() };
        assert_eq!((c.op, c.id, c.path, c.flags), (copy_op::IN, "c1", "/etc", copy_flags::KEEP_OWNERS | copy_flags::READONLY_ROOTFS));
        assert_eq!(c.layers.iter().collect::<Vec<_>>(), ["sha256:a", "sha256:b"]);
        assert_eq!(c.mounts.iter().collect::<Vec<_>>(), mounts);
        let mut again = Vec::new();
        Msg::Copy(c).encode(&mut again);
        assert_eq!(buf, again);
        // An older daemon's Copy frame without the mount list still decodes.
        let mut old = Vec::new();
        encode_copy(&mut old, copy_op::OUT, "c1", "/etc", 0, &["sha256:a"], &[]);
        old.truncate(old.len() - 4);
        let len = (old.len() - 4) as u32;
        old[..4].copy_from_slice(&len.to_le_bytes());
        let Msg::Copy(old_c) = decode(&old).unwrap() else { panic!() };
        assert_eq!(old_c.layers.iter().collect::<Vec<_>>(), ["sha256:a"]);
        assert!(old_c.mounts.is_empty());
        let mut buf = Vec::new();
        let entries = [
            FsEntry { name: "a", mode: 0o100644, size: 1, mtime: 2, mtime_nsec: 9, ino: 1 },
            FsEntry { name: "b", mode: 0o40755, size: 3, mtime: 4, mtime_nsec: 0, ino: 2 },
        ];
        encode_fs_list(&mut buf, &entries);
        let Msg::FsList { count, raw } = decode(&buf).unwrap() else { panic!() };
        assert_eq!(fs_entries(count, raw).collect::<Vec<_>>(), entries);
    }

    #[test]
    fn rejects_oversized_unknown_and_truncated() {
        assert!(frame_len(&(MAX_FRAME as u32).to_le_bytes()).is_err());
        let mut buf = Vec::new();
        Msg::Shutdown.encode(&mut buf);
        buf[4] = 0xff;
        assert_eq!(decode(&buf), Err(DecodeError::UnknownKind(0x00ff)));
        buf.clear();
        Msg::LayerQuery("sha256:ab").encode(&mut buf);
        buf.truncate(buf.len() - 1);
        assert_eq!(decode(&buf), Err(DecodeError::Truncated));
    }

    #[test]
    fn oversized_replies_stay_within_max_frame() {
        // A single `top` line far larger than MAX_FRAME (a container process
        // with a huge cmdline): the frame must stay decodable, not overflow.
        let huge = "x".repeat(MAX_FRAME * 2);
        let mut buf = Vec::new();
        encode_top(&mut buf, core::slice::from_ref(&huge));
        assert!(buf.len() <= MAX_FRAME, "top frame {} > MAX_FRAME", buf.len());
        assert!(frame_len(&buf[..4].try_into().unwrap()).is_ok());
        let Msg::Top(lines) = decode(&buf).unwrap() else { panic!() };
        let got: Vec<_> = lines.iter().collect();
        assert_eq!(got.len(), 1);
        assert!(got[0].len() < huge.len()); // truncated to fit

        // Many long lines: trailing ones are dropped, the frame still fits.
        let many: Vec<String> = (0..5000).map(|_| "y".repeat(500)).collect();
        buf.clear();
        encode_top(&mut buf, &many);
        assert!(buf.len() <= MAX_FRAME);
        let Msg::Top(lines) = decode(&buf).unwrap() else { panic!() };
        let kept = lines.iter().count();
        assert!(kept > 0 && kept < many.len());

        // Same for a directory listing with thousands of max-length names.
        let names: Vec<String> = (0..5000).map(|_| "n".repeat(255)).collect();
        let entries: Vec<FsEntry<'_>> = names
            .iter()
            .map(|n| FsEntry { name: n, mode: 0o100644, size: 0, mtime: 0, mtime_nsec: 0, ino: 1 })
            .collect();
        buf.clear();
        encode_fs_list(&mut buf, &entries);
        assert!(buf.len() <= MAX_FRAME, "fs_list frame {} > MAX_FRAME", buf.len());
        let Msg::FsList { count, raw } = decode(&buf).unwrap() else { panic!() };
        let kept = fs_entries(count, raw).count();
        assert!(kept > 0 && kept < entries.len());
    }

    #[test]
    fn capped_str_list_replies_fit_at_exact_boundary_and_utf8() {
        type ListEnc = fn(&mut Vec<u8>, &[String]);
        let encoders: &[(&str, ListEnc)] = &[
            ("top", encode_top::<String>),
            ("usage", encode_usage::<String>),
            ("usb_nodes", encode_usb_nodes::<String>),
            ("fs_events", encode_fs_events::<String>),
            ("set_egress_routes", encode_set_egress_routes::<String>),
            ("listening", encode_listening::<String>),
        ];
        // Exact single-item fit (MAX_BODY - 8 bytes) and 1 byte over.
        let exact = "a".repeat(MAX_BODY - 8);
        let over = "a".repeat(MAX_BODY - 7);
        for &(name, enc) in encoders {
            let mut buf = Vec::new();
            enc(&mut buf, core::slice::from_ref(&exact));
            assert_eq!(buf.len(), MAX_FRAME, "{name}: exact fit should hit MAX_FRAME");
            assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()), "{name}: exact frame_len");
            assert!(decode(&buf).is_ok(), "{name}: exact decode");

            buf.clear();
            enc(&mut buf, core::slice::from_ref(&over));
            assert_eq!(buf.len(), MAX_FRAME, "{name}: 1-byte-over should cap to MAX_FRAME");
            assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()), "{name}: over frame_len");
            assert!(decode(&buf).is_ok(), "{name}: over decode");

            // 1.5 MiB of 2-byte (`é`) and 4-byte (`🦀`) UTF-8 at every alignment 0..4.
            for ch in ["é", "🦀"] {
                for pad in 0..4 {
                    let mut huge = "p".repeat(pad);
                    let reps = (MAX_FRAME + MAX_FRAME / 2) / ch.len();
                    for _ in 0..reps {
                        huge.push_str(ch);
                    }
                    buf.clear();
                    enc(&mut buf, &[huge]);
                    assert!(buf.len() <= MAX_FRAME, "{name} {ch} pad={pad}: {} > MAX_FRAME", buf.len());
                    assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()));
                    assert!(decode(&buf).is_ok(), "{name} {ch} pad={pad}: decode failed");
                }
            }

            // 20,000 entries crossing MAX_FRAME, also when appending after existing bytes in buf.
            let many: Vec<String> = (0..20_000).map(|i| format!("line-{i:05}-{}", "z".repeat(80))).collect();
            buf.clear();
            buf.extend_from_slice(b"prefix");
            enc(&mut buf, &many);
            let frame = &buf[6..];
            assert!(frame.len() <= MAX_FRAME, "{name}: many frame {} > MAX_FRAME", frame.len());
            assert_eq!(frame_len(&frame[..4].try_into().unwrap()), Ok(frame.len()));
            assert!(decode(frame).is_ok(), "{name}: many decode failed");
        }

        // Short first item followed by an oversized second item: keeps the first
        // and drops the second cleanly without exceeding MAX_FRAME.
        let mut buf = Vec::new();
        encode_top(&mut buf, &["first".to_owned(), "x".repeat(MAX_FRAME * 2), "third".to_owned()]);
        assert!(buf.len() <= MAX_FRAME);
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()));
        let Msg::Top(lines) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(lines.iter().collect::<Vec<_>>(), ["first"]);
    }

    #[test]
    fn fs_list_stays_within_max_frame_at_boundary_and_utf8() {
        // Each encoded entry takes 36 + name.len() bytes; body starts with 4-byte count.
        // Pick an entry name length that lands right on MAX_BODY:
        // MAX_BODY = 1_048_562 (protocol 21's wider header); 4 + 10_485 * 100
        // (64-byte names) = 1_048_504, leaving 58 bytes -> a 22-byte name
        // fills 36 + 22 = 58 bytes to hit MAX_BODY (and MAX_FRAME) exactly.
        let mut names: Vec<String> = (0..10_485).map(|i| format!("{i:064}")).collect();
        names.push("b".repeat(22));
        names.push("overflow".to_owned());
        let entries: Vec<FsEntry<'_>> = names
            .iter()
            .enumerate()
            .map(|(i, n)| FsEntry { name: n, mode: 0o100644, size: i as u64, mtime: 1, mtime_nsec: 2, ino: i as u64 })
            .collect();
        let mut buf = Vec::new();
        encode_fs_list(&mut buf, &entries);
        assert_eq!(buf.len(), MAX_FRAME, "exact boundary entries should hit MAX_FRAME");
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(MAX_FRAME));
        let Msg::FsList { count, raw } = decode(&buf).unwrap() else { panic!() };
        assert_eq!(count as usize, 10_486);
        let decoded: Vec<_> = fs_entries(count, raw).collect();
        assert_eq!(decoded, entries[..10_486]);

        // 20,000 entries with max-length multi-byte UTF-8 names.
        let utf8_name = "🦀".repeat(63); // 252 bytes (<= NAME_MAX 255)
        let utf8_entries: Vec<FsEntry<'_>> = (0..20_000)
            .map(|i| FsEntry { name: &utf8_name, mode: 0o100644, size: i as u64, mtime: 0, mtime_nsec: 0, ino: i as u64 })
            .collect();
        buf.clear();
        encode_fs_list(&mut buf, &utf8_entries);
        assert!(buf.len() <= MAX_FRAME, "utf8 fs_list {} > MAX_FRAME", buf.len());
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()));
        let Msg::FsList { count, raw } = decode(&buf).unwrap() else { panic!() };
        let kept = fs_entries(count, raw).count();
        assert!(kept > 0 && kept < utf8_entries.len());

        // Single impossibly huge entry (> MAX_BODY): encodes 0 entries, still decodable.
        let giant = "g".repeat(MAX_FRAME);
        buf.clear();
        encode_fs_list(&mut buf, &[FsEntry { name: &giant, mode: 0o100644, size: 0, mtime: 0, mtime_nsec: 0, ino: 1 }]);
        assert!(buf.len() <= MAX_FRAME);
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()));
        let Msg::FsList { count, raw } = decode(&buf).unwrap() else { panic!() };
        assert_eq!(count, 0);
        assert_eq!(fs_entries(count, raw).count(), 0);
    }

    #[test]
    fn oversized_error_stays_within_max_frame_and_valid_utf8() {
        let mut buf = Vec::new();
        let exact = "e".repeat(MAX_BODY);
        Msg::Error(&exact).encode(&mut buf);
        assert_eq!(buf.len(), MAX_FRAME);
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(MAX_FRAME));
        assert_eq!(decode(&buf).unwrap(), Msg::Error(&exact));

        let over = "e".repeat(MAX_BODY + 1);
        buf.clear();
        Msg::Error(&over).encode(&mut buf);
        assert_eq!(buf.len(), MAX_FRAME);
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(MAX_FRAME));
        assert_eq!(decode(&buf).unwrap(), Msg::Error(&exact));

        for ch in ["é", "🦀"] {
            for pad in 0..4 {
                let mut huge = "p".repeat(pad);
                let reps = (MAX_FRAME + MAX_FRAME / 2) / ch.len();
                for _ in 0..reps {
                    huge.push_str(ch);
                }
                buf.clear();
                Msg::Error(&huge).encode(&mut buf);
                assert!(buf.len() <= MAX_FRAME, "error {ch} pad={pad}: {} > MAX_FRAME", buf.len());
                assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()));
                let Msg::Error(got) = decode(&buf).unwrap() else { panic!() };
                assert!(huge.starts_with(got));
                assert!(got.len() <= MAX_BODY && got.len() >= MAX_BODY - 3);
            }
        }
    }

    #[test]
    fn fmt_err_chain_preserves_nested_os_errors_without_duplicates() {
        #[derive(Debug)]
        struct Wrapped {
            outer: &'static str,
            inner: std::io::Error,
        }
        impl core::fmt::Display for Wrapped {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(self.outer)
            }
        }
        impl core::error::Error for Wrapped {
            fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
                Some(&self.inner)
            }
        }

        // Plain OS error has no `.source()` and stays verbatim.
        let plain = std::io::Error::from_raw_os_error(28);
        let plain_str = plain.to_string();
        assert_eq!(fmt_err_chain(&plain), plain_str);

        // `tar::Entry::unpack_in` pattern: `io::Error::new(kind, Wrapped { outer, inner: os_err })`.
        for errno in [28, 30, 13] {
            let os_err = std::io::Error::from_raw_os_error(errno);
            let want_os = os_err.to_string();
            let tar_like = std::io::Error::new(
                os_err.kind(),
                Wrapped {
                    outer: "failed to unpack `/var/lib/kiri/layers/.tmp-abc/usr/local/lib/foo.js`",
                    inner: os_err,
                },
            );
            let got = fmt_err_chain(&tar_like);
            assert_eq!(
                got,
                format!("failed to unpack `/var/lib/kiri/layers/.tmp-abc/usr/local/lib/foo.js`: {want_os}"),
                "errno {errno}"
            );
        }

        // Outer message that already includes the inner text does not repeat it, while still walking deeper sources.
        let root_os = std::io::Error::from_raw_os_error(28);
        let want_root = root_os.to_string();
        let mid = std::io::Error::new(
            root_os.kind(),
            Wrapped { outer: "failed to unpack `/tmp/layer/a`", inner: root_os },
        );
        let dup_outer = Wrapped {
            outer: "context: failed to unpack `/tmp/layer/a`",
            inner: mid,
        };
        assert_eq!(
            fmt_err_chain(&dup_outer),
            format!("context: failed to unpack `/tmp/layer/a`: {want_root}")
        );
    }

    #[test]
    fn correlation_ids_round_trip_and_default_to_zero() {
        // Plain encode is uncorrelated (0); stamping sets the header id
        // without disturbing kind, length or payload.
        let mut buf = Vec::new();
        Msg::Ping(7).encode(&mut buf);
        assert_eq!(request_id(&buf), 0);
        assert_eq!(decode_with_id(&buf).unwrap().0, 0);
        stamp_request_id(&mut buf, 0x0102_0304_0506_0708);
        assert_eq!(request_id(&buf), 0x0102_0304_0506_0708);
        let (id, msg) = decode_with_id(&buf).unwrap();
        assert_eq!((id, msg), (0x0102_0304_0506_0708, Msg::Ping(7)));
        // A short buffer has no id; stamping zero is a no-op everywhere.
        assert_eq!(request_id(&buf[..HEADER - 1]), 0);
        assert_eq!(request_id(&[]), 0);
        let mut short = vec![1u8, 2];
        stamp_request_id(&mut short, 9);
        assert_eq!(short, vec![1, 2]);
        // The id survives a payload that fails to decode (a truncated
        // Ping body): routing can still find the owning request.
        let mut bad = Vec::new();
        Msg::Ping(1).encode(&mut bad);
        stamp_request_id(&mut bad, 42);
        bad.truncate(HEADER + 3);
        assert_eq!(request_id(&bad), 42);
        assert!(decode_with_id(&bad).is_err());
        const { assert!(PROTOCOL >= 21) };
    }
}
