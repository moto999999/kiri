//! `*.kiri.local`: a tiny DNS server on loopback that answers every name
//! under `kiri.local` with 127.0.0.1, where the domain router (domains.rs)
//! picks the container from the Host header. macOS sends these lookups here
//! because of `/etc/resolver/kiri.local`, which `kiri setup` installs once
//! (it needs an administrator). Anything else is refused.
//!
//! Also the relay for container lookups the VM's gateway resolver fails
//! (`serve_relay`): the guest agent sends them here over vsock, and they're
//! asked of the Mac's own resolvers.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The resolver file's port; unprivileged, so the daemon needs no root.
pub const PORT: u16 = 53535;
pub const RESOLVER: &str = "/etc/resolver/kiri.local";
pub const SUFFIX: &str = "kiri.local";

pub fn start() -> io::Result<()> {
    let sock = UdpSocket::bind(("127.0.0.1", PORT))?;
    std::thread::Builder::new()
        .name("kiri-dns".into())
        .spawn(move || {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                if let Some(reply) = answer(&buf[..n]) {
                    let _ = sock.send_to(&reply, from);
                }
            }
        })?;
    Ok(())
}

/// True when macOS will send `*.kiri.local` lookups to Kiri.
pub fn installed() -> bool {
    std::fs::read_to_string(RESOLVER).is_ok_and(|s| s.contains(&format!("port {PORT}")))
}

/// One reply for one query: A → 127.0.0.1 under kiri.local, an empty answer
/// for other types there (so AAAA falls back to A), REFUSED elsewhere.
fn answer(q: &[u8]) -> Option<Vec<u8>> {
    if q.len() < 12 || q[2] & 0x80 != 0 || u16::from_be_bytes([q[4], q[5]]) != 1 {
        return None;
    }
    // The question name, as labels.
    let mut i = 12;
    let mut name = String::new();
    loop {
        let len = *q.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        let label = q.get(i..i + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
        i += len;
    }
    let qtype = u16::from_be_bytes([*q.get(i)?, *q.get(i + 1)?]);
    let question = q.get(12..i + 4)?;
    let ours = name == SUFFIX || name.ends_with(&format!(".{SUFFIX}"));
    let a = ours && qtype == 1;
    let mut r = Vec::with_capacity(question.len() + 28);
    r.extend_from_slice(&q[..2]);
    // QR, AA, RD copied; RCODE 5 (REFUSED) when the name is not ours.
    r.extend_from_slice(&[0x84 | (q[2] & 0x01), if ours { 0 } else { 5 }]);
    r.extend_from_slice(&[0, 1, 0, a as u8, 0, 0, 0, 0]);
    r.extend_from_slice(question);
    if a {
        // A pointer to the question name, class IN, TTL 60, 127.0.0.1.
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
    }
    Some(r)
}

/// Delay before launching the next fallback UDP resolver while keeping earlier
/// sockets open in `poll`, so healthy primary resolvers cost zero extra work
/// while dead VPN/Tailscale resolvers fail over within ~400-800 ms (#1137).
const RELAY_STAGGER: Duration = Duration::from_millis(400);
/// Budget across all direct UDP/TCP resolvers; leaves headroom under the
/// guest's and container stub's 5-second lookup deadline for system fallback.
const RELAY_BUDGET: Duration = Duration::from_millis(2400);
/// Budget for the last-resort macOS system resolver (`DNSServiceGetAddrInfo`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const SYSTEM_RESOLVE_TIMEOUT: Duration = Duration::from_millis(1200);
/// How long the agent gets to send its query, and to take the reply.
const RELAY_IO: Duration = Duration::from_secs(5);
/// Relayed lookups at once, as many as the agent itself keeps in flight;
/// more are dropped (the client asks again).
const MAX_RELAYS: usize = 256;
static RELAYS: AtomicUsize = AtomicUsize::new(0);

/// One lookup from the guest agent: `u16 len | query` in, `u16 len | reply`
/// out (kiri_proto::DNS_RELAY_PORT). The agent sends here only what the
/// VM's gateway resolver refused or left unanswered, so this is the path
/// while macOS's resolver for the VM network is down.
pub fn serve_relay(stream: kiri_vmm::VsockStream) {
    if RELAYS.fetch_add(1, Ordering::Relaxed) >= MAX_RELAYS {
        RELAYS.fetch_sub(1, Ordering::Relaxed);
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("kiri-dns-relay".into())
        .spawn(move || {
            relay_one(&stream);
            RELAYS.fetch_sub(1, Ordering::Relaxed);
        });
    if spawned.is_err() {
        RELAYS.fetch_sub(1, Ordering::Relaxed);
    }
}

fn relay_one(stream: &kiri_vmm::VsockStream) {
    let Ok(fd) = stream.fd.try_clone() else {
        return;
    };
    // A peer that connects and then says nothing doesn't keep a thread.
    // Best effort: without the timeouts the lookup still works.
    if let Err(e) = set_timeouts(fd.as_raw_fd(), RELAY_IO) {
        crate::diag::debug!("DNS relay: no socket timeouts", error = e);
    }
    let mut conn = std::fs::File::from(fd);
    let mut len = [0u8; 2];
    if conn.read_exact(&mut len).is_err() {
        return;
    }
    let qlen = usize::from(u16::from_be_bytes(len));
    if !(12..=4096).contains(&qlen) {
        return;
    }
    let mut qbuf = [0u8; 4096];
    let query = &mut qbuf[..qlen];
    if conn.read_exact(query).is_err() || !is_query(query) {
        return;
    }
    static SAID: AtomicBool = AtomicBool::new(false);
    if should_warn_gateway_dns(super::ports::shared_nat_active(), &SAID) {
        crate::diag::warn!(
            "the VM's DNS at its gateway did not answer; container lookups go through the Mac"
        );
    }
    let scutil = cached_scutil_dns();
    let reply = resolve_relayed_query(
        query,
        Path::new("/etc/resolv.conf"),
        Path::new("/etc/resolver"),
        &scutil,
        super::ports::host_port_53_published(),
        Some(&SELF_LOOP_WARNED),
    );
    let rlen = reply.len().min(usize::from(u16::MAX));
    let hdr = (rlen as u16).to_be_bytes();
    let _ = conn
        .write_all(&hdr)
        .and_then(|()| conn.write_all(&reply[..rlen]));
}

fn should_warn_gateway_dns(shared_nat_active: bool, said: &AtomicBool) -> bool {
    shared_nat_active && !said.swap(true, Ordering::Relaxed)
}

/// Whether `q` is a standard DNS query with one well-formed question: the
/// only thing the agent sends, and so all that's passed to the Mac's
/// resolvers (some of which listen on the Mac's loopback).
fn is_query(q: &[u8]) -> bool {
    q.len() >= 12
        && q[2] & 0x80 == 0 // QR: a query
        && (q[2] >> 3) & 0x0f == 0 // OPCODE: QUERY
        && u16::from_be_bytes([q[4], q[5]]) == 1
        && q[6..8] == [0, 0] // no answers
        && question_end(q).is_some()
}

fn set_timeouts(fd: std::os::fd::RawFd, t: Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: t.as_secs() as _,
        tv_usec: t.subsec_micros() as _,
    };
    let len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: a valid timeval for a socket option on a descriptor we hold.
        if unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&tv as *const libc::timeval).cast(),
                len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

enum RelayOutcome {
    Answered(Vec<u8>),
    UpstreamError(Vec<u8>),
    Unanswered,
}

/// The first non-error answer to `query` from `servers` (or `None` when every
/// server failed, timed out, or returned `SERVFAIL` / `REFUSED`).
#[cfg_attr(not(test), allow(dead_code))]
fn relay_query(query: &[u8], servers: &[SocketAddr]) -> Option<Vec<u8>> {
    match relay_query_outcome(query, servers, RELAY_STAGGER, RELAY_BUDGET) {
        RelayOutcome::Answered(r) | RelayOutcome::UpstreamError(r) => Some(r),
        RelayOutcome::Unanswered => None,
    }
}

/// Queries `servers` in order with Happy-Eyeballs staggering: server #0 is sent
/// to immediately with no extra sockets opened on the fast path; if it has not
/// answered after `stagger` (or fails / returns `SERVFAIL` or `REFUSED` sooner),
/// the next server is launched while keeping still-pending earlier sockets in
/// `poll` (#1137).
fn relay_query_outcome(
    query: &[u8],
    servers: &[SocketAddr],
    stagger: Duration,
    budget: Duration,
) -> RelayOutcome {
    if servers.is_empty() {
        return RelayOutcome::Unanswered;
    }
    let start = Instant::now();
    let deadline = start + budget;
    let mut active: Vec<(UdpSocket, SocketAddr)> = Vec::with_capacity(servers.len().min(8));
    let mut next_idx = 0;
    let mut next_launch = start;
    let mut first_err: Option<Vec<u8>> = None;
    let mut buf = vec![0u8; 65_535];

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        while next_idx < servers.len() && (active.is_empty() || Instant::now() >= next_launch) {
            let server = servers[next_idx];
            next_idx += 1;
            let bind: SocketAddr = if server.is_ipv4() {
                ([0, 0, 0, 0], 0).into()
            } else {
                (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let Ok(sock) = UdpSocket::bind(bind) else {
                continue;
            };
            if sock.set_nonblocking(true).is_err()
                || sock.connect(server).is_err()
                || sock.send(query).is_err()
            {
                continue;
            }
            active.push((sock, server));
            next_launch = Instant::now() + stagger;
        }
        if active.is_empty() {
            break;
        }
        let now = Instant::now();
        let Some(until_deadline) = deadline
            .checked_duration_since(now)
            .filter(|d| !d.is_zero())
        else {
            break;
        };
        let wait = if next_idx < servers.len() {
            until_deadline.min(next_launch.saturating_duration_since(now))
        } else {
            until_deadline
        };
        let poll_ms = wait.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        let mut fds: Vec<libc::pollfd> = active
            .iter()
            .map(|(s, _)| libc::pollfd {
                fd: s.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: `fds` is a valid slice of open socket descriptors owned in `active`.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, poll_ms) };
        if rc <= 0 {
            continue;
        }
        let mut idx = active.len();
        while idx > 0 {
            idx -= 1;
            let revents = fds[idx].revents;
            if revents == 0 {
                continue;
            }
            let server = active[idx].1;
            let mut drop_sock = false;
            loop {
                match active[idx].0.recv(&mut buf) {
                    Ok(n) => {
                        let r = &buf[..n];
                        if n >= 12 && r[..2] == query[..2] && r[2] & 0x80 != 0 {
                            let rcode = r[3] & 0x0f;
                            if matches!(rcode, 2 | 5) {
                                if first_err.is_none() {
                                    first_err = Some(r.to_vec());
                                }
                                drop_sock = true;
                                break;
                            }
                            if r[2] & 0x02 != 0
                                && let Some(full) = relay_tcp(
                                    query,
                                    server,
                                    deadline.saturating_duration_since(Instant::now()),
                                )
                            {
                                return RelayOutcome::Answered(full);
                            }
                            return RelayOutcome::Answered(r.to_vec());
                        }
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::Interrupted =>
                    {
                        if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                            drop_sock = true;
                        }
                        break;
                    }
                    Err(_) => {
                        drop_sock = true;
                        break;
                    }
                }
            }
            if drop_sock {
                active.remove(idx);
                next_launch = Instant::now();
            }
        }
    }

    match first_err {
        Some(r) => RelayOutcome::UpstreamError(r),
        None => RelayOutcome::Unanswered,
    }
}

/// Retries a truncated (`TC=1`) UDP reply over TCP so large responses arrive whole.
fn relay_tcp(query: &[u8], server: SocketAddr, wait: Duration) -> Option<Vec<u8>> {
    if wait.is_zero() {
        return None;
    }
    let mut stream = std::net::TcpStream::connect_timeout(&server, wait).ok()?;
    let _ = stream.set_read_timeout(Some(wait));
    let _ = stream.set_write_timeout(Some(wait));
    let len = u16::try_from(query.len()).ok()?.to_be_bytes();
    stream.write_all(&len).ok()?;
    stream.write_all(query).ok()?;
    let mut rlen = [0u8; 2];
    stream.read_exact(&mut rlen).ok()?;
    let n = usize::from(u16::from_be_bytes(rlen));
    if !(12..=65_535).contains(&n) {
        return None;
    }
    let mut buf = vec![0u8; 65_535];
    stream.read_exact(&mut buf[..n]).ok()?;
    buf.truncate(n);
    (buf[..2] == query[..2] && buf[2] & 0x80 != 0).then_some(buf)
}

/// SERVFAIL for `query`: no resolver on the Mac answered either.
fn servfail(query: &[u8]) -> Vec<u8> {
    let end = question_end(query).unwrap_or(12).min(query.len());
    let mut r = query[..end].to_vec();
    r[2] = 0x80 | (query[2] & 0x79); // QR, opcode and RD kept
    r[3] = 0x80 | 2; // RA, SERVFAIL
    r[6..12].fill(0);
    if end > 12 {
        r[5] = 1;
    } else {
        r[4..6].fill(0);
    }
    r
}

/// NXDOMAIN for `query`: a DoH/DoT `Supplemental` resolver confirmed neither
/// `A` nor `AAAA` records exist for the queried name (#1145).
fn nxdomain(query: &[u8]) -> Vec<u8> {
    let end = question_end(query).unwrap_or(12).min(query.len());
    let mut r = query[..end].to_vec();
    r[2] = 0x80 | (query[2] & 0x79); // QR, opcode and RD kept
    r[3] = 0x80 | 3; // RA, NXDOMAIN
    r[6..12].fill(0);
    if end > 12 {
        r[4] = 0;
        r[5] = 1;
    } else {
        r[4..6].fill(0);
    }
    r
}

/// Offset just past the first question, if there is one.
fn question_end(q: &[u8]) -> Option<usize> {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) == 0 {
        return None;
    }
    let mut i = 12;
    loop {
        let len = *q.get(i)? as usize;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        i += 1 + len;
    }
    (i + 5 <= q.len()).then_some(i + 5)
}

/// The first question's name, lowercase, without the trailing dot.
fn question_name(q: &[u8]) -> Option<String> {
    question_end(q)?;
    let mut i = 12;
    let mut name = String::new();
    loop {
        let len = q[i] as usize;
        if len == 0 {
            return Some(name);
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(&q[i + 1..i + 1 + len]).to_ascii_lowercase());
        i += 1 + len;
    }
}

static SELF_LOOP_WARNED: AtomicBool = AtomicBool::new(false);

/// How long parsed `scutil --dns` state stays cached before refreshing on the
/// next relayed query; route changes via `PF_ROUTE` also invalidate it at once.
#[cfg_attr(any(not(target_os = "macos"), test), allow(dead_code))]
const SCUTIL_DNS_TTL: Duration = Duration::from_secs(5);
static SCUTIL_DNS_CACHE: Mutex<Option<(Instant, ScutilDns)>> = Mutex::new(None);

/// Invalidates the cached `scutil --dns` resolver snapshot when host routes
/// change (for example, a VPN connecting or disconnecting).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn invalidate_scutil_cache() {
    *SCUTIL_DNS_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Domain-scoped and primary DNS configuration parsed from `scutil --dns` (#1067, #1137).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ScutilDns {
    primary: Vec<SocketAddr>,
    primary_supplemental: bool,
    domains: Vec<ScutilDomain>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScutilDomain {
    domain: String,
    servers: Vec<SocketAddr>,
    order: u32,
    supplemental: bool,
}

#[cfg(all(target_os = "macos", not(test)))]
fn cached_scutil_dns() -> ScutilDns {
    {
        let guard = SCUTIL_DNS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, ref parsed)) = *guard
            && at.elapsed() < SCUTIL_DNS_TTL
        {
            return parsed.clone();
        }
    }
    let mut cmd = std::process::Command::new("/usr/sbin/scutil");
    cmd.arg("--dns")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    crate::fdclean::close_extra_fds(&mut cmd);
    let parsed = cmd
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_scutil_dns(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    *SCUTIL_DNS_CACHE.lock().unwrap_or_else(|e| e.into_inner()) =
        Some((Instant::now(), parsed.clone()));
    parsed
}

#[cfg(any(not(target_os = "macos"), test))]
fn cached_scutil_dns() -> ScutilDns {
    ScutilDns::default()
}

fn usable_nameserver_ip(s: &str) -> Option<IpAddr> {
    let ip = s.trim().parse::<IpAddr>().ok()?;
    if ip.is_unspecified() {
        return None;
    }
    if let IpAddr::V6(v6) = ip
        && v6.is_unicast_link_local()
    {
        return None;
    }
    Some(ip)
}

/// Parses `scutil --dns` output, extracting primary nameservers and domain-scoped
/// (`Supplemental` VPN split-DNS) resolvers from the `DNS configuration` section
/// while ignoring `mDNS`, `kiri.local`, and `DNS configuration (for scoped queries)` (#1067).
fn parse_scutil_dns(text: &str) -> ScutilDns {
    #[derive(Default)]
    struct Stanza {
        active: bool,
        domain: Option<String>,
        ips: Vec<IpAddr>,
        port: Option<u16>,
        order: Option<u32>,
        supplemental: bool,
        scoped: bool,
        mdns: bool,
    }

    let mut out = ScutilDns::default();
    let mut cur = Stanza::default();
    let flush = |s: Stanza, out: &mut ScutilDns| {
        if !s.active || s.mdns || (s.scoped && !s.supplemental) {
            return;
        }
        let port = s.port.unwrap_or(53);
        let mut servers = Vec::with_capacity(s.ips.len());
        for ip in s.ips {
            let sa = SocketAddr::new(ip, port);
            if !servers.contains(&sa) {
                servers.push(sa);
            }
        }
        match s.domain.filter(|d| !d.is_empty()) {
            Some(domain) if domain == SUFFIX => {}
            Some(domain) => {
                if !servers.is_empty() || s.supplemental {
                    out.domains.push(ScutilDomain {
                        domain,
                        servers,
                        order: s.order.unwrap_or(200_000),
                        supplemental: s.supplemental,
                    });
                }
            }
            None => {
                if servers.is_empty() && s.supplemental {
                    out.primary_supplemental = true;
                }
                for sa in servers {
                    if !out.primary.contains(&sa) {
                        out.primary.push(sa);
                    }
                }
            }
        }
    };

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("DNS configuration (") {
            break;
        }
        if trimmed.starts_with("resolver #") {
            flush(std::mem::take(&mut cur), &mut out);
            cur.active = true;
            continue;
        }
        if !cur.active {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key == "domain" {
            let norm = val.trim_matches('.').to_ascii_lowercase();
            if !norm.is_empty() {
                cur.domain = Some(norm);
            }
        } else if key == "nameserver" || key.starts_with("nameserver[") {
            if let Some(ip) = usable_nameserver_ip(val) {
                cur.ips.push(ip);
            }
        } else if key == "port" {
            cur.port = val.parse::<u16>().ok().filter(|&p| p != 0);
        } else if key == "order" {
            cur.order = val.parse::<u32>().ok();
        } else if key == "flags" {
            for flag in val.split(',').map(str::trim) {
                if flag.eq_ignore_ascii_case("Supplemental") {
                    cur.supplemental = true;
                } else if flag.eq_ignore_ascii_case("Scoped") {
                    cur.scoped = true;
                }
            }
        } else if key == "options"
            && val
                .split_whitespace()
                .any(|o| o.eq_ignore_ascii_case("mdns"))
        {
            cur.mdns = true;
        }
    }
    flush(cur, &mut out);
    out
}

fn resolve_relayed_query(
    query: &[u8],
    resolv_conf: &Path,
    resolver_dir: &Path,
    scutil: &ScutilDns,
    skip_loopback_53: bool,
    warn_once: Option<&AtomicBool>,
) -> Vec<u8> {
    resolve_relayed_query_with(
        query,
        resolv_conf,
        resolver_dir,
        scutil,
        skip_loopback_53,
        warn_once,
        RELAY_STAGGER,
        RELAY_BUDGET,
        system_lookup_addrs,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SystemLookup {
    Addrs(Vec<IpAddr>),
    NoSuchRecord,
    Failed,
}

#[allow(clippy::too_many_arguments)]
fn resolve_relayed_query_with<F>(
    query: &[u8],
    resolv_conf: &Path,
    resolver_dir: &Path,
    scutil: &ScutilDns,
    skip_loopback_53: bool,
    warn_once: Option<&AtomicBool>,
    stagger: Duration,
    budget: Duration,
    sys_lookup: F,
) -> Vec<u8>
where
    F: FnOnce(&str, u16) -> SystemLookup,
{
    let name = question_name(query).unwrap_or_default();
    let (servers, system_supplemental, domain_scoped) = select_mac_resolvers_full(
        &name,
        resolv_conf,
        resolver_dir,
        scutil,
        skip_loopback_53,
        warn_once,
    );
    let nxdomain_on_empty = servers.is_empty() && system_supplemental;
    let outcome = relay_query_outcome(query, &servers, stagger, budget);
    match outcome {
        RelayOutcome::Answered(reply) => reply,
        RelayOutcome::UpstreamError(err_reply) => {
            if !skip_loopback_53
                && (!domain_scoped || system_supplemental)
                && let Some(reply) =
                    system_resolve_reply_with(query, &name, nxdomain_on_empty, sys_lookup)
            {
                return reply;
            }
            err_reply
        }
        RelayOutcome::Unanswered => {
            if !skip_loopback_53
                && (!domain_scoped || system_supplemental)
                && let Some(reply) =
                    system_resolve_reply_with(query, &name, nxdomain_on_empty, sys_lookup)
            {
                return reply;
            }
            servfail(query)
        }
    }
}

#[cfg(target_os = "macos")]
fn system_lookup_addrs(name: &str, qtype: u16) -> SystemLookup {
    use std::ffi::{CString, c_char, c_void};

    #[repr(C)]
    struct DnsServiceRefOpaque {
        _priv: [u8; 0],
    }
    type DnsServiceRef = *mut DnsServiceRefOpaque;
    type DnsServiceGetAddrInfoReply = Option<
        unsafe extern "C" fn(
            sd_ref: DnsServiceRef,
            flags: u32,
            interface_index: u32,
            error_code: i32,
            hostname: *const c_char,
            address: *const libc::sockaddr,
            ttl: u32,
            context: *mut c_void,
        ),
    >;

    const FLAGS_MORE_COMING: u32 = 0x1;
    const FLAGS_ADD: u32 = 0x2;
    const FLAGS_RETURN_INTERMEDIATES: u32 = 0x1000;
    const PROTO_IPV4: u32 = 0x1;
    const PROTO_IPV6: u32 = 0x2;
    const ERR_NO_SUCH_NAME: i32 = -65538;
    const ERR_NO_SUCH_RECORD: i32 = -65554;

    unsafe extern "C" {
        fn DNSServiceGetAddrInfo(
            sd_ref: *mut DnsServiceRef,
            flags: u32,
            interface_index: u32,
            protocol: u32,
            hostname: *const c_char,
            callback: DnsServiceGetAddrInfoReply,
            context: *mut c_void,
        ) -> i32;
        fn DNSServiceRefSockFD(sd_ref: DnsServiceRef) -> libc::c_int;
        fn DNSServiceProcessResult(sd_ref: DnsServiceRef) -> i32;
        fn DNSServiceRefDeallocate(sd_ref: DnsServiceRef);
    }

    struct SdGuard(DnsServiceRef);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was initialised by `DNSServiceGetAddrInfo` on this thread and is freed once.
                unsafe { DNSServiceRefDeallocate(self.0) };
            }
        }
    }

    struct LookupState {
        addrs: Vec<IpAddr>,
        no_such_record: bool,
        done: bool,
    }

    unsafe extern "C" fn on_addr(
        _sd_ref: DnsServiceRef,
        flags: u32,
        _if_index: u32,
        error_code: i32,
        _hostname: *const c_char,
        address: *const libc::sockaddr,
        _ttl: u32,
        context: *mut c_void,
    ) {
        if context.is_null() {
            return;
        }
        // SAFETY: `context` points to `LookupState` on the stack of `query_proto` for the duration of `DNSServiceProcessResult`.
        let st = unsafe { &mut *context.cast::<LookupState>() };
        if error_code == 0 && (flags & FLAGS_ADD) != 0 && !address.is_null() {
            // SAFETY: `address` is non-null and supplied by `mDNSResponder`.
            let family = i32::from(unsafe { (*address).sa_family });
            let sa_len = usize::from(unsafe { (*address).sa_len });
            if family == libc::AF_INET && sa_len >= std::mem::size_of::<libc::sockaddr_in>() {
                // SAFETY: verified `AF_INET` and `sa_len`.
                let sin = unsafe { address.cast::<libc::sockaddr_in>().read_unaligned() };
                st.addrs.push(IpAddr::V4(std::net::Ipv4Addr::from(
                    sin.sin_addr.s_addr.to_ne_bytes(),
                )));
            } else if family == libc::AF_INET6
                && sa_len >= std::mem::size_of::<libc::sockaddr_in6>()
            {
                // SAFETY: verified `AF_INET6` and `sa_len`.
                let sin6 = unsafe { address.cast::<libc::sockaddr_in6>().read_unaligned() };
                st.addrs
                    .push(IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
            }
        } else if matches!(error_code, ERR_NO_SUCH_RECORD | ERR_NO_SUCH_NAME) {
            st.no_such_record = true;
        }
        if flags & FLAGS_MORE_COMING == 0 {
            st.done = true;
        }
    }

    let Ok(c_name) = CString::new(name) else {
        return SystemLookup::Failed;
    };
    let deadline = Instant::now() + SYSTEM_RESOLVE_TIMEOUT;

    let query_proto = |proto: u32, until: Instant| -> Option<LookupState> {
        let mut sd_ref: DnsServiceRef = std::ptr::null_mut();
        let st = std::cell::UnsafeCell::new(LookupState {
            addrs: Vec::new(),
            no_such_record: false,
            done: false,
        });
        // SAFETY: valid CString pointer, callback and `UnsafeCell` stack allocation that outlive `SdGuard`.
        let err = unsafe {
            DNSServiceGetAddrInfo(
                &mut sd_ref,
                FLAGS_RETURN_INTERMEDIATES,
                0,
                proto,
                c_name.as_ptr(),
                Some(on_addr),
                st.get().cast(),
            )
        };
        if err != 0 || sd_ref.is_null() {
            return None;
        }
        let guard = SdGuard(sd_ref);
        // SAFETY: `guard.0` is a live `DNSServiceRef`.
        let fd = unsafe { DNSServiceRefSockFD(guard.0) };
        if fd < 0 {
            return None;
        }
        loop {
            // SAFETY: `DNSServiceProcessResult` is not running here, so no mutable reference aliases `st`.
            if unsafe { (*st.get()).done } {
                break;
            }
            let Some(wait) = until
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                break;
            };
            let ms = wait.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: polling `mDNSResponder`'s valid socket descriptor.
            let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
            if rc <= 0 {
                break;
            }
            if pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                // SAFETY: socket reported readable; `guard.0` and `st` are live on this stack frame.
                if unsafe { DNSServiceProcessResult(guard.0) } != 0 {
                    break;
                }
            }
        }
        // Drop `guard` (`DNSServiceRefDeallocate`) before unwrapping `st`.
        drop(guard);
        Some(st.into_inner())
    };

    fn mac_has_usable_ipv6() -> bool {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `getifaddrs` allocates a linked list freed below by `freeifaddrs`.
        if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
            return false;
        }
        let mut cur = ifap;
        let mut found = false;
        while !cur.is_null() {
            // SAFETY: `cur` is a valid node from `getifaddrs` until `freeifaddrs`.
            let ifa = unsafe { &*cur };
            if (ifa.ifa_flags as i32 & libc::IFF_UP) != 0 && !ifa.ifa_addr.is_null() {
                let fam = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
                let sa_len = usize::from(unsafe { (*ifa.ifa_addr).sa_len });
                if fam == libc::AF_INET6 && sa_len >= std::mem::size_of::<libc::sockaddr_in6>() {
                    // SAFETY: verified `AF_INET6` and `sa_len`.
                    let sin6 =
                        unsafe { ifa.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned() };
                    let v6 = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if !v6.is_unspecified() && !v6.is_loopback() && !v6.is_unicast_link_local() {
                        found = true;
                        break;
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        // SAFETY: freeing list allocated by `getifaddrs`.
        unsafe { libc::freeifaddrs(ifap) };
        found
    }

    let has_v6 = mac_has_usable_ipv6();
    let primary_proto = if qtype == 1 || !has_v6 {
        PROTO_IPV4
    } else {
        PROTO_IPV6
    };
    let Some(mut st) = query_proto(primary_proto, deadline) else {
        return SystemLookup::Failed;
    };
    if !st.addrs.is_empty() {
        return SystemLookup::Addrs(st.addrs);
    }
    if st.done && st.no_such_record {
        if !has_v6 {
            return SystemLookup::NoSuchRecord;
        }
        // When both IPv4 and IPv6 are usable and the requested family cleanly
        // reported `NoSuchRecord`, check the sibling family so an existing
        // single-stack host answers `NOERROR` (`NODATA`) while a non-existent
        // name in both families reports `SystemLookup::NoSuchRecord` (#1145).
        let other_proto = if primary_proto == PROTO_IPV4 {
            PROTO_IPV6
        } else {
            PROTO_IPV4
        };
        let Some(other) = query_proto(other_proto, deadline) else {
            return SystemLookup::Failed;
        };
        st.addrs.extend(other.addrs);
        if !st.addrs.is_empty() {
            return SystemLookup::Addrs(st.addrs);
        }
        if other.done && other.no_such_record {
            return SystemLookup::NoSuchRecord;
        }
    }
    SystemLookup::Failed
}

#[cfg(not(target_os = "macos"))]
fn system_lookup_addrs(name: &str, _qtype: u16) -> SystemLookup {
    use std::net::ToSocketAddrs;
    match (name, 0u16).to_socket_addrs() {
        Ok(iter) => {
            let addrs: Vec<IpAddr> = iter.map(|sa| sa.ip()).collect();
            if addrs.is_empty() {
                SystemLookup::NoSuchRecord
            } else {
                SystemLookup::Addrs(addrs)
            }
        }
        Err(_) => SystemLookup::Failed,
    }
}

/// Synthesises an `A` or `AAAA` response via the host system resolver when a
/// `Supplemental` domain in `scutil --dns` carries no direct `nameserver` IP
/// (such as an Apple `NEDNSSettings` DoH/DoT or `NEDNSProxyProvider` profile,
/// #1067, #1145) or as a last resort when every direct UDP resolver failed (#1137).
fn system_resolve_reply_with<F>(
    query: &[u8],
    name: &str,
    nxdomain_on_empty: bool,
    lookup: F,
) -> Option<Vec<u8>>
where
    F: FnOnce(&str, u16) -> SystemLookup,
{
    if name.is_empty() || name == SUFFIX || name.ends_with(&format!(".{SUFFIX}")) {
        return None;
    }
    let end = question_end(query)?;
    let qtype = u16::from_be_bytes([query[end - 4], query[end - 3]]);
    let qclass = u16::from_be_bytes([query[end - 2], query[end - 1]]);
    if qclass != 1 || !matches!(qtype, 1 | 28) {
        return None;
    }
    let addrs = match lookup(name, qtype) {
        SystemLookup::Addrs(addrs) if !addrs.is_empty() => addrs,
        SystemLookup::NoSuchRecord | SystemLookup::Addrs(_) if nxdomain_on_empty => {
            return Some(nxdomain(query));
        }
        SystemLookup::NoSuchRecord | SystemLookup::Addrs(_) | SystemLookup::Failed => {
            return None;
        }
    };
    let allow_loopback = name == "localhost";
    let mut v4s = Vec::new();
    let mut v6s = Vec::new();
    for ip in addrs {
        match ip {
            IpAddr::V4(v4)
                if !v4.is_unspecified()
                    && !v4.is_broadcast()
                    && (allow_loopback || !v4.is_loopback())
                    && !v4s.contains(&v4) =>
            {
                v4s.push(v4);
            }
            IpAddr::V6(v6)
                if !v6.is_unspecified()
                    && !v6.is_unicast_link_local()
                    && (allow_loopback || !v6.is_loopback())
                    && !v6s.contains(&v6) =>
            {
                v6s.push(v6);
            }
            _ => {}
        }
    }
    if v4s.is_empty() && v6s.is_empty() {
        return None;
    }
    let count = if qtype == 1 {
        v4s.len().min(32)
    } else {
        v6s.len().min(32)
    };
    let mut r = Vec::with_capacity(end + count * 28);
    r.extend_from_slice(&query[..2]);
    r.push(0x80 | (query[2] & 0x01));
    r.push(0x80); // RA=1, NOERROR (ancount=0 is NODATA when only the other family exists)
    r.extend_from_slice(&1u16.to_be_bytes());
    r.extend_from_slice(&(count as u16).to_be_bytes());
    r.extend_from_slice(&[0, 0, 0, 0]);
    r.extend_from_slice(&query[12..end]);
    if qtype == 1 {
        for v4 in v4s.into_iter().take(count) {
            r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(&v4.octets());
        }
    } else {
        for v6 in v6s.into_iter().take(count) {
            r.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
            r.extend_from_slice(&v6.octets());
        }
    }
    Some(r)
}

/// Where the Mac would send a lookup for `name`: the servers of the
/// `/etc/resolver/<domain>` file or `scutil --dns` supplemental domain with the
/// longest domain that `name` is in (VPNs such as NetBird, Tailscale, WireGuard
/// and AnyConnect register split-DNS in `scutil --dns`, #1067), else
/// `/etc/resolv.conf`'s (falling back to `scutil --dns`'s primary resolver).
/// Kiri's own `kiri.local` resolver is skipped: its server answers 127.0.0.1,
/// the Mac's loopback, which means nothing in a container.
#[cfg_attr(not(test), allow(dead_code))]
fn mac_resolvers(name: &str, resolv_conf: &Path, resolver_dir: &Path) -> Vec<SocketAddr> {
    let scutil = cached_scutil_dns();
    select_mac_resolvers(
        name,
        resolv_conf,
        resolver_dir,
        &scutil,
        super::ports::host_port_53_published(),
        Some(&SELF_LOOP_WARNED),
    )
    .0
}

#[cfg(test)]
fn mac_resolvers_with(
    name: &str,
    resolv_conf: &Path,
    resolver_dir: &Path,
    skip_loopback_53: bool,
    warn_once: Option<&AtomicBool>,
) -> Vec<SocketAddr> {
    select_mac_resolvers(
        name,
        resolv_conf,
        resolver_dir,
        &ScutilDns::default(),
        skip_loopback_53,
        warn_once,
    )
    .0
}

#[cfg_attr(not(test), allow(dead_code))]
fn select_mac_resolvers(
    raw_name: &str,
    resolv_conf: &Path,
    resolver_dir: &Path,
    scutil: &ScutilDns,
    skip_loopback_53: bool,
    warn_once: Option<&AtomicBool>,
) -> (Vec<SocketAddr>, bool) {
    let (servers, system_supplemental, _) = select_mac_resolvers_full(
        raw_name,
        resolv_conf,
        resolver_dir,
        scutil,
        skip_loopback_53,
        warn_once,
    );
    (servers, system_supplemental)
}

fn select_mac_resolvers_full(
    raw_name: &str,
    resolv_conf: &Path,
    resolver_dir: &Path,
    scutil: &ScutilDns,
    skip_loopback_53: bool,
    warn_once: Option<&AtomicBool>,
) -> (Vec<SocketAddr>, bool, bool) {
    let name = raw_name.trim_matches('.').to_ascii_lowercase();
    let matches_domain =
        |dom: &str| !name.is_empty() && (name == dom || name.ends_with(&format!(".{dom}")));

    let mut best_file: Option<(usize, Vec<SocketAddr>)> = None;
    for entry in std::fs::read_dir(resolver_dir)
        .into_iter()
        .flatten()
        .flatten()
    {
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        let file = entry
            .file_name()
            .to_string_lossy()
            .trim_matches('.')
            .to_ascii_lowercase();
        let domain = text
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("domain")
                    .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
            })
            .filter(|d| !d.is_empty())
            .unwrap_or(file);
        if domain.is_empty() || domain == SUFFIX {
            continue;
        }
        if !matches_domain(&domain)
            || best_file
                .as_ref()
                .is_some_and(|(len, _)| *len >= domain.len())
        {
            continue;
        }
        let servers = parse_servers(&text);
        if !servers.is_empty() {
            best_file = Some((domain.len(), servers));
        }
    }

    // Find the longest matching domain in `scutil --dns`, merging multiple stanzas
    // for that same domain in ascending `order`.
    let best_scutil_len = scutil
        .domains
        .iter()
        .filter(|d| matches_domain(&d.domain))
        .map(|d| d.domain.len())
        .max();
    let best_scutil = best_scutil_len.map(|max_len| {
        let mut matching: Vec<&ScutilDomain> = scutil
            .domains
            .iter()
            .filter(|d| d.domain.len() == max_len && matches_domain(&d.domain))
            .collect();
        matching.sort_by_key(|d| d.order);
        let mut servers = Vec::new();
        let mut any_supplemental = false;
        for d in matching {
            any_supplemental |= d.supplemental;
            for &sa in &d.servers {
                if !servers.contains(&sa) {
                    servers.push(sa);
                }
            }
        }
        (max_len, servers, any_supplemental)
    });

    // Longest domain suffix wins; on an exact tie `/etc/resolver/<domain>` overrides `scutil --dns`.
    // When no domain-scoped resolver matches, keep `/etc/resolv.conf` first and append
    // any additional non-scoped resolvers from `scutil --dns` (#1137).
    let (mut servers, system_supplemental, domain_scoped) = match (best_file, best_scutil) {
        (Some((flen, fservers)), Some((slen, sservers, ssupp))) => {
            if flen >= slen {
                (fservers, false, true)
            } else {
                (sservers, ssupp, true)
            }
        }
        (Some((_, fservers)), None) => (fservers, false, true),
        (None, Some((_, sservers, ssupp))) => (sservers, ssupp, true),
        (None, None) => {
            let mut primary = Vec::new();
            for sa in parse_servers(&std::fs::read_to_string(resolv_conf).unwrap_or_default()) {
                if !primary.contains(&sa) {
                    primary.push(sa);
                }
            }
            for &sa in &scutil.primary {
                if !primary.contains(&sa) {
                    primary.push(sa);
                }
            }
            (primary, scutil.primary_supplemental, false)
        }
    };

    if skip_loopback_53 {
        let before = servers.len();
        servers.retain(|s| !(s.port() == 53 && s.ip().to_canonical().is_loopback()));
        if servers.len() < before
            && let Some(said) = warn_once
            && !said.swap(true, Ordering::Relaxed)
        {
            crate::diag::warn!(
                "skipping Mac loopback DNS (127.0.0.1:53 / [::1]:53) while a container publishes host port 53 to prevent a DNS relay loop; pass an explicit --dns (or DoH/DoT) on the DNS container"
            );
        }
    }
    (servers, system_supplemental, domain_scoped)
}

/// `nameserver` lines (and a `port` line) of a resolv.conf-style file.
/// Link-local IPv6 servers, which need an interface named, are skipped.
fn parse_servers(text: &str) -> Vec<SocketAddr> {
    let field = |key: &'static str| {
        text.lines().filter_map(move |l| {
            l.trim()
                .strip_prefix(key)
                .filter(|v| v.starts_with([' ', '\t']))
                .map(str::trim)
        })
    };
    let port = field("port")
        .find_map(|p| p.parse::<u16>().ok())
        .unwrap_or(53);
    field("nameserver")
        .filter_map(usable_nameserver_ip)
        .map(|ip| SocketAddr::new(ip, port))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::answer;
    use std::net::UdpSocket;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    #[test]
    fn answers_kiri_local_only() {
        let r = answer(&query("Web.kiri.local", 1)).unwrap();
        assert_eq!((&r[..2], r[3], r[7]), (&[0x12, 0x34][..], 0, 1));
        assert_eq!(&r[r.len() - 4..], &[127, 0, 0, 1]);
        let aaaa = answer(&query("web.kiri.local", 28)).unwrap();
        assert_eq!((aaaa[3], aaaa[7]), (0, 0));
        assert_eq!(answer(&query("example.com", 1)).unwrap()[3], 5);
        assert_eq!(answer(&query("notkiri.local", 1)).unwrap()[3], 5);
        assert!(answer(&[0; 5]).is_none());
    }

    #[test]
    fn relayed_lookups_go_where_the_mac_would_send_them() {
        let dir = std::env::temp_dir().join(format!("kiri-dns-test-{}", std::process::id()));
        let resolvers = dir.join("resolver");
        std::fs::create_dir_all(&resolvers).unwrap();
        let conf = dir.join("resolv.conf");
        std::fs::write(&conf, "# macOS\nsearch home\nnameserver 192.168.1.1\nnameserver fe80::1%en0\nnameserver 2001:db8::53\n").unwrap();
        std::fs::write(resolvers.join("corp.example"), "nameserver 10.0.0.53\n").unwrap();
        std::fs::write(
            resolvers.join("eu.corp.example"),
            "nameserver 10.1.0.53\nport 5353\n",
        )
        .unwrap();
        std::fs::write(
            resolvers.join("kiri.local"),
            "nameserver 127.0.0.1\nport 53535\n",
        )
        .unwrap();
        let r = |name: &str| {
            super::mac_resolvers(name, &conf, &resolvers)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            r("registry-1.docker.io"),
            ["192.168.1.1:53", "[2001:db8::53]:53"]
        );
        assert_eq!(r("git.corp.example"), ["10.0.0.53:53"]);
        assert_eq!(r("corp.example"), ["10.0.0.53:53"]);
        assert_eq!(
            r("db.eu.corp.example"),
            ["10.1.0.53:5353"],
            "the longest domain wins"
        );
        assert_eq!(
            r("notcorp.example"),
            ["192.168.1.1:53", "[2001:db8::53]:53"]
        );
        assert_eq!(
            r("web.kiri.local"),
            ["192.168.1.1:53", "[2001:db8::53]:53"],
            "Kiri's own resolver is the Mac's loopback"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_relayed_lookup_takes_the_first_resolver_that_answers() {
        let up = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = up.local_addr().unwrap();
        let resolver = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = up.recv_from(&mut buf).unwrap();
            // A stray datagram first, then the answer.
            up.send_to(&[9; 12], from).unwrap();
            buf[2] |= 0x80;
            up.send_to(&buf[..n], from).unwrap();
        });
        // A closed port first: refused, then the next one is asked.
        let closed = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let q = query("registry-1.docker.io", 1);
        let r = super::relay_query(&q, &[closed, addr]).expect("answered");
        resolver.join().unwrap();
        assert_eq!((&r[..2], r[2] & 0x80, &r[12..]), (&q[..2], 0x80, &q[12..]));
        assert_eq!(
            super::question_name(&q).as_deref(),
            Some("registry-1.docker.io")
        );
    }

    #[test]
    fn a_truncated_udp_reply_is_retried_over_tcp() {
        use std::io::{Read, Write};
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = std::net::TcpListener::bind(addr).unwrap();
        let udp_srv = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = udp.recv_from(&mut buf).unwrap();
            buf[2] |= 0x82; // QR=1, TC=1
            udp.send_to(&buf[..n], from).unwrap();
        });
        let tcp_srv = std::thread::spawn(move || {
            let (mut s, _) = tcp.accept().unwrap();
            let mut len = [0u8; 2];
            s.read_exact(&mut len).unwrap();
            let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
            s.read_exact(&mut q).unwrap();
            q[2] = 0x81;
            q[3] = 0x80;
            q[6..8].copy_from_slice(&1u16.to_be_bytes());
            q.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 16, 1, 2]);
            s.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
            s.write_all(&q).unwrap();
        });
        let q = query("registry.npmjs.org", 1);
        let r = super::relay_query(&q, &[addr]).expect("retried over TCP");
        udp_srv.join().unwrap();
        tcp_srv.join().unwrap();
        assert_eq!(r[2] & 0x02, 0, "full TCP reply has TC=0");
        assert_eq!(&r[r.len() - 4..], &[104, 16, 1, 2]);
    }

    #[test]
    fn only_standard_queries_are_relayed() {
        let q = query("registry-1.docker.io", 1);
        assert!(super::is_query(&q));
        let mut reply = q.clone();
        reply[2] |= 0x80;
        assert!(!super::is_query(&reply), "a response");
        let mut update = q.clone();
        update[2] = 5 << 3;
        assert!(!super::is_query(&update), "an UPDATE");
        let mut two = q.clone();
        two[5] = 2;
        assert!(!super::is_query(&two), "two questions");
        assert!(!super::is_query(&q[..q.len() - 1]), "cut short");
        assert!(
            !super::is_query(&[
                0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1
            ]),
            "a compression pointer"
        );
        assert!(
            !super::is_query(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
            "not DNS at all"
        );
    }

    #[test]
    fn servfail_keeps_the_id_and_question() {
        let q = query("example.com", 1);
        let r = super::servfail(&q);
        assert_eq!((&r[..2], r[2] & 0x80, r[3] & 0x0f), (&q[..2], 0x80, 2));
        assert_eq!(
            (&r[4..12], &r[12..]),
            (&[0, 1, 0, 0, 0, 0, 0, 0][..], &q[12..])
        );
        assert_eq!(
            super::servfail(&[0x12, 0x34, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0])[3],
            0x82
        );
    }

    #[test]
    fn gateway_dns_warning_suppressed_when_shared_nat_is_disabled() {
        use std::sync::atomic::AtomicBool;
        let said = AtomicBool::new(false);
        assert!(!super::should_warn_gateway_dns(false, &said));
        assert!(!super::should_warn_gateway_dns(false, &said));
        assert!(
            super::should_warn_gateway_dns(true, &said),
            "still warns once when shared NAT is active"
        );
        assert!(
            !super::should_warn_gateway_dns(true, &said),
            "only once per run"
        );
    }

    #[test]
    fn mac_resolvers_skips_loopback_port_53_when_container_publishes_dns() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = std::env::temp_dir().join(format!("kiri-dns-loop-guard-{}", std::process::id()));
        let resolvers = dir.join("resolver");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&resolvers).unwrap();
        let conf = dir.join("resolv.conf");

        std::fs::write(
            &conf,
            "nameserver 127.0.0.1\nnameserver ::1\nnameserver 192.168.1.1\n",
        )
        .unwrap();
        std::fs::write(resolvers.join("loop53.example"), "nameserver 127.0.0.1\n").unwrap();
        std::fs::write(
            resolvers.join("highport.example"),
            "nameserver 127.0.0.1\nport 5353\n",
        )
        .unwrap();

        let strs = |list: Vec<std::net::SocketAddr>| {
            list.into_iter().map(|s| s.to_string()).collect::<Vec<_>>()
        };

        // When no container publishes port 53, loopback :53 resolvers are preserved.
        assert_eq!(
            strs(super::mac_resolvers_with(
                "example.com",
                &conf,
                &resolvers,
                false,
                None
            )),
            ["127.0.0.1:53", "[::1]:53", "192.168.1.1:53"]
        );
        assert_eq!(
            strs(super::mac_resolvers_with(
                "a.loop53.example",
                &conf,
                &resolvers,
                false,
                None
            )),
            ["127.0.0.1:53"]
        );

        // When a container publishes port 53, 127.0.0.1:53 and [::1]:53 are skipped
        // while non-loopback :53 and loopback high-port resolvers stay usable.
        let warned = AtomicBool::new(false);
        assert_eq!(
            strs(super::mac_resolvers_with(
                "example.com",
                &conf,
                &resolvers,
                true,
                Some(&warned)
            )),
            ["192.168.1.1:53"]
        );
        assert!(
            warned.load(Ordering::Relaxed),
            "warns once when loopback :53 is filtered"
        );
        assert!(
            super::mac_resolvers_with("a.loop53.example", &conf, &resolvers, true, Some(&warned))
                .is_empty()
        );
        assert_eq!(
            strs(super::mac_resolvers_with(
                "a.highport.example",
                &conf,
                &resolvers,
                true,
                Some(&warned)
            )),
            ["127.0.0.1:5353"]
        );

        // With only loopback :53 in resolv.conf, filtering returns empty (SERVFAIL) instead of looping.
        std::fs::write(&conf, "nameserver 127.0.0.1\nnameserver ::1\n").unwrap();
        assert!(super::mac_resolvers_with("example.com", &conf, &resolvers, true, None).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scutil_dns_supplemental_resolvers_route_vpn_split_dns_and_respect_precedence() {
        // #1067: when CrowdStrike Falcon (or another security NetworkExtension)
        // forces `prefer_relay` in the guest DNS agent, VPN split-DNS domains
        // registered via `scutil --dns` (`Supplemental`, without `/etc/resolver/*`
        // files) must still route to the VPN's nameservers instead of the LAN's.
        let sample = "\
DNS configuration

resolver #1
  search domain[0] : home.arpa
  nameserver[0] : 192.168.1.1
  nameserver[1] : fe80::1%en0
  nameserver[2] : fe80::1
  nameserver[3] : 2001:db8::53
  if_index : 15 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

resolver #3
  domain   : 254.169.in-addr.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records
  order    : 300200

resolver #4
  domain   : kiri.local
  nameserver[0] : 127.0.0.1
  port     : 53535
  flags    : Request A records, Request AAAA records

resolver #5
  domain   : Corp.Internal.
  nameserver[0] : 10.50.0.2
  flags    : Supplemental, Request A records, Request AAAA records
  order    : 101600

resolver #6
  domain   : corp.internal
  nameserver[0] : 10.50.0.1
  nameserver[1] : 10.50.0.2
  if_index : 22 (utun3)
  flags    : Supplemental, Request A records, Request AAAA records
  order    : 101400

resolver #7
  domain   : prod.corp.internal
  nameserver[0] : 100.90.0.1
  if_index : 23 (utun4)
  flags    : Supplemental, Request A records, Request AAAA records
  order    : 101800

resolver #8
  domain   : tailnet-abc.ts.net
  nameserver[0] : 100.100.100.100
  nameserver[1] : fd7a:115c:a1e0::53
  flags    : Supplemental, Request A records, Request AAAA records
  order    : 102000

resolver #9
  domain   : consul.internal
  nameserver[0] : 127.0.0.1
  port     : 8600
  flags    : Supplemental, Request A records
  order    : 102200

resolver #10
  domain   : doh.corp.internal
  flags    : Supplemental, Request A records, Request AAAA records
  order    : 102400

DNS configuration (for scoped queries)

resolver #1
  domain   : scoped-only.internal
  nameserver[0] : 10.99.99.99
  if_index : 23 (utun4)
  flags    : Scoped, Request A records
";
        let scutil = super::parse_scutil_dns(sample);
        let strs = |list: Vec<std::net::SocketAddr>| {
            list.into_iter().map(|s| s.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(
            strs(scutil.primary.clone()),
            ["192.168.1.1:53", "[2001:db8::53]:53"]
        );
        assert!(scutil.domains.iter().all(|d| d.domain != "local"
            && d.domain != "kiri.local"
            && d.domain != "scoped-only.internal"));

        let dir = std::env::temp_dir().join(format!("kiri-scutil-dns-{}", std::process::id()));
        let resolvers = dir.join("resolver");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&resolvers).unwrap();
        let conf = dir.join("resolv.conf");
        std::fs::write(&conf, "nameserver 192.168.1.1\n").unwrap();

        let pick = |name: &str, skip_53: bool| {
            let (s, sys_supp) =
                super::select_mac_resolvers(name, &conf, &resolvers, &scutil, skip_53, None);
            (strs(s), sys_supp)
        };

        // Longest domain suffix wins (`prod.corp.internal` beats `corp.internal`).
        assert_eq!(pick("host.prod.corp.internal", false).0, ["100.90.0.1:53"]);
        assert_eq!(pick("HOST.PROD.CORP.INTERNAL.", false).0, ["100.90.0.1:53"]);
        // Multiple Supplemental stanzas for `corp.internal` merge in ascending `order` without duplicates.
        assert_eq!(
            pick("git.corp.internal", false).0,
            ["10.50.0.1:53", "10.50.0.2:53"]
        );
        assert_eq!(
            pick("corp.internal", false).0,
            ["10.50.0.1:53", "10.50.0.2:53"]
        );
        // Label boundary check: `notcorp.internal` must NOT match `corp.internal`.
        assert_eq!(
            pick("notcorp.internal", false).0,
            ["192.168.1.1:53", "[2001:db8::53]:53"]
        );
        // Tailscale IPv4 + ULA IPv6 nameservers and custom port 8600.
        assert_eq!(
            pick("node.tailnet-abc.ts.net", false).0,
            ["100.100.100.100:53", "[fd7a:115c:a1e0::53]:53"]
        );
        assert_eq!(pick("api.consul.internal", true).0, ["127.0.0.1:8600"]);
        // Supplemental resolver with no nameserver flags `system_supplemental = true`.
        assert_eq!(
            pick("app.doh.corp.internal", false),
            (Vec::<String>::new(), true)
        );
        // Scoped-only section after `DNS configuration (for scoped queries)` is ignored.
        assert_eq!(
            pick("a.scoped-only.internal", false).0,
            ["192.168.1.1:53", "[2001:db8::53]:53"]
        );
        // `kiri.local` never loops back to Kiri's host stub.
        assert_eq!(
            pick("web.kiri.local", false).0,
            ["192.168.1.1:53", "[2001:db8::53]:53"]
        );

        // An explicit `/etc/resolver/corp.internal` file overrides `scutil --dns` on an exact domain tie,
        // while `scutil --dns`'s more specific `prod.corp.internal` still wins for subdomains under `prod`.
        std::fs::write(resolvers.join("corp.internal"), "nameserver 172.16.0.53\n").unwrap();
        assert_eq!(pick("git.corp.internal", false).0, ["172.16.0.53:53"]);
        assert_eq!(pick("host.prod.corp.internal", false).0, ["100.90.0.1:53"]);

        // Empty `/etc/resolv.conf` falls back to `scutil --dns`'s primary resolver.
        std::fs::write(&conf, "").unwrap();
        assert_eq!(
            pick("registry-1.docker.io", false).0,
            ["192.168.1.1:53", "[2001:db8::53]:53"]
        );

        // End-to-end relay check: LAN resolver answers NXDOMAIN while VPN supplemental resolver
        // answers 100.64.1.42 for `host.dev.corp.internal`.
        let lan_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let lan_addr = lan_sock.local_addr().unwrap();
        let vpn_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let vpn_addr = vpn_sock.local_addr().unwrap();
        std::fs::write(
            &conf,
            format!("nameserver {}\nport {}\n", lan_addr.ip(), lan_addr.port()),
        )
        .unwrap();
        let live_scutil = super::parse_scutil_dns(&format!(
            "DNS configuration\n\nresolver #7\n  domain : dev.corp.internal\n  nameserver[0] : {}\n  port : {}\n  flags : Supplemental, Request A records, Request AAAA records\n",
            vpn_addr.ip(),
            vpn_addr.port()
        ));
        let vpn_srv = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = vpn_sock.recv_from(&mut buf).unwrap();
            let mut rep = buf[..n].to_vec();
            rep[2] = 0x81;
            rep[3] = 0x80;
            rep[6..8].copy_from_slice(&1u16.to_be_bytes());
            rep.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 100, 64, 1, 42]);
            vpn_sock.send_to(&rep, from).unwrap();
        });
        let q = query("host.dev.corp.internal", 1);
        let reply = super::resolve_relayed_query(&q, &conf, &resolvers, &live_scutil, false, None);
        vpn_srv.join().unwrap();
        drop(lan_sock);
        assert_eq!(
            reply[3] & 0x0f,
            0,
            "must resolve via VPN supplemental server, not NXDOMAIN"
        );
        assert_eq!(&reply[reply.len() - 4..], &[100, 64, 1, 42]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_tunnel_vpn_with_dead_resolv_conf_falls_back_to_scutil_resolvers_promptly() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        // Exact configuration from issue #1137: OpenVPN full-tunnel + Tailscale MagicDNS.
        // `/etc/resolv.conf` lists only Tailscale's offline servers, while `scutil --dns`
        // lists OpenVPN's working resolvers in `resolver #2`.
        let issue_scutil = "\
DNS configuration

resolver #1
  nameserver[0] : 100.100.100.100
  nameserver[1] : fd7a:115c:a1e0::53
  if_index : (utun, Tailscale)
  flags    : Supplemental, Request A records, Request AAAA records

resolver #2
  nameserver[0] : 8.8.8.8
  nameserver[1] : 8.8.4.4
  flags    : Request A records

resolver #3
  domain   : kiri.local
  nameserver[0] : 127.0.0.1
  port     : 53535
  flags    : Request A records, Request AAAA records

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.0.2.53
  if_index : 14 (en0)
  flags    : Scoped, Request A records
";
        let parsed = super::parse_scutil_dns(issue_scutil);
        let strs = |list: Vec<std::net::SocketAddr>| {
            list.into_iter().map(|s| s.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(
            strs(parsed.primary.clone()),
            [
                "100.100.100.100:53",
                "[fd7a:115c:a1e0::53]:53",
                "8.8.8.8:53",
                "8.8.4.4:53"
            ],
            "all non-scoped domainless resolvers in DNS configuration must be retained in order"
        );

        let dir = std::env::temp_dir().join(format!("kiri-vpn-dns-1137-{}", std::process::id()));
        let resolvers = dir.join("resolver");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&resolvers).unwrap();
        let conf = dir.join("resolv.conf");
        std::fs::write(
            &conf,
            "nameserver 100.100.100.100\nnameserver fd7a:115c:a1e0::53\n",
        )
        .unwrap();

        let (selected, sys_supp) = super::select_mac_resolvers(
            "registry-1.docker.io",
            &conf,
            &resolvers,
            &parsed,
            false,
            None,
        );
        assert!(!sys_supp);
        assert_eq!(
            strs(selected),
            [
                "100.100.100.100:53",
                "[fd7a:115c:a1e0::53]:53",
                "8.8.8.8:53",
                "8.8.4.4:53"
            ]
        );

        // Healthy server #1 fast path: backup server #2 must receive zero queries.
        let fast1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fast1_addr = fast1.local_addr().unwrap();
        let backup2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        backup2.set_nonblocking(true).unwrap();
        let backup2_addr = backup2.local_addr().unwrap();
        let fast_srv = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = fast1.recv_from(&mut buf).unwrap();
            let mut rep = buf[..n].to_vec();
            rep[2] = 0x81;
            rep[3] = 0x80;
            rep[6..8].copy_from_slice(&1u16.to_be_bytes());
            rep.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 1, 1, 1]);
            fast1.send_to(&rep, from).unwrap();
        });
        let q_fast = query("registry-1.docker.io", 1);
        let r_fast = super::relay_query(&q_fast, &[fast1_addr, backup2_addr]).expect("fast answer");
        fast_srv.join().unwrap();
        assert_eq!(&r_fast[r_fast.len() - 4..], &[1, 1, 1, 1]);
        let mut stray = [0u8; 64];
        assert!(
            backup2.recv_from(&mut stray).is_err(),
            "healthy primary must not fan out to backup resolvers"
        );

        // Real UDP blackhole integration: upstreams #1 and #2 drop packets silently, while
        // upstream #3 (from `scutil --dns` resolver #2) answers A, AAAA, and TXT well within
        // musl / BuildKit DNS timeouts.
        let blackhole1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let bh1_addr = blackhole1.local_addr().unwrap();
        let blackhole2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let bh2_addr = blackhole2.local_addr().unwrap();
        let working3 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let w3_addr = working3.local_addr().unwrap();

        let answered_count = Arc::new(AtomicUsize::new(0));
        let answered_bg = Arc::clone(&answered_count);
        let w3_srv = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            for _ in 0..3 {
                let (n, from) = working3.recv_from(&mut buf).unwrap();
                let end = super::question_end(&buf[..n]).unwrap();
                let qtype = u16::from_be_bytes([buf[end - 4], buf[end - 3]]);
                let mut rep = buf[..end].to_vec();
                rep[2] = 0x81;
                rep[3] = 0x80;
                rep[6..8].copy_from_slice(&1u16.to_be_bytes());
                match qtype {
                    1 => {
                        rep.extend_from_slice(&[
                            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 34, 195, 201, 10,
                        ]);
                    }
                    28 => {
                        rep.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                        rep.extend_from_slice(
                            &0x2606_4700_0000_0000_0000_0000_6812_7c19u128.to_be_bytes(),
                        );
                    }
                    16 => {
                        let txt = b"\x07vpn-ok!";
                        rep.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60]);
                        rep.extend_from_slice(&(txt.len() as u16).to_be_bytes());
                        rep.extend_from_slice(txt);
                    }
                    other => panic!("unexpected qtype {other}"),
                }
                working3.send_to(&rep, from).unwrap();
                answered_bg.fetch_add(1, Ordering::Relaxed);
            }
        });

        // Write blackhole1 into resolv.conf (port requires same port per file, so put bh1 in resolv.conf
        // and bh2 + w3 in scutil --dns stanzas with their ephemeral ports).
        std::fs::write(
            &conf,
            format!("nameserver {}\nport {}\n", bh1_addr.ip(), bh1_addr.port()),
        )
        .unwrap();
        let live_scutil = super::parse_scutil_dns(&format!(
            "DNS configuration\n\n\
             resolver #1\n  nameserver[0] : {}\n  port : {}\n  flags : Supplemental, Request A records\n\n\
             resolver #2\n  nameserver[0] : {}\n  port : {}\n  flags : Supplemental, Request A records\n\n\
             resolver #3\n  nameserver[0] : {}\n  port : {}\n  flags : Request A records\n",
            bh1_addr.ip(),
            bh1_addr.port(),
            bh2_addr.ip(),
            bh2_addr.port(),
            w3_addr.ip(),
            w3_addr.port(),
        ));

        for (qtype, check_tail) in [
            (1u16, &[34u8, 195, 201, 10][..]),
            (
                28u16,
                &0x2606_4700_0000_0000_0000_0000_6812_7c19u128.to_be_bytes()[..],
            ),
            (16u16, b"\x07vpn-ok!" as &[u8]),
        ] {
            let t0 = Instant::now();
            let q = query("registry-1.docker.io", qtype);
            let reply =
                super::resolve_relayed_query(&q, &conf, &resolvers, &live_scutil, false, None);
            let elapsed = t0.elapsed();
            assert_eq!(
                reply[3] & 0x0f,
                0,
                "qtype {qtype} must succeed via resolver #3"
            );
            assert_eq!(&reply[reply.len() - check_tail.len()..], check_tail);
            assert!(
                elapsed < Duration::from_millis(1800),
                "staggered relay took {elapsed:?} for qtype {qtype}; must finish well under musl/BuildKit timeout"
            );
        }
        w3_srv.join().unwrap();
        assert_eq!(answered_count.load(Ordering::Relaxed), 3);
        drop((blackhole1, blackhole2));

        // Upstream returning SERVFAIL / REFUSED fails over immediately without waiting the stagger delay.
        let sf_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sf_addr = sf_sock.local_addr().unwrap();
        let rf_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rf_addr = rf_sock.local_addr().unwrap();
        let ok_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ok_addr = ok_sock.local_addr().unwrap();
        let err_upstreams = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = sf_sock.recv_from(&mut buf).unwrap();
            let mut r1 = buf[..n].to_vec();
            r1[2] = 0x81;
            r1[3] = 0x82; // SERVFAIL
            sf_sock.send_to(&r1, from).unwrap();

            let (n, from) = rf_sock.recv_from(&mut buf).unwrap();
            let mut r2 = buf[..n].to_vec();
            r2[2] = 0x81;
            r2[3] = 0x85; // REFUSED
            rf_sock.send_to(&r2, from).unwrap();

            let (n, from) = ok_sock.recv_from(&mut buf).unwrap();
            let mut r3 = buf[..n].to_vec();
            r3[2] = 0x81;
            r3[3] = 0x80; // NOERROR
            r3[6..8].copy_from_slice(&1u16.to_be_bytes());
            r3.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 8, 8, 8, 8]);
            ok_sock.send_to(&r3, from).unwrap();
        });
        let t0 = Instant::now();
        let q_sf = query("registry-1.docker.io", 1);
        let r_sf = super::relay_query(&q_sf, &[sf_addr, rf_addr, ok_addr])
            .expect("failover past SERVFAIL/REFUSED");
        err_upstreams.join().unwrap();
        assert_eq!(r_sf[3] & 0x0f, 0);
        assert_eq!(&r_sf[r_sf.len() - 4..], &[8, 8, 8, 8]);
        assert!(
            t0.elapsed() < Duration::from_millis(350),
            "SERVFAIL/REFUSED failover must be immediate"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_resolver_fallback_answers_when_all_udp_upstreams_drop_packets() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!("kiri-sys-dns-1137-{}", std::process::id()));
        let resolvers = dir.join("resolver");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&resolvers).unwrap();
        let conf = dir.join("resolv.conf");

        // All UDP upstreams silently blackhole packets.
        let bh1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let bh1_addr = bh1.local_addr().unwrap();
        let bh2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let bh2_addr = bh2.local_addr().unwrap();
        std::fs::write(
            &conf,
            format!("nameserver {}\nport {}\n", bh1_addr.ip(), bh1_addr.port()),
        )
        .unwrap();
        let scutil = super::parse_scutil_dns(&format!(
            "DNS configuration\n\nresolver #2\n  nameserver[0] : {}\n  port : {}\n  flags : Request A records\n",
            bh2_addr.ip(),
            bh2_addr.port(),
        ));

        // 1. Live OS system resolver fallback (`DNSServiceGetAddrInfo` on macOS, `getaddrinfo` on Linux)
        // resolves `localhost` A -> 127.0.0.1 and AAAA -> ::1 (or NODATA on IPv4-only hosts) even when
        // every UDP upstream drops packets.
        let q_local_a = query("localhost", 1);
        let r_local_a = super::resolve_relayed_query_with(
            &q_local_a,
            &conf,
            &resolvers,
            &scutil,
            false,
            None,
            Duration::from_millis(25),
            Duration::from_millis(75),
            super::system_lookup_addrs,
        );
        assert_eq!(
            r_local_a[3] & 0x0f,
            0,
            "system fallback must answer NOERROR for localhost A"
        );
        assert!(u16::from_be_bytes([r_local_a[6], r_local_a[7]]) >= 1);
        assert_eq!(&r_local_a[r_local_a.len() - 4..], &[127, 0, 0, 1]);

        let q_local_aaaa = query("localhost", 28);
        let r_local_aaaa = super::resolve_relayed_query_with(
            &q_local_aaaa,
            &conf,
            &resolvers,
            &scutil,
            false,
            None,
            Duration::from_millis(25),
            Duration::from_millis(75),
            super::system_lookup_addrs,
        );
        assert_eq!(
            r_local_aaaa[3] & 0x0f,
            0,
            "system fallback must answer NOERROR for localhost AAAA"
        );
        if u16::from_be_bytes([r_local_aaaa[6], r_local_aaaa[7]]) >= 1 {
            assert_eq!(
                &r_local_aaaa[r_local_aaaa.len() - 16..],
                &Ipv6Addr::LOCALHOST.octets()
            );
        }

        // 2. Non-localhost A & AAAA synthesis when all UDP upstreams time out, while filtering out
        // host loopback entries (`127.0.0.1`) and disabling fallback when `skip_loopback_53` is active.
        let q_reg_a = query("registry-1.docker.io", 1);
        let r_reg_a = super::resolve_relayed_query_with(
            &q_reg_a,
            &conf,
            &resolvers,
            &scutil,
            false,
            None,
            Duration::from_millis(20),
            Duration::from_millis(60),
            |name, qtype| {
                assert_eq!((name, qtype), ("registry-1.docker.io", 1));
                super::SystemLookup::Addrs(vec![
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V4(Ipv4Addr::new(104, 18, 124, 25)),
                ])
            },
        );
        assert_eq!(r_reg_a[3] & 0x0f, 0);
        assert_eq!(
            u16::from_be_bytes([r_reg_a[6], r_reg_a[7]]),
            1,
            "loopback IP must be filtered for non-localhost"
        );
        assert_eq!(&r_reg_a[r_reg_a.len() - 4..], &[104, 18, 124, 25]);

        let q_reg_aaaa = query("registry-1.docker.io", 28);
        let want_v6 = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0x6812, 0x7c19);
        let r_reg_aaaa = super::resolve_relayed_query_with(
            &q_reg_aaaa,
            &conf,
            &resolvers,
            &scutil,
            false,
            None,
            Duration::from_millis(20),
            Duration::from_millis(60),
            |_, _| {
                super::SystemLookup::Addrs(vec![
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    IpAddr::V6(want_v6),
                ])
            },
        );
        assert_eq!(r_reg_aaaa[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([r_reg_aaaa[6], r_reg_aaaa[7]]), 1);
        assert_eq!(&r_reg_aaaa[r_reg_aaaa.len() - 16..], &want_v6.octets());

        // When UDP upstreams exist (`!servers.is_empty()`) and drop packets, `NoSuchRecord`
        // still returns `SERVFAIL` rather than turning an offline UDP timeout into false `NXDOMAIN`.
        let r_udp_nsr = super::resolve_relayed_query_with(
            &q_reg_a,
            &conf,
            &resolvers,
            &scutil,
            false,
            None,
            Duration::from_millis(20),
            Duration::from_millis(60),
            |_, _| super::SystemLookup::NoSuchRecord,
        );
        assert_eq!(
            r_udp_nsr[3] & 0x0f,
            2,
            "blackholed UDP servers must stay SERVFAIL on NoSuchRecord"
        );

        // When a container publishes host port 53 (`skip_loopback_53 == true`), system fallback is
        // suppressed so `mDNSResponder` cannot loop back into the container's own port 53.
        let r_skip = super::resolve_relayed_query_with(
            &q_reg_a,
            &conf,
            &resolvers,
            &scutil,
            true,
            None,
            Duration::from_millis(20),
            Duration::from_millis(60),
            |_, _| panic!("system_lookup must not be called when skip_loopback_53 is true"),
        );
        assert_eq!(
            r_skip[3] & 0x0f,
            2,
            "must return SERVFAIL rather than risking a host port 53 loop"
        );

        drop((bh1, bh2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn supplemental_doh_resolver_returns_nxdomain_and_nodata_without_udp_servers() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::time::Duration;

        let dir =
            std::env::temp_dir().join(format!("kiri-doh-nxdomain-1145-{}", std::process::id()));
        let resolvers = dir.join("resolver");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&resolvers).unwrap();
        let conf = dir.join("resolv.conf");
        std::fs::write(&conf, "nameserver 192.168.1.1\n").unwrap();

        // `doh.corp.internal` is an Apple `NEDNSSettings` DoH/DoT `Supplemental` domain
        // with zero UDP `nameserver` entries (`servers.is_empty() && system_supplemental`).
        let scutil = super::parse_scutil_dns(
            "DNS configuration\n\n\
             resolver #1\n  nameserver[0] : 192.168.1.1\n  flags : Request A records\n\n\
             resolver #2\n  domain : doh.corp.internal\n  flags : Supplemental, Request A records, Request AAAA records\n",
        );

        // 1. Clean `NoSuchRecord` (`ERR_NO_SUCH_RECORD` / `-65554` in both families) returns
        //    `NXDOMAIN` (`RCODE = 3`) for both `A` and `AAAA` so container `search`-list lookups
        //    immediately advance to the next search domain instead of failing on `SERVFAIL`.
        for qtype in [1u16, 28u16] {
            let q = query("missing.doh.corp.internal", qtype);
            let r = super::resolve_relayed_query_with(
                &q,
                &conf,
                &resolvers,
                &scutil,
                false,
                None,
                Duration::from_millis(20),
                Duration::from_millis(60),
                |name, qt| {
                    assert_eq!((name, qt), ("missing.doh.corp.internal", qtype));
                    super::SystemLookup::NoSuchRecord
                },
            );
            assert_eq!(&r[..2], &q[..2]);
            assert_eq!(r[2] & 0x80, 0x80);
            assert_eq!(
                r[3] & 0x0f,
                3,
                "qtype {qtype} on Supplemental DoH miss must return NXDOMAIN (3), got {}",
                r[3] & 0x0f
            );
            assert_eq!(u16::from_be_bytes([r[4], r[5]]), 1);
            assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0);
            assert_eq!(&r[12..], &q[12..]);
        }

        // 2. Single-stack IPv4 host under `doh.corp.internal`: `A` returns `NOERROR` with the address,
        //    while `AAAA` returns `NOERROR` with `ANCOUNT = 0` (`NODATA`), NOT `NXDOMAIN` or `SERVFAIL`.
        let q_aaaa = query("v4only.doh.corp.internal", 28);
        let r_nodata = super::resolve_relayed_query_with(
            &q_aaaa,
            &conf,
            &resolvers,
            &scutil,
            false,
            None,
            Duration::from_millis(20),
            Duration::from_millis(60),
            |_, _| super::SystemLookup::Addrs(vec![IpAddr::V4(Ipv4Addr::new(10, 88, 0, 12))]),
        );
        assert_eq!(
            r_nodata[3] & 0x0f,
            0,
            "existing v4-only host must answer NOERROR (NODATA) for AAAA"
        );
        assert_eq!(u16::from_be_bytes([r_nodata[6], r_nodata[7]]), 0);

        // 3. System resolver timeout or daemon failure (`SystemLookup::Failed`) still returns `SERVFAIL` (`RCODE = 2`).
        let q_fail = query("timeout.doh.corp.internal", 1);
        let r_fail = super::resolve_relayed_query_with(
            &q_fail,
            &conf,
            &resolvers,
            &scutil,
            false,
            None,
            Duration::from_millis(20),
            Duration::from_millis(60),
            |_, _| super::SystemLookup::Failed,
        );
        assert_eq!(
            r_fail[3] & 0x0f,
            2,
            "resolver failure/timeout must stay SERVFAIL (2)"
        );

        // 4. Non-A/AAAA queries (such as `TXT` = 16) cannot be proved absent by `DNSServiceGetAddrInfo`
        //    and keep returning `SERVFAIL` without calling `sys_lookup`.
        let q_txt = query("missing.doh.corp.internal", 16);
        let r_txt = super::resolve_relayed_query_with(
            &q_txt,
            &conf,
            &resolvers,
            &scutil,
            false,
            None,
            Duration::from_millis(20),
            Duration::from_millis(60),
            |_, _| panic!("sys_lookup must not run for TXT queries"),
        );
        assert_eq!(r_txt[3] & 0x0f, 2);

        #[cfg(target_os = "macos")]
        {
            // Live macOS `mDNSResponder` check on guaranteed RFC 6761 `.invalid` TLD:
            // `DNSServiceGetAddrInfo` completes cleanly with `ERR_NO_SUCH_RECORD` (`NoSuchRecord`).
            assert_eq!(
                super::system_lookup_addrs("kiri-nonexistent-1145.invalid", 1),
                super::SystemLookup::NoSuchRecord
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
