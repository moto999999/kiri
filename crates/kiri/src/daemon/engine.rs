//! Containers, execs and images as the daemon tracks them.
//!
//! Container records are saved to `containers.json` on every change (except
//! `--rm` containers, which are gone by the time anyone could ask), so `docker
//! ps -a` survives a daemon restart. Every state change notifies one
//! condition variable, which is what `wait` blocks on.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use kiri_image::{Image, Store};
use kiri_proto::{Stream, run_flags};

use super::network::Networks;
use super::vmlink::{Event, VmLink};

/// Dynamic memory: the VM boots with a ceiling, and the balloon keeps the
/// guest at what it uses plus proportional headroom, returning the rest to
/// macOS.
const MEMORY_HEADROOM_MIN: u64 = 512 << 20;
const MEMORY_HEADROOM_MAX: u64 = 2 << 30;
const MEMORY_FLOOR_IDLE: u64 = 256 << 20;
const MEMORY_FLOOR_ACTIVE_MIN: u64 = 1 << 30;
/// How much more the guest gets at once when it reports pressure.
const MEMORY_GROW: u64 = 1 << 30;
const MEMORY_SHRINK_STEP: u64 = 128 << 20;
const MEMORY_DEADBAND: u64 = 64 << 20;
/// Hold working-set peak this long after any grow, pressure event, or new peak
/// before decaying it gently.
const SHRINK_COOLDOWN: Duration = Duration::from_secs(60);
const WS_PEAK_DECAY_INTERVAL: Duration = Duration::from_secs(5);
const WS_PEAK_DECAY_STEP: u64 = 64 << 20;

/// Proportional `MemAvailable` headroom `H(C) = (C / 4).clamp(512 MiB, 2 GiB)`.
fn memory_headroom(ceiling: u64) -> u64 {
    (ceiling / 4).clamp(MEMORY_HEADROOM_MIN, MEMORY_HEADROOM_MAX)
}

/// Active vs idle memory floor `F(C)`, honoring optional `memory_min` (clamped
/// to `0..=ceiling`).
fn memory_floor(ceiling: u64, active_containers: usize, memory_min: u64) -> u64 {
    let base = if active_containers > 0 {
        (ceiling / 4).max(MEMORY_FLOOR_ACTIVE_MIN).min(ceiling)
    } else {
        MEMORY_FLOOR_IDLE.min(ceiling)
    };
    base.max(memory_min.min(ceiling))
}

/// Live non-available guest memory `U_live`, accounting for boot-time kernel
/// reserve, zone watermarks, uncharged kernel memory, and balloon lag.
fn live_memory_need(
    used: u64,
    mem_total: u64,
    mem_available: u64,
    balloon: Option<u64>,
    ceiling: u64,
) -> u64 {
    let reserved = if mem_total > 0 {
        ceiling.saturating_sub(mem_total)
    } else {
        0
    };
    let floor_need = used.saturating_add(reserved);
    match balloon {
        Some(b) if mem_total > 0 => ceiling
            .saturating_sub(b.saturating_add(mem_available))
            .max(floor_need),
        _ => floor_need,
    }
}

#[derive(Clone, Copy)]
struct BalloonPolicy {
    ceiling: u64,
    active_containers: usize,
    memory_min: u64,
}

impl BalloonPolicy {
    fn headroom(self) -> u64 {
        memory_headroom(self.ceiling)
    }

    fn floor(self) -> u64 {
        memory_floor(self.ceiling, self.active_containers, self.memory_min)
    }
}

#[derive(Clone, Copy)]
struct MemorySample {
    used: u64,
    mem_total: u64,
    mem_available: u64,
    balloon: Option<u64>,
    committed_as: Option<u64>,
    ws_peak: u64,
}

/// The balloon's next target, in bytes, or None to leave it.
///
/// The guest keeps proportional `MemAvailable` headroom `H(C)` beyond
/// `need = max(U_live, ws_peak)`, covering the boot-time kernel reserve
/// (`ceiling` less `MemTotal`, mostly `struct page`), zone reclaim watermarks
/// and `lowmem_reserve`, uncharged kernel memory, container memory, and the
/// decayed working-set peak (#509, #608, #891, #1083). Unfaulted virtual
/// `Committed_AS` (Go/V8/JVM arenas, per-thread malloc arenas and stacks) sits
/// inside `MemAvailable` rather than adding a second multi-GiB floor above
/// `U_live + H(C)` (#1083).
///
/// When the guest reports its live balloon size (`balloon`), `ceiling` less
/// `balloon + mem_available` is the exact live non-available total, independent
/// of inflation or deflation lag while `mem_available` stays above zero.
/// Whenever `mem_available` is below `H(C)` (such as right after
/// `grow_memory()`, before the balloon finishes deflating, or with an older
/// agent that reports no balloon size), `target` is never shrunk. Shrinks in
/// 128 MiB steps, so the guest's caches go gradually, and grows at once.
fn next_memory_target(sample: MemorySample, policy: BalloonPolicy, target: u64) -> Option<u64> {
    let _ = sample.committed_as;
    let ceiling = policy.ceiling;
    let headroom = policy.headroom();
    let floor = policy.floor();
    let u_live = live_memory_need(
        sample.used,
        sample.mem_total,
        sample.mem_available,
        sample.balloon,
        ceiling,
    );
    let need = u_live.max(sample.ws_peak);
    let want = need.saturating_add(headroom).clamp(floor, ceiling);
    let want = if sample.mem_total > 0 {
        let min_target = match sample.balloon {
            Some(_) if sample.mem_available < headroom => target.min(ceiling),
            Some(_) => 0,
            None => target
                .min(ceiling)
                .saturating_sub(sample.mem_available.saturating_sub(headroom)),
        };
        want.max(min_target)
    } else {
        want
    };
    let next = if want < target {
        want.max(target.saturating_sub(MEMORY_SHRINK_STEP))
    } else {
        want
    };
    (next.abs_diff(target) >= MEMORY_DEADBAND).then_some(next)
}

/// How much memory the guest holds, in bytes, from a `Stats` sample.
fn estimate_used(stats: &kiri_proto::Stats, ceiling: u64, target: u64, host_rss: u64) -> u64 {
    if stats.mem_used_kib > 0 {
        // The agent's count: anonymous, shared and kernel memory from the
        // cgroup, which neither the page cache nor the balloon's own pages
        // get into.
        stats
            .mem_used_kib
            .saturating_mul(1024)
            .saturating_add(host_rss)
    } else {
        // An agent from before that count: MemTotal minus MemAvailable, with
        // the balloon taken back out. Apple's balloon offers deflate-on-OOM,
        // so Linux counts its pages as used rather than shrinking MemTotal.
        // Without a live balloon reading, the balloon is guessed at
        // ceiling - target, which it only is once the guest has caught up.
        let apparent = stats
            .mem_total_kib
            .saturating_sub(stats.mem_available_kib)
            .saturating_mul(1024);
        let balloon = stats.mem_balloon_kib.map_or_else(
            || ceiling.saturating_sub(target),
            |k| k.saturating_mul(1024),
        );
        apparent.saturating_sub(balloon)
    }
}

const FALLBACK_SHRINK_SETTLE_TICKS: u8 = 5;

enum PendingFallback {
    /// Waiting for an in-flight grow to show up in `MemAvailable` before the
    /// legacy (`mem_used_kib == 0`, no `mem_balloon_kib`) fallback may grow
    /// again.
    Grow { avail: u64, peak: u64 },
    /// Waiting for an in-flight shrink to show up in `MemAvailable` before the
    /// legacy fallback may shrink again.
    Shrink {
        avail: u64,
        expected_avail: u64,
        ticks: u8,
    },
}

#[derive(Default)]
struct BalloonState {
    last_target: Option<u64>,
    pending: Option<PendingFallback>,
    ws_peak: u64,
    hold_until: Option<std::time::Instant>,
    last_decay: Option<std::time::Instant>,
}

impl BalloonState {
    fn reset(&mut self) {
        self.last_target = None;
        self.pending = None;
        self.ws_peak = 0;
        self.hold_until = None;
        self.last_decay = None;
    }

    fn next_target_at(
        &mut self,
        stats: &kiri_proto::Stats,
        used: u64,
        policy: BalloonPolicy,
        target: u64,
        pressure: bool,
        now: std::time::Instant,
    ) -> Option<u64> {
        let ceiling = policy.ceiling;
        let headroom = policy.headroom();
        let mem_total = stats.mem_total_kib.saturating_mul(1024);
        let mem_available = stats.mem_available_kib.saturating_mul(1024);
        let balloon = stats.mem_balloon_kib.map(|k| k.saturating_mul(1024));
        let committed_as = stats.mem_committed_kib.map(|k| k.saturating_mul(1024));
        let legacy_fallback = stats.mem_used_kib == 0 && balloon.is_none() && mem_total > 0;
        let external_grow = self.last_target.is_some_and(|prev| target > prev);

        if legacy_fallback {
            // An external grow (e.g. `grow_memory()` on pressure) raised `target`
            // since the last poll: wait for deflation to show up in `MemAvailable`
            // before allowing the target-derived fallback to grow again.
            if external_grow {
                self.pending = Some(PendingFallback::Grow {
                    avail: mem_available,
                    peak: mem_available,
                });
            }

            match self.pending {
                Some(PendingFallback::Grow { avail, mut peak }) => {
                    if mem_available > peak {
                        peak = mem_available;
                    }
                    let recovered = mem_available >= headroom
                        || (peak >= avail.saturating_add(MEMORY_DEADBAND)
                            && mem_available.saturating_add(MEMORY_DEADBAND) <= peak);
                    self.pending = (!recovered).then_some(PendingFallback::Grow { avail, peak });
                }
                Some(PendingFallback::Shrink {
                    avail,
                    expected_avail,
                    ticks,
                }) => {
                    let settled = mem_available < headroom
                        || mem_available <= expected_avail.saturating_add(MEMORY_DEADBAND)
                        || mem_available >= avail.saturating_add(MEMORY_DEADBAND)
                        || ticks >= FALLBACK_SHRINK_SETTLE_TICKS;
                    self.pending = (!settled).then_some(PendingFallback::Shrink {
                        avail,
                        expected_avail,
                        ticks: ticks.saturating_add(1),
                    });
                }
                None => {}
            }
        } else {
            self.pending = None;
        }

        let u_live =
            live_memory_need(used, mem_total, mem_available, balloon, ceiling).min(ceiling);
        let peak_cap = ceiling.saturating_sub(headroom);
        let capped_live = u_live.min(peak_cap);

        // Hold working-set peak for `SHRINK_COOLDOWN` after any grow, pressure
        // event, or new peak, then decay gently (at most 64 MiB per 5 s).
        // `ws_peak` is capped at `ceiling - headroom` so `ws_peak + headroom`
        // cannot sit above `ceiling` and delay deflation after a startup spike (#1083).
        // During legacy fallback deflation lag (`PendingFallback::Grow`),
        // `used` is temporarily inflated by `ceiling - target`, so don't raise
        // `ws_peak` from that lag reading.
        let legacy_grow_lag =
            legacy_fallback && matches!(self.pending, Some(PendingFallback::Grow { .. }));
        if external_grow || pressure {
            self.ws_peak = self
                .ws_peak
                .max(target.min(ceiling).saturating_sub(headroom));
            self.hold_until = Some(now + SHRINK_COOLDOWN);
            self.last_decay = None;
        }
        if !legacy_grow_lag && (capped_live > self.ws_peak || (peak_cap > 0 && u_live >= peak_cap))
        {
            self.ws_peak = self.ws_peak.max(capped_live);
            self.hold_until = Some(now + SHRINK_COOLDOWN);
            self.last_decay = None;
        }
        if !legacy_grow_lag && self.ws_peak > capped_live {
            if let Some(hold_until) = self.hold_until {
                if now >= hold_until {
                    let decay_from = self.last_decay.map_or(hold_until, |t| t.max(hold_until));
                    let elapsed = now.saturating_duration_since(decay_from);
                    let steps = (elapsed.as_nanos() / WS_PEAK_DECAY_INTERVAL.as_nanos()) as u64;
                    if steps > 0 {
                        let drop = steps.saturating_mul(WS_PEAK_DECAY_STEP);
                        if self.ws_peak.saturating_sub(drop) <= capped_live {
                            self.ws_peak = capped_live;
                            self.last_decay = Some(now);
                        } else {
                            self.ws_peak -= drop;
                            let next_anchor = u32::try_from(steps)
                                .ok()
                                .and_then(|s| WS_PEAK_DECAY_INTERVAL.checked_mul(s))
                                .and_then(|d| decay_from.checked_add(d))
                                .unwrap_or(now);
                            self.last_decay = Some(next_anchor);
                        }
                    }
                }
            }
        }

        let sample = MemorySample {
            used,
            mem_total,
            mem_available,
            balloon: if legacy_fallback { None } else { balloon },
            committed_as,
            ws_peak: self.ws_peak,
        };
        let next = next_memory_target(sample, policy, target);
        let next = if legacy_fallback {
            match (next, &self.pending) {
                (Some(n), Some(PendingFallback::Grow { .. })) if n > target => None,
                (Some(n), Some(PendingFallback::Shrink { .. })) if n < target => None,
                (next, _) => next,
            }
        } else {
            next
        };

        if let Some(n) = next {
            if n > target {
                if capped_live.saturating_add(headroom) > target {
                    self.ws_peak = self.ws_peak.max(capped_live);
                }
                self.hold_until = Some(now + SHRINK_COOLDOWN);
                self.last_decay = None;
            }
            if legacy_fallback {
                self.pending = if n > target {
                    Some(PendingFallback::Grow {
                        avail: mem_available,
                        peak: mem_available,
                    })
                } else {
                    Some(PendingFallback::Shrink {
                        avail: mem_available,
                        expected_avail: mem_available.saturating_sub(target.saturating_sub(n)),
                        ticks: 0,
                    })
                };
            }
        }
        self.last_target = Some(next.unwrap_or(target));
        next
    }
}

/// What a request that needs the VM gets while Kiri is stopped (Stop in
/// the window, the tray or the menu bar): only Start ends that.
pub const STOPPED: &str =
    "Kiri is stopped: run `kiri start`, or press Start in the Kiri window, to run containers again";
/// What one gets while the daemon shuts down (WSL or Windows stopping it,
/// a restart, an update): not a Stop, so nothing to press; the next
/// command reaches the engine that comes up after it (#93).
pub const SHUTTING: &str = "Kiri's engine is shutting down: run the command again in a moment";

/// The file that keeps "stopped" across engine restarts.
fn stopped_marker() -> Option<std::path::PathBuf> {
    super::state_dir().ok().map(|d| d.join("stopped"))
}

/// The VM's memory ceiling: `KIRI_MEMORY_MIB`, else Settings → Resources,
/// else half the Mac's RAM up to 8 GiB.
pub fn memory_ceiling() -> u64 {
    if let Some(mib) = std::env::var("KIRI_MEMORY_MIB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        return mib << 20;
    }
    if let Some(mib) = resources()["memory_mib"].as_u64() {
        return (mib << 20).clamp(1 << 30, physical_memory());
    }
    (physical_memory() / 2).clamp(2 << 30, 8 << 30)
}

/// The VM's CPUs: `KIRI_CPUS`, else Settings → Resources, else 2. On
/// Linux there is no VM: containers run on the host's kernel, on every CPU
/// the engine may use, and that is the count (`docker info` NCPU).
pub fn vm_cpus() -> usize {
    let max = max_cpus();
    if cfg!(target_os = "linux") {
        return max;
    }
    std::env::var("KIRI_CPUS")
        .ok()
        .and_then(|v| v.parse().ok())
        .or_else(|| resources()["cpus"].as_u64().map(|c| c as usize))
        .unwrap_or(2)
        .clamp(1, max)
}

/// The Mac's CPUs, the most the VM can have. On Linux the CPUs the engine
/// may run on, counted as dockerd counts them for NCPU (Go's
/// runtime.NumCPU: the affinity mask, not a cgroup's CPU quota).
pub fn max_cpus() -> usize {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: cpu_set_t is plain data; sched_getaffinity fills it.
        let n = unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) == 0 {
                libc::CPU_COUNT(&set)
            } else {
                0
            }
        };
        if n > 0 {
            return n as usize;
        }
    }
    std::thread::available_parallelism().map_or(2, std::num::NonZero::get)
}

/// What Settings → Resources saved, read at each boot: `{"cpus", "memory_mib", "disk_gb"}`.
pub fn resources_path() -> Option<std::path::PathBuf> {
    super::state_dir().ok().map(|d| d.join("vm.json"))
}

pub fn resources() -> serde_json::Value {
    resources_path()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(serde_json::Value::Null)
}

/// Parses a boolean environment flag (`1`/`on`/`true`/`yes` or `0`/`off`/`false`/`no`).
pub fn parse_bool_env(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "on" | "true" | "yes" => Some(true),
        "0" | "off" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// Configured `shared_nat` from `vm.json`, if present.
pub fn vm_shared_nat_config() -> Option<bool> {
    resources()["shared_nat"].as_bool()
}

/// Explicit `KIRI_SHARED_NAT` override from the environment, if valid.
pub fn shared_nat_env() -> Option<bool> {
    std::env::var("KIRI_SHARED_NAT")
        .ok()
        .and_then(|v| parse_bool_env(&v))
}

pub fn shared_nat_for(env: Option<&str>, configured: Option<bool>) -> bool {
    env.and_then(parse_bool_env).or(configured).unwrap_or(true)
}

/// Whether the macOS VM attaches `VZNATNetworkDeviceAttachment` (`KIRI_SHARED_NAT`,
/// else `vm.json`'s `shared_nat`, else `true`). Setting this to `false` avoids
/// starting macOS `InternetSharing` (#383, #350).
pub fn shared_nat() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let env = std::env::var("KIRI_SHARED_NAT").ok();
    shared_nat_for(env.as_deref(), vm_shared_nat_config())
}

/// The most swap Settings → Resources offers, in MiB.
pub const MAX_SWAP_MIB: u64 = 16 << 10;

/// The VM's swap file on its data disk, in MiB (#326): `KIRI_SWAP_MIB`,
/// else Settings → Resources (`vm.json`'s `swap_mib`), else 1 GiB, as
/// Docker Desktop has. 0 is no swap.
pub fn vm_swap_mib() -> u64 {
    swap_mib_for(
        std::env::var("KIRI_SWAP_MIB").ok().as_deref(),
        resources()["swap_mib"].as_u64(),
    )
}

pub fn swap_mib_for(env: Option<&str>, configured: Option<u64>) -> u64 {
    env.and_then(|v| v.trim().parse().ok())
        .or(configured)
        .unwrap_or(1024)
        .min(MAX_SWAP_MIB)
}

/// Configured `balloon` from `vm.json`, if present.
pub fn vm_balloon_config() -> Option<bool> {
    resources()["balloon"].as_bool()
}

/// Configured `memory_min_mib` from `vm.json`, if present.
pub fn vm_memory_min_mib_config() -> Option<u64> {
    resources()["memory_min_mib"].as_u64()
}

/// Whether dynamic memory ballooning is enabled given `KIRI_NO_BALLOON` and
/// `vm.json`'s `balloon` setting (defaults to `true`).
pub fn balloon_enabled_for(no_balloon_env: Option<&str>, configured: Option<bool>) -> bool {
    if let Some(raw) = no_balloon_env {
        match parse_bool_env(raw) {
            Some(no_balloon) => return !no_balloon,
            None if !raw.trim().is_empty() => return false,
            None => {}
        }
    }
    configured.unwrap_or(true)
}

/// Whether the macOS VM dynamically adjusts its memory balloon
/// (`KIRI_NO_BALLOON`, else `vm.json`'s `balloon`, else `true`).
pub fn balloon_enabled() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    match std::env::var_os("KIRI_NO_BALLOON") {
        Some(v) => match v.to_str() {
            Some(s) => balloon_enabled_for(Some(s), vm_balloon_config()),
            None => false,
        },
        None => balloon_enabled_for(None, vm_balloon_config()),
    }
}

/// Effective minimum memory floor in bytes from optional `memory_min_mib` in
/// `vm.json`, clamped to `0..=ceiling`.
pub fn memory_min_bytes_for(configured_mib: Option<u64>, ceiling: u64) -> u64 {
    configured_mib.map_or(0, |mib| mib.saturating_mul(1 << 20).min(ceiling))
}

/// Effective minimum memory floor in bytes for `ceiling`, read from `vm.json`.
pub fn memory_min_bytes(ceiling: u64) -> u64 {
    memory_min_bytes_for(vm_memory_min_mib_config(), ceiling)
}

/// The VM's persistent data disk size from `vm.json`, if valid.
pub fn vm_disk_gb_config() -> Option<u64> {
    resources()["disk_gb"]
        .as_u64()
        .filter(|&gb| crate::guest::disk::size_bytes(gb).is_ok())
}

/// The VM's effective data disk size in GiB: `KIRI_DISK_GB`, else
/// Settings → Resources (`vm.json`), else 64 GiB; never below the current
/// `data.img` size.
pub fn vm_disk_gb() -> u64 {
    let env_os = std::env::var_os("KIRI_DISK_GB");
    let env_str = env_os.as_ref().and_then(|v| v.to_str());
    crate::guest::disk::effective_gb(
        env_str,
        vm_disk_gb_config(),
        crate::guest::disk::current_gb(),
    )
}

pub fn physical_memory_bytes() -> u64 {
    physical_memory()
}

#[cfg(target_os = "macos")]
fn physical_memory() -> u64 {
    let mut ram: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: sysctlbyname writes a u64 into `ram`.
    unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&mut ram as *mut u64).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    ram
}

/// This process's resident memory, in bytes: on a Linux host the daemon runs
/// beside its containers, so it counts in what Kiri holds.
#[cfg(not(target_os = "macos"))]
fn self_rss() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let pages: u64 = statm
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    // SAFETY: sysconf takes no pointers.
    pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(0) as u64
}

#[cfg(target_os = "macos")]
fn self_rss() -> u64 {
    0
}

#[cfg(not(target_os = "macos"))]
fn physical_memory() -> u64 {
    let info = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    info.lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        .map_or(4 << 30, |k| k << 10)
}

/// Docker's restart backoff: 100 ms doubling, capped at one minute.
const RESTART_BASE: Duration = Duration::from_millis(100);
const RESTART_CAP: Duration = Duration::from_secs(60);

fn restart_backoff(attempt: u32) -> Duration {
    RESTART_BASE
        .saturating_mul(1 << attempt.min(10))
        .min(RESTART_CAP)
}

/// A VM up this long before it crashed starts the crash backoff over, as
/// Docker resets a container's restart delay after 10 s of running.
const VM_STABLE: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Start {
    User,
    Restart,
    DaemonRestart,
    /// Held by Stop, or by a VM that did not boot: Start or `retry_held`.
    Held,
    VmRecovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Created,
    Running,
    Exited,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Created => "created",
            Status::Running => "running",
            Status::Exited => "exited",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartPolicy {
    /// `no`, `always`, `unless-stopped` or `on-failure`.
    pub name: String,
    pub max_retries: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    pub image: String,
    pub image_id: String,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub user: String,
    pub auto_remove: bool,
    pub network_mode: String,
    pub labels: serde_json::Value,
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub open_stdin: bool,
    #[serde(default)]
    pub restart: RestartPolicy,
    /// Initial terminal size (rows, cols), from `HostConfig.ConsoleSize`.
    #[serde(default)]
    pub console_size: Option<(u16, u16)>,
    /// Extra names on its network (`--network-alias`, Compose service names).
    #[serde(default)]
    pub aliases: Vec<String>,
    /// `--add-host` lines for /etc/hosts, already as `ip name`.
    #[serde(default)]
    pub extra_hosts: Vec<String>,
    /// `-p` bindings.
    #[serde(default)]
    pub ports: Vec<super::ports::Binding>,
    /// Port/protocol keys the image or `--expose` declares.
    #[serde(default, deserialize_with = "deserialize_exposed")]
    pub exposed: Vec<String>,
    /// Bind mounts as the guest takes them: `source\ttarget\tflags`, where
    /// `source` is a path inside the VM.
    #[serde(default)]
    pub mounts: Vec<String>,
    /// For `inspect`: Docker's `Mounts` entries.
    #[serde(default)]
    pub mount_info: Vec<serde_json::Value>,
    /// For `inspect`: HostConfig's `Binds`, `Mounts` and `Tmpfs` as create
    /// gave them, and `Volumes` (Config's, with the image's VOLUME lines).
    /// Null for a container saved before they were kept (#610).
    #[serde(default)]
    pub mount_request: serde_json::Value,
    /// Named volumes it uses (kept while it exists), and the anonymous ones
    /// created for it (deleted with it on `--rm` or `rm -v`).
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub anon_volumes: Vec<String>,
    /// `--privileged`.
    #[serde(default)]
    pub privileged: bool,
    /// `--memory`, `--cpus`, `--cpu-shares`, `--pids-limit`; `docker update` changes them.
    #[serde(default)]
    pub limits: Limits,
    /// `--cap-add` / `--cap-drop` applied to Docker's default set, one bit
    /// per capability; 0 means the default set.
    #[serde(default)]
    pub caps: u64,
    /// `--cap-add`/`--cap-drop` as given, for inspect.
    #[serde(default)]
    pub cap_add: Vec<String>,
    #[serde(default)]
    pub cap_drop: Vec<String>,
    /// `--security-opt` entries as given.
    #[serde(default)]
    pub security_opt: Vec<String>,
    /// `--read-only`.
    #[serde(default)]
    pub readonly_rootfs: bool,
    /// `--hostname`; empty means the short container id, as Docker does.
    #[serde(default)]
    pub hostname: String,
    /// `--stop-signal` (image STOPSIGNAL); SIGTERM if not set.
    #[serde(default)]
    pub stop_signal: Option<u32>,
    /// `--stop-timeout`, seconds (-1: wait for ever); the stop request's own wins.
    #[serde(default)]
    pub stop_timeout: Option<i64>,
    /// `Config.Healthcheck` merged over the image's, as inspect shows it.
    #[serde(default)]
    pub healthcheck: Option<super::health::Healthcheck>,
    /// `Config.Shell` (or the image's SHELL) for `CMD-SHELL` healthchecks.
    #[serde(default)]
    pub shell: Vec<String>,
    /// `--init` (`HostConfig.Init`): a small init as PID 1 that forwards
    /// signals and reaps zombies.
    #[serde(default)]
    pub init: Option<bool>,
    /// Networks beyond `network_mode` (`docker network connect`, Compose):
    /// name and aliases on it.
    #[serde(default)]
    pub extra_networks: Vec<ExtraNetwork>,
    /// `--log-driver` / `--log-opt`; containers from before it have the default.
    #[serde(default)]
    pub log_config: super::logfile::LogConfig,
    /// CRI only: the kubelet log file this container's output is also
    /// written to in CRI format (`<pod log directory>/<log path>`),
    /// set at CRI create from the durable sandbox record. Empty for
    /// Docker containers. Pre-M2.5c CRI containers persist with this
    /// empty; CRI recovery retrofits it from the durable sandbox and
    /// workload records (M2.6a) so later restarts retain it. Only
    /// records written after a retrofit reach the CRI file — earlier
    /// binary engine logs are not converted to CRI format.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cri_log_path: String,
    /// `--ip` / Compose `ipv4_address` on `network_mode`; empty for any.
    #[serde(default)]
    pub ipv4_address: String,
    /// `--ip6` / Compose `ipv6_address` on `network_mode`; empty for any.
    #[serde(default)]
    pub ipv6_address: String,
    /// `--mac-address` on `network_mode`; empty for the kernel's choice.
    #[serde(default)]
    pub mac_address: String,
    /// `network_mode` is `none` because the container has no attached network
    /// (`docker network disconnect` from its last network or from `none`
    /// itself), not because it is currently attached to the `none` network:
    /// it starts with only loopback as `--network none` does, inspect shows
    /// `{}` under `NetworkSettings.Networks`, and it can be connected to a
    /// network, which then becomes its first. Records from before it read false.
    #[serde(default)]
    pub left_all_networks: bool,
    /// `--dns`, `--dns-search`, `--dns-option`.
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub dns_search: Vec<String>,
    #[serde(default)]
    pub dns_options: Vec<String>,
    /// `--domainname`.
    #[serde(default)]
    pub domainname: String,
    /// `--link` / Compose `links`: /etc/hosts entries for these containers.
    #[serde(default)]
    pub links: Vec<Link>,
    /// HostConfig's Ulimits, Sysctls, Devices, DeviceCgroupRules and
    /// GroupAdd as given; see [`super::hostopts`].
    #[serde(default)]
    pub host_opts: serde_json::Value,
    /// `--volumes-from` as given, for inspect; the mounts it brought are in
    /// `mounts` and `mount_info` with the others.
    #[serde(default)]
    pub volumes_from: Vec<String>,
    /// `--pid`: empty for a PID namespace of its own, `host`, or
    /// `container:<full id>`.
    #[serde(default)]
    pub pid_mode: String,
    /// WSL 2 distro that created this container (`Caller::Wsl` or the engine's
    /// own WSL distro on `Caller::Host`), when created in WSL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wsl_distro: Option<String>,
    /// SELinux process and mount labels (`ProcessLabel`, `MountLabel` in inspect)
    /// assigned when the container was created on an SELinux host.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub process_label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mount_label: String,
}

/// Normalizes an ExposedPorts key (`"53"`, `"53/UDP"`, `"132/sctp"`) to
/// `"<port>/<lowercase-proto>"`, ignoring port 0 and malformed entries.
pub(super) fn normalize_exposed_key(key: &str) -> Option<String> {
    let (port, proto) = key.split_once('/').unwrap_or((key, "tcp"));
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    if port == 0 || proto.is_empty() || !proto.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(format!("{port}/{}", proto.to_ascii_lowercase()))
}

/// Older containers.json records stored only TCP port numbers.
fn deserialize_exposed<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Port {
        Key(String),
        Tcp(u16),
    }

    let mut ports: Vec<String> = Option::<Vec<Port>>::deserialize(deserializer)?
        .unwrap_or_default()
        .into_iter()
        .filter_map(|port| match port {
            Port::Key(key) => normalize_exposed_key(&key),
            Port::Tcp(0) => None,
            Port::Tcp(port) => Some(format!("{port}/tcp")),
        })
        .collect();
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// One `--link name:alias`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    /// The linked container's id, and its name when the link was made.
    pub id: String,
    pub name: String,
    pub alias: String,
}

/// cgroup limits as saved with a container; see [`kiri_proto::Limits`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub memory_max: u64,
    /// Docker's signed CpuQuota: a negative value removes the limit.
    pub cpu_quota: i64,
    pub cpu_period: u32,
    pub cpu_weight: u32,
    pub pids_max: u32,
    #[serde(default)]
    pub shm_size: u64,
    /// `--cpu-shares` as asked for, which `inspect` reports back; the
    /// kernel gets `cpu_weight`. 0 when not set, or saved before 0.3.0.
    #[serde(default)]
    pub cpu_shares: u64,
    /// `--memory-swap`, as Docker's `HostConfig.MemorySwap`: memory plus
    /// swap in bytes, -1 for no swap limit, 0 for none given.
    #[serde(default)]
    pub memory_swap: i64,
    /// `--cpus` in nanoseconds (`HostConfig.NanoCpus`), 0 when CPU limits
    /// were not set via `NanoCpus` or after `--cpu-quota=-1` clears it.
    #[serde(default)]
    pub nano_cpus: i64,
}

impl Limits {
    pub fn nano_cpus(&self) -> i64 {
        self.nano_cpus
    }

    /// `HostConfig.MemorySwap` as Docker reports it: twice the memory limit
    /// when only that was given (containers saved before `memory_swap` too).
    pub fn memory_swap(&self) -> i64 {
        if self.memory_max > 0 && self.memory_swap == 0 {
            i64::try_from(self.memory_max)
                .unwrap_or(i64::MAX)
                .saturating_mul(2)
        } else {
            self.memory_swap
        }
    }

    /// The cgroup's `memory.swap.max`: what `memory_swap` allows beyond the
    /// memory limit. No memory limit, no swap limit, as with Docker.
    fn swap_max(&self) -> u64 {
        match self.memory_swap() {
            _ if self.memory_max == 0 => kiri_proto::NO_LIMIT,
            s if s < 0 => kiri_proto::NO_LIMIT,
            s => (s as u64).saturating_sub(self.memory_max),
        }
    }

    pub fn wire(&self) -> kiri_proto::Limits {
        let (cpu_quota, cpu_period) = if self.nano_cpus > 0 {
            ((self.nano_cpus / 10_000) as u64, 100_000)
        } else {
            // The guest represents unlimited CPU time as zero.
            (self.cpu_quota.max(0) as u64, self.cpu_period)
        };
        kiri_proto::Limits {
            memory_max: self.memory_max,
            cpu_quota,
            cpu_period,
            cpu_weight: self.cpu_weight,
            pids_max: self.pids_max,
            shm_size: self.shm_size,
            swap_max: self.swap_max(),
        }
    }
}

impl Spec {
    /// Whether `network` (a network's name) is the first network, kept in
    /// `network_mode`; the API stores the name, but `default` is bridge.
    pub fn first_network_is(&self, network: &str) -> bool {
        self.network_mode == network
            || (network == "bridge" && matches!(self.network_mode.as_str(), "default" | ""))
    }

    /// Leaves the first network of a container (running or stopped), as
    /// `docker network disconnect` does on Docker for any of its networks.
    /// Kiri keeps the first network apart (`network_mode`, `aliases`,
    /// `ipv4_address`, `ipv6_address`, `mac_address`) because only it gives
    /// the default route and the main address, so one of the others takes
    /// its place, with its own aliases, fixed addresses and MAC: none of the
    /// left network's settings follow, or a fixed `--ip` would be asked for
    /// on a network it does not belong to. The one picked is the first
    /// remaining network in attachment order that reaches outside (not
    /// `internal`), or the first one if every remaining network is
    /// `internal`, matching `kiri-init`'s `route_holders` (which keeps the
    /// first-plugged non-internal uplink on the default route) and
    /// `start_on_vm` (which attaches `network_mode` then `extra_networks` in
    /// order). `internal` says whether a network is internal. With no other
    /// network it is left with none, as with `--network none`.
    pub fn leave_first_network(&mut self, internal: impl Fn(&str) -> bool) {
        let next = self
            .extra_networks
            .iter()
            .position(|x| !internal(&x.name))
            .or_else(|| (!self.extra_networks.is_empty()).then_some(0));
        match next {
            Some(i) => {
                let x = self.extra_networks.remove(i);
                self.join_first_network(x);
            }
            None => {
                self.network_mode = "none".into();
                self.left_all_networks = true;
                self.aliases.clear();
                self.ipv4_address.clear();
                self.ipv6_address.clear();
                self.mac_address.clear();
            }
        }
    }

    /// Makes `x` the first network, with its settings in place of the old
    /// first network's.
    fn join_first_network(&mut self, x: ExtraNetwork) {
        self.network_mode = x.name;
        self.left_all_networks = false;
        self.aliases = x.aliases;
        self.ipv4_address = x.ipv4_address;
        self.ipv6_address = x.ipv6_address;
        self.mac_address = x.mac_address;
    }

    /// The guest's `opts` lines for a start or an exec. `net_host`: it runs
    /// in the VM's (or host's) network namespace.
    pub fn guest_opts(&self, net_host: bool) -> Result<Vec<String>, Error> {
        super::hostopts::guest_lines(&self.host_opts, net_host).map_err(Error::BadRequest)
    }

    /// Whether `--sysctl net.ipv6.conf.{all,default,<ifname>}.disable_ipv6=1`
    /// turns IPv6 off on `ifname`: then it gets no IPv6 address (and no AAAA
    /// record), as with Docker.
    pub fn ipv6_disabled(&self, ifname: &str) -> bool {
        super::hostopts::ipv6_disabled(&self.host_opts, ifname)
    }

    /// The program for `--security-opt seccomp=<profile>`, compiled for this
    /// container's capabilities; empty for the default filter and for
    /// `unconfined`. `--privileged` only drops the default filter: an
    /// explicit profile still applies, as in moby's `WithSeccomp`. A profile
    /// Kiri cannot apply is an error, never the default.
    pub fn seccomp_program(&self) -> Result<Vec<u8>, Error> {
        let super::seccomp::Choice::Profile(json) =
            super::seccomp::choice(&self.security_opt).map_err(Error::BadRequest)?
        else {
            return Ok(Vec::new());
        };
        super::seccomp::compile(json, super::api::profile_caps(self.caps, self.privileged))
            .map_err(Error::BadRequest)
    }

    /// The guest's `opts` lines for its start: [`Self::guest_opts`], and the
    /// AppArmor profile or SELinux labels on a Linux host that confines
    /// containers (an error when the AppArmor profile it needs is not loaded).
    pub fn start_opts(&self, net_host: bool) -> Result<Vec<String>, Error> {
        let mut lines = self.guest_opts(net_host)?;
        let host = super::apparmor::host();
        if host.confines() {
            let loaded =
                |name: &str| super::apparmor::listed(&super::apparmor::loaded_profiles(), name);
            if let Some(p) =
                super::apparmor::profile_for(&self.security_opt, self.privileged, host, loaded)
                    .map_err(Error::BadRequest)?
            {
                lines.push(super::apparmor::guest_line(&p));
            }
        }
        if !self.process_label.is_empty() {
            lines.push(super::selinux::guest_process_line(&self.process_label));
        }
        if !self.mount_label.is_empty() {
            lines.push(super::selinux::guest_mount_line(&self.mount_label));
            if let Some(shared) = super::selinux::shared_from_mount(&self.mount_label)
                .or_else(|| super::selinux::shared_file_label().map(str::to_owned))
            {
                lines.push(super::selinux::guest_shared_line(&shared));
            }
        }
        Ok(lines)
    }

    /// The guest's `opts` lines for an exec: the container's ulimits and
    /// groups, and its AppArmor profile and SELinux process label. Never
    /// unconfined by mistake: an AppArmor profile that cannot be worked out is
    /// asked for as the default, which the guest then refuses if not loaded.
    pub fn exec_opts(&self) -> Vec<String> {
        let mut lines = self.guest_opts(false).unwrap_or_default();
        let host = super::apparmor::host();
        if host.confines() {
            match super::apparmor::profile_for(&self.security_opt, self.privileged, host, |_| true)
            {
                Ok(None) => {}
                Ok(Some(p)) => lines.push(super::apparmor::guest_line(&p)),
                Err(_) => lines.push(super::apparmor::guest_line(
                    super::apparmor::DEFAULT_PROFILE,
                )),
            }
        }
        if !self.process_label.is_empty() {
            lines.push(super::selinux::guest_process_line(&self.process_label));
        }
        lines
    }

    /// The security flags for the guest: seccomp, no-new-privileges, read-only root.
    pub fn security_flags(&self) -> u32 {
        let mut f = 0;
        if matches!(
            super::seccomp::choice(&self.security_opt),
            Ok(super::seccomp::Choice::Unconfined)
        ) {
            f |= run_flags::NO_SECCOMP;
        }
        if self.security_opt.iter().any(|o| {
            o == "no-new-privileges"
                || o == "no-new-privileges:true"
                || o == "no-new-privileges=true"
        }) {
            f |= run_flags::NO_NEW_PRIVS;
        }
        if self.readonly_rootfs {
            f |= run_flags::READONLY_ROOTFS;
        }
        f
    }
}

/// A container on a network: (id, name, ip, IPv6 ip).
pub type Member = (String, String, Option<[u8; 4]>, Option<[u8; 16]>);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraNetwork {
    pub name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    /// A fixed address on it (`IPAMConfig.IPv4Address`); empty for any.
    #[serde(default)]
    pub ipv4_address: String,
    /// A fixed IPv6 address on it (`IPAMConfig.IPv6Address`); empty for any.
    #[serde(default)]
    pub ipv6_address: String,
    #[serde(default)]
    pub mac_address: String,
}

/// Shut while a container's start is under way: from when it is marked
/// Running until the guest has answered the start, which waits until the
/// container's root is in place (a new volume filled). An exec or a copy
/// sent meanwhile waits here, then reaches a container that can be
/// entered, as it did when the guest answered nothing else meanwhile.
///
/// Every start has a gate of its own (`Container::begin_start` replaces the
/// container's gate with a new one), so a gate is shut once in its life and
/// opened once, by its start's guard. Whoever holds a gate waits for the
/// one start that was under way when it took it, never for a later start
/// of the same container: else two starts could wait for each other (A
/// took B's gate; B starts again, and its new start takes A's).
///
/// Only those wait, and they hold no lock while they do. A start waits
/// only for the gates that were already shut when it shut its own, each of
/// a start that began earlier, which itself waits only for still earlier
/// ones: no wait can be part of a cycle. The start holds its gate across
/// the waits and `VmLink::run`, which waits for nothing but the guest.
#[derive(Debug, Default)]
struct StartGate {
    shut: Mutex<bool>,
    opened: Condvar,
    /// Set by `Engine::await_start`: a stop, kill or `rm -f` found this start
    /// stuck (`START_GRACE`, `REMOVE_GRACE`), or Kiri itself is stopping.
    /// `VmLink::run` reads it.
    cancel: std::sync::atomic::AtomicBool,
    /// Why it was cancelled (`Cancel`), for the start's answer.
    cancel_by: std::sync::atomic::AtomicU8,
}

/// Why a start was cancelled (`StartGate::cancel_by`); the larger wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Cancel {
    /// A stop or kill that waited `START_GRACE` for it, or Kiri's own
    /// stop (Stop, the VM's sleep).
    Stopped = 1,
    /// `rm -f`, after `REMOVE_GRACE`.
    Removed = 2,
}

/// How long a `docker stop` or `kill` that comes while the container is
/// starting waits for that start, before it takes the start as stuck and
/// cancels it (see `Engine::await_start`). Docker's waits for as long as
/// the start takes (its start holds the container's lock throughout); a
/// healthy start here takes milliseconds, a queue of them a few seconds, and
/// a start filling a new volume is let finish the fill even when cancelled.
#[cfg(not(test))]
const START_GRACE: Duration = Duration::from_secs(10);
// Tests: wide enough apart that a slow, shared machine can't push one wait
// into the other's window (300 and 400 ms did, at 436 ms).
#[cfg(test)]
const START_GRACE: Duration = Duration::from_secs(2);
/// The same for `rm -f`, which is expected to be prompt: a stuck start it
/// cancels sooner, and that start answers with Docker's words for a start
/// a removal got to first ("marked for removal").
#[cfg(not(test))]
const REMOVE_GRACE: Duration = Duration::from_secs(2);
#[cfg(test)]
const REMOVE_GRACE: Duration = Duration::from_secs(1);

/// What a cancelled start answers (see `Cancel`), as a 409 each time.
fn cancelled_start_error(by: Option<Cancel>, id: &str) -> Option<Error> {
    match by? {
        // Docker's answer to a start that a removal got to first.
        Cancel::Removed => Some(Error::Conflict(
            "container is marked for removal and cannot be started".into(),
        )),
        Cancel::Stopped => Some(Error::Conflict(format!(
            "container {} was stopped before it finished starting",
            &id[..12.min(id.len())]
        ))),
    }
}

impl StartGate {
    fn shut(self: &Arc<Self>) -> StartGuard {
        *self.shut.lock().unwrap_or_else(|e| e.into_inner()) = true;
        StartGuard(self.clone())
    }

    fn is_shut(&self) -> bool {
        *self.shut.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wait(&self) {
        let mut shut = self.shut.lock().unwrap_or_else(|e| e.into_inner());
        while *shut {
            shut = self.opened.wait(shut).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Waits at most `limit` for the gate to open. True when it is open.
    fn wait_for(&self, limit: Duration) -> bool {
        let deadline = std::time::Instant::now() + limit;
        let mut shut = self.shut.lock().unwrap_or_else(|e| e.into_inner());
        while *shut {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            shut = self
                .opened
                .wait_timeout(shut, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }

    fn cancelled_by(&self) -> Option<Cancel> {
        match self.cancel_by.load(std::sync::atomic::Ordering::SeqCst) {
            0 => None,
            1 => Some(Cancel::Stopped),
            _ => Some(Cancel::Removed),
        }
    }
}

/// See `Engine::take_early`.
#[derive(Debug, PartialEq, Eq)]
enum Early {
    Input(Vec<u8>),
    Live { close: bool },
    Gone,
}

/// Opens the gate again when dropped, whichever way the start ends.
struct StartGuard(Arc<StartGate>);

impl Drop for StartGuard {
    fn drop(&mut self) {
        *self.0.shut.lock().unwrap_or_else(|e| e.into_inner()) = false;
        self.0.opened.notify_all();
    }
}

#[derive(Debug)]
pub struct Container {
    /// Serializes start with stop/kill/remove through guest creation.
    lifecycle: Arc<Mutex<u64>>,
    /// Orders the changes to the container's DNS names in the guest: a
    /// rename, a network joined and one left each read the names and tell
    /// the guest under it, so none is applied over another's.
    names_sync: Arc<Mutex<()>>,
    /// See `StartGate`.
    start_gate: Arc<StartGate>,
    pub id: String,
    pub name: String,
    pub spec: Spec,
    pub layers: Vec<String>,
    pub created: SystemTime,
    pub status: Status,
    pub started: Option<SystemTime>,
    pub finished: Option<SystemTime>,
    pub exit_code: i32,
    /// Its last run ended with the kernel killing it for memory.
    pub oom_killed: bool,
    /// Its last run ended because the VM or the engine stopped under it, not
    /// because the app exited: Docker's exit code 255, but nothing failed.
    pub vm_stopped: bool,
    /// Set by `stop`/`kill`: no automatic restart until started again.
    pub stopped_by_user: bool,
    pub restart_count: u32,
    /// Exited, with its restart policy about to start it again.
    restart_pending: bool,
    /// How many times it has exited; `wait?condition=next-exit` waits for this to grow.
    exits: u64,
    /// Terminal size asked for before the process existed.
    size: Option<(u16, u16)>,
    /// Its address while running on a bridge network.
    pub ip: Option<[u8; 4]>,
    /// Its first process while running, as the agent's kernel numbers it
    /// (the host's on a Linux host, the VM's otherwise); 0 when not running.
    pub pid: u32,
    /// Published ports while running.
    pub forwards: Option<super::ports::Forwards>,
    /// Frozen by `docker pause`.
    pub paused: bool,
    /// Addresses on `spec.extra_networks` while running, as (network, ip).
    pub extra_ips: Vec<(String, [u8; 4])>,
    /// The interface `spec.network_mode` is plugged in as while running, as
    /// `n` for `eth{n}`: `Some(0)` at start on a bridge network, or the
    /// promoted network's number after leaving the first; `None` when stopped
    /// or after leaving all networks.
    pub first_if: Option<u32>,
    /// The interface each extra network is plugged in as while running,
    /// as (network, n) for `eth{n}`. A disconnect leaves a gap, so the
    /// number can't be worked out from the network's place in the list.
    pub extra_ifs: Vec<(String, u32)>,
    /// IPv6 addresses while running: on `network_mode`, and on extra
    /// networks as (network, ip). Only networks with IPv6 give one.
    pub ip6: Option<[u8; 16]>,
    pub extra_ip6s: Vec<(String, [u8; 16])>,
    /// True while the guest has the process. Until then, input is held here:
    /// `docker run -i` attaches and sends stdin before it starts the container.
    live: bool,
    early_input: Vec<u8>,
    early_close: bool,
    /// This run's `start` event is still to be sent: by the start once it
    /// makes the container live, or by its exit, if that came first (a
    /// start that waited for a new volume to fill can be overtaken by its
    /// exit), so `start` always comes before `die`.
    start_owed: bool,
    /// `docker logs`: its output on disk, and who follows it.
    log: Arc<Mutex<super::logfile::Log>>,
    attached: Vec<Sender<(Stream, Vec<u8>)>>,
    /// Bounded CRI attach subscriptions (M2.10b): separate from the
    /// Docker-facing `attached` above so the unbounded Docker path is
    /// unchanged. Fed by `try_send` only — a slow CRI client can never
    /// block the event producer or grow without bound.
    bounded_attached: Vec<BoundedAttachSub>,
    /// Checkpoint admission gate (M2.14): `Some(generation)` while a
    /// [`CheckpointAdmissionGuard`] holds this container's gate closed.
    /// In-memory only, never persisted; the generation is unique per
    /// acquisition (Engine-lifetime monotonic) so a stale guard's drop
    /// can never reopen a newer gate. Guarded by the Engine `State`
    /// lock like every other admission decision (see the guard docs).
    checkpoint_gate: Option<u64>,
    /// Live Attach sessions on this container (bounded CRI and
    /// unbounded Docker combined), counted by per-session
    /// [`AttachPermit`]s against this counter: incremented under the
    /// `State` lock at admission, decremented lock-free when the last
    /// permit clone drops — i.e. after subscription, relay/command
    /// workers and runner teardown, not at Engine registration
    /// removal. The `Arc` outlives the container in outstanding
    /// permits, so a late drop after removal decrements an orphan
    /// counter harmlessly.
    checkpoint_attach_activity: Arc<std::sync::atomic::AtomicUsize>,
    /// Checkpoint-restore provenance and transaction intent (M2.21):
    /// `Some` only for a container created by restoring a format-v2
    /// checkpoint. Persisted in `containers.json` (see [`Saved`]) so a
    /// daemon restart can reconcile an intent that was in flight —
    /// it is never confused with a normally created container. The
    /// source checkpoint identity is provenance only, never this
    /// container's runtime identity.
    pub restore: Option<RestoreIntent>,
}

/// Phase of a checkpoint-restore transaction (M2.21), persisted with
/// the reserved container record so the daemon/agent transaction can
/// be reconciled after a crash at any point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestorePhase {
    /// Identity reserved and persisted; the agent was not contacted yet.
    Reserved,
    /// Agent preparation (staging) under way.
    Preparing,
    /// Agent CRIU restore executing (destination frozen at barriers).
    Restoring,
    /// The agent committed the adopted `Process`, but the daemon has
    /// not yet durably published the container as Running (used when
    /// the Running publication itself could not be persisted, and as
    /// the retry entry point for the same request token).
    AgentCommitted,
    /// Published Running after validated agent commit. From here the
    /// container is a normal Engine container (with the documented
    /// Exec limitation) and normal restart semantics apply.
    Published,
    /// Restore failed and cleanup was proven complete. The record is
    /// retained as the idempotency result for its request token; it
    /// can be removed like any created container.
    Failed,
    /// Restore failed and cleanup could NOT be proven complete, or
    /// the daemon died mid-transaction and reconciliation is
    /// required. Resources are retained, never silently dropped.
    Degraded,
}

impl RestorePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            RestorePhase::Reserved => "reserved",
            RestorePhase::Preparing => "preparing",
            RestorePhase::Restoring => "restoring",
            RestorePhase::AgentCommitted => "agent_committed",
            RestorePhase::Published => "published",
            RestorePhase::Failed => "failed",
            RestorePhase::Degraded => "degraded",
        }
    }

    /// Whether the agent may have committed a restored `Process` for
    /// this intent (publication is the only phase that may be shown
    /// as Running).
    pub fn in_flight(self) -> bool {
        matches!(
            self,
            RestorePhase::Reserved
                | RestorePhase::Preparing
                | RestorePhase::Restoring
                | RestorePhase::AgentCommitted
        )
    }
}

/// Durable checkpoint-restore provenance for one Engine container
/// (M2.21). Codes and ids only — never artifact paths, payload
/// bytes, environment values or security-context values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreIntent {
    /// Source checkpoint id (provenance only).
    pub checkpoint_id: String,
    /// Engine container id the checkpoint was captured from, when
    /// the artifact records one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_engine_container_id: Option<String>,
    /// Caller idempotency token for this restore request ("" when
    /// the caller supplied none and the daemon generated one; such a
    /// token still resolves retries made with the returned value).
    pub request_token: String,
    /// Agent preparation attempt id; "" until preparation succeeds.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub attempt_id: String,
    pub phase: RestorePhase,
    /// Stable restore error code for Failed/Degraded; "" otherwise.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error_code: String,
    /// Cleanup was not proven complete (see [`RestorePhase::Degraded`]).
    #[serde(default)]
    pub degraded: bool,
    /// Adopted root pid reported by the agent (0 until committed).
    #[serde(default)]
    pub root_pid: u32,
    /// Destination cgroup identity reported by the agent at
    /// preparation (M2.22, protocol 22): leaf name, absolute path and
    /// stat (dev, ino), persisted so the daemon's link-loss recovery
    /// can prove the exact attempt's cgroup before acting on it.
    /// Empty/0 until preparation succeeds.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cgroup_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cgroup_path: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cgroup_ino: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cgroup_dev: u64,
    /// When the identity was reserved, unix nanoseconds.
    pub reserved_unix_ns: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// The stable Exec limitation for a restored container (M2.20 §8):
/// the compiled seccomp profile bytes are not in the artifact, so
/// Exec is rejected rather than run under a weaker or reconstructed
/// profile.
pub const RESTORED_EXEC_UNSUPPORTED: &str = "exec into a restored container is not supported: the original seccomp profile cannot be reconstructed exactly from the checkpoint artifact";

/// Why a bounded attach subscription ended (values of
/// [`AttachSubscription::end`]). Only `EXITED` means the workload
/// itself finished; every other end is a failure of the attach
/// session, never a successful process exit.
pub mod attach_end {
    /// Not ended yet (or ended by a path that recorded nothing: the
    /// subscription was dropped with its container).
    pub const UNKNOWN: u8 = 0;
    /// The container's process exited (its output ended).
    pub const EXITED: u8 = 1;
    /// The consumer fell behind the bounded queue: this subscriber
    /// was dropped, the workload keeps running.
    pub const OVERFLOW: u8 = 2;
    /// The VM/engine went away under the session (VM loss, shutdown,
    /// a start that failed), or another subscription failure.
    pub const SHUTDOWN: u8 = 3;
    /// The consumer detached itself (its relay exited).
    pub const DETACHED: u8 = 4;
}

/// Chunks buffered per bounded attach session on the Engine side.
/// With the guest's `MAX_OUTPUT_CHUNK` (64 KiB) ceiling per chunk
/// (enforced again on enqueue below), the ingress queue holds at most
/// 16 × 64 KiB = 1 MiB of payload per session.
pub const BOUNDED_ATTACH_CAPACITY: usize = 16;

/// Concurrent bounded attach sessions across all containers,
/// admitted by [`AttachPermit`] for each session's whole lifetime
/// (M2.10.1) — subscription registration alone no longer defines
/// the count, so an overflowed-but-still-tearing-down session keeps
/// its slot. Payload accounting per session (output payload only,
/// each chunk ≤ `MAX_OUTPUT_CHUNK` = 64 KiB): Engine ingress
/// 16 chunks (1 MiB) + CRI relay queue 16 chunks (1 MiB) + one chunk
/// in flight in the relay worker + one in flight in the Attach
/// runner's SPDY write = 34 chunks ≈ **2.125 MiB per session**, or
/// **34 MiB for 16 sessions**. That is an output-payload budget,
/// not a bound on total daemon memory: Vec/channel bookkeeping,
/// SPDY frame/header state, bounded inbound stream buffers and
/// kernel socket buffers are excluded (and separately bounded).
pub const MAX_BOUNDED_ATTACH_SESSIONS: usize = 16;

/// One global bounded-attach admission permit (M2.10.1). Acquired
/// atomically (compare-exchange loop, never load-then-increment) in
/// `attach_bounded`; released exactly once when the last `Arc`
/// clone drops — the subscription, the blocking relay worker, the
/// blocking command worker and the Attach runner each hold one, so
/// the slot survives Engine-side overflow removal and is freed only
/// after every owner has finished. No reference cycle: the permit
/// points only at the Engine's counter, never back at a session.
#[derive(Debug)]
pub struct AttachPermit {
    counter: Arc<std::sync::atomic::AtomicUsize>,
}

impl AttachPermit {
    /// Tries to admit one session against `counter` under `max`.
    /// `None` when already at the limit.
    pub fn try_acquire(
        counter: &Arc<std::sync::atomic::AtomicUsize>,
        max: usize,
    ) -> Option<Arc<AttachPermit>> {
        use std::sync::atomic::Ordering;
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Arc::new(AttachPermit {
                        counter: counter.clone(),
                    }));
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// A permit against a private counter, for tests/fakes that model
    /// a session without an Engine. Releases into its own counter.
    pub(crate) fn inert() -> Arc<AttachPermit> {
        Arc::new(AttachPermit {
            counter: Arc::new(std::sync::atomic::AtomicUsize::new(1)),
        })
    }
}

impl Drop for AttachPermit {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        let _ = self
            .counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_sub(1))
            });
    }
}

/// Monotonic allocator for bounded attach subscription IDs
/// (M2.10.2). IDs are unique across all containers for the
/// Engine's lifetime and are never reused: removing a
/// registration does not return its ID to the pool. That is
/// what makes the deliberately redundant, idempotent detach
/// calls (relay worker, runner, cancellation guard) safe — a
/// delayed detach from an ended session names only its own
/// dead ID and can never match a newer session's subscription.
/// Allocation is a checked CAS loop: at exhaustion
/// (`u64::MAX` reached) it returns `None` rather than wrapping
/// onto a previously issued ID. Gaps are harmless.
#[derive(Debug)]
struct AttachSubIds(std::sync::atomic::AtomicU64);

impl AttachSubIds {
    fn new() -> Self {
        AttachSubIds(std::sync::atomic::AtomicU64::new(0))
    }

    /// The next never-reused ID, or `None` when the sequence is
    /// exhausted. Lock-free; never blocks and never wraps.
    fn allocate(&self) -> Option<u64> {
        use std::sync::atomic::Ordering;
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            // `None` once `cur` is `u64::MAX`: exhausted; the
            // counter stays put instead of wrapping to 0.
            let next = cur.checked_add(1)?;
            match self
                .0
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                // `cur` is ours alone now: no other allocation
                // can ever hand it out.
                Ok(_) => return Some(cur),
                Err(actual) => cur = actual,
            }
        }
    }
}

/// One bounded attach subscriber registered on a container.
#[derive(Debug)]
struct BoundedAttachSub {
    /// Unique across all containers for the Engine's lifetime,
    /// never reused (see `AttachSubIds`): a stale detach for an
    /// older session can therefore never match this subscription.
    id: u64,
    tx: SyncSender<(Stream, Vec<u8>)>,
    /// Why this subscription ended ([`attach_end`]); shared with the
    /// consumer so queue overflow can be told apart from a real exit
    /// after the queued chunks drain.
    end: Arc<std::sync::atomic::AtomicU8>,
}

impl BoundedAttachSub {
    fn finish(&self, code: u8) {
        // First end wins: an overflow recorded before a later exit (or
        // a detach) is the truthful reason this session is over.
        let _ = self.end.compare_exchange(
            attach_end::UNKNOWN,
            code,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        );
    }
}

/// Enqueues one output chunk-set on a bounded attach sender without
/// ever blocking. `data` is split into `MAX_OUTPUT_CHUNK` pieces (the
/// guest already sends at most that per frame; splitting here makes
/// the per-message payload bound hold for every producer), so a
/// `BOUNDED_ATTACH_CAPACITY` queue holds at most
/// `capacity × MAX_OUTPUT_CHUNK` payload bytes.
fn send_bounded(
    tx: &SyncSender<(Stream, Vec<u8>)>,
    stream: Stream,
    data: &[u8],
) -> Result<(), mpsc::TrySendError<(Stream, Vec<u8>)>> {
    if data.is_empty() {
        return tx.try_send((stream, Vec::new()));
    }
    for piece in data.chunks(kiri_proto::MAX_OUTPUT_CHUNK) {
        tx.try_send((stream, piece.to_vec()))?;
    }
    Ok(())
}

/// Ends every bounded subscription on a container with `code` and
/// drops their senders (receivers then drain what is queued and see
/// the channel close). Under the engine lock, like `attached.clear()`.
fn finish_bounded_attached(subs: &mut Vec<BoundedAttachSub>, code: u8) {
    for sub in subs.iter() {
        sub.finish(code);
    }
    subs.clear();
}

/// A bounded attach subscription, as [`Engine::attach_bounded`]
/// returns it. Dropping the receiver makes the next output prune the
/// Engine-side sender; [`Engine::detach_bounded_attach`] removes it
/// immediately instead of waiting for further output.
pub struct AttachSubscription {
    /// Detach handle: unique across all containers for the Engine's
    /// lifetime and never reused, so a delayed detach from an ended
    /// session can never remove a newer subscription (M2.10.2).
    pub sub_id: u64,
    pub receiver: Receiver<(Stream, Vec<u8>)>,
    /// Why the subscription ended ([`attach_end`]), shared with the
    /// Engine-side sender record.
    pub end: Arc<std::sync::atomic::AtomicU8>,
    /// The session's global admission permit: held (via clones in
    /// the subscription, both blocking workers and the runner)
    /// until the whole Attach session has terminated, including
    /// after Engine-side overflow removal (M2.10.1).
    pub permit: Arc<AttachPermit>,
    /// This container's checkpoint-activity permit (M2.14): counted
    /// per container for checkpoint admission, held by the same
    /// owners as `permit` (subscription, both workers, runner) via
    /// clones in the CRI attach path, so the container stays
    /// "attach-active" until teardown completes — not merely until
    /// the Engine registration is removed on overflow/detach.
    pub activity_permit: Arc<AttachPermit>,
}

/// The unbounded Docker-facing attach subscription (M2.14):
/// [`Engine::attach`] returns this instead of a bare receiver so the
/// subscription owns its per-container checkpoint-activity permit
/// for as long as the receiver (and any stdin forwarder clone) is
/// alive. Dropping it ends the activity accounting exactly once,
/// through `Arc<AttachPermit>` drop semantics.
pub struct DockerAttachSubscription {
    pub receiver: Receiver<(Stream, Vec<u8>)>,
    /// Per-container attach-activity permit; see
    /// [`AttachSubscription::activity_permit`].
    pub activity_permit: Arc<AttachPermit>,
}

/// Why checkpoint admission could not be acquired (or a snapshot
/// could not be taken). Typed and explicit: callers and tests must
/// never have to parse a message to tell an active exec from an
/// already-closed gate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // consumed by the M2.15 capture milestone; tests exercise it now
pub enum CheckpointGateError {
    /// No container with that id exists (or it was removed).
    NotFound(String),
    /// The container exists but is not in a lifecycle state that may
    /// be admitted: only a running, unpaused container qualifies.
    NotRunning {
        container_id: String,
        status: Status,
        paused: bool,
    },
    /// Admission is already closed for this container, by the guard
    /// generation carried here.
    AlreadyClosed {
        container_id: String,
        generation: u64,
    },
    /// Running Exec processes and/or live Attach sessions are active
    /// on the container. Counts are the admission-time facts under
    /// the Engine `State` lock; neither kind is cancelled to force
    /// admission.
    ActiveActivity {
        container_id: String,
        exec: usize,
        attach: usize,
    },
    /// The generation sequence is exhausted (`u64::MAX` issued);
    /// admission stays closed rather than ever reissuing one.
    GenerationsExhausted,
}

impl std::fmt::Display for CheckpointGateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckpointGateError::NotFound(id) => write!(f, "no such container: {id}"),
            CheckpointGateError::NotRunning {
                container_id,
                status,
                paused,
            } => write!(
                f,
                "container {} is not eligible for checkpoint admission (status {}, paused {})",
                &container_id[..container_id.len().min(12)],
                status.as_str(),
                paused
            ),
            CheckpointGateError::AlreadyClosed {
                container_id,
                generation,
            } => write!(
                f,
                "checkpoint admission is already closed for container {} (generation {generation})",
                &container_id[..container_id.len().min(12)]
            ),
            CheckpointGateError::ActiveActivity {
                container_id,
                exec,
                attach,
            } => write!(
                f,
                "checkpoint admission refused for container {}: {} active exec session(s), {} active attach session(s)",
                &container_id[..container_id.len().min(12)],
                exec,
                attach
            ),
            CheckpointGateError::GenerationsExhausted => {
                write!(f, "checkpoint admission generations exhausted")
            }
        }
    }
}

impl std::error::Error for CheckpointGateError {}

/// An authoritative, point-in-time view of one container's
/// checkpoint-relevant runtime facts, sampled under the Engine
/// `State` lock — the same lock that admits Exec and Attach
/// activity, which is what makes the view linearizable against
/// them (see [`CheckpointAdmissionGuard`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointAdmissionSnapshot {
    /// Canonical Engine container id (resolved, never the caller's key).
    pub container_id: String,
    pub status: Status,
    pub paused: bool,
    /// Running Exec processes on this container, counted from the
    /// Engine's actual exec records under the lock. Created-but-not-
    /// started execs are *not* processes and are reported separately
    /// in `created_execs`; a finished, inspectable record is neither.
    pub active_exec: usize,
    /// Created-but-not-started Exec records. They cannot start while
    /// the gate is held ([`Engine::exec_start`] re-checks), so they
    /// do not block admission; they are surfaced so callers never
    /// mistake them for running processes.
    pub created_execs: usize,
    /// Live Attach sessions (bounded CRI + unbounded Docker) on this
    /// container, by outstanding per-session activity permits: a
    /// session counts until its subscription, workers and runner
    /// have all finished, not until its Engine registration ends.
    pub active_attach: usize,
    /// `Some(generation)` while admission is closed by a guard.
    pub gate_generation: Option<u64>,
}

impl CheckpointAdmissionSnapshot {
    /// True only when this snapshot proves no Exec/Attach activity
    /// *and* admission is closed, so the absence stays true until
    /// the guard drops. A snapshot taken without holding the guard
    /// never proves absence, however quiet the container looks.
    pub fn proves_no_active_sessions(&self) -> bool {
        self.gate_generation.is_some() && self.active_exec == 0 && self.active_attach == 0
    }
}

/// RAII handle holding one container's checkpoint admission closed
/// (M2.14). While it exists, new Exec creation, Exec starts, Attach
/// subscriptions and lifecycle transitions (stop/kill/pause/start/
/// remove) for that container are rejected with `Conflict`; other
/// containers are unaffected. Dropping it — on any path, including
/// panic unwinding and task cancellation — reopens admission, but
/// only if its generation is still the container's current gate, so
/// a stale guard can never reopen a newer gate. If the container was
/// removed while gated, the (never reused) id simply has no gate to
/// clear: dropping is a no-op and leaves no stale state.
///
/// Synchronization: one domain, the Engine `State` lock. Admission
/// increments (exec running-marks, attach permits) and gate
/// close/open all happen under that lock; the linearization point
/// of every admission decision is its critical section there. No
/// thread holds the lock across guest RPC, process or network I/O,
/// sleeps, or async waits; session-manager locks are only ever
/// taken and released without the `State` lock held (the CRI
/// streaming manager never calls into the Engine while holding its
/// own lock, and the Engine never calls into it).
pub struct CheckpointAdmissionGuard {
    engine: std::sync::Weak<Engine>,
    container_id: String,
    generation: u64,
}

impl CheckpointAdmissionGuard {
    /// The canonical Engine container id whose admission is closed.
    pub fn container_id(&self) -> &str {
        &self.container_id
    }

    /// This guard's unique generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl std::fmt::Debug for CheckpointAdmissionGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckpointAdmissionGuard")
            .field("container_id", &self.container_id)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl Drop for CheckpointAdmissionGuard {
    fn drop(&mut self) {
        let Some(engine) = self.engine.upgrade() else {
            // The Engine itself is gone; its state went with it.
            return;
        };
        let mut st = engine.lock();
        if let Some(c) = st.containers.get_mut(&self.container_id)
            && c.checkpoint_gate == Some(self.generation)
        {
            c.checkpoint_gate = None;
        }
    }
}

/// The `Conflict` every gated admission path returns, in one
/// wording so operators (and tests) can recognise a checkpoint
/// refusal anywhere: Docker exec/attach, CRI Exec/Attach/ExecSync
/// and internal execs all surface this Engine `Conflict`.
fn checkpoint_closed_error(container_id: &str) -> Error {
    Error::Conflict(format!(
        "checkpoint admission is closed for container {}: exec/attach activity is suspended for checkpointing",
        &container_id[..container_id.len().min(12)]
    ))
}

/// Builds a [`CheckpointAdmissionSnapshot`] from locked state. The
/// caller holds the `State` lock; `id` is a resolved canonical id.
fn snapshot_locked(st: &State, id: &str) -> CheckpointAdmissionSnapshot {
    let c = st.containers.get(id).expect("resolved");
    let mut active_exec = 0;
    let mut created_execs = 0;
    for e in st.execs.values() {
        if e.container_id != id {
            continue;
        }
        if e.running {
            active_exec += 1;
        } else if e.exit_code.is_none() {
            created_execs += 1;
        }
    }
    CheckpointAdmissionSnapshot {
        container_id: id.to_string(),
        status: c.status,
        paused: c.paused,
        active_exec,
        created_execs,
        active_attach: c
            .checkpoint_attach_activity
            .load(std::sync::atomic::Ordering::Acquire),
        gate_generation: c.checkpoint_gate,
    }
}

impl Container {
    /// Begins a start: a new gate (see `StartGate`), shut. Under the engine
    /// lock, with the container's lifecycle lock held, which serialises the
    /// starts of one container: the old gate is open by then, its start's
    /// guard having dropped before that start returned.
    fn begin_start(&mut self) -> StartGuard {
        self.start_gate = Arc::default();
        self.start_gate.shut()
    }

    pub fn argv(&self) -> Vec<String> {
        self.spec
            .entrypoint
            .iter()
            .chain(&self.spec.cmd)
            .cloned()
            .collect()
    }

    pub fn short_id(&self) -> &str {
        &self.id[..12]
    }
}

#[derive(Debug, Clone)]
pub struct ExecConfig {
    /// Initial terminal size (rows, cols).
    pub console_size: Option<(u16, u16)>,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub user: String,
    pub tty: bool,
    pub stdin: bool,
    /// `exec --privileged`, or any exec in a privileged container.
    pub privileged: bool,
    /// Kiri's own (the Kubernetes service watcher): no events.
    pub internal: bool,
}

#[derive(Debug)]
pub struct Exec {
    pub id: String,
    pub container_id: String,
    pub config: ExecConfig,
    pub running: bool,
    pub exit_code: Option<i32>,
    /// Its process while running; 0 otherwise.
    pub pid: u32,
    attached: Vec<Sender<(Stream, Vec<u8>)>>,
}

impl Exec {
    /// The VM stopped under it. A running exec gets an exit code (255, as its
    /// container does) before its output stream closes: docker-java
    /// (Testcontainers' `execInContainer`) inspects the exec as soon as the
    /// stream ends and fails on a finished exec with a null `ExitCode` (#551).
    /// One never started keeps none, as in Docker.
    fn end_with_vm(&mut self) {
        if self.running && self.exit_code.is_none() {
            self.exit_code = Some(255);
        }
        self.running = false;
        self.pid = 0;
        self.attached.clear();
    }
}

/// Drops unstarted exec instances registered on `container_id`, as Docker's
/// `Cleanup` unregisters `c.ExecCommands` when a container stops so an exec
/// created before `docker stop` cannot run on a later `docker start` (#1104),
/// while keeping finished execs (`exit_code.is_some()`) inspectable until the
/// container is removed (#551).
fn drop_unstarted_execs(execs: &mut HashMap<String, Exec>, container_id: &str) {
    execs.retain(|_, e| !(e.container_id == container_id && !e.running && e.exit_code.is_none()));
}

/// What `docker logs` reads: the stored part, then (with `follow`) what comes after it.
pub struct Logs {
    pub tty: bool,
    pub past: super::logfile::Snapshot,
    pub live: Option<Receiver<super::logfile::Record>>,
}

fn lock_log(l: &Mutex<super::logfile::Log>) -> MutexGuard<'_, super::logfile::Log> {
    l.lock().unwrap_or_else(|e| e.into_inner())
}

/// What `containers.json` holds for one container.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Saved {
    id: String,
    name: String,
    spec: Spec,
    layers: Vec<String>,
    created_ns: u64,
    status: Status,
    started_ns: Option<u64>,
    finished_ns: Option<u64>,
    exit_code: i32,
    #[serde(default)]
    oom_killed: bool,
    #[serde(default)]
    vm_stopped: bool,
    stopped_by_user: bool,
    restart_count: u32,
    #[serde(default)]
    health: Option<super::health::Health>,
    /// Checkpoint-restore intent (M2.21); absent for normal containers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restore: Option<RestoreIntent>,
}

#[cfg(test)]
impl Saved {
    fn from_container(c: &Container, health: Option<&super::health::Health>) -> Self {
        Saved {
            id: c.id.clone(),
            name: c.name.clone(),
            spec: c.spec.clone(),
            layers: c.layers.clone(),
            created_ns: ns(c.created),
            status: c.status,
            started_ns: c.started.map(ns),
            finished_ns: c.finished.map(ns),
            exit_code: c.exit_code,
            oom_killed: c.oom_killed,
            vm_stopped: c.vm_stopped,
            stopped_by_user: c.stopped_by_user,
            restart_count: c.restart_count,
            health: health.cloned(),
            restore: c.restore.clone(),
        }
    }
}

#[cfg(test)]
impl From<&Container> for Saved {
    fn from(c: &Container) -> Self {
        Self::from_container(c, None)
    }
}

/// Borrowed view of [`Saved`] for zero-clone serialization in [`Engine::save`].
#[derive(Serialize)]
struct SavedRef<'a> {
    id: &'a str,
    name: &'a str,
    spec: &'a Spec,
    layers: &'a [String],
    created_ns: u64,
    status: Status,
    started_ns: Option<u64>,
    finished_ns: Option<u64>,
    exit_code: i32,
    #[serde(default)]
    oom_killed: bool,
    #[serde(default)]
    vm_stopped: bool,
    stopped_by_user: bool,
    restart_count: u32,
    #[serde(default)]
    health: Option<&'a super::health::Health>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restore: Option<&'a RestoreIntent>,
}

impl<'a> SavedRef<'a> {
    fn from_container(c: &'a Container, health: Option<&'a super::health::Health>) -> Self {
        SavedRef {
            id: &c.id,
            name: &c.name,
            spec: &c.spec,
            layers: &c.layers,
            created_ns: ns(c.created),
            status: c.status,
            started_ns: c.started.map(ns),
            finished_ns: c.finished.map(ns),
            exit_code: c.exit_code,
            oom_killed: c.oom_killed,
            vm_stopped: c.vm_stopped,
            stopped_by_user: c.stopped_by_user,
            restart_count: c.restart_count,
            health,
            restore: c.restore.as_ref(),
        }
    }
}

impl<'a> From<&'a Container> for SavedRef<'a> {
    fn from(c: &'a Container) -> Self {
        Self::from_container(c, None)
    }
}

/// What `load` reads of `containers.json`.
struct Records {
    saved: Vec<Saved>,
    damage: Damage,
    /// The damaged file's bytes when no copy of them could be kept: the
    /// next save keeps a copy before it replaces the file.
    pending_copy: Option<Vec<u8>>,
    /// What is in `containers.json` after the read ([`fingerprint`]): what
    /// was read, or the recovered list written over the damaged one.
    on_disk: Option<(usize, u64)>,
}

/// The highest interface `free_eth` will scan to (there is never more than
/// one per network, but a damaged `containers.json` could claim any number:
/// the bound keeps a broken file from a near-u32 scan under the engine lock).
/// The caller turns running out into a Conflict, so `connect` fails, not hangs.
const MAX_ETH_IFS: u32 = 4095;

/// The lowest unused `eth{n}` interface index at or above `min`; `None` when
/// nothing in the range is free.
fn free_eth(c: &Container, min: u32) -> Option<u32> {
    (min..=MAX_ETH_IFS).find(|n| c.first_if != Some(*n) && !c.extra_ifs.iter().any(|(_, x)| x == n))
}

/// Reconstructs port bindings to target a newly promoted network IP while
/// preserving ephemeral host ports already bound for `0` entries.
fn rebind_bindings(
    ports: &[super::ports::Binding],
    bound: &[(super::ports::Binding, String, u16)],
) -> Vec<super::ports::Binding> {
    ports
        .iter()
        .map(|b| {
            let host_port = if b.host_port == 0 {
                bound
                    .iter()
                    .find(|(bb, ..)| bb == b)
                    .map_or(0, |(_, _, p)| *p)
            } else {
                b.host_port
            };
            super::ports::Binding {
                host_port,
                ..b.clone()
            }
        })
        .collect()
}

/// Restores the request identity after rebinding to allocated host ports.
/// The address and port reported by the listener stay as bound.
fn restore_binding_host_ports(
    requested: &[super::ports::Binding],
    effective: &[super::ports::Binding],
    bound: &mut [(super::ports::Binding, String, u16)],
) {
    for (binding, ..) in bound {
        if let Some((original, _)) = requested
            .iter()
            .zip(effective)
            .find(|(_, effective)| *effective == &*binding)
        {
            binding.host_port = original.host_port;
        }
    }
}

/// The host address a container's published ports without one of their own
/// bind on `net` (its `host_binding_ipv4`); None off bridge networks or when
/// every binding names its address. A bad stored value is an error, never
/// every address.
fn bridge_host_binding(
    net: Option<&super::network::Network>,
    ports: &[super::ports::Binding],
) -> Result<Option<std::net::IpAddr>, String> {
    if !ports.iter().any(|b| b.host_ip.is_empty()) {
        return Ok(None);
    }
    match net {
        Some(n) if n.driver == "bridge" => n.host_binding_ip(),
        _ => Ok(None),
    }
}

/// The guest IPv4 address that host-side port forwards for a running container
/// target, or `None` when the container's network mode publishes no host forwards.
///
/// On macOS (`!host_shares_netns`), a `--network host` container runs inside the
/// Linux VM's network namespace rather than macOS's own kernel, so Mac-side `-p`
/// listeners still bind on the Mac and forward to `127.0.0.1` in the guest (#732).
/// On Linux (`host_shares_netns`), `--network host` is the daemon's own network
/// namespace, so published `PortBindings` are discarded at runtime as Docker does
/// and the container binds its ports directly without `EADDRINUSE` (#764).
fn port_forward_target(
    network_mode: &str,
    ip: Option<[u8; 4]>,
    host_shares_netns: bool,
) -> Option<[u8; 4]> {
    if network_mode == "none" || network_mode.starts_with("container:") {
        None
    } else if network_mode == "host" {
        (!host_shares_netns).then_some([127, 0, 0, 1])
    } else {
        ip.filter(|&a| a != [0; 4])
    }
}

/// Length and hash of a file's bytes, enough to tell whether it is the one
/// this engine last read or wrote.
fn fingerprint(bytes: &[u8]) -> (usize, u64) {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    (bytes.len(), h.finish())
}

/// How to restart the engine itself on this system, for the warning: the
/// window's Stop and Quit leave it running.
fn restart_hint() -> String {
    #[cfg(target_os = "macos")]
    {
        if crate::setup::is_homebrew_service_active() {
            "`brew services restart kiri`".into()
        } else {
            format!(
                "`launchctl kickstart -k gui/$(id -u)/{}`",
                crate::flavor::AGENT.get()
            )
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        if std::path::Path::new("/run/systemd/system").exists() {
            "`sudo systemctl restart kiri`".into()
        } else if std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .is_ok_and(|r| r.to_ascii_lowercase().contains("microsoft"))
        {
            "`wsl -d kiri -u root kiri-start --restart` in a Windows terminal".into()
        } else {
            "stop and start `kiri daemon`".into()
        }
    }
}

/// Why the container list may be missing containers. While any of it holds,
/// nothing is deleted for not being in the list.
///
/// A list that could not be read in full says nothing about which folders
/// belong to containers that are gone: the ones cut from it are still the
/// person's. So this lasts as long as a `containers.json.corrupt-*` copy is
/// kept beside the file, not just for the start that found the damage: a
/// later clean start with a readable but short list would otherwise delete
/// the same folders. Removing the copies (after putting back what they
/// held, or deciding it is not needed) and restarting is what lets the
/// engine tidy up again. Orphaned folders cost disk; deleting them on a
/// guess could cost someone's data.
#[derive(Clone, Debug, Default)]
struct Damage {
    /// Copies of damaged lists beside the file, oldest first.
    copies: Vec<PathBuf>,
    /// Why no copy of the damaged list could be kept: saves wait for one.
    unsaved: Option<String>,
    /// Why the folder could not be listed: copies there can't be ruled out.
    unlistable: Option<String>,
}

impl Damage {
    fn any(&self) -> bool {
        !self.copies.is_empty() || self.unsaved.is_some() || self.unlistable.is_some()
    }

    /// One message for `docker info` and for what is refused because of
    /// it: what happened, where the copies are, what is kept and refused,
    /// and what ends it. True in each state; each copy named once.
    fn message(&self, records: &std::path::Path) -> Option<String> {
        if !self.any() {
            return None;
        }
        let dir = records
            .parent()
            .map(|d| d.display().to_string())
            .unwrap_or_default();
        let mut m = Vec::new();
        if let Some(e) = &self.unsaved {
            m.push(format!("The container list in {dir} is damaged and no copy of it could be kept ({e}), so changes to containers are not saved until Kiri can write to that folder."));
        }
        let copies = self
            .copies
            .iter()
            .map(|c| c.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        match (self.copies.len(), self.unsaved.is_some()) {
            (0, _) => {}
            (1, false) => m.push(format!(
                "The container list was damaged; a copy is kept at {copies}."
            )),
            (_, false) => m.push(format!(
                "The container list was damaged; copies are kept at {copies}."
            )),
            (1, true) => m.push(format!(
                "A copy of an earlier damaged list is kept at {copies}."
            )),
            (_, true) => m.push(format!(
                "Copies of earlier damaged lists are kept at {copies}."
            )),
        }
        if let Some(e) = &self.unlistable {
            m.push(format!("Kiri cannot list {dir} ({e}), so it cannot tell whether a damaged container list was kept there."));
        }
        if self.unsaved.is_some() || !self.copies.is_empty() {
            m.push("Containers missing from `docker ps -a` cannot be listed again, but their volumes are still there and their files and logs are kept on disk.".into());
        }
        let refuses = "Kiri deletes nothing on its own, and refuses volume, image and network prunes and removals of volumes and images without --force";
        let mut until = Vec::new();
        match self.copies.len() {
            0 => {}
            1 => until.push("the copy is removed"),
            _ => until.push("the copies are removed"),
        }
        if self.unlistable.is_some() {
            until.push("that folder can be listed");
        }
        if until.is_empty() {
            m.push(format!("{refuses} until a copy can be kept."));
        } else {
            m.push(format!("{refuses} until {} and the engine itself is restarted ({}); then it tidies up and removes the files and logs of containers not in the list.", until.join(" and "), restart_hint()));
        }
        Some(m.join(" "))
    }
}

/// The `docker info` warning for a repaired image list (#440): where the
/// damaged copy is, which images it names that the list lost, and that
/// their unpacked layers are kept until the copy is removed. `Err`: the
/// list or its folder could not be read, so lost images cannot be ruled out.
fn image_damage_message(
    damage: &io::Result<Option<kiri_image::store::IndexDamage>>,
    root: &std::path::Path,
) -> Option<String> {
    let d = match damage {
        Ok(None) => return None,
        Ok(Some(d)) => d,
        Err(e) => {
            return Some(format!(
                "Kiri cannot read the image list in {} ({e}), so it cannot tell whether images are missing from it; it keeps every unpacked layer meanwhile.",
                root.display()
            ));
        }
    };
    let copies = d
        .copies
        .iter()
        .map(|c| c.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let (one, kept) = if d.copies.len() == 1 {
        ("a copy of it is", "the copy is")
    } else {
        ("copies are", "the copies are")
    };
    let missing = match d.missing.len() {
        0 => "Every image it names is listed again.".to_owned(),
        n => format!(
            "{n} image(s) it names are missing from `docker images`: {}. Pulled ones can be pulled again; built or committed ones are in the copy.",
            d.missing.join(", ")
        ),
    };
    Some(format!(
        "The image list was damaged and repaired; {one} kept at {copies}. {missing} Kiri keeps every unpacked layer until {kept} removed."
    ))
}

/// Reads `containers.json`. One that does not parse is kept as a
/// `containers.json.corrupt-*` copy, then replaced in one rename by its
/// complete leading records, which are what is loaded: the list file is
/// never missing. A missing file is an empty list; copies beside it still
/// count as damage. Only a file that cannot be read at all is an error.
fn read_records(path: &std::path::Path) -> io::Result<Records> {
    use kiri_image::jsonfile;
    jsonfile::remove_stale_temps(path);
    let mut damage = Damage::default();
    let mut pending_copy = None;
    let mut made = None;
    let mut on_disk = None;
    let copies = jsonfile::kept_copies(path);
    let saved = match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(saved) => {
                on_disk = Some(fingerprint(&bytes));
                saved
            }
            Err(e) => {
                let saved: Vec<Saved> = jsonfile::salvage(&bytes);
                match jsonfile::keep_copy(path, &bytes) {
                    Ok(copy) => {
                        crate::diag::error!(
                            "container records unreadable: kept a copy and loaded what could be read",
                            file = path.display(),
                            copy = copy.display(),
                            recovered = saved.len(),
                            error = e
                        );
                        let written = serde_json::to_vec(&saved)
                            .map_err(io::Error::other)
                            .and_then(|json| {
                                jsonfile::replace(path, &json, jsonfile::Durable::Now)
                                    .map(|()| json)
                            });
                        match written {
                            Ok(json) => on_disk = Some(fingerprint(&json)),
                            // Still the damaged bytes, which the copy holds.
                            Err(err) => {
                                on_disk = Some(fingerprint(&bytes));
                                crate::diag::error!(
                                    "the recovered container records were not written; the next save writes them",
                                    file = path.display(),
                                    error = err
                                );
                            }
                        }
                        made = Some(copy);
                    }
                    Err(err) => {
                        crate::diag::error!(
                            "container records unreadable, and no copy could be kept: loaded what could be read; the list is not saved until a copy is kept",
                            file = path.display(),
                            recovered = saved.len(),
                            error = e,
                            copy_error = err
                        );
                        damage.unsaved = Some(err.to_string());
                        pending_copy = Some(bytes);
                    }
                }
                saved
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    match copies {
        Ok(copies) => damage.copies = copies,
        Err(e) => damage.unlistable = Some(e.to_string()),
    }
    damage.copies.extend(made);
    Ok(Records {
        saved,
        damage,
        pending_copy,
        on_disk,
    })
}

/// A container's healthcheck while it has one: its `State.Health`, and
/// whether a monitor thread is probing. `epoch` changes whenever the monitor
/// should stop, so a thread that sees a different one quits.
#[derive(Debug, Default)]
struct HealthRun {
    health: super::health::Health,
    epoch: u64,
    monitoring: bool,
}

#[derive(Default)]
struct State {
    vm_recovery_at: Option<std::time::Instant>,
    /// VM crashes in a row (none lasted VM_STABLE): the recovery delay.
    vm_crashes: u32,
    /// When the running VM booted.
    vm_booted_at: Option<std::time::Instant>,
    vm_recovery_running: bool,
    vm_recovery_generation: u64,
    containers: HashMap<String, Container>,
    execs: HashMap<String, Exec>,
    /// Exit codes of recently removed containers, for `wait?condition=removed`
    /// (that is how `docker run --rm` learns the exit status). Bounded.
    removed: VecDeque<(String, i32)>,
    /// `State.Health` of containers with a healthcheck, by id.
    health: HashMap<String, HealthRun>,
    /// Unpacked layer digests pinned by in-flight creates (from image lookup
    /// until the container is inserted into `containers`), with refcounts so
    /// concurrent `prune_layers` never deletes a layer being unpacked (#722).
    pinned_layers: HashMap<String, usize>,
    /// Build steps running now, by id: where their output and exit go.
    /// Not containers: `docker ps` never lists them.
    steps: HashMap<String, Sender<StepEvent>>,
    /// Next checkpoint admission generation (M2.14). Starts at 0;
    /// every acquisition takes `checked_add(1)` first, so issued
    /// generations are nonzero and unique for the Engine's lifetime.
    /// A stale guard carries its generation and may only clear the
    /// gate if the value still matches.
    next_checkpoint_generation: u64,
}

/// Keeps layer digests in `retained_layers` until dropped (see `Engine::pin_layers`).
pub(super) struct LayerPin<'a> {
    engine: &'a Engine,
    digests: Vec<String>,
}

impl Drop for LayerPin<'_> {
    fn drop(&mut self) {
        if self.digests.is_empty() {
            return;
        }
        let mut st = self.engine.lock();
        for d in &self.digests {
            if let Some(n) = st.pinned_layers.get_mut(d) {
                *n -= 1;
                if *n == 0 {
                    st.pinned_layers.remove(d);
                }
            }
        }
    }
}

/// Unpacks pulled layers in the guest as they download (see
/// [`Engine::layer_tee`]).
pub struct GuestUnpack<'a> {
    vm: Arc<VmLink>,
    diff_ids: kiri_image::store::DiffIds,
    _awake: AwakeHold<'a>,
}

/// Read and write deadline on a guest layer-unpack stream so a stalled
/// guest or `virtio-vsock` queue cannot hold a worker forever.
const UNPACK_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded backlog between the HTTP reader and the background `COPY_PORT`
/// writer: TLS delivers 16 KiB records, so 512 slots hold a full 8 MiB byte
/// budget before the tee aborts and leaves the layer for first use.
const UNPACK_QUEUE_CHUNKS: usize = 512;
const UNPACK_QUEUE_BYTES: usize = 8 << 20;

fn set_unpack_timeouts(fd: std::os::fd::RawFd, timeout: Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as _,
        tv_usec: timeout.subsec_micros() as _,
    };
    let len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: `tv` is valid for the call and `fd` is an owned socket descriptor.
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

impl kiri_image::registry::LayerTee for GuestUnpack<'_> {
    fn open(&self, layer: &kiri_image::Layer) -> Option<Box<dyn kiri_image::registry::LayerSink>> {
        use std::os::fd::AsRawFd;
        let stream = self.vm.connect(kiri_proto::COPY_PORT).ok()?;
        set_unpack_timeouts(stream.fd.as_raw_fd(), UNPACK_IO_TIMEOUT).ok()?;
        let f = std::fs::File::from(stream.fd.try_clone().ok()?);
        let mut header = Vec::new();
        kiri_proto::encode_copy::<&str>(
            &mut header,
            kiri_proto::copy_op::LAYER_UNPACK,
            "-",
            &format!("{}\n{}", layer.digest, layer.media_type),
            kiri_proto::copy_flags::CHUNKED,
            &[],
            &[],
        );
        UnpackSink::spawn(
            Some(stream),
            f,
            header,
            layer.digest.clone(),
            self.diff_ids.clone(),
        )
        .ok()
        .map(|s| Box::new(s) as Box<dyn kiri_image::registry::LayerSink>)
    }
}

/// Whether the guest's answer to a layer unpack matches the diff_id the
/// image's config names. `present` (the guest had the layer already, and
/// unpacked nothing now) matches only when this store has itself seen the
/// blob unpack to that diff_id: the guest's word that it has the blob
/// says nothing about what the config claims.
fn unpack_matches(line: &str, diff_id: &str, known: Option<&str>) -> bool {
    match line {
        "present" => known == Some(diff_id),
        computed => computed == diff_id,
    }
}

/// One layer on its way to the guest's unpack, as `len: u32 LE | bytes`
/// chunks written on a background thread so `download_tee` never blocks on
/// `vsock` I/O. If the bounded channel fills or the writer fails, the tee
/// closes its socket and drops out while the HTTP download continues.
struct UnpackSink {
    stream: Option<kiri_vmm::VsockStream>,
    f: Option<std::fs::File>,
    tx: Option<mpsc::SyncSender<Vec<u8>>>,
    queued: Arc<std::sync::atomic::AtomicUsize>,
    writer: Option<std::thread::JoinHandle<io::Result<()>>>,
    aborted: bool,
    digest: String,
    diff_ids: kiri_image::store::DiffIds,
}

impl UnpackSink {
    fn spawn(
        stream: Option<kiri_vmm::VsockStream>,
        f: std::fs::File,
        header: Vec<u8>,
        digest: String,
        diff_ids: kiri_image::store::DiffIds,
    ) -> io::Result<Self> {
        use std::io::Write;
        use std::sync::atomic::Ordering;
        let mut writer_f = f.try_clone()?;
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(UNPACK_QUEUE_CHUNKS);
        let queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let queued_w = queued.clone();
        let writer = std::thread::Builder::new()
            .name("kiri-unpack".into())
            .spawn(move || -> io::Result<()> {
                if !header.is_empty() {
                    writer_f.write_all(&header)?;
                }
                while let Ok(frame) = rx.recv() {
                    let payload_len = frame.len().saturating_sub(4);
                    let res = writer_f.write_all(&frame);
                    queued_w.fetch_sub(payload_len, Ordering::AcqRel);
                    res?;
                }
                Ok(())
            })?;
        Ok(Self {
            stream,
            f: Some(f),
            tx: Some(tx),
            queued,
            writer: Some(writer),
            aborted: false,
            digest,
            diff_ids,
        })
    }

    fn abort(&mut self) {
        use std::os::fd::AsRawFd;
        self.aborted = true;
        self.tx = None;
        if let Some(f) = self.f.take() {
            // SAFETY: `f` is an owned socket descriptor still open at this point.
            unsafe { libc::shutdown(f.as_raw_fd(), libc::SHUT_RDWR) };
        }
        self.stream = None;
    }
}

impl Drop for UnpackSink {
    fn drop(&mut self) {
        if self.tx.is_some() {
            self.abort();
        }
    }
}

impl std::io::Write for UnpackSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use std::sync::atomic::Ordering;
        if buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(u32::MAX as usize);
        if self.aborted {
            return Ok(n);
        }
        let prev = self.queued.fetch_add(n, Ordering::AcqRel);
        if prev.saturating_add(n) > UNPACK_QUEUE_BYTES {
            self.queued.fetch_sub(n, Ordering::AcqRel);
            self.abort();
            return Ok(n);
        }
        let mut frame = Vec::with_capacity(4 + n);
        frame.extend_from_slice(&(n as u32).to_le_bytes());
        frame.extend_from_slice(&buf[..n]);
        let sent = self
            .tx
            .as_ref()
            .is_some_and(|tx| tx.try_send(frame).is_ok());
        if !sent {
            self.queued.fetch_sub(n, Ordering::AcqRel);
            self.abort();
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl kiri_image::registry::LayerSink for UnpackSink {
    fn finish(mut self: Box<Self>, diff_id: &str) {
        use std::io::{BufRead, Write};
        if self.aborted {
            crate::diag::warn!(
                "a pulled layer was not unpacked on the way; it is sent at first use",
                layer = self.digest,
                error = "stream stalled"
            );
            return;
        }
        self.tx = None;
        let writer_res = match self.writer.take() {
            Some(h) => h
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("unpack writer panicked"))),
            None => Ok(()),
        };
        let result = writer_res.and_then(|()| {
            let f = self.f.as_mut().ok_or_else(|| io::Error::other("unpack stream closed"))?;
            f.write_all(&0u32.to_le_bytes())?;
            let frame = super::api::guest_frame(f)?;
            match kiri_proto::decode(&frame) {
                Ok(kiri_proto::Msg::CopyDone) => {}
                Ok(kiri_proto::Msg::Error(m)) => return Err(io::Error::other(m.to_owned())),
                other => return Err(io::Error::other(format!("unexpected answer: {other:?}"))),
            }
            let mut line = String::new();
            let mut r = io::BufReader::new(&*f);
            r.read_line(&mut line)?;
            drop(r);
            let line = line.trim_end();
            // The unpacked tar must be the one the config names.
            let known = self.diff_ids.get(&self.digest);
            let keep = unpack_matches(line, diff_id, known.as_deref());
            f.write_all(if keep { b"y" } else { b"n" })?;
            let frame = super::api::guest_frame(f)?;
            let answer = kiri_proto::decode(&frame);
            if keep && line != "present" {
                // Computed by the guest from the blob's bytes as they came.
                self.diff_ids.record(&self.digest, line);
            }
            match answer {
                Ok(kiri_proto::Msg::CopyDone) if keep => Ok(()),
                Ok(kiri_proto::Msg::Error(m)) => Err(io::Error::other(m.to_owned())),
                _ if !keep && line == "present" => Err(io::Error::other(format!("the guest had the layer already; that it unpacks to {diff_id}, as the image's config says, is not known here"))),
                _ if !keep => Err(io::Error::other(format!("unpacks to {line}, the image's config says {diff_id}"))),
                other => Err(io::Error::other(format!("unexpected answer: {other:?}"))),
            }
        });
        if let Err(e) = result {
            crate::diag::warn!(
                "a pulled layer was not unpacked on the way; it is sent at first use",
                layer = self.digest,
                error = e
            );
        }
    }
}

/// Where a Linux host's guest (the agent, a process of this machine) keeps
/// its containers (kiri-init's data folder).
#[cfg(target_os = "linux")]
const LINUX_GUEST_CONTAINERS: &str = "/var/lib/kiri/containers";

/// Every build step's container id starts with this.
pub const STEP_ID_PREFIX: &str = "step-";

/// What a running build step reports.
pub enum StepEvent {
    Output(Stream, Vec<u8>),
    Exited { code: i32, oom: bool },
}

/// The network a build step runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepNetwork {
    /// The default bridge, as `docker run` without `--network`.
    Bridge,
    None,
    Host,
}

/// A build step to run: argv, env, user and working directory resolved,
/// its root the layers given (blob digest, media type), top first.
pub struct StepSpec<'a> {
    pub id: &'a str,
    pub layers: &'a [(String, String)],
    pub argv: &'a [String],
    pub env: &'a [String],
    pub cwd: &'a str,
    pub user: &'a str,
    pub hostname: &'a str,
    pub network: StepNetwork,
    /// Guest mount lines (`source\ttarget\tflags`, see kiri-init
    /// `stepmounts` for a step's own flags).
    pub mounts: &'a [String],
    /// Layers the mounts read (blob digest, media type), sent to the guest
    /// with the root's.
    pub mount_layers: &'a [(String, String)],
    /// Guest host-option lines (`rlimit` only, for `--ulimit`).
    pub opts: &'a [String],
    /// `RUN --security=insecure` with its entitlement: a privileged step.
    pub privileged: bool,
}

/// Set while the daemon shuts down: exits then are not restarts.
static SHUTTING_DOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// What a request that would boot the VM is told, if anything: a Stop
/// says so, and wins; a shutdown says to try again.
fn boot_refusal(stopped: bool, shutting_down: bool) -> Option<&'static str> {
    if stopped {
        Some(STOPPED)
    } else if shutting_down {
        Some(SHUTTING)
    } else {
        None
    }
}

/// `docker stop`'s default wait, when neither the request nor the container sets one.
pub const DEFAULT_STOP_TIMEOUT: i64 = 10;

/// A stop timeout in seconds as a wait; negative means as long as it takes.
pub fn stop_wait(secs: i64) -> Duration {
    if secs < 0 {
        Duration::from_secs(365 * 86_400)
    } else {
        Duration::from_secs(secs as u64)
    }
}

/// One network's DNS names for a renamed container: (bridge, IPv4 key, IPv6,
/// whether the network has IPv4 addresses, names).
type RenamedDns = (String, [u8; 4], Option<[u8; 16]>, bool, Vec<String>);

/// The names a `DnsRename` carries: each once (the guest's DNS names are
/// lowercase), none empty, in order (the container's name first) and no
/// more than the frame takes (`kiri_proto::MAX_DNS_NAMES`).
fn rename_names(names: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    names
        .into_iter()
        .filter(|n| !n.is_empty() && seen.insert(n.to_ascii_lowercase()))
        .take(kiri_proto::MAX_DNS_NAMES)
        .collect()
}

/// An operation's hold on the VM ([`Engine::hold_awake`]). While any hold
/// exists, the VM does not sleep as idle.
#[must_use = "the VM is held awake only while the hold is kept"]
pub struct AwakeHold<'a>(&'a Engine);

impl Drop for AwakeHold<'_> {
    fn drop(&mut self) {
        self.0.touch();
        self.0
            .awake_holds
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl std::fmt::Debug for AwakeHold<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AwakeHold")
    }
}

pub enum CopyTransport {
    Vm(kiri_vmm::VsockStream),
    #[cfg(test)]
    Test(std::os::fd::OwnedFd),
}

/// A guest `COPY_PORT` session together with the hold that keeps the VM awake
/// until the caller finishes streaming over it.
pub struct CopyStream<'a> {
    transport: CopyTransport,
    _awake: AwakeHold<'a>,
}

impl std::fmt::Debug for CopyStream<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CopyStream")
    }
}

impl CopyStream<'_> {
    pub fn try_clone_file(&self) -> io::Result<std::fs::File> {
        let fd = match &self.transport {
            CopyTransport::Vm(s) => s.fd.try_clone()?,
            #[cfg(test)]
            CopyTransport::Test(fd) => fd.try_clone()?,
        };
        Ok(std::fs::File::from(fd))
    }
}

#[cfg(test)]
type CreateLayerFixture = Box<dyn Fn(&Engine) -> io::Result<()> + Send + Sync>;

#[cfg(test)]
type CopyFixture =
    Box<dyn Fn(&Engine, u8, &str, &str, u32) -> Result<std::os::fd::OwnedFd, Error> + Send + Sync>;

pub struct Engine {
    pub volumes: Mutex<super::volumes::Volumes>,
    /// The VM, while it is awake. It sleeps (powers off, freeing all its
    /// memory) when idle, and boots again on the next request.
    link: Mutex<Option<Arc<VmLink>>>,
    /// Serialises retirement and boot without blocking access to the link.
    waking: Mutex<()>,
    #[cfg(test)]
    boot_attempts: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    /// Test seam: when armed, the next `start` succeeds (status -> Running)
    /// without a VM. Never set in production builds.
    fake_start_success_until_test: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    /// Test seam (CRI lifecycle): when armed, a stop/remove of a
    /// fake-started container records its exit immediately instead of
    /// waiting for a guest exit event that will never come. Never set in
    /// production builds.
    fake_exit_on_stop_until_test: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    create_layer_fixture: OnceLock<CreateLayerFixture>,
    #[cfg(test)]
    copy_fixture: OnceLock<CopyFixture>,
    /// Unix seconds of the last API request; drives the idle sleep.
    last_activity: std::sync::atomic::AtomicU64,
    /// Operations in progress that hold the VM awake ([`Engine::hold_awake`]).
    awake_holds: std::sync::atomic::AtomicUsize,
    /// Set while the VM is being put to sleep, so its stop is not an error.
    sleeping: std::sync::atomic::AtomicBool,
    /// Stopped from the window: the VM stays off, whatever asks for it
    /// (a build, a docker command, a share), until Start. Unlike the idle
    /// sleep, which the next request wakes. Kept across engine restarts by
    /// a file in the state dir (`stopped`).
    stopped: std::sync::atomic::AtomicBool,
    pub store: Store,
    pub networks: Mutex<Networks>,
    /// Bounded CRI attach sessions admitted (M2.10.1): permits held
    /// for a session's whole lifetime — subscription, relay and
    /// command workers, runner teardown — not merely while its
    /// Engine registration exists. See `AttachPermit`.
    bounded_attach_permits: Arc<std::sync::atomic::AtomicUsize>,
    /// Subscription-ID allocator for bounded attaches (M2.10.2):
    /// Engine-owned and monotonic, so IDs are unique across
    /// containers and never reused for the Engine's lifetime.
    /// Removing a container never resets it.
    bounded_attach_sub_ids: AttachSubIds,
    state: Mutex<State>,
    changed: Condvar,
    /// Serialises sending layers, so two creates of a new image don't send
    /// the same layers twice.
    layers: Mutex<()>,
    records: PathBuf,
    /// Serialises writes of `containers.json`. Taken before the engine's
    /// state lock, never while holding it.
    saving: Mutex<()>,
    /// Wakes the thread that syncs `containers.json` to disk after a save
    /// (`start_syncer`); none once `shutdown` has stopped it.
    syncer: Mutex<Option<Sender<()>>>,
    /// Syncs of `containers.json` the syncer thread has made.
    syncer_syncs: Arc<std::sync::atomic::AtomicU64>,
    /// Why the container list may be missing containers, found by `load`
    /// (or by a save that kept a copy later): what `docker info` warns
    /// about. While any of it holds nothing is deleted for not being in the
    /// list (see [`Damage`]).
    records_damage: Mutex<Damage>,
    /// Length and hash of what is on disk as `containers.json` as far as
    /// this engine knows (what it read at start, then what it wrote), kept
    /// only while the list may be damaged: a save then keeps a file it did
    /// not write as a copy before replacing it (`keep_foreign_copy`).
    on_disk: Mutex<Option<(usize, u64)>>,
    /// The damaged list's bytes while no copy of them could be kept: `save`
    /// keeps them aside first, and replaces nothing until it could.
    pending_copy: Mutex<Option<Vec<u8>>>,
    me: OnceLock<Weak<Engine>>,
    /// Containers that come back on Start: the ones whose restart policy
    /// would have started them when the daemon came up, held because Kiri
    /// was stopped (Start starts them) or because the VM did not boot
    /// (`retry_held` tries it again), and the ones Stop (or the VM's sleep on
    /// request) stopped, which `always` and `unless-stopped` bring back.
    held_restarts: Mutex<Vec<String>>,
    /// Taken by Stop (`sleep_now`) for its whole run and by `start_held`
    /// while it starts held containers. A Stop during a Start waits for the
    /// one container being started, then stops it with the rest, and the
    /// ones not started yet stay held; a Start during a Stop starts them
    /// once the Stop is done.
    power: Mutex<()>,
    /// Set while `sleep_now` stops containers: those exits are the engine's,
    /// not ends the restart policy answers (Start brings them back).
    parking: std::sync::atomic::AtomicBool,
    /// Memory ceiling and the balloon's current target, in bytes. The
    /// ceiling is read again at each boot, so Settings applies on restart.
    ceiling: std::sync::atomic::AtomicU64,
    /// CPUs the running VM has.
    cpus: std::sync::atomic::AtomicUsize,
    /// Data disk capacity in GiB the running VM booted with (macOS).
    disk_gb: std::sync::atomic::AtomicU64,
    /// Set on macOS when a guest operation reports `/var/lib/kiri` read-only;
    /// cleared when a fresh VM boots.
    guest_storage_ro: std::sync::atomic::AtomicBool,
    /// Swap in MiB the running VM booted with (macOS).
    swap_mib: std::sync::atomic::AtomicU64,
    /// Whether the running macOS VM booted with `VZNATNetworkDeviceAttachment`.
    shared_nat: std::sync::atomic::AtomicBool,
    /// Whether the running macOS VM dynamically adjusts its memory balloon
    /// (`KIRI_NO_BALLOON`, else `vm.json`'s `balloon`, else `true`).
    balloon_enabled: std::sync::atomic::AtomicBool,
    /// Optional minimum memory floor in bytes (`vm.json`'s `memory_min_mib`,
    /// clamped to `0..=ceiling`).
    memory_min: std::sync::atomic::AtomicU64,
    /// Monotonic count of guest `Event::Pressure` notifications so the balloon
    /// loop refreshes its shrink cooldown even when `target == ceiling`.
    pressure_events: std::sync::atomic::AtomicU64,
    memory_target: Mutex<u64>,
    /// What the guest last used, in bytes (0 while asleep): the balloon's
    /// measure, without the pages the balloon itself holds.
    memory_used: std::sync::atomic::AtomicU64,
    /// The guest's last MemAvailable from /proc/meminfo, in KiB (0 while
    /// asleep): the figure behind a memory kill's log line.
    mem_available_kib: std::sync::atomic::AtomicU64,
    /// How starved of memory the guest is: PSI "full avg10" in hundredths
    /// of a percent (0 while asleep), and processes killed for memory since it booted.
    memory_stall: std::sync::atomic::AtomicU64,
    oom_kills: std::sync::atomic::AtomicU64,
    /// How busy the VM was over the last couple of seconds, in hundredths of a
    /// percent of all its CPUs (0 while asleep).
    cpu_permyriad: std::sync::atomic::AtomicU32,
    /// `docker events`: recent ones for `--since`, and who is listening.
    events: Mutex<Events>,
    /// The op under which each container is being stopped (a restartvm, a
    /// recreate, `kiri k8s set`), so its exit is attributed to that
    /// operation instead of a memory kill. Cleared on exit, destroy, restart
    /// or VM loss.
    stopping_ops: Mutex<HashMap<String, String>>,
    /// Kubernetes LoadBalancer services published on the Mac's localhost:
    /// (port, protocol) → its forward.
    k8s_lb: Mutex<HashMap<(u16, String), super::ports::Forwards>>,
    /// The cluster's pod and service ranges routed to the node, in which VM
    /// (its link's address) and through which node address.
    k8s_routes: Mutex<Option<(usize, [u8; 4])>>,
    /// Shares of Kubernetes services and pods: the Mac port → its forward
    /// to a cluster address. They go when the cluster does.
    k8s_fwd: Mutex<HashMap<u16, super::ports::Forwards>>,
    /// Each image's config Labels by config digest, for `docker images` and
    /// `system df`, so a listing does not read every config from disk.
    /// Configs are content-addressed, so an entry never goes stale; entries
    /// of images no longer stored are dropped on the next listing.
    image_labels: Mutex<HashMap<String, serde_json::Value>>,
    /// The running VM's uplink status for `/info` and `kiri diag report` (#435).
    uplink: Mutex<serde_json::Value>,
    /// Persisted and short-TTL cached volume byte sizes (`GET /kiri/volumes/sizes`
    /// and `<state_dir>/volume-sizes.json`), tracking volumes dirtied since the
    /// last guest disk measurement while leaving `GET /system/df` live.
    volume_sizes_cache: Mutex<VolumeSizesCache>,
    /// The checkpoint artifact registry under the store root (M2.21):
    /// one shared instance for the daemon's life, so artifact leases
    /// taken by a restore are the same leases `delete` consults.
    checkpoint_registry: Arc<super::cri::checkpoint_registry::CheckpointRegistry>,
    /// Whether the privileged checkpoint-restore administrative API is
    /// enabled (M2.21). Parsed once at boot from
    /// `KIRI_CHECKPOINT_RESTORE`; disabled by default. An atomic
    /// only so tests can flip it per engine (the `#[cfg(test)]` seam).
    checkpoint_restore_enabled: std::sync::atomic::AtomicBool,
}

/// Whether checkpoint restore is enabled for this daemon process:
/// `KIRI_CHECKPOINT_RESTORE=1` (or `true`), read once at
/// [`Engine::boot`], never per request.
fn checkpoint_restore_enabled() -> bool {
    matches!(
        std::env::var("KIRI_CHECKPOINT_RESTORE").as_deref(),
        Ok("1") | Ok("true")
    )
}

struct VolumeSizesCache {
    path: PathBuf,
    generation: u64,
    measured_at: Option<std::time::Instant>,
    sizes: HashMap<String, u64>,
    dirty: HashSet<String>,
}

pub(super) struct VolumeSizesSnapshot {
    pub generation: u64,
    pub fresh_ttl: bool,
    pub sizes: HashMap<String, u64>,
    pub dirty: HashSet<String>,
}

impl VolumeSizesCache {
    fn load(root: &std::path::Path, current: &[super::volumes::Volume]) -> VolumeSizesCache {
        let path = root.join("volume-sizes.json");
        let mut sizes: HashMap<String, u64> = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_default(),
            Err(_) => HashMap::new(),
        };
        sizes.retain(|k, _| current.iter().any(|v| v.name == *k && v.options.is_empty()));
        VolumeSizesCache {
            path,
            generation: 0,
            measured_at: None,
            sizes,
            dirty: HashSet::new(),
        }
    }

    fn save(&self) {
        if let Ok(json) = serde_json::to_vec(&self.sizes) {
            let tmp = self.path.with_extension("json.tmp");
            if let Err(e) =
                std::fs::write(&tmp, json).and_then(|()| std::fs::rename(&tmp, &self.path))
            {
                crate::diag::error!("saving volume sizes failed", error = e);
            }
        }
    }
}

/// k3s's pod and service ranges, which `kiri k8s` leaves at their defaults.
pub const K8S_RANGES: [([u8; 4], u8); 2] = [([10, 42, 0, 0], 16), ([10, 43, 0, 0], 16)];

/// Whether an address is in the cluster's pod or service range.
pub fn in_k8s_ranges(ip: [u8; 4]) -> bool {
    K8S_RANGES.iter().any(|(net, bits)| {
        let mask = u32::MAX << (32 - *bits as u32);
        u32::from_be_bytes(ip) & mask == u32::from_be_bytes(*net)
    })
}

/// Events kept for `docker events --since`.
const RECENT_EVENTS: usize = 512;
/// Events queued for a slow listener before it starts missing some.
const EVENT_QUEUE: usize = 256;

#[derive(Default)]
struct Events {
    recent: VecDeque<serde_json::Value>,
    listeners: Vec<std::sync::mpsc::SyncSender<serde_json::Value>>,
}

/// Diagnostic classification for a container exit (`Engine::classify_exit`).
#[derive(Debug, PartialEq, Eq)]
enum ExitLog {
    MemoryKill {
        name: String,
        exit_code: i32,
        mem_available_mib: u64,
        psi_full_avg10: u64,
        /// `(target_mib, ceiling_mib)` on macOS after balloon relief; `None` on
        /// Linux hosts, which have no balloon.
        balloon: Option<(u64, u64)>,
    },
    OpStop {
        kind: String,
        name: String,
        exit_code: i32,
        op: String,
    },
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Engine")
    }
}

#[derive(Debug)]
pub enum Error {
    NotFound(String),
    Conflict(String),
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

fn ns(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// A container the VM's crash stopped, that its restart policy brings back
/// as soon as a new VM is up (`recover_vm`).
fn recover_after_vm_loss(c: &Container) -> bool {
    c.vm_stopped
        && c.restart_pending
        && c.status == Status::Exited
        && !c.stopped_by_user
        && !c.spec.auto_remove
        && matches!(c.spec.restart.name.as_str(), "always" | "unless-stopped")
}

fn from_ns(n: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_nanos(n)
}

impl Engine {
    /// Boots the guest, loads saved containers and restarts the ones whose
    /// restart policy says so.
    pub fn boot(store: Store) -> io::Result<Arc<Engine>> {
        let records = store.root().join("containers.json");
        let ceiling = memory_ceiling();
        let networks = Mutex::new(Networks::load(store.root())?);
        let loaded_volumes = super::volumes::Volumes::load(store.root())?;
        let volume_sizes_cache =
            Mutex::new(VolumeSizesCache::load(store.root(), loaded_volumes.all()));
        let volumes = Mutex::new(loaded_volumes);
        let checkpoint_registry = Arc::new(
            super::cri::checkpoint_registry::CheckpointRegistry::open(store.root())
                .map_err(io::Error::other)?,
        );
        let engine = Arc::new(Engine {
            volumes,
            link: Mutex::new(None),
            waking: Mutex::new(()),
            #[cfg(test)]
            boot_attempts: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            fake_start_success_until_test: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fake_exit_on_stop_until_test: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            create_layer_fixture: OnceLock::new(),
            #[cfg(test)]
            copy_fixture: OnceLock::new(),
            last_activity: std::sync::atomic::AtomicU64::new(now_secs()),
            awake_holds: std::sync::atomic::AtomicUsize::new(0),
            sleeping: std::sync::atomic::AtomicBool::new(false),
            stopped: std::sync::atomic::AtomicBool::new(
                stopped_marker().is_some_and(|f| f.exists()),
            ),
            networks,
            bounded_attach_permits: Arc::default(),
            bounded_attach_sub_ids: AttachSubIds::new(),
            store,
            state: Mutex::default(),
            changed: Condvar::new(),
            layers: Mutex::new(()),
            records,
            saving: Mutex::new(()),
            records_damage: Mutex::new(Damage::default()),
            pending_copy: Mutex::new(None),
            on_disk: Mutex::new(None),
            syncer: Mutex::new(None),
            syncer_syncs: Arc::default(),
            me: OnceLock::new(),
            held_restarts: Mutex::new(Vec::new()),
            power: Mutex::new(()),
            parking: std::sync::atomic::AtomicBool::new(false),
            ceiling: std::sync::atomic::AtomicU64::new(ceiling),
            cpus: std::sync::atomic::AtomicUsize::new(vm_cpus()),
            disk_gb: std::sync::atomic::AtomicU64::new(vm_disk_gb()),
            guest_storage_ro: std::sync::atomic::AtomicBool::new(false),
            swap_mib: std::sync::atomic::AtomicU64::new(vm_swap_mib()),
            shared_nat: std::sync::atomic::AtomicBool::new(shared_nat()),
            balloon_enabled: std::sync::atomic::AtomicBool::new(balloon_enabled()),
            memory_min: std::sync::atomic::AtomicU64::new(memory_min_bytes(ceiling)),
            pressure_events: std::sync::atomic::AtomicU64::new(0),
            memory_target: Mutex::new(ceiling),
            memory_used: std::sync::atomic::AtomicU64::new(0),
            mem_available_kib: std::sync::atomic::AtomicU64::new(0),
            memory_stall: std::sync::atomic::AtomicU64::new(0),
            oom_kills: std::sync::atomic::AtomicU64::new(0),
            cpu_permyriad: std::sync::atomic::AtomicU32::new(0),
            events: Mutex::new(Events::default()),
            stopping_ops: Mutex::new(HashMap::new()),
            k8s_lb: Mutex::new(HashMap::new()),
            k8s_routes: Mutex::new(None),
            k8s_fwd: Mutex::new(HashMap::new()),
            image_labels: Mutex::new(HashMap::new()),
            uplink: Mutex::new(serde_json::Value::Null),
            volume_sizes_cache,
            checkpoint_registry,
            checkpoint_restore_enabled: std::sync::atomic::AtomicBool::new(checkpoint_restore_enabled()),
        });
        let _ = engine.me.set(Arc::downgrade(&engine));
        engine.start_syncer();
        engine.load()?;
        engine.start_balloon();
        engine.start_cpu_meter();
        engine.start_sleeper();
        engine.start_clock();
        engine.start_k8s_lb();
        #[cfg(target_os = "macos")]
        super::watch::start(Arc::downgrade(&engine));
        #[cfg(target_os = "linux")]
        engine.clean_left_steps();
        Ok(engine)
    }

    /// On a Linux host the guest is started only for the first container,
    /// and its start is what clears a killed engine's leftovers (its sweep,
    /// then `Retain`). Build steps a killed daemon left behind (their
    /// folders, mounts and cgroups) would then stay until a container ran:
    /// when there are any, the guest is started now, in the background.
    /// Only with the native builder in use: switched off, start-up does
    /// what it did before the builder (a step's leftovers then go with the
    /// guest's own sweep, at the first container).
    #[cfg(target_os = "linux")]
    fn clean_left_steps(self: &Arc<Self>) {
        if !self.store.native_checks() {
            return;
        }
        let left = std::fs::read_dir(LINUX_GUEST_CONTAINERS)
            .map(|d| {
                d.flatten()
                    .any(|e| e.file_name().to_string_lossy().starts_with(STEP_ID_PREFIX))
            })
            .unwrap_or(false);
        if !left {
            return;
        }
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new()
            .name("kiri-clean-steps".into())
            .spawn(move || {
                if let Some(engine) = me.upgrade() {
                    let _ = engine.vm();
                }
            });
    }

    /// Why the container list may be missing containers, for `docker info`.
    pub fn records_damage(&self) -> Vec<String> {
        self.records_damage
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .message(&self.records)
            .into_iter()
            .collect()
    }

    /// Actionable error when Kiri's storage filesystem is mounted read-only
    /// (`ST_RDONLY`, `ro`, or ext4 `emergency_ro`, #768).
    pub fn storage_readonly(&self) -> Option<String> {
        #[cfg(target_os = "macos")]
        if self
            .guest_storage_ro
            .load(std::sync::atomic::Ordering::Acquire)
        {
            let root = self.store.root();
            return Some(super::rofs::macos_readonly_message(
                root,
                super::rofs::host_free_bytes(root),
            ));
        }
        #[cfg(not(target_os = "macos"))]
        let _ = &self.guest_storage_ro;
        super::rofs::check_daemon_storage(Some(self.store.root()))
    }

    fn map_guest_rofs_io(&self, err: io::Error, layer_store_op: bool) -> io::Error {
        #[cfg(target_os = "macos")]
        {
            let (err, matched) =
                super::rofs::rewrite_macos_guest_error(self.store.root(), err, layer_store_op);
            if matched {
                self.guest_storage_ro
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            err
        }
        #[cfg(target_os = "linux")]
        {
            super::rofs::rewrite_linux_guest_error(err, layer_store_op)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = layer_store_op;
            err
        }
    }

    /// Whether Kiri's Linux volumes directory sits on ZFS (#607).
    pub fn storage_zfs(&self) -> bool {
        super::rofs::is_daemon_storage_zfs(Some(self.store.root()))
    }

    /// What the agent found wrong with a Linux host, for `docker info`
    /// (`VmLink::host_warnings`), a read-only storage filesystem, or a Mac VM
    /// uplink fallback failure.
    pub fn host_warnings(&self) -> Vec<String> {
        let mut out: Vec<String> = self.storage_readonly().into_iter().collect();
        out.extend(
            self.awake()
                .map(|vm| vm.host_warnings())
                .unwrap_or_default(),
        );
        if let Some(w) = self.uplink.lock().unwrap_or_else(|e| e.into_inner())["warning"].as_str() {
            out.push(w.to_owned());
        }
        out
    }

    /// Publishes the build image mirror's port to a running Linux host agent.
    pub fn write_mirror_port(&self, port: u16) {
        if let Some(vm) = self.awake() {
            vm.write_mirror_port(port);
        }
    }

    /// The running VM's uplink status for `/info` and `kiri diag report`.
    pub fn uplink_info(&self) -> serde_json::Value {
        self.uplink
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Waits up to 2 s for macOS `bootpd` to lease `eth0` in the VM; if DHCP
    /// does not answer (e.g. another app bound UDP port 67), configures the
    /// VM's uplink directly from the Mac's `vmnet` bridge (#435).
    #[cfg(target_os = "macos")]
    fn ensure_uplink(&self, vm: &VmLink) {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok((ip, gw)) = vm.uplink() {
                *self.uplink.lock().unwrap_or_else(|e| e.into_inner()) = serde_json::json!({
                    "mode": "dhcp",
                    "ip": std::net::Ipv4Addr::from(ip).to_string(),
                    "gateway": std::net::Ipv4Addr::from(gw).to_string(),
                });
                return;
            }
            if vm.is_disconnected() {
                return;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(Duration::from_millis(100)));
        }
        let udp67 = super::vmnet::udp67_holder();
        let status = match super::vmnet::discover_uplink(self.store.root()).and_then(|(b, ip)| {
            vm.set_uplink(ip, b.prefix, b.gateway, b.gateway)
                .map(|()| (b, ip))
                .map_err(|e| e.to_string())
        }) {
            Ok((b, addr)) => {
                let (ip, gw) = (
                    format!("{}/{}", std::net::Ipv4Addr::from(addr), b.prefix),
                    std::net::Ipv4Addr::from(b.gateway).to_string(),
                );
                crate::diag::warn!(
                    "VM DHCP did not answer; configured VM uplink directly from Mac",
                    bridge = b.name,
                    ip = ip,
                    gateway = gw,
                    dns = gw,
                    udp67 = udp67.as_deref().unwrap_or("none visible")
                );
                serde_json::json!({"mode": "static-fallback", "bridge": b.name, "ip": ip, "gateway": gw, "dns": gw, "udp67": udp67})
            }
            Err(reason) => {
                crate::diag::warn!(
                    "VM DHCP did not answer and static uplink fallback failed",
                    error = reason,
                    udp67 = udp67.as_deref().unwrap_or("none visible")
                );
                let holder = udp67
                    .as_deref()
                    .map(|h| format!(" (UDP port 67 held by {h})"))
                    .unwrap_or_default();
                let warning = format!(
                    "VM has no IPv4 uplink: DHCP did not answer and static fallback failed: {reason}{holder}"
                );
                serde_json::json!({"mode": "fallback-failed", "reason": reason, "udp67": udp67, "warning": warning})
            }
        };
        *self.uplink.lock().unwrap_or_else(|e| e.into_inner()) = status;
    }

    /// Why unpacked layers may belong to images the image list lost, for
    /// `docker info`.
    pub fn image_damage(&self) -> Option<String> {
        image_damage_message(&self.store.index_damage(), self.store.root())
    }

    /// Whether nothing is deleted for not being in the container list.
    fn keeps_everything(&self) -> bool {
        self.records_damage
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .any()
    }

    /// Why something must not be removed now that is removed for being
    /// unused by every listed container (a prune, or a removal by name
    /// without force, which the window sends for "Delete"): the list may be
    /// missing containers that use it. `what` says what was not done, so
    /// the text is true for the request it answers; the rest is the
    /// `docker info` message. A forced removal is the person's call.
    pub fn refusal(&self, what: &str) -> Option<String> {
        let m = self
            .records_damage
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .message(&self.records)?;
        Some(format!("{what}. {m}"))
    }

    /// The containers whose folders the guest keeps at boot, everything
    /// else on its disk being deleted; `None` when it must delete nothing
    /// (the list may be missing containers).
    fn guest_keeps(&self) -> Option<Vec<String>> {
        (!self.keeps_everything()).then(|| self.lock().containers.keys().cloned().collect())
    }

    /// The running VM, booting it first if it is asleep (about 0.1 s).
    pub fn vm(&self) -> io::Result<Arc<VmLink>> {
        self.vm_inner(false)
    }

    fn vm_inner(&self, recovery: bool) -> io::Result<Arc<VmLink>> {
        let waking = self.waking.lock().unwrap_or_else(|e| e.into_inner());
        let old = self.link.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(vm) = old.as_ref().filter(|vm| !vm.is_lost()) {
            return Ok(vm.clone());
        }
        if let Some(why) = self.boot_refused() {
            return Err(io::Error::other(why));
        }
        if recovery {
            let mut st = self.lock();
            if !st.containers.values().any(recover_after_vm_loss)
                || st
                    .vm_recovery_at
                    .is_some_and(|at| at > std::time::Instant::now())
            {
                // A deferred boot is still pending recovery work.
                st.vm_recovery_generation = st.vm_recovery_generation.saturating_add(1);
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "VM recovery is backing off",
                ));
            }
        }
        if let Some(vm) = old
            && let Err(e) = vm.retire()
        {
            let mut st = self.lock();
            let delay = restart_backoff(st.vm_crashes.saturating_sub(1));
            st.vm_recovery_at = st
                .containers
                .values()
                .any(recover_after_vm_loss)
                .then(|| std::time::Instant::now() + delay);
            drop(st);
            self.recover_vm();
            return Err(e);
        }
        // Retained old links are inert; successful retirement has released
        // their VM and completed cleanup before the replacement opens disk.
        *self.link.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(why) = self.boot_refused() {
            return Err(io::Error::other(why));
        }
        if recovery && !self.lock().containers.values().any(recover_after_vm_loss) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "VM recovery was canceled",
            ));
        }
        let (ceiling, cpus, disk_cfg, shared_nat, balloon, swap) = (
            memory_ceiling(),
            vm_cpus(),
            vm_disk_gb_config(),
            shared_nat(),
            balloon_enabled(),
            vm_swap_mib(),
        );
        let memory_min = memory_min_bytes(ceiling);
        self.ceiling
            .store(ceiling, std::sync::atomic::Ordering::Relaxed);
        self.cpus.store(cpus, std::sync::atomic::Ordering::Relaxed);
        self.swap_mib
            .store(swap, std::sync::atomic::Ordering::Relaxed);
        self.shared_nat
            .store(shared_nat, std::sync::atomic::Ordering::Relaxed);
        self.balloon_enabled
            .store(balloon, std::sync::atomic::Ordering::Relaxed);
        self.memory_min
            .store(memory_min, std::sync::atomic::Ordering::Relaxed);
        super::ports::set_shared_nat_active(Some(shared_nat));
        let t0 = std::time::Instant::now();
        #[cfg(test)]
        self.boot_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let guest = crate::guest::Guest::boot(&crate::guest::BootOptions {
            data_disk: true,
            console_log: crate::diag::console::path().ok(),
            memory_mib: Some(ceiling >> 20),
            cpus: Some(cpus),
            disk_gb: disk_cfg,
            shared_nat: Some(shared_nat),
            swap_mib: Some(swap),
            ..Default::default()
        })
        .map_err(|e| {
            let e = self.map_guest_rofs_io(e, false);
            match self.storage_readonly() {
                Some(ro) => io::Error::new(e.kind(), ro),
                None => e,
            }
        })
        .inspect_err(|e| {
            super::ports::set_shared_nat_active(None);
            crate::diag::error!("VM did not boot", error = e);
        })?;
        self.guest_storage_ro
            .store(false, std::sync::atomic::Ordering::Release);
        self.disk_gb.store(
            crate::guest::disk::current_gb(),
            std::sync::atomic::Ordering::Relaxed,
        );
        let (vm, conn) = guest.into_parts();
        let me = self.me.get().cloned().unwrap_or_default();
        let vm = Arc::new(VmLink::new(vm, conn, move |ev| {
            if let Some(engine) = me.upgrade() {
                engine.on_event(ev);
            }
        })?);
        // host.docker.internal: the guest dials back for each connection.
        vm.listen(
            super::ports::HOST_BOUND_PORT,
            Box::new(super::ports::serve_host_bound),
        )?;
        if !super::ports::host_loopback() {
            crate::diag::info!(
                "containers don't reach this Mac's loopback through host.docker.internal (KIRI_HOST_LOOPBACK=off)"
            );
        }
        // Outbound container TCP to VPN tunnel routes or under host egress.
        vm.listen(
            kiri_proto::EGRESS_TCP_PORT,
            Box::new(super::ports::serve_egress),
        )?;
        // SSH agent forwarding, for containers that mount /run/host-services/ssh-auth.sock.
        vm.listen(
            super::ports::SSH_AGENT_PORT,
            Box::new(super::ports::serve_ssh_agent),
        )?;
        // A build step's `RUN --mount=type=ssh`: relayed to the agent the
        // build's client hands over (buildssh.rs).
        vm.listen(
            super::buildssh::BUILD_SSH_PORT,
            Box::new(super::buildssh::serve_step),
        )?;
        // The engine's API, for containers that mount /var/run/docker.sock
        // (a Linux host's containers mount the daemon's socket itself).
        if cfg!(target_os = "macos") {
            let engine = self.me.get().cloned().unwrap_or_default();
            vm.listen(
                super::ports::ENGINE_API_PORT,
                Box::new(move |s| super::ports::serve_engine_api(s, engine.clone())),
            )?;
        }
        // Container lookups the VM's gateway resolver fails, asked of the
        // Mac's own (VM only: a Linux host's agent asks the host's itself).
        if cfg!(target_os = "macos") {
            vm.listen(
                kiri_proto::DNS_RELAY_PORT,
                Box::new(super::dns::serve_relay),
            )?;
        }
        // The VM's own NAT subnet, which the host egress dialer must refuse
        // (VM only). Without a lease yet the default subnet still covers it,
        // and publishing a port learns it again. Skipped when shared NAT is
        // disabled (no `VZNATNetworkDeviceAttachment` / `eth0`).
        if cfg!(target_os = "macos") && shared_nat {
            match vm.uplink() {
                Ok((_ip, gateway)) => {
                    super::ports::set_vm_subnet(gateway, super::ports::VM_UPLINK_PREFIX)
                }
                Err(e) => crate::diag::debug!("VM uplink not known yet", error = e),
            }
        }
        super::ports::sync_egress_routes(&vm);
        // Everything else on the guest's disk belongs to containers that are
        // gone, unless the container list was damaged: then a container
        // missing from it may still be someone's, and so may the layers only
        // it uses (its image may have been removed since).
        let keep = self.guest_keeps();
        match &keep {
            Some(keep) => vm.retain(keep)?,
            None => crate::diag::warn!(
                "kept every container's files and layers: the container list was damaged"
            ),
        }
        // And every unpacked layer no image or container uses. Skipped if
        // the image list can't be read, rather than deleting everything, and
        // while a damaged copy of it is kept: images cut from the list may
        // still be someone's (#440).
        if let Some(layers) = self.retained_layers() {
            vm.retain_layers(&layers)?;
        }
        *self.memory_target.lock().unwrap_or_else(|e| e.into_inner()) = ceiling;
        self.sleeping
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.lock().vm_booted_at = Some(std::time::Instant::now());
        #[cfg(target_os = "macos")]
        if shared_nat {
            self.ensure_uplink(&vm);
        } else {
            *self.uplink.lock().unwrap_or_else(|e| e.into_inner()) =
                serde_json::json!({"mode": "host-egress"});
        }
        *self.link.lock().unwrap_or_else(|e| e.into_inner()) = Some(vm.clone());
        crate::diag::info!(
            "VM booted",
            ms = t0.elapsed().as_millis(),
            cpus = cpus,
            memory_mib = ceiling >> 20,
            shared_nat = shared_nat
        );
        drop(waking);
        self.recover_vm();
        Ok(vm)
    }

    /// The VM if it is awake; never boots it.
    fn awake(&self) -> Option<Arc<VmLink>> {
        self.link
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|vm| !vm.is_disconnected())
            .cloned()
    }

    fn vm_restart_candidates(&self) -> Vec<String> {
        let st = self.lock();
        let mut ids: Vec<String> = st
            .containers
            .values()
            .filter(|c| recover_after_vm_loss(c))
            .map(|c| c.id.clone())
            .collect();
        ids.sort_by_key(|id| st.containers.get(id).is_some_and(joins_others));
        ids
    }

    fn recover_vm(&self) {
        let Some(me) = self.me.get().and_then(Weak::upgrade) else {
            return;
        };
        let mut st = self.lock();
        if self.is_stopped()
            || SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst)
            || !st.containers.values().any(recover_after_vm_loss)
        {
            return;
        }
        st.vm_recovery_generation = st.vm_recovery_generation.saturating_add(1);
        if st.vm_recovery_running {
            return;
        }
        st.vm_recovery_running = true;
        drop(st);
        // vm() also serves start requests. Recover on another thread so
        // it cannot recursively start the caller's own container.
        let worker = std::thread::Builder::new()
            .name("kiri-vm-recovery".into())
            .spawn(move || me.run_vm_recovery());
        if let Err(e) = worker {
            self.lock().vm_recovery_running = false;
            crate::diag::error!("VM recovery worker did not start", error = e);
        }
    }

    fn run_vm_recovery(&self) {
        // VMs that did not boot in a row: each waits twice as long, from
        // 1.6 s to a minute, as retry_held does when the daemon comes up.
        let mut boot_failures = 0u32;
        loop {
            let mut st = self.lock();
            if self.is_stopped()
                || SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst)
                || !st.containers.values().any(recover_after_vm_loss)
            {
                st.vm_recovery_running = false;
                return;
            }
            let delay = st.vm_recovery_at.map_or(Duration::ZERO, |at| {
                at.saturating_duration_since(std::time::Instant::now())
            });
            if !delay.is_zero() {
                drop(
                    self.changed
                        .wait_timeout(st, delay)
                        .unwrap_or_else(|e| e.into_inner()),
                );
                continue;
            }
            let generation = st.vm_recovery_generation;
            drop(st);
            let mut failed = false;
            for id in self.vm_restart_candidates() {
                if self.lock().vm_recovery_generation != generation {
                    break;
                }
                if SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst) || self.is_stopped() {
                    break;
                }
                // As start_held: a Stop meanwhile waits for this one start,
                // then stops it with the rest, and holds what is left.
                let started = {
                    let _power = self.power.lock().unwrap_or_else(|e| e.into_inner());
                    self.start_inner(&id, Start::VmRecovery)
                };
                if let Err(e) = started {
                    failed = true;
                    if !matches!(&e, Error::Io(e) if e.kind() == io::ErrorKind::WouldBlock) {
                        crate::diag::warn!(
                            "container did not restart after VM stop",
                            id = &id[..12],
                            error = format!("{e:?}")
                        );
                    }
                    if self.awake().is_none() {
                        break;
                    }
                }
            }
            let mut st = self.lock();
            // A new loss or a successful request-driven boot leaves this
            // worker a retry (the generation moved on).
            if failed && st.vm_recovery_generation == generation {
                if self.awake().is_none() {
                    // No VM came up: try again later, not only on the next
                    // request, or `always` containers stay down.
                    boot_failures = boot_failures.saturating_add(1);
                    st.vm_recovery_at = Some(
                        std::time::Instant::now()
                            + restart_backoff(boot_failures.saturating_add(3)),
                    );
                    continue;
                }
                st.vm_recovery_running = false;
                return;
            }
            if !failed {
                boot_failures = 0;
            }
        }
    }

    pub fn touch(&self) {
        self.last_activity
            .store(now_secs(), std::sync::atomic::Ordering::Relaxed);
    }

    /// Holds the VM awake during work that can outlast the idle timeout
    /// without a running container, exec or build step (for example, a
    /// native build between steps or a create waiting on the first layer
    /// unpack). Dropping the hold counts as activity.
    pub fn hold_awake(&self) -> AwakeHold<'_> {
        self.awake_holds
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.touch();
        AwakeHold(self)
    }

    /// What keeps the VM awake however long it has been quiet: an explicit
    /// hold, a build step or an attached USB device.
    fn awake_needed(&self, st: &State) -> bool {
        self.awake_holds.load(std::sync::atomic::Ordering::SeqCst) > 0
            || !st.steps.is_empty()
            || usb_attached()
    }

    /// Powers the VM off after `KIRI_IDLE_SECS` (default 60; 0 = never)
    /// with no running containers or execs and no API requests. A VM that
    /// boots in a tenth of a second can afford to sleep, and sleeping is the
    /// one thing that gives all its memory back to macOS: Apple's balloon
    /// device takes pages from the guest but does not release them.
    /// Runs a command in a running container and collects its output.
    pub fn exec_capture(&self, key: &str, argv: &[&str]) -> Result<(i32, String), Error> {
        let config = ExecConfig {
            console_size: None,
            argv: argv.iter().map(|a| (*a).to_owned()).collect(),
            env: Vec::new(),
            cwd: "/".into(),
            user: String::new(),
            tty: false,
            stdin: false,
            privileged: false,
            internal: true,
        };
        let id = self.exec_create(key, config)?;
        let (_, rx) = match self.exec_start(&id) {
            Ok(v) => v,
            Err(e) => {
                self.forget_exec(&id);
                return Err(e);
            }
        };
        let mut out = Vec::new();
        for (_, data) in rx {
            out.extend_from_slice(&data);
        }
        let code = self
            .with_exec(&id, |e| e.exit_code.unwrap_or(-1))
            .unwrap_or(-1);
        self.forget_exec(&id);
        Ok((code, String::from_utf8_lossy(&out).into_owned()))
    }

    /// `kiri k8s`: every LoadBalancer service gets its port on the Mac's
    /// localhost, as OrbStack and Docker Desktop do. k3s's service load
    /// balancer already serves the port on the node, so a forward to the
    /// node container is all it takes. Reconciled once on cluster start and
    /// then driven by a single `kubectl get svc -A --watch-only` stream so an
    /// idle cluster never spawns periodic `/bin/k3s` processes (#989).
    fn start_k8s_lb(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        // `kiri k8s set --lan on` puts them on every interface; a change rebinds them.
        let mut bound_on = String::new();
        let _ = std::thread::Builder::new()
            .name("kiri-k8s-lb".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(3));
                    let Some(engine) = me.upgrade() else { return };
                    let node = engine
                        .lock()
                        .containers
                        .values()
                        .find(|c| c.status == Status::Running && is_k8s_node(c))
                        .map(|c| (c.id.clone(), c.ip));
                    let Some((id, Some(ip))) = node else {
                        engine.clear_k8s_lb();
                        continue;
                    };
                    if !engine.reconcile_k8s_lb(&id, ip, &mut bound_on) {
                        continue;
                    }
                    let watch_cfg = ExecConfig {
                        console_size: None,
                        argv: [
                            "kubectl",
                            "get",
                            "svc",
                            "-A",
                            "--watch-only",
                            "--no-headers",
                        ]
                        .map(String::from)
                        .to_vec(),
                        env: Vec::new(),
                        cwd: "/".into(),
                        user: String::new(),
                        tty: false,
                        stdin: false,
                        privileged: false,
                        internal: true,
                    };
                    let Ok(watch_id) = engine.exec_create(&id, watch_cfg) else {
                        continue;
                    };
                    let Ok((_, rx)) = engine.exec_start(&watch_id) else {
                        engine.lock().execs.remove(&watch_id);
                        continue;
                    };
                    loop {
                        match rx.recv_timeout(Duration::from_secs(5)) {
                            Ok(_) => {
                                // Coalesce bursts of service updates into a single reconciliation.
                                while rx.recv_timeout(Duration::from_millis(150)).is_ok() {}
                                let Some(engine) = me.upgrade() else { return };
                                let still_up = engine.lock().containers.get(&id).is_some_and(|c| {
                                    c.status == Status::Running && c.ip == Some(ip)
                                });
                                if !still_up {
                                    engine.clear_k8s_lb();
                                    break;
                                }
                                let _ = engine.reconcile_k8s_lb(&id, ip, &mut bound_on);
                            }
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                                let Some(engine) = me.upgrade() else { return };
                                let still_up = engine.lock().containers.get(&id).is_some_and(|c| {
                                    c.status == Status::Running && c.ip == Some(ip)
                                });
                                if !still_up {
                                    engine.clear_k8s_lb();
                                    break;
                                }
                                let want_ip = if crate::k8s::config().lan {
                                    "0.0.0.0"
                                } else {
                                    "127.0.0.1"
                                };
                                if bound_on != want_ip {
                                    let _ = engine.reconcile_k8s_lb(&id, ip, &mut bound_on);
                                }
                            }
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    if let Some(engine) = me.upgrade() {
                        engine.lock().execs.remove(&watch_id);
                    } else {
                        return;
                    }
                }
            });
    }

    fn clear_k8s_lb(&self) {
        self.k8s_lb
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.k8s_fwd
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if let Some((_, via)) = self
            .k8s_routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            && let Some(vm) = self.awake()
        {
            for (net, bits) in K8S_RANGES {
                let _ = vm.route(net, bits, via, false);
            }
        }
    }

    fn reconcile_k8s_lb(&self, id: &str, ip: [u8; 4], bound_on: &mut String) -> bool {
        self.route_k8s(ip);
        let query = r#"jsonpath={range .items[?(@.spec.type=="LoadBalancer")]}{range .spec.ports[*]}{.port}/{.protocol} {end}{end}"#;
        let Ok((0, out)) = self.exec_capture(
            id,
            &[
                "timeout", "-s", "KILL", "20", "kubectl", "get", "svc", "-A", "-o", query,
            ],
        ) else {
            return false;
        };
        let wanted: Vec<(u16, String)> = out
            .split_whitespace()
            .filter_map(|p| {
                let (port, proto) = p.split_once('/')?;
                Some((port.parse().ok()?, proto.to_ascii_lowercase()))
            })
            .collect();
        let Some(vm) = self.awake() else { return false };
        let host_ip = if crate::k8s::config().lan {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };
        let mut lb = self.k8s_lb.lock().unwrap_or_else(|e| e.into_inner());
        if vm.is_disconnected() {
            return false;
        }
        if bound_on != host_ip {
            lb.clear();
            *bound_on = host_ip.to_owned();
        }
        lb.retain(|k, _| wanted.contains(k));
        for (port, proto) in wanted {
            if lb.contains_key(&(port, proto.clone())) {
                continue;
            }
            let b = super::ports::Binding {
                container_port: port,
                proto: proto.clone(),
                host_ip: host_ip.into(),
                host_port: port,
            };
            match super::ports::start(vm.clone(), &format!("lb-{port}-{proto}"), &[b], ip, None) {
                Ok(fw) => {
                    crate::diag::info!(
                        "Kubernetes service published",
                        at = format!("{host_ip}:{port}/{proto}")
                    );
                    lb.insert((port, proto), fw);
                }
                Err(e) => crate::diag::warn!(
                    "Kubernetes service port not published",
                    port = format!("{port}/{proto}"),
                    error = e
                ),
            }
        }
        true
    }

    /// Routes the cluster's pod and service ranges to the node, so the
    /// relay can reach a ClusterIP or a pod as it reaches a container: the
    /// node's kube-proxy takes it from there. Again after the VM wakes (a new
    /// VM has none) or the node's address changes.
    fn route_k8s(&self, node: [u8; 4]) {
        let Some(vm) = self.awake() else { return };
        let key = (Arc::as_ptr(&vm) as usize, node);
        let mut routes = self.k8s_routes.lock().unwrap_or_else(|e| e.into_inner());
        if *routes == Some(key) {
            return;
        }
        match K8S_RANGES
            .iter()
            .try_for_each(|(net, bits)| vm.route(*net, *bits, node, true))
        {
            Ok(()) => *routes = Some(key),
            // An older guest can't; shares of services just can't connect.
            Err(e) => {
                if routes.is_none() {
                    crate::diag::warn!(
                        "Kubernetes ranges not routed; sharing a service needs a newer guest",
                        error = e
                    );
                }
                *routes = Some((0, node));
            }
        }
    }

    /// Kiri's own: a port on the Mac's loopback that reaches `ip:port` in
    /// the cluster (a service's ClusterIP or a pod), for sharing it.
    pub fn k8s_forward(&self, ip: [u8; 4], port: u16) -> Result<u16, Error> {
        if !in_k8s_ranges(ip) || port == 0 {
            return Err(Error::BadRequest(
                "not an address in the Kubernetes cluster".into(),
            ));
        }
        let node = self
            .lock()
            .containers
            .values()
            .find(|c| c.status == Status::Running && is_k8s_node(c))
            .and_then(|c| c.ip);
        let Some(node) = node else {
            return Err(Error::Conflict("Kubernetes isn't running".into()));
        };
        self.route_k8s(node);
        let vm = self.vm()?;
        let b = super::ports::Binding {
            container_port: port,
            proto: "tcp".into(),
            host_ip: "127.0.0.1".into(),
            host_port: 0,
        };
        let fw = super::ports::start(vm.clone(), &format!("k8s-share-{port}"), &[b], ip, None)?;
        let mac = fw.bound.first().map(|(_, _, p)| *p).unwrap_or(0);
        crate::diag::info!(
            "Kubernetes address forwarded for sharing",
            to = format!("{}:{port}", std::net::Ipv4Addr::from(ip)),
            at = format!("127.0.0.1:{mac}")
        );
        let mut forwards = self.k8s_fwd.lock().unwrap_or_else(|e| e.into_inner());
        if vm.is_disconnected() {
            drop(forwards);
            return Err(Error::Io(io::Error::other("the VM stopped")));
        }
        forwards.insert(mac, fw);
        Ok(mac)
    }

    /// Closes a forward `k8s_forward` opened.
    pub fn k8s_unforward(&self, mac: u16) {
        self.k8s_fwd
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&mac);
    }

    fn start_sleeper(self: &Arc<Self>) {
        let idle: u64 = std::env::var("KIRI_IDLE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60);
        if idle == 0 {
            return;
        }
        let builder_idle: u64 = std::env::var("KIRI_BUILDER_IDLE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300);
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new()
            .name("kiri-sleeper".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    let Some(engine) = me.upgrade() else { return };
                    let quiet_for = now_secs().saturating_sub(
                        engine
                            .last_activity
                            .load(std::sync::atomic::Ordering::Relaxed),
                    );
                    // BuildKit containers (buildx's docker-container driver) run until
                    // paused, which keeps the VM's state without using CPU. Between
                    // builds they are paused; the next build resumes them.
                    let idle_builders: Vec<String> = {
                        let st = engine.lock();
                        let building = st.execs.values().any(|e| e.running);
                        let running: Vec<&Container> = st
                            .containers
                            .values()
                            .filter(|c| c.status == Status::Running)
                            .collect();
                        if !building
                            && quiet_for >= builder_idle
                            && !running.is_empty()
                            && running.iter().all(|c| is_builder(c))
                        {
                            running
                                .iter()
                                .filter(|c| !c.paused)
                                .map(|c| c.id.clone())
                                .collect()
                        } else {
                            Vec::new()
                        }
                    };
                    for id in &idle_builders {
                        if engine.pause_idle_builder(id).is_ok() {
                            crate::diag::info!(
                                "paused an idle BuildKit container; the next build resumes it",
                                id = &id[..12]
                            );
                        }
                    }
                    // A paused BuildKit container is no reason to stay awake.
                    let (busy, parked) = {
                        let st = engine.lock();
                        let parked: Vec<String> = st
                            .containers
                            .values()
                            .filter(|c| c.status == Status::Running && c.paused && is_builder(c))
                            .map(|c| c.id.clone())
                            .collect();
                        let busy =
                            st.containers.values().any(|c| {
                                c.status == Status::Running && !(c.paused && is_builder(c))
                            }) || st.execs.values().any(|e| e.running)
                                || engine.awake_needed(&st);
                        (busy, parked)
                    };
                    let quiet = quiet_for >= idle;
                    if busy || !quiet {
                        continue;
                    }
                    // Paused, they would keep the VM up for good: stopped before it
                    // sleeps, as they were before pausing; the next build starts them.
                    for id in &parked {
                        if let Err(e) = engine.stop(id, Duration::from_secs(10)) {
                            crate::diag::warn!(
                                "paused BuildKit container did not stop",
                                id = &id[..12],
                                error = format!("{e:?}")
                            );
                        }
                    }
                    if engine.sleep_if_idle() {
                        crate::diag::info!(
                            "VM asleep: idle; the next request wakes it",
                            idle_s = idle
                        );
                    }
                }
            });
    }

    /// Powers the VM off if nothing runs in it. True if it went to sleep.
    fn sleep_if_idle(&self) -> bool {
        let _waking = self.waking.lock().unwrap_or_else(|e| e.into_inner());
        // Check under the lock: a request may have woken it.
        let idle = {
            let st = self.lock();
            !st.containers.values().any(|c| c.status == Status::Running) && !self.awake_needed(&st)
        };
        // Not `link.take().filter(..)`: that takes the VM first and drops it
        // when busy, which powers it off under whatever just started.
        if !idle {
            return false;
        }
        let Some(vm) = self.link.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return false;
        };
        if self.volume_list().iter().any(|v| v.options.is_empty())
            && let Some(lines) = vm.usage(Duration::from_secs(15))
        {
            self.cache_volume_sizes(None, super::ops::parse_volume_usage(&lines));
        }
        self.sleeping
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.memory_used
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.mem_available_kib
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.memory_stall
            .store(0, std::sync::atomic::Ordering::Relaxed);
        vm.shutdown();
        // Let the guest flush its disk and power off before the VM is dropped.
        if let Err(e) = vm.retire() {
            self.sleeping
                .store(false, std::sync::atomic::Ordering::SeqCst);
            crate::diag::warn!("the VM did not finish stopping", error = e);
            return false;
        }
        *self.link.lock().unwrap_or_else(|e| e.into_inner()) = None;
        true
    }

    /// The window's Stop: Kiri off until Start. Marked stopped first, so
    /// nothing that comes in meanwhile boots it again; then every container
    /// stops and the VM powers off.
    pub fn stop_all(&self) -> Result<(), Error> {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(f) = stopped_marker() {
            let _ = std::fs::write(f, b"");
        }
        crate::diag::info!("Kiri stopped: the VM stays off until Start");
        self.sleep_now()
    }

    /// Start: no longer stopped (the VM boots on the next request, or now
    /// for `/kiri/wake`).
    pub fn unstop(&self) {
        if self
            .stopped
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            crate::diag::info!("Kiri started");
        }
        if let Some(f) = stopped_marker() {
            let _ = std::fs::remove_file(f);
        }
        // What the daemon would have restarted when it came up, had Kiri
        // not been stopped then. Off this thread: the caller boots the VM.
        if let Some(me) = self.me.get().and_then(Weak::upgrade) {
            std::thread::spawn(move || me.start_held());
        }
    }

    /// Settings → Storage, before the data folder is copied: every container
    /// stopped and the VM off, as for a Stop, but without the file that
    /// keeps a Stop across restarts; nothing boots the VM again until
    /// `resume_after_move`. The container list is written and synced, so
    /// the copy has it as it stands. Returns the containers that were
    /// running, and whether Kiri was stopped already.
    pub fn park_for_move(&self) -> Result<(Vec<String>, bool), Error> {
        let running = self.each(|c| (c.status == Status::Running).then(|| c.id.clone()));
        let was_stopped = self.stopped.swap(true, std::sync::atomic::Ordering::SeqCst);
        if let Err(e) = self.sleep_now() {
            self.resume_after_move(was_stopped, running);
            return Err(e);
        }
        self.save();
        self.sync_records();
        Ok((running, was_stopped))
    }

    /// A move that did not finish: Kiri carries on where it was, and the
    /// containers that were running start again, held ones first (in the
    /// order that starts joined containers after the ones they join).
    pub fn resume_after_move(&self, was_stopped: bool, running: Vec<String>) {
        if was_stopped {
            return;
        }
        self.stopped
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let mut ids =
            std::mem::take(&mut *self.held_restarts.lock().unwrap_or_else(|e| e.into_inner()));
        for id in running {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        if let Some(me) = self.me.get().and_then(Weak::upgrade) {
            std::thread::spawn(move || me.start_again(&ids));
        }
    }

    /// Starts `ids` that aren't running: after a move, the containers that
    /// ran before it (a restart policy may have started some already).
    pub fn start_again(&self, ids: &[String]) {
        for id in ids {
            let running = self
                .lock()
                .containers
                .get(id)
                .is_some_and(|c| c.status == Status::Running);
            if running {
                continue;
            }
            if let Err(e) = self.start(id) {
                crate::diag::warn!(
                    "container did not start again after the move",
                    id = &id[..id.len().min(12)],
                    error = format!("{e:?}")
                );
            }
        }
    }

    /// Starts the held containers (`held_restarts`), one at a time, each
    /// taken from the list as it starts: Start, or `retry_held` once the VM
    /// boots. A Stop meanwhile ends it: the rest stay held for the next
    /// Start, and the one being started is stopped with the others.
    fn start_held(&self) {
        let _power = self.power.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.is_stopped() || SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            let id = {
                let mut held = self.held_restarts.lock().unwrap_or_else(|e| e.into_inner());
                if held.is_empty() {
                    return;
                }
                held.remove(0)
            };
            if let Err(e) = self.start_inner(&id, Start::Held) {
                // Stopped before it reached the VM: still held, as if not taken.
                let rehold = self.is_stopped() && {
                    let mut st = self.lock();
                    let c = st
                        .containers
                        .get_mut(&id)
                        .filter(|c| c.status != Status::Running);
                    c.map(|c| c.restart_pending = true).is_some()
                };
                if rehold {
                    self.held_restarts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(0, id);
                    return;
                }
                crate::diag::warn!(
                    "container did not restart",
                    id = &id[..12],
                    error = format!("{e:?}")
                );
            }
        }
    }

    /// The VM did not boot when the daemon came up, and containers wait for
    /// it. Tries again after 10 s, then twice as long each time, up to every
    /// 5 minutes: what launchd and systemd did by starting a daemon that
    /// exited, without the exits. Ends when the containers have started, when
    /// Start took them, or when Kiri is stopped (then Start starts them).
    fn retry_held(&self) {
        let Some(me) = self.me.get().and_then(Weak::upgrade) else {
            return;
        };
        std::thread::spawn(move || {
            let mut delay = Duration::from_secs(10);
            loop {
                std::thread::sleep(delay);
                let none = me
                    .held_restarts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_empty();
                if none
                    || me.is_stopped()
                    || SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst)
                {
                    return;
                }
                if me.vm().is_ok() {
                    return me.start_held();
                }
                delay = (delay * 2).min(Duration::from_secs(300));
            }
        });
    }

    /// Kiri is stopped, parking the VM or shutting down: every one of
    /// them is set before the running containers are signalled.
    fn halting(&self) -> bool {
        self.is_stopped()
            || self.parking.load(std::sync::atomic::Ordering::SeqCst)
            || SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Why the VM may not boot now: Kiri stopped (STOPPED), or the daemon
    /// shutting down (SHUTTING). Only a Stop says to press Start.
    fn boot_refused(&self) -> Option<&'static str> {
        boot_refusal(
            self.is_stopped(),
            SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    /// Stop every container, then let the VM sleep (it wakes on the next
    /// request). The window's Stop is stop_all; restarting the VM is this,
    /// then Start. Neither is a stop by the user, as stopping Docker's daemon
    /// isn't: the containers that `always` and `unless-stopped` keep running
    /// are held, and Start (`unstop`) brings them back; a `docker stop` of
    /// one meanwhile cancels that, as it cancels any pending restart.
    pub fn sleep_now(&self) -> Result<(), Error> {
        // After a Start's restarts that are under way: what they started is
        // stopped here too.
        let _power = self.power.lock().unwrap_or_else(|e| e.into_inner());
        let mut held =
            std::mem::take(&mut *self.held_restarts.lock().unwrap_or_else(|e| e.into_inner()));
        {
            let mut st = self.lock();
            for c in st.containers.values_mut() {
                if (c.status == Status::Running || c.restart_pending) && comes_back(c) {
                    c.restart_pending = true;
                    if !held.contains(&c.id) {
                        held.push(c.id.clone());
                    }
                }
            }
            held.sort_by_key(|id| st.containers.get(id).is_some_and(joins_others));
        }
        *self.held_restarts.lock().unwrap_or_else(|e| e.into_inner()) = held;
        let running = self.each(|c| (c.status == Status::Running).then(|| c.id.clone()));
        // All at once, as for a daemon shutdown, each with its own stop
        // signal and timeout: seven `sleep 1d`s take one timeout, not seven.
        if let Some(vm) = self.awake().filter(|_| !running.is_empty()) {
            self.parking
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let left = self.stop_together(&vm, &running, Stopping::Engine);
            self.parking
                .store(false, std::sync::atomic::Ordering::SeqCst);
            if let Some(id) = left.first() {
                return Err(Error::Io(io::Error::other(format!(
                    "cannot stop container: {}: it did not exit after SIGKILL",
                    &id[..12]
                ))));
            }
        }
        // Passed-through USB devices go back to the Mac, as containers stop.
        detach_usb();
        if self.sleep_if_idle() {
            crate::diag::info!("VM stopped on request");
        }
        Ok(())
    }

    fn ceiling(&self) -> u64 {
        self.ceiling.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CPUs the VM has (or will boot with).
    pub fn cpus(&self) -> usize {
        self.cpus.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Data disk capacity in GiB the VM has (or will boot with).
    pub fn disk_gb(&self) -> u64 {
        self.disk_gb.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Swap in MiB the VM has (or will boot with).
    pub fn swap_mib(&self) -> u64 {
        self.swap_mib.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the running macOS VM booted with `VZNATNetworkDeviceAttachment`.
    #[allow(dead_code)]
    pub fn shared_nat(&self) -> bool {
        self.shared_nat.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The Mac folders and files that running containers bind-mount, as
    /// the Mac keeps them (the guest sees them under /mnt/mac). Excludes the
    /// `kiri-k8s` node container (`dev.kiri.k8s`), which mounts `/Users` and
    /// `/Volumes` whole for pod `hostPath` access and would otherwise attach a
    /// 50 ms `FSEvents` stream across the entire Mac filesystem (#989).
    #[cfg(target_os = "macos")]
    pub fn mac_bind_sources(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .lock()
            .containers
            .values()
            .filter(|c| watches_host_binds(c))
            .flat_map(|c| c.spec.mounts.iter())
            .filter_map(|m| {
                m.split('\t')
                    .next()?
                    .strip_prefix("/mnt/mac")
                    .filter(|p| p.starts_with('/'))
                    .map(str::to_owned)
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Active published port bindings across all running containers, for
    /// `kiri-win`'s Windows UDP and host-IP port forwarder (`/kiri/win-ports`).
    pub fn published_ports(&self) -> Vec<super::ports::PublishedPort> {
        let st = self.lock();
        let mut out = Vec::new();
        for c in st.containers.values() {
            if c.status != Status::Running {
                continue;
            }
            let Some(fw) = &c.forwards else { continue };
            for (b, host_ip, host_port) in &fw.bound {
                out.push(super::ports::PublishedPort {
                    proto: b.proto.clone(),
                    host_ip: host_ip.clone(),
                    host_port: *host_port,
                });
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// The WSL drive bind sources (`/mnt/<drive>` or `/mnt/<drive>/...`) of
    /// running containers, under `automount_root` (e.g. `/mnt/`). Excludes the
    /// `kiri-k8s` node container (`dev.kiri.k8s`), which mounts `/mnt` whole.
    pub fn wsl_bind_sources(&self, automount_root: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .lock()
            .containers
            .values()
            .filter(|c| watches_host_binds(c))
            .flat_map(|c| c.spec.mounts.iter())
            .filter_map(|m| {
                let src = m.split('\t').next()?;
                super::binds::is_wsl_drive_path(src, automount_root, true).then(|| src.to_owned())
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Forwards host file-change lines (`OP\tPATH`) to the running agent
    /// without waking a sleeping or stopped VM/agent.
    pub fn send_fs_events(&self, lines: &[String]) {
        if lines.is_empty() {
            return;
        }
        if let Some(vm) = self.awake() {
            for chunk in lines.chunks(512) {
                let _ = vm.fs_events(chunk);
            }
        }
    }

    /// The VM's link while it runs, without waking it.
    pub fn awake_link(&self) -> Option<Arc<VmLink>> {
        self.awake()
    }

    /// Snapshot of persisted + cached volume disk usage, TTL freshness, dirty
    /// set, and generation counter.
    pub(super) fn volume_sizes_snapshot(&self, ttl: Duration) -> VolumeSizesSnapshot {
        let c = self
            .volume_sizes_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        VolumeSizesSnapshot {
            generation: c.generation,
            fresh_ttl: c.measured_at.is_some_and(|at| at.elapsed() < ttl),
            sizes: c.sizes.clone(),
            dirty: c.dirty.clone(),
        }
    }

    /// Stores freshly measured volume sizes and persists `<state_dir>/volume-sizes.json`.
    /// When `expected_gen` is `Some(g)`, skips writing if invalidated since `g`.
    pub(super) fn cache_volume_sizes(
        &self,
        expected_gen: Option<u64>,
        du_volumes: HashMap<String, u64>,
    ) {
        let volumes = self.volume_list();
        let mut c = self
            .volume_sizes_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if expected_gen.is_some_and(|g| g != c.generation) {
            return;
        }
        let mut next = HashMap::with_capacity(volumes.len());
        for v in &volumes {
            if v.options.is_empty() {
                next.insert(
                    v.name.clone(),
                    du_volumes.get(&v.name).copied().unwrap_or(0),
                );
            }
        }
        c.measured_at = Some(std::time::Instant::now());
        c.sizes = next;
        c.dirty.clear();
        c.save();
    }

    /// Initializes a newly created local volume's persisted size to `0` (unless
    /// already measured) while bumping generation so an earlier in-flight scan
    /// cannot clobber it.
    fn record_new_volume(&self, v: &super::volumes::Volume) {
        let mut c = self
            .volume_sizes_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.generation = c.generation.wrapping_add(1);
        c.measured_at = None;
        c.dirty.remove(&v.name);
        if v.options.is_empty() {
            c.sizes.entry(v.name.clone()).or_insert(0);
            c.save();
        }
    }

    /// Removes a deleted volume from the persisted size map and bumps generation.
    fn forget_volume_size(&self, name: &str) {
        let mut c = self
            .volume_sizes_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.generation = c.generation.wrapping_add(1);
        c.measured_at = None;
        c.dirty.remove(name);
        if c.sizes.remove(name).is_some() {
            c.save();
        }
    }

    /// Marks mounted local volumes dirty when a container using them starts,
    /// exits, is removed, or receives `docker cp` writes.
    pub(super) fn mark_volumes_dirty<'a>(&self, names: impl IntoIterator<Item = &'a String>) {
        let names: Vec<String> = names.into_iter().cloned().collect();
        if names.is_empty() {
            return;
        }
        let local_set: HashSet<String> = self
            .volume_list()
            .into_iter()
            .filter(|v| v.options.is_empty())
            .map(|v| v.name)
            .collect();
        let mut c = self
            .volume_sizes_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut any = false;
        for name in names {
            if local_set.contains(&name) {
                c.dirty.insert(name);
                any = true;
            }
        }
        if any {
            c.generation = c.generation.wrapping_add(1);
            c.measured_at = None;
        }
    }

    #[cfg(test)]
    pub(super) fn set_volume_sizes_cache_at(
        &self,
        at: std::time::Instant,
        du_volumes: HashMap<String, u64>,
    ) {
        let volumes = self.volume_list();
        let mut c = self
            .volume_sizes_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut next = HashMap::with_capacity(volumes.len());
        for v in &volumes {
            if v.options.is_empty() {
                next.insert(
                    v.name.clone(),
                    du_volumes.get(&v.name).copied().unwrap_or(0),
                );
            }
        }
        c.measured_at = Some(at);
        c.sizes = next;
        c.dirty.clear();
        c.save();
    }

    /// Queries `(in_use, capacity)` of the guest data disk while the VM is
    /// awake without waking a sleeping VM.
    #[cfg(target_os = "macos")]
    pub fn disk_usage_if_awake(&self) -> Option<(u64, u64)> {
        self.awake()?.disk_usage().ok()
    }

    /// Wakes the VM if asleep and runs an online `FITRIM` on the guest data
    /// disk without stopping containers. Returns `(trimmed, in_use, capacity)`.
    #[cfg(target_os = "macos")]
    pub fn trim_disk(&self) -> io::Result<(u64, u64, u64)> {
        let _awake = self.hold_awake();
        self.vm()?
            .trim_disk()
            .map_err(|e| self.map_guest_rofs_io(e, false))
    }

    /// Whether the VM is running right now.
    pub fn is_awake(&self) -> bool {
        self.awake().is_some()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Restores saved containers. Ones that were running when the daemon
    /// stopped are recorded as exited, as Docker does without live restore.
    fn load(&self) -> io::Result<()> {
        let records = read_records(&self.records)?;
        let keep_everything = records.damage.any();
        *self
            .records_damage
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = records.damage;
        *self.pending_copy.lock().unwrap_or_else(|e| e.into_inner()) = records.pending_copy;
        *self.on_disk.lock().unwrap_or_else(|e| e.into_inner()) =
            records.on_disk.filter(|_| keep_everything);
        let saved = records.saved;
        let now = SystemTime::now();
        let mut restart = Vec::new();
        {
            let mut st = self.lock();
            for s in saved {
                let was_running = s.status == Status::Running;
                // Checkpoint-restore reconciliation (M2.21): an intent
                // still in flight when the daemon stopped cannot be
                // resumed safely — the agent sees the link close (its
                // guardian kills an in-flight restore; a committed
                // `Process` does not survive the agent's exit either),
                // and a fresh daemon must never silently re-run the
                // restore. Fail closed: retain the record as Degraded
                // for the operator to inspect/remove.
                let mut restore = s.restore;
                if let Some(intent) = restore.as_mut() {
                    let code = match intent.phase {
                        RestorePhase::Reserved
                        | RestorePhase::Preparing
                        | RestorePhase::Restoring => {
                            Some("checkpoint_restore_daemon_restarted")
                        }
                        RestorePhase::AgentCommitted => {
                            Some("checkpoint_restore_daemon_died_after_agent_commit")
                        }
                        _ => None,
                    };
                    if let Some(code) = code {
                        crate::diag::warn!(
                            "checkpoint restore intent needs reconciliation after daemon restart",
                            container = &s.id[..12.min(s.id.len())],
                            phase = intent.phase.as_str(),
                            code = code,
                        );
                        intent.phase = RestorePhase::Degraded;
                        intent.degraded = true;
                        intent.error_code = code.to_string();
                    }
                }
                let mut c = Container {
                    lifecycle: Arc::new(Mutex::new(0)),
                    names_sync: Arc::default(),
                    start_gate: Arc::default(),
                    id: s.id.clone(),
                    name: s.name,
                    layers: s.layers,
                    created: from_ns(s.created_ns),
                    status: if was_running {
                        Status::Exited
                    } else {
                        s.status
                    },
                    started: s.started_ns.map(from_ns),
                    finished: if was_running {
                        Some(now)
                    } else {
                        s.finished_ns.map(from_ns)
                    },
                    exit_code: if was_running { 255 } else { s.exit_code },
                    oom_killed: !was_running && s.oom_killed,
                    vm_stopped: was_running || s.vm_stopped,
                    stopped_by_user: s.stopped_by_user,
                    restart_count: s.restart_count,
                    restart_pending: false,
                    exits: 0,
                    size: None,
                    ip: None,
                    pid: 0,
                    forwards: None,
                    live: false,
                    early_input: Vec::new(),
                    early_close: false,
                    start_owed: false,
                    paused: false,
                    extra_ips: Vec::new(),
                    first_if: None,
                    extra_ifs: Vec::new(),
                    ip6: None,
                    extra_ip6s: Vec::new(),
                    log: Arc::new(Mutex::new(
                        super::logfile::Log::new(
                            super::logfile::dir(self.store.root(), &s.id),
                            &s.spec.log_config,
                        )
                        .with_cri_path(&s.spec.cri_log_path),
                    )),
                    attached: Vec::new(),
                    bounded_attached: Vec::new(),
                    checkpoint_gate: None,
                    checkpoint_attach_activity: Arc::default(),
                    restore,
                    spec: s.spec,
                };
                if let Some(mut health) = s.health {
                    // Its monitor stopped with the daemon; Docker reports that as unhealthy.
                    if was_running {
                        health.status = super::health::UNHEALTHY.into();
                    }
                    st.health.insert(
                        c.id.clone(),
                        HealthRun {
                            health,
                            epoch: 0,
                            monitoring: false,
                        },
                    );
                }
                super::selinux::reserve_container_labels(
                    &c.spec.process_label,
                    &c.spec.mount_label,
                );
                // A restore intent that was never Published never comes
                // back by restart policy (M2.21): only a Published
                // restored container gets normal semantics, and then a
                // policy start is a fresh start from its Spec, not a
                // resumption of the checkpoint.
                if comes_back(&c)
                    && c.restore
                        .as_ref()
                        .is_none_or(|i| i.phase == RestorePhase::Published)
                {
                    // Pending until it starts, also while held: a stop in the meantime cancels it.
                    c.restart_pending = true;
                    restart.push(c.id.clone());
                }
                st.containers.insert(s.id, c);
            }
            // Logs of containers that are gone (`--rm` ones are never saved).
            // Not while the list may be missing some (`keep_everything`).
            if keep_everything {
                crate::diag::warn!("kept every container's logs: the container list was damaged");
            } else if let Ok(dirs) = std::fs::read_dir(self.store.root().join("containers")) {
                for d in dirs.flatten() {
                    if !d
                        .file_name()
                        .to_str()
                        .is_some_and(|n| st.containers.contains_key(n))
                    {
                        let _ = std::fs::remove_dir_all(d.path());
                    }
                }
            }
            // Containers that join another's network or link to others start
            // after those, as Docker orders them.
            restart.sort_by_key(|id| st.containers.get(id).is_some_and(joins_others));
            drop(st);
            // Boot now only when containers restart; otherwise the engine
            // starts asleep (Ready · Sleeping) and the first request boots
            // the VM in about 0.1 s. Every boot tells the guest which
            // stopped containers to keep (vm()).
            if self.is_stopped() {
                // Stopped (the window's Stop, kept across restarts): the
                // daemon still comes up, so Start has something to talk to
                // and launchd has nothing to start again and again.
                *self.held_restarts.lock().unwrap_or_else(|e| e.into_inner()) =
                    std::mem::take(&mut restart);
            } else if !restart.is_empty() && self.vm().is_err() {
                // vm() has said why. The daemon stays up, since exiting only
                // had launchd start one that failed the same way every 10 s;
                // the containers wait and the VM is tried again (retry_held).
                crate::diag::warn!(
                    "the VM did not boot: the containers that restart wait while it is tried again",
                    containers = restart.len()
                );
                *self.held_restarts.lock().unwrap_or_else(|e| e.into_inner()) =
                    std::mem::take(&mut restart);
                self.retry_held();
            }
        }
        for id in restart {
            if let Err(e) = self.start_inner(&id, Start::DaemonRestart) {
                crate::diag::warn!(
                    "container did not restart",
                    id = &id[..12],
                    error = format!("{e:?}")
                );
            }
        }
        Ok(())
    }

    /// Writes `containers.json` with the given durability. `--rm`
    /// containers are left out. Errors are returned, not only logged:
    /// the checkpoint-restore transaction (M2.21) must know whether
    /// an intent transition is durable before it proceeds.
    fn persist(&self, durable: kiri_image::jsonfile::Durable) -> Result<(), Error> {
        // Taken before the snapshot, so saves land in the order their
        // snapshots were taken: two saves racing could otherwise write an
        // older snapshot last and undo a newer one.
        let _one_writer = self.saving.lock().unwrap_or_else(|e| e.into_inner());
        if !self.keep_damaged_copy() {
            return Err(Error::Io(io::Error::other(
                "container records not saved: the damaged list they would replace could not be kept aside",
            )));
        }
        let watching = self.keeps_everything();
        if watching && !self.keep_foreign_copy() {
            return Err(Error::Io(io::Error::other(
                "container records not saved: the list was changed outside Kiri and no copy of it could be kept",
            )));
        }
        let json = {
            let st = self.lock();
            let saved: Vec<SavedRef<'_>> = st
                .containers
                .values()
                .filter(|c| !c.spec.auto_remove)
                .map(|c| SavedRef::from_container(c, st.health.get(&c.id).map(|h| &h.health)))
                .collect();
            serde_json::to_vec(&saved)
                .map_err(|e| Error::Io(io::Error::other(format!("serializing containers failed: {e}"))))?
        };
        kiri_image::jsonfile::replace(&self.records, &json, durable).map_err(Error::Io)?;
        if watching {
            *self.on_disk.lock().unwrap_or_else(|e| e.into_inner()) = Some(fingerprint(&json));
        }
        Ok(())
    }

    /// Writes `containers.json`. `--rm` containers are left out.
    fn save(&self) {
        if let Err(e) = self.persist(kiri_image::jsonfile::Durable::Later) {
            crate::diag::error!("saving containers failed", error = format!("{e:?}"));
            return;
        }
        // The file is complete and current now; making it durable (an fsync,
        // about 5 ms on a Mac's disk) is left to the syncer, so container
        // starts and stops never wait for the disk.
        let syncer = self.syncer.lock().unwrap_or_else(|e| e.into_inner());
        if syncer.as_ref().is_none_or(|tx| tx.send(()).is_err()) {
            drop(syncer);
            self.sync_records();
        }
    }

    /// Like [`save`](Engine::save) but synchronous and fallible: the
    /// replacement is durable (file and folder synced) before it
    /// returns, and a failure is the caller's to reconcile (M2.21
    /// restore-intent transitions). Rare by design.
    pub fn save_checked(&self) -> Result<(), Error> {
        self.persist(kiri_image::jsonfile::Durable::Now)
    }

    /// Whether the checkpoint-restore administrative API is enabled
    /// in this daemon process (M2.21; parsed once at boot).
    pub fn checkpoint_restore_enabled(&self) -> bool {
        self.checkpoint_restore_enabled.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Test seam: flips the parsed-at-boot restore gate for one
    /// engine (the env var is process-global; tests must not race
    /// on it). Never compiled into production builds.
    #[cfg(test)]
    pub(crate) fn set_checkpoint_restore_enabled_for_test(&self, enabled: bool) {
        self.checkpoint_restore_enabled
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
    }

    /// The shared checkpoint artifact registry (M2.21).
    pub fn checkpoint_registry(
        &self,
    ) -> Arc<super::cri::checkpoint_registry::CheckpointRegistry> {
        self.checkpoint_registry.clone()
    }

    /// Before a save replaces a damaged list no copy of which could be kept
    /// at the start, keeps it now. False while it still cannot: the save
    /// then writes nothing, as replacing the file would lose the list.
    /// Called with the save lock held.
    fn keep_damaged_copy(&self) -> bool {
        let mut pending = self.pending_copy.lock().unwrap_or_else(|e| e.into_inner());
        let Some(bytes) = pending.as_ref() else {
            return true;
        };
        match kiri_image::jsonfile::keep_copy(&self.records, bytes) {
            Ok(copy) => {
                crate::diag::warn!(
                    "kept a copy of the damaged container records",
                    copy = copy.display()
                );
                let mut damage = self
                    .records_damage
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                damage.unsaved = None;
                damage.copies.push(copy);
                *self.on_disk.lock().unwrap_or_else(|e| e.into_inner()) = Some(fingerprint(bytes));
                *pending = None;
                true
            }
            Err(e) => {
                self.records_damage
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .unsaved = Some(e.to_string());
                crate::diag::error!(
                    "container records not saved: the damaged list they would replace could not be kept aside",
                    file = self.records.display(),
                    error = e
                );
                false
            }
        }
    }

    /// While the list may be damaged, a `containers.json` this engine did
    /// not write (a person put a list back while it ran) is kept as a copy
    /// before the save replaces it, so its content is never lost and the
    /// next start still keeps everything. Called with the save lock held.
    /// False when it could not be kept: the save then writes nothing.
    fn keep_foreign_copy(&self) -> bool {
        let Ok(bytes) = std::fs::read(&self.records) else {
            return true;
        };
        let on_disk = self.on_disk.lock().unwrap_or_else(|e| e.into_inner());
        if *on_disk == Some(fingerprint(&bytes)) {
            return true;
        }
        match kiri_image::jsonfile::keep_copy(&self.records, &bytes) {
            Ok(copy) => {
                crate::diag::warn!(
                    "the container list was changed outside Kiri: kept it as a copy before saving",
                    copy = copy.display()
                );
                self.records_damage
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .copies
                    .push(copy);
                true
            }
            Err(e) => {
                crate::diag::error!(
                    "container records not saved: the list was changed outside Kiri and no copy of it could be kept",
                    file = self.records.display(),
                    error = e
                );
                false
            }
        }
    }

    /// Syncs `containers.json` to disk.
    fn sync_records(&self) {
        if let Err(e) = kiri_image::jsonfile::sync(&self.records) {
            crate::diag::error!("syncing containers to disk failed", error = e);
        }
    }

    /// The thread that syncs `containers.json` after saves. It waits for a
    /// quiet moment, `SYNC_QUIET` with no save, but no longer than
    /// `SYNC_AT_MOST` while saves keep coming: on a Mac's disk a save made
    /// while a sync runs waits for it, so syncing between saves of a burst
    /// would slow every one of them. One sync covers every save made before
    /// it starts. It ends when `shutdown` drops the sender (or the engine
    /// goes), and `shutdown` then syncs one last time itself.
    fn start_syncer(&self) {
        const SYNC_QUIET: Duration = Duration::from_millis(100);
        const SYNC_AT_MOST: Duration = Duration::from_secs(1);
        let (tx, rx) = mpsc::channel::<()>();
        let path = self.records.clone();
        let syncs = self.syncer_syncs.clone();
        let spawned = std::thread::Builder::new()
            .name("kiri-sync".into())
            .spawn(move || {
                while rx.recv().is_ok() {
                    let first = std::time::Instant::now();
                    loop {
                        let left = SYNC_AT_MOST.saturating_sub(first.elapsed());
                        if left.is_zero()
                            || !matches!(rx.recv_timeout(SYNC_QUIET.min(left)), Ok(()))
                        {
                            break;
                        }
                    }
                    if let Err(e) = kiri_image::jsonfile::sync(&path) {
                        crate::diag::error!("syncing containers to disk failed", error = e);
                    }
                    syncs.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            });
        // Without the thread, save() syncs on the caller's thread.
        if spawned.is_ok() {
            *self.syncer.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        }
    }

    fn on_event(&self, ev: Event<'_>) {
        match ev {
            Event::Output { id, stream, data } => {
                let mut st = self.lock();
                if let Some(c) = st.containers.get_mut(id) {
                    c.attached
                        .retain(|tx| tx.send((stream, data.to_vec())).is_ok());
                    // Bounded CRI subscribers: `try_send` only, never a
                    // blocking send from the event producer. A full
                    // queue drops that subscriber (its queued chunks
                    // still drain to its receiver, with the overflow
                    // recorded in its end code) — the workload and the
                    // other subscribers are unaffected, and the log
                    // append below still runs. Chunks are split at
                    // `MAX_OUTPUT_CHUNK` here so the payload bound
                    // holds by construction, not by trusting producers.
                    let mut overflowed = false;
                    c.bounded_attached
                        .retain(|sub| match send_bounded(&sub.tx, stream, data) {
                            Ok(()) => true,
                            Err(mpsc::TrySendError::Full(_)) => {
                                sub.finish(attach_end::OVERFLOW);
                                overflowed = true;
                                false
                            }
                            Err(mpsc::TrySendError::Disconnected(_)) => false,
                        });
                    if overflowed {
                        // One diagnostic per dropped subscriber (the
                        // subscriber is gone after this, so this cannot
                        // fire unboundedly for one slow client).
                        crate::diag::warn!(
                            "CRI attach subscriber overflowed its bounded queue and was dropped; the workload keeps running",
                            container = id
                        );
                    }
                    // Written outside the engine's lock; holding the log's
                    // keeps the order `docker logs -f` sees.
                    let log = c.log.clone();
                    let mut log = lock_log(&log);
                    drop(st);
                    log.append(stream, ns(SystemTime::now()), data);
                } else if let Some(e) = st.execs.get_mut(id) {
                    e.attached
                        .retain(|tx| tx.send((stream, data.to_vec())).is_ok());
                } else if let Some(tx) = st.steps.get(id) {
                    let _ = tx.send(StepEvent::Output(stream, data.to_vec()));
                }
            }
            Event::Exited { id, code, oom } => {
                // Drop and unpublish `c.forwards` outside `self.state` BEFORE
                // transitioning `c.status` to `Exited` or notifying
                // `self.changed`, so a rapid `docker restart` / `stop && start`
                // never binds against still-open sockets or has its new DNAT
                // rules wiped by a delayed `Forwards::drop` -> `Unpublish`
                // (#649). Loop in case a concurrent `start`/`connect`/
                // `set_ports` installed forwards while the lock was released.
                let (
                    restart_in,
                    persist,
                    exited_name,
                    actor,
                    start_owed,
                    remove,
                    anon,
                    removed_log,
                    removed_layers,
                    touched_volumes,
                ) = loop {
                    let mut st = self.lock();
                    if let Some(tx) = st.steps.remove(id) {
                        let _ = tx.send(StepEvent::Exited { code, oom });
                        return;
                    }
                    if let Some(e) = st.execs.get_mut(id) {
                        e.running = false;
                        e.exit_code = Some(code);
                        e.pid = 0;
                        e.attached.clear();
                        let (container, exec_id, internal) =
                            (e.container_id.clone(), e.id.clone(), e.config.internal);
                        drop(st);
                        self.changed.notify_all();
                        if !internal {
                            self.emit_container(
                                "exec_die",
                                &container,
                                &[("execID", exec_id), ("exitCode", code.to_string())],
                            );
                        }
                        return;
                    }
                    if let Some(closed_ports) =
                        st.containers.get_mut(id).and_then(|c| c.forwards.take())
                    {
                        drop(st);
                        // Closing listeners joins their threads: never under the lock.
                        drop(closed_ports);
                        continue;
                    }
                    let mut restart_in = None;
                    let mut persist = false;
                    let mut exited_name = None;
                    let actor = st
                        .containers
                        .get(id)
                        .map(|c| (c.spec.image.clone(), container_attrs(c)));
                    // Exited before its start made it live: its `start` first.
                    let start_owed = st
                        .containers
                        .get_mut(id)
                        .is_some_and(|c| std::mem::take(&mut c.start_owed));
                    // Docker stops a container's healthcheck when it exits.
                    if let Some(h) = st.health.get_mut(id) {
                        close_monitor(h);
                    }
                    let mut touched_volumes = Vec::new();
                    let remove = match st.containers.get_mut(id) {
                        Some(c) => {
                            touched_volumes = c
                                .spec
                                .volumes
                                .iter()
                                .chain(&c.spec.anon_volumes)
                                .cloned()
                                .collect();
                            c.status = Status::Exited;
                            c.exit_code = code;
                            c.pid = 0;
                            c.oom_killed = oom;
                            // Stopped by the daemon's shutdown, not by the app.
                            c.vm_stopped = SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst);
                            exited_name = Some(c.name.clone());
                            c.exits += 1;
                            c.live = false;
                            if let Some(ip) = c.ip.take() {
                                self.release_ip(&c.spec.network_mode, ip);
                            }
                            for (net, ip) in std::mem::take(&mut c.extra_ips) {
                                self.release_ip(&net, ip);
                            }
                            c.first_if = None;
                            c.extra_ifs.clear();
                            self.release_ip6s(c);
                            c.paused = false;
                            c.finished = Some(SystemTime::now());
                            // Dropping the senders ends every attach stream.
                            c.attached.clear();
                            finish_bounded_attached(&mut c.bounded_attached, attach_end::EXITED);
                            lock_log(&c.log).end_follow();
                            persist = !c.spec.auto_remove;
                            let p = &c.spec.restart;
                            let wants = match p.name.as_str() {
                                "always" | "unless-stopped" => !c.stopped_by_user,
                                "on-failure" => {
                                    code != 0
                                        && !c.stopped_by_user
                                        && (p.max_retries == 0 || c.restart_count < p.max_retries)
                                }
                                _ => false,
                            };
                            // Not for the engine's own stop (Stop, the VM's sleep on
                            // request): Start brings those back.
                            let engine_stop = SHUTTING_DOWN
                                .load(std::sync::atomic::Ordering::SeqCst)
                                || self.parking.load(std::sync::atomic::Ordering::SeqCst)
                                || self.is_stopped();
                            if wants && !c.spec.auto_remove && !engine_stop {
                                let backoff = restart_backoff(c.restart_count);
                                c.restart_count = c.restart_count.saturating_add(1);
                                c.restart_pending = true;
                                restart_in = Some(backoff);
                            }
                            c.spec.auto_remove
                        }
                        None => false,
                    };
                    let mut anon = Vec::new();
                    let mut removed_log = None;
                    let mut removed_layers = Vec::new();
                    if remove {
                        if let Some(c) = st.containers.remove(id) {
                            super::selinux::release_container_labels(
                                &c.spec.process_label,
                                &c.spec.mount_label,
                            );
                            anon = c.spec.anon_volumes;
                            removed_log = Some(c.log);
                            removed_layers = c.layers;
                        }
                        st.execs.retain(|_, e| e.container_id != id);
                        note_removed(&mut st, id, code);
                    } else if actor.is_some() {
                        drop_unstarted_execs(&mut st.execs, id);
                    }
                    drop(st);
                    break (
                        restart_in,
                        persist,
                        exited_name,
                        actor,
                        start_owed,
                        remove,
                        anon,
                        removed_log,
                        removed_layers,
                        touched_volumes,
                    );
                };
                // Relieve the balloon and log the exit outside `self.state` so
                // neither `memory_target`, `link` nor `stopping_ops` is ever
                // nested under it, and before the exit is reported to waiters.
                if let Some(name) = exited_name {
                    self.log_exit(id, &name, code, oom);
                } else {
                    self.clear_stopping_op(id);
                }
                if let Some((image, attrs)) = actor {
                    if start_owed {
                        self.emit_container_with("start", id, &image, attrs.clone(), &[]);
                    }
                    self.emit_container_with(
                        "die",
                        id,
                        &image,
                        attrs.clone(),
                        &[("exitCode", code.to_string())],
                    );
                    if remove {
                        self.emit_container_with("destroy", id, &image, attrs, &[]);
                    }
                }
                if let Some(log) = removed_log {
                    lock_log(&log).remove();
                }
                // `--rm` takes the container's anonymous volumes with it: gone
                // from the list now, their data off this thread (the VM's
                // reader), since that asks the VM, and vm() waits for this
                // reader when the VM was just lost.
                let forgotten: Vec<String> = self
                    .unshared(anon)
                    .into_iter()
                    .filter(|v| self.forget_volume(v))
                    .collect();
                self.mark_volumes_dirty(&touched_volumes);
                if !forgotten.is_empty()
                    && let Some(me) = self.me.get().and_then(Weak::upgrade)
                {
                    let _ = std::thread::Builder::new()
                        .name("kiri-volume-rm".into())
                        .spawn(move || {
                            if let Ok(vm) = me.vm() {
                                for v in forgotten {
                                    let _ = vm.remove_volume(&v);
                                }
                            }
                        });
                }
                // If this `--rm` container was the last holder of layers from
                // an overwritten image, prune them off the reader thread (#722).
                if !removed_layers.is_empty()
                    && self.has_unlisted_layer(&removed_layers)
                    && let Some(me) = self.me.get().and_then(Weak::upgrade)
                {
                    let _ = std::thread::Builder::new()
                        .name("kiri-layer-gc".into())
                        .spawn(move || {
                            me.prune_layers();
                        });
                }
                self.changed.notify_all();
                if persist {
                    self.save();
                }
                if let (Some(delay), Some(me)) = (restart_in, self.me.get().and_then(Weak::upgrade))
                {
                    let id = id.to_owned();
                    let _ = std::thread::Builder::new()
                        .name("kiri-restart".into())
                        .spawn(move || {
                            std::thread::sleep(delay);
                            // Only if nobody stopped or removed it in the meantime.
                            // start_inner checks again, under its lock, that the
                            // restart is still pending: a stop between here and
                            // there cancels it.
                            let still_wanted = !me.is_stopped()
                                && me.lock().containers.get(&id).is_some_and(|c| {
                                    c.status == Status::Exited && !c.stopped_by_user
                                });
                            if still_wanted {
                                match me.start_inner(&id, Start::Restart) {
                                    // Kiri is stopping: still pending, Start brings it back.
                                    Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => {}
                                    Err(e) => crate::diag::warn!(
                                        "container did not restart",
                                        id = &id[..12],
                                        error = format!("{e:?}")
                                    ),
                                    Ok(()) => {}
                                }
                            }
                        });
                }
            }
            Event::Pressure {
                mem_available_kib,
                mem_stall,
            } => {
                self.mem_available_kib
                    .store(mem_available_kib, std::sync::atomic::Ordering::Relaxed);
                self.memory_stall
                    .store(mem_stall, std::sync::atomic::Ordering::Relaxed);
                self.pressure_events
                    .fetch_add(1, std::sync::atomic::Ordering::Release);
                self.grow_memory();
            }
            Event::Lost => {
                let end = vm_end(
                    self.sleeping.load(std::sync::atomic::Ordering::SeqCst),
                    SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst),
                );
                let crashed = end == VmEnd::Crashed;
                let mut st = self.lock();
                // A step waiting on the VM hears it went: its channel closes.
                st.steps.clear();
                let mut closed = Vec::new();
                for c in st.containers.values_mut() {
                    closed.extend(c.forwards.take());
                    if let Some(ip) = c.ip.take() {
                        self.release_ip(&c.spec.network_mode, ip);
                    }
                    for (net, ip) in std::mem::take(&mut c.extra_ips) {
                        self.release_ip(&net, ip);
                    }
                    c.first_if = None;
                    c.extra_ifs.clear();
                    self.release_ip6s(c);
                    c.paused = false;
                    c.pid = 0;
                    if c.status == Status::Running {
                        c.status = Status::Exited;
                        c.exits += 1;
                        c.exit_code = 255;
                        c.vm_stopped = true;
                        c.finished = Some(SystemTime::now());
                        c.attached.clear();
                        finish_bounded_attached(&mut c.bounded_attached, attach_end::SHUTDOWN);
                        lock_log(&c.log).end_follow();
                        // A crash, not a stop: what the restart policy keeps
                        // running comes back once a new VM is up. A `docker
                        // stop` meanwhile takes this away (mark_stopped).
                        if crashed && comes_back(c) {
                            c.restart_pending = true;
                        }
                    }
                    if crashed && recover_after_vm_loss(c) {
                        c.restart_count = c.restart_count.saturating_add(1);
                    }
                }
                if crashed {
                    if st.vm_booted_at.is_some_and(|at| at.elapsed() >= VM_STABLE) {
                        st.vm_crashes = 0;
                    }
                    st.vm_crashes = st.vm_crashes.saturating_add(1);
                }
                st.vm_booted_at = None;
                let delay = restart_backoff(st.vm_crashes.saturating_sub(1));
                st.vm_recovery_at = st
                    .containers
                    .values()
                    .any(recover_after_vm_loss)
                    .then(|| std::time::Instant::now() + delay);
                st.execs.retain(|_, e| e.running || e.exit_code.is_some());
                for e in st.execs.values_mut() {
                    e.end_with_vm();
                }
                for h in st.health.values_mut() {
                    close_monitor(h);
                }
                drop(st);
                drop(closed);
                self.stopping_ops
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
                self.k8s_lb
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
                self.k8s_fwd
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
                self.k8s_routes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                *self.uplink.lock().unwrap_or_else(|e| e.into_inner()) = serde_json::Value::Null;
                super::ports::set_shared_nat_active(None);
                self.changed.notify_all();
                match end {
                    // sleep_if_idle says why it slept.
                    VmEnd::Slept => {}
                    // The daemon's own shutdown (`systemctl stop kiri`, quitting Kiri): asked for.
                    VmEnd::ShutDown => {
                        self.save();
                        crate::diag::info!("the VM stopped");
                    }
                    VmEnd::Crashed => {
                        self.save();
                        crate::diag::error!(
                            "the VM stopped unexpectedly",
                            console = crate::diag::console::path()
                                .map(|p| p.display().to_string())
                                .unwrap_or_default()
                        );
                        // vm() releases this dead link after the reader has
                        // finished exit accounting. Never wait for it here.
                        self.recover_vm();
                    }
                }
            }
        }
    }

    fn active_containers(&self) -> usize {
        self.lock()
            .containers
            .values()
            .filter(|c| c.status == Status::Running)
            .count()
    }

    fn balloon_enabled(&self) -> bool {
        self.balloon_enabled
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn memory_min(&self) -> u64 {
        self.memory_min.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Updates memory telemetry from a guest `Stats` sample and, when
    /// `apply_balloon` is true, computes and applies the next balloon target.
    fn record_balloon_stats(
        &self,
        balloon_state: &mut BalloonState,
        stats: &kiri_proto::Stats,
        active_containers: usize,
        pressure: bool,
        apply_balloon: bool,
        now: std::time::Instant,
        set_target: impl FnOnce(u64),
    ) {
        let mut target = self.memory_target.lock().unwrap_or_else(|e| e.into_inner());
        let ceiling = self.ceiling();
        let used = estimate_used(
            stats,
            ceiling,
            *target,
            if cfg!(target_os = "macos") {
                0
            } else {
                self_rss()
            },
        );
        self.memory_used
            .store(used, std::sync::atomic::Ordering::Relaxed);
        self.mem_available_kib.store(
            stats.mem_available_kib,
            std::sync::atomic::Ordering::Relaxed,
        );
        self.memory_stall
            .store(stats.mem_stall, std::sync::atomic::Ordering::Relaxed);
        self.oom_kills
            .store(stats.oom_kills, std::sync::atomic::Ordering::Relaxed);
        if !apply_balloon {
            balloon_state.reset();
            return;
        }
        let policy = BalloonPolicy {
            ceiling,
            active_containers,
            memory_min: self.memory_min(),
        };
        if let Some(next) =
            balloon_state.next_target_at(stats, used, policy, *target, pressure, now)
        {
            *target = next;
            set_target(next);
        }
    }

    /// Every second: read what the guest holds and, on the Mac (unless
    /// ballooning is disabled via `vm.json`'s `"balloon": false` or
    /// `KIRI_NO_BALLOON`), give it what it needs plus proportional headroom
    /// through the balloon, returning the rest to macOS. Even when ballooning
    /// is disabled, stats polling keeps updating `memory_used`,
    /// `mem_available_kib`, `memory_stall` and `oom_kills`. Pressure events
    /// grow it at once in between. On a Linux host there is no balloon and
    /// nothing to give back: the reading is all, and it takes in this process
    /// too, which runs beside the containers there.
    fn start_balloon(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new()
            .name("kiri-balloon".into())
            .spawn(move || {
                let mut balloon_state = BalloonState::default();
                let mut last_pressure = 0u64;
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    let Some(engine) = me.upgrade() else { return };
                    let Some(vm) = engine.awake() else {
                        balloon_state.reset();
                        last_pressure = engine
                            .pressure_events
                            .load(std::sync::atomic::Ordering::Acquire);
                        continue;
                    };
                    let Ok(stats) = vm.stats() else { continue };
                    // Count running containers outside `memory_target` to preserve lock ordering.
                    let active_containers = engine.active_containers();
                    let cur_pressure = engine
                        .pressure_events
                        .load(std::sync::atomic::Ordering::Acquire);
                    let pressure = cur_pressure != last_pressure;
                    last_pressure = cur_pressure;
                    let apply_balloon = cfg!(target_os = "macos") && engine.balloon_enabled();
                    engine.record_balloon_stats(
                        &mut balloon_state,
                        &stats,
                        active_containers,
                        pressure,
                        apply_balloon,
                        std::time::Instant::now(),
                        |next| {
                            vm.set_memory_target(next);
                        },
                    );
                }
            });
    }

    fn grow_memory(&self) {
        if !cfg!(target_os = "macos") || !self.balloon_enabled() {
            return;
        }
        // Take `link` before `memory_target`, matching `start_balloon`.
        let vm = self.awake();
        let mut target = self.memory_target.lock().unwrap_or_else(|e| e.into_inner());
        let next = target.saturating_add(MEMORY_GROW).min(self.ceiling());
        if next != *target {
            *target = next;
            if let Some(vm) = vm {
                vm.set_memory_target(next);
            }
        }
    }

    /// Before a container is reported stopped for memory, give the guest
    /// every byte it can have: deflate the balloon so the target equals the
    /// ceiling, and log the relief (old and new target). A memory stop is
    /// only reported once the log shows target == ceiling. The Mac is the
    /// only place with a balloon to deflate; a Linux host never claims one.
    fn relieve_memory(&self) {
        if !cfg!(target_os = "macos") {
            return;
        }
        let ceiling = self.ceiling();
        let vm = self.awake();
        let old = {
            let mut target = self.memory_target.lock().unwrap_or_else(|e| e.into_inner());
            let old = *target;
            if old == ceiling {
                return;
            }
            *target = ceiling;
            if let Some(vm) = vm {
                vm.set_memory_target(ceiling);
            }
            old
        };
        crate::diag::info!(
            "balloon relieved for a memory kill",
            target_mib_old = old >> 20,
            target_mib = ceiling >> 20
        );
    }

    /// Classifies a container exit for diagnostic logging, consuming any
    /// tracked stopping op and relieving the balloon first on a macOS memory
    /// kill. Must not be called while holding `self.state`.
    fn classify_exit(&self, id: &str, name: &str, code: i32, oom: bool) -> Option<ExitLog> {
        let stopping_op = self
            .stopping_ops
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        if oom {
            // Deflate first: a memory stop is only reported once the target
            // equals the ceiling, so the guest had every byte it could have.
            self.relieve_memory();
            let mem_available_mib = self
                .mem_available_kib
                .load(std::sync::atomic::Ordering::Relaxed)
                >> 10;
            let psi_full_avg10 = self.memory_stall.load(std::sync::atomic::Ordering::Relaxed);
            let balloon = cfg!(target_os = "macos").then(|| {
                let ceiling_mib = self.ceiling() >> 20;
                (ceiling_mib, ceiling_mib)
            });
            Some(ExitLog::MemoryKill {
                name: name.to_owned(),
                exit_code: code,
                mem_available_mib,
                psi_full_avg10,
                balloon,
            })
        } else if let Some(op) = stopping_op {
            // A stop Kiri issued under an operation (a restartvm, a recreate,
            // `kiri k8s set`): logged as that operation, not as a memory kill.
            let kind = op
                .split('-')
                .next()
                .filter(|k| !k.is_empty())
                .unwrap_or("op")
                .to_owned();
            Some(ExitLog::OpStop {
                kind,
                name: name.to_owned(),
                exit_code: code,
                op,
            })
        } else {
            None
        }
    }

    fn log_exit(&self, id: &str, name: &str, code: i32, oom: bool) {
        match self.classify_exit(id, name, code, oom) {
            Some(ExitLog::MemoryKill {
                name,
                exit_code,
                mem_available_mib,
                psi_full_avg10,
                balloon: Some((target_mib, ceiling_mib)),
            }) => {
                crate::diag::warn!(
                    "container killed for memory",
                    name = name,
                    exit_code = exit_code,
                    mem_available_mib = mem_available_mib,
                    target_mib = target_mib,
                    ceiling_mib = ceiling_mib,
                    balloon_mib = 0,
                    psi_full_avg10 = psi_full_avg10,
                    killed_by = "kernel",
                );
            }
            Some(ExitLog::MemoryKill {
                name,
                exit_code,
                mem_available_mib,
                psi_full_avg10,
                balloon: None,
            }) => {
                crate::diag::warn!(
                    "container killed for memory",
                    name = name,
                    exit_code = exit_code,
                    mem_available_mib = mem_available_mib,
                    psi_full_avg10 = psi_full_avg10,
                    killed_by = "kernel",
                );
            }
            Some(ExitLog::OpStop {
                kind,
                name,
                exit_code,
                op,
            }) => {
                crate::diag::info!(
                    format!("container stopped by {kind}"),
                    name = name,
                    exit_code = exit_code,
                    killed_by = "kiri",
                    op = op
                );
            }
            None => {}
        }
    }

    /// (ceiling, current target) in bytes. On a Linux host there is no VM
    /// of Kiri's to bound: both are the machine's memory (in WSL, the memory
    /// .wslconfig gives it), so the window shows use against what is there.
    pub fn memory(&self) -> (u64, u64) {
        if cfg!(target_os = "macos") {
            (
                self.ceiling(),
                *self.memory_target.lock().unwrap_or_else(|e| e.into_inner()),
            )
        } else {
            let ram = physical_memory();
            (ram, ram)
        }
    }

    /// What Kiri's Linux holds now, in bytes; 0 while asleep.
    pub fn memory_used(&self) -> u64 {
        self.memory_used.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The share of the last 10 s the guest spent stalled on memory, in
    /// percent, and the processes it has killed for memory since it booted.
    pub fn memory_trouble(&self) -> (f64, u64) {
        let stall = self.memory_stall.load(std::sync::atomic::Ordering::Relaxed) as f64 / 100.0;
        (
            stall,
            self.oom_kills.load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// How busy the VM is, in percent of all its CPUs; 0 while asleep.
    pub fn cpu_percent(&self) -> f64 {
        f64::from(
            self.cpu_permyriad
                .load(std::sync::atomic::Ordering::Relaxed),
        ) / 100.0
    }

    /// Keeps the VM's clock on the Mac's. The guest is told the time at
    /// boot, but its clock stops while the Mac sleeps, so after each sleep it
    /// fell further behind: an hour behind after a few nights, and apt
    /// refused Debian's signatures as made in the future. Sent again within
    /// a few seconds of a wake (the wall clock moved on further than the
    /// monotonic one, which stops in sleep too), and once a minute anyway;
    /// the agent only steps its clock when it is off.
    fn start_clock(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new()
            .name("kiri-clock".into())
            .spawn(move || {
                let (mut wall, mut mono) = (SystemTime::now(), std::time::Instant::now());
                let mut sent = std::time::Instant::now();
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    let Some(engine) = me.upgrade() else { return };
                    let (w, m) = (SystemTime::now(), std::time::Instant::now());
                    let slept = w
                        .duration_since(wall)
                        .unwrap_or_default()
                        .saturating_sub(m.duration_since(mono))
                        > Duration::from_secs(2);
                    (wall, mono) = (w, m);
                    if !slept && sent.elapsed() < Duration::from_secs(60) {
                        continue;
                    }
                    if let Some(vm) = engine.awake()
                        && vm.set_time().is_ok()
                    {
                        sent = m;
                    }
                }
            });
    }

    /// Reads the VM's CPU time every two seconds, for `cpu_percent`.
    fn start_cpu_meter(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new()
            .name("kiri-cpu".into())
            .spawn(move || {
                let mut last: Option<(u64, std::time::Instant)> = None;
                loop {
                    std::thread::sleep(Duration::from_secs(2));
                    let Some(engine) = me.upgrade() else { return };
                    let now = engine
                        .awake()
                        .and_then(|_| super::vmcpu::cpu_ns())
                        .map(|ns| (ns, std::time::Instant::now()));
                    let permyriad = match (last, now) {
                        (Some((a, t0)), Some((b, t1))) if b >= a => {
                            let wall = t1.duration_since(t0).as_nanos() as f64
                                * engine.cpus().max(1) as f64;
                            ((b - a) as f64 / wall * 10000.0)
                                .round()
                                .clamp(0.0, 10000.0) as u32
                        }
                        _ => 0,
                    };
                    engine
                        .cpu_permyriad
                        .store(permyriad, std::sync::atomic::Ordering::Relaxed);
                    last = now;
                }
            });
    }

    /// Finds an image by the name a client used.
    pub fn image(&self, name: &str) -> io::Result<Option<Image>> {
        Ok(image_named(self.store.images()?, name))
    }

    /// Finds an image by the name a client used, holding every blob it
    /// references ([`kiri_image::Store::hold_image`]) before releasing the
    /// index lock so a concurrent tag replacement or removal cannot delete
    /// them before the caller reads the config or sends layers.
    pub fn image_pinned(
        &self,
        name: &str,
    ) -> io::Result<Option<(Image, Vec<kiri_image::store::Pin>)>> {
        self.store.with_images(|images| {
            let image = image_named(images.to_vec(), name)?;
            let pins = self.store.hold_image(&image);
            Some((image, pins))
        })
    }

    /// The config Labels of each of `images`, which must be the whole image
    /// list (`store.images()`): a config is read from disk only the first
    /// time it is seen, and entries for images not in the list are dropped.
    /// An image without labels has `{}`, as Docker's image list and
    /// `system df` rows show it (image inspect shows `null`).
    pub fn image_labels(&self, images: &[Image]) -> Vec<serde_json::Value> {
        let mut cache = self.image_labels.lock().unwrap_or_else(|e| e.into_inner());
        // Rebuilt from the list each time, which drops removed images.
        let mut old = std::mem::take(&mut *cache);
        images
            .iter()
            .map(|i| {
                let digest = &i.config_digest;
                if let Some(labels) = cache.get(digest) {
                    return labels.clone();
                }
                let labels = match old.remove(digest) {
                    Some(labels) => labels,
                    None => {
                        // Not kept when the config could not be read, so a
                        // passing read error does not stick.
                        let Some(cfg) = self
                            .store
                            .read_config(digest)
                            .ok()
                            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                        else {
                            return serde_json::json!({});
                        };
                        match super::api::image_labels_from(&cfg) {
                            serde_json::Value::Null => serde_json::json!({}),
                            labels => labels,
                        }
                    }
                };
                cache.insert(digest.clone(), labels.clone());
                labels
            })
            .collect()
    }

    /// The IDs of the images that `docker ps --filter ancestor=` values name.
    pub fn ancestor_ids(&self, values: &[String]) -> io::Result<Vec<String>> {
        Ok(ancestor_ids(&self.store.images()?, values))
    }

    /// Keeps `digests` in `retained_layers` until the returned guard drops,
    /// so a concurrent `prune_layers` cannot delete layers while a container
    /// is being created from them (#722).
    pub(super) fn pin_layers<'a>(
        &'a self,
        digests: impl IntoIterator<Item = &'a str>,
    ) -> LayerPin<'a> {
        let digests: Vec<String> = digests.into_iter().map(str::to_owned).collect();
        if !digests.is_empty() {
            let mut st = self.lock();
            for d in &digests {
                *st.pinned_layers.entry(d.clone()).or_insert(0) += 1;
            }
        }
        LayerPin {
            engine: self,
            digests,
        }
    }

    /// Every layer digest the guest must keep (every image's, every running
    /// and stopped container's, and every in-flight create's). `None` when
    /// either list is damaged or unreadable: then nothing is deleted (#440).
    fn retained_layers(&self) -> Option<Vec<String>> {
        if self.keeps_everything() {
            return None;
        }
        let image_damage = self.store.index_damage();
        if !matches!(image_damage, Ok(None)) {
            crate::diag::warn!(
                "kept every unpacked layer: the image list was damaged",
                detail = image_damage_message(&image_damage, self.store.root()).unwrap_or_default()
            );
            return None;
        }
        let images = match self.store.images() {
            Ok(images) => images,
            Err(e) => {
                crate::diag::warn!("kept every unpacked layer: images unreadable", error = e);
                return None;
            }
        };
        let mut layers: std::collections::BTreeSet<String> = images
            .iter()
            .flat_map(|i| i.layers.iter().map(|l| l.digest.clone()))
            .collect();
        let st = self.lock();
        layers.extend(
            st.containers
                .values()
                .flat_map(|c| c.layers.iter().cloned()),
        );
        layers.extend(st.pinned_layers.keys().cloned());
        drop(st);
        Some(layers.into_iter().collect())
    }

    /// Whether any digest in `layers` is no longer listed by any image in the
    /// store: removing a container that held it may now free the unpacked layer.
    fn has_unlisted_layer(&self, layers: &[String]) -> bool {
        let Ok(images) = self.store.images() else {
            return false;
        };
        layers.iter().any(|d| {
            !images
                .iter()
                .any(|i| i.layers.iter().any(|l| &l.digest == d))
        })
    }

    /// Deletes unpacked layers in the guest that no image, container or
    /// in-flight create uses any more (#722). Does not boot a sleeping VM:
    /// the next boot runs the same pass (`vm_inner`). Waits for the guest
    /// (`ping`), so an immediate `docker system df` or listing of
    /// `/var/lib/kiri/layers` sees the space freed.
    pub fn prune_layers(&self) {
        if !self.is_awake() {
            return;
        }
        let _awake = self.hold_awake();
        let Some(vm) = self.awake() else { return };
        if let Err(e) =
            self.prune_layers_with(|keep| vm.retain_layers(keep).and_then(|()| vm.ping()))
        {
            crate::diag::warn!("unpacked layers left for the next boot", error = e);
        }
    }

    /// Runs a live `retain_layers` pass serialized with `ensure_layers`.
    fn prune_layers_with(&self, send: impl FnOnce(&[String]) -> io::Result<()>) -> io::Result<()> {
        let _one_at_a_time = self.layers.lock().unwrap_or_else(|e| e.into_inner());
        let Some(keep) = self.retained_layers() else {
            return Ok(());
        };
        send(&keep)
    }

    /// Sends the guest every layer of these `(digest, expected_diff_id)` it
    /// doesn't already have unpacked with the matching `diff_id`.
    fn ensure_layers<'a>(
        &self,
        vm: &VmLink,
        layers: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> io::Result<()> {
        let _one_at_a_time = self.layers.lock().unwrap_or_else(|e| e.into_inner());
        for (digest, expected_diff_id) in layers {
            let _blob_pin = self.store.pin(digest);
            if !vm
                .has_layer(digest, expected_diff_id)
                .map_err(|e| self.map_guest_rofs_io(e, true))?
            {
                // Checked first: a blob changed on disk since it was
                // verified is hashed again, and a damaged one is never sent.
                vm.send_layer(
                    digest,
                    expected_diff_id,
                    &self.store.verified_blob_path(digest)?,
                )
                .map_err(|e| self.map_guest_rofs_io(e, true))?;
            }
        }
        Ok(())
    }

    /// Ensures a container's layers are unpacked in the guest with their
    /// verified `diff_id`s before it starts again or is copied from.
    fn restore_layers(&self, vm: &VmLink, layers: &[String]) -> Result<(), Error> {
        let mut missing: Vec<(&str, String)> = Vec::new();
        for digest in layers {
            let expected = match self.store.known_diff_id(digest) {
                Some(d) => Some(d),
                None if self.store.blob_path(digest).is_ok_and(|p| p.is_file()) => {
                    Some(self.store.diff_id(digest).map_err(io::Error::from)?)
                }
                None => None,
            };
            let want = expected.as_deref().unwrap_or("");
            if !vm.has_layer(digest, want)? {
                let Some(want) = expected else {
                    return Err(Error::Conflict(format!(
                        "layer {digest} is gone from the engine and no image has it any more: remove this container and create it again"
                    )));
                };
                missing.push((digest.as_str(), want));
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let mut pins = Vec::with_capacity(missing.len());
        for (digest, _) in &missing {
            pins.push(self.store.pin(digest));
            if !self.store.blob_path(digest)?.is_file() {
                return Err(Error::Conflict(format!(
                    "layer {digest} is gone from the engine and no image has it any more: remove this container and create it again"
                )));
            }
        }
        Ok(self.ensure_layers(vm, missing.iter().map(|(d, w)| (*d, w.as_str())))?)
    }

    fn prepare_create_layers(&self, image: &Image) -> io::Result<()> {
        let diff_ids = self.store.checked_diff_ids(image)?;
        #[cfg(test)]
        if let Some(fixture) = self.create_layer_fixture.get() {
            return fixture(self);
        }
        let vm = self.vm()?;
        self.ensure_layers(
            &vm,
            image
                .layers
                .iter()
                .zip(&diff_ids)
                .map(|(l, d)| (l.digest.as_str(), d.as_str())),
        )
    }

    /// Records a container and makes sure its layers are in the guest, so
    /// `start` has nothing left to do but run it.
    pub fn create(
        &self,
        name: Option<String>,
        mut spec: Spec,
        image: &Image,
    ) -> Result<String, Error> {
        let _pin = self.pin_layers(image.layers.iter().map(|l| l.digest.as_str()));
        let _blob_pins = self.store.hold_image(image);
        if !image.layers.is_empty() {
            // Take the hold before obtaining the VM link so idle retirement
            // cannot start while create is waiting for the guest to unpack.
            let _awake = self.hold_awake();
            self.prepare_create_layers(image)?;
        }
        let id = random_hex(32);
        let persist = !spec.auto_remove;
        let (log_dir, log_config, cri_log_path) = (
            super::logfile::dir(self.store.root(), &id),
            spec.log_config.clone(),
            spec.cri_log_path.clone(),
        );
        let mut st = self.lock();
        let name = match name.filter(|n| !n.is_empty()) {
            Some(n) => {
                let n = n.trim_start_matches('/').to_owned();
                if !valid_container_name(&n) {
                    return Err(Error::BadRequest(format!(
                        "Invalid container name ({n}), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed"
                    )));
                }
                if let Some(c) = st.containers.values().find(|c| c.name == n) {
                    return Err(name_in_use(&n, &c.id));
                }
                n
            }
            None => loop {
                let n = super::names::random();
                if !st.containers.values().any(|c| c.name == n) {
                    break n;
                }
            },
        };
        if spec.process_label.is_empty() && spec.mount_label.is_empty() {
            let ipc_mode = spec.host_opts["IpcMode"].as_str().unwrap_or("");
            let unconfined_by_mode =
                spec.privileged || ipc_mode == "host" || spec.pid_mode == "host";
            let label_opts =
                super::selinux::parse_label_opts(&spec.security_opt).map_err(Error::BadRequest)?;
            if let Some(donor_id) = ipc_mode.strip_prefix("container:")
                && !label_opts.disabled
                && !label_opts.has_process_override()
                && label_opts.filetype.is_none()
                && !unconfined_by_mode
                && let Some(donor) = st.containers.get(donor_id)
                && (!donor.spec.process_label.is_empty() || !donor.spec.mount_label.is_empty())
            {
                spec.process_label = donor.spec.process_label.clone();
                spec.mount_label = donor.spec.mount_label.clone();
                super::selinux::reserve_container_labels(&spec.process_label, &spec.mount_label);
            } else {
                let (proc_lbl, mnt_lbl) =
                    super::selinux::labels_for(&spec.security_opt, unconfined_by_mode)
                        .map_err(Error::BadRequest)?;
                spec.process_label = proc_lbl.unwrap_or_default();
                spec.mount_label = mnt_lbl.unwrap_or_default();
            }
        } else {
            super::selinux::reserve_container_labels(&spec.process_label, &spec.mount_label);
        }
        st.containers.insert(
            id.clone(),
            Container {
                lifecycle: Arc::new(Mutex::new(0)),
                names_sync: Arc::default(),
                start_gate: Arc::default(),
                id: id.clone(),
                name,
                layers: image
                    .layers
                    .iter()
                    .rev()
                    .map(|l| l.digest.clone())
                    .collect(),
                spec,
                created: SystemTime::now(),
                status: Status::Created,
                started: None,
                finished: None,
                exit_code: 0,
                oom_killed: false,
                vm_stopped: false,
                stopped_by_user: false,
                restart_count: 0,
                restart_pending: false,
                exits: 0,
                size: None,
                ip: None,
                pid: 0,
                forwards: None,
                live: false,
                early_input: Vec::new(),
                early_close: false,
                start_owed: false,
                paused: false,
                extra_ips: Vec::new(),
                first_if: None,
                extra_ifs: Vec::new(),
                ip6: None,
                extra_ip6s: Vec::new(),
                log: Arc::new(Mutex::new(
                    super::logfile::Log::new(log_dir, &log_config).with_cri_path(&cri_log_path),
                )),
                attached: Vec::new(),
                bounded_attached: Vec::new(),
                checkpoint_gate: None,
                checkpoint_attach_activity: Arc::default(),
                restore: None,
            },
        );
        drop(st);
        if persist {
            self.save();
        }
        self.emit_container("create", &id, &[]);
        Ok(id)
    }

    // ---- checkpoint restore identity/intent (M2.21) -------------------
    //
    // The daemon-side half of the restore transaction. The agent
    // (M2.19/M2.20) owns staging, CRIU and the adopted `Process`;
    // these methods own only the Engine identity: a fresh id/name
    // reserved and durably persisted *before* the agent is asked to
    // execute, phase transitions persisted with `save_checked`, and
    // Running publication strictly after a validated agent commit.

    /// Reserves a fresh Engine identity for a checkpoint restore:
    /// allocates a new id (never the checkpoint's source ids),
    /// applies the normal name rules (invalid -> BadRequest, taken ->
    /// the ordinary `name_in_use` Conflict), inserts the container
    /// as Created with its restore intent, and persists it durably
    /// before returning. On a persistence failure the in-memory
    /// record is rolled back and no agent work has been requested.
    pub fn reserve_restore_container(
        &self,
        name: Option<String>,
        mut spec: Spec,
        layers_top_first: Vec<String>,
        intent: RestoreIntent,
    ) -> Result<String, Error> {
        let id = loop {
            let id = random_hex(32);
            if !self.lock().containers.contains_key(&id) {
                break id;
            }
        };
        let (log_dir, log_config, cri_log_path) = (
            super::logfile::dir(self.store.root(), &id),
            spec.log_config.clone(),
            spec.cri_log_path.clone(),
        );
        let mut st = self.lock();
        let name = match name.filter(|n| !n.is_empty()) {
            Some(n) => {
                let n = n.trim_start_matches('/').to_owned();
                if !valid_container_name(&n) {
                    return Err(Error::BadRequest(format!(
                        "Invalid container name ({n}), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed"
                    )));
                }
                if let Some(c) = st.containers.values().find(|c| c.name == n) {
                    return Err(name_in_use(&n, &c.id));
                }
                n
            }
            None => loop {
                let n = super::names::random();
                if !st.containers.values().any(|c| c.name == n) {
                    break n;
                }
            },
        };
        if spec.process_label.is_empty() && spec.mount_label.is_empty() {
            let unconfined_by_mode =
                spec.privileged || spec.pid_mode == "host";
            let (proc_lbl, mnt_lbl) =
                super::selinux::labels_for(&spec.security_opt, unconfined_by_mode)
                    .map_err(Error::BadRequest)?;
            spec.process_label = proc_lbl.unwrap_or_default();
            spec.mount_label = mnt_lbl.unwrap_or_default();
        } else {
            super::selinux::reserve_container_labels(&spec.process_label, &spec.mount_label);
        }
        st.containers.insert(
            id.clone(),
            Container {
                lifecycle: Arc::new(Mutex::new(0)),
                names_sync: Arc::default(),
                start_gate: Arc::default(),
                id: id.clone(),
                name,
                layers: layers_top_first,
                spec,
                created: SystemTime::now(),
                status: Status::Created,
                started: None,
                finished: None,
                exit_code: 0,
                oom_killed: false,
                vm_stopped: false,
                stopped_by_user: false,
                restart_count: 0,
                restart_pending: false,
                exits: 0,
                size: None,
                ip: None,
                pid: 0,
                forwards: None,
                live: false,
                early_input: Vec::new(),
                early_close: false,
                start_owed: false,
                paused: false,
                extra_ips: Vec::new(),
                first_if: None,
                extra_ifs: Vec::new(),
                ip6: None,
                extra_ip6s: Vec::new(),
                log: Arc::new(Mutex::new(
                    super::logfile::Log::new(log_dir, &log_config).with_cri_path(&cri_log_path),
                )),
                attached: Vec::new(),
                bounded_attached: Vec::new(),
                checkpoint_gate: None,
                checkpoint_attach_activity: Arc::default(),
                restore: Some(intent),
            },
        );
        drop(st);
        if let Err(e) = self.save_checked() {
            // Nothing was asked of the agent yet: drop the record.
            self.lock().containers.remove(&id);
            return Err(e);
        }
        self.emit_container("create", &id, &[]);
        Ok(id)
    }

    /// The restore intent a request token already resolved to, if
    /// any (M2.21 idempotency): `(container id, intent)`.
    pub fn restore_by_token(&self, token: &str) -> Option<(String, RestoreIntent)> {
        if token.is_empty() {
            return None;
        }
        let st = self.lock();
        st.containers
            .values()
            .find(|c| c.restore.as_ref().is_some_and(|i| i.request_token == token))
            .map(|c| (c.id.clone(), c.restore.clone().expect("found")))
    }

    /// A container's restore intent, if it has one.
    pub fn restore_intent(&self, id: &str) -> Option<RestoreIntent> {
        self.lock().containers.get(id).and_then(|c| c.restore.clone())
    }

    /// The container name for a full id (restore API response).
    pub fn container_name(&self, id: &str) -> Option<String> {
        self.lock().containers.get(id).map(|c| c.name.clone())
    }

    /// The container's current lifecycle status word (restore API
    /// response for an idempotent retry after the container exited).
    pub fn container_status_word(&self, id: &str) -> Option<&'static str> {
        self.lock()
            .containers
            .get(id)
            .map(|c| c.status.as_str())
    }

    /// Advances a restore intent's phase and persists it durably.
    /// `attempt_id`/`root_pid` are recorded when non-empty/non-zero;
    /// `error_code` replaces the stored code when non-empty.
    pub fn set_restore_phase(
        &self,
        id: &str,
        phase: RestorePhase,
        attempt_id: &str,
        root_pid: u32,
        error_code: &str,
        degraded: bool,
    ) -> Result<(), Error> {
        {
            let mut st = self.lock();
            let c = st
                .containers
                .get_mut(id)
                .ok_or_else(|| Error::NotFound(format!("No such container: {id}")))?;
            let intent = c
                .restore
                .as_mut()
                .ok_or_else(|| Error::Conflict(format!("container {id} is not a restore")))?;
            intent.phase = phase;
            if !attempt_id.is_empty() {
                intent.attempt_id = attempt_id.to_string();
            }
            if root_pid != 0 {
                intent.root_pid = root_pid;
            }
            if !error_code.is_empty() {
                intent.error_code = error_code.to_string();
            }
            intent.degraded = degraded;
        }
        self.save_checked()
    }

    /// Best-effort phase advance for failure paths: the error the
    /// caller is already returning is worth more than a second
    /// failure here, but a failed persist is logged, never hidden.
    pub fn set_restore_phase_best_effort(
        &self,
        id: &str,
        phase: RestorePhase,
        attempt_id: &str,
        root_pid: u32,
        error_code: &str,
        degraded: bool,
    ) {
        if let Err(e) = self.set_restore_phase(id, phase, attempt_id, root_pid, error_code, degraded) {
            crate::diag::error!(
                "persisting checkpoint restore phase failed",
                container = &id[..12.min(id.len())],
                phase = phase.as_str(),
                error = format!("{e:?}"),
            );
            // Keep the in-memory phase: the record stays visible and
            // reconcilable (a later successful save carries it).
            let mut st = self.lock();
            if let Some(intent) = st.containers.get_mut(id).and_then(|c| c.restore.as_mut()) {
                intent.phase = phase;
                if !attempt_id.is_empty() {
                    intent.attempt_id = attempt_id.to_string();
                }
                if root_pid != 0 {
                    intent.root_pid = root_pid;
                }
                if !error_code.is_empty() {
                    intent.error_code = error_code.to_string();
                }
                intent.degraded = degraded;
            }
        }
    }

    /// Records the agent-reported destination cgroup identity
    /// (M2.22) in the restore intent and persists it durably, so a
    /// daemon-side link-loss recovery can prove the exact attempt's
    /// cgroup after an agent/guardian loss. Called by the orchestrator
    /// once preparation succeeds, before the `Restoring` transition.
    pub fn record_restore_cgroup(
        &self,
        id: &str,
        cgroup_name: &str,
        cgroup_path: &str,
        cgroup_ino: u64,
        cgroup_dev: u64,
    ) -> Result<(), Error> {
        {
            let mut st = self.lock();
            let c = st
                .containers
                .get_mut(id)
                .ok_or_else(|| Error::NotFound(format!("No such container: {id}")))?;
            let intent = c
                .restore
                .as_mut()
                .ok_or_else(|| Error::Conflict(format!("container {id} is not a restore")))?;
            intent.cgroup_name = cgroup_name.to_string();
            intent.cgroup_path = cgroup_path.to_string();
            intent.cgroup_ino = cgroup_ino;
            intent.cgroup_dev = cgroup_dev;
        }
        self.save_checked()
    }

    /// Publishes a restored container as Running after the agent's
    /// validated commit (M2.21): sets the normal Running fields and
    /// the adopted root pid, marks the intent Published, and
    /// persists durably. The `start` event is emitted only after the
    /// Running record is durable — a container is never shown
    /// Running before both the agent commit and the daemon persist
    /// succeeded. On a persistence failure the in-memory record is
    /// reverted to Created/`AgentCommitted` (the agent still owns
    /// the running `Process`; the caller retries publication with
    /// the same request token) and the error is returned.
    pub fn publish_restored_container(&self, id: &str, root_pid: u32) -> Result<(), Error> {
        {
            let mut st = self.lock();
            let c = st
                .containers
                .get_mut(id)
                .ok_or_else(|| Error::NotFound(format!("No such container: {id}")))?;
            let intent = c
                .restore
                .as_mut()
                .ok_or_else(|| Error::Conflict(format!("container {id} is not a restore")))?;
            if !intent.phase.in_flight() {
                return Err(Error::Conflict(format!(
                    "container {id} restore is not committable from phase {}",
                    intent.phase.as_str()
                )));
            }
            intent.phase = RestorePhase::Published;
            intent.root_pid = root_pid;
            c.status = Status::Running;
            c.started = Some(SystemTime::now());
            c.finished = None;
            c.pid = root_pid;
            c.live = true;
            c.start_owed = true;
            c.stopped_by_user = false;
        }
        if let Err(e) = self.save_checked() {
            let mut st = self.lock();
            if let Some(c) = st.containers.get_mut(id) {
                c.status = Status::Created;
                c.started = None;
                c.live = false;
                c.start_owed = false;
                c.pid = 0;
                if let Some(intent) = c.restore.as_mut() {
                    intent.phase = RestorePhase::AgentCommitted;
                    intent.degraded = true;
                    intent.error_code = "checkpoint_restore_persistence_failed".to_string();
                }
            }
            return Err(e);
        }
        // Durable Running: emit `start` exactly once, under the lock
        // (as `take_early` does for a normal start), then health.
        {
            let mut st = self.lock();
            if let Some(c) = st.containers.get_mut(id)
                && c.status == Status::Running
                && std::mem::take(&mut c.start_owed)
            {
                let (image, attrs) = (c.spec.image.clone(), container_attrs(c));
                self.emit_container_with("start", id, &image, attrs, &[]);
            }
        }
        self.health_start(id);
        Ok(())
    }

    /// Drops a reserved-but-never-contacted restore record (the
    /// rollback for a reservation whose later pre-agent persist
    /// failed). Durable when possible; the in-memory drop is what
    /// the caller relies on.
    pub fn discard_restore_reservation(&self, id: &str) {
        self.lock().containers.remove(id);
        if let Err(e) = self.save_checked() {
            crate::diag::error!(
                "discarding checkpoint restore reservation could not be persisted",
                container = &id[..12.min(id.len())],
                error = format!("{e:?}"),
            );
        }
    }

    /// Whether a container is a checkpoint restore that was never
    /// Published: such a record is not a normally created container
    /// and must not be started (a start would launch a fresh process
    /// from the image, silently not the requested restore).
    fn restore_not_published_error(&self, st: &State, id: &str) -> Option<Error> {
        let c = st.containers.get(id)?;
        let intent = c.restore.as_ref()?;
        if intent.phase == RestorePhase::Published {
            return None;
        }
        Some(Error::Conflict(format!(
            "container {} is a checkpoint-restore reservation that did not complete (phase {}): it cannot be started; remove it and retry the restore",
            &id[..12.min(id.len())],
            intent.phase.as_str(),
        )))
    }

    /// Resolves an id, an id prefix or a name to the full id.
    pub fn resolve(&self, key: &str) -> Result<String, Error> {
        let st = self.lock();
        resolve(&st, key)
    }

    /// The lock that orders a container's DNS name changes (see `names_sync`).
    fn names_sync(&self, id: &str) -> Option<Arc<Mutex<()>>> {
        self.lock().containers.get(id).map(|c| c.names_sync.clone())
    }

    fn lifecycle(&self, key: &str) -> Result<Arc<Mutex<u64>>, Error> {
        let st = self.lock();
        let id = resolve(&st, key)?;
        Ok(st.containers[&id].lifecycle.clone())
    }

    /// `docker start`: also clears a previous `stop`, as Docker does.
    pub fn start(&self, key: &str) -> Result<(), Error> {
        self.start_inner(key, Start::User)
    }

    fn start_inner(&self, key: &str, reason: Start) -> Result<(), Error> {
        let lifecycle = self.lifecycle(key)?;
        let _starting = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let generation = *_starting;
        {
            let st = self.lock();
            let id = resolve(&st, key)?;
            let c = &st.containers[&id];
            // Checkpoint admission (M2.14): a container that exited
            // while gated must not restart under the capture; the
            // guard must drop first (after which the usual restart
            // rules apply again).
            if c.checkpoint_gate.is_some() {
                return Err(checkpoint_closed_error(&id));
            }
            // M2.21: an unpublished restore reservation is not a
            // normally created container: starting it would launch a
            // fresh process from the image, not the requested restore.
            if let Some(e) = self.restore_not_published_error(&st, &id) {
                return Err(e);
            }
            // A start by the restart policy only while it is still pending:
            // nothing to boot a VM for otherwise.
            if c.status == Status::Running
                || (reason == Start::VmRecovery && !recover_after_vm_loss(c))
                || (reason == Start::Restart && c.stopped_by_user)
                || (reason != Start::User && !c.restart_pending)
            {
                return Ok(());
            }
            if c.argv().is_empty() {
                return Err(Error::BadRequest("no command specified".into()));
            }
            // Checked again in start_on_vm, under the lock Stop's holds take.
            if reason != Start::User
                && (self.is_stopped() || self.parking.load(std::sync::atomic::Ordering::SeqCst))
            {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    STOPPED,
                )));
            }
        }
        #[cfg(test)]
        if self
            .fake_start_success_until_test
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            // Test seam: a fake successful start without a VM. Never set in
            // production builds; used by the CRI lifecycle tests.
            let id = self.resolve(key)?;
            self.set_status(&id, Status::Running);
            // The fake pause gets this process's pid so pid->netns
            // resolution (`/proc/<pid>/ns/net`) behaves as it does for a
            // real Linux-host pause (M2.4 CNI tests).
            if let Some(c) = self.lock().containers.get_mut(&id) {
                c.pid = std::process::id();
            }
            return Ok(());
        }
        drop(_starting);
        let _awake = self.hold_awake();
        // Retirement and boot own no container lock. A manual action can
        // invalidate this attempt while the previous VM is stopping.
        let prepared = self.vm_inner(reason == Start::VmRecovery);
        let starting = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        if *starting != generation {
            // Removed meanwhile: "No such container", as on Docker.
            self.resolve(key)?;
            return Err(Error::Conflict("container start was canceled".into()));
        }
        let vm = match prepared {
            Ok(vm) => vm,
            Err(e) => {
                if reason != Start::VmRecovery {
                    let (id, spec) = self.with(key, |c| (c.id.clone(), c.spec.clone()))?;
                    self.fail_start(&id, &spec, &e);
                }
                return Err(Error::Io(e));
            }
        };
        self.start_on_vm(key, reason, vm, starting)
    }

    /// `starting` is the container's lifecycle lock, held by start_inner:
    /// this attempt keeps it until the guest has the process, so a stop,
    /// kill or remove acts on it only then, and lets go before handing
    /// over input sent ahead of the start (see below).
    fn start_on_vm(
        &self,
        key: &str,
        reason: Start,
        vm: Arc<VmLink>,
        starting: MutexGuard<'_, u64>,
    ) -> Result<(), Error> {
        let mut starting = Some(starting);
        let (id, layers, argv, mut spec, size, gate) = {
            let mut st = self.lock();
            let id = resolve(&st, key)?;
            // Under the same lock as Lost: either this claim belongs to
            // the live VM, or Lost will observe it as Running and end it.
            if vm.is_disconnected() {
                let spec = st.containers[&id].spec.clone();
                drop(st);
                let _ = vm.is_lost();
                if reason != Start::VmRecovery {
                    self.fail_start(&id, &spec, &"the VM stopped");
                }
                return Err(Error::Io(io::Error::other("the VM stopped")));
            }
            // Kiri stopped or stopping (Stop, the VM's sleep on request): the
            // restart policy waits for Start, still pending, so Stop holds it.
            if reason != Start::User
                && (self.is_stopped() || self.parking.load(std::sync::atomic::Ordering::SeqCst))
            {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    STOPPED,
                )));
            }
            // M2.21: same unpublished-restore refusal as `start_inner`,
            // rechecked at the claim under the lock.
            if let Some(e) = self.restore_not_published_error(&st, &id) {
                return Err(e);
            }
            let c = st.containers.get_mut(&id).expect("resolved");
            if (reason == Start::VmRecovery && !recover_after_vm_loss(c))
                || (reason == Start::Restart && c.stopped_by_user)
            {
                return Ok(());
            }
            match c.status {
                Status::Running => return Ok(()),
                Status::Exited if c.spec.auto_remove => {
                    return Err(Error::Conflict("container is being removed".into()));
                }
                _ => {}
            }
            // A start by the restart policy: only while it is still pending.
            // A `stop` takes that away (mark_stopped) and answered as if it
            // ended the container, so it must not start after all.
            if reason != Start::User && !std::mem::take(&mut c.restart_pending) {
                return Ok(());
            }
            let argv = c.argv();
            if argv.is_empty() {
                return Err(Error::BadRequest("no command specified".into()));
            }
            c.status = Status::Running;
            c.restart_pending = false;
            c.started = Some(SystemTime::now());
            c.finished = None;
            c.oom_killed = false;
            c.vm_stopped = false;
            // `docker run --rm` without -d: its client is reading the output
            // and the log goes with the container, so it stays in memory.
            if c.spec.auto_remove && !c.attached.is_empty() {
                lock_log(&c.log).keep_in_memory();
            }
            if reason == Start::User {
                c.stopped_by_user = false;
                c.restart_count = 0;
            }
            // Shut under the same lock that marks it Running: an exec or
            // copy that sees Running also finds the gate shut.
            let gate = c.begin_start();
            // This run's exit, once reported, counts one more.
            let exits = c.exits;
            c.start_owed = true;
            let out = (
                id.clone(),
                c.layers.clone(),
                argv,
                c.spec.clone(),
                c.size.or(c.spec.console_size),
                (gate, exits),
            );
            drop_unstarted_execs(&mut st.execs, &id);
            // A volume is filled from the image by the first start that
            // finds it empty, while that start is under way. Collected
            // here, under the lock that shut the gate just above, and only
            // of gates shut already by other containers: every wait below
            // is for a start that began earlier than this one, and each of
            // those gates belongs to that one start alone (see `StartGate`),
            // so no two starts can wait for each other. (A container that
            // shares nothing with an earlier start has no wait at all.)
            let earlier = shared_volume_gates(&st, &id, &out.3);
            let halted = self.halting();
            (
                out.0,
                out.1,
                out.2,
                out.3,
                out.4,
                (out.5.0, out.5.1, earlier, halted),
            )
        };
        self.clear_stopping_op(&id);
        self.mark_volumes_dirty(spec.volumes.iter().chain(&spec.anon_volumes));
        let (gate, exits, earlier, halted_at_claim) = gate;
        // A bind source that is a link is followed again at every start, as
        // Docker does: re-pointing it between runs (a `current` release
        // link) mounts the new target; stale pre-fix mounts are refused here.
        spec.mounts = match super::api::revalidate_and_refresh_mounts(
            self,
            &spec.mounts,
            &spec.mount_info,
            !spec.mount_label.is_empty(),
        ) {
            Ok(m) => m,
            Err(e) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        super::api::refresh_ssh_agent_mounts(&spec.mount_info);
        #[cfg(target_os = "macos")]
        if spec.mounts.iter().any(|m| m.starts_with("/mnt/mac/")) {
            super::watch::notify();
        }
        let mut hostname = if spec.hostname.is_empty() {
            id[..12].to_owned()
        } else {
            spec.hostname.clone()
        };
        let mut domainname = spec.domainname.clone();
        // `--network container:<id>`: that container's namespace, hostname
        // and /etc files, as with Docker.
        let mut joined_mode = None;
        let joined = match spec.network_mode.strip_prefix("container:") {
            Some(target) => match self.network_container(&id, target) {
                Ok((target, h, d, mode)) => {
                    (hostname, domainname) = (h, d);
                    joined_mode = Some(mode);
                    Some(target)
                }
                Err(e) => {
                    self.fail_start(&id, &spec, &e);
                    return Err(e);
                }
            },
            None => None,
        };
        // `--pid container:<id>`: that container's PID namespace; it has to
        // be running, as with Docker.
        let pid_joined = match spec
            .pid_mode
            .strip_prefix("container:")
            .map(|t| self.pid_container(&id, t))
        {
            Some(Ok(target)) => Some(target),
            Some(Err(e)) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
            None => None,
        };
        // `--ipc container:<id>`: that container's IPC namespace and /dev/shm;
        // it has to be running and shareable, as with Docker.
        let ipc_joined = match spec.host_opts["IpcMode"]
            .as_str()
            .and_then(|m| m.strip_prefix("container:"))
            .map(|t| self.ipc_container(&id, t))
        {
            Some(Ok(target)) => Some(target),
            Some(Err(e)) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
            None => None,
        };
        let mut flags = 0;
        if spec.pid_mode == "host" {
            flags |= run_flags::PID_HOST;
        }
        // The network's subnet, checked against the host's once more before
        // its first container (#489).
        let net = {
            let mut nets = self.lock_networks();
            match nets.settle(&spec.network_mode) {
                Ok(()) => nets.find(&spec.network_mode).cloned(),
                Err(e) => {
                    drop(nets);
                    let e = Error::Conflict(e);
                    self.fail_start(&id, &spec, &e);
                    return Err(e);
                }
            }
        };
        let links = match net
            .as_ref()
            .map(|n| self.link_hosts(&id, &spec, n))
            .transpose()
        {
            Ok(l) => l.unwrap_or_default(),
            Err(e) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        let host_binding = match bridge_host_binding(net.as_ref(), &spec.ports) {
            Ok(d) => d,
            Err(e) => {
                let e = Error::BadRequest(e);
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        let mut dns_names: Vec<String> = Vec::new();
        let mut net6_opts: Vec<String> = Vec::new();
        let (bridge, ip, prefix, gateway) = match net.as_ref().map(|n| n.driver.as_str()) {
            Some("host") => {
                flags |= run_flags::NET_HOST;
                // Pass the default bridge's gateway and prefix so the VM's
                // agent can bring up kiri0 on demand for host-network DNS
                // before any bridged container starts, while keeping `bridge`
                // empty so this container is not treated as bridged.
                let (prefix, gateway) = self
                    .lock_networks()
                    .find("bridge")
                    .map_or((0, [0; 4]), |b| (b.prefix, b.gateway));
                (String::new(), [0; 4], prefix, gateway)
            }
            Some("bridge") => {
                let n = net.as_ref().expect("matched");
                let ip = match super::network::parse_ip(&spec.ipv4_address) {
                    Some(want) => self
                        .lock_networks()
                        .reserve(&n.name, want)
                        .map(|()| want)
                        .map_err(Error::Conflict),
                    None => {
                        let avoid = self.wanted_addresses(&n.name);
                        self.lock_networks()
                            .allocate_avoiding(&n.name, &avoid)
                            .ok_or_else(|| {
                                Error::Conflict(format!(
                                    "no free address left on network {}",
                                    n.name
                                ))
                            })
                    }
                };
                let ip = match ip {
                    Ok(ip) => ip,
                    Err(e) => {
                        self.fail_start(&id, &spec, &e);
                        return Err(e);
                    }
                };
                let ip6 = if spec.ipv6_disabled("eth0") {
                    Ok(None)
                } else {
                    self.allocate_ip6(n, &spec.ipv6_address)
                };
                match ip6 {
                    Ok(ip6) => {
                        if let Some(c) = self.lock().containers.get_mut(&id) {
                            c.ip6 = ip6;
                        }
                        if let (Some(a), Some(v)) = (ip6, &n.v6) {
                            net6_opts.push(format!(
                                "{}={}/{}",
                                kiri_proto::net_opts::IP6,
                                super::network::ip6_str(a),
                                v.prefix
                            ));
                            net6_opts.push(format!(
                                "{}={}",
                                kiri_proto::net_opts::GW6,
                                super::network::ip6_str(v.gateway)
                            ));
                        }
                        if n.internal {
                            net6_opts.push(format!("{}=1", kiri_proto::net_opts::INTERNAL));
                        }
                        if n.no_ipv4 {
                            net6_opts.push(format!("{}=1", kiri_proto::net_opts::NO_IPV4));
                        }
                        if n.no_gateway4() {
                            net6_opts.push(format!("{}=1", kiri_proto::net_opts::NO_GATEWAY4));
                        }
                        if n.icc_disabled() {
                            net6_opts.push(format!("{}=1", kiri_proto::net_opts::NO_ICC));
                        }
                        net6_opts.push(format!("{}={}", kiri_proto::net_opts::NETWORK, n.name));
                    }
                    Err(e) => {
                        self.lock_networks().release(&n.name, ip);
                        self.fail_start(&id, &spec, &e);
                        return Err(e);
                    }
                }
                // User-defined networks resolve container names, as Docker's do;
                // the default bridge does not.
                if !n.builtin() {
                    flags |= run_flags::DNS_GATEWAY;
                    let name = self
                        .lock()
                        .containers
                        .get(&id)
                        .map(|c| c.name.clone())
                        .unwrap_or_default();
                    dns_names.push(name);
                    dns_names.extend(spec.aliases.iter().cloned());
                    dns_names.push(hostname.clone());
                } else {
                    // On the default bridge and connected to a user network
                    // before it started (k3d's load balancer): its other
                    // networks are plugged in only once it runs, so the
                    // embedded DNS is its resolver from the start, and answers
                    // their names from the start, as on Docker, not after the
                    // program has looked them up (#449). Its own name is not
                    // registered on the bridge.
                    let user = self.user_network_bridges(&spec);
                    if !user.is_empty() {
                        flags |= run_flags::DNS_GATEWAY;
                        net6_opts.extend(
                            user.iter()
                                .map(|b| format!("{}={b}", kiri_proto::net_opts::DNS_BRIDGE)),
                        );
                    }
                }
                (n.bridge.clone(), ip, n.prefix, n.gateway)
            }
            Some(_) => {
                flags |= run_flags::NET_NONE;
                (String::new(), [0; 4], 0, [0; 4])
            }
            None if joined.is_some() => (String::new(), [0; 4], 0, [0; 4]),
            None => {
                let e = Error::NotFound(format!("network {} not found", spec.network_mode));
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        if ip != [0; 4] {
            if let Some(c) = self.lock().containers.get_mut(&id) {
                c.ip = Some(ip);
                c.first_if = Some(0);
            }
        }
        // A restarted container keeps its writable layer, so only --rm deletes it.
        if spec.auto_remove {
            flags |= run_flags::REMOVE;
        }
        if spec.tty {
            flags |= run_flags::TTY;
        }
        if spec.open_stdin {
            flags |= run_flags::STDIN;
        }
        if spec.privileged {
            flags |= run_flags::PRIVILEGED;
        }
        if spec.init == Some(true) {
            flags |= run_flags::INIT;
        }
        flags |= spec.security_flags();
        let attach_extra_nets = !spec.extra_networks.is_empty()
            && flags & (run_flags::NET_HOST | run_flags::NET_NONE) == 0
            && joined.is_none();
        if attach_extra_nets {
            flags |= run_flags::HOLD_EXEC;
        }
        // Every container can reach the Mac (or Windows host on WSL 2), as with
        // Docker Desktop and OrbStack. --add-host and links come first:
        // /etc/hosts takes the first match, so `--add-host host.docker.internal:IP`
        // overrides Kiri's, as on Docker.
        let mut hosts = spec.extra_hosts.clone();
        hosts.extend(links);
        let host_ip = if crate::hostrelay::wsl_host_active() {
            crate::hostrelay::WSL_HOST_ADDR_STR
        } else {
            super::ports::HOST_ADDR
        };
        hosts.push(format!(
            "{host_ip}\thost.docker.internal host.kiri.internal"
        ));
        hosts.push(format!("{host_ip}\tgateway.docker.internal"));
        let mut opts = net_opts(&spec, joined.as_deref(), &domainname);
        opts.extend(net6_opts);
        opts.extend(pid_joined.map(|t| format!("{}={t}", kiri_proto::net_opts::PIDNS)));
        // Joining a host-network container is the host's namespace too: its
        // net.* sysctls would change the whole VM (or Linux host).
        let joined_host = joined_mode.is_some_and(|m| {
            self.lock_networks()
                .find(&m)
                .is_some_and(|n| n.driver == "host")
        });
        let mut host_opts = match spec.start_opts(flags & run_flags::NET_HOST != 0 || joined_host) {
            Ok(o) => o,
            Err(e) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        if let Some(target) = ipc_joined {
            host_opts.retain(|l| !l.starts_with("ipc\tcontainer\t"));
            host_opts.push(format!("ipc\tcontainer\t{target}"));
        }
        let container_name = self
            .lock()
            .containers
            .get(&id)
            .map(|c| c.name.clone())
            .unwrap_or_default();
        if let Some(opt) = k8s_timer_slack_opt(&container_name, &spec) {
            host_opts.push(opt);
        }
        if let Some(opt) = machine_devsync_opt(&container_name, &spec) {
            host_opts.push(opt);
        }
        if let Err(e) = self.restore_layers(&vm, &layers) {
            self.fail_start(&id, &spec, &e);
            return Err(e);
        }
        let seccomp = match spec.seccomp_program() {
            Ok(p) => p,
            Err(e) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        // Waits for the fill of a volume this container shares with a start
        // still under way, as it did when the guest's one thread did the
        // fill: else it would run on a half-filled volume. No lock is held.
        // If that start failed, its gate is open too and this one finds the
        // volume still empty and fills it; if that container was removed,
        // its gate (an Arc kept here) was opened by its start's guard all
        // the same.
        for g in &earlier {
            g.wait();
        }
        // The guest knows nothing of this container while it waits, so a
        // stop signal sent meanwhile (Kiri's Stop, the VM's sleep, the
        // daemon's shutdown: each sets its flag before it signals) was
        // dropped there. Looked at again under the lock Stop reads the
        // containers with: running it now would leave it running after Stop.
        // It ends as a start that failed, which Stop sees as no longer Running.
        if !earlier.is_empty()
            && let Some(e) = self
                .refuse_waited_start(&id, &spec, reason, halted_at_claim, || vm.is_disconnected())
        {
            return Err(e);
        }
        let cancelled = || gate.0.cancel.load(std::sync::atomic::Ordering::SeqCst);
        let run_once = || {
            let net_args = kiri_proto::Net {
                bridge: &bridge,
                ip,
                prefix,
                gateway,
                extra_hosts: &hosts,
                dns_names: &dns_names,
                opts: &opts,
            };
            vm.run(
                &id,
                &layers,
                &argv,
                &spec.env,
                &spec.cwd,
                &spec.user,
                &hostname,
                flags,
                net_args,
                &spec.mounts,
                &spec.limits.wire(),
                spec.caps,
                &host_opts,
                &seccomp,
                &gate.0.cancel,
            )
        };
        let mut started = if cancelled() {
            Err(io::Error::other("cancelled before it reached the guest"))
        } else {
            run_once()
        };
        // `VmLink::layers` avoids redundant `LayerQuery` round-trips on hot starts;
        // if an unpacked layer was deleted on the guest's disk while the VM stayed
        // up (`start-restores-layer`), evict its cached digests, re-query/re-send
        // the missing layer(s), and retry once.
        if let Err(ref e) = started
            && !cancelled()
            && is_missing_unpacked_layer_error(&e.to_string())
        {
            vm.forget_layers(&layers);
            if let Err(restore_err) = self.restore_layers(&vm, &layers) {
                self.fail_start(&id, &spec, &restore_err);
                return Err(restore_err);
            }
            started = if cancelled() {
                Err(io::Error::other("cancelled before it reached the guest"))
            } else {
                run_once()
            };
        }
        if let Ok(pid) = started
            && let Some(c) = self
                .lock()
                .containers
                .get_mut(&id)
                .filter(|c| c.status == Status::Running)
        {
            c.pid = pid;
        }
        // A failed start is cleaned up before the gate opens, as on every
        // earlier failure above: an exec or a copy waiting on it then finds
        // the container as the failure left it, not half-way there.
        if let Err(e) = started {
            let e = self.map_guest_rofs_io(e, false);
            crate::diag::warn!(
                "container did not start",
                id = &id[..12],
                image = spec.image,
                error = e
            );
            let msg = kiri_proto::fmt_err_chain(&e);
            let oci_refused = msg.starts_with("unable to start container process: ");
            let user_refused =
                msg.starts_with("unable to find user ") || msg.starts_with("unable to find group ");
            match gate.0.cancelled_by() {
                // Docker refuses a start that a removal got to first before
                // the start touches the container: its exit code stays 0,
                // which is what a waiter on the removed container gets.
                Some(Cancel::Removed) => self.fail_start_code(&id, &spec, 0),
                // A stuck start that a stop or kill ended: its first process
                // was killed, as the stop or kill would have killed it.
                Some(Cancel::Stopped) => self.fail_start_code(&id, &spec, 128 + libc::SIGKILL),
                None => {
                    self.fail_start(&id, &spec, &e);
                    if (oci_refused || user_refused) && exits == 0 && !spec.auto_remove {
                        let mut st = self.lock();
                        if let Some(c) = st
                            .containers
                            .get_mut(&id)
                            .filter(|c| c.status == Status::Exited && c.exits == 1)
                        {
                            c.status = Status::Created;
                            c.exits = 0;
                            c.started = None;
                            c.finished = None;
                        }
                        drop(st);
                        self.save();
                    }
                }
            }
            if let Some(cancelled_err) = cancelled_start_error(gate.0.cancelled_by(), &id) {
                return Err(cancelled_err);
            }
            if oci_refused {
                return Err(Error::BadRequest(msg));
            }
            return Err(Error::Io(e));
        }
        if attach_extra_nets {
            for (i, extra) in spec.extra_networks.iter().enumerate() {
                let n = i as u32 + 1;
                let sync = self.names_sync(&id);
                let _order = sync
                    .as_ref()
                    .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
                match self.attach_network(&vm, &id, n, extra, false) {
                    Ok((net, ip, ip6)) => {
                        if let Some(c) = self.lock().containers.get_mut(&id) {
                            c.extra_ips.push((net.name.clone(), ip));
                            c.extra_ifs.push((net.name.clone(), n));
                            if let Some(a) = ip6 {
                                c.extra_ip6s.push((net.name, a));
                            }
                        }
                    }
                    Err(e) => crate::diag::warn!(
                        "container not attached to a network",
                        id = &id[..12],
                        network = extra.name,
                        error = format!("{e:?}")
                    ),
                }
            }
            if let Err(e) = vm.start_exec(&id) {
                crate::diag::warn!("container start_exec failed", id = &id[..12], error = e);
            }
        }
        // Before anything below, which may itself exec (a health probe),
        // and after the pid and all configured networks are in place: order
        // port publishing against operations waiting on the start gate.
        let sync = self.names_sync(&id);
        let order = sync
            .as_ref()
            .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
        drop(gate);
        if let (true, Some((rows, cols))) = (spec.tty, size) {
            let _ = vm.resize(&id, rows, cols);
        }
        // A container that left all its networks keeps its `-p` bindings
        // but has no address for them, as on Docker, where it publishes none.
        // On a Linux host, `--network host` is the daemon's own network
        // namespace, so published ports are discarded at start as on Docker
        // and the container binds them itself (#764); on macOS it runs in the
        // VM's network namespace, so the Mac still forwards to 127.0.0.1 there.
        let forward_mode = if flags & run_flags::NET_HOST != 0 {
            "host"
        } else if flags & run_flags::NET_NONE != 0 || joined.is_some() {
            "none"
        } else {
            spec.network_mode.as_str()
        };
        if !spec.ports.is_empty()
            && let Some(target) =
                port_forward_target(forward_mode, Some(ip), cfg!(target_os = "linux"))
        {
            match super::ports::start(vm.clone(), &id, &spec.ports, target, host_binding) {
                Ok(fw) => {
                    let mut st = self.lock();
                    if let Some(c) = st
                        .containers
                        .get_mut(&id)
                        .filter(|c| c.status == Status::Running && !vm.is_disconnected())
                    {
                        c.forwards = Some(fw);
                    } else {
                        drop(st);
                        drop(fw);
                    }
                }
                Err(e) => {
                    crate::diag::warn!(
                        "ports not published; container stopped",
                        id = &id[..12],
                        error = e
                    );
                    // Docker refuses to run a container whose ports clash:
                    // no `start` for it.
                    if let Some(c) = self.lock().containers.get_mut(&id) {
                        c.start_owed = false;
                    }
                    let _ = vm.kill(&id, libc::SIGKILL as u32);
                    return Err(Error::Conflict(e.to_string()));
                }
            }
        }
        drop(order);
        if vm.is_disconnected() {
            self.fail_start(&id, &spec, &"the VM stopped");
            return Err(Error::Io(io::Error::other("the VM stopped")));
        }
        // The guest has the process now: deliver input that arrived early.
        // It is drained before the container goes live, so input still
        // arriving meanwhile (and its CloseStdin) queues behind it rather
        // than overtaking it.
        loop {
            let (early, close) = match self.take_early(&id, exits) {
                Early::Input(early) => (early, false),
                Early::Live { close } => (Vec::new(), close),
                // Exited already (its exit overtook the end of a start that
                // waited for its root): not live, and no `start` after its
                // `die`.
                Early::Gone => return Ok(()),
            };
            if early.is_empty() {
                if close {
                    let _ = vm.close_stdin(&id);
                }
                break;
            }
            // The guest takes no more of this than the program reads, which
            // may be never: a stop or kill must not wait behind it for the
            // container's lock. The process is there to signal now, and its
            // exit ends this hand-over (its window closes) and the loop.
            drop(starting.take());
            let _ = vm.input(&id, &early);
        }
        self.health_start(&id);
        if !spec.auto_remove {
            self.save();
        }
        Ok(())
    }

    /// The next step in making a started container live (see
    /// `start_on_vm`), under the lock: input that arrived early to deliver
    /// first, or live now (and whether its stdin closed early), its `start`
    /// sent, or nothing, when this run (`exits`: its count of exits when it
    /// started) has already exited. Its exit is reported apart from the
    /// start, and with a start that waits for a new volume to fill it can
    /// come first: the container is then not made live again, which would
    /// send the next run's early input straight to a guest that has no
    /// process for it; what was early for this run goes with it, and its
    /// exit sent the `start` before its `die`.
    fn take_early(&self, id: &str, exits: u64) -> Early {
        let mut st = self.lock();
        let Some(c) = st.containers.get_mut(id) else {
            return Early::Gone;
        };
        if c.status != Status::Running || c.exits != exits {
            c.early_input.clear();
            c.early_close = false;
            return Early::Gone;
        }
        let early = std::mem::take(&mut c.early_input);
        if !early.is_empty() {
            return Early::Input(early);
        }
        c.live = true;
        if std::mem::take(&mut c.start_owed) {
            // Under the lock, so its exit, reported under it too, sends its
            // `die` only after this.
            let (image, attrs) = (c.spec.image.clone(), container_attrs(c));
            self.emit_container_with("start", id, &image, attrs, &[]);
        }
        Early::Live {
            close: std::mem::take(&mut c.early_close),
        }
    }

    /// Sends an event to every listener and keeps it for `--since`.
    pub fn emit(
        &self,
        typ: &str,
        action: &str,
        actor: &str,
        attributes: serde_json::Map<String, serde_json::Value>,
        legacy: Option<(&str, &str)>,
    ) {
        log_event(typ, action, actor, &attributes);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut ev = serde_json::json!({
            "Type": typ,
            "Action": action,
            "Actor": {"ID": actor, "Attributes": attributes},
            "scope": "local",
            "time": now.as_secs(),
            "timeNano": now.as_nanos() as u64,
        });
        // Old clients read `status`, `id` and `from` on container events.
        if let Some((id, from)) = legacy {
            ev["status"] = action.into();
            ev["id"] = id.into();
            ev["from"] = from.into();
        }
        let mut e = self.events.lock().unwrap_or_else(|e| e.into_inner());
        e.recent.push_back(ev.clone());
        while e.recent.len() > RECENT_EVENTS {
            e.recent.pop_front();
        }
        e.listeners.retain(|tx| {
            !matches!(
                tx.try_send(ev.clone()),
                Err(std::sync::mpsc::TrySendError::Disconnected(_))
            )
        });
    }

    /// Kept events, and a receiver for the ones to come.
    pub fn subscribe(&self) -> (Vec<serde_json::Value>, Receiver<serde_json::Value>) {
        let (tx, rx) = std::sync::mpsc::sync_channel(EVENT_QUEUE);
        let mut e = self.events.lock().unwrap_or_else(|e| e.into_inner());
        e.listeners.push(tx);
        (e.recent.iter().cloned().collect(), rx)
    }

    /// A container event, with its name, image and labels as attributes.
    pub fn emit_container(&self, action: &str, id: &str, extra: &[(&str, String)]) {
        let Some((image, attrs)) = self
            .lock()
            .containers
            .get(id)
            .map(|c| (c.spec.image.clone(), container_attrs(c)))
        else {
            return;
        };
        self.emit_container_with(action, id, &image, attrs, extra);
    }

    fn emit_container_with(
        &self,
        action: &str,
        id: &str,
        image: &str,
        mut attrs: serde_json::Map<String, serde_json::Value>,
        extra: &[(&str, String)],
    ) {
        for (k, v) in extra {
            attrs.insert((*k).to_owned(), v.clone().into());
        }
        self.emit("container", action, id, attrs, Some((id, image)));
    }

    /// An image event, as Docker sends one: `pull`, `tag`, `untag`,
    /// `delete`, `load`. Open windows refresh their image list on it.
    pub fn emit_image(&self, action: &str, id: &str, name: &str) {
        let mut attrs = serde_json::Map::new();
        attrs.insert("name".into(), name.into());
        self.emit("image", action, id, attrs, None);
    }

    /// A volume event: `create` or `destroy`.
    fn emit_volume(&self, action: &str, name: &str) {
        let mut attrs = serde_json::Map::new();
        attrs.insert("driver".into(), "local".into());
        self.emit("volume", action, name, attrs, None);
    }

    fn emit_network(&self, action: &str, net: &super::network::Network, container: &str) {
        let mut attrs = serde_json::Map::new();
        attrs.insert("container".into(), container.into());
        attrs.insert("name".into(), net.name.clone().into());
        attrs.insert("type".into(), net.driver.clone().into());
        self.emit("network", action, &net.id, attrs, None);
    }

    /// The guest bridges of the container's other networks that are
    /// user-defined, whose names its embedded DNS resolves.
    fn user_network_bridges(&self, spec: &Spec) -> Vec<String> {
        let nets = self.lock_networks();
        spec.extra_networks
            .iter()
            .filter_map(|x| {
                nets.find(&x.name)
                    .filter(|n| n.driver == "bridge" && !n.builtin() && !n.bridge.is_empty())
                    .map(|n| n.bridge.clone())
            })
            .collect()
    }

    /// Fixed addresses containers not running ask for on a network: an
    /// automatic address passes over them, so they are free when those start.
    fn wanted_addresses(&self, network: &str) -> Vec<[u8; 4]> {
        let st = self.lock();
        let mut out = Vec::new();
        for c in st
            .containers
            .values()
            .filter(|c| c.status != Status::Running)
        {
            if c.spec.network_mode == network {
                out.extend(super::network::parse_ip(&c.spec.ipv4_address));
            }
            out.extend(
                c.spec
                    .extra_networks
                    .iter()
                    .filter(|x| x.name == network)
                    .filter_map(|x| super::network::parse_ip(&x.ipv4_address)),
            );
        }
        out
    }

    /// For `--network container:<target>`: the target's id, hostname and
    /// domain name. It has to be running, as with Docker.
    /// Also the network mode the namespace finally belongs to (following
    /// `container:` chains), so the caller can tell a host-network one.
    fn network_container(
        &self,
        id: &str,
        target: &str,
    ) -> Result<(String, String, String, String), Error> {
        let st = self.lock();
        let target = resolve(&st, target)?;
        if target == id {
            return Err(Error::BadRequest("cannot join own network".into()));
        }
        let c = st.containers.get(&target).expect("resolved");
        if c.status != Status::Running {
            return Err(Error::Conflict(format!(
                "cannot join network of a non running container: {target}"
            )));
        }
        let hostname = if c.spec.hostname.is_empty() {
            c.short_id().to_owned()
        } else {
            c.spec.hostname.clone()
        };
        let mut mode = c.spec.network_mode.clone();
        for _ in 0..8 {
            let Some(next) = mode
                .strip_prefix("container:")
                .and_then(|t| resolve(&st, t).ok())
                .and_then(|t| st.containers.get(&t))
            else {
                break;
            };
            mode = next.spec.network_mode.clone();
        }
        Ok((target, hostname, c.spec.domainname.clone(), mode))
    }

    /// For `--pid container:<target>`: the target's id. It has to be
    /// running, as with Docker.
    fn pid_container(&self, id: &str, target: &str) -> Result<String, Error> {
        let st = self.lock();
        let target = resolve(&st, target)?;
        if target == id {
            return Err(Error::BadRequest("cannot join own PID namespace".into()));
        }
        if st
            .containers
            .get(&target)
            .is_none_or(|c| c.status != Status::Running)
        {
            return Err(Error::Conflict(format!(
                "cannot join PID of a non running container: {target}"
            )));
        }
        Ok(target)
    }

    /// For `--ipc container:<target>`: the target's id. It has to be running
    /// and created with `IpcMode: "shareable"`, as with Docker.
    fn ipc_container(&self, id: &str, target: &str) -> Result<String, Error> {
        let st = self.lock();
        let target = resolve(&st, target)?;
        if target == id {
            return Err(Error::BadRequest("cannot join own IPC".into()));
        }
        let Some(c) = st
            .containers
            .get(&target)
            .filter(|c| c.status == Status::Running)
        else {
            return Err(Error::Conflict(format!(
                "cannot join IPC of a non running container: {target}"
            )));
        };
        if c.spec.host_opts["IpcMode"].as_str() != Some("shareable") {
            return Err(Error::BadRequest(format!(
                "container {target}: non-shareable IPC (hint: use IpcMode:shareable for the donor container)"
            )));
        }
        Ok(target)
    }

    /// `--link` lines for /etc/hosts, as Docker writes them: `ip alias
    /// hostname name`. Linked containers must be running; on the default
    /// bridge (which has no DNS) they must be on it too. The lines are fixed
    /// at start: a linked container that restarts with another address is
    /// not followed (Docker rewrites them; restart this one).
    fn link_hosts(
        &self,
        id: &str,
        spec: &Spec,
        net: &super::network::Network,
    ) -> Result<Vec<String>, Error> {
        let st = self.lock();
        let me = st
            .containers
            .get(id)
            .map(|c| c.name.clone())
            .unwrap_or_default();
        let mut out = Vec::new();
        for l in &spec.links {
            let c = st.containers.get(&l.id).ok_or_else(|| {
                Error::NotFound(format!("could not get container for {}", l.name))
            })?;
            if c.status != Status::Running {
                return Err(Error::Conflict(format!(
                    "Cannot link to a non running container: /{} AS /{me}/{}",
                    c.name, l.alias
                )));
            }
            let ip = if c.spec.network_mode == net.name {
                c.ip
            } else {
                c.extra_ips
                    .iter()
                    .find(|(n, _)| *n == net.name)
                    .map(|(_, ip)| *ip)
            };
            let Some(ip) = ip else {
                if net.name == "bridge" {
                    return Err(Error::BadRequest(format!(
                        "Cannot link to /{}, as it does not belong to the default network",
                        c.name
                    )));
                }
                continue;
            };
            let hostname = if c.spec.hostname.is_empty() {
                c.short_id()
            } else {
                c.spec.hostname.as_str()
            };
            // A user network's DNS already answers the container's own names
            // (Compose's `links: [db]`) and follows it across restarts; a
            // fixed line would not.
            if net.name != "bridge" {
                let aliases: &[String] = if c.spec.network_mode == net.name {
                    &c.spec.aliases
                } else {
                    c.spec
                        .extra_networks
                        .iter()
                        .find(|x| x.name == net.name)
                        .map_or(&[], |x| &x.aliases)
                };
                if l.alias == c.name || l.alias == hostname || aliases.contains(&l.alias) {
                    continue;
                }
            }
            let mut names = format!("{} {hostname}", l.alias);
            if l.alias != c.name {
                names.push(' ');
                names.push_str(&c.name);
            }
            out.push(format!("{}\t{names}", super::network::ip_str(ip)));
        }
        Ok(out)
    }

    /// The look after a start's wait (see the call): `Some(error)` when the
    /// start must end instead of running, already failed (`fail_start`).
    /// `vm_gone` is read under the engine lock. A start by the restart
    /// policy or recovery took `restart_pending` at its claim; refused
    /// because Kiri began to stop, it puts it back under that same lock, so
    /// Stop's hold keeps the container (Exited, pending) whether its loop
    /// ran before or after this, and Start brings it back, as the same error
    /// at the top of `start_on_vm` leaves it. Not when the VM is gone
    /// (recovery and Lost own that) and not for `--rm` (`comes_back`).
    fn refuse_waited_start(
        &self,
        id: &str,
        spec: &Spec,
        reason: Start,
        halted_at_claim: bool,
        vm_gone: impl FnOnce() -> bool,
    ) -> Option<Error> {
        let (gone, refuse) = {
            let mut st = self.lock();
            let gone = vm_gone();
            let refuse = refuse_after_wait(halted_at_claim, self.halting(), gone);
            if refuse
                && !gone
                && reason != Start::User
                && let Some(c) = st.containers.get_mut(id)
            {
                c.restart_pending = true;
            }
            (gone, refuse)
        };
        if !refuse {
            return None;
        }
        let e = if gone {
            Error::Io(io::Error::other("the VM stopped"))
        } else {
            Error::Io(io::Error::new(io::ErrorKind::WouldBlock, STOPPED))
        };
        self.fail_start(id, spec, &e);
        Some(e)
    }

    /// Records a start that never reached the guest as an immediate exit,
    /// with the exit code Docker gives that failure (see `start_exit_code`).
    /// A start the VM's crash ended keeps the crash's exit (255).
    fn fail_start(&self, id: &str, spec: &Spec, err: &dyn std::fmt::Debug) {
        self.fail_start_code(id, spec, start_exit_code(&format!("{err:?}")));
    }

    /// `fail_start` with the exit code given.
    fn fail_start_code(&self, id: &str, spec: &Spec, code: i32) {
        let vm = self.link.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(vm) = vm {
            let _ = vm.is_lost();
        }
        let mut st = self.lock();
        // Lost may have run before this start finished allocating addresses.
        // Reclaim those even when preserving the crash's exit accounting.
        if let Some(c) = st.containers.get_mut(id) {
            // A start that failed sends no `start`.
            c.start_owed = false;
            if let Some(ip) = c.ip.take() {
                self.release_ip(&c.spec.network_mode, ip);
            }
            for (net, ip) in std::mem::take(&mut c.extra_ips) {
                self.release_ip(&net, ip);
            }
            c.first_if = None;
            c.extra_ifs.clear();
            self.release_ip6s(c);
        }
        if !spec.auto_remove && st.containers.get(id).is_some_and(|c| c.vm_stopped) {
            return;
        }
        let actor = st
            .containers
            .get(id)
            .map(|c| (c.spec.image.clone(), container_attrs(c)));
        if let Some(c) = st.containers.get_mut(id) {
            c.status = Status::Exited;
            c.exits += 1;
            c.exit_code = code;
            c.finished = Some(SystemTime::now());
            c.attached.clear();
            finish_bounded_attached(&mut c.bounded_attached, attach_end::SHUTDOWN);
            lock_log(&c.log).end_follow();
        }
        if let Some(h) = st.health.get_mut(id) {
            close_monitor(h);
        }
        // `--rm`: Docker removes a container whose start failed, and an
        // attached `docker run --rm` waits for exactly that (condition
        // "removed") before it reports the error; without it, it hung.
        let removed = if spec.auto_remove {
            st.containers.remove(id)
        } else {
            None
        };
        if removed.is_some() {
            st.execs.retain(|_, e| e.container_id != id);
            note_removed(&mut st, id, code);
        } else {
            drop_unstarted_execs(&mut st.execs, id);
        }
        drop(st);
        self.changed.notify_all();
        if let Some(c) = removed {
            super::selinux::release_container_labels(&c.spec.process_label, &c.spec.mount_label);
            if let Some(vm) = self.awake() {
                let _ = vm.remove(id);
            }
            lock_log(&c.log).remove();
            for v in self.unshared(c.spec.anon_volumes) {
                self.delete_volume_data(&v);
            }
            if let Some((image, attrs)) = actor {
                self.emit_container_with("destroy", id, &image, attrs, &[]);
            }
        }
        if !spec.auto_remove {
            self.save();
        }
    }

    pub fn lock_net(&self) -> MutexGuard<'_, Networks> {
        self.lock_networks()
    }

    fn lock_networks(&self) -> MutexGuard<'_, Networks> {
        self.networks.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn release_ip(&self, network: &str, ip: [u8; 4]) {
        let mut nets = self.lock_networks();
        let name = nets.find(network).map(|n| n.name.clone());
        if let Some(name) = name {
            nets.release(&name, ip);
        }
    }

    /// Gives back a stopped container's IPv6 addresses.
    fn release_ip6s(&self, c: &mut Container) {
        let mut nets = self.lock_networks();
        if let Some(ip) = c.ip6.take() {
            if let Some(name) = nets.find(&c.spec.network_mode).map(|n| n.name.clone()) {
                nets.release6(&name, ip);
            }
        }
        for (net, ip) in std::mem::take(&mut c.extra_ip6s) {
            nets.release6(&net, ip);
        }
    }

    /// Fixed IPv6 addresses containers not running ask for on a network.
    fn wanted_addresses6(&self, network: &str) -> Vec<[u8; 16]> {
        let st = self.lock();
        let mut out = Vec::new();
        for c in st
            .containers
            .values()
            .filter(|c| c.status != Status::Running)
        {
            if c.spec.network_mode == network {
                out.extend(super::network::parse_ip6(&c.spec.ipv6_address));
            }
            out.extend(
                c.spec
                    .extra_networks
                    .iter()
                    .filter(|x| x.name == network)
                    .filter_map(|x| super::network::parse_ip6(&x.ipv6_address)),
            );
        }
        out
    }

    /// The container's IPv6 address on `n` if it has IPv6: the one asked
    /// for (`want`), or the next free one.
    fn allocate_ip6(
        &self,
        n: &super::network::Network,
        want: &str,
    ) -> Result<Option<[u8; 16]>, Error> {
        if n.v6.is_none() && want.is_empty() {
            return Ok(None);
        }
        let avoid = self.wanted_addresses6(&n.name);
        self.lock_networks()
            .allocate6(&n.name, super::network::parse_ip6(want), &avoid)
            .map_err(Error::Conflict)
    }

    /// Where `<host>` (a `*.kiri.localhost` or `*.kiri.local` name) should go:
    /// deterministic 3-tier resolution ordered by `(c.created, &c.id)` so a
    /// container's `dev.kiri.domain` label can never shadow another container's
    /// name/ID or Compose `<service>.<project>`, nor blackhole routing via an
    /// unroutable `--network none` container.
    pub fn route(&self, host: &str) -> Option<super::domains::Target> {
        let host = super::domains::parse_host_name(host)?;
        let name = host
            .strip_suffix(".kiri.localhost")
            .or_else(|| host.strip_suffix(".kiri.local"))?
            .to_owned();
        if !valid_domain_name(&name) {
            return None;
        }
        let st = self.lock();
        let mut running: Vec<&Container> = st
            .containers
            .values()
            .filter(|c| c.status == Status::Running)
            .collect();
        running.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        fn label_of<'a>(c: &'a Container, k: &str) -> &'a str {
            c.spec.labels.get(k).and_then(|v| v.as_str()).unwrap_or("")
        }

        // Tier 1: container name or >= 12-char container ID prefix.
        let tier1 = running.iter().copied().find(|c| {
            c.name.eq_ignore_ascii_case(&name) || (name.len() >= 12 && c.id.starts_with(&name))
        });
        // Tier 2: Compose `<service>.<project>` when both labels are non-empty.
        let tier2 = || {
            running.iter().copied().find(|c| {
                let s = label_of(c, "com.docker.compose.service");
                let p = label_of(c, "com.docker.compose.project");
                !s.is_empty() && !p.is_empty() && format!("{s}.{p}").eq_ignore_ascii_case(&name)
            })
        };
        // Tier 3: routable container (`--network host` or assigned IP) matching `dev.kiri.domain`.
        let tier3 = || {
            running.iter().copied().find(|c| {
                (c.spec.network_mode == "host" || c.ip.is_some())
                    && label_of(c, DOMAIN_LABEL)
                        .split(',')
                        .map(own_name)
                        .any(|d| !d.is_empty() && d.eq_ignore_ascii_case(&name))
            })
        };

        let c = tier1.or_else(tier2).or_else(tier3)?;
        let ip = if c.spec.network_mode == "host" {
            [127, 0, 0, 1]
        } else {
            c.ip?
        };
        Some(super::domains::Target {
            ip,
            id: c.id.clone(),
            label: c
                .spec
                .labels
                .get("dev.kiri.http.port")
                .and_then(|v| v.as_str())
                .and_then(|p| p.parse().ok()),
            published: c
                .spec
                .ports
                .iter()
                .filter(|b| b.proto != "udp")
                .map(|b| b.container_port)
                .collect(),
            exposed: c
                .spec
                .exposed
                .iter()
                .filter_map(|key| key.strip_suffix("/tcp")?.parse().ok())
                .collect(),
        })
    }

    #[cfg(test)]
    pub(super) fn mark_running_for_test(&self, id: &str, ip: [u8; 4]) {
        let mut st = self.lock();
        let c = st.containers.get_mut(id).unwrap();
        c.status = Status::Running;
        c.ip = Some(ip);
        c.first_if = Some(0);
    }

    /// Checks whether a `/proc/<pid>/cgroup` snapshot belongs to one of this
    /// engine's currently running containers under a root-owned `kiri/<id>`
    /// cgroup directory (#127). Prevents unprivileged host `unshare -Um` +
    /// `newuidmap` processes from impersonating containers on `docker.container.sock`.
    #[cfg(target_os = "linux")]
    pub fn has_running_container_cgroup(&self, cgroup_text: &str) -> bool {
        use std::os::unix::fs::MetadataExt;
        for line in cgroup_text.lines() {
            let Some((_, rest)) = line.split_once(':') else {
                continue;
            };
            let Some((_, rel_path)) = rest.split_once(':') else {
                continue;
            };
            if !rel_path.starts_with('/') {
                continue;
            }
            let segs: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
            for i in 1..segs.len() {
                let id = segs[i];
                if segs[i - 1] != "kiri"
                    || id.len() != 64
                    || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    continue;
                }
                let is_running = self
                    .lock()
                    .containers
                    .get(id)
                    .is_some_and(|c| c.status == Status::Running);
                if !is_running {
                    continue;
                }
                let prefix = format!("/sys/fs/cgroup/{}", segs[..=i].join("/"));
                let parent = format!("/sys/fs/cgroup/{}", segs[..i].join("/"));
                if std::fs::symlink_metadata(&prefix).is_ok_and(|m| m.is_dir() && m.uid() == 0)
                    && std::fs::symlink_metadata(&parent).is_ok_and(|m| m.is_dir() && m.uid() == 0)
                {
                    return true;
                }
            }
        }
        false
    }

    /// For the Finder view (macOS).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn fs_stat(&self, id: &str, path: &str) -> io::Result<super::vmlink::FileInfo> {
        self.vm()?.fs_stat(id, path)
    }

    /// For the Finder view (macOS).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn fs_list(&self, id: &str, path: &str) -> io::Result<Vec<super::vmlink::FileInfo>> {
        self.vm()?.fs_list(id, path)
    }

    /// For the Finder view (macOS).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn fs_read(&self, id: &str, path: &str, offset: u64, len: u32) -> io::Result<Vec<u8>> {
        self.vm()?.fs_read(id, path, offset, len)
    }

    /// For the Finder view (macOS).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn fs_read_link(&self, id: &str, path: &str) -> io::Result<Vec<u8>> {
        self.vm()?.fs_read_link(id, path)
    }

    /// A stream into the guest relay towards `ip:port`.
    pub fn relay_to(&self, ip: [u8; 4], port: u16) -> io::Result<kiri_vmm::VsockStream> {
        let vm = self.vm()?;
        super::ports::open_relay(&vm, ip, port)
    }

    /// Waits for a start of the container (see `StartGate`) and gives its
    /// id, or the not-found error when it is gone by then: a `--rm`
    /// container whose start failed, or that exited, while the call waited.
    fn resolve_after_start(&self, key: &str) -> Result<String, Error> {
        let id = self.resolve(key)?;
        self.wait_for_start(&id);
        resolve(&self.lock(), &id)
    }

    /// Waits for a start of this container still under way (see
    /// `StartGate`). Holds no lock while it waits.
    fn wait_for_start(&self, id: &str) {
        let gate = self.lock().containers.get(id).map(|c| c.start_gate.clone());
        if let Some(gate) = gate {
            gate.wait();
        }
    }

    fn open_copy_transport(
        &self,
        op: u8,
        id: &str,
        path: &str,
        flags: u32,
        layers: &[String],
        mounts: &[String],
    ) -> Result<CopyTransport, Error> {
        #[cfg(test)]
        if let Some(fixture) = self.copy_fixture.get() {
            return fixture(self, op, id, path, flags).map(CopyTransport::Test);
        }
        let vm = self.vm()?;
        self.restore_layers(&vm, layers)?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy(&mut out, op, id, path, flags, layers, mounts);
        std::io::Write::write_all(&mut std::fs::File::from(stream.fd.try_clone()?), &out)?;
        Ok(CopyTransport::Vm(stream))
    }

    /// Opens a `docker cp` session with the guest for a container, running
    /// or not: the request frame is sent, the caller does the rest while the
    /// returned [`CopyStream`] keeps the VM awake.
    pub fn copy(&self, key: &str, op: u8, path: &str, flags: u32) -> Result<CopyStream<'_>, Error> {
        let use_mounts = matches!(
            op,
            kiri_proto::copy_op::IN | kiri_proto::copy_op::OUT | kiri_proto::copy_op::STAT
        );
        let (self_gate, shared_gates) = {
            let st = self.lock();
            let id = resolve(&st, key)?;
            let c = st.containers.get(&id).expect("resolved");
            let shared = if use_mounts {
                shared_volume_gates(&st, &id, &c.spec)
            } else {
                Vec::new()
            };
            (c.start_gate.clone(), shared)
        };
        self_gate.wait();
        for gate in shared_gates {
            gate.wait();
        }
        // Looked up after the wait: a `--rm` start that failed meanwhile has
        // removed the container, and a copy must not then write into a
        // folder made again for a container that no longer exists.
        let (id, layers, spec) = {
            let st = self.lock();
            let id = resolve(&st, key)?;
            let c = st.containers.get(&id).expect("resolved");
            (id, c.layers.clone(), c.spec.clone())
        };
        let (mounts, flags) = copy_mounts_and_flags(self, &spec, op, flags)?;
        let awake = self.hold_awake();
        let transport = self.open_copy_transport(op, &id, path, flags, &layers, &mounts)?;
        if op == kiri_proto::copy_op::IN {
            self.mark_volumes_dirty(spec.volumes.iter().chain(&spec.anon_volumes));
        }
        Ok(CopyStream {
            transport,
            _awake: awake,
        })
    }

    /// Runs a build step to its end and returns its exit code, its output
    /// passed to `output` as it comes. A container on the normal runtime
    /// (the same start as `docker run`, Docker's default capabilities and
    /// seccomp filter, hostname `buildkitsandbox`), but not in the container
    /// list. Its writable layer stays until [`Engine::step_remove`], for
    /// [`Engine::step_layer`].
    pub fn step_run(
        &self,
        step: &StepSpec<'_>,
        cancelled: &dyn Fn() -> bool,
        output: &mut dyn FnMut(Stream, &[u8]),
    ) -> Result<(i32, bool), Error> {
        let vm = self.vm()?;
        self.ensure_layers(
            &vm,
            step.layers
                .iter()
                .chain(step.mount_layers)
                .map(|(d, m)| (d.as_str(), m.as_str())),
        )?;
        // stdin is a pipe closed at once, as BuildKit gives a RUN (a fifo
        // that reads end of file), not /dev/null.
        let mut flags = run_flags::STEP | run_flags::STDIN;
        if step.privileged {
            // BuildKit's insecure mode: every capability, no seccomp filter,
            // the host's devices, /sys and the cgroups writable, as runc's
            // privileged spec, which is what `docker run --privileged` gets.
            flags |= run_flags::PRIVILEGED;
        }
        let mut lease = None;
        let (bridge, ip, prefix, gateway) = match step.network {
            StepNetwork::Host => {
                flags |= run_flags::NET_HOST;
                (String::new(), [0; 4], 0, [0; 4])
            }
            StepNetwork::None => {
                flags |= run_flags::NET_NONE;
                (String::new(), [0; 4], 0, [0; 4])
            }
            StepNetwork::Bridge => {
                let n = {
                    let mut nets = self.lock_networks();
                    nets.settle("bridge").map_err(Error::Conflict)?;
                    nets.find("bridge")
                        .cloned()
                        .ok_or_else(|| Error::NotFound("network bridge not found".into()))?
                };
                let avoid = self.wanted_addresses(&n.name);
                let ip = self
                    .lock_networks()
                    .allocate_avoiding(&n.name, &avoid)
                    .ok_or_else(|| {
                        Error::Conflict(format!("no free address left on network {}", n.name))
                    })?;
                lease = Some((n.name.clone(), ip));
                (n.bridge.clone(), ip, n.prefix, n.gateway)
            }
        };
        let opts: Vec<String> = lease
            .iter()
            .map(|(n, _)| format!("{}={n}", kiri_proto::net_opts::NETWORK))
            .collect();
        let hosts = super::buildports::step_extra_hosts(crate::hostrelay::wsl_host_active());
        let net = kiri_proto::Net {
            bridge: &bridge,
            ip,
            prefix,
            gateway,
            extra_hosts: &hosts,
            dns_names: &[],
            opts: &opts,
        };
        let env = super::buildports::step_env_with_proxy(step.env, super::proxy::container_env());
        let layers: Vec<String> = step.layers.iter().map(|(d, _)| d.clone()).collect();
        let (tx, rx) = mpsc::channel();
        self.lock().steps.insert(step.id.to_owned(), tx);
        // A step fills no volume, so its start is never held back
        // (`Engine::cancel_start` is for containers): nothing sets this.
        let no_cancel = std::sync::atomic::AtomicBool::new(false);
        let started = vm.run(
            step.id,
            &layers,
            step.argv,
            &env,
            step.cwd,
            step.user,
            step.hostname,
            flags,
            net,
            step.mounts,
            &kiri_proto::Limits::default(),
            0,
            step.opts,
            &[],
            &no_cancel,
        );
        let result = match started {
            Err(e) => {
                self.lock().steps.remove(step.id);
                Err(Error::Io(self.map_guest_rofs_io(e, false)))
            }
            Ok(_) => {
                // A cancelled build kills the step (its init, so the whole
                // pid namespace goes) and waits for its exit, as BuildKit
                // kills a step's process on cancel; a step that does not
                // exit within 10 s of the kill is left to the VM.
                let mut killed: Option<std::time::Instant> = None;
                loop {
                    if std::mem::take(&mut flags) != 0 {
                        let _ = vm.close_stdin(step.id);
                    }
                    match rx.recv_timeout(std::time::Duration::from_millis(100)) {
                        Ok(StepEvent::Output(stream, data)) => output(stream, &data),
                        Ok(StepEvent::Exited { code, oom }) => break Ok((code, oom)),
                        Err(mpsc::RecvTimeoutError::Timeout) => match killed {
                            None if cancelled() => {
                                let _ = vm.kill(step.id, libc::SIGKILL as u32);
                                killed = Some(std::time::Instant::now());
                            }
                            Some(t) if t.elapsed() > std::time::Duration::from_secs(10) => {
                                self.lock().steps.remove(step.id);
                                break Err(Error::Io(io::Error::other(
                                    "the cancelled step did not exit",
                                )));
                            }
                            _ => {}
                        },
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            break Err(Error::Io(io::Error::other(
                                "the VM stopped while the step ran",
                            )));
                        }
                    }
                }
            }
        };
        if let Some((net, ip)) = lease {
            self.release_ip(&net, ip);
        }
        result
    }

    /// Opens the stream of a finished step's layer (`copy_op::STEP_LAYER`);
    /// `mount_targets` are where the step had mounts, one per line.
    pub fn step_layer(
        &self,
        id: &str,
        layers: &[String],
        mount_targets: &str,
    ) -> Result<kiri_vmm::VsockStream, Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy(
            &mut out,
            kiri_proto::copy_op::STEP_LAYER,
            id,
            mount_targets,
            0,
            layers,
            &[],
        );
        std::io::Write::write_all(&mut std::fs::File::from(stream.fd.try_clone()?), &out)?;
        Ok(stream)
    }

    /// Keeps a finished step's writable folder in the guest as the unpacked
    /// layer `digest` (`copy_op::STEP_ADOPT`), so the next step on it needs
    /// no copy of the layer from the host. Its tar is in the store already.
    #[allow(dead_code)]
    pub fn step_adopt(&self, id: &str, digest: &str) -> Result<(), Error> {
        self.step_adopt_opts(id, digest, true)
    }

    pub fn step_adopt_opts(&self, id: &str, digest: &str, sync: bool) -> Result<(), Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let flags = if sync {
            0
        } else {
            kiri_proto::copy_flags::NO_SYNC
        };
        let mut out = Vec::new();
        kiri_proto::encode_copy::<&str>(
            &mut out,
            kiri_proto::copy_op::STEP_ADOPT,
            id,
            digest,
            flags,
            &[],
            &[],
        );
        let mut f = std::fs::File::from(stream.fd.try_clone()?);
        std::io::Write::write_all(&mut f, &out)?;
        let frame = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => Ok(()),
            Ok(kiri_proto::Msg::Error(m)) => Err(Error::Io(
                self.map_guest_rofs_io(io::Error::other(m.to_owned()), true),
            )),
            other => Err(Error::Io(io::Error::other(format!(
                "unexpected answer from the guest: {other:?}"
            )))),
        }
    }

    /// Adopts a finished step's `upper` folder directly into `layers/<digest>`
    /// (`copy_op::STEP_ADOPT_EPHEMERAL`), validating `.wh.` / overlay xattrs,
    /// cleaning runtime mount stubs, and returning encoded `folder_times`
    /// without reading file bodies or streaming a tar.
    pub fn step_adopt_ephemeral(
        &self,
        id: &str,
        digest: &str,
        layers: &[String],
        mount_targets: &str,
    ) -> Result<kiri_vmm::VsockStream, Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy(
            &mut out,
            kiri_proto::copy_op::STEP_ADOPT_EPHEMERAL,
            id,
            &format!("{digest}\n{mount_targets}"),
            0,
            layers,
            &[],
        );
        std::io::Write::write_all(&mut std::fs::File::from(stream.fd.try_clone()?), &out)?;
        Ok(stream)
    }

    /// Commits staged build layers (`+digest`) with one `syncfs` barrier and/or
    /// deletes ephemeral builder layers (`-digest`).
    pub fn sync_build_layers(&self, ops: &[String]) -> Result<(), Error> {
        if ops.is_empty() || !self.is_awake() {
            return Ok(());
        }
        let _awake = self.hold_awake();
        let Some(vm) = self.awake() else {
            return Ok(());
        };
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy(
            &mut out,
            kiri_proto::copy_op::SYNC_LAYERS,
            "-",
            "",
            0,
            ops,
            &[],
        );
        let mut f = std::fs::File::from(stream.fd.try_clone()?);
        std::io::Write::write_all(&mut f, &out)?;
        let frame = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => Ok(()),
            Ok(kiri_proto::Msg::Error(m)) => Err(Error::Io(
                self.map_guest_rofs_io(io::Error::other(m.to_owned()), true),
            )),
            other => Err(Error::Io(io::Error::other(format!(
                "unexpected answer from the guest: {other:?}"
            )))),
        }
    }

    /// Ensures `layers` `(digest, expected_diff_id)` are unpacked in the guest
    /// layer store so Linux `mount_view` can stack them directly.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn ensure_build_layers<'a>(
        &self,
        layers: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> Result<(), Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        Ok(self.ensure_layers(&vm, layers)?)
    }

    /// Unpacks a build-created tar layer into the guest layer store via
    /// `COPY_PORT` (`LAYER_UNPACK` + `NO_SYNC`) without stalling `agent::serve_loop`
    /// or calling `syncfs`.
    pub fn unpack_build_tar(&self, digest: &str, blob_path: &std::path::Path) -> Result<(), Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        if vm
            .has_layer(digest, digest)
            .map_err(|e| self.map_guest_rofs_io(e, true))?
        {
            return Ok(());
        }
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy::<&str>(
            &mut out,
            kiri_proto::copy_op::LAYER_UNPACK,
            "-",
            &format!("{digest}\napplication/vnd.oci.image.layer.v1.tar"),
            kiri_proto::copy_flags::CHUNKED | kiri_proto::copy_flags::NO_SYNC,
            &[],
            &[],
        );
        let mut f = std::fs::File::from(stream.fd.try_clone()?);
        std::io::Write::write_all(&mut f, &out)?;
        let mut blob = std::fs::File::open(blob_path)?;
        super::api::send_chunks(&mut blob, &mut f)?;
        let frame = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => {}
            Ok(kiri_proto::Msg::Error(m)) => {
                return Err(Error::Io(
                    self.map_guest_rofs_io(io::Error::other(m.to_owned()), true),
                ));
            }
            other => {
                return Err(Error::Io(io::Error::other(format!(
                    "unexpected answer from the guest: {other:?}"
                ))));
            }
        }
        let mut line = Vec::with_capacity(80);
        loop {
            let mut b = [0u8; 1];
            std::io::Read::read_exact(&mut f, &mut b)?;
            if b[0] == b'\n' {
                break;
            }
            line.push(b[0]);
            if line.len() > 128 {
                return Err(Error::Io(io::Error::other("guest diff_id line too long")));
            }
        }
        let got = String::from_utf8_lossy(&line);
        let ok = got.trim() == digest;
        std::io::Write::write_all(&mut f, if ok { b"y" } else { b"n" })?;
        let frame2 = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame2) {
            Ok(kiri_proto::Msg::CopyDone) if ok => Ok(()),
            Ok(kiri_proto::Msg::Error(m)) => Err(Error::Io(
                self.map_guest_rofs_io(io::Error::other(m.to_owned()), true),
            )),
            _ => Err(Error::Io(io::Error::other(format!(
                "layer {digest} unpacked as {got}"
            )))),
        }
    }

    /// Makes the guest's unpacked layer `new` from its layer `base`
    /// (`copy_op::LAYER_DELTA`): every file of `base` not in `removed` is
    /// hard-linked, then `delta` (every folder entry and every new or
    /// changed entry of `new`'s tar, in tar order) is unpacked over it. Only
    /// the delta's bytes cross to the guest. The layer's full tar must be in
    /// the store as well, for push, save and a guest that lost the layer.
    // The large-context COPY (take_copy_layer_from) is its caller; until it
    // lands only the guest side is used, by its own test.
    #[allow(dead_code)]
    pub fn layer_delta(
        &self,
        base: &str,
        new: &str,
        removed: &[String],
        delta: &mut dyn io::Read,
    ) -> Result<(), Error> {
        self.layer_delta_opts(base, new, removed, delta, true)
    }

    pub fn layer_delta_opts(
        &self,
        base: &str,
        new: &str,
        removed: &[String],
        delta: &mut dyn io::Read,
        sync: bool,
    ) -> Result<(), Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut flags = kiri_proto::copy_flags::CHUNKED;
        if !sync {
            flags |= kiri_proto::copy_flags::NO_SYNC;
        }
        let mut out = Vec::new();
        kiri_proto::encode_copy(
            &mut out,
            kiri_proto::copy_op::LAYER_DELTA,
            "-",
            &format!("{base}\n{new}"),
            flags,
            removed,
            &[],
        );
        let mut f = std::fs::File::from(stream.fd.try_clone()?);
        std::io::Write::write_all(&mut f, &out)?;
        super::api::send_chunks(delta, &mut f)?;
        let frame = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => Ok(()),
            Ok(kiri_proto::Msg::Error(m)) => Err(Error::Io(
                self.map_guest_rofs_io(io::Error::other(m.to_owned()), true),
            )),
            other => Err(Error::Io(io::Error::other(format!(
                "unexpected answer from the guest: {other:?}"
            )))),
        }
    }

    /// What a pull gives each layer's blob to, so the guest unpacks the
    /// layer while it downloads (`copy_op::LAYER_UNPACK`); None when there
    /// is no VM up to take them (a `docker pull` does not wake it: the
    /// layers are sent at first use then, as before).
    ///
    /// Only for the native builder ([`kiri_image::Store::use_native_checks`]):
    /// with it switched off a pull does what it did before the builder,
    /// with no guest involved.
    pub fn layer_tee(&self) -> Option<GuestUnpack<'_>> {
        if !self.store.native_checks() || !self.is_awake() {
            return None;
        }
        let awake = self.hold_awake();
        let vm = self.awake()?;
        Some(GuestUnpack {
            vm,
            diff_ids: self.store.diff_ids(),
            _awake: awake,
        })
    }

    /// Sends the guest the layer (blob digest, expected diff_id) if it lacks
    /// it, then sets these xattrs on its unpacked copy (`copy_op::LAYER_XATTRS`,
    /// lines `path\tname\thex`): what a COPY's files carry beyond what the
    /// layer tar keeps, for the later steps that see the layer in place.
    pub fn layer_xattrs(
        &self,
        digest: &str,
        expected_diff_id: &str,
        lines: &[String],
    ) -> Result<(), Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        self.ensure_layers(&vm, std::iter::once((digest, expected_diff_id)))?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy(
            &mut out,
            kiri_proto::copy_op::LAYER_XATTRS,
            "-",
            digest,
            0,
            lines,
            &[],
        );
        let mut f = std::fs::File::from(stream.fd.try_clone()?);
        std::io::Write::write_all(&mut f, &out)?;
        let frame = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => Ok(()),
            Ok(kiri_proto::Msg::Error(m)) => Err(Error::Io(
                self.map_guest_rofs_io(io::Error::other(m.to_owned()), true),
            )),
            other => Err(Error::Io(io::Error::other(format!(
                "unexpected answer from the guest: {other:?}"
            )))),
        }
    }

    /// Deletes a step's files in the guest.
    pub fn step_remove(&self, id: &str) {
        if let Some(vm) = self.awake() {
            let _ = vm.remove(id);
        }
    }

    /// Running containers' domains, for the router's "not found" page.
    pub fn domains(&self) -> Vec<String> {
        let suffix = if super::dns::installed() {
            "kiri.local"
        } else {
            "kiri.localhost"
        };
        let mut v = self.each(|c| {
            if c.status != Status::Running || (c.spec.network_mode != "host" && c.ip.is_none()) {
                return None;
            }
            let chosen = c
                .spec
                .labels
                .get(DOMAIN_LABEL)
                .and_then(|v| v.as_str())
                .and_then(|raw| raw.split(',').map(own_name).find(|d| !d.is_empty()));
            let base = chosen
                .or_else(|| valid_domain_name(&c.name).then(|| c.name.to_ascii_lowercase()))?;
            Some(format!("{base}.{suffix}"))
        });
        v.sort();
        v.dedup();
        v
    }

    /// Containers attached to a network.
    pub fn network_members(&self, network: &str) -> Vec<Member> {
        let canonical = self
            .lock_networks()
            .find(network)
            .map(|n| n.name.clone())
            .unwrap_or_default();
        self.each(|c| {
            let theirs = self
                .lock_networks()
                .find(&c.spec.network_mode)
                .map(|n| n.name.clone())
                .unwrap_or_default();
            if !c.spec.left_all_networks && theirs == canonical {
                return Some((c.id.clone(), c.name.clone(), c.ip, c.ip6));
            }
            c.spec
                .extra_networks
                .iter()
                .any(|x| x.name == canonical)
                .then(|| {
                    let ip = c
                        .extra_ips
                        .iter()
                        .find(|(n, _)| *n == canonical)
                        .map(|(_, ip)| *ip);
                    let ip6 = c
                        .extra_ip6s
                        .iter()
                        .find(|(n, _)| *n == canonical)
                        .map(|(_, ip)| *ip);
                    (c.id.clone(), c.name.clone(), ip, ip6)
                })
        })
    }

    /// `DELETE /networks/{id}`: the network goes, and with it its bridge in
    /// the guest (addresses, routes, DNS, the IPv6 NAT rule), if the VM is up.
    pub fn network_remove(&self, key: &str) -> Result<(), String> {
        let n = self.lock_networks().find(key).cloned();
        self.lock_networks().remove(key)?;
        if let Some(n) = n.filter(|n| !n.bridge.is_empty()) {
            if let Some(vm) = self.awake() {
                let _ = vm.remove_bridge(&n.bridge);
            }
        }
        Ok(())
    }

    /// Subscribes to a container's output from now on. Returns the full id
    /// and whether it runs on a terminal (raw stream, no multiplexing).
    /// The subscription is a [`DockerAttachSubscription`]: it owns the
    /// session's per-container checkpoint-activity permit (M2.14), so
    /// the container counts as attach-active until the receiver (and
    /// any stdin-forwarder clone) drops. While checkpoint admission
    /// is closed for the container this fails `Conflict` like every
    /// other admission path, under the same `State`-lock section.
    pub fn attach(&self, key: &str) -> Result<(String, bool, DockerAttachSubscription), Error> {
        let mut st = self.lock();
        let id = resolve(&st, key)?;
        let c = st.containers.get(&id).expect("resolved");
        if c.checkpoint_gate.is_some() {
            return Err(checkpoint_closed_error(&id));
        }
        let activity_permit = AttachPermit::try_acquire(&c.checkpoint_attach_activity, usize::MAX)
            .ok_or_else(|| Error::Conflict("attach activity counter exhausted".into()))?;
        let (tx, rx) = mpsc::channel();
        let c = st.containers.get_mut(&id).expect("resolved");
        if c.status != Status::Exited || !c.spec.auto_remove {
            c.attached.push(tx);
        }
        Ok((
            id,
            c.spec.tty,
            DockerAttachSubscription {
                receiver: rx,
                activity_permit,
            },
        ))
    }

    /// A bounded output subscription, for CRI Attach (M2.10b): the
    /// Docker-facing [`attach`](Self::attach) above keeps its unbounded
    /// channel and established behaviour; this one feeds a
    /// `sync_channel` of the fixed [`BOUNDED_ATTACH_CAPACITY`] by
    /// `try_send` only (see `send_bounded`), so a slow consumer is
    /// dropped — end code [`attach_end::OVERFLOW`] — instead of
    /// growing memory or blocking the event producer. Admission is
    /// by [`AttachPermit`]: at most [`MAX_BOUNDED_ATTACH_SESSIONS`]
    /// sessions system-wide, counted for each session's whole
    /// lifetime (M2.10.1), and the capacity is fixed here so no
    /// production caller can bypass the documented bound. Beyond
    /// the limit this fails `Conflict`. Returns the full id, the
    /// tty flag, and the subscription.
    pub fn attach_bounded(&self, key: &str) -> Result<(String, bool, AttachSubscription), Error> {
        self.attach_bounded_inner(key, BOUNDED_ATTACH_CAPACITY)
    }

    /// [`attach_bounded`](Self::attach_bounded) with an explicit
    /// ingress capacity — test seam only (engine unit tests prove
    /// overflow with tiny queues); production builds expose only
    /// the fixed capacity above.
    #[cfg(test)]
    pub(crate) fn attach_bounded_with_capacity(
        &self,
        key: &str,
        capacity: usize,
    ) -> Result<(String, bool, AttachSubscription), Error> {
        self.attach_bounded_inner(key, capacity)
    }

    fn attach_bounded_inner(
        &self,
        key: &str,
        capacity: usize,
    ) -> Result<(String, bool, AttachSubscription), Error> {
        let mut st = self.lock();
        // Resolve first: a failed creation must not take (or leak) a
        // permit.
        let id = resolve(&st, key)?;
        // Checkpoint admission (M2.14): same linearization point as
        // gate acquisition — this `State`-lock section. A gated
        // container admits no bounded attach, and no permit is taken.
        let activity_counter = {
            let c = st.containers.get(&id).expect("resolved");
            if c.checkpoint_gate.is_some() {
                return Err(checkpoint_closed_error(&id));
            }
            c.checkpoint_attach_activity.clone()
        };
        let activity_permit = AttachPermit::try_acquire(&activity_counter, usize::MAX)
            .ok_or_else(|| Error::Conflict("attach activity counter exhausted".into()))?;
        let permit = AttachPermit::try_acquire(
            &self.bounded_attach_permits,
            MAX_BOUNDED_ATTACH_SESSIONS,
        )
        .ok_or_else(|| {
            Error::Conflict(format!(
                "too many bounded attach sessions ({} in progress, maximum {MAX_BOUNDED_ATTACH_SESSIONS})",
                self.bounded_attach_permits
                    .load(std::sync::atomic::Ordering::Acquire)
            ))
        })?;
        // Allocate the subscription ID from the Engine-lifetime
        // monotonic allocator (M2.10.2) — never from the currently
        // registered set, whose emptiness would reissue a dead
        // session's ID and let its late detach remove a newer
        // session. Failing here drops `permit` (no leak) and
        // registers nothing. The CAS loop is lock-free, so it
        // adds no lock-ordering obligation under `st`.
        let sub_id = self
            .bounded_attach_sub_ids
            .allocate()
            .ok_or_else(|| Error::Conflict("bounded attach subscription IDs exhausted".into()))?;
        let (tx, rx) = mpsc::sync_channel(capacity.max(1));
        let end = Arc::new(std::sync::atomic::AtomicU8::new(attach_end::UNKNOWN));
        let c = st.containers.get_mut(&id).expect("resolved");
        if c.status != Status::Exited || !c.spec.auto_remove {
            c.bounded_attached.push(BoundedAttachSub {
                id: sub_id,
                tx,
                end: end.clone(),
            });
        }
        Ok((
            id,
            c.spec.tty,
            AttachSubscription {
                sub_id,
                receiver: rx,
                end,
                permit,
                activity_permit,
            },
        ))
    }

    /// Bounded attach sessions currently admitted (permits held),
    /// across all containers and the whole session lifetime
    /// (tests/diagnostics: proves slots are neither freed early on
    /// overflow nor leaked on disconnect/cancellation).
    pub fn bounded_attach_permits_held(&self) -> usize {
        self.bounded_attach_permits
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Removes one bounded subscription from its container right now
    /// (a disconnected CRI client), instead of leaving its sender
    /// registered until some future output prunes it. Records
    /// [`attach_end::DETACHED`] unless the subscription already ended
    /// with a more truthful reason. Idempotent; an unknown container
    /// or subscription is a no-op. Never signals or stops the workload.
    /// Subscription IDs are never reused (M2.10.2), so a delayed
    /// detach from an ended session can only name its own dead ID
    /// and cannot match a newer session's subscription.
    pub fn detach_bounded_attach(&self, container_id: &str, sub_id: u64) {
        let mut st = self.lock();
        if let Some(c) = st.containers.get_mut(container_id) {
            c.bounded_attached.retain(|sub| {
                if sub.id == sub_id {
                    sub.finish(attach_end::DETACHED);
                    false
                } else {
                    true
                }
            });
        }
    }

    /// Live bounded attach subscriptions on one container (tests and
    /// diagnostics: proves cleanup after disconnect/overflow).
    pub fn bounded_attach_count(&self, key: &str) -> usize {
        let st = self.lock();
        match resolve(&st, key) {
            Ok(id) => st.containers[&id].bounded_attached.len(),
            Err(_) => 0,
        }
    }

    /// Samples the checkpoint-admission facts for one container under
    /// the `State` lock, without closing admission. The result is a
    /// momentary view: [`CheckpointAdmissionSnapshot::proves_no_active_sessions`]
    /// is false for it (no gate is held), so eligibility must treat
    /// session absence from a bare snapshot as unproven. Acquisition
    /// is [`acquire_checkpoint_gate`](Self::acquire_checkpoint_gate).
    #[allow(dead_code)]
    pub fn checkpoint_snapshot(
        &self,
        key: &str,
    ) -> Result<CheckpointAdmissionSnapshot, CheckpointGateError> {
        let st = self.lock();
        let id = resolve(&st, key).map_err(|e| match e {
            Error::NotFound(m) => CheckpointGateError::NotFound(m),
            other => CheckpointGateError::NotFound(format!("{other:?}")),
        })?;
        Ok(snapshot_locked(&st, &id))
    }

    /// The spec + layer digests of one container for checkpoint
    /// manifest construction (M2.15): a point-in-time clone under the
    /// `State` lock. Layers are the Engine's top-first order;
    /// `layers` digests are valid manifest digests by construction
    /// (image Store digests). Unknown key → `NotFound` via `resolve`.
    pub fn checkpoint_container_spec(
        &self,
        key: &str,
    ) -> Result<(Spec, Vec<String>), Error> {
        let st = self.lock();
        let id = resolve(&st, key)?;
        let c = &st.containers[&id];
        Ok((c.spec.clone(), c.layers.clone()))
    }

    /// Closes checkpoint admission for one running container and
    /// returns the RAII guard together with the authoritative
    /// snapshot taken in the same `State`-lock section that closed
    /// the gate (M2.14). The snapshot proves zero active Exec and
    /// Attach activity *and* that admission is now closed, so the
    /// absence stays true until the guard drops: there is no window
    /// between "observed quiet" and "gate closed" for a session to
    /// race through, because every admission path (exec create,
    /// exec start, bounded and Docker attach) takes the same lock
    /// and checks the gate inside its critical section — the
    /// linearization point documented on
    /// [`CheckpointAdmissionGuard`].
    ///
    /// Fails closed and explicitly: unknown container, a container
    /// that is not running-and-unpaused, admission already closed, or
    /// any active Exec/Attach activity (never cancelled to force
    /// admission). Other containers are unaffected.
    #[allow(dead_code)] // the M2.15 capture milestone is the production caller
    pub fn acquire_checkpoint_gate(
        &self,
        key: &str,
    ) -> Result<(CheckpointAdmissionGuard, CheckpointAdmissionSnapshot), CheckpointGateError> {
        let mut st = self.lock();
        let id = resolve(&st, key).map_err(|e| match e {
            Error::NotFound(m) => CheckpointGateError::NotFound(m),
            other => CheckpointGateError::NotFound(format!("{other:?}")),
        })?;
        let snapshot = snapshot_locked(&st, &id);
        if snapshot.status != Status::Running || snapshot.paused {
            return Err(CheckpointGateError::NotRunning {
                container_id: id,
                status: snapshot.status,
                paused: snapshot.paused,
            });
        }
        if let Some(generation) = snapshot.gate_generation {
            return Err(CheckpointGateError::AlreadyClosed {
                container_id: id,
                generation,
            });
        }
        if snapshot.active_exec > 0 || snapshot.active_attach > 0 {
            return Err(CheckpointGateError::ActiveActivity {
                container_id: id,
                exec: snapshot.active_exec,
                attach: snapshot.active_attach,
            });
        }
        let Some(generation) = st.next_checkpoint_generation.checked_add(1) else {
            return Err(CheckpointGateError::GenerationsExhausted);
        };
        st.next_checkpoint_generation = generation;
        let c = st.containers.get_mut(&id).expect("resolved above");
        c.checkpoint_gate = Some(generation);
        let snapshot = snapshot_locked(&st, &id);
        debug_assert!(snapshot.proves_no_active_sessions());
        let guard = CheckpointAdmissionGuard {
            engine: self
                .me
                .get()
                .cloned()
                .unwrap_or_else(|| std::sync::Weak::new()),
            container_id: id,
            generation,
        };
        Ok((guard, snapshot))
    }

    /// Output so far, plus a live subscription if `follow` and still
    /// running; `None` with `--log-driver none`, which cannot be read.
    pub fn logs(&self, key: &str, follow: bool) -> Result<Option<Logs>, Error> {
        let st = self.lock();
        let id = resolve(&st, key)?;
        let c = st.containers.get(&id).expect("resolved");
        if !c.spec.log_config.readable() {
            return Ok(None);
        }
        let (tty, running) = (c.spec.tty, c.status != Status::Exited);
        // Under the engine's lock, so an exit can't end followers between
        // the status check and joining them.
        let log = c.log.clone();
        let mut log = lock_log(&log);
        drop(st);
        let (tx, live) = if follow && running {
            let (tx, rx) = mpsc::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let past = log.snapshot(tx);
        Ok(Some(Logs { tty, past, live }))
    }

    /// Where a container's log is, for inspect's `LogPath`.
    pub fn log_path(c: &Container) -> String {
        lock_log(&c.log).path()
    }

    /// Reopens the container's CRI log file by path (CRI
    /// `ReopenContainerLog`, after an external rotation). A container
    /// without an active CRI sink has nothing to reopen: that is a
    /// `Conflict`, never a fabricated success (M2.6a) — its engine log
    /// is in binary format and cannot be presented as CRI logs.
    pub fn reopen_log(&self, key: &str) -> Result<(), Error> {
        let log = {
            let st = self.lock();
            let id = resolve(&st, key)?;
            st.containers
                .get(&id)
                .expect("resolved container")
                .log
                .clone()
        };
        if !lock_log(&log).reopen_cri() {
            return Err(Error::Conflict(format!(
                "container {key} has no CRI log sink to reopen \
                 (no CRI log path was configured for it)"
            )));
        }
        Ok(())
    }

    /// The active CRI log sink path for a container, when its log has
    /// a CRI sink (M2.6a). `Ok(None)` means no sink is active — e.g. a
    /// legacy CRI container whose retrofit was not possible, or a
    /// container not created through CRI. Callers must not advertise a
    /// kubelet log path in that case.
    pub fn cri_log_sink_path(&self, key: &str) -> Result<Option<String>, Error> {
        let log = {
            let st = self.lock();
            let id = resolve(&st, key)?;
            st.containers
                .get(&id)
                .expect("resolved container")
                .log
                .clone()
        };
        Ok(lock_log(&log).cri_path())
    }

    /// Retrofits a CRI log sink onto a container persisted before
    /// `Spec.cri_log_path` existed (M2.6a): installs the sink at
    /// `path` and persists the path in the Engine spec so the next
    /// restart loads it directly. Returns true when the persisted
    /// spec changed. Only output produced after the retrofit is
    /// written in CRI format; earlier records stay in the binary
    /// engine log and are not converted. Idempotent: a container
    /// whose spec already carries a CRI path keeps it (and gains a
    /// sink if its in-memory log somehow has none).
    pub fn retrofit_cri_log_path(&self, key: &str, path: &str) -> Result<bool, Error> {
        if path.trim().is_empty() {
            return Ok(false);
        }
        let (log, changed) = {
            let mut st = self.lock();
            let id = resolve(&st, key)?;
            let c = st.containers.get_mut(&id).expect("resolved container");
            let changed = c.spec.cri_log_path.trim().is_empty();
            if changed {
                c.spec.cri_log_path = path.to_string();
            }
            (c.log.clone(), changed)
        };
        // The persisted path is authoritative; if the spec already had
        // one, retrofit onto that path rather than the caller's.
        let effective = self.with(key, |c| c.spec.cri_log_path.clone())?;
        lock_log(&log).set_cri_path(&effective);
        if changed {
            self.save();
        }
        Ok(changed)
    }

    pub fn input(&self, id: &str, data: &[u8]) -> io::Result<()> {
        {
            let mut st = self.lock();
            if let Some(c) = st.containers.get_mut(id) {
                if !c.live {
                    if c.status == Status::Exited {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "container has exited",
                        ));
                    }
                    c.early_input.extend_from_slice(data);
                    return Ok(());
                }
            }
        }
        self.vm()?.input(id, data)
    }

    pub fn close_stdin(&self, id: &str) -> io::Result<()> {
        {
            let mut st = self.lock();
            if let Some(c) = st.containers.get_mut(id) {
                if !c.live {
                    c.early_close = true;
                    return Ok(());
                }
            }
        }
        self.vm()?.close_stdin(id)
    }

    /// Resizes a container's (or exec's) terminal; remembered for a container
    /// that has not started yet.
    pub fn resize(&self, key: &str, rows: u16, cols: u16) -> Result<(), Error> {
        let mut st = self.lock();
        if st.execs.contains_key(key) {
            drop(st);
            return Ok(self.vm()?.resize(key, rows, cols)?);
        }
        let id = resolve(&st, key)?;
        let c = st.containers.get_mut(&id).expect("resolved");
        c.size = Some((rows, cols));
        let running = c.status == Status::Running;
        drop(st);
        if running {
            self.vm()?.resize(&id, rows, cols)?;
        }
        Ok(())
    }

    /// Blocks until the condition holds. Returns the exit code.
    /// `condition`: `not-running` (default), `next-exit` or `removed`.
    pub fn wait(&self, key: &str, condition: &str) -> Result<i32, Error> {
        let mut st = self.lock();
        let id = resolve(&st, key)?;
        let exits_before = st.containers.get(&id).map_or(0, |c| c.exits);
        loop {
            match st.containers.get(&id) {
                None => {
                    // Its first exit is the real one: ids are never reused.
                    let code = st
                        .removed
                        .iter()
                        .find(|(r, _)| *r == id)
                        .map_or(0, |(_, c)| *c);
                    return Ok(code);
                }
                Some(c) => match condition {
                    "removed" => {}
                    "next-exit" if c.exits > exits_before => return Ok(c.exit_code),
                    "next-exit" => {}
                    _ if c.status != Status::Running => return Ok(c.exit_code),
                    _ => {}
                },
            }
            st = self.changed.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// SIGTERM, then SIGKILL after `timeout` if it is still running.
    fn release_attached_ips(&self, net_name: &str, ip: Option<[u8; 4]>, ip6: Option<[u8; 16]>) {
        if let Some(ip) = ip {
            self.release_ip(net_name, ip);
        }
        if let Some(a) = ip6 {
            self.lock_networks().release6(net_name, a);
        }
    }

    /// Allocates addresses and plugs a running container into `extra` as
    /// `eth{n}`. Caller must hold `names_sync` for `id`. Does not mutate
    /// container state; returns `(net, ip, ip6)` so the caller can commit them
    /// or roll back if the container exited or ports could not be bound.
    fn attach_network(
        &self,
        vm: &VmLink,
        id: &str,
        n: u32,
        extra: &ExtraNetwork,
        is_first: bool,
    ) -> Result<(super::network::Network, [u8; 4], Option<[u8; 16]>), Error> {
        let net = {
            let mut nets = self.lock_networks();
            nets.settle(&extra.name).map_err(Error::Conflict)?;
            nets.find(&extra.name)
                .cloned()
                .ok_or_else(|| Error::NotFound(format!("network {} not found", extra.name)))?
        };
        if net.driver != "bridge" {
            return Err(Error::BadRequest(format!(
                "only bridge networks can be connected, not {}",
                net.driver
            )));
        }
        let ip = match super::network::parse_ip(&extra.ipv4_address) {
            Some(want) => self
                .lock_networks()
                .reserve(&net.name, want)
                .map(|()| want)
                .map_err(Error::Conflict)?,
            None => {
                let avoid = self.wanted_addresses(&net.name);
                self.lock_networks()
                    .allocate_avoiding(&net.name, &avoid)
                    .ok_or_else(|| {
                        Error::Conflict(format!("no free address left on network {}", net.name))
                    })?
            }
        };
        let (off6, names) = {
            let st = self.lock();
            let Some(c) = st
                .containers
                .get(id)
                .filter(|c| c.status == Status::Running)
            else {
                drop(st);
                self.release_ip(&net.name, ip);
                return Err(Error::Conflict(format!(
                    "Container {} is not running",
                    &id[..12]
                )));
            };
            let off6 = c.spec.ipv6_disabled(&format!("eth{n}"));
            let names = if net.builtin() {
                Vec::new()
            } else {
                let host = if is_first && !c.spec.hostname.is_empty() {
                    c.spec.hostname.clone()
                } else {
                    c.short_id().to_owned()
                };
                let mut v = vec![c.name.clone(), host];
                v.extend(extra.aliases.iter().cloned());
                v
            };
            (off6, names)
        };
        let ip6 = match if off6 {
            Ok(None)
        } else {
            self.allocate_ip6(&net, &extra.ipv6_address)
        } {
            Ok(a) => a,
            Err(e) => {
                self.release_ip(&net.name, ip);
                return Err(e);
            }
        };
        let mut opts: Vec<String> = if extra.mac_address.is_empty() {
            Vec::new()
        } else {
            vec![format!(
                "{}={}",
                kiri_proto::net_opts::MAC,
                extra.mac_address
            )]
        };
        if let (Some(a), Some(v)) = (ip6, &net.v6) {
            opts.push(format!(
                "{}={}/{}",
                kiri_proto::net_opts::IP6,
                super::network::ip6_str(a),
                v.prefix
            ));
            opts.push(format!(
                "{}={}",
                kiri_proto::net_opts::GW6,
                super::network::ip6_str(v.gateway)
            ));
        }
        if net.internal {
            opts.push(format!("{}=1", kiri_proto::net_opts::INTERNAL));
        }
        if net.no_ipv4 {
            opts.push(format!("{}=1", kiri_proto::net_opts::NO_IPV4));
        }
        if net.no_gateway4() {
            opts.push(format!("{}=1", kiri_proto::net_opts::NO_GATEWAY4));
        }
        if net.icc_disabled() {
            opts.push(format!("{}=1", kiri_proto::net_opts::NO_ICC));
        }
        opts.push(format!("{}={}", kiri_proto::net_opts::NETWORK, net.name));
        if let Err(e) = vm.net_attach(
            id,
            n,
            &net.bridge,
            ip,
            net.prefix,
            net.gateway,
            &names,
            &opts,
        ) {
            self.release_attached_ips(&net.name, Some(ip), ip6);
            return Err(Error::Io(e));
        }
        Ok((net, ip, ip6))
    }

    /// `docker network connect`.
    pub fn connect(
        &self,
        network: &str,
        key: &str,
        aliases: Vec<String>,
        ipv4_address: String,
        ipv6_address: String,
        mac_address: String,
    ) -> Result<(), Error> {
        // After the start, as when the guest answered nothing else during
        // it, so this and the start's own networks are numbered in turn.
        let id = self.resolve_after_start(key)?;
        // Serializes name reads/updates and runtime attachment with disconnect
        // and rename so neither overwrites the other's DNS names or state.
        let sync = self.names_sync(&id);
        let _order = sync
            .as_ref()
            .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
        let net = self
            .lock_networks()
            .find(network)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("network {network} not found")))?;
        if !matches!(net.driver.as_str(), "bridge" | "null") {
            return Err(Error::BadRequest(format!(
                "only bridge networks can be connected, not {}",
                net.driver
            )));
        }
        if net.driver == "null"
            && (!ipv4_address.is_empty() || !ipv6_address.is_empty() || !mac_address.is_empty())
        {
            return Err(Error::BadRequest(
                "user specified IP or MAC address is not supported on none network".into(),
            ));
        }
        if let Some(ip) = super::network::parse_ip(&ipv4_address) {
            net.check_static(ip).map_err(Error::BadRequest)?;
        }
        if let Some(ip) = super::network::parse_ip6(&ipv6_address) {
            net.check_static6(ip).map_err(Error::BadRequest)?;
        }
        let extra = ExtraNetwork {
            name: net.name.clone(),
            aliases,
            ipv4_address,
            ipv6_address,
            mac_address,
        };
        let (n, was_left_all, ports) = {
            let mut st = self.lock();
            let c = st.containers.get_mut(&id).ok_or_else(|| gone(&id))?;
            if (!c.spec.left_all_networks && c.spec.first_network_is(&net.name))
                || c.spec.extra_networks.iter().any(|x| x.name == net.name)
            {
                return Err(Error::Conflict(format!(
                    "endpoint with name {} already exists in network {}",
                    c.name, net.name
                )));
            }
            let was_left_all = c.spec.left_all_networks;
            if !was_left_all && matches!(c.spec.network_mode.as_str(), "host" | "none") {
                return Err(Error::BadRequest(format!(
                    "container cannot be connected to {} while on {}",
                    net.name, c.spec.network_mode
                )));
            }
            if !was_left_all && c.spec.network_mode.starts_with("container:") {
                return Err(Error::BadRequest("container sharing network namespace with another container or host cannot be connected to any other network".into()));
            }
            if net.driver == "null" {
                if !was_left_all {
                    return Err(Error::BadRequest("container cannot be connected to multiple networks with one of the networks in private (none) mode".into()));
                }
                c.spec.join_first_network(ExtraNetwork {
                    name: net.name.clone(),
                    ..Default::default()
                });
                drop(st);
                self.save();
                self.emit_network("connect", &net, &id);
                return Ok(());
            }
            if c.status != Status::Running {
                if was_left_all {
                    c.spec.join_first_network(extra);
                } else {
                    c.spec.extra_networks.push(extra);
                }
                drop(st);
                self.save();
                self.emit_network("connect", &net, &id);
                return Ok(());
            }
            let min = if was_left_all { 0 } else { 1 };
            let Some(n) = free_eth(c, min) else {
                return Err(Error::Conflict(format!(
                    "container {} has no free interface number left to attach network {}",
                    c.name, net.name
                )));
            };
            let ports = if was_left_all {
                c.spec.ports.clone()
            } else {
                Vec::new()
            };
            (n, was_left_all, ports)
        };
        let vm = self.vm()?;
        let (attached_net, ip, ip6) = self.attach_network(&vm, &id, n, &extra, was_left_all)?;
        let fw = if was_left_all && !ports.is_empty() {
            let started = bridge_host_binding(Some(&attached_net), &ports)
                .map_err(Error::BadRequest)
                .and_then(|d| {
                    super::ports::start(vm.clone(), &id, &ports, ip, d)
                        .map_err(|e| Error::Conflict(e.to_string()))
                });
            match started {
                Ok(fw) => Some(fw),
                Err(e) => {
                    let _ = vm.net_detach(&id, n, &attached_net.bridge, ip);
                    self.release_attached_ips(&attached_net.name, Some(ip), ip6);
                    return Err(e);
                }
            }
        } else {
            None
        };
        {
            let mut st = self.lock();
            if let Some(c) = st
                .containers
                .get_mut(&id)
                .filter(|c| c.status == Status::Running && !vm.is_disconnected())
            {
                if was_left_all {
                    c.spec.join_first_network(extra);
                    c.ip = Some(ip);
                    c.ip6 = ip6;
                    c.first_if = Some(n);
                    c.forwards = fw;
                } else {
                    c.spec.extra_networks.push(extra);
                    c.extra_ips.push((attached_net.name.clone(), ip));
                    c.extra_ifs.push((attached_net.name.clone(), n));
                    if let Some(a) = ip6 {
                        c.extra_ip6s.push((attached_net.name.clone(), a));
                    }
                }
            } else {
                drop(st);
                drop(fw);
                if !vm.is_disconnected() {
                    let _ = vm.net_detach(&id, n, &attached_net.bridge, ip);
                }
                self.release_attached_ips(&attached_net.name, Some(ip), ip6);
                return Err(Error::Conflict(format!(
                    "Container {} is not running",
                    &id[..12]
                )));
            }
        }
        self.save();
        self.emit_network("connect", &attached_net, &id);
        Ok(())
    }

    /// `docker network disconnect`.
    pub fn disconnect(&self, network: &str, key: &str) -> Result<(), Error> {
        // As for connect.
        let id = self.resolve_after_start(key)?;
        // A rename sees the network gone, or is done before it goes: never
        // names put back on an address the container has left.
        let sync = self.names_sync(&id);
        let _order = sync
            .as_ref()
            .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
        let net = self
            .lock_networks()
            .find(network)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("network {network} not found")))?;
        enum Detached {
            Extra {
                n: Option<u32>,
                ip: Option<[u8; 4]>,
            },
            First {
                n: Option<u32>,
                ip: Option<[u8; 4]>,
                ip6: Option<[u8; 16]>,
                old_fw: Option<super::ports::Forwards>,
                rebind_ports: Vec<super::ports::Binding>,
                rebind_default: Result<Option<std::net::IpAddr>, String>,
                new_target: Option<[u8; 4]>,
                running: bool,
            },
        }
        let work = {
            let mut st = self.lock();
            let c = st.containers.get_mut(&id).ok_or_else(|| gone(&id))?;
            if c.spec.left_all_networks {
                return Err(Error::NotFound(format!(
                    "container {} is not connected to network {}",
                    &id[..12],
                    net.name
                )));
            }
            if c.spec.first_network_is(&net.name) && net.name == "host" {
                return Err(Error::BadRequest(
                    "container cannot be disconnected from host network".into(),
                ));
            }
            if c.spec.first_network_is(&net.name) {
                let ip = c.ip.take();
                let ip6 = c.ip6.take();
                let n = c.first_if.take();
                let nets = self.lock_networks();
                c.spec
                    .leave_first_network(|name| nets.find(name).is_some_and(|n| n.internal));
                // The network the ports move to, not the one left.
                let promoted_net = (!c.spec.left_all_networks)
                    .then(|| nets.find(&c.spec.network_mode).cloned())
                    .flatten();
                drop(nets);
                if !c.spec.left_all_networks {
                    let promoted = c.spec.network_mode.clone();
                    if let Some(i) = c.extra_ips.iter().position(|(x, _)| *x == promoted) {
                        c.ip = Some(c.extra_ips.remove(i).1);
                    }
                    if let Some(i) = c.extra_ip6s.iter().position(|(x, _)| *x == promoted) {
                        c.ip6 = Some(c.extra_ip6s.remove(i).1);
                    }
                    if let Some(i) = c.extra_ifs.iter().position(|(x, _)| *x == promoted) {
                        c.first_if = Some(c.extra_ifs.remove(i).1);
                    }
                }
                let old_fw = c.forwards.take();
                let new_target = c.ip;
                let running = c.status == Status::Running;
                let rebind_ports = match &old_fw {
                    Some(fw) if running && new_target.is_some() && !c.spec.ports.is_empty() => {
                        rebind_bindings(&c.spec.ports, &fw.bound)
                    }
                    _ => Vec::new(),
                };
                let rebind_default = bridge_host_binding(promoted_net.as_ref(), &rebind_ports);
                Detached::First {
                    n,
                    ip,
                    ip6,
                    old_fw,
                    rebind_ports,
                    rebind_default,
                    new_target,
                    running,
                }
            } else {
                let Some(pos) = c
                    .spec
                    .extra_networks
                    .iter()
                    .position(|x| x.name == net.name)
                else {
                    return Err(Error::NotFound(format!(
                        "container {} is not connected to network {}",
                        &id[..12],
                        net.name
                    )));
                };
                c.spec.extra_networks.remove(pos);
                let ip = c
                    .extra_ips
                    .iter()
                    .position(|(x, _)| *x == net.name)
                    .map(|i| c.extra_ips.remove(i).1);
                if let Some(i) = c.extra_ip6s.iter().position(|(x, _)| *x == net.name) {
                    let (_, a) = c.extra_ip6s.remove(i);
                    self.lock_networks().release6(&net.name, a);
                }
                let n = c
                    .extra_ifs
                    .iter()
                    .position(|(x, _)| *x == net.name)
                    .map(|i| c.extra_ifs.remove(i).1);
                Detached::Extra { n, ip }
            }
        };
        match work {
            Detached::Extra { n, ip } => {
                self.save();
                if let Some(ip) = ip {
                    let unplugged = match (self.awake(), n) {
                        (Some(vm), Some(n)) => vm.net_detach(&id, n, &net.bridge, ip),
                        _ => Ok(()),
                    };
                    // The network is gone from the container either way: its
                    // address goes back too, or the network can never be removed.
                    self.release_ip(&net.name, ip);
                    unplugged?;
                }
            }
            Detached::First {
                n,
                ip,
                ip6,
                old_fw,
                rebind_ports,
                rebind_default,
                new_target,
                running,
            } => {
                // Closing listeners joins their threads: never under self.lock().
                drop(old_fw);
                let unplugged = match (self.awake(), n, ip) {
                    (Some(vm), Some(n), Some(ip)) => vm.net_detach(&id, n, &net.bridge, ip),
                    _ => Ok(()),
                };
                self.release_attached_ips(&net.name, ip, ip6);
                if unplugged.is_ok()
                    && running
                    && !rebind_ports.is_empty()
                    && let (Some(vm), Some(target)) = (self.awake(), new_target)
                {
                    match rebind_default.map_err(io::Error::other).and_then(|d| {
                        super::ports::start(vm.clone(), &id, &rebind_ports, target, d)
                    }) {
                        Ok(mut fw) => {
                            let mut st = self.lock();
                            if let Some(c) = st.containers.get_mut(&id).filter(|c| {
                                c.status == Status::Running
                                    && c.ip == Some(target)
                                    && !vm.is_disconnected()
                            }) {
                                restore_binding_host_ports(
                                    &c.spec.ports,
                                    &rebind_ports,
                                    &mut fw.bound,
                                );
                                c.forwards = Some(fw);
                            } else {
                                drop(st);
                                drop(fw);
                            }
                        }
                        Err(e) => crate::diag::warn!(
                            "published ports could not be moved after network disconnect",
                            id = &id[..12],
                            error = e
                        ),
                    }
                }
                self.save();
                self.emit_network("disconnect", &net, &id);
                unplugged?;
                return Ok(());
            }
        }
        self.emit_network("disconnect", &net, &id);
        Ok(())
    }

    /// `docker pause` / `docker unpause`.
    pub fn pause(&self, key: &str, paused: bool) -> Result<(), Error> {
        // A container still filling a new volume is not frozen: its start
        // waits for the fill, which a frozen child never finishes, and a
        // `docker commit` (which pauses first) would wait for that start
        // forever, and stop, kill and rm behind it. So pause and unpause
        // wait for the start, as exec and copy do.
        let id = self.resolve_after_start(key)?;
        {
            let st = self.lock();
            let c = st.containers.get(&id).ok_or_else(|| gone(&id))?;
            if c.status != Status::Running {
                return Err(Error::Conflict(format!(
                    "Container {} is not running",
                    &id[..12]
                )));
            }
            if c.paused == paused {
                return Err(Error::Conflict(format!(
                    "Container {} is {}paused",
                    &id[..12],
                    if paused { "already " } else { "not " }
                )));
            }
            // Checkpoint admission (M2.14): no lifecycle transition
            // while the gate is held (spec §6.3). The builder-unpause
            // in exec paths cannot reach here — `exec_create` rejects
            // gated containers before it.
            if c.checkpoint_gate.is_some() {
                return Err(checkpoint_closed_error(&id));
            }
        }
        self.vm()?.freeze(&id, paused)?;
        if let Some(c) = self.lock().containers.get_mut(&id) {
            c.paused = paused;
        }
        // Docker probes only running, unpaused containers.
        if paused {
            if let Some(h) = self.lock().health.get_mut(&id) {
                close_monitor(h);
            }
        } else {
            self.health_resume(&id);
        }
        self.changed.notify_all();
        self.emit_container(if paused { "pause" } else { "unpause" }, &id, &[]);
        Ok(())
    }

    /// `docker update`: new limits now, and at every later start.
    pub fn update(
        &self,
        key: &str,
        limits: Limits,
        restart: Option<RestartPolicy>,
    ) -> Result<(), Error> {
        // New limits reach the container once its start is done, as when
        // the guest answered nothing else during a start: a memory limit
        // cut while a new volume fills could end the fill half way.
        let id = self.resolve_after_start(key)?;
        let running = {
            let st = self.lock();
            let c = st.containers.get(&id).ok_or_else(|| gone(&id))?;
            if c.spec.auto_remove && restart.as_ref().is_some_and(|r| r.name != "no") {
                return Err(Error::Conflict(format!(
                    "Cannot update container {id}: Restart policy cannot be updated because AutoRemove is enabled for the container"
                )));
            }
            c.status == Status::Running
        };
        if running {
            if let Err(e) = self.vm()?.update(&id, limits.wire()) {
                if self.is_running(&id) || !e.to_string().contains("is not running") {
                    return Err(e.into());
                }
            }
        }
        {
            let mut st = self.lock();
            let c = st.containers.get_mut(&id).ok_or_else(|| gone(&id))?;
            c.spec.limits = limits;
            if let Some(r) = restart {
                c.spec.restart = r;
            }
        }
        self.save();
        self.emit_container("update", &id, &[]);
        Ok(())
    }

    /// One `docker stats` sample of a running container.
    pub fn stats(&self, key: &str) -> Result<(String, String, kiri_proto::ContainerStats), Error> {
        let id = self.resolve(key)?;
        let name = self
            .lock()
            .containers
            .get(&id)
            .map(|c| c.name.clone())
            .unwrap_or_default();
        if !self.is_running(&id) {
            return Err(Error::Conflict(format!(
                "Container {} is not running",
                &id[..12]
            )));
        }
        Ok((id.clone(), name, self.vm()?.container_stats(&id)?))
    }

    /// `docker top`.
    pub fn top(&self, key: &str) -> Result<Vec<String>, Error> {
        let id = self.resolve(key)?;
        if !self.is_running(&id) {
            return Err(Error::Conflict(format!(
                "Container {} is not running",
                &id[..12]
            )));
        }
        Ok(self.vm()?.top(&id)?)
    }

    /// Kiri's own: the TCP ports a running container listens on, split into
    /// those a published port would reach and those it would not.
    pub fn listening(&self, key: &str) -> Result<(Vec<u16>, Vec<u16>), Error> {
        let id = self.resolve(key)?;
        if !self.is_running(&id) {
            return Err(Error::Conflict(format!(
                "Container {} is not running",
                &id[..12]
            )));
        }
        let mode = self
            .lock()
            .containers
            .get(&id)
            .map(|c| c.spec.network_mode.clone())
            .unwrap_or_default();
        let lines = self.vm()?.listening(&id)?;
        let (reach, local) = super::ports::listening(&lines, mode == "host");
        // With no network of its own to forward into (none, another container's,
        // or host networking on Linux where the container is already in the
        // host's network namespace), nothing can be published.
        if mode == "none"
            || mode.starts_with("container:")
            || (cfg!(target_os = "linux") && mode == "host")
        {
            return Ok((Vec::new(), [reach, local].concat()));
        }
        Ok((reach, local))
    }

    /// `docker rename`.
    /// Kiri's own: new published ports for a container. A running one keeps
    /// running: its ports are relays on the Mac, so only they are replaced.
    /// If the new ones cannot be bound, try to restore the old listeners.
    pub fn set_ports(&self, key: &str, ports: Vec<super::ports::Binding>) -> Result<(), Error> {
        let id = self.resolve_after_start(key)?;
        let sync = self.names_sync(&id).ok_or_else(|| gone(&id))?;
        let _order = sync.lock().unwrap_or_else(|e| e.into_inner());
        let (old_ports, mut old_fw, forwarding) = {
            let mut st = self.lock();
            let c = st.containers.get_mut(&id).ok_or_else(|| gone(&id))?;
            if c.spec.network_mode == "none" && !ports.is_empty() {
                return Err(Error::BadRequest(
                    "a container with --network none cannot publish ports".into(),
                ));
            }
            if c.spec.network_mode.starts_with("container:") && !ports.is_empty() {
                return Err(Error::BadRequest(
                    "conflicting options: port publishing and the container type network mode"
                        .into(),
                ));
            }
            let target = port_forward_target(&c.spec.network_mode, c.ip, cfg!(target_os = "linux"));
            // One snapshot of the network the ports forward into, for the new
            // ports and the old ones put back. State, then networks.
            let forwarding = if c.status == Status::Running
                && !ports.is_empty()
                && let Some(target) = target
            {
                let nets = self.lock_networks();
                let net = nets.find(&c.spec.network_mode);
                let new_default = bridge_host_binding(net, &ports).map_err(Error::BadRequest)?;
                let old_default = bridge_host_binding(net, &c.spec.ports);
                Some((target, new_default, old_default))
            } else {
                None
            };
            let old = std::mem::replace(&mut c.spec.ports, ports.clone());
            (old, c.forwards.take(), forwarding)
        };
        let old_bound = old_fw
            .as_mut()
            .map(|fw| std::mem::take(&mut fw.bound))
            .unwrap_or_default();
        // Closing listeners joins their threads: never under the lock.
        drop(old_fw);
        if let Some((target, new_default, old_default)) = forwarding {
            let vm = self.vm()?;
            match super::ports::start(vm.clone(), &id, &ports, target, new_default) {
                Ok(fw) => {
                    let mut st = self.lock();
                    let stale = if let Some(c) = st
                        .containers
                        .get_mut(&id)
                        .filter(|c| c.status == Status::Running && !vm.is_disconnected())
                    {
                        c.forwards.replace(fw)
                    } else {
                        Some(fw)
                    };
                    drop(st);
                    drop(stale);
                }
                Err(e) => {
                    crate::diag::warn!("new ports not published", id = &id[..12], error = e);
                    let back = match old_default {
                        Ok(default) if !old_ports.is_empty() => {
                            let rebind_ports = rebind_bindings(&old_ports, &old_bound);
                            match super::ports::start(
                                vm.clone(),
                                &id,
                                &rebind_ports,
                                target,
                                default,
                            ) {
                                Ok(mut fw) => {
                                    restore_binding_host_ports(
                                        &old_ports,
                                        &rebind_ports,
                                        &mut fw.bound,
                                    );
                                    Some(fw)
                                }
                                Err(e) => {
                                    crate::diag::warn!(
                                        "could not rebind old published ports",
                                        id = &id[..12],
                                        error = e
                                    );
                                    None
                                }
                            }
                        }
                        Ok(_) => None,
                        Err(e) => {
                            crate::diag::warn!(
                                "could not restore old published ports with invalid bridge host default",
                                id = &id[..12],
                                error = e
                            );
                            None
                        }
                    };
                    let mut st = self.lock();
                    let stale = if let Some(c) = st.containers.get_mut(&id) {
                        c.spec.ports = old_ports;
                        if c.status == Status::Running && !vm.is_disconnected() {
                            std::mem::replace(&mut c.forwards, back)
                        } else {
                            back
                        }
                    } else {
                        back
                    };
                    drop(st);
                    drop(stale);
                    return Err(Error::Conflict(e.to_string()));
                }
            }
        }
        self.save();
        self.emit_container("update", &id, &[]);
        Ok(())
    }

    /// Kiri's own: a container's environment. Takes effect at its next start;
    /// says whether it is running now, so the caller can restart it.
    pub fn set_env(&self, key: &str, env: Vec<String>) -> Result<bool, Error> {
        let id = self.resolve(key)?;
        let running = {
            let mut st = self.lock();
            let c = st.containers.get_mut(&id).ok_or_else(|| gone(&id))?;
            c.spec.env = env;
            c.status == Status::Running
        };
        self.save();
        self.emit_container("update", &id, &[]);
        Ok(running)
    }

    pub fn rename(&self, key: &str, new: &str) -> Result<(), Error> {
        let new = new.trim_start_matches('/');
        if !valid_container_name(new) {
            return Err(Error::BadRequest(format!(
                "Invalid container name ({new}), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed"
            )));
        }
        // After a start under way: its names are registered in the guest
        // only once it is done, so a rename in between would be undone by it.
        let key = self.resolve_after_start(key)?;
        // A start reads the name and sets the pid under the container's
        // lifecycle lock, as a stop+start does: held from the name change to
        // the guest being told, so a start that comes meanwhile registers the
        // new name, and one under way is done (its pid set) when the names
        // are read below. Taken before `names_sync`, in the order a start's
        // `attach_extra` takes them.
        let lifecycle = self.lifecycle(&key)?;
        let _life = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        // One change of this container's guest names at a time (a network
        // joined or left, another rename), each told to the guest in the
        // order it was made.
        let sync = self.names_sync(&key).ok_or_else(|| gone(&key))?;
        let _order = sync.lock().unwrap_or_else(|e| e.into_inner());
        let id = {
            let mut st = self.lock();
            let id = resolve(&st, &key)?;
            if let Some(c) = st.containers.values().find(|c| c.name == new && c.id != id) {
                return Err(name_in_use(new, &c.id));
            }
            let c = st.containers.get_mut(&id).expect("resolved");
            if c.name == new {
                return Err(Error::Conflict(format!(
                    "Renaming a container with the same name as its current name"
                )));
            }
            c.name = new.to_owned();
            id
        };
        self.save();
        // The guest's DNS names are registered when a container starts. A
        // rename has to replace them too, or the new name never resolves and
        // the old one keeps answering to the same address.
        let updates = self.dns_names_after_rename(&id);
        // No update for a stopped container, and never a VM woken for one.
        if !updates.is_empty()
            && let Some(vm) = self.awake()
        {
            for (bridge, ip, ip6, v4, names) in updates {
                if let Err(e) = vm.dns_rename(&id, &bridge, ip, ip6, v4, &names) {
                    crate::diag::warn!(
                        "the guest's DNS names were not renamed",
                        id = &id[..12],
                        network = bridge,
                        error = e
                    );
                }
            }
        }
        self.emit_container("rename", &id, &[]);
        Ok(())
    }

    /// The DNS names a running container should answer to after a rename,
    /// one set per attached user network: (bridge, IPv4, IPv6, names). The
    /// same names it was given there: at start on its first network (name,
    /// aliases, hostname), on `attach_extra` for the others (name, short ID,
    /// aliases). The default bridge has no embedded DNS and is left out.
    fn dns_names_after_rename(&self, id: &str) -> Vec<RenamedDns> {
        let st = self.lock();
        let Some(c) = st.containers.get(id) else {
            return Vec::new();
        };
        if c.pid == 0 {
            return Vec::new();
        }
        let networks = self.lock_networks();
        let mut out = Vec::new();
        if let Some(ip) = c.ip
            && let Some(n) = networks.find(&c.spec.network_mode)
            && !n.builtin()
        {
            let hostname = if c.spec.hostname.is_empty() {
                c.short_id()
            } else {
                c.spec.hostname.as_str()
            };
            let mut names = vec![c.name.clone(), hostname.to_owned()];
            names.extend(c.spec.aliases.iter().cloned());
            out.push((n.bridge.clone(), ip, c.ip6, !n.no_ipv4, rename_names(names)));
        }
        for (network, ip) in &c.extra_ips {
            let Some(n) = networks.find(network).filter(|n| !n.builtin()) else {
                continue;
            };
            let ip6 = c
                .extra_ip6s
                .iter()
                .find(|(name, _)| name == network)
                .map(|(_, ip)| *ip);
            let mut names = vec![c.name.clone(), c.short_id().to_owned()];
            names.extend(
                c.spec
                    .extra_networks
                    .iter()
                    .find(|x| &x.name == network)
                    .into_iter()
                    .flat_map(|x| x.aliases.iter().cloned()),
            );
            out.push((n.bridge.clone(), *ip, ip6, !n.no_ipv4, rename_names(names)));
        }
        out
    }

    /// Pauses an idle BuildKit container, and resumes it at once if an exec
    /// started in it meanwhile: exec_start marks its exec running before it
    /// looks for the pause, so one of the two sees the other.
    pub fn pause_idle_builder(&self, id: &str) -> Result<(), Error> {
        self.pause(id, true)?;
        if self.running_execs(id) > 0 {
            self.pause(id, false)?;
            return Err(Error::Conflict("an exec started in it".into()));
        }
        Ok(())
    }

    /// Whether a container is frozen.
    pub fn is_paused(&self, id: &str) -> bool {
        self.lock().containers.get(id).is_some_and(|c| c.paused)
    }

    /// `docker stop`. False when there was nothing to stop: the container
    /// was not running and its restart policy was not about to start it.
    pub fn stop(&self, key: &str, timeout: Duration) -> Result<bool, Error> {
        self.stop_as(key, timeout, true)
    }

    /// `docker stop` (`by_user`), or the engine's own stop of a container
    /// (Stop, the VM's sleep on request), which is not recorded as the
    /// user's: `unless-stopped` brings it back on Start.
    fn stop_as(&self, key: &str, timeout: Duration, by_user: bool) -> Result<bool, Error> {
        let ended_start = if by_user {
            self.await_start(key, START_GRACE, Cancel::Stopped)
        } else {
            // Kiri stopping, or its VM going to sleep: not held up by a
            // start, as before.
            self.cancel_start(key, Cancel::Stopped)
        };
        let lifecycle = self.lifecycle(key)?;
        let mut stopping = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let id = self.resolve(key)?;
        // Checkpoint admission (M2.14): a gated container may not be
        // stopped out from under a capture; the guard must drop first.
        if self
            .lock()
            .containers
            .get(&id)
            .is_some_and(|c| c.checkpoint_gate.is_some())
        {
            return Err(checkpoint_closed_error(&id));
        }
        *stopping = stopping.wrapping_add(1);
        self.thaw_for_signal(&id);
        let cancelled = by_user && self.mark_stopped(&id);
        if !self.is_running(&id) {
            // A start this stop ended is something it stopped: 204, not
            // "already stopped" (304).
            return Ok(cancelled || ended_start);
        }
        #[cfg(test)]
        self.fake_exit_now(&id);
        self.note_stopping_op(&[id.as_str()]);
        self.emit_container("kill", &id, &[("signal", (libc::SIGTERM).to_string())]);
        let sig = self
            .lock()
            .containers
            .get(&id)
            .and_then(|c| c.spec.stop_signal)
            .unwrap_or(libc::SIGTERM as u32);
        if let Some(vm) = self.awake()
            && let Err(e) = vm.kill(&id, sig)
        {
            self.clear_stopping_op(&id);
            return Err(e.into());
        }
        let deadline = std::time::Instant::now() + timeout;
        let mut st = self.lock();
        while st
            .containers
            .get(&id)
            .is_some_and(|c| c.status == Status::Running)
        {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                drop(st);
                // Never boots a VM: a lost one has already ended it.
                if let Some(vm) = self.awake() {
                    vm.kill(&id, libc::SIGKILL as u32)?;
                }
                // Docker's stop response means the process has exited, even
                // with t=0. Wait for its exit (or auto-removal) to be recorded,
                // as long as `kill` does: the exit may never be reported.
                let killed = std::time::Instant::now() + Duration::from_secs(10);
                let mut exited = self.lock();
                while exited
                    .containers
                    .get(&id)
                    .is_some_and(|c| c.status == Status::Running)
                {
                    let left = killed.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        return Err(Error::Io(io::Error::other(format!(
                            "cannot stop container: {}: it did not exit after SIGKILL",
                            &id[..12]
                        ))));
                    }
                    exited = self
                        .changed
                        .wait_timeout(exited, left)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                drop(exited);
                self.emit_container("stop", &id, &[]);
                return Ok(true);
            }
            st = self
                .changed
                .wait_timeout(st, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        drop(st);
        self.emit_container("stop", &id, &[]);
        Ok(true)
    }

    /// A frozen process cannot handle a signal; Docker thaws it first.
    fn thaw_for_signal(&self, id: &str) {
        if self.is_paused(id) {
            if let Some(vm) = self.awake() {
                if vm.freeze(id, false).is_ok() {
                    if let Some(c) = self.lock().containers.get_mut(id) {
                        c.paused = false;
                    }
                    self.health_resume(id);
                    self.changed.notify_all();
                }
            }
        }
    }

    /// A `docker stop`, `kill` or `rm -f` that comes while the container is
    /// starting waits for that start, as Docker's does (its start holds the
    /// container's lock throughout, and its stop, kill and removal take it):
    /// the start answers as it would have (204 once the process runs), and
    /// the signal then reaches the process. Before, a kill sent now found no
    /// process in the guest and was dropped; then (#621) the three cancelled
    /// the start, which answered 409 where Docker answers 204, after inspect
    /// had already shown the container running.
    ///
    /// A start that has not finished after `limit` is taken as stuck (its
    /// first process never got its root in place) and cancelled
    /// (`cancel_gate`): it holds the container's lifecycle lock until the
    /// guest says the root is in place, so without this the stop, kill or
    /// removal would queue behind it for good. True when it was cancelled.
    fn await_start(&self, key: &str, limit: Duration, by: Cancel) -> bool {
        let (id, gate) = {
            let st = self.lock();
            let Ok(id) = resolve(&st, key) else {
                return false;
            };
            let gate = st.containers[&id].start_gate.clone();
            (id, gate)
        };
        if gate.wait_for(limit) {
            return false;
        }
        crate::diag::warn!(
            "start not finished; cancelled",
            id = &id[..12],
            by = format!("{by:?}"),
            waited_ms = limit.as_millis()
        );
        self.cancel_gate(&id, &gate, by)
    }

    /// Kiri's own stop of a container whose start is still under way: the
    /// start is cancelled at once (see `cancel_gate`). True when a start was
    /// under way.
    fn cancel_start(&self, key: &str, by: Cancel) -> bool {
        self.await_start(key, Duration::ZERO, by)
    }

    /// Cancels the start that shut `gate`, if it is still under way. That
    /// start holds the container's lifecycle lock until the guest says its
    /// root is in place, which a child stuck before then never does; so
    /// before waiting for that lock, the start is told
    /// (`StartGate::cancel`, which its wait reads) and so is the guest
    /// (`Msg::CancelStart`): a child still making its root is killed, the
    /// start fails, and the lock is free. A child filling a volume is left
    /// to finish (a slow fill is no reason to fail), then killed; a child
    /// whose root is in place is not touched, and its start goes on.
    fn cancel_gate(&self, id: &str, gate: &StartGate, by: Cancel) -> bool {
        if !gate.is_shut() {
            return false;
        }
        gate.cancel_by
            .fetch_max(by as u8, std::sync::atomic::Ordering::SeqCst);
        gate.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
        // Never boots a VM: a start under way has one.
        if let Some(vm) = self.awake() {
            let _ = vm.cancel_start(id);
        }
        true
    }

    pub fn kill(&self, key: &str, signal: u32) -> Result<(), Error> {
        let cancelled = self.await_start(key, START_GRACE, Cancel::Stopped);
        let lifecycle = self.lifecycle(key)?;
        let mut killing = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let id = self.resolve(key)?;
        // Checkpoint admission (M2.14): see `stop_as`.
        if self
            .lock()
            .containers
            .get(&id)
            .is_some_and(|c| c.checkpoint_gate.is_some())
        {
            return Err(checkpoint_closed_error(&id));
        }
        self.thaw_for_signal(&id);
        if !self.is_running(&id) {
            if (signal == libc::SIGKILL as u32 || signal == libc::SIGTERM as u32)
                && self.with(&id, recover_after_vm_loss)?
            {
                *killing = killing.wrapping_add(1);
                self.mark_stopped(&id);
                self.save();
                return Ok(());
            }
            if cancelled {
                // Its start was under way, and ended because of this kill.
                return Ok(());
            }
            return Err(Error::Conflict(format!(
                "Container {} is not running",
                &id[..12]
            )));
        }
        if signal == libc::SIGKILL as u32 || signal == libc::SIGTERM as u32 {
            *killing = killing.wrapping_add(1);
            self.mark_stopped(&id);
        }
        self.note_stopping_op(&[id.as_str()]);
        self.emit_container("kill", &id, &[("signal", signal.to_string())]);
        if let Some(vm) = self.awake()
            && let Err(e) = vm.kill(&id, signal)
        {
            self.clear_stopping_op(&id);
            return Err(e.into());
        }
        // Like Docker: a SIGKILL returns only once the exit is recorded, so
        // an immediate inspect, start or rm sees the container stopped.
        if signal == libc::SIGKILL as u32 {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let mut st = self.lock();
            while st
                .containers
                .get(&id)
                .is_some_and(|c| c.status == Status::Running)
            {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                st = self
                    .changed
                    .wait_timeout(st, left)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        }
        Ok(())
    }

    pub fn remove(&self, key: &str, force: bool, with_volumes: bool) -> Result<(), Error> {
        if force {
            self.await_start(key, REMOVE_GRACE, Cancel::Removed);
        }
        let lifecycle = self.lifecycle(key)?;
        let mut removing = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let id = self.resolve(key)?;
        // Checkpoint admission (M2.14): a gated container cannot be
        // removed under a capture (the guard must drop first). The
        // guard's own drop after a later removal is a no-op (see
        // `CheckpointAdmissionGuard`), so no stale gate can survive
        // this path either way; container ids are never reused.
        if self
            .lock()
            .containers
            .get(&id)
            .is_some_and(|c| c.checkpoint_gate.is_some())
        {
            return Err(checkpoint_closed_error(&id));
        }
        if self.is_running(&id) {
            if !force {
                return Err(Error::Conflict(format!(
                    "cannot remove container \"{}\": container is running: stop the container before removing or force remove",
                    &id[..12]
                )));
            }
            self.mark_stopped(&id);
            self.note_stopping_op(&[id.as_str()]);
            if let Some(vm) = self.awake()
                && let Err(e) = vm.kill(&id, libc::SIGKILL as u32)
            {
                self.clear_stopping_op(&id);
                return Err(e.into());
            }
            #[cfg(test)]
            self.fake_exit_now(&id);
            let mut st = self.lock();
            while st
                .containers
                .get(&id)
                .is_some_and(|c| c.status == Status::Running)
            {
                st = self
                    .changed
                    .wait_timeout(st, Duration::from_secs(5))
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        }
        *removing = removing.wrapping_add(1);
        self.emit_container("destroy", &id, &[]);
        let mut st = self.lock();
        let mut removed = st.containers.remove(&id);
        // A `--rm` container that exited while the kill above waited has
        // removed itself and noted its code (137 when this kill ended it);
        // noting it again, with no record to read, told its waiters 0.
        if let Some(c) = &removed {
            super::selinux::release_container_labels(&c.spec.process_label, &c.spec.mount_label);
            note_removed(&mut st, &id, c.exit_code);
        }
        st.execs.retain(|_, e| e.container_id != id);
        drop(st);
        // Closing listeners joins their threads: never under the lock, and
        // before waking waiters or returning to callers that may rebind ports.
        drop(removed.as_mut().and_then(|c| c.forwards.take()));
        self.clear_stopping_op(&id);
        self.changed.notify_all();
        let anon = self.unshared(
            removed
                .as_ref()
                .map(|c| c.spec.anon_volumes.clone())
                .unwrap_or_default(),
        );
        if let Some(c) = &removed {
            lock_log(&c.log).remove();
        }
        if removed.as_ref().is_some_and(|c| !c.spec.auto_remove) {
            self.save();
        }
        // Its writable layer is on the guest's disk, whether it ran in this
        // boot, the one before a crash, or never started. Removal must not
        // boot a replacement or wait for a retiring VM: while none is awake,
        // retain() prunes the layer on the next boot.
        // The container is already gone: a link that broke a moment ago
        // doesn't make rm fail, retain() takes the layer on the next boot.
        // M2.21: an unpublished restore intent may still hold agent-side
        // prepared state under its attempt id: discard it with the agent
        // first, best-effort (the container record is already gone; a
        // failed discard is logged and the guest sweep finishes it).
        if let Some(attempt) = removed.as_ref().and_then(|c| c.restore.as_ref()).filter(
            |i| i.phase != RestorePhase::Published && !i.attempt_id.is_empty(),
        ) {
            let attempt = attempt.attempt_id.clone();
            if let Some(vm) = self.awake() {
                match vm.restore_prepare_discard(&attempt, Duration::from_secs(60)) {
                    Ok(d) if d.ok && !d.degraded => {}
                    Ok(d) => crate::diag::warn!(
                        "checkpoint restore discard on remove reported incomplete cleanup",
                        id = &id[..12],
                        degraded = d.degraded,
                    ),
                    Err(e) => crate::diag::warn!(
                        "checkpoint restore discard on remove failed; guest sweep will finish it",
                        id = &id[..12],
                        error = e,
                    ),
                }
            }
        }
        if removed.is_some()
            && let Some(vm) = self.awake()
            && let Err(e) = vm.remove(&id)
        {
            crate::diag::warn!("writable layer left for the next boot", id = id, error = e);
        }
        if let Some(c) = &removed
            && !c.layers.is_empty()
            && self.has_unlisted_layer(&c.layers)
        {
            self.prune_layers();
        }
        if with_volumes {
            for v in anon {
                self.delete_volume_data(&v);
            }
        }
        if let Some(c) = &removed {
            self.mark_volumes_dirty(c.spec.volumes.iter().chain(&c.spec.anon_volumes));
        }
        Ok(())
    }

    fn lock_volumes(&self) -> MutexGuard<'_, super::volumes::Volumes> {
        self.volumes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records a volume (creating it if needed). Its directory appears in
    /// the guest on first use.
    pub fn volume_ensure(
        &self,
        name: &str,
        labels: serde_json::Value,
        anonymous: bool,
    ) -> Result<super::volumes::Volume, Error> {
        let new = self.volume_get(name).is_none();
        let v = self
            .lock_volumes()
            .ensure(name, labels, anonymous)
            .map_err(Error::BadRequest)?;
        if new {
            self.record_new_volume(&v);
            self.emit_volume("create", name);
        }
        Ok(v)
    }

    /// [`Engine::volume_ensure`] with the local driver's options, which a
    /// new volume keeps (an existing one keeps its own).
    pub fn volume_ensure_with(
        &self,
        name: &str,
        labels: serde_json::Value,
        options: std::collections::BTreeMap<String, String>,
    ) -> Result<super::volumes::Volume, Error> {
        self.volume_ensure_with_distro(name, labels, options, None)
    }

    pub fn volume_ensure_with_distro(
        &self,
        name: &str,
        labels: serde_json::Value,
        options: std::collections::BTreeMap<String, String>,
        wsl_distro: Option<String>,
    ) -> Result<super::volumes::Volume, Error> {
        let new = self.volume_get(name).is_none();
        let v = self
            .lock_volumes()
            .ensure_with_distro(name, labels, false, options, wsl_distro)
            .map_err(Error::BadRequest)?;
        if new {
            self.record_new_volume(&v);
            self.emit_volume("create", name);
        }
        Ok(v)
    }

    /// Containers using a volume, by name.
    pub fn volume_users(&self, name: &str) -> Vec<String> {
        self.each(|c| {
            (c.spec
                .volumes
                .iter()
                .chain(&c.spec.anon_volumes)
                .any(|v| v == name))
            .then(|| c.name.clone())
        })
    }

    pub fn volume_list(&self) -> Vec<super::volumes::Volume> {
        self.lock_volumes().all().to_vec()
    }

    pub fn volume_get(&self, name: &str) -> Option<super::volumes::Volume> {
        self.lock_volumes().get(name).cloned()
    }

    pub fn volume_remove(&self, name: &str, force: bool) -> Result<(), Error> {
        if self.volume_get(name).is_none() {
            // Docker Engine returns 204 No Content for `DELETE /volumes/{name}?force=1`
            // when the volume does not exist, and 404 Not Found without `force`.
            if force {
                return Ok(());
            }
            return Err(Error::NotFound(format!("get {name}: no such volume")));
        }
        // A volume a container uses is refused even with `force`, as in Docker:
        // `force` only ignores a missing volume and the damaged-list refusal below.
        let mut users = self.volume_users(name);
        if !users.is_empty() {
            users.sort();
            return Err(Error::Conflict(format!(
                "remove {name}: volume is in use - [{}]",
                users.join(", ")
            )));
        }
        if !force && let Some(why) = self.refusal(&format!("Volume {name} was not removed, because the container list may be missing a container that uses it; `docker volume rm --force` removes it anyway")) {
            return Err(Error::Conflict(why));
        }
        self.delete_volume_data(name);
        Ok(())
    }

    /// Forgets a volume and deletes its data in the guest.
    /// The anonymous volumes of a removed container that no other container
    /// uses: one made with `--volumes-from` keeps them, as in Docker.
    fn unshared(&self, anon: Vec<String>) -> Vec<String> {
        if anon.is_empty() {
            return anon;
        }
        anon.into_iter()
            .filter(|v| self.volume_users(v).is_empty())
            .collect()
    }

    fn delete_volume_data(&self, name: &str) {
        if self.forget_volume(name) {
            if let Ok(vm) = self.vm() {
                let _ = vm.remove_volume(name);
            }
        }
    }

    /// Drops the volume's record and says so; its data stays on the guest's
    /// disk for the caller to remove. False if there was no such volume.
    fn forget_volume(&self, name: &str) -> bool {
        let forgot = self.lock_volumes().forget(name);
        if forgot {
            self.forget_volume_size(name);
            self.emit_volume("destroy", name);
        }
        forgot
    }

    /// `docker exec` step one: record what to run.
    pub fn exec_create(&self, key: &str, config: ExecConfig) -> Result<String, Error> {
        let mut st = self.lock();
        let container_id = resolve(&st, key)?;
        if st
            .containers
            .get(&container_id)
            .is_none_or(|c| c.status != Status::Running)
        {
            return Err(Error::Conflict(format!(
                "container {} is not running",
                &container_id[..12]
            )));
        }
        // Checkpoint admission (M2.14): reject before any side effect
        // (the builder unpause below included). The authoritative
        // re-check is at the insert point, after every lock release
        // this function may have taken — both are under the `State`
        // lock, i.e. the same domain as gate acquisition.
        if st
            .containers
            .get(&container_id)
            .is_some_and(|c| c.checkpoint_gate.is_some())
        {
            return Err(checkpoint_closed_error(&container_id));
        }
        // M2.21/M2.20: no Exec into a restored container, ever, in this
        // milestone — the compiled seccomp profile bytes are not in the
        // artifact, so an exec session could only run under a weaker
        // or unproven replacement profile. The agent enforces the
        // same rule (`Process.restored`); this is the daemon's stable
        // wording at creation, the earliest point.
        if st.containers.get(&container_id).is_some_and(|c| {
            c.restore
                .as_ref()
                .is_some_and(|i| i.phase == RestorePhase::Published)
        }) {
            return Err(Error::Conflict(format!(
                "exec into restored container {} is not supported yet: original seccomp profile cannot be reconstructed exactly from the checkpoint artifact",
                &container_id[..12]
            )));
        }
        // A paused BuildKit container is only idle: the exec resumes it. If the
        // idle pause comes back before the exec starts, exec_start resumes it.
        let builder = st
            .containers
            .get(&container_id)
            .is_some_and(|c| c.paused && is_builder(c));
        if builder {
            drop(st);
            match self.pause(&container_id, false) {
                Ok(()) | Err(Error::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
            st = self.lock();
        }
        if !builder && st.containers.get(&container_id).is_some_and(|c| c.paused) {
            return Err(Error::Conflict(format!(
                "Container {} is paused, unpause the container before exec",
                &container_id[..12]
            )));
        }
        if config.argv.is_empty() {
            return Err(Error::BadRequest("no exec command specified".into()));
        }
        // Docker looks up the user when the exec is made, so `docker exec -u
        // nosuchuser` fails with Docker's words, not at its start (#1121):
        // the CLI's start upgrades the connection and keeps no error's text.
        // While the container's `start_gate` is still shut (filling a new
        // volume, #311), skip waiting here so `exec_create` returns immediately
        // and `exec_start` enters `wait_for_start` before a concurrent
        // `docker pause` freezes the container; the guest's `exec_status` pipe
        // still checks the user before `execve`.
        let ready_for_lookup = st
            .containers
            .get(&container_id)
            .is_some_and(|c| !c.start_gate.is_shut());
        if !config.internal && needs_user_lookup(&config.user) && ready_for_lookup {
            drop(st);
            let read = |path: &str| self.read_container_file(&container_id, path);
            if let Some(why) = unknown_exec_user(&config.user, read) {
                return Err(Error::BadRequest(why));
            }
            st = self.lock();
            match st.containers.get(&container_id) {
                None => return Err(gone(&container_id)),
                Some(c) if c.status != Status::Running => {
                    return Err(Error::Conflict(format!(
                        "container {} is not running",
                        &container_id[..12]
                    )));
                }
                Some(c) if c.paused && !is_builder(c) => {
                    return Err(Error::Conflict(format!(
                        "Container {} is paused, unpause the container before exec",
                        &container_id[..12]
                    )));
                }
                _ => {}
            }
        }
        // Authoritative gate re-check at the insert linearization
        // point: the builder-unpause and user-lookup paths above
        // released and reacquired the lock, so a gate may have closed
        // in between. Checking and inserting under this same section
        // is what makes create-vs-gate linearizable.
        if st
            .containers
            .get(&container_id)
            .is_some_and(|c| c.checkpoint_gate.is_some())
        {
            return Err(checkpoint_closed_error(&container_id));
        }
        let id = random_hex(32);
        let cmd = config.argv.join(" ");
        let internal = config.internal;
        st.execs.insert(
            id.clone(),
            Exec {
                id: id.clone(),
                container_id: container_id.clone(),
                config,
                running: false,
                exit_code: None,
                pid: 0,
                attached: Vec::new(),
            },
        );
        drop(st);
        if !internal {
            self.emit_container(
                &format!("exec_create: {cmd}"),
                &container_id,
                &[("execID", id.clone())],
            );
        }
        Ok(id)
    }

    /// A whole small file from a running container's root, its mounts
    /// included, as an exec sees it: `Some("")` when it is not there, None
    /// when it could not be read (the exec's own start then looks).
    fn read_container_file(&self, container_id: &str, path: &str) -> Option<String> {
        let vm = self.awake()?;
        let mut text = Vec::new();
        // The guest gives at most 512 KiB a read; a passwd file of 4 MiB is
        // more than any image has.
        loop {
            if text.len() >= 4 << 20 {
                return None;
            }
            match vm.fs_read(container_id, path, text.len() as u64, 512 << 10) {
                Ok(d) if d.is_empty() => break,
                Ok(d) => text.extend_from_slice(&d),
                Err(e) if e.to_string().contains("No such file or directory") => break,
                Err(_) => return None,
            }
        }
        Some(String::from_utf8_lossy(&text).into_owned())
    }

    /// `docker exec` step two: start it. Output arrives on the receiver
    /// until the process exits.
    pub fn exec_start(&self, exec_id: &str) -> Result<(bool, Receiver<(Stream, Vec<u8>)>), Error> {
        self.exec_start_timeout(exec_id, Duration::from_secs(2))
    }

    fn exec_start_timeout(
        &self,
        exec_id: &str,
        pause_wait: Duration,
    ) -> Result<(bool, Receiver<(Stream, Vec<u8>)>), Error> {
        let (tx, rx) = mpsc::channel();
        let exec_security;
        let (container_id, config, env) = {
            let mut st = self.lock();
            let (already_ran, container_id) = {
                let e = st
                    .execs
                    .get(exec_id)
                    .ok_or_else(|| Error::NotFound(format!("No such exec instance: {exec_id}")))?;
                (e.running || e.exit_code.is_some(), e.container_id.clone())
            };
            match st.containers.get(&container_id) {
                None => {
                    st.execs.remove(exec_id);
                    return Err(Error::NotFound(format!("No such exec instance: {exec_id}")));
                }
                Some(c) if c.status != Status::Running => {
                    if !already_ran {
                        st.execs.remove(exec_id);
                        return Err(Error::NotFound(format!("No such exec instance: {exec_id}")));
                    }
                    return Err(Error::Conflict(format!(
                        "container {} is not running",
                        &container_id[..12]
                    )));
                }
                Some(c) if c.paused && !is_builder(c) => {
                    return Err(Error::Conflict(format!(
                        "Container {} is paused, unpause the container before exec",
                        &container_id[..12]
                    )));
                }
                // Checkpoint admission (M2.14): a created-but-not-
                // started exec must not start while the gate is held.
                // This check and the `running = true` mark below are
                // in the same `State`-lock section, so gate
                // acquisition either happens first (this start is
                // rejected) or sees the marked exec as active and
                // fails — never both proceed.
                Some(c) if c.checkpoint_gate.is_some() => {
                    return Err(checkpoint_closed_error(&container_id));
                }
                _ if already_ran => return Err(Error::Conflict("exec has already run".into())),
                _ => {}
            }
            let e = st.execs.get_mut(exec_id).expect("checked above");
            e.running = true;
            // Subscribe before the process exists, so no output is missed.
            e.attached.push(tx);
            let config = e.config.clone();
            // Execs inherit the container's security posture (M2.23):
            // an exec in a privileged container is privileged (full
            // caps) and an exec with no user runs as the container's
            // user — the ExecConfig contract ("exec --privileged, or
            // any exec in a privileged container"). The CRI layer
            // cannot express either, so this derivation belongs here.
            let (security, caps, container_privileged, container_user) = st
                .containers
                .get(&container_id)
                .map(|c| {
                    (
                        c.spec.security_flags() & !run_flags::READONLY_ROOTFS,
                        if c.spec.privileged {
                            u64::MAX
                        } else {
                            c.spec.caps
                        },
                        c.spec.privileged,
                        c.spec.user.clone(),
                    )
                })
                .unwrap_or_default();
            // Execs get the container's ulimits, groups and AppArmor profile, as with runc.
            let opts = st
                .containers
                .get(&container_id)
                .map(|c| c.spec.exec_opts())
                .unwrap_or_default();
            exec_security = (security, caps, opts, container_privileged, container_user);
            let mut env = st
                .containers
                .get(&container_id)
                .map(|c| c.spec.env.clone())
                .unwrap_or_default();
            for e in &config.env {
                let key = e.split('=').next().unwrap_or_default();
                env.retain(|x| x.split('=').next() != Some(key));
                env.push(e.clone());
            }
            (container_id, config, env)
        };
        // Paused by the idle watch since the exec was made: started frozen, it
        // would hang. Marked running first, so pause_idle_builder sees it if
        // it pauses after this look.
        if self
            .lock()
            .containers
            .get(&container_id)
            .is_some_and(|c| c.paused && is_builder(c))
            && let Err(e) = self.pause(&container_id, false)
            && !matches!(e, Error::Conflict(_))
        {
            crate::diag::warn!(
                "BuildKit container not resumed for an exec",
                error = format!("{e:?}")
            );
        }
        let mut flags = 0;
        if config.tty {
            flags |= run_flags::TTY;
        }
        if config.stdin {
            flags |= run_flags::STDIN;
        }
        if config.privileged || exec_security.3 {
            flags |= run_flags::PRIVILEGED;
        }
        flags |= exec_security.0;
        let console = config.console_size;
        self.wait_for_start(&container_id);
        if self
            .lock()
            .containers
            .get(&container_id)
            .is_some_and(|c| c.paused && is_builder(c))
            && let Err(e) = self.pause(&container_id, false)
            && !matches!(e, Error::Conflict(_))
        {
            crate::diag::warn!(
                "BuildKit container not resumed for an exec",
                error = format!("{e:?}")
            );
        }
        // `exec_start` already verified `!c.paused` before `wait_for_start`. If
        // a concurrent `docker pause` (sent during a volume fill, `start-stall`)
        // froze the container while `exec_start` waited for `start_gate`, wait
        // for `unpause` (or stop) rather than cloning into a frozen cgroup (#948)
        // or failing the TCP upgrade with 409 (#311).
        {
            let deadline = std::time::Instant::now() + pause_wait;
            let mut st = self.lock();
            loop {
                match st.containers.get(&container_id) {
                    None => {
                        st.execs.remove(exec_id);
                        drop(st);
                        self.changed.notify_all();
                        return Err(Error::NotFound(format!("No such exec instance: {exec_id}")));
                    }
                    Some(c) if c.status != Status::Running => {
                        st.execs.remove(exec_id);
                        drop(st);
                        self.changed.notify_all();
                        return Err(Error::NotFound(format!("No such exec instance: {exec_id}")));
                    }
                    Some(c) if c.paused && !is_builder(c) => {
                        let left = deadline.saturating_duration_since(std::time::Instant::now());
                        if left.is_zero() {
                            if let Some(x) = st.execs.get_mut(exec_id) {
                                x.running = false;
                                x.attached.clear();
                            }
                            let short = &container_id[..container_id.len().min(12)];
                            let err = Error::Conflict(format!(
                                "Container {short} is paused, unpause the container before exec"
                            ));
                            drop(st);
                            self.changed.notify_all();
                            return Err(err);
                        }
                        st = self
                            .changed
                            .wait_timeout(st, left)
                            .unwrap_or_else(|e| e.into_inner())
                            .0;
                    }
                    _ => break,
                }
            }
        }
        // No explicit exec user: run as the container's user (above).
        let exec_user = if config.user.is_empty() {
            exec_security.4.clone()
        } else {
            config.user.clone()
        };
        let started = self.vm().and_then(|vm| {
            vm.exec(
                &container_id,
                exec_id,
                &config.argv,
                &env,
                &config.cwd,
                &exec_user,
                flags,
                exec_security.1,
                &exec_security.2,
            )
        });
        if let Ok(pid) = started {
            if let Some(x) = self
                .lock()
                .execs
                .get_mut(exec_id)
                .filter(|x| x.exit_code.is_none())
            {
                x.pid = pid;
            }
        }
        if let Err(e) = started {
            let code = start_exit_code(&format!("{e:?}"));
            let mut st = self.lock();
            if let Some(x) = st.execs.get_mut(exec_id) {
                x.running = false;
                x.exit_code = Some(code);
                x.attached.clear();
            }
            drop(st);
            self.changed.notify_all();
            return Err(exec_start_error(e));
        }
        if let (true, Some((rows, cols))) = (config.tty, console)
            && let Ok(vm) = self.vm()
        {
            let _ = vm.resize(exec_id, rows, cols);
        }
        if !config.internal {
            self.emit_container(
                &format!("exec_start: {}", config.argv.join(" ")),
                &container_id,
                &[("execID", exec_id.to_owned())],
            );
        }
        Ok((config.tty, rx))
    }

    /// Sets an exec's initial terminal size, given at start.
    pub fn exec_console(&self, exec_id: &str, size: (u16, u16)) {
        if let Some(e) = self.lock().execs.get_mut(exec_id) {
            e.config.console_size = Some(size);
        }
    }

    pub fn with_exec<T>(&self, exec_id: &str, f: impl FnOnce(&Exec) -> T) -> Result<T, Error> {
        let st = self.lock();
        st.execs
            .get(exec_id)
            .map(f)
            .ok_or_else(|| Error::NotFound(format!("No such exec instance: {exec_id}")))
    }

    /// Execs running in a container now (buildx's `buildctl dial-stdio`
    /// while it builds, for one): the managed builder isn't idle while any are.
    pub fn running_execs(&self, container_id: &str) -> usize {
        self.lock()
            .execs
            .values()
            .filter(|e| e.container_id == container_id && e.running)
            .count()
    }

    /// Non-exited user exec instances on `container_id`, for `ExecIDs` in
    /// `GET /containers/{id}/json` (#1104).
    pub fn exec_ids(&self, container_id: &str) -> Vec<String> {
        let mut ids: Vec<String> = self
            .lock()
            .execs
            .values()
            .filter(|e| {
                e.container_id == container_id && !e.config.internal && e.exit_code.is_none()
            })
            .map(|e| e.id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Drops a finished exec's record: Kiri's own, which nobody inspects.
    pub fn forget_exec(&self, exec_id: &str) {
        self.lock().execs.remove(exec_id);
    }

    /// Terminates one running exec process without touching its container
    /// (M2.7a, for the CRI `ExecSync` timeout path): closes the exec's
    /// stdin, signals its process tree SIGTERM via the guest agent (the
    /// agent signals the exec's process group, so descendants do not
    /// survive the leader), waits up to `grace` for the exit to be
    /// recorded, then escalates to SIGKILL and waits up to `kill_wait`.
    ///
    /// Returns `Ok(Some(code))` once the exit is recorded, `Ok(None)`
    /// when there is no such exec or it never started (nothing to kill),
    /// and `Err` when the process still has not exited after SIGKILL —
    /// the caller must not then treat dropping the record as proof the
    /// guest process stopped. Safe to call repeatedly and concurrently,
    /// and racing the process's own exit: a process that already exited
    /// short-circuits before any signal is sent. Does not remove the
    /// exec record; the caller forgets it once termination is confirmed.
    pub fn terminate_exec(
        &self,
        exec_id: &str,
        grace: Duration,
        kill_wait: Duration,
    ) -> Result<Option<i32>, Error> {
        let (running, exited) = {
            let st = self.lock();
            match st.execs.get(exec_id) {
                None => return Ok(None),
                Some(e) => (e.running, e.exit_code),
            }
        };
        if let Some(code) = exited {
            return Ok(Some(code));
        }
        if !running {
            // Created but never started: no guest process exists.
            return Ok(None);
        }
        // `awake`, not `vm`: a running exec implies a live guest, and
        // terminating must never boot one just to send a signal.
        if let Some(vm) = self.awake() {
            let _ = vm.close_stdin(exec_id);
            let _ = vm.kill(exec_id, libc::SIGTERM as u32);
        }
        if let Ok(code) = self.wait_exec_exit(exec_id, grace) {
            return Ok(code);
        }
        if let Some(vm) = self.awake() {
            let _ = vm.kill(exec_id, libc::SIGKILL as u32);
        }
        self.wait_exec_exit(exec_id, kill_wait)
            .map_err(|()| Error::Conflict(format!("exec {exec_id} did not exit after SIGKILL")))
    }

    /// Waits until exec `exec_id`'s exit is recorded (or its record is
    /// gone); `Err(())` when `dur` passes first. The exit path notifies
    /// `changed`, so this wakes promptly; the timeout bounds the wait.
    fn wait_exec_exit(&self, exec_id: &str, dur: Duration) -> Result<Option<i32>, ()> {
        let deadline = std::time::Instant::now() + dur;
        let mut st = self.lock();
        loop {
            match st.execs.get(exec_id) {
                None => return Ok(None),
                Some(e) if !e.running || e.exit_code.is_some() => return Ok(e.exit_code),
                _ => {}
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(());
            }
            st = self
                .changed
                .wait_timeout(st, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn is_running(&self, id: &str) -> bool {
        self.lock()
            .containers
            .get(id)
            .is_some_and(|c| c.status == Status::Running)
    }

    /// Remembers the op under which these containers are being stopped, so
    /// their exits are attributed to that operation (a restartvm, a recreate,
    /// `kiri k8s set`) rather than a memory kill. Clears any earlier op when
    /// stopped outside an op, so a stale entry cannot misattribute a later
    /// exit.
    fn note_stopping_op(&self, ids: &[&str]) {
        let mut ops = self.stopping_ops.lock().unwrap_or_else(|e| e.into_inner());
        match crate::diag::op() {
            Some(op) => {
                for id in ids {
                    ops.insert((*id).to_owned(), op.clone());
                }
            }
            None => {
                for id in ids {
                    ops.remove(*id);
                }
            }
        }
    }

    fn clear_stopping_op(&self, id: &str) {
        self.stopping_ops
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }

    /// Records a stop asked for by the user. True when that cancelled a
    /// restart its policy had pending.
    fn mark_stopped(&self, id: &str) -> bool {
        let (persist, cancelled) = {
            let mut st = self.lock();
            match st.containers.get_mut(id) {
                Some(c) => {
                    c.stopped_by_user = true;
                    (!c.spec.auto_remove, std::mem::take(&mut c.restart_pending))
                }
                None => (false, false),
            }
        };
        self.changed.notify_all();
        if persist {
            self.save();
        }
        cancelled
    }

    /// Runs `f` over every container, under the lock.
    pub fn each<T>(&self, mut f: impl FnMut(&Container) -> Option<T>) -> Vec<T> {
        self.lock().containers.values().filter_map(&mut f).collect()
    }

    /// Runs `f` over every container alongside the current networks slice,
    /// locking container state before networks.
    pub fn each_with_networks<T>(
        &self,
        mut f: impl FnMut(&Container, &[super::network::Network]) -> Option<T>,
    ) -> Vec<T> {
        let s = self.lock();
        let net = self.lock_net();
        let networks = net.all();
        s.containers
            .values()
            .filter_map(|c| f(c, networks))
            .collect()
    }

    pub fn with<T>(&self, key: &str, f: impl FnOnce(&Container) -> T) -> Result<T, Error> {
        let st = self.lock();
        let id = resolve(&st, key)?;
        Ok(f(st.containers.get(&id).expect("resolved")))
    }

    pub fn guest_memory(&self) -> Option<(u64, u64)> {
        self.awake()?
            .stats()
            .ok()
            .map(|s| (s.mem_total_kib * 1024, s.mem_available_kib * 1024))
    }

    /// Resident memory of the guest agent, in bytes.
    pub fn agent_rss(&self) -> Option<u64> {
        self.awake()?.stats().ok().map(|s| s.agent_rss_kib * 1024)
    }

    /// Stops everything for a daemon shutdown, as Docker does: each running
    /// container gets its stop signal and its own stop timeout, then
    /// SIGKILL. They are not stopped by the user, so restart policies bring
    /// them back when the daemon next starts.
    pub fn shutdown(&self) {
        crate::diag::info!("VM stopping for shutdown");
        SHUTTING_DOWN.store(true, std::sync::atomic::Ordering::SeqCst);
        // A boot under way finishes first, so its VM is stopped below too;
        // none starts after this (vm_inner checks SHUTTING_DOWN under it).
        drop(self.waking.lock().unwrap_or_else(|e| e.into_inner()));
        self.save();
        for log in self.each(|c| Some(c.log.clone())) {
            lock_log(&log).flush();
        }
        let ids: Vec<String> = self.each(|c| (c.status == Status::Running).then(|| c.id.clone()));
        if let Some(vm) = self.awake() {
            self.stop_together(&vm, &ids, Stopping::Shutdown);
        }
        if let Some(vm) = self.awake() {
            vm.shutdown();
            if !vm.wait_stopped(Duration::from_secs(10)) {
                crate::diag::warn!("the VM did not power off in 10 s; stopped it");
            }
        }
        // The syncer stops; the last saves are synced here, and any save
        // after this syncs on its own thread.
        self.syncer.lock().unwrap_or_else(|e| e.into_inner()).take();
        let _one_writer = self.saving.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_records();
    }
}

/// The `--dns` servers a container uses, as with Docker.
const MAX_DNS_SERVERS: usize = 3;

/// A Docker event in Kiri's log: containers and images coming and going,
/// with name, image and exit code; never labels (they can hold anything).
/// A BuildKit container's exec is a build session (`docker build`).
/// The `key=value` network settings the guest takes with `Run`.
fn net_opts(spec: &Spec, joined: Option<&str>, domainname: &str) -> Vec<String> {
    use kiri_proto::net_opts as k;
    let mut opts = Vec::new();
    if let Some(target) = joined {
        opts.push(format!("{}={target}", k::NETNS));
    }
    if !spec.mac_address.is_empty() {
        opts.push(format!("{}={}", k::MAC, spec.mac_address));
    }
    // The embedded DNS asks the first three IPv4 `--dns` servers, as Docker
    // does: later IPv4 ones are left out. IPv6 ones (for resolv.conf, which
    // the embedded DNS doesn't ask) don't take an IPv4 server's place, and
    // are bounded to three as well.
    let is_v4 = |d: &&String| d.parse::<std::net::Ipv4Addr>().is_ok();
    let v4 = spec.dns.iter().filter(is_v4).count();
    let other = spec.dns.len() - v4;
    if v4 > MAX_DNS_SERVERS || other > MAX_DNS_SERVERS {
        crate::diag::warn!(
            "more than three IPv4 or other --dns servers: only the first three of each are used",
            given = spec.dns.len()
        );
    }
    let (mut kept4, mut kept_other) = (0, 0);
    for d in &spec.dns {
        let kept = if is_v4(&d) {
            &mut kept4
        } else {
            &mut kept_other
        };
        if *kept == MAX_DNS_SERVERS {
            continue;
        }
        *kept += 1;
        opts.push(format!("{}={d}", k::NAMESERVER));
    }
    opts.extend(spec.dns_search.iter().map(|d| format!("{}={d}", k::SEARCH)));
    opts.extend(
        spec.dns_options
            .iter()
            .map(|d| format!("{}={d}", k::OPTION)),
    );
    if !domainname.is_empty() {
        opts.push(format!("{}={domainname}", k::DOMAINNAME));
    }
    opts
}

fn log_event(
    typ: &str,
    action: &str,
    actor: &str,
    attrs: &serde_json::Map<String, serde_json::Value>,
) {
    let attr = |k: &str| {
        attrs
            .get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned()
    };
    let id: String = actor
        .strip_prefix("sha256:")
        .unwrap_or(actor)
        .chars()
        .take(12)
        .collect();
    let (name, image) = (attr("name"), attr("image"));
    match (typ, action) {
        ("container", "die") => {
            let code = attr("exitCode");
            if code == "0" {
                crate::diag::info!(
                    "container exited",
                    id = id,
                    name = name,
                    image = image,
                    exit_code = code
                );
            } else {
                crate::diag::warn!(
                    "container exited",
                    id = id,
                    name = name,
                    image = image,
                    exit_code = code
                );
            }
        }
        ("container", "exec_die") if name.starts_with("buildx_buildkit_") => {
            crate::diag::info!(
                "build session ended",
                builder = name,
                exit_code = attr("exitCode")
            );
        }
        ("container", "create" | "start" | "stop" | "destroy" | "kill" | "rename" | "commit") => {
            crate::diag::info!(
                format!("container {action}"),
                id = id,
                name = name,
                image = image
            );
        }
        ("image", _) => crate::diag::info!(format!("image {action}"), id = id, name = attr("name")),
        _ => crate::diag::debug!(format!("{typ} {action}"), id = id, name = name),
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// How the VM came to an end, for what the log says about it.
#[derive(Debug, PartialEq, Eq)]
enum VmEnd {
    /// Put to sleep: idle, Stop, or a restart of the VM.
    Slept,
    /// Stopped with the daemon, which was asked to stop.
    ShutDown,
    /// Nobody asked: an error.
    Crashed,
}

fn vm_end(sleeping: bool, shutting_down: bool) -> VmEnd {
    if sleeping {
        VmEnd::Slept
    } else if shutting_down {
        VmEnd::ShutDown
    } else {
        VmEnd::Crashed
    }
}

/// Whether the container's restart policy starts it when the daemon comes
/// up, or on Start after Stop: `always`, and `unless-stopped` unless the
/// user stopped it (`docker stop`), as Docker's daemon does.
fn comes_back(c: &Container) -> bool {
    let policy = c.spec.restart.name.as_str();
    (policy == "always" || (policy == "unless-stopped" && !c.stopped_by_user))
        && !c.spec.auto_remove
        // M2.21: an unpublished restore intent is never restarted;
        // only a Published restored container follows the policy (as
        // a fresh start from its recorded Spec).
        && c.restore
            .as_ref()
            .is_none_or(|i| i.phase == RestorePhase::Published)
}

/// Containers that join another's network or PID namespace, or link to
/// others, start after those, as Docker orders them.
fn joins_others(c: &Container) -> bool {
    c.spec.network_mode.starts_with("container:")
        || c.spec.pid_mode.starts_with("container:")
        || !c.spec.links.is_empty()
}

/// What a container event carries: labels, then name and image.
fn container_attrs(c: &Container) -> serde_json::Map<String, serde_json::Value> {
    let mut attrs = c.spec.labels.as_object().cloned().unwrap_or_default();
    attrs.insert("name".into(), c.name.clone().into());
    attrs.insert("image".into(), c.spec.image.clone().into());
    attrs
}

/// The exit code Docker records for a container that never started: 127
/// when the command (or a file it needs) is missing, or a mount puts a
/// directory on a file; 126 when it may not be run; and 128 for anything
/// else, such as a network that could not be set up.
fn start_exit_code(err: &str) -> i32 {
    let err = err.to_lowercase();
    if [
        "executable file not found",
        "no such file or directory",
        "system cannot find the file specified",
        "not a directory",
    ]
    .iter()
    .any(|m| err.contains(m))
    {
        127
    } else if err.contains("permission denied") {
        126
    } else {
        128
    }
}

/// Whether `user` (`name`, `uid`, `name:group`, `uid:gid`) contains a
/// non-numeric user or group name that must be looked up in `/etc/passwd`
/// or `/etc/group`.
fn needs_user_lookup(user: &str) -> bool {
    let (u, g) = user
        .split_once(':')
        .map_or((user, None), |(u, g)| (u, Some(g)));
    (!u.is_empty() && u.parse::<u32>().is_err())
        || g.is_some_and(|g| !g.is_empty() && g.parse::<u32>().is_err())
}

/// Docker's error for an exec whose user (`name`, `uid`, `name:group`,
/// `uid:gid`) names no entry in the container's /etc/passwd or /etc/group,
/// as moby/sys/user words it. `read` gives a file's text, `Some("")` when
/// it is missing; None (it could not be read) skips the look.
fn unknown_exec_user(user: &str, read: impl Fn(&str) -> Option<String>) -> Option<String> {
    let (u, g) = user
        .split_once(':')
        .map_or((user, None), |(u, g)| (u, Some(g)));
    let listed = |text: &str, name: &str| {
        text.lines().any(|l| {
            if l.trim_start().starts_with('#') {
                return false;
            }
            let mut f = l.split(':');
            f.next() == Some(name) && f.nth(1).and_then(|id| id.parse::<u32>().ok()).is_some()
        })
    };
    if !u.is_empty() && u.parse::<u32>().is_err() && !listed(&read("/etc/passwd")?, u) {
        return Some(format!(
            "unable to find user {u}: no matching entries in passwd file"
        ));
    }
    match g {
        Some(g)
            if !g.is_empty() && g.parse::<u32>().is_err() && !listed(&read("/etc/group")?, g) =>
        {
            Some(format!(
                "unable to find group {g}: no matching entries in group file"
            ))
        }
        _ => None,
    }
}

/// The error for an exec the guest would not start. A user or group that
/// names no entry is the request's fault, as Docker refuses the exec with
/// it (moby's `ContainerExecCreate`: an invalid parameter); the guest gives
/// it in Docker's words alone.
fn exec_start_error(e: io::Error) -> Error {
    let why = e.to_string();
    if why.starts_with("unable to find user ")
        || why.starts_with("unable to find group ")
        || why.starts_with("unable to start container process: ")
    {
        Error::BadRequest(why)
    } else {
        Error::Io(e)
    }
}

fn note_removed(st: &mut State, id: &str, code: i32) {
    // A removed container's monitor sees its record gone and quits.
    st.health.remove(id);
    st.removed.push_back((id.to_owned(), code));
    while st.removed.len() > 1024 {
        st.removed.pop_front();
    }
}

/// A BuildKit daemon that buildx runs for its docker-container driver.
pub fn is_builder(c: &Container) -> bool {
    c.name.starts_with("buildx_buildkit_")
}

/// Every volume (named, anonymous or `--mount`) a spec uses.
fn volume_names(spec: &Spec) -> Vec<&str> {
    let mut v: Vec<&str> = spec
        .volumes
        .iter()
        .chain(&spec.anon_volumes)
        .map(String::as_str)
        .collect();
    v.extend(
        spec.mount_info
            .iter()
            .filter(|m| m["Type"] == "volume")
            .filter_map(|m| m["Name"].as_str()),
    );
    v
}

/// The start gates already shut of other containers that share a volume
/// with `spec` (of container `id`). Bind and tmpfs mounts are not volumes.
fn shared_volume_gates(st: &State, id: &str, spec: &Spec) -> Vec<Arc<StartGate>> {
    let mine = volume_names(spec);
    if mine.is_empty() {
        return Vec::new();
    }
    st.containers
        .values()
        .filter(|c| {
            c.id != id
                && c.start_gate.is_shut()
                && volume_names(&c.spec).iter().any(|v| mine.contains(v))
        })
        .map(|c| c.start_gate.clone())
        .collect()
}

/// Whether a start that waited for other starts must not run its container
/// after all: Kiri began to stop meanwhile (not already when the start was
/// claimed: Stop's signals reach the guest only for containers it knows,
/// which this one was not), or the VM is gone.
fn refuse_after_wait(halted_at_claim: bool, halting: bool, vm_gone: bool) -> bool {
    (halting && !halted_at_claim) || vm_gone
}

/// The error for a container removed while a call waited for its start.
fn gone(id: &str) -> Error {
    Error::NotFound(format!("No such container: {id}"))
}

fn resolve(st: &State, key: &str) -> Result<String, Error> {
    let key = key.trim_start_matches('/');
    if st.containers.contains_key(key) {
        return Ok(key.to_owned());
    }
    if let Some(c) = st.containers.values().find(|c| c.name == key) {
        return Ok(c.id.clone());
    }
    let mut matches = st
        .containers
        .keys()
        .filter(|id| !key.is_empty() && id.starts_with(key));
    match (matches.next(), matches.next()) {
        (Some(id), None) => Ok(id.clone()),
        (Some(_), Some(_)) => Err(Error::NotFound(format!("multiple containers match {key}"))),
        _ => Err(Error::NotFound(format!("No such container: {key}"))),
    }
}

pub fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| io::Read::read_exact(&mut f, &mut b))
        .is_err()
    {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (i, x) in b.iter_mut().enumerate() {
            *x = (t >> ((i % 16) * 8)) as u8 ^ i as u8;
        }
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The label a container chooses its local names with.
pub const DOMAIN_LABEL: &str = "dev.kiri.domain";

/// `api.myapp`, from any of `api.myapp`, `api.myapp.kiri.local` or
/// `api.myapp.kiri.localhost`; "" when it is not a plain host name
/// (weburl::plain_name), so a hostile label names nothing.
fn own_name(d: &str) -> String {
    crate::weburl::chosen_domain(d)
}

fn valid_domain_name(d: &str) -> bool {
    crate::weburl::plain_name(d)
}

/// Docker's container-name rule: `[a-zA-Z0-9][a-zA-Z0-9_.-]*`. A name is a
/// DNS label on user networks and part of `<name>.kiri.localhost`, so it
/// must not carry spaces, slashes or control characters, nor start with a
/// dot, dash or underscore.
fn valid_container_name(n: &str) -> bool {
    n.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Docker's words for a name another container has, on create and rename,
/// naming that container. Clients match on them: Testcontainers retries its
/// shared reaper's create only when the message says "already in use by",
/// so without it parallel test packages fail on a reaper another one made.
fn name_in_use(name: &str, holder: &str) -> Error {
    Error::Conflict(format!(
        "Conflict. The container name \"/{name}\" is already in use by container \"{holder}\". You have to remove (or rename) that container to be able to reuse that name."
    ))
}

/// The image `name` means: a name, an ID, or `name@digest` and
/// `name:tag@digest` by the platform manifest's digest or the index's it was
/// pulled by.
fn image_named(images: Vec<Image>, name: &str) -> Option<Image> {
    let reference = kiri_image::Reference::parse(name).ok();
    let short = reference
        .as_ref()
        .map(|r| r.short())
        .unwrap_or_else(|| name.to_owned());
    images.into_iter().find(|i| {
        i.name == short
            || i.name == name
            || reference.as_ref().is_some_and(|r| i.matches(r))
            || i.config_digest == name
            || i.config_digest
                .strip_prefix("sha256:")
                .is_some_and(|h| name.len() >= 12 && h.starts_with(name))
    })
}

/// The image each `ancestor` filter value names, as Docker resolves it: a
/// name (`alpine` is `alpine:latest`, not every tag of it), a reference, or
/// an ID or ID prefix of any length, with or without `sha256:`. A value that
/// names no image adds nothing, so it matches no container, as in Docker
/// (#442).
fn ancestor_ids(images: &[Image], values: &[String]) -> Vec<String> {
    let by_id = |v: &str| {
        let hex = v.strip_prefix("sha256:").unwrap_or(v);
        let is_id = !hex.is_empty() && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        images
            .iter()
            .find(|i| {
                is_id
                    && i.config_digest
                        .strip_prefix("sha256:")
                        .is_some_and(|h| h.starts_with(hex))
            })
            .cloned()
    };
    values
        .iter()
        .filter_map(|v| image_named(images.to_vec(), v).or_else(|| by_id(v)))
        .map(|i| i.config_digest)
        .collect()
}

#[cfg(test)]
mod domain_label_tests {
    /// `dev.kiri.domain` names a container only when it is a plain host
    /// name: anything else is no name, so it neither routes nor shows on
    /// the router's list.
    #[test]
    fn only_a_plain_name_is_a_chosen_domain() {
        assert_eq!(super::own_name("api.myapp"), "api.myapp");
        assert_eq!(super::own_name("API.myapp.kiri.localhost"), "api.myapp");
        assert_eq!(super::own_name("web.kiri.local"), "web");
        for hostile in [
            "outside.example/#",
            "x@outside.example",
            "<b>x</b>",
            "web .x",
            "web\tx",
            "-web",
            "web.",
            "a..b",
            "bücher",
        ] {
            assert_eq!(super::own_name(hostile), "", "{hostile:?}");
        }
    }
}

#[cfg(test)]
mod refusal_tests {
    /// A daemon shutting down (WSL or Windows stopping it, a restart) is
    /// not a Stop: it says to try again, never to press Start (#93). A
    /// Stop says what ends it, from the command line too.
    #[test]
    fn only_a_stop_says_to_start() {
        assert_eq!(super::boot_refusal(false, false), None);
        let shutting = super::boot_refusal(false, true).unwrap();
        assert!(
            !shutting.contains("Start") && !shutting.contains("stopped"),
            "{shutting}"
        );
        assert!(shutting.contains("again"), "{shutting}");
        assert_eq!(super::boot_refusal(true, false), Some(super::STOPPED));
        assert_eq!(super::boot_refusal(true, true), Some(super::STOPPED));
        assert!(
            super::STOPPED.starts_with("Kiri is stopped")
                && super::STOPPED.contains("`kiri start`"),
            "{}",
            super::STOPPED
        );
    }
}

#[cfg(test)]
mod image_lookup_tests {
    use kiri_image::{Image, RunConfig};

    const INDEX: &str = "sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5";
    const ARM64: &str = "sha256:6a3345f517a7df05185c648f83d18d464f2a94ea4a69eaee39b7e1de02611e59";

    fn image(name: &str, index: Option<&str>) -> Image {
        Image {
            mirror: None,
            name: name.into(),
            digest: ARM64.into(),
            index_digest: index.map(str::to_owned),
            config_digest: format!("sha256:{}", "c".repeat(64)),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
        }
    }

    fn found(images: &[Image], name: &str) -> bool {
        super::image_named(images.to_vec(), name).is_some()
    }

    #[test]
    fn a_pull_by_index_digest_is_found_by_either_digest() {
        // What `kind create cluster` pulls, then creates the node from.
        let pulled = [image(&format!("kindest/node@{INDEX}"), Some(INDEX))];
        for name in [
            format!("kindest/node@{INDEX}"),
            format!("kindest/node:v1.37.0@{INDEX}"),
            format!("docker.io/kindest/node:v1.37.0@{INDEX}"),
            format!("kindest/node@{ARM64}"),
            format!("kindest/node:v1.37.0@{ARM64}"),
        ] {
            assert!(found(&pulled, &name), "{name}");
        }
        assert_eq!(
            pulled[0].repo_digest(),
            Some(format!("kindest/node@{INDEX}"))
        );
    }

    #[test]
    fn a_digest_only_finds_images_of_its_repository() {
        let pulled = [image("kindest/node:v1.37.0", Some(INDEX))];
        assert!(found(&pulled, &format!("kindest/node@{INDEX}")));
        assert!(found(&pulled, "kindest/node:v1.37.0"));
        assert!(!found(&pulled, &format!("kindest/haproxy@{INDEX}")));
        assert!(!found(&pulled, &format!("ghcr.io/kindest/node@{INDEX}")));
        assert!(!found(
            &pulled,
            &format!("kindest/node@sha256:{}", "b".repeat(64))
        ));
        assert!(!found(&pulled, "kindest/node:v1.36.0"));
    }

    #[test]
    fn an_image_without_an_index_shows_its_manifest_digest() {
        let pulled = image("alpine:latest", None);
        assert_eq!(pulled.repo_digest(), Some(format!("alpine@{ARM64}")));
        assert!(found(&[pulled], &format!("alpine:3@{ARM64}")));
    }

    #[test]
    fn the_ancestor_filter_names_one_image_like_docker() {
        // #442: `alpine` is `alpine:latest`, not every tag of alpine.
        let with_id = |name: &str, c: char| Image {
            config_digest: format!("sha256:{}", c.to_string().repeat(64)),
            ..image(name, None)
        };
        let images = [
            with_id("alpine:latest", 'a'),
            with_id("alpine:3.21", 'b'),
            with_id("web:1", 'c'),
        ];
        let ids = |v: &str| super::ancestor_ids(&images, &[v.to_owned()]);
        let latest = vec![format!("sha256:{}", "a".repeat(64))];
        for v in [
            "alpine",
            "alpine:latest",
            "library/alpine",
            "docker.io/library/alpine:latest",
            "aaaa",
            "sha256:aaaaaaaaaaaa",
            &latest[0],
        ] {
            assert_eq!(ids(v), latest, "{v}");
        }
        assert_eq!(
            ids("alpine:3.21"),
            vec![format!("sha256:{}", "b".repeat(64))]
        );
        // Not a pattern, and nothing for a name no image has.
        for v in ["alp*", "alpine:*", "nosuchimage", "AAAA", ""] {
            assert!(ids(v).is_empty(), "{v}");
        }
        // Values OR together.
        assert_eq!(
            super::ancestor_ids(&images, &["web:1".into(), "alpine:3.21".into()]).len(),
            2
        );
    }
}

#[cfg(test)]
mod name_in_use_tests {
    #[test]
    fn a_taken_name_says_which_container_has_it_as_docker_does() {
        let id = "4f1c".repeat(16);
        let super::Error::Conflict(m) = super::name_in_use("reaper_1", &id) else {
            panic!("not a conflict")
        };
        assert_eq!(
            m,
            format!(
                "Conflict. The container name \"/reaper_1\" is already in use by container \"{id}\". You have to remove (or rename) that container to be able to reuse that name."
            )
        );
        // What Testcontainers for Go matches before it retries its reaper.
        assert!(m.contains("The container name \"/reaper_1\" is already in use by "));
    }
}

#[cfg(test)]
mod memory_target_tests {
    use std::time::{Duration, Instant};

    use super::{
        BalloonPolicy, BalloonState, MAX_SWAP_MIB, MEMORY_DEADBAND, MEMORY_FLOOR_ACTIVE_MIN,
        MEMORY_FLOOR_IDLE, MEMORY_GROW, MEMORY_HEADROOM_MAX, MEMORY_HEADROOM_MIN,
        MEMORY_SHRINK_STEP, MemorySample, SHRINK_COOLDOWN, WS_PEAK_DECAY_INTERVAL,
        WS_PEAK_DECAY_STEP, balloon_enabled_for, boot_without_vm, estimate_used, memory_floor,
        memory_headroom, memory_min_bytes_for, next_memory_target, swap_mib_for,
    };

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    /// An 8 GiB VM's guest, idle (#509): the MemTotal it reports, and
    /// what its cgroups hold.
    const CEILING: u64 = 8 * GIB;
    const MEM_TOTAL: u64 = 8_211_244 * 1024;
    const USED: u64 = 100 * MIB;

    fn idle_policy(ceiling: u64) -> BalloonPolicy {
        BalloonPolicy {
            ceiling,
            active_containers: 0,
            memory_min: 0,
        }
    }

    fn active_policy(ceiling: u64) -> BalloonPolicy {
        BalloonPolicy {
            ceiling,
            active_containers: 1,
            memory_min: 0,
        }
    }

    fn sample(used: u64, mem_total: u64, mem_available: u64, balloon: Option<u64>) -> MemorySample {
        MemorySample {
            used,
            mem_total,
            mem_available,
            balloon,
            committed_as: None,
            ws_peak: 0,
        }
    }

    /// Runs the balloon loop from `target` until it stops moving (older agent
    /// without a balloon reading, idle VM).
    fn settle(used: u64, mem_total: u64, mut target: u64) -> u64 {
        let policy = idle_policy(CEILING);
        loop {
            let balloon = CEILING.saturating_sub(target);
            let mem_available = mem_total.saturating_sub(balloon).saturating_sub(used);
            let Some(next) =
                next_memory_target(sample(used, mem_total, mem_available, None), policy, target)
            else {
                return target;
            };
            target = next;
        }
    }

    /// Runs the balloon loop against a simulated guest where `unavailable`
    /// bytes of `mem_total` are held by processes, uncharged kernel memory
    /// and zone reserves (`wmark_low + lowmem_reserve`), and `balloon` tracks
    /// `ceiling - target`.
    fn settle_guest_with(
        policy: BalloonPolicy,
        mem_total: u64,
        used: u64,
        unavailable: u64,
        committed_as: Option<u64>,
    ) -> u64 {
        let mut target = policy.ceiling;
        loop {
            let balloon = policy.ceiling - target;
            let mem_available = mem_total
                .saturating_sub(balloon)
                .saturating_sub(unavailable);
            let s = MemorySample {
                used,
                mem_total,
                mem_available,
                balloon: Some(balloon),
                committed_as,
                ws_peak: 0,
            };
            let Some(next) = next_memory_target(s, policy, target) else {
                return target;
            };
            target = next;
        }
    }

    fn stats_sample(
        mem_total: u64,
        mem_available: u64,
        mem_used: u64,
        balloon: Option<u64>,
        committed_as: Option<u64>,
    ) -> kiri_proto::Stats {
        kiri_proto::Stats {
            uptime_ns: 0,
            mem_total_kib: mem_total / 1024,
            mem_available_kib: mem_available / 1024,
            agent_rss_kib: 0,
            mem_used_kib: mem_used / 1024,
            mem_stall: 0,
            oom_kills: 0,
            mem_balloon_kib: balloon.map(|b| b / 1024),
            mem_committed_kib: committed_as.map(|c| c / 1024),
        }
    }

    /// The guest keeps its proportional headroom above what it holds and what
    /// its kernel took at boot, so it isn't left below its reclaim watermarks.
    #[test]
    fn the_guest_keeps_its_headroom_beyond_its_kernels_reserve() {
        let target = settle(USED, MEM_TOTAL, CEILING);
        let reserved = CEILING - MEM_TOTAL;
        let headroom = memory_headroom(CEILING);
        assert_eq!(headroom, 2 * GIB);
        assert!(
            reserved > 150 * MIB,
            "an 8 GiB guest's kernel keeps about 173 MiB"
        );
        assert_eq!(target, USED + reserved + headroom);
        // Settled: nothing left to move.
        assert_eq!(
            next_memory_target(
                sample(USED, MEM_TOTAL, headroom, None),
                idle_policy(CEILING),
                target
            ),
            None
        );
    }

    /// On a larger VM (24 GiB), zone watermarks, lowmem_reserve (~153 MiB)
    /// and uncharged kernel memory (~110 MiB) are accounted for via the guest's
    /// live balloon and MemAvailable, settling with at least H(C) of MemAvailable.
    #[test]
    fn large_vm_keeps_mem_available_headroom_beyond_zone_reserves() {
        let ceiling = 24 * GIB;
        let mem_total = 24_656_160 * 1024;
        let used = 200 * MIB;
        let headroom = memory_headroom(ceiling);
        assert_eq!(headroom, 2 * GIB);
        // cgroup-held memory + zone watermarks & lowmem_reserve (~153 MiB)
        // + uncharged kernel memory & active file cache (~115 MiB).
        let unavailable = used + 268 * MIB;
        let policy = idle_policy(ceiling);
        let target = settle_guest_with(policy, mem_total, used, unavailable, None);
        let balloon = ceiling - target;
        let mem_available = mem_total
            .saturating_sub(balloon)
            .saturating_sub(unavailable);
        assert!(
            mem_available >= headroom,
            "MemAvailable settled at {} MiB",
            mem_available / MIB
        );
        assert!(
            mem_available < headroom + MEMORY_DEADBAND,
            "kept too much headroom: {} MiB",
            mem_available / MIB
        );
        assert_eq!(
            next_memory_target(
                sample(used, mem_total, mem_available, Some(balloon)),
                policy,
                target
            ),
            None
        );
    }

    /// When the guest's balloon lags behind `ceiling - target` while
    /// `MemAvailable` stays above headroom (during shrink or non-clamped
    /// deflation), `balloon + mem_available` stays constant and the next
    /// target does not overshoot or oscillate.
    #[test]
    fn target_is_invariant_to_balloon_lag() {
        let ceiling = 24 * GIB;
        let mem_total = 24_656_160 * 1024;
        let unavailable = 300 * MIB;
        let target = 6 * GIB;
        let policy = idle_policy(ceiling);
        let caught_up_balloon = ceiling - target;
        let caught_up_avail = mem_total - caught_up_balloon - unavailable;
        let shrink_lag_balloon = caught_up_balloon - 180 * MIB;
        let shrink_lag_avail = mem_total - shrink_lag_balloon - unavailable;
        let deflate_lag_balloon = caught_up_balloon + 180 * MIB;
        let deflate_lag_avail = mem_total - deflate_lag_balloon - unavailable;
        let expected = next_memory_target(
            sample(
                100 * MIB,
                mem_total,
                caught_up_avail,
                Some(caught_up_balloon),
            ),
            policy,
            target,
        );
        assert_eq!(expected, Some(target - MEMORY_SHRINK_STEP));
        assert_eq!(
            expected,
            next_memory_target(
                sample(
                    100 * MIB,
                    mem_total,
                    shrink_lag_avail,
                    Some(shrink_lag_balloon)
                ),
                policy,
                target
            )
        );
        assert_eq!(
            expected,
            next_memory_target(
                sample(
                    100 * MIB,
                    mem_total,
                    deflate_lag_avail,
                    Some(deflate_lag_balloon)
                ),
                policy,
                target
            )
        );
    }

    /// Cold page cache is counted in MemAvailable by Linux, so the balloon
    /// still reclaims it (in 128 MiB steps) rather than hoarding gigabytes
    /// after a large read.
    #[test]
    fn cold_page_cache_is_reclaimed() {
        let ceiling = 24 * GIB;
        let mem_total = 24_656_160 * 1024;
        let target = 8 * GIB;
        let balloon = ceiling - target;
        // 300 MiB committed + multi-GiB clean page cache (counted in MemAvailable).
        let mem_available = mem_total - balloon - 300 * MIB;
        assert_eq!(
            next_memory_target(
                sample(20 * MIB, mem_total, mem_available, Some(balloon)),
                idle_policy(ceiling),
                target
            ),
            Some(target - MEMORY_SHRINK_STEP),
        );
    }

    /// If MemAvailable drops to zero under pressure, the target grows at once.
    #[test]
    fn zero_mem_available_under_pressure_grows_target() {
        let ceiling = 24 * GIB;
        let mem_total = 24_656_160 * 1024;
        let target = 2 * GIB;
        let balloon = ceiling - target;
        assert_eq!(
            next_memory_target(
                sample(200 * MIB, mem_total, 0, Some(balloon)),
                idle_policy(ceiling),
                target
            ),
            Some(target + memory_headroom(ceiling)),
        );
    }

    #[test]
    fn it_shrinks_in_steps_and_grows_at_once() {
        let policy = idle_policy(CEILING);
        assert_eq!(
            next_memory_target(
                sample(USED, MEM_TOTAL, MEM_TOTAL - USED, None),
                policy,
                CEILING
            ),
            Some(CEILING - MEMORY_SHRINK_STEP),
        );
        assert_eq!(MEMORY_SHRINK_STEP, 128 * MIB);
        let target = settle(USED, MEM_TOTAL, CEILING);
        let more = USED + GIB;
        assert_eq!(
            next_memory_target(sample(more, MEM_TOTAL, 0, None), policy, target),
            Some(more + (CEILING - MEM_TOTAL) + memory_headroom(CEILING)),
        );
    }

    #[test]
    fn small_changes_leave_it_alone() {
        let target = settle(USED, MEM_TOTAL, CEILING);
        let headroom = memory_headroom(CEILING);
        assert_eq!(
            next_memory_target(
                sample(USED + 32 * MIB, MEM_TOTAL, headroom - 32 * MIB, None),
                idle_policy(CEILING),
                target
            ),
            None
        );
    }

    /// No MemTotal (an agent that sent none): no reserve to add.
    #[test]
    fn without_a_mem_total_only_the_headroom_is_added() {
        let expected = USED + memory_headroom(CEILING);
        assert_eq!(
            next_memory_target(sample(USED, 0, 0, None), idle_policy(CEILING), 0),
            Some(expected)
        );
        let settled = settle(USED, 0, CEILING);
        assert!(settled >= expected && settled.abs_diff(expected) < MEMORY_DEADBAND);
    }

    #[test]
    fn it_stays_between_the_floor_and_the_ceiling() {
        // Proportional headroom H(C) = (C / 4).clamp(512 MiB, 2 GiB).
        assert_eq!(memory_headroom(GIB), MEMORY_HEADROOM_MIN);
        assert_eq!(memory_headroom(2 * GIB), 512 * MIB);
        assert_eq!(memory_headroom(4 * GIB), GIB);
        assert_eq!(memory_headroom(8 * GIB), 2 * GIB);
        assert_eq!(memory_headroom(12 * GIB), MEMORY_HEADROOM_MAX);
        assert_eq!(memory_headroom(24 * GIB), MEMORY_HEADROOM_MAX);

        assert_eq!(settle(0, CEILING, CEILING), memory_headroom(CEILING));
        assert_eq!(settle(CEILING, MEM_TOTAL, CEILING / 2), CEILING);
        assert_eq!(
            next_memory_target(
                MemorySample {
                    used: u64::MAX,
                    mem_total: u64::MAX,
                    mem_available: u64::MAX,
                    balloon: Some(u64::MAX),
                    committed_as: Some(u64::MAX),
                    ws_peak: u64::MAX,
                },
                active_policy(CEILING),
                CEILING / 2,
            ),
            Some(CEILING),
        );
    }

    /// Right after a pressure growth, the balloon is still deflating
    /// (`balloon > ceiling - target`) while `MemAvailable` is clamped at zero
    /// (or still below `H(C)`). The poll loop must hold `target` steady
    /// instead of shrinking it back down and fighting the deflation.
    #[test]
    fn deflation_lag_after_growth_does_not_shrink_target() {
        let ceiling = 24 * GIB;
        let mem_total = 24_656_160 * 1024;
        let headroom = memory_headroom(ceiling);
        let policy = idle_policy(ceiling);
        let old_target = GIB;
        // Target sits above `old_target + H(C)` so `want < target` while deflating.
        let target = old_target + headroom + 512 * MIB;
        let unstarted_balloon = ceiling - old_target;
        assert_eq!(
            next_memory_target(
                sample(200 * MIB, mem_total, 0, Some(unstarted_balloon)),
                policy,
                target
            ),
            None
        );
        // Partial deflation that has not yet restored H(C) still holds.
        let partial_balloon = unstarted_balloon - GIB;
        assert_eq!(
            next_memory_target(
                sample(200 * MIB, mem_total, GIB, Some(partial_balloon)),
                policy,
                target
            ),
            None
        );
        // Real demand beyond `target` can still grow immediately.
        assert!(
            next_memory_target(
                sample(2 * GIB, mem_total, 0, Some(unstarted_balloon)),
                policy,
                target
            )
            .is_some_and(|n| n > target)
        );
        // Once deflation restores ample MemAvailable >= H(C), normal shrinking resumes.
        let caught_up_balloon = ceiling - target;
        let caught_up_avail = mem_total - caught_up_balloon - 300 * MIB;
        assert!(caught_up_avail >= headroom);
        assert_eq!(
            next_memory_target(
                sample(
                    200 * MIB,
                    mem_total,
                    caught_up_avail,
                    Some(caught_up_balloon)
                ),
                policy,
                target
            ),
            Some(target - MEMORY_SHRINK_STEP),
        );
    }

    /// An older agent that omits `Balloon` still reports `MemTotal` and
    /// `MemAvailable`. Even when zone reserves and uncharged kernel memory
    /// are significant, the balloon must not shrink past `H(C)` of
    /// `MemAvailable` or undo a pressure growth.
    #[test]
    fn missing_balloon_reading_preserves_mem_available_headroom() {
        let ceiling = 24 * GIB;
        let mem_total: u64 = 24_656_160 * 1024;
        let headroom = memory_headroom(ceiling);
        let policy = idle_policy(ceiling);
        let used = 200 * MIB;
        let unavailable = used + 268 * MIB;
        let mut target = ceiling;
        loop {
            let balloon = ceiling - target;
            let mem_available = mem_total
                .saturating_sub(balloon)
                .saturating_sub(unavailable);
            let Some(next) =
                next_memory_target(sample(used, mem_total, mem_available, None), policy, target)
            else {
                break;
            };
            target = next;
        }
        let mem_available = mem_total
            .saturating_sub(ceiling - target)
            .saturating_sub(unavailable);
        assert!(
            mem_available >= headroom,
            "MemAvailable settled at {} MiB",
            mem_available / MIB
        );
        assert!(
            mem_available < headroom + MEMORY_DEADBAND,
            "kept too much headroom: {} MiB",
            mem_available / MIB
        );
        // After a pressure growth with MemAvailable still at 0, do not shrink.
        assert_eq!(
            next_memory_target(
                sample(used, mem_total, 0, None),
                policy,
                target + MEMORY_GROW
            ),
            None
        );
    }

    /// A ceiling below floor/headroom (e.g. a small KIRI_MEMORY_MIB) must
    /// clamp cleanly instead of panicking in `u64::clamp`.
    #[test]
    fn ceiling_below_floor_does_not_panic() {
        let small_ceiling = 128 * MIB;
        let small_total = 120 * MIB;
        for policy in [
            idle_policy(small_ceiling),
            active_policy(small_ceiling),
            BalloonPolicy {
                ceiling: small_ceiling,
                active_containers: 1,
                memory_min: u64::MAX,
            },
        ] {
            assert_eq!(
                next_memory_target(
                    sample(32 * MIB, small_total, 64 * MIB, Some(0)),
                    policy,
                    small_ceiling
                ),
                None
            );
            assert_eq!(
                next_memory_target(sample(32 * MIB, small_total, 64 * MIB, None), policy, 0),
                Some(small_ceiling)
            );
        }
        assert_eq!(
            next_memory_target(sample(0, 0, 0, None), idle_policy(0), 0),
            None
        );
        assert_eq!(
            next_memory_target(sample(0, 0, 0, None), active_policy(0), 0),
            None
        );
    }

    /// An older agent reporting neither `mem_used_kib` nor `mem_balloon_kib`
    /// derives `used` from `ceiling - target`. Under deflation lag (either
    /// after a fallback grow or after `grow_memory()`), repeated polls with
    /// `MemAvailable == 0` must not ratchet `target` toward `ceiling`, and
    /// under shrink lag it must not overshoot downward before inflation lands.
    #[test]
    fn legacy_fallback_does_not_ratchet_or_overshoot_under_lag() {
        let ceiling = 24 * GIB;
        let mem_total_kib = 24_656_160;
        let headroom = memory_headroom(ceiling);
        let policy = idle_policy(ceiling);
        let t0 = Instant::now();
        let legacy_stats = |mem_available_kib| kiri_proto::Stats {
            uptime_ns: 0,
            mem_total_kib,
            mem_available_kib,
            agent_rss_kib: 0,
            mem_used_kib: 0,
            mem_stall: 0,
            oom_kills: 0,
            mem_balloon_kib: None,
            mem_committed_kib: None,
        };

        // 1. Deflation lag after a fallback grow: grows once, then holds while
        //    MemAvailable stays 0 (or climbs partway during deflation).
        let mut state = BalloonState::default();
        let mut target = GIB;
        let st = legacy_stats(0);
        let used = estimate_used(&st, ceiling, target, 0);
        let first = state.next_target_at(&st, used, policy, target, false, t0);
        assert_eq!(first, Some(GIB + headroom));
        target = first.unwrap();
        for sec in 1..=20 {
            let used = estimate_used(&st, ceiling, target, 0);
            assert_eq!(
                state.next_target_at(
                    &st,
                    used,
                    policy,
                    target,
                    false,
                    t0 + Duration::from_secs(sec)
                ),
                None
            );
        }
        // Partial deflation still below headroom does not double-grow.
        let partial = legacy_stats(GIB / 1024);
        let used = estimate_used(&partial, ceiling, target, 0);
        assert_eq!(
            state.next_target_at(
                &partial,
                used,
                policy,
                target,
                false,
                t0 + Duration::from_secs(21)
            ),
            None
        );
        // Deflation recovers ample headroom, but target holds through SHRINK_COOLDOWN.
        let recovered = legacy_stats((3 * GIB) / 1024);
        let used = estimate_used(&recovered, ceiling, target, 0);
        assert_eq!(
            state.next_target_at(
                &recovered,
                used,
                policy,
                target,
                false,
                t0 + Duration::from_secs(22)
            ),
            None
        );
        // After SHRINK_COOLDOWN + decay interval, gentle shrinking resumes.
        let used = estimate_used(&recovered, ceiling, target, 0);
        assert_eq!(
            state.next_target_at(
                &recovered,
                used,
                policy,
                target,
                false,
                t0 + SHRINK_COOLDOWN + WS_PEAK_DECAY_INTERVAL
            ),
            Some(target - WS_PEAK_DECAY_STEP),
        );

        // 2. Deflation lag right after an external `grow_memory()` bump:
        //    zero additional fallback grows while MemAvailable remains 0.
        let mut state = BalloonState::default();
        let settled = legacy_stats(headroom / 1024);
        let base_target = 3 * GIB;
        let used = estimate_used(&settled, ceiling, base_target, 0);
        assert_eq!(
            state.next_target_at(&settled, used, policy, base_target, false, t0),
            None
        );
        let grown = base_target + MEMORY_GROW;
        for sec in 1..=10 {
            let used = estimate_used(&st, ceiling, grown, 0);
            assert_eq!(
                state.next_target_at(
                    &st,
                    used,
                    policy,
                    grown,
                    sec == 1,
                    t0 + Duration::from_secs(sec)
                ),
                None
            );
        }

        // 3. Shrink lag: balloon has not inflated yet after a 128 MiB step,
        //    so MemAvailable stays at H + 128 MiB. Must hold until inflation
        //    lands instead of stepping past equilibrium into MemAvailable == 0.
        let mut state = BalloonState::default();
        let reserved = ceiling - mem_total_kib * 1024;
        let unavailable = 300 * MIB;
        let eq_target = reserved + unavailable + headroom;
        let start = eq_target + MEMORY_SHRINK_STEP;
        let high_avail = legacy_stats((headroom + MEMORY_SHRINK_STEP) / 1024);
        let used = estimate_used(&high_avail, ceiling, start, 0);
        let shrunk = state.next_target_at(&high_avail, used, policy, start, false, t0);
        assert_eq!(shrunk, Some(eq_target));
        // Two lagging polls before the balloon finishes inflating: no overshoot.
        for sec in 1..=2 {
            let used = estimate_used(&high_avail, ceiling, eq_target, 0);
            assert_eq!(
                state.next_target_at(
                    &high_avail,
                    used,
                    policy,
                    eq_target,
                    false,
                    t0 + Duration::from_secs(sec)
                ),
                None
            );
        }
        // Once inflation catches up, MemAvailable settles at headroom.
        let used = estimate_used(&settled, ceiling, eq_target, 0);
        assert_eq!(
            state.next_target_at(
                &settled,
                used,
                policy,
                eq_target,
                false,
                t0 + Duration::from_secs(3)
            ),
            None
        );
    }

    /// Regression for #891: on an 8 GiB VM running SQL Server (~1.05 GiB anon,
    /// ~0.35 GiB kernel/watermarks, ~2.0 GiB Committed_AS), the balloon must
    /// keep MemAvailable >= 2 GiB (avoiding SQL Server Error 701) while still
    /// returning >= 3.5 GiB to macOS.
    #[test]
    fn sql_server_8gib_keeps_mem_available_above_2gib() {
        let policy = active_policy(CEILING);
        let reserved = CEILING - MEM_TOTAL;
        let used = 1075 * MIB; // ~1.05 GiB AnonPages
        let unavailable = 1434 * MIB; // ~1.40 GiB (anon + kernel/watermarks)
        let committed = 2 * GIB;

        let mut state = BalloonState::default();
        let mut target = CEILING;
        let t0 = Instant::now();
        for sec in 0..180u64 {
            let balloon = CEILING - target;
            let mem_available = MEM_TOTAL
                .saturating_sub(balloon)
                .saturating_sub(unavailable);
            let st = stats_sample(
                MEM_TOTAL,
                mem_available,
                used,
                Some(balloon),
                Some(committed),
            );
            let est_used = estimate_used(&st, CEILING, target, 0);
            if let Some(next) = state.next_target_at(
                &st,
                est_used,
                policy,
                target,
                false,
                t0 + Duration::from_secs(sec),
            ) {
                target = next;
            }
        }
        let balloon = CEILING - target;
        let mem_available = MEM_TOTAL
            .saturating_sub(balloon)
            .saturating_sub(unavailable);
        let expected_want = unavailable + reserved + memory_headroom(CEILING);
        assert!(
            target.abs_diff(expected_want) < MEMORY_DEADBAND,
            "target settled at {} MiB, expected ~{} MiB",
            target / MIB,
            expected_want / MIB,
        );
        assert!(
            mem_available >= 2 * GIB,
            "SQL Server needs >= 2 GiB MemAvailable, got {} MiB",
            mem_available / MIB
        );
        assert!(
            balloon >= 3500 * MIB,
            "expected >= 3.5 GiB returned to macOS, got {} MiB",
            balloon / MIB
        );

        // Even with an older agent omitting Committed_AS, proportional H(8 GiB) = 2 GiB
        // still keeps MemAvailable >= 2 GiB.
        let target_no_commit = settle_guest_with(policy, MEM_TOTAL, used, unavailable, None);
        let avail_no_commit = MEM_TOTAL
            .saturating_sub(CEILING - target_no_commit)
            .saturating_sub(unavailable);
        assert!(
            avail_no_commit >= 2 * GIB,
            "without Committed_AS, MemAvailable settled at {} MiB",
            avail_no_commit / MIB
        );
    }

    /// Unfaulted virtual `Committed_AS` (Go/V8/JVM arenas, per-thread malloc
    /// arenas and stacks) sits inside `MemAvailable` rather than inflating
    /// `target` above `U_live + H(C)` (#1083).
    #[test]
    fn sparse_committed_as_is_clamped_and_does_not_pin_ram() {
        for (ceiling, mem_total, used, unavailable) in [
            (4 * GIB, 4 * GIB - 96 * MIB, 256 * MIB, 356 * MIB),
            (8 * GIB, MEM_TOTAL, 256 * MIB, 356 * MIB),
            (8 * GIB, MEM_TOTAL, 4 * GIB, 4 * GIB + 256 * MIB),
            (12 * GIB, 12 * GIB - 208 * MIB, 6656 * MIB, 6912 * MIB),
            (12 * GIB, 12 * GIB - 208 * MIB, 8396 * MIB, 8652 * MIB),
            (24 * GIB, 24_656_160 * 1024, 256 * MIB, 356 * MIB),
        ] {
            let policy = active_policy(ceiling);
            let reserved = ceiling - mem_total;
            let expected_want =
                (unavailable + reserved + memory_headroom(ceiling)).clamp(policy.floor(), ceiling);
            for huge_commit in [25 * GIB, 100 * GIB, u64::MAX] {
                let target =
                    settle_guest_with(policy, mem_total, used, unavailable, Some(huge_commit));
                assert!(
                    target.abs_diff(expected_want) < MEMORY_DEADBAND,
                    "ceiling {} GiB, used {} MiB: target {} MiB vs expected ~{} MiB",
                    ceiling / GIB,
                    used / MIB,
                    target / MIB,
                    expected_want / MIB,
                );
                assert!(
                    target < ceiling,
                    "ceiling {} GiB, used {} MiB must not pin 100% of RAM",
                    ceiling / GIB,
                    used / MIB
                );
            }
        }
    }

    /// Regression for #1083: on a 12 GiB VM running a multi-service Compose
    /// stack with large virtual `Committed_AS`, `KiriMemoryTarget` must deflate
    /// from the 12 GiB ceiling down to `U_live + 2 GiB` within 5 minutes of
    /// calm (both after a warm restart at ~6.5 GiB used and after a cold-compile
    /// spike up to the ceiling settling at ~8.2 GiB used), without thrashing,
    /// and must expand immediately on a renewed load spike.
    #[test]
    fn compose_stack_12gib_deflates_to_used_plus_headroom_and_regrows_on_spike() {
        let ceiling = 12 * GIB;
        let reserved = 208 * MIB;
        let mem_total = ceiling - reserved;
        let policy = BalloonPolicy {
            ceiling,
            active_containers: 35,
            memory_min: 0,
        };
        let headroom = memory_headroom(ceiling);
        assert_eq!(headroom, 2 * GIB);
        let huge_commit = Some(28 * GIB);

        // 1. Warm restart: ~6.5 GiB used, no spike above steady state.
        let warm_used = 6656 * MIB;
        let warm_unavail = warm_used + 200 * MIB;
        let mut state = BalloonState::default();
        let mut target = ceiling;
        let t0 = Instant::now();
        for sec in 0..120u64 {
            let balloon = ceiling - target;
            let avail = mem_total
                .saturating_sub(balloon)
                .saturating_sub(warm_unavail);
            let st = stats_sample(mem_total, avail, warm_used, Some(balloon), huge_commit);
            if let Some(next) = state.next_target_at(
                &st,
                warm_used,
                policy,
                target,
                false,
                t0 + Duration::from_secs(sec),
            ) {
                assert!(next < target, "warm deflation must be monotonic");
                target = next;
            }
        }
        let expected_warm = warm_unavail + reserved + headroom;
        assert!(
            target.abs_diff(expected_warm) < MEMORY_DEADBAND,
            "warm stack settled at {} MiB, expected ~{} MiB",
            target / MIB,
            expected_warm / MIB,
        );
        assert!(
            ceiling - target >= 3 * GIB,
            "expected >= 3 GiB reclaimed on warm stack, got {} MiB",
            (ceiling - target) / MIB
        );

        // 2. Cold-compile spike into `[ceiling - headroom, ceiling]` (u_live = 11.7 GiB
        //    for 30 s), then settling to ~8.2 GiB used for 5 minutes.
        let mut state = BalloonState::default();
        let mut target = ceiling;
        let spike_used = 11_400 * MIB;
        let spike_unavail = 11_700 * MIB;
        for sec in 0..30u64 {
            let avail = mem_total.saturating_sub(spike_unavail);
            let st = stats_sample(mem_total, avail, spike_used, Some(0), huge_commit);
            assert_eq!(
                state.next_target_at(
                    &st,
                    spike_used,
                    policy,
                    target,
                    sec == 10,
                    t0 + Duration::from_secs(sec)
                ),
                None
            );
        }
        let calm_start = 30u64;
        let calm_used = 8396 * MIB; // ~8.2 GiB
        let calm_unavail = calm_used + 200 * MIB;
        // Holds ceiling through the 60 s cooldown after the last ceiling-band sample (t=29s).
        for sec in calm_start..(29 + 60) {
            let balloon = ceiling - target;
            let avail = mem_total
                .saturating_sub(balloon)
                .saturating_sub(calm_unavail);
            let st = stats_sample(mem_total, avail, calm_used, Some(balloon), huge_commit);
            assert_eq!(
                state.next_target_at(
                    &st,
                    calm_used,
                    policy,
                    target,
                    false,
                    t0 + Duration::from_secs(sec)
                ),
                None,
                "must hold ceiling during 60 s cooldown at t={sec}s",
            );
        }
        // Starts stepping down right at cooldown + 5 s (t=94s), proving ws_peak
        // was capped at ceiling - headroom rather than stalling above ceiling.
        let first_decay_sec = 29 + 60 + 5;
        {
            let balloon = ceiling - target;
            let avail = mem_total
                .saturating_sub(balloon)
                .saturating_sub(calm_unavail);
            let st = stats_sample(mem_total, avail, calm_used, Some(balloon), huge_commit);
            let shrunk = state
                .next_target_at(
                    &st,
                    calm_used,
                    policy,
                    target,
                    false,
                    t0 + Duration::from_secs(first_decay_sec),
                )
                .expect("must start stepping down right after 60 s cooldown + 5 s");
            assert_eq!(ceiling - shrunk, WS_PEAK_DECAY_STEP);
            target = shrunk;
        }
        // Continue to 5 minutes idle after compilation ended (t = calm_start + 300s):
        // monotonic deflation, zero grow reversals, settled at calm_unavail + reserved + headroom.
        for sec in (first_decay_sec + 1)..=(calm_start + 300) {
            let balloon = ceiling - target;
            let avail = mem_total
                .saturating_sub(balloon)
                .saturating_sub(calm_unavail);
            let st = stats_sample(mem_total, avail, calm_used, Some(balloon), huge_commit);
            if let Some(next) = state.next_target_at(
                &st,
                calm_used,
                policy,
                target,
                false,
                t0 + Duration::from_secs(sec),
            ) {
                assert!(
                    next < target,
                    "calm deflation must never thrash upward at t={sec}s"
                );
                target = next;
            }
        }
        let expected_calm = calm_unavail + reserved + headroom;
        assert!(
            target.abs_diff(expected_calm) < MEMORY_DEADBAND,
            "cold-then-idle stack settled at {} MiB, expected ~{} MiB",
            target / MIB,
            expected_calm / MIB,
        );
        let calm_avail = mem_total
            .saturating_sub(ceiling - target)
            .saturating_sub(calm_unavail);
        assert!(
            calm_avail >= headroom,
            "MemAvailable must stay >= 2 GiB, got {} MiB",
            calm_avail / MIB
        );

        // 3. Renewed load spike expands back to ceiling in a single poll.
        let balloon = ceiling - target;
        let spike2_avail = mem_total
            .saturating_sub(balloon)
            .saturating_sub(spike_unavail);
        let st_spike2 = stats_sample(
            mem_total,
            spike2_avail,
            spike_used,
            Some(balloon),
            huge_commit,
        );
        let regrown = state.next_target_at(
            &st_spike2,
            spike_used,
            policy,
            target,
            false,
            t0 + Duration::from_secs(calm_start + 301),
        );
        assert_eq!(regrown, Some(ceiling));
    }

    /// Working-set peak `ws_peak` is held for `SHRINK_COOLDOWN` (60 s) after
    /// a new peak, grow, or `Event::Pressure`, and decays gently (<= 64 MiB
    /// per 5 s) afterward.
    #[test]
    fn working_set_peak_holds_for_shrink_cooldown_then_decays_gently() {
        let policy = active_policy(CEILING);
        let headroom = memory_headroom(CEILING);
        let reserved = CEILING - MEM_TOTAL;
        let mut state = BalloonState::default();
        let t0 = Instant::now();

        // 1. Spike working set: grows immediately and starts 60 s cooldown.
        let mut target = 5 * GIB;
        let spike_used = 4 * GIB;
        let spike_unavail = spike_used + 200 * MIB;
        let spike_balloon = CEILING - target;
        let spike_avail = MEM_TOTAL
            .saturating_sub(spike_balloon)
            .saturating_sub(spike_unavail);
        assert!(spike_avail > 0);
        let spike_stats = stats_sample(
            MEM_TOTAL,
            spike_avail,
            spike_used,
            Some(spike_balloon),
            Some(spike_used),
        );
        let grown = state
            .next_target_at(&spike_stats, spike_used, policy, target, false, t0)
            .expect("must grow on spike");
        let expected_peak_target = spike_unavail + reserved + headroom;
        assert_eq!(grown, expected_peak_target);
        target = grown;

        // Workload drops sharply to 1 GiB while MemAvailable is plentiful.
        let low_used = GIB;
        let low_unavail = GIB + 100 * MIB;
        let poll_low = |state: &mut BalloonState, target: u64, pressure: bool, at: Instant| {
            let balloon = CEILING - target;
            let avail = MEM_TOTAL
                .saturating_sub(balloon)
                .saturating_sub(low_unavail);
            let st = stats_sample(MEM_TOTAL, avail, low_used, Some(balloon), Some(low_used));
            state.next_target_at(&st, low_used, policy, target, pressure, at)
        };

        // Must NOT shrink at all during the 60 s cooldown.
        for sec in 1..=60 {
            assert_eq!(
                poll_low(&mut state, target, false, t0 + Duration::from_secs(sec)),
                None,
                "shrunk early at t={sec}s"
            );
        }
        // Less than 5 s after cooldown ends: still no decay step yet.
        for sec in 61..=64 {
            assert_eq!(
                poll_low(&mut state, target, false, t0 + Duration::from_secs(sec)),
                None,
                "decayed early at t={sec}s"
            );
        }
        // At 65 s (5 s after cooldown): decays by exactly 64 MiB (<= 64 MiB per 5 s).
        let after_first_decay = poll_low(
            &mut state,
            target,
            false,
            t0 + SHRINK_COOLDOWN + WS_PEAK_DECAY_INTERVAL,
        )
        .expect("should begin gentle decay after cooldown + 5 s");
        assert_eq!(target - after_first_decay, WS_PEAK_DECAY_STEP);
        target = after_first_decay;

        // At 70 s: another 64 MiB step.
        let after_second_decay = poll_low(
            &mut state,
            target,
            false,
            t0 + SHRINK_COOLDOWN + 2 * WS_PEAK_DECAY_INTERVAL,
        )
        .expect("second gentle decay step");
        assert_eq!(target - after_second_decay, WS_PEAK_DECAY_STEP);
        target = after_second_decay;

        // 2. External `grow_memory()` + `Event::Pressure` resets 60 s cooldown.
        let t_press = t0 + Duration::from_secs(72);
        target = (target + MEMORY_GROW).min(CEILING);
        assert_eq!(poll_low(&mut state, target, true, t_press), None);
        for sec in 1..=60 {
            assert_eq!(
                poll_low(
                    &mut state,
                    target,
                    false,
                    t_press + Duration::from_secs(sec)
                ),
                None,
                "shrunk early after pressure at +{sec}s"
            );
        }
        let decayed_after_pressure = poll_low(
            &mut state,
            target,
            false,
            t_press + SHRINK_COOLDOWN + WS_PEAK_DECAY_INTERVAL,
        )
        .expect("should resume gentle decay after pressure cooldown");
        assert!(target - decayed_after_pressure <= WS_PEAK_DECAY_STEP);

        // 3. `Event::Pressure` when `target` is already at ceiling (no external
        //    target change) still holds ceiling for 60 s before decaying.
        let mut ceil_state = BalloonState::default();
        let mut ceil_target = CEILING;
        let t_ceil = Instant::now();
        assert_eq!(poll_low(&mut ceil_state, ceil_target, true, t_ceil), None);
        for sec in 1..=60 {
            assert_eq!(
                poll_low(
                    &mut ceil_state,
                    ceil_target,
                    false,
                    t_ceil + Duration::from_secs(sec)
                ),
                None
            );
        }
        ceil_target = poll_low(
            &mut ceil_state,
            ceil_target,
            false,
            t_ceil + SHRINK_COOLDOWN + WS_PEAK_DECAY_INTERVAL,
        )
        .expect("should gently decay from ceiling after 60 s pressure cooldown");
        assert_eq!(CEILING - ceil_target, WS_PEAK_DECAY_STEP);
    }

    /// Idle VMs (0 active containers) use the 256 MiB idle floor instead of
    /// the active container floor `(C / 4).max(1 GiB).min(C)`, and optional
    /// `memory_min_mib` in `vm.json` is honored and clamped to `0..=ceiling`.
    #[test]
    fn idle_zero_containers_uses_256mib_floor_and_honors_memory_min_mib() {
        assert_eq!(memory_floor(2 * GIB, 0, 0), MEMORY_FLOOR_IDLE);
        assert_eq!(memory_floor(2 * GIB, 1, 0), MEMORY_FLOOR_ACTIVE_MIN);
        assert_eq!(memory_floor(4 * GIB, 1, 0), GIB);
        assert_eq!(memory_floor(8 * GIB, 1, 0), 2 * GIB);
        assert_eq!(memory_floor(24 * GIB, 1, 0), 6 * GIB);
        assert_eq!(memory_floor(24 * GIB, 0, 0), MEMORY_FLOOR_IDLE);

        // 2 GiB VM: active floor holds 1 GiB; 0-container idle settles below 1 GiB.
        let two_gib = 2 * GIB;
        let two_gib_total = two_gib - 64 * MIB;
        let active_2g = settle_guest_with(
            active_policy(two_gib),
            two_gib_total,
            64 * MIB,
            128 * MIB,
            None,
        );
        let idle_2g = settle_guest_with(
            idle_policy(two_gib),
            two_gib_total,
            64 * MIB,
            128 * MIB,
            None,
        );
        assert_eq!(active_2g, GIB);
        assert!(
            idle_2g < GIB,
            "0-container 2 GiB VM should shrink below active 1 GiB floor, got {} MiB",
            idle_2g / MIB
        );

        // 24 GiB VM: active floor holds 6 GiB; 0-container idle shrinks well below 6 GiB.
        let ceiling_24g = 24 * GIB;
        let total_24g = 24_656_160 * 1024;
        let active_24g = settle_guest_with(
            active_policy(ceiling_24g),
            total_24g,
            200 * MIB,
            468 * MIB,
            None,
        );
        let idle_24g = settle_guest_with(
            idle_policy(ceiling_24g),
            total_24g,
            200 * MIB,
            468 * MIB,
            None,
        );
        assert_eq!(active_24g, 6 * GIB);
        assert!(
            idle_24g < 3 * GIB + 128 * MIB,
            "0-container 24 GiB VM should settle near ~3 GiB, got {} MiB",
            idle_24g / MIB
        );

        // Transitioning 0 -> 1 -> 0 containers on 24 GiB raises target to 6 GiB
        // while active and allows returning toward idle floor once stopped.
        let mut state = BalloonState::default();
        let t0 = Instant::now();
        let st_idle = stats_sample(
            total_24g,
            total_24g - (ceiling_24g - idle_24g) - 468 * MIB,
            200 * MIB,
            Some(ceiling_24g - idle_24g),
            None,
        );
        let raised = state.next_target_at(
            &st_idle,
            200 * MIB,
            active_policy(ceiling_24g),
            idle_24g,
            false,
            t0,
        );
        assert_eq!(raised, Some(6 * GIB));
        let st_after_exit = stats_sample(
            total_24g,
            total_24g - (ceiling_24g - 6 * GIB) - 468 * MIB,
            200 * MIB,
            Some(ceiling_24g - 6 * GIB),
            None,
        );
        let shrinking = state.next_target_at(
            &st_after_exit,
            200 * MIB,
            idle_policy(ceiling_24g),
            6 * GIB,
            false,
            t0 + Duration::from_secs(1),
        );
        assert_eq!(shrinking, Some(6 * GIB - MEMORY_SHRINK_STEP));

        // Optional `memory_min_mib` in vm.json clamped to `0..=ceiling`.
        assert_eq!(memory_min_bytes_for(None, CEILING), 0);
        assert_eq!(memory_min_bytes_for(Some(0), CEILING), 0);
        assert_eq!(memory_min_bytes_for(Some(4096), CEILING), 4 * GIB);
        assert_eq!(memory_min_bytes_for(Some(16_384), CEILING), CEILING);
        assert_eq!(memory_min_bytes_for(Some(u64::MAX), CEILING), CEILING);

        let pinned_4g = BalloonPolicy {
            ceiling: CEILING,
            active_containers: 0,
            memory_min: memory_min_bytes_for(Some(4096), CEILING),
        };
        assert_eq!(
            settle_guest_with(pinned_4g, MEM_TOTAL, USED, 200 * MIB, None),
            4 * GIB
        );
        let clamped_ceiling = BalloonPolicy {
            ceiling: CEILING,
            active_containers: 0,
            memory_min: memory_min_bytes_for(Some(16_384), CEILING),
        };
        assert_eq!(
            settle_guest_with(clamped_ceiling, MEM_TOTAL, USED, 200 * MIB, None),
            CEILING
        );
    }

    /// The VM's swap (#326): `KIRI_SWAP_MIB`, else `vm.json`, else 1 GiB
    /// as in Docker Desktop, never above the most Settings offers.
    #[test]
    fn swap_is_the_environment_then_the_setting_then_one_gib() {
        assert_eq!(swap_mib_for(None, None), 1024);
        assert_eq!(swap_mib_for(None, Some(0)), 0);
        assert_eq!(swap_mib_for(None, Some(4096)), 4096);
        assert_eq!(swap_mib_for(Some("512"), Some(4096)), 512);
        assert_eq!(swap_mib_for(Some(" 0 "), None), 0);
        assert_eq!(
            swap_mib_for(Some("lots"), Some(2048)),
            2048,
            "an unreadable variable is ignored"
        );
        assert_eq!(swap_mib_for(None, Some(1 << 30)), MAX_SWAP_MIB);
    }

    /// `"balloon": false` in `vm.json` and `KIRI_NO_BALLOON=1` disable
    /// `vm.set_memory_target(...)` while keeping `vm.stats()` telemetry
    /// (`memory_used`, `mem_available_kib`, `memory_stall`, `oom_kills`) live.
    #[test]
    fn balloon_disabled_still_updates_stats_and_skips_target_updates() {
        // Config & environment precedence.
        assert!(balloon_enabled_for(None, None));
        assert!(balloon_enabled_for(None, Some(true)));
        assert!(!balloon_enabled_for(None, Some(false)));
        assert!(!balloon_enabled_for(Some("1"), None));
        assert!(!balloon_enabled_for(Some("1"), Some(true)));
        assert!(!balloon_enabled_for(Some("true"), Some(true)));
        assert!(balloon_enabled_for(Some("0"), Some(false)));
        assert!(balloon_enabled_for(Some("false"), Some(false)));
        assert!(balloon_enabled_for(Some(""), None));
        assert!(!balloon_enabled_for(Some(""), Some(false)));

        let dir =
            std::env::temp_dir().join(format!("kiri-balloon-disabled-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        let ceiling = CEILING;
        engine
            .ceiling
            .store(ceiling, std::sync::atomic::Ordering::Relaxed);
        *engine
            .memory_target
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = ceiling;

        let stats = kiri_proto::Stats {
            uptime_ns: 42,
            mem_total_kib: MEM_TOTAL / 1024,
            mem_available_kib: (MEM_TOTAL - 300 * MIB) / 1024,
            agent_rss_kib: 1024,
            mem_used_kib: (200 * MIB) / 1024,
            mem_stall: 125,
            oom_kills: 3,
            mem_balloon_kib: Some(0),
            mem_committed_kib: Some((256 * MIB) / 1024),
        };

        // Balloon disabled: telemetry updates, target stays at ceiling, callback skipped.
        let mut state = BalloonState::default();
        let mut applied = Vec::new();
        engine.record_balloon_stats(
            &mut state,
            &stats,
            0,
            false,
            false,
            Instant::now(),
            |next| applied.push(next),
        );
        assert!(
            applied.is_empty(),
            "balloon: false must skip set_memory_target"
        );
        assert_eq!(
            *engine
                .memory_target
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            ceiling
        );
        assert!(engine.memory_used() >= 200 * MIB);
        assert_eq!(
            engine
                .mem_available_kib
                .load(std::sync::atomic::Ordering::Relaxed),
            stats.mem_available_kib
        );
        assert_eq!(engine.memory_trouble(), (1.25, 3));

        // Balloon enabled: same stats shrink target by 128 MiB and invoke callback.
        engine.record_balloon_stats(&mut state, &stats, 0, false, true, Instant::now(), |next| {
            applied.push(next)
        });
        assert_eq!(applied, vec![ceiling - MEMORY_SHRINK_STEP]);
        assert_eq!(
            *engine
                .memory_target
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            ceiling - MEMORY_SHRINK_STEP
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod k8s_range_tests {
    #[test]
    fn only_the_clusters_pod_and_service_ranges_can_be_forwarded() {
        assert!(super::in_k8s_ranges([10, 43, 42, 10]));
        assert!(super::in_k8s_ranges([10, 42, 0, 17]));
        assert!(!super::in_k8s_ranges([10, 44, 0, 1]));
        assert!(!super::in_k8s_ranges([172, 17, 0, 4]));
        assert!(!super::in_k8s_ranges([127, 0, 0, 1]));
        assert!(!super::in_k8s_ranges([192, 168, 64, 1]));
    }
}

/// Docker's `CloseMonitorChannel`: the monitor stops, and a container whose
/// monitor has stopped reads as unhealthy.
fn close_monitor(h: &mut HealthRun) {
    if h.monitoring {
        h.monitoring = false;
        h.epoch += 1;
        h.health.status = super::health::UNHEALTHY.into();
    }
}

/// Mounts and flags carried on a guest `Copy` frame. Archive ops (`IN`, `OUT`,
/// `STAT`) carry the container's mounts (revalidated and with refreshed bind
/// sources) and `READONLY_ROOTFS` for `IN`; `EXPORT`, `DIFF`, `COMMIT` and
/// `UPPER` operate on the container's rootfs/layer alone, without mounts.
fn copy_mounts_and_flags(
    engine: &Engine,
    spec: &Spec,
    op: u8,
    flags: u32,
) -> Result<(Vec<String>, u32), Error> {
    if !matches!(
        op,
        kiri_proto::copy_op::IN | kiri_proto::copy_op::OUT | kiri_proto::copy_op::STAT
    ) {
        return Ok((Vec::new(), flags));
    }
    let mounts = super::api::revalidate_and_refresh_mounts(
        engine,
        &spec.mounts,
        &spec.mount_info,
        !spec.mount_label.is_empty(),
    )?;
    let flags = if op == kiri_proto::copy_op::IN && spec.readonly_rootfs {
        flags | kiri_proto::copy_flags::READONLY_ROOTFS
    } else {
        flags
    };
    Ok((mounts, flags))
}

fn error_text(e: &Error) -> String {
    match e {
        Error::NotFound(m)
        | Error::Conflict(m)
        | Error::BadRequest(m)
        | Error::Unauthorized(m)
        | Error::Forbidden(m) => m.clone(),
        Error::Io(e) => kiri_proto::fmt_err_chain(e),
    }
}

/// The longest a daemon shutdown waits for one container, whatever its
/// `--stop-timeout` says.
const SHUTDOWN_WAIT_CAP: Duration = Duration::from_secs(120);

/// Who stops every container: the daemon shutting down (each wait capped,
/// no events), or Kiri's Stop (`docker stop`'s waits and events).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stopping {
    Shutdown,
    Engine,
}

impl Engine {
    /// How long `docker stop` waits when the request does not say: the
    /// container's `--stop-timeout`, else 10 s.
    pub fn stop_timeout(&self, key: &str) -> Duration {
        stop_wait(
            self.with(key, |c| c.spec.stop_timeout)
                .ok()
                .flatten()
                .unwrap_or(DEFAULT_STOP_TIMEOUT),
        )
    }

    /// Daemon shutdown and Kiri's Stop: every running container gets its
    /// stop signal and its own stop timeout, as `docker stop` would, then
    /// SIGKILL, all at once. Returns the ones still running after SIGKILL.
    fn stop_together(&self, vm: &VmLink, ids: &[String], how: Stopping) -> Vec<String> {
        let engine = how == Stopping::Engine;
        let t0 = std::time::Instant::now();
        let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        self.note_stopping_op(&id_refs);
        // (id, when to SIGKILL it, when it was SIGKILLed)
        let mut pending: Vec<(String, std::time::Instant, Option<std::time::Instant>)> = Vec::new();
        for id in ids {
            let Some((sig, secs)) = self.lock().containers.get(id).map(|c| {
                (
                    c.spec.stop_signal.unwrap_or(libc::SIGTERM as u32),
                    c.spec.stop_timeout.unwrap_or(DEFAULT_STOP_TIMEOUT),
                )
            }) else {
                continue;
            };
            self.thaw_for_signal(id);
            if engine {
                self.emit_container("kill", id, &[("signal", sig.to_string())]);
            }
            let _ = vm.kill(id, sig);
            let wait = if engine {
                stop_wait(secs)
            } else {
                stop_wait(secs).min(SHUTDOWN_WAIT_CAP)
            };
            pending.push((id.clone(), t0 + wait, None));
        }
        // A SIGKILLed container's exit is quick; don't hang on one that
        // isn't. Kiri's Stop waits as long as `docker stop` does.
        let grace = if engine {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(2)
        };
        let mut exited = Vec::new();
        let mut st = self.lock();
        loop {
            let now = std::time::Instant::now();
            pending.retain(|(id, _, _)| {
                let running = st
                    .containers
                    .get(id)
                    .is_some_and(|c| c.status == Status::Running);
                if !running {
                    exited.push(id.clone());
                }
                running
            });
            for (id, deadline, killed) in &mut pending {
                if *deadline <= now && killed.is_none() {
                    let _ = vm.kill(id, libc::SIGKILL as u32);
                    *killed = Some(now);
                }
            }
            if pending
                .iter()
                .all(|(_, _, k)| k.is_some_and(|k| now.duration_since(k) > grace))
            {
                break;
            }
            let next = pending
                .iter()
                .filter(|(_, _, k)| k.is_none())
                .map(|(_, d, _)| d.saturating_duration_since(now))
                .min()
                .unwrap_or(Duration::from_millis(100));
            st = self
                .changed
                .wait_timeout(
                    st,
                    next.clamp(Duration::from_millis(10), Duration::from_millis(250)),
                )
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        drop(st);
        if engine {
            for id in &exited {
                self.emit_container("stop", id, &[]);
            }
        }
        pending.into_iter().map(|(id, _, _)| id).collect()
    }

    /// `State.Health` of a container with a healthcheck.
    pub fn health(&self, id: &str) -> Option<super::health::Health> {
        self.lock().health.get(id).map(|h| h.health.clone())
    }

    /// Health status by container id, for `docker ps`.
    pub fn health_statuses(&self) -> HashMap<String, super::health::Health> {
        self.lock()
            .health
            .iter()
            .map(|(id, h)| (id.clone(), h.health.clone()))
            .collect()
    }

    /// Docker's `initHealthMonitor` at every start: status back to
    /// starting, failing streak 0, the log kept, and a monitor probing.
    fn health_start(&self, id: &str) {
        {
            let mut st = self.lock();
            let wanted = st.containers.get(id).is_some_and(|c| {
                c.spec
                    .healthcheck
                    .as_ref()
                    .and_then(|h| h.probe(&c.spec.shell))
                    .is_some()
            });
            if !wanted {
                return;
            }
            let run = st.health.entry(id.to_owned()).or_default();
            close_monitor(run);
            run.health.status = super::health::STARTING.into();
            run.health.failing_streak = 0;
        }
        self.health_resume(id);
    }

    /// Docker's `updateHealthMonitor`: a monitor while the container runs
    /// unpaused (after `unpause`, its status stays until the next probe).
    fn health_resume(&self, id: &str) {
        let Some(me) = self.me.get().and_then(Weak::upgrade) else {
            return;
        };
        let epoch = {
            let mut st = self.lock();
            let wanted = st.containers.get(id).is_some_and(|c| {
                c.status == Status::Running
                    && !c.paused
                    && c.spec
                        .healthcheck
                        .as_ref()
                        .and_then(|h| h.probe(&c.spec.shell))
                        .is_some()
            });
            let Some(run) = st.health.get_mut(id) else {
                return;
            };
            if !wanted || run.monitoring {
                return;
            }
            run.monitoring = true;
            run.epoch += 1;
            run.epoch
        };
        let id = id.to_owned();
        let spawned = std::thread::Builder::new()
            .name("kiri-health".into())
            .spawn(move || me.monitor(&id, epoch));
        if let Err(e) = spawned {
            crate::diag::error!("healthcheck not started", error = e);
        }
    }

    /// Probes a container every interval until its monitor is stopped
    /// (exit, pause, removal: `epoch` moves on).
    fn monitor(&self, id: &str, epoch: u64) {
        let current = |st: &State| st.health.get(id).is_some_and(|h| h.epoch == epoch);
        loop {
            let (check, argv, cwd, user, started, wait) = {
                let st = self.lock();
                let (Some(c), Some(run)) = (st.containers.get(id), st.health.get(id)) else {
                    return;
                };
                if run.epoch != epoch {
                    return;
                }
                let Some(check) = c.spec.healthcheck.clone() else {
                    return;
                };
                let Some(argv) = check.probe(&c.spec.shell) else {
                    return;
                };
                let started = c.started.unwrap_or_else(SystemTime::now);
                let since = started.elapsed().unwrap_or_default();
                let wait = run.health.next_wait(since, &check);
                (
                    check,
                    argv,
                    c.spec.cwd.clone(),
                    c.spec.user.clone(),
                    started,
                    wait,
                )
            };
            let deadline = std::time::Instant::now() + wait;
            {
                let mut st = self.lock();
                loop {
                    if !current(&st) {
                        return;
                    }
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    st = self
                        .changed
                        .wait_timeout(st, left)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            }
            let start = SystemTime::now();
            let (exit_code, output) = self.probe(id, argv, cwd, user, check.timeout());
            let end = SystemTime::now();
            let changed = {
                let mut st = self.lock();
                let auto_remove = st.containers.get(id).is_some_and(|c| c.spec.auto_remove);
                let Some(run) = st.health.get_mut(id).filter(|h| h.epoch == epoch) else {
                    return;
                };
                // Stopped meanwhile: Docker drops the result.
                let before = run.health.status.clone();
                let since = start.duration_since(started).unwrap_or_default();
                let probe = super::health::Probe {
                    start: super::time::rfc3339(start),
                    end: super::time::rfc3339(end),
                    exit_code,
                    output,
                };
                run.health.record(probe, since, &check);
                (run.health.status != before).then(|| (run.health.status.clone(), auto_remove))
            };
            if let Some((status, auto_remove)) = changed {
                self.changed.notify_all();
                self.emit_container(&format!("health_status: {status}"), id, &[]);
                if !auto_remove {
                    self.save();
                }
            }
        }
    }

    /// One healthcheck probe: an exec in the container, as Docker runs it
    /// (the container's user and working directory, no terminal). Returns
    /// the exit code (-1 when it could not run or timed out) and output.
    fn probe(
        &self,
        id: &str,
        argv: Vec<String>,
        cwd: String,
        user: String,
        timeout: Duration,
    ) -> (i64, String) {
        use super::health::{OUTPUT_LIMIT, cap_output, go_duration};
        let config = ExecConfig {
            console_size: None,
            argv,
            env: Vec::new(),
            cwd,
            user,
            tty: false,
            stdin: false,
            privileged: false,
            internal: false,
        };
        let exec_id = match self.exec_create(id, config) {
            Ok(e) => e,
            Err(e) => return (-1, error_text(&e)),
        };
        let rx = match self.exec_start(&exec_id) {
            Ok((_, rx)) => rx,
            Err(e) => {
                self.lock().execs.remove(&exec_id);
                return (-1, error_text(&e));
            }
        };
        let deadline = std::time::Instant::now() + timeout;
        let mut out = Vec::new();
        let mut timed_out = false;
        loop {
            match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
                Ok((_, data)) => {
                    // One byte past the limit is enough to know it was cut.
                    let room = (OUTPUT_LIMIT + 1).saturating_sub(out.len());
                    out.extend_from_slice(&data[..data.len().min(room)]);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    timed_out = true;
                    break;
                }
            }
        }
        if timed_out {
            // Not left running: probes would pile up in a stuck container.
            if let Some(vm) = self.awake() {
                let _ = vm.kill(&exec_id, libc::SIGKILL as u32);
            }
            let until = std::time::Instant::now() + Duration::from_secs(5);
            while rx
                .recv_timeout(until.saturating_duration_since(std::time::Instant::now()))
                .is_ok()
            {}
        }
        let code = self.with_exec(&exec_id, |e| e.exit_code).ok().flatten();
        self.lock().execs.remove(&exec_id);
        if timed_out {
            return (
                -1,
                format!("Health check exceeded timeout ({})", go_duration(timeout)),
            );
        }
        (code.map_or(-1, i64::from), cap_output(&out))
    }
}

#[cfg(test)]
mod vm_recovery_tests {
    use super::*;

    /// Run only in an isolated HOME and KIRI_DATA_DIR containing an Alpine
    /// image and no containers, with a signed test binary and guest assets.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires an isolated store, signed binary and a real VM"]
    fn vm_loss_live_recovers_without_a_request() {
        assert_eq!(std::env::var("KIRI_LIVE_VM_RECOVERY").as_deref(), Ok("1"));
        let root =
            PathBuf::from(std::env::var_os("KIRI_DATA_DIR").expect("isolated KIRI_DATA_DIR"));
        let records = root.join("containers.json");
        if records.exists() {
            let saved: Vec<Saved> =
                serde_json::from_slice(&std::fs::read(records).unwrap()).unwrap();
            assert!(
                saved.is_empty(),
                "the live test requires an empty container store"
            );
        }
        let store = Store::open(&root).unwrap();
        let image = store
            .images()
            .unwrap()
            .into_iter()
            .find(|i| i.name == "alpine:latest")
            .expect("pull alpine:latest into the isolated store first");
        let engine = Engine::boot(store).unwrap();
        let mut ids = Vec::new();
        for (name, policy) in [
            (crate::k8s::NAME, "always"),
            ("live-unless", "unless-stopped"),
            ("live-no", "no"),
            ("live-stopped", "unless-stopped"),
            ("live-failure", "on-failure"),
        ] {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": image.name, "image_id": image.digest, "entrypoint": [], "cmd": ["sleep", "600"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false,
                "privileged": name == crate::k8s::NAME,
                "network_mode": if name == crate::k8s::NAME { "bridge" } else { "none" },
                "labels": if name == crate::k8s::NAME { serde_json::json!({"dev.kiri.k8s": "true"}) } else { serde_json::json!({}) },
                "restart": {"name": policy, "max_retries": 0}
            })).unwrap();
            let id = engine.create(Some(name.into()), spec, &image).unwrap();
            engine.start(&id).unwrap();
            ids.push(id);
        }
        engine.stop(&ids[3], Duration::ZERO).unwrap();
        for count in 1..=2 {
            let shared = engine.k8s_forward([10, 42, 0, 2], 8080).unwrap();
            let vm = engine.awake().unwrap();
            assert!(
                !vm.wait_stopped(Duration::ZERO),
                "force-stop this test's VM"
            );
            drop(vm);
            let until = std::time::Instant::now() + Duration::from_secs(10);
            let mut st = engine.lock();
            while !ids[..2].iter().all(|id| {
                st.containers[id].status == Status::Running
                    && st.containers[id].restart_count == count
            }) {
                let left = until.saturating_duration_since(std::time::Instant::now());
                assert!(
                    !left.is_zero(),
                    "policy containers stayed down without a new VM request"
                );
                st = engine
                    .changed
                    .wait_timeout(st, left.min(Duration::from_millis(100)))
                    .unwrap()
                    .0;
            }
            for id in &ids[2..] {
                assert_eq!(st.containers[id].status, Status::Exited);
                assert_eq!(st.containers[id].restart_count, 0);
            }
            assert!(
                engine.k8s_fwd.lock().unwrap().is_empty(),
                "VM loss must release old Kubernetes shares"
            );
            let _rebound = std::net::TcpListener::bind(("127.0.0.1", shared))
                .expect("the old share's listening socket must be released");
            println!(
                "PASS: actual VM loss {count} recovered without a boot request; RestartCount={count}; excluded policies stayed down"
            );
        }
        // A layer blob missing on the host fails that send alone: nothing
        // was sent yet, so the VM and its containers carry on.
        {
            let vm = engine.awake().unwrap();
            let missing = root.join("retirement-missing.blob");
            assert!(
                vm.send_layer(
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    "",
                    &missing
                )
                .is_err()
            );
            assert!(!vm.is_disconnected(), "a missing blob must not cost the VM");
            assert!(
                vm.stats().is_ok(),
                "the link still answers after a missing blob"
            );
            println!("PASS: missing layer blob fails before the header; the VM carries on");
        }
        for (fault, count) in [("truncated", 3)] {
            let mut canceled = Vec::new();
            for action in ["stop", "kill", "remove"] {
                let mut spec = engine.with(&ids[1], |c| c.spec.clone()).unwrap();
                spec.restart.name = "always".into();
                let id = engine
                    .create(Some(format!("retire-{fault}-{action}")), spec, &image)
                    .unwrap();
                engine.start(&id).unwrap();
                canceled.push(id);
            }
            let old = engine.awake().unwrap();
            let held = old.hold_retirement();
            let attempts = engine
                .boot_attempts
                .load(std::sync::atomic::Ordering::SeqCst);
            let blob = root.join(format!("retirement-{fault}.blob"));
            if fault == "truncated" {
                std::fs::write(&blob, b"").unwrap();
            }
            assert!(old.interrupted_layer(&blob).is_err());
            let _ = old.is_lost();
            let requested_engine = engine.clone();
            let (sent, received) = std::sync::mpsc::channel();
            let request = std::thread::spawn(move || sent.send(requested_engine.vm()).unwrap());
            assert!(
                received.recv_timeout(Duration::from_millis(200)).is_err(),
                "fallback must wait for retirement"
            );
            assert_eq!(
                engine
                    .boot_attempts
                    .load(std::sync::atomic::Ordering::SeqCst),
                attempts,
                "neither recovery nor fallback may open replacement storage before retirement"
            );
            let stopping = std::time::Instant::now();
            engine.stop(&canceled[0], Duration::ZERO).unwrap();
            engine.kill(&canceled[1], libc::SIGKILL as u32).unwrap();
            engine.remove(&canceled[2], false, false).unwrap();
            assert!(
                stopping.elapsed() < Duration::from_secs(2),
                "retirement must not hold container lifecycle locks"
            );
            drop(held);
            let replacement = received
                .recv_timeout(Duration::from_secs(15))
                .unwrap()
                .unwrap();
            request.join().unwrap();
            let until = std::time::Instant::now() + Duration::from_secs(15);
            let mut st = engine.lock();
            while !ids[..2].iter().all(|id| {
                st.containers[id].status == Status::Running
                    && st.containers[id].restart_count == count
            }) {
                let left = until.saturating_duration_since(std::time::Instant::now());
                assert!(
                    !left.is_zero(),
                    "retirement must allow recovery after confirmed stop"
                );
                st = engine
                    .changed
                    .wait_timeout(st, left.min(Duration::from_millis(100)))
                    .unwrap()
                    .0;
            }
            assert!(st.containers[&canceled[0]].stopped_by_user);
            assert_eq!(st.containers[&canceled[0]].status, Status::Exited);
            assert_eq!(st.containers[&canceled[1]].status, Status::Exited);
            assert!(!st.containers.contains_key(&canceled[2]));
            drop(st);
            old.retire().unwrap();
            drop(old);
            assert!(
                replacement.stats().is_ok(),
                "late destruction of the old generation must not affect its successor"
            );
            if blob.exists() {
                std::fs::remove_file(blob).unwrap();
            }
            println!(
                "PASS: {fault} layer after header; no replacement before retirement; retained old handle inert; stop/kill/remove cancel"
            );
        }
        {
            // Ten crashes in a row, the last VM just booted: the next waits a minute.
            let mut st = engine.lock();
            st.vm_crashes = 10;
            st.vm_booted_at = Some(std::time::Instant::now());
        }
        let vm = engine.awake().unwrap();
        assert!(!vm.wait_stopped(Duration::ZERO));
        let lost_vm = vm;
        let until = std::time::Instant::now() + Duration::from_secs(5);
        let mut st = engine.lock();
        while ids[..2]
            .iter()
            .any(|id| st.containers[id].status == Status::Running)
        {
            let left = until.saturating_duration_since(std::time::Instant::now());
            assert!(!left.is_zero(), "the lost VM must finish exit accounting");
            st = engine.changed.wait_timeout(st, left).unwrap().0;
        }
        assert!(st.vm_recovery_at.unwrap() > std::time::Instant::now() + Duration::from_secs(50));
        let spec = st.containers[&ids[0]].spec.clone();
        drop(st);
        let lifecycle = engine.lifecycle(&ids[0]).unwrap();
        let held = lifecycle.lock().unwrap();
        assert!(
            engine
                .start_on_vm(&ids[0], Start::VmRecovery, lost_vm, held)
                .is_err(),
            "a start borrowing the old VM cannot claim Running after Lost"
        );
        assert_eq!(
            engine
                .with(&ids[0], |c| (c.status, c.vm_stopped, c.exit_code))
                .unwrap(),
            (Status::Exited, true, 255)
        );
        engine.fail_start(&ids[0], &spec, &"the VM stopped");
        assert_eq!(
            engine.with(&ids[0], |c| c.exit_code).unwrap(),
            255,
            "a late start failure must preserve VM-loss accounting"
        );
        assert!(
            !engine.is_awake(),
            "a disconnected VM must not be reported as awake"
        );
        assert!(
            matches!(engine.start_inner(&ids[1], Start::VmRecovery), Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock),
            "a remaining candidate must not reboot during backoff"
        );
        let stopping = std::time::Instant::now();
        for id in &ids[..2] {
            engine.stop(id, Duration::ZERO).unwrap();
        }
        assert!(
            stopping.elapsed() < Duration::from_secs(2),
            "backoff must not hold a lifecycle lock"
        );
        let mut st = engine.lock();
        while st.vm_recovery_running {
            let left = until.saturating_duration_since(std::time::Instant::now());
            assert!(
                !left.is_zero(),
                "stopping the candidates cancels the recovery worker"
            );
            st = engine
                .changed
                .wait_timeout(st, left.min(Duration::from_millis(100)))
                .unwrap()
                .0;
        }
        drop(st);
        assert!(
            !engine.is_awake(),
            "no eligible containers means the VM stays down"
        );
        println!(
            "PASS: a crash loop backs off for 60 s; manual stops cancel recovery without waiting for the delay"
        );
        engine.shutdown();
    }

    /// A start whose child never says its root is in place holds the
    /// container's lifecycle lock for as long as it waits. `kill` and
    /// `stop` wait `START_GRACE` for it, `rm -f` `REMOVE_GRACE`
    /// (`await_start`), then cancel it, instead of queueing behind it for
    /// good. The start here is modelled as `VmLink::run`'s wait: it ends,
    /// failed, once it sees the cancel.
    #[test]
    fn rm_kill_and_stop_cancel_a_start_that_never_finishes() {
        let dir = std::env::temp_dir().join(format!("kiri-cancel-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
        // No real VM: the start below stands in for the guest's answers.
        engine
            .stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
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
        for op in ["rm -f", "kill", "kill TERM", "stop"] {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            })).unwrap();
            let id = engine
                .create(
                    Some(format!("stuck-{}", op.replace(' ', ""))),
                    spec.clone(),
                    &image,
                )
                .unwrap();
            let (why, reason) = std::sync::mpsc::channel();
            // Claimed as start_on_vm claims it: Running, gate shut, the
            // lifecycle lock held across the wait.
            let lifecycle = engine.lifecycle(&id).unwrap();
            let (held, holding) = std::sync::mpsc::channel();
            let start = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || {
                    let _starting = lifecycle.lock().unwrap();
                    let (gate, guard) = {
                        let mut st = engine.lock();
                        let c = st.containers.get_mut(&id).unwrap();
                        c.status = Status::Running;
                        let guard = c.begin_start();
                        (c.start_gate.clone(), guard)
                    };
                    held.send(()).unwrap();
                    // The guest never says the root is in place; only a
                    // cancel ends the wait, as a failed start.
                    let deadline = std::time::Instant::now() + Duration::from_secs(10);
                    while !gate.cancel.load(std::sync::atomic::Ordering::SeqCst) {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "{op}: never cancelled"
                        );
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    why.send(gate.cancelled_by()).unwrap();
                    engine.fail_start(&id, &spec, &"cancelled");
                    drop(guard);
                })
            };
            holding.recv().unwrap();
            let t = std::time::Instant::now();
            let (done, finished) = std::sync::mpsc::channel();
            let worker = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || {
                    let r = match op {
                        "rm -f" => engine.remove(&id, true, false),
                        "kill" => engine.kill(&id, libc::SIGKILL as u32),
                        "kill TERM" => engine.kill(&id, libc::SIGTERM as u32),
                        // The stop ended the start: 204, not 304.
                        _ => engine
                            .stop(&id, Duration::from_secs(1))
                            .and_then(|stopped| {
                                if stopped {
                                    Ok(())
                                } else {
                                    Err(Error::Conflict("answered 304".into()))
                                }
                            }),
                    };
                    done.send(r.map_err(|e| format!("{e:?}"))).unwrap();
                })
            };
            let got = finished.recv_timeout(START_GRACE * 3);
            let took = t.elapsed();
            start.join().unwrap();
            worker.join().unwrap();
            assert_eq!(
                got,
                Ok(Ok(())),
                "{op} of a container whose start never finishes"
            );
            match op {
                "rm -f" => {
                    assert!(
                        took >= REMOVE_GRACE && took < START_GRACE,
                        "rm -f waits for the start, briefly: {took:?}"
                    );
                    assert_eq!(reason.recv().unwrap(), Some(Cancel::Removed));
                }
                _ => {
                    assert!(
                        took >= START_GRACE,
                        "{op} waits for the start first: {took:?}"
                    );
                    assert_eq!(reason.recv().unwrap(), Some(Cancel::Stopped), "{op}");
                }
            }
            let st = engine.lock();
            match op {
                "rm -f" => assert!(!st.containers.contains_key(&id), "removed"),
                _ => assert_eq!(
                    st.containers[&id].status,
                    Status::Exited,
                    "{op}: no longer running"
                ),
            }
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A `kill` (any signal), `stop` or `rm -f` that comes while a healthy
    /// start is under way waits for it, as Docker's does: the start is not
    /// cancelled (it answers 204), and the signal goes to the process once
    /// the guest has it. Before, the kill was dropped (no process yet), then
    /// (#621) all three cancelled the start, which answered 409. The start is modelled:
    /// the guest has the process after 150 ms (gate opened, pid set), and
    /// the process exits once a stop or kill reaches it.
    #[test]
    fn a_stop_or_kill_during_a_healthy_start_waits_for_it() {
        let dir =
            std::env::temp_dir().join(format!("kiri-signal-during-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
        // No real VM: the threads below stand in for the guest.
        engine
            .stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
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
        let start_takes = Duration::from_millis(150);
        assert!(start_takes < REMOVE_GRACE && REMOVE_GRACE < START_GRACE);
        for op in ["kill", "kill TERM", "kill USR1", "stop", "rm -f"] {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            })).unwrap();
            let id = engine
                .create(
                    Some(format!("healthy-{}", op.replace(' ', ""))),
                    spec,
                    &image,
                )
                .unwrap();
            let lifecycle = engine.lifecycle(&id).unwrap();
            let (held, holding) = std::sync::mpsc::channel();
            let start = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || {
                    let starting = lifecycle.lock().unwrap();
                    let (gate, guard) = {
                        let mut st = engine.lock();
                        let c = st.containers.get_mut(&id).unwrap();
                        c.status = Status::Running;
                        let guard = c.begin_start();
                        (c.start_gate.clone(), guard)
                    };
                    held.send(()).unwrap();
                    std::thread::sleep(start_takes);
                    let cancelled = gate.cancel.load(std::sync::atomic::Ordering::SeqCst);
                    // The guest has the process: the pid is set, the gate
                    // opens, the lifecycle lock goes.
                    engine.lock().containers.get_mut(&id).unwrap().pid = 42;
                    let started_at = std::time::Instant::now();
                    drop(guard);
                    drop(starting);
                    (cancelled, started_at)
                })
            };
            holding.recv().unwrap();
            // The process: it exits once a stop or a kill that ends it is
            // recorded (both mark the container stopped by the user).
            let exits = op != "kill USR1";
            let process = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || {
                    let deadline = std::time::Instant::now()
                        + if exits {
                            Duration::from_secs(5)
                        } else {
                            Duration::from_millis(500)
                        };
                    let mut st = engine.lock();
                    while !st.containers[&id].stopped_by_user {
                        let left = deadline.saturating_duration_since(std::time::Instant::now());
                        if left.is_zero() {
                            return;
                        }
                        st = engine.changed.wait_timeout(st, left).unwrap().0;
                    }
                    let c = st.containers.get_mut(&id).unwrap();
                    c.status = Status::Exited;
                    c.exit_code = 137;
                    c.exits += 1;
                    drop(st);
                    engine.changed.notify_all();
                })
            };
            let r = match op {
                "kill" => engine.kill(&id, libc::SIGKILL as u32),
                "kill TERM" => engine.kill(&id, libc::SIGTERM as u32),
                "kill USR1" => engine.kill(&id, libc::SIGUSR1 as u32),
                "rm -f" => engine.remove(&id, true, false),
                _ => engine.stop(&id, Duration::from_secs(1)).map(drop),
            };
            let answered = std::time::Instant::now();
            let (cancelled, started_at) = start.join().unwrap();
            process.join().unwrap();
            assert!(r.is_ok(), "{op}: {r:?}");
            assert!(!cancelled, "{op} must not cancel a start that finishes");
            assert!(
                answered >= started_at,
                "{op} answered before the start finished"
            );
            let st = engine.lock();
            if op == "rm -f" {
                assert!(
                    !st.containers.contains_key(&id),
                    "removed once it had started"
                );
                continue;
            }
            let c = &st.containers[&id];
            match exits {
                true => assert_eq!(
                    (c.status, c.exit_code),
                    (Status::Exited, 137),
                    "{op}: delivered once the process existed"
                ),
                false => assert_eq!(
                    c.status,
                    Status::Running,
                    "{op}: a signal that does not end it"
                ),
            }
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What a cancelled start answers: Docker's own words for a start that
    /// a removal got to first; a 409 for a stuck start that a stop or kill
    /// ended; nothing special for a start that was not cancelled.
    #[test]
    fn a_cancelled_start_answers_as_docker_does() {
        let id = "0123456789abcdef0123";
        let msg = |by| match cancelled_start_error(by, id) {
            Some(Error::Conflict(m)) => Some(m),
            other => other.map(|e| format!("not a 409: {e:?}")),
        };
        assert_eq!(
            msg(Some(Cancel::Removed)).as_deref(),
            Some("container is marked for removal and cannot be started")
        );
        assert_eq!(
            msg(Some(Cancel::Stopped)).as_deref(),
            Some("container 0123456789ab was stopped before it finished starting")
        );
        assert_eq!(msg(None), None);
        // A removal and a stop both cancelling: the removal's answer.
        let gate = StartGate::default();
        gate.cancel_by
            .fetch_max(Cancel::Stopped as u8, std::sync::atomic::Ordering::SeqCst);
        gate.cancel_by
            .fetch_max(Cancel::Removed as u8, std::sync::atomic::Ordering::SeqCst);
        gate.cancel_by
            .fetch_max(Cancel::Stopped as u8, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(gate.cancelled_by(), Some(Cancel::Removed));
    }

    #[test]
    fn a_policy_start_waits_while_kiri_stops() {
        let dir = std::env::temp_dir().join(format!("kiri-vm-parking-{}", std::process::id()));
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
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
            "restart": {"name": "always", "max_retries": 0}
        })).unwrap();
        let id = engine.create(Some("parked".into()), spec, &image).unwrap();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Exited;
            c.vm_stopped = true;
            c.restart_pending = true;
        }
        // Stopping (the VM being put to sleep by Stop), then stopped: no
        // policy start boots a VM or takes the pending restart.
        for (parking, stopped) in [(true, false), (false, true)] {
            engine
                .parking
                .store(parking, std::sync::atomic::Ordering::SeqCst);
            engine
                .stopped
                .store(stopped, std::sync::atomic::Ordering::SeqCst);
            for reason in [
                Start::Restart,
                Start::Held,
                Start::DaemonRestart,
                Start::VmRecovery,
            ] {
                let r = engine.start_inner(&id, reason);
                assert!(
                    matches!(r, Err(Error::Io(ref e)) if e.kind() == io::ErrorKind::WouldBlock),
                    "{r:?}"
                );
            }
        }
        engine
            .stopped
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let st = engine.lock();
        assert_eq!(
            st.containers[&id].status,
            Status::Exited,
            "nothing starts while Kiri stops"
        );
        assert!(
            st.containers[&id].restart_pending,
            "the restart stays pending, for Start to bring back"
        );
        drop(st);
        engine
            .parking
            .store(false, std::sync::atomic::Ordering::SeqCst);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn vm_loss_recovers_running_policies_but_preserves_user_stops() {
        let dir = std::env::temp_dir().join(format!("kiri-vm-recovery-{}", std::process::id()));
        let store = Store::open(&dir).unwrap();
        let engine = Engine::boot(store).unwrap();
        // Prevent any real VM boot: this test supplies the guest events.
        engine
            .stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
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
        let cases = [
            ("always-live", "always", Status::Running, false),
            ("unless-live", "unless-stopped", Status::Running, false),
            ("always-stopped", "always", Status::Exited, true),
            ("unless-stopped", "unless-stopped", Status::Exited, true),
            ("always-created", "always", Status::Created, false),
            ("unless-created", "unless-stopped", Status::Created, false),
            ("no-live", "no", Status::Running, false),
            ("failure-live", "on-failure", Status::Running, false),
        ];
        let mut ids = HashMap::new();
        for (name, policy, status, stopped_by_user) in cases {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
                "restart": {"name": policy, "max_retries": 0}
            })).unwrap();
            let id = engine.create(Some(name.into()), spec, &image).unwrap();
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = status;
            c.stopped_by_user = stopped_by_user;
            c.started = (status != Status::Created).then(SystemTime::now);
            ids.insert(name, id);
        }
        let lost_at = std::time::Instant::now();
        *engine.k8s_routes.lock().unwrap() = Some((1, [10, 99, 0, 2]));
        engine.on_event(Event::Lost);
        let accounted_at = std::time::Instant::now();
        assert!(
            engine.k8s_routes.lock().unwrap().is_none(),
            "the replacement VM must install fresh Kubernetes routes"
        );
        // A VM preparation wait must not own a container's lifecycle.
        // The stopped engine prevents this synthetic test booting a VM.
        let link = engine.link.lock().unwrap();
        let starting_engine = engine.clone();
        let starting_id = ids["always-live"].clone();
        let start = std::thread::spawn(move || starting_engine.start(&starting_id));
        std::thread::sleep(Duration::from_millis(50));
        let stopping_engine = engine.clone();
        let stopping_id = ids["always-live"].clone();
        let (sent, received) = std::sync::mpsc::channel();
        let stop = std::thread::spawn(move || {
            sent.send(stopping_engine.stop(&stopping_id, Duration::ZERO))
                .unwrap()
        });
        let canceled_during_preparation = received.recv_timeout(Duration::from_millis(200)).is_ok();
        drop(link);
        let started = start.join().unwrap();
        stop.join().unwrap();
        assert!(
            canceled_during_preparation,
            "stop must finish while VM preparation is blocked"
        );
        assert!(
            matches!(started, Err(Error::Conflict(_))),
            "a newer manual stop invalidates the prepared user start"
        );
        // Undo that stop, back to what the crash left: not the user's, pending.
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&ids["always-live"]).unwrap();
            c.stopped_by_user = false;
            c.restart_pending = true;
        }
        // A start can finish reserving its address after Lost has already
        // reclaimed the previous run. Its failure must reclaim that too.
        let ipam = super::super::network::parse_ipam(
            &serde_json::json!({"Config": [{"Subnet": "10.99.0.0/24"}]}),
        )
        .unwrap();
        let net = engine
            .lock_networks()
            .create(
                "late-start",
                super::super::network::Settings {
                    ipam,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut late_ip = net.subnet;
        late_ip[3] = 42;
        engine
            .lock_networks()
            .reserve("late-start", late_ip)
            .unwrap();
        let late_spec = {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&ids["always-live"]).unwrap();
            c.spec.network_mode = "late-start".into();
            c.ip = Some(late_ip);
            c.spec.clone()
        };
        engine.fail_start(&ids["always-live"], &late_spec, &"the VM stopped");
        assert_eq!(
            engine.with(&ids["always-live"], |c| c.exit_code).unwrap(),
            255
        );
        engine
            .lock_networks()
            .reserve("late-start", late_ip)
            .expect("failed recovery must release a late fixed-IP reservation");
        engine.lock_networks().release("late-start", late_ip);
        let retry_at = engine
            .lock()
            .vm_recovery_at
            .expect("a VM loss schedules recovery with backoff");
        assert!(retry_at >= lost_at + RESTART_BASE);
        assert!(retry_at <= accounted_at + RESTART_BASE);
        let mut wanted = engine.vm_restart_candidates();
        wanted.sort();
        let mut expected = vec![ids["always-live"].clone(), ids["unless-live"].clone()];
        expected.sort();
        assert_eq!(wanted, expected);
        let saved: Vec<Saved> =
            serde_json::from_slice(&std::fs::read(&engine.records).unwrap()).unwrap();
        let live = saved.iter().find(|c| c.name == "always-live").unwrap();
        assert_eq!(live.status, Status::Exited);
        assert_eq!(live.exit_code, 255);
        assert!(live.vm_stopped);
        assert_eq!(live.restart_count, 1, "a VM recovery counts as a restart");
        assert_eq!(
            saved
                .iter()
                .find(|c| c.name == "unless-live")
                .unwrap()
                .restart_count,
            1
        );
        for name in [
            "always-stopped",
            "unless-stopped",
            "always-created",
            "unless-created",
            "no-live",
            "failure-live",
        ] {
            assert_eq!(
                saved.iter().find(|c| c.name == name).unwrap().restart_count,
                0,
                "{name} must not restart"
            );
        }
        // A replacement VM can die before any container has started.
        let before = std::time::Instant::now();
        engine.on_event(Event::Lost);
        let after = std::time::Instant::now();
        {
            let st = engine.lock();
            assert_eq!(st.containers[&ids["always-live"]].restart_count, 2);
            let at = st.vm_recovery_at.unwrap();
            assert!(
                at >= before + Duration::from_millis(200)
                    && at <= after + Duration::from_millis(200)
            );
        }
        // A successful request-driven boot while the worker is still
        // unwinding a failure must leave a retry for that worker to see.
        let generation = {
            let mut st = engine.lock();
            st.vm_recovery_running = true;
            st.vm_recovery_generation
        };
        engine
            .stopped
            .store(false, std::sync::atomic::Ordering::SeqCst);
        engine.recover_vm();
        engine
            .stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        {
            let mut st = engine.lock();
            assert!(
                st.vm_recovery_generation > generation,
                "a boot racing an active recovery must not lose its retry"
            );
            st.vm_recovery_running = false;
        }
        // Crashes in a row back off, doubling to a minute; a VM that ran
        // VM_STABLE first starts over. RestartCount counts every one.
        let stable = std::time::Instant::now().checked_sub(VM_STABLE + Duration::from_secs(1));
        for (previous, booted, delay) in [
            (1, None, Duration::from_millis(200)),
            (2, None, Duration::from_millis(400)),
            (10, None, Duration::from_secs(60)),
            (u32::MAX, None, Duration::from_secs(60)),
            (10, stable, RESTART_BASE),
        ] {
            {
                let mut st = engine.lock();
                st.vm_crashes = previous;
                st.vm_booted_at = booted;
                for name in ["always-live", "unless-live"] {
                    let c = st.containers.get_mut(&ids[name]).unwrap();
                    c.status = Status::Running;
                    c.restart_count = previous;
                }
            }
            let before = std::time::Instant::now();
            engine.on_event(Event::Lost);
            let after = std::time::Instant::now();
            let st = engine.lock();
            let at = st.vm_recovery_at.unwrap();
            assert!(at >= before + delay && at <= after + delay);
            assert_eq!(
                st.containers[&ids["always-live"]].restart_count,
                previous.saturating_add(1)
            );
        }
        // A stop that arrives between the crash and the next boot wins.
        let lifecycle = engine.lifecycle(&ids["unless-live"]).unwrap();
        let starting = lifecycle.lock().unwrap();
        let stop_engine = engine.clone();
        let stop_id = ids["unless-live"].clone();
        let (sent, received) = std::sync::mpsc::channel();
        let stop = std::thread::spawn(move || {
            sent.send(stop_engine.stop(&stop_id, Duration::ZERO))
                .unwrap();
        });
        assert!(
            received.recv_timeout(Duration::from_millis(50)).is_err(),
            "stop must wait for an in-flight start"
        );
        drop(starting);
        received
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        stop.join().unwrap();
        assert_eq!(
            engine.vm_restart_candidates(),
            vec![ids["always-live"].clone()]
        );
        engine
            .start_inner(&ids["unless-live"], Start::VmRecovery)
            .unwrap();
        engine
            .start_inner(&ids["unless-live"], Start::Restart)
            .unwrap();
        assert_eq!(
            engine.lock().containers[&ids["unless-live"]].status,
            Status::Exited
        );
        assert!(engine.lock().containers[&ids["unless-live"]].stopped_by_user);
        assert!(matches!(
            engine.kill(&ids["always-live"], libc::SIGUSR1 as u32),
            Err(Error::Conflict(_))
        ));
        engine
            .kill(&ids["always-live"], libc::SIGTERM as u32)
            .expect("a terminal kill cancels a pending VM recovery");
        engine.on_event(Event::Lost);
        assert!(engine.vm_restart_candidates().is_empty());
        assert!(
            engine.lock().vm_recovery_at.is_none(),
            "no eligible containers means no automatic boot"
        );
        let mut spec = engine.lock().containers[&ids["always-live"]].spec.clone();
        spec.auto_remove = true;
        spec.restart.name = "no".into();
        let failed = engine
            .create(Some("failed-auto-remove".into()), spec, &image)
            .unwrap();
        let waiting = engine.clone();
        let waiting_id = failed.clone();
        let (sent, received) = std::sync::mpsc::channel();
        let waiter =
            std::thread::spawn(move || sent.send(waiting.wait(&waiting_id, "removed")).unwrap());
        assert!(matches!(engine.start(&failed), Err(Error::Io(_))));
        assert!(
            engine.resolve(&failed).is_err(),
            "a failed boot must remove a --rm container and wake its waiter"
        );
        assert!(matches!(
            received.recv_timeout(Duration::from_secs(2)).unwrap(),
            Ok(128) | Err(Error::NotFound(_))
        ));
        waiter.join().unwrap();
        drop(engine);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod net_opts_tests {
    #[test]
    fn dns_mac_and_joined_namespace_reach_the_guest() {
        let spec: super::Spec = serde_json::from_value(serde_json::json!({
            "image": "alpine", "image_id": "sha256:x", "entrypoint": [], "cmd": ["sh"], "env": [], "cwd": "", "user": "",
            "auto_remove": false, "network_mode": "bridge", "labels": {},
            "mac_address": "02:42:ac:11:00:09", "dns": ["8.8.8.8", "1.1.1.1"], "dns_search": ["corp.example"], "dns_options": ["ndots:2"],
        }))
        .unwrap();
        assert_eq!(
            super::net_opts(&spec, Some("abc"), "example.com"),
            [
                "netns=abc",
                "mac=02:42:ac:11:00:09",
                "nameserver=8.8.8.8",
                "nameserver=1.1.1.1",
                "search=corp.example",
                "option=ndots:2",
                "domainname=example.com"
            ]
        );
        // Records saved before these settings existed still load.
        let old: super::Spec = serde_json::from_value(serde_json::json!({
            "image": "alpine", "image_id": "sha256:x", "entrypoint": [], "cmd": ["sh"], "env": [], "cwd": "", "user": "",
            "auto_remove": false, "network_mode": "bridge", "labels": {},
        }))
        .unwrap();
        assert!(super::net_opts(&old, None, "").is_empty());
    }

    /// The cap on `--dns` servers counts IPv4 ones: IPv6 servers ahead of
    /// them don't push an IPv4 server out, and a fourth IPv4 one is left out.
    #[test]
    fn the_first_three_ipv4_dns_servers_are_kept() {
        let spec: super::Spec = serde_json::from_value(serde_json::json!({
            "image": "alpine", "image_id": "sha256:x", "entrypoint": [], "cmd": ["sh"], "env": [], "cwd": "", "user": "",
            "auto_remove": false, "network_mode": "bridge", "labels": {},
            "dns": ["2001:db8::1", "2001:db8::2", "2001:db8::3", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"],
        }))
        .unwrap();
        assert_eq!(
            super::net_opts(&spec, None, ""),
            [
                "nameserver=2001:db8::1",
                "nameserver=2001:db8::2",
                "nameserver=2001:db8::3",
                "nameserver=10.0.0.1",
                "nameserver=10.0.0.2",
                "nameserver=10.0.0.3"
            ]
        );
    }

    /// IPv6 `--dns` entries are bounded to three as well.
    #[test]
    fn at_most_three_ipv6_dns_servers_are_kept() {
        let spec: super::Spec = serde_json::from_value(serde_json::json!({
            "image": "alpine", "image_id": "sha256:x", "entrypoint": [], "cmd": ["sh"], "env": [], "cwd": "", "user": "",
            "auto_remove": false, "network_mode": "bridge", "labels": {},
            "dns": ["2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "10.0.0.1"],
        }))
        .unwrap();
        assert_eq!(
            super::net_opts(&spec, None, ""),
            [
                "nameserver=2001:db8::1",
                "nameserver=2001:db8::2",
                "nameserver=2001:db8::3",
                "nameserver=10.0.0.1"
            ]
        );
    }
}

/// A passed-through USB device keeps the VM awake: sleeping would unplug it.
#[cfg(target_os = "macos")]
fn usb_attached() -> bool {
    super::usb::any_attached()
}

#[cfg(not(target_os = "macos"))]
fn usb_attached() -> bool {
    false
}

#[cfg(target_os = "macos")]
fn detach_usb() {
    super::usb::detach_all();
}

#[cfg(not(target_os = "macos"))]
fn detach_usb() {}

#[cfg(test)]
mod vm_end_tests {
    use super::{VmEnd, vm_end};

    /// A stop that was asked for (the daemon's shutdown, `systemctl stop
    /// kiri`) is no error; only a VM that ended on its own is.
    #[test]
    fn only_an_unrequested_vm_end_is_an_error() {
        assert_eq!(vm_end(false, true), VmEnd::ShutDown);
        assert_eq!(vm_end(true, false), VmEnd::Slept);
        assert_eq!(vm_end(true, true), VmEnd::Slept);
        assert_eq!(vm_end(false, false), VmEnd::Crashed);
    }
}

#[cfg(test)]
mod start_exit_tests {
    #[test]
    fn a_failed_start_gets_dockers_exit_code() {
        let io = |m: &str| {
            format!(
                "{:?}",
                super::Error::Io(std::io::Error::other(m.to_owned()))
            )
        };
        assert_eq!(
            super::start_exit_code(&io("dns: No such file or directory (os error 2)")),
            127
        );
        assert_eq!(
            super::start_exit_code(&io("exec: \"nope\": executable file not found in $PATH")),
            127
        );
        assert_eq!(
            super::start_exit_code(&io(
                "mount etc/hosts: mount /proc/self/fd/28: Not a directory (os error 20)"
            )),
            127
        );
        assert_eq!(
            super::start_exit_code(&io("exec /app: Permission denied (os error 13)")),
            126
        );
        assert_eq!(
            super::start_exit_code(&format!(
                "{:?}",
                super::Error::Conflict("no free address left on network n".into())
            )),
            128
        );
        assert_eq!(
            super::start_exit_code(&format!(
                "{:?}",
                super::Error::NotFound("network x not found".into())
            )),
            128
        );
    }

    /// An exec whose user names no entry is refused as Docker refuses it,
    /// with a 400 (#1121); any other failure to start stays a 500.
    #[test]
    fn an_exec_with_an_unknown_user_is_a_bad_request() {
        let err = |m: &str| super::exec_start_error(std::io::Error::other(m.to_owned()));
        assert!(
            matches!(err("unable to find user nosuchuser: no matching entries in passwd file"), super::Error::BadRequest(m) if m == "unable to find user nosuchuser: no matching entries in passwd file")
        );
        assert!(matches!(
            err("unable to find group g: no matching entries in group file"),
            super::Error::BadRequest(_)
        ));
        assert!(matches!(
            err(
                "unable to start container process: exec: \"nope\": executable file not found in $PATH"
            ),
            super::Error::BadRequest(_)
        ));
        assert!(matches!(
            err("exec in c1: container c1 is not running"),
            super::Error::Io(_)
        ));
    }

    /// `docker exec -u` is refused when the exec is made, as Docker refuses
    /// it, for a name /etc/passwd or /etc/group does not list (#1121).
    #[test]
    fn an_exec_user_is_looked_up_as_docker_looks() {
        let files = |path: &str| {
            Some(match path {
                "/etc/passwd" => "#commented:x:1001:1001::/:/bin/sh\nbadid:x:notnum:0::/:/bin/sh\nroot:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n".to_owned(),
                "/etc/group" => "#commented:x:1001:\nnogroup:x:65534:\nroot:x:0:\n".to_owned(),
                _ => String::new(),
            })
        };
        assert_eq!(
            super::unknown_exec_user("nosuchuser", files).as_deref(),
            Some("unable to find user nosuchuser: no matching entries in passwd file")
        );
        assert_eq!(
            super::unknown_exec_user("#commented", files).as_deref(),
            Some("unable to find user #commented: no matching entries in passwd file")
        );
        assert_eq!(
            super::unknown_exec_user("badid", files).as_deref(),
            Some("unable to find user badid: no matching entries in passwd file")
        );
        assert_eq!(
            super::unknown_exec_user("nobody:nosuchgroup", files).as_deref(),
            Some("unable to find group nosuchgroup: no matching entries in group file")
        );
        assert!(!super::needs_user_lookup(""));
        assert!(!super::needs_user_lookup("1000:1000"));
        assert!(super::needs_user_lookup("nobody"));
        assert!(super::needs_user_lookup("1000:nogroup"));
        for ok in [
            "nobody",
            "1000",
            "1000:1000",
            "nobody:nogroup",
            "root:0",
            "0:nogroup",
        ] {
            assert_eq!(super::unknown_exec_user(ok, files), None, "{ok}");
        }
        // No /etc/passwd at all: a name is unknown, a uid still runs.
        let empty = |_: &str| Some(String::new());
        assert!(super::unknown_exec_user("www-data", empty).is_some());
        assert_eq!(super::unknown_exec_user("33", empty), None);
        // Could not be read: left to the exec's start.
        assert_eq!(super::unknown_exec_user("nosuchuser", |_: &str| None), None);
    }
}

/// An engine that never boots a VM, for tests outside this file.
#[cfg(test)]
pub fn boot_without_vm(root: &std::path::Path) -> Arc<Engine> {
    let engine = Engine::boot(Store::open(root).unwrap()).unwrap();
    engine
        .stopped
        .store(true, std::sync::atomic::Ordering::SeqCst);
    engine
}

#[cfg(test)]
impl Engine {
    pub(super) fn set_status(&self, id: &str, status: Status) {
        self.lock().containers.get_mut(id).unwrap().status = status;
    }

    /// Arms the fake-start test seam: the next `Engine::start` on this
    /// engine succeeds (status -> Running) without booting or touching a
    /// VM. Never set in production builds.
    pub(super) fn arm_fake_start_success_for_test(&self) {
        self.fake_start_success_until_test
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Arms the fake-exit seam (see `fake_exit_on_stop_until_test`).
    pub(super) fn arm_fake_exit_for_test(&self) {
        self.fake_exit_on_stop_until_test
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Test-only: when armed, record this container's exit now (as a
    /// guest exit event would), so stop/remove waits complete without a
    /// VM. A no-op in production builds and when not armed.
    #[cfg(test)]
    fn fake_exit_now(&self, id: &str) {
        if self
            .fake_exit_on_stop_until_test
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            // Direct transition (not `on_event`): stop/remove call this
            // while holding the container lifecycle lock.
            let mut st = self.lock();
            if let Some(c) = st.containers.get_mut(id) {
                if c.status == Status::Running {
                    c.status = Status::Exited;
                    c.exit_code = 137;
                    c.pid = 0;
                    c.finished = Some(std::time::SystemTime::now());
                }
            }
            drop(st);
            self.changed.notify_all();
        }
    }

    pub(super) fn exit_for_test(&self, id: &str, code: i32) {
        self.on_event(Event::Exited {
            id,
            code,
            oom: false,
        });
    }

    /// Like [`Self::exit_for_test`] but the exit is an OOM kill
    /// (M2.23 regression coverage for the CRI `OOMKilled` reason).
    pub(super) fn exit_for_test_oom(&self, id: &str, code: i32) {
        self.on_event(Event::Exited {
            id,
            code,
            oom: true,
        });
    }
}

#[cfg(test)]
mod records_tests {
    use super::*;
    use std::path::Path;

    fn image() -> Image {
        Image {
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
        }
    }

    fn boot(root: &Path) -> Arc<Engine> {
        let engine = Engine::boot(Store::open(root).unwrap()).unwrap();
        // Nothing here may boot a real VM.
        engine
            .stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        engine
    }

    fn listed(engine: &Engine) -> Vec<String> {
        let mut ids: Vec<String> = engine.lock().containers.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// A store with three stopped containers, each with a log folder, and a
    /// log folder no record names. Returns the root, the ids in the file's
    /// order and the good file's bytes.
    fn fixture(name: &str) -> (PathBuf, Vec<String>, Vec<u8>) {
        let root = std::env::temp_dir().join(format!("kiri-records-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = boot(&root);
        for n in ["c1", "c2", "c3"] {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["true"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
                "restart": {"name": "no", "max_retries": 0}
            })).unwrap();
            let id = engine.create(Some(n.into()), spec, &image()).unwrap();
            engine.lock().containers.get_mut(&id).unwrap().status = Status::Exited;
        }
        engine.save();
        drop(engine);
        let bytes = std::fs::read(root.join("containers.json")).unwrap();
        let saved: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
        let ids: Vec<String> = saved
            .iter()
            .map(|s| s["id"].as_str().unwrap().to_owned())
            .collect();
        for id in ids.iter().map(String::as_str).chain(["orphan"]) {
            let d = super::super::logfile::dir(&root, id);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("log"), "line-one\n").unwrap();
        }
        (root, ids, bytes)
    }

    fn logs_kept(root: &Path, ids: &[String]) -> bool {
        ids.iter()
            .map(String::as_str)
            .chain(["orphan"])
            .all(|id| super::super::logfile::dir(root, id).join("log").exists())
    }

    /// Where each record ends in a file written by `save`: `[r1,r2,r3]`.
    fn record_ends(bytes: &[u8]) -> Vec<usize> {
        let saved: Vec<serde_json::Value> = serde_json::from_slice(bytes).unwrap();
        let mut at = 1;
        saved
            .iter()
            .map(|r| {
                at += serde_json::to_vec(r).unwrap().len() + 1;
                at - 1
            })
            .collect()
    }

    #[test]
    fn a_good_file_round_trips_and_tidies_up() {
        let (root, ids, _) = fixture("good");
        let engine = boot(&root);
        let mut want = ids.clone();
        want.sort();
        assert_eq!(listed(&engine), want);
        let mut names: Vec<String> = ids
            .iter()
            .map(|id| engine.lock().containers[id].name.clone())
            .collect();
        names.sort();
        assert_eq!(names, ["c1", "c2", "c3"]);
        assert!(
            ids.iter()
                .all(|id| engine.lock().containers[id].status == Status::Exited)
        );
        assert!(!engine.keeps_everything());
        assert!(engine.records_damage().is_empty());
        assert!(
            kiri_image::jsonfile::kept_copies(&engine.records)
                .unwrap()
                .is_empty()
        );
        // A log folder no record names is a container that is gone.
        assert!(!super::super::logfile::dir(&root, "orphan").exists());
        assert!(
            ids.iter()
                .all(|id| super::super::logfile::dir(&root, id).exists())
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    fn names_on_disk(root: &Path) -> Vec<String> {
        let saved: Vec<serde_json::Value> =
            serde_json::from_slice(&std::fs::read(root.join("containers.json")).unwrap()).unwrap();
        let mut names: Vec<String> = saved
            .iter()
            .map(|s| s["name"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        names
    }

    /// One message, true in each state, listing the copies once, never
    /// advising to put a list back, and saying how the engine itself is
    /// restarted here.
    /// A repaired image list is shown in `docker info` with its copy and the
    /// images it lost (#440).
    #[test]
    fn a_repaired_image_list_is_a_warning() {
        use kiri_image::store::IndexDamage;
        let root = std::path::Path::new("/s");
        assert_eq!(image_damage_message(&Ok(None), root), None);
        let one = Ok(Some(IndexDamage {
            copies: vec!["/s/images.json.corrupt-1-0".into()],
            missing: vec!["local/img:1".into(), "web:2".into()],
        }));
        let m = image_damage_message(&one, root).unwrap();
        for want in [
            "image list was damaged",
            "a copy of it is kept at /s/images.json.corrupt-1-0",
            "2 image(s)",
            "local/img:1, web:2",
            "keeps every unpacked layer until the copy is removed",
        ] {
            assert!(m.contains(want), "{want:?} in {m}");
        }
        let back = Ok(Some(IndexDamage {
            copies: vec!["/s/a".into(), "/s/b".into()],
            missing: Vec::new(),
        }));
        let m = image_damage_message(&back, root).unwrap();
        assert!(
            m.contains("copies are kept at /s/a, /s/b")
                && m.contains("listed again")
                && m.contains("until the copies are removed"),
            "{m}"
        );
        let unlistable = Err(io::Error::other("denied"));
        assert!(
            image_damage_message(&unlistable, root)
                .unwrap()
                .contains("cannot read the image list in /s (denied)")
        );
    }

    #[test]
    fn the_warning_says_what_happened_and_what_ends_it() {
        let records = Path::new("/s/containers.json");
        let restart = restart_hint();
        assert_eq!(Damage::default().message(records), None);
        let refused = "refuses volume, image and network prunes and removals of volumes and images without --force";
        let copies = Damage {
            copies: vec![
                "/s/containers.json.corrupt-1-0".into(),
                "/s/containers.json.corrupt-2-0".into(),
            ],
            ..Default::default()
        };
        let m = copies.message(records).unwrap();
        for want in [
            "copies are kept at /s/containers.json.corrupt-1-0, /s/containers.json.corrupt-2-0",
            "cannot be listed again",
            "their volumes are still there",
            "files and logs are kept on disk",
            refused,
            "until the copies are removed and the engine itself is restarted",
            &restart,
            "removes the files and logs of containers not in the list",
        ] {
            assert!(m.contains(want), "{want:?} in {m}");
        }
        assert_eq!(m.matches("corrupt-1-0").count(), 1, "each copy once: {m}");
        assert!(!m.contains("back"), "no advice to put a list back: {m}");
        let unsaved = Damage {
            unsaved: Some("Permission denied".into()),
            ..Default::default()
        };
        let m = unsaved.message(records).unwrap();
        assert!(
            m.contains("changes to containers are not saved until Kiri can write to that folder")
                && m.contains("Permission denied")
                && m.contains("until a copy can be kept")
                && !m.contains("tidies up"),
            "{m}"
        );
        let unlistable = Damage {
            unlistable: Some("Permission denied".into()),
            ..Default::default()
        };
        let m = unlistable.message(records).unwrap();
        assert!(
            m.contains("cannot list /s")
                && m.contains("until that folder can be listed and the engine itself is restarted")
                && !m.contains("cannot be listed again"),
            "{m}"
        );
        if cfg!(target_os = "macos") {
            assert!(restart.contains("launchctl kickstart -k"), "{restart}");
        }
    }

    /// Damage, start, a person moves another list
    /// onto containers.json while the engine runs, a save happens, the
    /// engine starts again. The person's file is kept as a copy, everything
    /// is still kept, and nothing is swept.
    #[test]
    fn a_list_put_back_while_the_engine_runs_is_kept_as_a_copy() {
        let (root, ids, good) = fixture("putback");
        let file = root.join("containers.json");
        std::fs::write(&file, &good[..good.len() / 2]).unwrap();
        let engine = boot(&root);
        assert!(engine.keeps_everything());
        assert_eq!(kiri_image::jsonfile::kept_copies(&file).unwrap().len(), 1);
        // Put back by hand: written beside it, moved over it.
        let theirs = root.join("theirs.json");
        std::fs::write(&theirs, &good).unwrap();
        std::fs::rename(&theirs, &file).unwrap();
        engine.save();
        let copies = kiri_image::jsonfile::kept_copies(&file).unwrap();
        assert_eq!(copies.len(), 2, "the file put back is kept as a copy");
        assert!(
            copies.iter().any(|c| std::fs::read(c).unwrap() == good),
            "with its content"
        );
        // A save of the engine's own file keeps nothing more.
        engine.save();
        assert_eq!(kiri_image::jsonfile::kept_copies(&file).unwrap().len(), 2);
        drop(engine);
        let engine = boot(&root);
        assert!(engine.keeps_everything());
        assert!(logs_kept(&root, &ids), "nothing swept at the next start");
        assert_eq!(engine.guest_keeps(), None);
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_guest_deletes_nothing_while_the_list_is_damaged() {
        let (root, ids, good) = fixture("guest");
        let engine = boot(&root);
        let mut keep = engine
            .guest_keeps()
            .expect("a good list: the guest tidies up");
        keep.sort();
        let mut want = ids.clone();
        want.sort();
        assert_eq!(keep, want);
        drop(engine);
        std::fs::write(root.join("containers.json"), &good[..good.len() / 2]).unwrap();
        let engine = boot(&root);
        assert_eq!(
            engine.guest_keeps(),
            None,
            "a damaged list: the guest keeps every folder and layer"
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn stale_temporary_files_go_at_start() {
        let (root, _, _) = fixture("temps");
        let stale = root.join("containers.json.4242.7.tmp");
        std::fs::write(&stale, b"[").unwrap();
        let engine = boot(&root);
        assert!(!stale.exists());
        assert!(!engine.keeps_everything());
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// No list file, but copies beside it: an empty list with everything
    /// kept, never the copies' containers (an old copy would bring back
    /// containers removed long ago).
    #[test]
    fn with_no_list_but_a_copy_nothing_is_loaded_and_nothing_deleted() {
        let (root, ids, good) = fixture("copyonly");
        let file = root.join("containers.json");
        std::fs::write(root.join("containers.json.corrupt-100-0"), &good).unwrap();
        std::fs::remove_file(&file).unwrap();
        let engine = boot(&root);
        assert!(listed(&engine).is_empty(), "the copy is not loaded");
        assert!(engine.keeps_everything());
        assert!(logs_kept(&root, &ids));
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Damage found at this start keeps everything even when the folder
    /// cannot be listed (mode 0300: entries can be made and renamed, not
    /// read), and a folder that cannot be listed counts as damage itself.
    #[cfg(unix)]
    #[test]
    fn an_unlistable_folder_still_keeps_everything() {
        use std::os::unix::fs::PermissionsExt;
        let (root, ids, good) = fixture("unlistable");
        let file = root.join("containers.json");
        let mode =
            |m: u32| std::fs::set_permissions(&root, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o300);
        if std::fs::read_dir(&root).is_ok() {
            mode(0o755);
            eprintln!("skipped: permissions do not apply to this user");
            return;
        }
        // (b) a good list, but no way to look for copies: damage.
        let engine = boot(&root);
        assert!(
            engine.keeps_everything(),
            "an unlistable folder counts as damage"
        );
        drop(engine);
        // (a) a damaged list moved aside at this very start.
        std::fs::write(&file, &good[..10]).unwrap();
        let engine = boot(&root);
        assert!(engine.keeps_everything());
        assert!(
            engine
                .records_damage()
                .iter()
                .any(|w| w.contains("containers.json.corrupt-")),
            "{:?}",
            engine.records_damage()
        );
        drop(engine);
        mode(0o755);
        assert!(logs_kept(&root, &ids));
        let _ = std::fs::remove_dir_all(root);
    }

    /// A folder that refuses changes at the first start (mode 0500): the
    /// damaged list can be neither moved nor copied. Nothing replaces it
    /// until a copy is kept; once the folder takes changes again, the next
    /// save keeps the copy first, then writes the list.
    #[cfg(unix)]
    #[test]
    fn a_damaged_list_is_never_replaced_before_a_copy_is_kept() {
        use std::os::unix::fs::PermissionsExt;
        let (root, ids, good) = fixture("readonly");
        let ends = record_ends(&good);
        let file = root.join("containers.json");
        let damaged = good[..ends[0] + 5].to_vec();
        std::fs::write(&file, &damaged).unwrap();
        let mode =
            |m: u32| std::fs::set_permissions(&root, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        if std::fs::write(root.join("probe"), b"").is_ok() {
            mode(0o755);
            eprintln!("skipped: permissions do not apply to this user");
            return;
        }
        let engine = boot(&root);
        assert_eq!(
            listed(&engine),
            vec![ids[0].clone()],
            "the readable record is loaded"
        );
        assert!(engine.keeps_everything());
        engine.lock().containers.get_mut(&ids[0]).unwrap().name = "renamed".into();
        engine.save();
        assert_eq!(
            std::fs::read(&file).unwrap(),
            damaged,
            "no save replaces the only copy"
        );
        mode(0o755);
        engine.save();
        let copies = kiri_image::jsonfile::kept_copies(&file).unwrap();
        assert_eq!(copies.len(), 1);
        assert_eq!(
            std::fs::read(&copies[0]).unwrap(),
            damaged,
            "the copy holds the damaged list"
        );
        assert_eq!(
            names_on_disk(&root),
            ["renamed"],
            "then the list is written"
        );
        assert!(
            engine
                .records_damage()
                .iter()
                .any(|w| w.contains(&*copies[0].to_string_lossy()))
        );
        assert!(logs_kept(&root, &ids));
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// The list on disk is current as soon as save returns, with the sync
    /// left to the syncer thread, and also once that thread is gone (as
    /// after shutdown, which is not called here: it ends every engine in
    /// the process).
    #[test]
    fn saves_are_current_at_once_with_or_without_the_syncer() {
        let (root, ids, _) = fixture("syncer");
        let engine = boot(&root);
        let names = || -> Vec<String> {
            let saved: Vec<serde_json::Value> =
                serde_json::from_slice(&std::fs::read(root.join("containers.json")).unwrap())
                    .unwrap();
            saved
                .iter()
                .map(|s| s["name"].as_str().unwrap().to_owned())
                .collect()
        };
        assert!(engine.syncer.lock().unwrap().is_some(), "the syncer runs");
        engine.lock().containers.get_mut(&ids[0]).unwrap().name = "renamed".into();
        engine.save();
        assert!(names().contains(&"renamed".to_owned()));
        engine.syncer.lock().unwrap().take();
        engine.lock().containers.get_mut(&ids[0]).unwrap().name = "after".into();
        engine.save();
        assert!(names().contains(&"after".to_owned()));
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_damaged_file_is_kept_recovered_and_deletes_nothing() {
        let (root, ids, good) = fixture("damaged");
        let ends = record_ends(&good);
        let file = root.join("containers.json");
        // (bytes, how many records can still be read)
        let cases: Vec<(Vec<u8>, usize)> = vec![
            (Vec::new(), 0),
            (good[..10].to_vec(), 0),
            (good[..ends[0]].to_vec(), 1),
            (good[..ends[0] + 7].to_vec(), 1),
            (good[..ends[1] + 1].to_vec(), 2),
            (
                good[..good.len() / 2].to_vec(),
                ends.iter().filter(|e| **e <= good.len() / 2).count(),
            ),
            (good[..good.len() - 1].to_vec(), 3),
            (b"\0\0\0garbage".to_vec(), 0),
        ];
        for (bytes, recovered) in cases {
            std::fs::write(&file, &bytes).unwrap();
            let engine = boot(&root);
            let copies = kiri_image::jsonfile::kept_copies(&file).unwrap();
            assert_eq!(copies.len(), 1, "one copy kept");
            assert_eq!(
                std::fs::read(&copies[0]).unwrap(),
                bytes,
                "the copy holds the damaged bytes"
            );
            let mut want = ids[..recovered].to_vec();
            want.sort();
            assert_eq!(
                listed(&engine),
                want,
                "cut at {}: the complete leading records are loaded",
                bytes.len()
            );
            assert!(engine.keeps_everything());
            let damage = engine.records_damage();
            assert!(
                damage
                    .iter()
                    .any(|w| w.contains(&*copies[0].to_string_lossy())),
                "{damage:?}"
            );
            assert!(logs_kept(&root, &ids), "no log folder is deleted");
            // What was recovered is written back, readable.
            let rewritten: Vec<serde_json::Value> =
                serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            assert_eq!(rewritten.len(), recovered);
            drop(engine);

            // The next start reads a good, shorter list: still nothing goes,
            // since the copy says containers may be missing from it.
            let engine = boot(&root);
            assert!(engine.keeps_everything());
            assert!(
                logs_kept(&root, &ids),
                "no log folder is deleted at the next clean start"
            );
            drop(engine);
            std::fs::remove_file(&copies[0]).unwrap();
        }
        // With the copies removed, the engine tidies up again.
        std::fs::write(&file, &good).unwrap();
        let engine = boot(&root);
        assert!(!engine.keeps_everything());
        assert!(!super::super::logfile::dir(&root, "orphan").exists());
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod image_labels_cache_tests {
    use super::*;

    fn put(store: &Store, name: &str, labels: serde_json::Value) -> String {
        let cfg = serde_json::json!({"created": "2026-11-16T00:00:00Z", "architecture": "arm64", "os": "linux", "config": {"Labels": labels}});
        let mut w = store.ingest().unwrap();
        io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        store
            .put_image(kiri_image::archive::from_config(
                name.into(),
                &digest,
                &cfg,
                Vec::new(),
            ))
            .unwrap();
        digest
    }

    /// A listing reads each image's config once; later ones use what was
    /// read, a removed image's entry goes, and a new image is read.
    #[test]
    fn image_labels_are_read_once_and_follow_the_image_list() {
        let root = std::env::temp_dir().join(format!("kiri-label-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();
        let a = put(&store, "demo:a", serde_json::json!({"k": "a"}));
        put(&store, "demo:b", serde_json::json!({}));
        let engine = Engine::boot(store).unwrap();
        let labels = |e: &Engine| e.image_labels(&e.store.images().unwrap());
        assert_eq!(
            labels(&engine),
            vec![serde_json::json!({"k": "a"}), serde_json::json!({})]
        );

        // Read from memory now: gone from disk, the labels are still there.
        std::fs::remove_file(engine.store.blob_path(&a).unwrap()).unwrap();
        assert_eq!(labels(&engine)[0], serde_json::json!({"k": "a"}));

        engine.store.remove_image("demo:a").unwrap();
        let c = put(&engine.store, "demo:c", serde_json::json!({"k": "c"}));
        assert_eq!(
            labels(&engine),
            vec![serde_json::json!({}), serde_json::json!({"k": "c"})]
        );
        let cache = engine.image_labels.lock().unwrap();
        assert!(
            !cache.contains_key(&a),
            "a removed image's labels are dropped"
        );
        assert!(cache.contains_key(&c));
        drop(cache);
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod save_speed_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    /// Many saves back to back from several threads (a compose up, a burst
    /// of exits) never wait for the disk: no save syncs the file itself
    /// (an fsync, 5 ms or more on a Mac's disk, so a save that waits for one
    /// is many times slower than the write), and the syncer thread syncs
    /// once per quiet moment, at most once a second during the burst, not
    /// once per save. Counted, not timed, so neither a busy machine nor a
    /// disk where syncing is free (tmpfs) changes the answer.
    #[test]
    fn back_to_back_saves_leave_syncing_to_the_syncer() {
        let root = std::env::temp_dir().join(format!("kiri-save-speed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = Engine::boot(Store::open(&root).unwrap()).unwrap();
        engine.stopped.store(true, Ordering::SeqCst);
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
        for i in 0..20 {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["true"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
                "restart": {"name": "no", "max_retries": 0}
            })).unwrap();
            engine
                .create(Some(format!("speed{i}")), spec, &image)
                .unwrap();
        }
        // The creates' own sync, once it has happened: the burst starts quiet.
        let quiet = |n: u64| {
            let t = std::time::Instant::now();
            while engine.syncer_syncs.load(Ordering::SeqCst) == n
                && t.elapsed() < Duration::from_secs(30)
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            engine.syncer_syncs.load(Ordering::SeqCst)
        };
        let before = quiet(0);
        let (threads, each) = (8, 100);
        let t = std::time::Instant::now();
        let inline: Vec<u64> = std::thread::scope(|s| {
            let saving: Vec<_> = (0..threads)
                .map(|_| {
                    s.spawn(|| {
                        let start = kiri_image::jsonfile::syncs_here();
                        (0..each).for_each(|_| engine.save());
                        kiri_image::jsonfile::syncs_here() - start
                    })
                })
                .collect();
            saving.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let took = t.elapsed();
        let during = engine.syncer_syncs.load(Ordering::SeqCst) - before;
        eprintln!(
            "{} saves from {threads} threads in {took:?}: synced by the saves {inline:?}, by the syncer {during}",
            threads * each
        );
        assert!(
            inline.iter().all(|&n| n == 0),
            "saves synced the file themselves: {inline:?} syncs per thread"
        );
        // At most one a second while saves keep coming (`SYNC_AT_MOST`), one
        // more for a gap, however slow a busy machine makes the burst.
        assert!(
            during <= took.as_secs() + 2,
            "the syncer synced {during} times during {} saves in {took:?}",
            threads * each
        );
        // And the last save is made durable soon after the burst.
        assert!(
            quiet(before + during) > before + during,
            "the syncer never synced after the burst"
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod start_gate_tests {
    use super::StartGate;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[test]
    fn an_exec_during_a_start_waits_for_it_and_no_longer() {
        let gate = Arc::new(StartGate::default());
        // Open: no wait at all.
        let t = Instant::now();
        gate.wait();
        assert!(t.elapsed() < Duration::from_millis(50));
        // Shut by a start: a waiter goes on only once the start is done,
        // however it ended (the guard opens it when dropped).
        let guard = gate.shut();
        let waiter = {
            let gate = gate.clone();
            std::thread::spawn(move || {
                let t = Instant::now();
                gate.wait();
                t.elapsed()
            })
        };
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !waiter.is_finished(),
            "an exec waits while the start is under way"
        );
        drop(guard);
        let waited = waiter.join().unwrap();
        assert!(
            waited >= Duration::from_millis(90) && waited < Duration::from_secs(5),
            "waited {waited:?}"
        );
        let t = Instant::now();
        gate.wait();
        assert!(t.elapsed() < Duration::from_millis(50), "open again");
    }
}

#[cfg(test)]
mod start_wait_tests {
    use super::*;

    /// An engine that never boots a VM, with one container that reads as
    /// Running, as during its start.
    fn engine(name: &str) -> (Arc<Engine>, String, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("kiri-start-wait-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
        engine
            .stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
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
        })).unwrap();
        let id = engine.create(Some(name.into()), spec, &image).unwrap();
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        (engine, id, dir)
    }

    /// `--pid container:` needs a running target other than itself, as
    /// with Docker, and such a container starts after the others.
    #[test]
    fn pid_container_must_be_another_running_one() {
        let (engine, target, dir) = engine("pid-target");
        assert_eq!(engine.pid_container("me", "pid-target").unwrap(), target);
        assert!(
            matches!(engine.pid_container(&target, &target), Err(Error::BadRequest(m)) if m == "cannot join own PID namespace")
        );
        assert!(matches!(
            engine.pid_container("me", "nosuch"),
            Err(Error::NotFound(_))
        ));
        let mut st = engine.lock();
        let c = st.containers.get_mut(&target).unwrap();
        assert!(!joins_others(c));
        c.spec.pid_mode = "container:x".into();
        assert!(joins_others(c), "starts after the one it joins");
        c.status = Status::Exited;
        drop(st);
        assert!(
            matches!(engine.pid_container("me", &target), Err(Error::Conflict(m)) if m == format!("cannot join PID of a non running container: {target}"))
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn shut(engine: &Engine, id: &str) -> StartGuard {
        engine.lock().containers.get_mut(id).unwrap().begin_start()
    }

    /// `docker pause` (and the pause `docker commit` makes first) during a
    /// start waits for it: a child frozen while it fills a new volume never
    /// finishes, and the start, the commit and every stop behind them would
    /// wait forever.
    #[test]
    fn a_pause_during_a_start_waits_for_it() {
        let (engine, id, dir) = engine("pause");
        for paused in [true, false] {
            let guard = shut(&engine, &id);
            let pausing = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || engine.pause(&id, paused))
            };
            std::thread::sleep(Duration::from_millis(150));
            assert!(
                !pausing.is_finished(),
                "pause({paused}) went ahead during a start"
            );
            drop(guard);
            // No VM here: it fails then, but only once the start is done.
            let _ = pausing.join().unwrap();
        }
        for (what, call) in [
            (
                "update",
                Box::new(|e: &Engine, id: &str| e.update(id, Limits::default(), None).map(|_| ()))
                    as Box<dyn Fn(&Engine, &str) -> Result<(), Error> + Send>,
            ),
            (
                "connect",
                Box::new(|e: &Engine, id: &str| {
                    e.connect(
                        "bridge",
                        id,
                        Vec::new(),
                        String::new(),
                        String::new(),
                        String::new(),
                    )
                }),
            ),
            (
                "disconnect",
                Box::new(|e: &Engine, id: &str| e.disconnect("bridge", id)),
            ),
        ] {
            let guard = shut(&engine, &id);
            let calling = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || call(&engine, &id))
            };
            std::thread::sleep(Duration::from_millis(150));
            assert!(!calling.is_finished(), "{what} went ahead during a start");
            drop(guard);
            let _ = calling.join().unwrap();
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A copy sent while a start is under way looks the container up once
    /// the start is done: a `--rm` one whose start failed meanwhile is gone,
    /// and the copy must fail rather than write into a folder made again
    /// for a container that no longer exists.
    #[test]
    fn a_copy_during_a_start_looks_again_once_it_is_done() {
        let (engine, id, dir) = engine("copy");
        let guard = shut(&engine, &id);
        let copying = {
            let (engine, id) = (engine.clone(), id.clone());
            std::thread::spawn(move || {
                engine
                    .copy(&id, kiri_proto::copy_op::IN, "/", 0)
                    .map(|_| ())
            })
        };
        std::thread::sleep(Duration::from_millis(150));
        assert!(!copying.is_finished(), "a copy went ahead during a start");
        // The start fails and takes the `--rm` container with it.
        engine.lock().containers.remove(&id);
        drop(guard);
        let r = copying.join().unwrap();
        assert!(matches!(r, Err(Error::NotFound(_))), "{r:?}");
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn copy_mounts_and_flags_scope_mounts_and_readonly_rootfs() {
        let (engine, id, dir) = engine("copy-mounts");
        let mut s = engine.lock().containers[&id].spec.clone();
        s.mounts = vec![
            "/var/lib/kiri/volumes/pg/_data\t/var/lib/postgresql/data\tcreate,copyup".into(),
            "tmpfs\t/tmp\ttmpfs,noexec,nosuid,nodev".into(),
        ];
        s.readonly_rootfs = true;
        let (mounts, flags) = copy_mounts_and_flags(
            &engine,
            &s,
            kiri_proto::copy_op::IN,
            kiri_proto::copy_flags::CHUNKED,
        )
        .unwrap();
        assert_eq!(mounts, s.mounts);
        assert_eq!(
            flags,
            kiri_proto::copy_flags::CHUNKED | kiri_proto::copy_flags::READONLY_ROOTFS
        );
        for op in [kiri_proto::copy_op::OUT, kiri_proto::copy_op::STAT] {
            let (mounts, flags) = copy_mounts_and_flags(&engine, &s, op, 0).unwrap();
            assert_eq!(mounts, s.mounts);
            assert_eq!(flags, 0);
        }
        for op in [
            kiri_proto::copy_op::EXPORT,
            kiri_proto::copy_op::DIFF,
            kiri_proto::copy_op::COMMIT,
            kiri_proto::copy_op::UPPER,
        ] {
            let (mounts, flags) = copy_mounts_and_flags(&engine, &s, op, 0).unwrap();
            assert!(mounts.is_empty(), "op {op} must not mount volumes/binds");
            assert_eq!(flags, 0);
        }
        // Forged mount lines in stored specs fail copy_mounts_and_flags on archive ops.
        let mut bad = s.clone();
        bad.mounts =
            vec!["/var/lib/kiri/volumes/pg/_data\t/data\tcreate\text4\t/dev/vda\t0\t".into()];
        assert!(copy_mounts_and_flags(&engine, &bad, kiri_proto::copy_op::OUT, 0).is_err());
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The exit of a container whose start waited for its root can be
    /// reported before the start ends: it is then not made live (the next
    /// run's early input would go straight to a guest with no process for
    /// it), and its `start` still comes before its `die`, once.
    #[test]
    fn an_exit_that_overtakes_its_start() {
        let (engine, id, dir) = engine("overtaken");
        let (_, events) = engine.subscribe();
        let actions = || {
            events
                .try_iter()
                .filter(|e| e["Actor"]["ID"] == id.as_str())
                .map(|e| e["Action"].as_str().unwrap_or("").to_owned())
                .collect::<Vec<_>>()
        };
        // In order: live, and its `start` sent.
        engine.lock().containers.get_mut(&id).unwrap().start_owed = true;
        assert_eq!(engine.take_early(&id, 0), Early::Live { close: false });
        assert!(engine.lock().containers[&id].live);
        assert_eq!(actions(), ["start"]);
        // Its exit first, then the end of the start: no second `start`.
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.live = false;
            c.start_owed = true;
            c.early_input = b"early".to_vec();
            c.early_close = true;
        }
        let exits = engine.lock().containers[&id].exits;
        engine.on_event(Event::Exited {
            id: &id,
            code: 0,
            oom: false,
        });
        assert_eq!(engine.take_early(&id, exits), Early::Gone);
        let st = engine.lock();
        let c = &st.containers[&id];
        assert!(!c.live, "an exited run is not made live again");
        assert!(
            c.early_input.is_empty() && !c.early_close,
            "its early input went with it"
        );
        drop(st);
        assert_eq!(actions(), ["start", "die"]);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An exec's output stream ends only once its exit code is recorded: on
    /// its exit, and when the VM stops under it. docker-java inspects the exec
    /// as soon as the stream closes and needs `ExitCode` then (#551).
    #[test]
    fn an_exec_has_its_exit_code_when_its_stream_ends() {
        let (engine, id, dir) = engine("exec-exit");
        let exec = |argv: &str| {
            engine
                .exec_create(
                    &id,
                    ExecConfig {
                        console_size: None,
                        argv: vec![argv.into()],
                        env: Vec::new(),
                        cwd: "/".into(),
                        user: String::new(),
                        tty: false,
                        stdin: false,
                        privileged: false,
                        internal: true,
                    },
                )
                .unwrap()
        };
        let attach = |exec_id: &str| {
            let (tx, rx) = mpsc::channel();
            let mut st = engine.lock();
            let e = st.execs.get_mut(exec_id).unwrap();
            e.running = true;
            e.attached.push(tx);
            rx
        };
        let state = |exec_id: &str| {
            engine
                .with_exec(exec_id, |e| (e.running, e.exit_code))
                .unwrap()
        };
        let (exited, lost, never) = (exec("exited"), exec("lost"), exec("never"));
        assert_eq!(
            state(&never),
            (false, None),
            "an exec not started has no exit code, as in Docker"
        );
        let rx = attach(&exited);
        engine.on_event(Event::Exited {
            id: &exited,
            code: 3,
            oom: false,
        });
        assert!(
            matches!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected)),
            "its stream ended"
        );
        assert_eq!(state(&exited), (false, Some(3)));
        let rx = attach(&lost);
        engine.on_event(Event::Lost);
        assert!(
            matches!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected)),
            "its stream ended with the VM"
        );
        assert_eq!(state(&lost), (false, Some(255)));
        assert_eq!(
            state(&exited),
            (false, Some(3)),
            "a finished exec keeps its own code"
        );
        assert!(
            matches!(engine.with_exec(&never, |_| ()), Err(Error::NotFound(_))),
            "an unstarted exec goes away when its container stops"
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10b: a slow bounded (CRI attach) subscriber is dropped at
    /// its queue bound — the producer never blocks, other subscribers
    /// and the Docker attach keep receiving, and the log keeps every
    /// chunk. The container is untouched.
    #[test]
    fn bounded_attach_overflow_drops_slow_subscriber_only() {
        use std::sync::atomic::Ordering;
        let (engine, id, dir) = engine("bounded-overflow");
        let (_, _, docker_sub) = engine.attach(&id).unwrap();
        let docker_rx = docker_sub.receiver;
        let (_, _, slow) = engine.attach_bounded_with_capacity(&id, 2).unwrap();
        let (_, _, fast) = engine.attach_bounded_with_capacity(&id, 64).unwrap();
        for n in 0..10 {
            engine.on_event(Event::Output {
                id: &id,
                stream: Stream::Stdout,
                data: format!("chunk-{n}\n").as_bytes(),
            });
        }
        // The slow subscriber overflowed and was removed; its end
        // code says overflow, not exit. Exactly its capacity drains.
        assert_eq!(slow.end.load(Ordering::SeqCst), attach_end::OVERFLOW);
        assert_eq!(
            engine.bounded_attach_count(&id),
            1,
            "only the fast subscriber remains"
        );
        let drained: Vec<Vec<u8>> = slow.receiver.try_iter().map(|(_, d)| d).collect();
        assert_eq!(drained, [b"chunk-0\n".to_vec(), b"chunk-1\n".to_vec()]);
        assert!(
            matches!(
                slow.receiver.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ),
            "overflowed subscriber's channel is closed after draining"
        );
        // The fast bounded subscriber and the unbounded Docker attach
        // both received everything.
        let fast_got: Vec<Vec<u8>> = fast.receiver.try_iter().map(|(_, d)| d).collect();
        assert_eq!(fast_got.len(), 10);
        let docker_got: Vec<Vec<u8>> = docker_rx.try_iter().map(|(_, d)| d).collect();
        assert_eq!(docker_got.len(), 10);
        // Logging continued for every chunk, including after the drop.
        engine.on_event(Event::Output {
            id: &id,
            stream: Stream::Stdout,
            data: b"after-overflow\n",
        });
        let past = engine.logs(&id, false).unwrap().expect("readable log");
        let logged: Vec<u8> = past
            .past
            .tail(None)
            .flat_map(|r: crate::daemon::logfile::Record| r.data)
            .collect();
        let text = String::from_utf8_lossy(&logged);
        for n in 0..10 {
            assert!(
                text.contains(&format!("chunk-{n}\n")),
                "log has chunk-{n}: {text:?}"
            );
        }
        assert!(
            text.contains("after-overflow\n"),
            "log continues after drop: {text:?}"
        );
        // The workload was never signalled or stopped by the drop.
        assert!(matches!(
            engine.with(&id, |c| c.status),
            Ok(Status::Running)
        ));
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10b: normal exit, VM loss and detach end bounded
    /// subscriptions with their distinct end codes, detach is prompt
    /// (no output needed to take effect), and reattaching works.
    #[test]
    fn bounded_attach_end_codes_detach_and_reattach() {
        use std::sync::atomic::Ordering;
        // Normal exit -> EXITED.
        let (engine, id, dir) = engine("bounded-exit");
        let (_, _, sub) = engine.attach_bounded_with_capacity(&id, 4).unwrap();
        engine.on_event(Event::Output {
            id: &id,
            stream: Stream::Stdout,
            data: b"hello\n",
        });
        engine.on_event(Event::Exited {
            id: &id,
            code: 0,
            oom: false,
        });
        assert_eq!(sub.end.load(Ordering::SeqCst), attach_end::EXITED);
        assert_eq!(engine.bounded_attach_count(&id), 0);
        let drained: Vec<Vec<u8>> = sub.receiver.try_iter().map(|(_, d)| d).collect();
        assert_eq!(drained, [b"hello\n".to_vec()]);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);

        // VM loss -> SHUTDOWN; detach -> DETACHED, prompt, reattach ok.
        let (engine, id, dir) = self::engine("bounded-detach");
        let (_, _, sub) = engine.attach_bounded_with_capacity(&id, 4).unwrap();
        engine.detach_bounded_attach(&id, sub.sub_id);
        assert_eq!(
            engine.bounded_attach_count(&id),
            0,
            "detach removes immediately"
        );
        assert_eq!(sub.end.load(Ordering::SeqCst), attach_end::DETACHED);
        assert!(
            matches!(
                sub.receiver.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ),
            "detached subscription sees the close with no further output"
        );
        // Life goes on: output flows, a fresh attach receives it, and
        // the container is still Running.
        engine.on_event(Event::Output {
            id: &id,
            stream: Stream::Stdout,
            data: b"again\n",
        });
        let (_, _, sub2) = engine.attach_bounded_with_capacity(&id, 4).unwrap();
        engine.on_event(Event::Output {
            id: &id,
            stream: Stream::Stdout,
            data: b"second\n",
        });
        assert_eq!(sub2.receiver.try_recv().unwrap().1, b"second\n".to_vec());
        assert!(matches!(
            engine.with(&id, |c| c.status),
            Ok(Status::Running)
        ));
        engine.on_event(Event::Lost);
        assert_eq!(sub2.end.load(Ordering::SeqCst), attach_end::SHUTDOWN);
        assert_eq!(engine.bounded_attach_count(&id), 0);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10b: the global bounded-session budget is enforced, and an
    /// oversize output chunk is split at `MAX_OUTPUT_CHUNK` so the
    /// payload bound holds by construction for any producer.
    #[test]
    fn bounded_attach_global_budget_and_chunk_split() {
        use std::sync::atomic::Ordering;
        let (engine, id, dir) = engine("bounded-budget");
        let mut subs = Vec::new();
        for _ in 0..MAX_BOUNDED_ATTACH_SESSIONS {
            subs.push(engine.attach_bounded_with_capacity(&id, 1).unwrap().2);
        }
        assert!(matches!(
            engine.attach_bounded_with_capacity(&id, 1),
            Err(Error::Conflict(_))
        ));
        for sub in &subs {
            engine.detach_bounded_attach(&id, sub.sub_id);
        }
        assert_eq!(engine.bounded_attach_count(&id), 0);
        drop(subs);
        // Oversize: one 3xMAX event becomes three MAX pieces.
        let (_, _, sub) = engine.attach_bounded_with_capacity(&id, 4).unwrap();
        let big = vec![b'x'; kiri_proto::MAX_OUTPUT_CHUNK * 3];
        engine.on_event(Event::Output {
            id: &id,
            stream: Stream::Stdout,
            data: &big,
        });
        let pieces: Vec<Vec<u8>> = sub.receiver.try_iter().map(|(_, d)| d).collect();
        assert_eq!(pieces.len(), 3);
        assert!(
            pieces
                .iter()
                .all(|p| p.len() == kiri_proto::MAX_OUTPUT_CHUNK)
        );
        assert_eq!(pieces.concat(), big);
        assert_eq!(sub.end.load(Ordering::SeqCst), attach_end::UNKNOWN);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10.1: admission is by lifetime permit, not by live Engine
    /// registrations — detaching (or overflowing) a subscription
    /// does not free its slot until the subscription itself is gone.
    #[test]
    fn permits_are_global_and_released_exactly_once() {
        let (engine, id, dir) = engine("permit-boundary");
        let mut subs = Vec::new();
        for _ in 0..MAX_BOUNDED_ATTACH_SESSIONS {
            subs.push(engine.attach_bounded(&id).unwrap().2);
        }
        assert_eq!(engine.bounded_attach_permits_held(), 16);
        assert_eq!(engine.bounded_attach_count(&id), 16);
        assert!(matches!(
            engine.attach_bounded(&id),
            Err(Error::Conflict(_))
        ));
        // Detach removes the registration but the permit stays held
        // while the subscription object (in production: also the
        // workers and runner) lives.
        let first = subs.remove(0);
        engine.detach_bounded_attach(&id, first.sub_id);
        assert_eq!(engine.bounded_attach_count(&id), 15);
        assert_eq!(
            engine.bounded_attach_permits_held(),
            16,
            "detach alone must not free the admission slot"
        );
        drop(first);
        assert_eq!(engine.bounded_attach_permits_held(), 15);
        subs.push(engine.attach_bounded(&id).unwrap().2);
        assert_eq!(engine.bounded_attach_permits_held(), 16);
        drop(subs);
        assert_eq!(engine.bounded_attach_permits_held(), 0);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10.1: overflow removes the Engine registration immediately
    /// but must not release the admission permit — in production the
    /// relay/runner clones keep it until teardown completes; here
    /// the subscription's own permit proves the separation.
    #[test]
    fn permit_survives_overflow_until_session_gone() {
        let (engine, id, dir) = engine("permit-overflow");
        let (_, _, sub) = engine.attach_bounded_with_capacity(&id, 2).unwrap();
        for n in 0..5 {
            engine.on_event(Event::Output {
                id: &id,
                stream: Stream::Stdout,
                data: format!("x{n}\n").as_bytes(),
            });
        }
        assert_eq!(engine.bounded_attach_count(&id), 0, "overflow unregisters");
        assert_eq!(
            engine.bounded_attach_permits_held(),
            1,
            "but the admission slot is still held"
        );
        let mut rest = Vec::new();
        for _ in 0..MAX_BOUNDED_ATTACH_SESSIONS - 1 {
            rest.push(engine.attach_bounded(&id).unwrap().2);
        }
        assert!(matches!(
            engine.attach_bounded(&id),
            Err(Error::Conflict(_))
        ));
        drop(sub);
        assert_eq!(engine.bounded_attach_permits_held(), 15);
        rest.push(engine.attach_bounded(&id).unwrap().2);
        assert_eq!(engine.bounded_attach_permits_held(), 16);
        drop(rest);
        assert_eq!(engine.bounded_attach_permits_held(), 0);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10.1: failed creations and repeated cycles never leak.
    #[test]
    fn permit_cycles_and_failures_do_not_leak() {
        let (engine, id, dir) = engine("permit-cycles");
        assert!(engine.attach_bounded("no-such-container").is_err());
        assert_eq!(engine.bounded_attach_permits_held(), 0);
        for _ in 0..40 {
            let (_, _, sub) = engine.attach_bounded(&id).unwrap();
            assert_eq!(engine.bounded_attach_permits_held(), 1);
            engine.detach_bounded_attach(&id, sub.sub_id);
            drop(sub);
            assert_eq!(engine.bounded_attach_permits_held(), 0);
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10.1: concurrent admission never exceeds the limit.
    #[test]
    fn concurrent_admission_never_exceeds_limit() {
        let (engine, id, dir) = engine("permit-concurrent");
        let successes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut handles = Vec::new();
        for _ in 0..32 {
            let engine = engine.clone();
            let id = id.clone();
            let successes = successes.clone();
            handles.push(std::thread::spawn(move || {
                if let Ok((_, _, sub)) = engine.attach_bounded(&id) {
                    successes.lock().unwrap().push(sub);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(successes.lock().unwrap().len(), 16);
        assert_eq!(engine.bounded_attach_permits_held(), 16);
        drop(successes.lock().unwrap().drain(..).collect::<Vec<_>>());
        assert_eq!(engine.bounded_attach_permits_held(), 0);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10.1: the limit is global across containers, not per container.
    #[test]
    fn permit_limit_is_global_across_containers() {
        let (engine, id_a, dir) = engine("permit-global");
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let image = Image {
            mirror: None,
            name: "test:local".into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:cfg".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let id_b = engine
            .create(Some("permit-global-b".into()), spec, &image)
            .unwrap();
        let mut subs = Vec::new();
        for _ in 0..MAX_BOUNDED_ATTACH_SESSIONS {
            subs.push(engine.attach_bounded(&id_a).unwrap().2);
        }
        assert!(
            matches!(engine.attach_bounded(&id_b), Err(Error::Conflict(_))),
            "container B shares container A's budget"
        );
        drop(subs.remove(0));
        let _b = engine.attach_bounded(&id_b).unwrap().2;
        assert_eq!(engine.bounded_attach_permits_held(), 16);
        drop(subs);
        drop(_b);
        assert_eq!(engine.bounded_attach_permits_held(), 0);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10.2: a delayed cleanup detach from an already-ended session
    /// must never remove a newer session's subscription. Subscription
    /// IDs are allocated monotonically for the Engine's lifetime and
    /// never reused, so session A's stale detach can only ever name
    /// A's own (long-gone) identity.
    #[test]
    fn delayed_detach_after_removal_misses_newer_session() {
        use std::sync::atomic::Ordering;
        let (engine, id, dir) = engine("stale-detach-normal");
        let (_, _, a) = engine.attach_bounded_with_capacity(&id, 4).unwrap();
        let a_id = a.sub_id;
        engine.detach_bounded_attach(&id, a_id);
        assert_eq!(
            engine.bounded_attach_count(&id),
            0,
            "A unregistered by its own detach"
        );
        assert_eq!(a.end.load(Ordering::SeqCst), attach_end::DETACHED);
        // B attaches to the same container after A is gone.
        let (_, _, b) = engine.attach_bounded_with_capacity(&id, 4).unwrap();
        assert_ne!(b.sub_id, a_id, "B must not reuse A's subscription ID");
        assert_eq!(engine.bounded_attach_count(&id), 1);
        // A's delayed cleanup callback fires now (runner/guard/relay
        // detach calls are intentionally redundant and idempotent).
        engine.detach_bounded_attach(&id, a_id);
        assert_eq!(
            engine.bounded_attach_count(&id),
            1,
            "stale detach from A must not remove B"
        );
        assert_eq!(
            b.end.load(Ordering::SeqCst),
            attach_end::UNKNOWN,
            "B's end state untouched by A's stale callback"
        );
        engine.on_event(Event::Output {
            id: &id,
            stream: Stream::Stdout,
            data: b"for-b\n",
        });
        assert_eq!(b.receiver.try_recv().unwrap().1, b"for-b\n".to_vec());
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10.2: same stale-detach hazard via the overflow path — the
    /// Engine removes A's registration on overflow, B takes its place,
    /// and A's late cleanup detach must miss B while A's own overflow
    /// result stays truthful.
    #[test]
    fn delayed_detach_after_overflow_misses_newer_session() {
        use std::sync::atomic::Ordering;
        let (engine, id, dir) = engine("stale-detach-overflow");
        let (_, _, a) = engine.attach_bounded_with_capacity(&id, 2).unwrap();
        let a_id = a.sub_id;
        for n in 0..5 {
            engine.on_event(Event::Output {
                id: &id,
                stream: Stream::Stdout,
                data: format!("x{n}\n").as_bytes(),
            });
        }
        assert_eq!(
            engine.bounded_attach_count(&id),
            0,
            "overflow unregistered A"
        );
        assert_eq!(a.end.load(Ordering::SeqCst), attach_end::OVERFLOW);
        let (_, _, b) = engine.attach_bounded_with_capacity(&id, 64).unwrap();
        assert_ne!(b.sub_id, a_id, "B must not reuse A's subscription ID");
        engine.detach_bounded_attach(&id, a_id);
        assert_eq!(
            engine.bounded_attach_count(&id),
            1,
            "stale detach from overflowed A must not remove B"
        );
        assert_eq!(b.end.load(Ordering::SeqCst), attach_end::UNKNOWN);
        assert_eq!(
            a.end.load(Ordering::SeqCst),
            attach_end::OVERFLOW,
            "A's overflow result remains truthful"
        );
        engine.on_event(Event::Output {
            id: &id,
            stream: Stream::Stdout,
            data: b"later\n",
        });
        assert_eq!(b.receiver.try_recv().unwrap().1, b"later\n".to_vec());
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10.2: subscription IDs are unique across containers and
    /// are never recycled after their registrations are removed.
    #[test]
    fn bounded_attach_sub_ids_never_recycled_across_containers() {
        let (engine, id_a, dir) = engine("subid-global");
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let image = Image {
            mirror: None,
            name: "test:local".into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:cfg".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let id_b = engine
            .create(Some("subid-global-b".into()), spec, &image)
            .unwrap();
        let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
        for round in 0..3 {
            let (_, _, sa) = engine.attach_bounded(&id_a).unwrap();
            let (_, _, sb) = engine.attach_bounded(&id_b).unwrap();
            assert_ne!(sa.sub_id, sb.sub_id, "round {round}: A/B IDs collide");
            assert!(
                seen.insert(sa.sub_id),
                "round {round}: A ID {} recycled",
                sa.sub_id
            );
            assert!(
                seen.insert(sb.sub_id),
                "round {round}: B ID {} recycled",
                sb.sub_id
            );
            engine.detach_bounded_attach(&id_a, sa.sub_id);
            engine.detach_bounded_attach(&id_b, sb.sub_id);
            drop(sa);
            drop(sb);
            assert_eq!(engine.bounded_attach_permits_held(), 0, "round {round}");
        }
        assert_eq!(seen.len(), 6);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10.2: concurrent attaches receive distinct IDs, while the
    /// global 16-session admission limit is unchanged.
    #[test]
    fn concurrent_attach_allocates_distinct_sub_ids() {
        let (engine, id, dir) = engine("subid-concurrent");
        let successes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut handles = Vec::new();
        for _ in 0..32 {
            let engine = engine.clone();
            let id = id.clone();
            let successes = successes.clone();
            handles.push(std::thread::spawn(move || {
                if let Ok((_, _, sub)) = engine.attach_bounded(&id) {
                    successes.lock().unwrap().push(sub);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let mut guard = successes.lock().unwrap();
        assert_eq!(guard.len(), 16, "admission limit unchanged");
        let ids: std::collections::HashSet<u64> = guard.iter().map(|s| s.sub_id).collect();
        assert_eq!(
            ids.len(),
            guard.len(),
            "every admitted session got a distinct ID"
        );
        assert_eq!(engine.bounded_attach_permits_held(), 16);
        guard.clear();
        drop(guard);
        assert_eq!(engine.bounded_attach_permits_held(), 0);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.10.2: the allocator exhausts cleanly at `u64::MAX` — it
    /// fails instead of wrapping onto a previously issued ID.
    #[test]
    fn attach_sub_ids_exhaustion_never_wraps() {
        use std::sync::atomic::Ordering;
        let ids = AttachSubIds::new();
        assert_eq!(ids.allocate(), Some(0));
        assert_eq!(ids.allocate(), Some(1));
        ids.0.store(u64::MAX - 1, Ordering::SeqCst);
        assert_eq!(ids.allocate(), Some(u64::MAX - 1));
        assert_eq!(ids.allocate(), None, "exhausted, not wrapped");
        assert_eq!(
            ids.0.load(Ordering::SeqCst),
            u64::MAX,
            "counter did not wrap to 0"
        );
        assert_eq!(ids.allocate(), None, "stays exhausted");
    }

    /// M2.10.2: ID exhaustion fails attach creation cleanly — no
    /// permit leak, no registration change, existing sessions intact.
    #[test]
    fn bounded_attach_id_exhaustion_fails_cleanly() {
        use std::sync::atomic::Ordering;
        let (engine, id, dir) = engine("subid-exhausted");
        let (_, _, live) = engine.attach_bounded_with_capacity(&id, 4).unwrap();
        engine
            .bounded_attach_sub_ids
            .0
            .store(u64::MAX, Ordering::SeqCst);
        assert!(
            matches!(engine.attach_bounded(&id), Err(Error::Conflict(ref m)) if m.contains("exhausted")),
            "exhaustion must fail with an exhausted-IDs Conflict, never a wrapped ID"
        );
        assert_eq!(
            engine.bounded_attach_permits_held(),
            1,
            "failed allocation must not leak or steal a permit"
        );
        assert_eq!(
            engine.bounded_attach_count(&id),
            1,
            "no registration added or removed"
        );
        engine.on_event(Event::Output {
            id: &id,
            stream: Stream::Stdout,
            data: b"still-live\n",
        });
        assert_eq!(
            live.receiver.try_recv().unwrap().1,
            b"still-live\n".to_vec()
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---- M2.14 checkpoint admission gate ----

    fn gate_exec_config(internal: bool) -> ExecConfig {
        ExecConfig {
            console_size: None,
            argv: vec!["true".into()],
            env: Vec::new(),
            cwd: "/".into(),
            user: String::new(),
            tty: false,
            stdin: false,
            privileged: false,
            internal,
        }
    }

    /// Local copy of the running-container fixture (the original
    /// lives in a sibling test module): boot, create, mark Running.
    fn gate_running_engine(name: &str) -> (Arc<Engine>, String, PathBuf) {
        let (engine, id, dir) = engine(name);
        (engine, id, dir)
    }

    fn insert_gate_running_exec(engine: &Arc<Engine>, container_id: &str, exec_id: &str) {
        let (tx, _rx) = mpsc::channel();
        let mut st = engine.lock();
        st.execs.insert(
            exec_id.to_owned(),
            Exec {
                id: exec_id.to_owned(),
                container_id: container_id.to_owned(),
                config: gate_exec_config(false),
                running: true,
                exit_code: None,
                pid: 4242,
                attached: vec![tx],
            },
        );
    }

    fn is_checkpoint_conflict<T>(result: &Result<T, Error>) -> bool {
        matches!(result, Err(Error::Conflict(m)) if m.contains("checkpoint admission is closed"))
    }

    /// A second running container in the same engine (for
    /// per-container independence assertions).
    fn gate_second_container(engine: &Arc<Engine>, name: &str) -> String {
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
        let id = engine.create(Some(name.into()), spec, &image).unwrap();
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        id
    }

    #[test]
    fn gate_refuses_active_exec_and_attach_per_container() {
        let (engine, id, dir) = gate_running_engine("gate-active");
        let other = gate_second_container(&engine, "gate-active-other");
        // A running exec blocks admission with its typed count; the
        // other container is unaffected.
        insert_gate_running_exec(&engine, &id, "exec-gate-a");
        let err = engine.acquire_checkpoint_gate(&id).unwrap_err();
        assert!(
            matches!(
                err,
                CheckpointGateError::ActiveActivity {
                    exec: 1,
                    attach: 0,
                    ..
                }
            ),
            "{err:?}"
        );
        let (guard, snap) = engine.acquire_checkpoint_gate(&other).unwrap();
        assert!(snap.proves_no_active_sessions());
        drop(guard);
        // The exec exits: its inspectable finished record must not
        // block admission forever.
        engine.on_event(Event::Exited {
            id: "exec-gate-a",
            code: 0,
            oom: false,
        });
        let (guard, _) = engine.acquire_checkpoint_gate(&id).unwrap();
        drop(guard);
        // A live bounded attach blocks; dropping the subscription
        // (its last permit clone) releases admission.
        let (_, _, sub) = engine.attach_bounded(&id).unwrap();
        let err = engine.acquire_checkpoint_gate(&id).unwrap_err();
        assert!(
            matches!(
                err,
                CheckpointGateError::ActiveActivity {
                    exec: 0,
                    attach: 1,
                    ..
                }
            ),
            "{err:?}"
        );
        drop(sub);
        let (guard, _) = engine.acquire_checkpoint_gate(&id).unwrap();
        drop(guard);
        // A live Docker (unbounded) attach blocks the same way.
        let (_, _, docker) = engine.attach(&id).unwrap();
        let err = engine.acquire_checkpoint_gate(&id).unwrap_err();
        assert!(
            matches!(
                err,
                CheckpointGateError::ActiveActivity {
                    exec: 0,
                    attach: 1,
                    ..
                }
            ),
            "{err:?}"
        );
        drop(docker);
        let (guard, _) = engine.acquire_checkpoint_gate(&id).unwrap();
        drop(guard);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gate_held_rejects_exec_attach_and_lifecycle_and_reopens_on_drop() {
        let (engine, id, dir) = gate_running_engine("gate-held");
        let other = gate_second_container(&engine, "gate-held-other");
        // Created before the gate: may not start under it.
        let pre_created = engine.exec_create(&id, gate_exec_config(false)).unwrap();
        let (guard, snapshot) = engine.acquire_checkpoint_gate(&id).unwrap();
        assert_eq!(snapshot.container_id, id);
        assert_eq!(snapshot.gate_generation, Some(guard.generation()));
        assert_eq!(snapshot.active_exec, 0);
        assert_eq!(
            snapshot.created_execs, 1,
            "the pre-created exec is reported, not hidden"
        );
        assert!(snapshot.proves_no_active_sessions());
        // Already-closed is its own typed outcome, naming the holder.
        let err = engine.acquire_checkpoint_gate(&id).unwrap_err();
        assert!(
            matches!(err, CheckpointGateError::AlreadyClosed { generation, .. } if generation == guard.generation()),
            "{err:?}"
        );
        // Every admission path rejects, internal execs included.
        assert!(is_checkpoint_conflict(
            &engine.exec_create(&id, gate_exec_config(false))
        ));
        assert!(is_checkpoint_conflict(
            &engine.exec_create(&id, gate_exec_config(true))
        ));
        assert!(is_checkpoint_conflict(&engine.exec_start(&pre_created)));
        assert!(!engine.with_exec(&pre_created, |e| e.running).unwrap());
        assert!(is_checkpoint_conflict(
            &engine.attach_bounded(&id).map(|_| ())
        ));
        assert!(is_checkpoint_conflict(&engine.attach(&id).map(|_| ())));
        // Lifecycle transitions reject too (spec §6.3).
        assert!(is_checkpoint_conflict(&engine.pause(&id, true)));
        assert!(is_checkpoint_conflict(
            &engine.stop(&id, Duration::from_secs(0)).map(|_| ())
        ));
        assert!(is_checkpoint_conflict(
            &engine.kill(&id, libc::SIGTERM as u32)
        ));
        assert!(is_checkpoint_conflict(&engine.remove(&id, false, false)));
        assert!(is_checkpoint_conflict(&engine.start(&id)));
        // Container B is unaffected by A's gate.
        assert!(engine.exec_create(&other, gate_exec_config(false)).is_ok());
        assert!(engine.attach_bounded(&other).is_ok());
        // A stale (white-box) guard from a previous generation must
        // not reopen the current gate when it drops.
        let stale = CheckpointAdmissionGuard {
            engine: Arc::downgrade(&engine),
            container_id: id.clone(),
            generation: guard.generation().wrapping_add(1),
        };
        drop(stale);
        assert!(is_checkpoint_conflict(
            &engine.exec_create(&id, gate_exec_config(false))
        ));
        // Dropping the real guard reopens admission: creates succeed
        // again and the pre-created exec's start gets past the gate
        // (it then fails only because no VM is running in tests).
        drop(guard);
        assert_eq!(
            engine.checkpoint_snapshot(&id).unwrap().gate_generation,
            None
        );
        let created = engine.exec_create(&id, gate_exec_config(false)).unwrap();
        assert!(engine.attach_bounded(&id).is_ok());
        match engine.exec_start(&pre_created) {
            Err(Error::Conflict(m)) => panic!("gate should have reopened, got conflict: {m}"),
            Err(Error::Io(_)) | Err(Error::BadRequest(_)) => {}
            other => panic!("expected the no-VM start failure past the gate, got {other:?}"),
        }
        engine.forget_exec(&created);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gate_requires_running_known_container_and_fails_closed() {
        let (engine, id, dir) = gate_running_engine("gate-states");
        // Unknown container: snapshot and acquisition both fail closed.
        assert!(matches!(
            engine.acquire_checkpoint_gate("no-such-container"),
            Err(CheckpointGateError::NotFound(_))
        ));
        assert!(matches!(
            engine.checkpoint_snapshot("no-such-container"),
            Err(CheckpointGateError::NotFound(_))
        ));
        // A bare snapshot of a quiet container proves nothing.
        let snap = engine.checkpoint_snapshot(&id).unwrap();
        assert!(!snap.proves_no_active_sessions());
        assert_eq!(snap.gate_generation, None);
        // Exited and paused containers are not admitted.
        engine.set_status(&id, Status::Exited);
        assert!(matches!(
            engine.acquire_checkpoint_gate(&id),
            Err(CheckpointGateError::NotRunning {
                status: Status::Exited,
                ..
            })
        ));
        engine.set_status(&id, Status::Running);
        engine.lock().containers.get_mut(&id).unwrap().paused = true;
        assert!(matches!(
            engine.acquire_checkpoint_gate(&id),
            Err(CheckpointGateError::NotRunning { paused: true, .. })
        ));
        engine.lock().containers.get_mut(&id).unwrap().paused = false;
        let (guard, _) = engine.acquire_checkpoint_gate(&id).unwrap();
        drop(guard);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gate_drop_reopens_after_panic_unwind() {
        let (engine, id, dir) = gate_running_engine("gate-panic");
        let (engine2, id2) = (engine.clone(), id.clone());
        let handle = std::thread::spawn(move || {
            let _guard = engine2.acquire_checkpoint_gate(&id2).unwrap().0;
            panic!("simulated capture failure");
        });
        assert!(handle.join().is_err(), "the panicking thread must unwind");
        // The guard dropped during unwinding: admission is open again.
        assert_eq!(
            engine.checkpoint_snapshot(&id).unwrap().gate_generation,
            None
        );
        let (guard, _) = engine.acquire_checkpoint_gate(&id).unwrap();
        drop(guard);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn attach_activity_outlives_registration_and_permit_clones() {
        let (engine, id, dir) = gate_running_engine("gate-permit-life");
        // Detach removes the Engine registration immediately, but
        // the activity permit (subscription + worker clones) still
        // counts until the last clone drops.
        let (_, _, sub) = engine.attach_bounded_with_capacity(&id, 4).unwrap();
        let permit_clone = sub.activity_permit.clone();
        engine.detach_bounded_attach(&id, sub.sub_id);
        assert_eq!(engine.bounded_attach_count(&id), 0, "registration removed");
        assert_eq!(
            engine.checkpoint_snapshot(&id).unwrap().active_attach,
            1,
            "but the session is still attach-active"
        );
        drop(sub);
        assert_eq!(
            engine.checkpoint_snapshot(&id).unwrap().active_attach,
            1,
            "the worker-held clone still counts"
        );
        drop(permit_clone);
        assert_eq!(engine.checkpoint_snapshot(&id).unwrap().active_attach, 0);
        // Overflow also removes the registration early; activity
        // remains until the subscription drops.
        let (_, _, slow) = engine.attach_bounded_with_capacity(&id, 1).unwrap();
        for n in 0..4 {
            engine.on_event(Event::Output {
                id: &id,
                stream: Stream::Stdout,
                data: format!("chunk-{n}\n").as_bytes(),
            });
        }
        assert_eq!(
            engine.bounded_attach_count(&id),
            0,
            "overflowed registration gone"
        );
        assert_eq!(engine.checkpoint_snapshot(&id).unwrap().active_attach, 1);
        drop(slow);
        assert_eq!(engine.checkpoint_snapshot(&id).unwrap().active_attach, 0);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gate_removal_rejected_then_stale_guard_drop_is_harmless() {
        let (engine, id, dir) = gate_running_engine("gate-remove");
        let (guard, _) = engine.acquire_checkpoint_gate(&id).unwrap();
        let generation = guard.generation();
        assert!(is_checkpoint_conflict(&engine.remove(&id, true, false)));
        drop(guard);
        // Now removal succeeds; a belated duplicate drop of a guard
        // for the (never reused) id is a no-op, not a panic or a
        // reopen of anything. (Exited first: with no VM, a force
        // remove of a Running record would wait for a guest exit
        // event that never comes.)
        engine.set_status(&id, Status::Exited);
        engine.remove(&id, false, false).unwrap();
        let stale = CheckpointAdmissionGuard {
            engine: Arc::downgrade(&engine),
            container_id: id.clone(),
            generation,
        };
        drop(stale);
        assert!(matches!(
            engine.acquire_checkpoint_gate(&id),
            Err(CheckpointGateError::NotFound(_))
        ));
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The linearizability race (spec §2.7): gate acquisition raced
    /// against bounded attach, Docker attach and exec creation from
    /// barrier-synchronised threads. For every run exactly one side
    /// wins — never both proceed concurrently for the same container.
    #[test]
    fn gate_races_attach_and_exec_create_exactly_one_wins() {
        use std::sync::Barrier;
        let (engine, id, dir) = gate_running_engine("gate-race");
        // Gate vs bounded attach, many rounds.
        for round in 0..40 {
            let barrier = Arc::new(Barrier::new(2));
            let (e1, e2) = (engine.clone(), engine.clone());
            let (id1, id2) = (id.clone(), id.clone());
            let b1 = barrier.clone();
            let gate_thread = std::thread::spawn(move || {
                b1.wait();
                e1.acquire_checkpoint_gate(&id1).map(|(g, _)| g)
            });
            let b2 = barrier.clone();
            let attach_thread = std::thread::spawn(move || {
                b2.wait();
                e2.attach_bounded(&id2).map(|(_, _, s)| s)
            });
            let gate = gate_thread.join().unwrap();
            let attach = attach_thread.join().unwrap();
            assert!(
                !(gate.is_ok() && attach.is_ok()),
                "round {round}: gate and bounded attach both admitted"
            );
            if gate.is_err() {
                assert!(
                    matches!(
                        gate,
                        Err(CheckpointGateError::ActiveActivity { attach: 1, .. })
                    ),
                    "round {round}: losing gate must name the active attach"
                );
            }
            if attach.is_err() {
                assert!(
                    attach.is_ok() || gate.is_ok(),
                    "round {round}: an attach refusal must be the gate's"
                );
            }
            drop(attach.ok());
            drop(gate.ok());
        }
        // Gate vs Docker (unbounded) attach.
        for round in 0..40 {
            let barrier = Arc::new(Barrier::new(2));
            let (e1, e2) = (engine.clone(), engine.clone());
            let (id1, id2) = (id.clone(), id.clone());
            let b1 = barrier.clone();
            let gate_thread = std::thread::spawn(move || {
                b1.wait();
                e1.acquire_checkpoint_gate(&id1).map(|(g, _)| g)
            });
            let b2 = barrier.clone();
            let attach_thread = std::thread::spawn(move || {
                b2.wait();
                e2.attach(&id2).map(|(_, _, s)| s)
            });
            let gate = gate_thread.join().unwrap();
            let attach = attach_thread.join().unwrap();
            assert!(
                !(gate.is_ok() && attach.is_ok()),
                "round {round}: gate and Docker attach both admitted"
            );
            drop(attach.ok());
            drop(gate.ok());
        }
        // Gate vs exec_create: creation alone is not a process, so
        // the gate may legitimately follow a creation — but then the
        // created exec must not be able to *start* under the gate.
        for round in 0..40 {
            let barrier = Arc::new(Barrier::new(2));
            let (e1, e2) = (engine.clone(), engine.clone());
            let (id1, id2) = (id.clone(), id.clone());
            let b1 = barrier.clone();
            let gate_thread = std::thread::spawn(move || {
                b1.wait();
                e1.acquire_checkpoint_gate(&id1).map(|(g, _)| g)
            });
            let b2 = barrier.clone();
            let create_thread = std::thread::spawn(move || {
                b2.wait();
                e2.exec_create(&id2, gate_exec_config(false))
            });
            let gate = gate_thread.join().unwrap();
            let created = create_thread.join().unwrap();
            if let (Ok(guard), Ok(exec_id)) = (&gate, &created) {
                let started = engine.exec_start(exec_id);
                assert!(
                    is_checkpoint_conflict(&started),
                    "round {round}: exec started under a held gate: {started:?}"
                );
                drop(guard);
            }
            if let Ok(exec_id) = created {
                engine.forget_exec(&exec_id);
            }
            drop(gate.ok());
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A container removed while a call waited for its start (a `--rm` one
    /// whose start failed, or that exited before the start returned) is
    /// not found by that call. It must not abort the daemon.
    #[test]
    fn a_container_removed_while_a_call_waited_for_its_start_is_not_found() {
        for what in ["pause", "update", "connect", "disconnect"] {
            let (engine, id, dir) = engine(&format!("removed-{what}"));
            let guard = shut(&engine, &id);
            let calling = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || match what {
                    "pause" => engine.pause(&id, true),
                    "update" => engine.update(&id, Limits::default(), None),
                    "connect" => engine.connect(
                        "bridge",
                        &id,
                        Vec::new(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ),
                    _ => engine.disconnect("bridge", &id),
                })
            };
            std::thread::sleep(Duration::from_millis(150));
            assert!(!calling.is_finished(), "{what} went ahead during a start");
            engine.lock().containers.remove(&id);
            drop(guard);
            let r = calling.join().unwrap_or_else(|_| panic!("{what} panicked"));
            assert!(matches!(r, Err(Error::NotFound(_))), "{what}: {r:?}");
            drop(engine);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn failed_guest_update_preserves_container_limits_and_persisted_state() {
        let (engine, id, dir) = engine("update-guest-fail");
        let orig_limits = Limits {
            cpu_quota: 30_000,
            cpu_period: 60_000,
            ..Default::default()
        };
        let orig_restart = RestartPolicy {
            name: "no".into(),
            max_retries: 0,
        };
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Exited;
            c.spec.limits = orig_limits;
            c.spec.restart = orig_restart.clone();
        }
        engine.save();
        let saved_bytes = std::fs::read(dir.join("containers.json")).unwrap();
        engine.set_status(&id, Status::Running);
        let (_, events) = engine.subscribe();

        let new_limits = Limits {
            nano_cpus: 1_000_000_000,
            ..Default::default()
        };
        let new_restart = RestartPolicy {
            name: "always".into(),
            max_retries: 0,
        };

        // `engine` is running without a VM (`stopped == true`), so `vm()?.update(...)` fails.
        let err = engine
            .update(&id, new_limits, Some(new_restart.clone()))
            .unwrap_err();
        assert!(
            matches!(err, Error::Io(_)),
            "expected Io error from failed guest update, got {err:?}"
        );
        assert_eq!(
            engine
                .with(&id, |c| (c.spec.limits, c.spec.restart.clone()))
                .unwrap(),
            (orig_limits, orig_restart.clone())
        );
        assert!(
            events.try_iter().all(|e| e["Action"] != "update"),
            "failed update must not emit an update event"
        );

        // `containers.json` on disk is byte-for-byte untouched and reloads with the original limits.
        assert_eq!(
            std::fs::read(dir.join("containers.json")).unwrap(),
            saved_bytes
        );
        let reloaded = boot_without_vm(&dir);
        assert_eq!(
            reloaded
                .with(&id, |c| (c.spec.limits, c.spec.restart.clone()))
                .unwrap(),
            (orig_limits, orig_restart)
        );
        drop(reloaded);

        // Once stopped, `update` needs no guest call and persists cleanly.
        engine.set_status(&id, Status::Exited);
        engine
            .update(&id, new_limits, Some(new_restart.clone()))
            .unwrap();
        let reloaded = boot_without_vm(&dir);
        assert_eq!(
            reloaded
                .with(&id, |c| (c.spec.limits, c.spec.restart.clone()))
                .unwrap(),
            (new_limits, new_restart)
        );
        drop(reloaded);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `docker rm -f` of a running `--rm` container: its exit, reported while
    /// the rm waits for the kill, removes it and notes its code. The rm must
    /// not note a second one (0, with no container left to read), or a
    /// `docker run --rm` waiting on it exits 0, not 137. A code the container
    /// exited with by itself as the kill landed (3) is kept the same way; a
    /// container without `--rm` is removed by the rm, with its code.
    #[test]
    fn a_force_remove_keeps_the_exit_code_of_a_container_that_removed_itself() {
        for (auto_remove, code) in [(true, 137), (true, 3), (false, 137)] {
            let (engine, id, dir) = engine(&format!("rm-code-{auto_remove}-{code}"));
            engine
                .lock()
                .containers
                .get_mut(&id)
                .unwrap()
                .spec
                .auto_remove = auto_remove;
            let waiters: Vec<_> = ["removed", "next-exit", "not-running"]
                .into_iter()
                .map(|cond| {
                    let (engine, id) = (engine.clone(), id.clone());
                    (cond, std::thread::spawn(move || engine.wait(&id, cond)))
                })
                .collect();
            let removing = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || engine.remove(&id, true, false))
            };
            // The rm now waits for the exit of what it killed.
            std::thread::sleep(Duration::from_millis(150));
            assert!(!removing.is_finished(), "the rm did not wait for the exit");
            engine.on_event(Event::Exited {
                id: &id,
                code,
                oom: false,
            });
            let r = removing.join().unwrap();
            assert!(r.is_ok(), "rm -f: {r:?}");
            let notes: Vec<i32> = engine
                .lock()
                .removed
                .iter()
                .filter(|(r, _)| *r == id)
                .map(|(_, c)| *c)
                .collect();
            assert_eq!(
                notes,
                [code],
                "--rm {auto_remove}: one removal, with its real exit code"
            );
            for (cond, w) in waiters {
                assert_eq!(
                    w.join().unwrap().unwrap(),
                    code,
                    "wait {cond}, --rm {auto_remove}"
                );
            }
            drop(engine);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A second container made with a volume (named or anonymous) that a
    /// start under way also uses waits for that start before it reaches the
    /// guest; one sharing no volume, or only a bind or tmpfs mount, does not.
    #[test]
    fn a_start_sharing_a_volume_waits_for_the_earlier_one() {
        let (engine, first, dir) = engine("shared-volume");
        let spec = |v: serde_json::Value| -> Spec {
            let mut s = engine.lock().containers[&first].spec.clone();
            s.volumes = v["named"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| x.as_str().unwrap().to_owned())
                .collect();
            s.anon_volumes = v["anon"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| x.as_str().unwrap().to_owned())
                .collect();
            s.mount_info = v["info"].as_array().cloned().unwrap_or_default();
            s
        };
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&first).unwrap();
            c.spec.volumes = vec!["data".into()];
            c.spec.anon_volumes = vec!["anon1".into()];
        }
        let guard = shut(&engine, &first);
        let gates = |spec: &Spec| shared_volume_gates(&engine.lock(), "other", spec);
        // Named, anonymous and `--mount` volumes are all found.
        for s in [
            spec(serde_json::json!({"anon": ["anon1"]})),
            spec(serde_json::json!({"info": [{"Type": "volume", "Name": "data"}]})),
        ] {
            assert_eq!(gates(&s).len(), 1);
        }
        let found = gates(&spec(serde_json::json!({"named": ["data"]})));
        assert_eq!(found.len(), 1);
        let waiting = {
            let g = found[0].clone();
            std::thread::spawn(move || g.wait())
        };
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !waiting.is_finished(),
            "a start sharing a volume goes ahead during the fill"
        );
        drop(guard);
        waiting.join().unwrap();
        let guard = shut(&engine, &first);
        // No volume shared: nothing to wait for.
        assert!(gates(&spec(serde_json::json!({"named": ["other"]}))).is_empty());
        assert!(gates(&spec(serde_json::json!({}))).is_empty());
        // A bind or tmpfs mount is not a volume, even at the same place.
        assert!(gates(&spec(serde_json::json!({"info": [{"Type": "bind", "Name": "data", "Source": "data"}, {"Type": "tmpfs", "Destination": "/data"}]}))).is_empty());
        // The container itself is not collected, and an open gate is not.
        let own = spec(serde_json::json!({"named": ["data"]}));
        assert!(shared_volume_gates(&engine.lock(), &first, &own).is_empty());
        drop(guard);
        assert!(gates(&spec(serde_json::json!({"named": ["data"]}))).is_empty());
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What `start_on_vm` does under the engine lock for container `id`:
    /// begin its start, then collect the shut gates of others sharing a volume.
    fn begin(engine: &Engine, id: &str) -> (StartGuard, Vec<Arc<StartGate>>) {
        let mut st = engine.lock();
        let guard = st.containers.get_mut(id).unwrap().begin_start();
        let spec = st.containers[id].spec.clone();
        let earlier = shared_volume_gates(&st, id, &spec);
        (guard, earlier)
    }

    /// C fills v1 for a long time; B uses v2; A uses both.
    fn three(name: &str) -> (Arc<Engine>, [String; 3], PathBuf) {
        let (engine, c, dir) = engine(name);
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
        let base = engine.lock().containers[&c].spec.clone();
        let with = |vols: &[&str]| {
            let mut s = base.clone();
            s.volumes = vols.iter().map(|v| (*v).to_owned()).collect();
            s
        };
        engine.lock().containers.get_mut(&c).unwrap().spec = with(&["v1"]);
        let b = engine
            .create(Some(format!("{name}-b")), with(&["v2"]), &image)
            .unwrap();
        let a = engine
            .create(Some(format!("{name}-a")), with(&["v1", "v2"]), &image)
            .unwrap();
        (engine, [c, b, a], dir)
    }

    /// A waits for C's fill and for B's first start; B's first start ends
    /// and B starts again (restart policy, `docker restart`) while A still
    /// waits: B's second start waits for A, which began before it. Each
    /// start has a gate of its own, so A is not held by B's second start,
    /// and both end once C's fill is done. Waits are bounded: a hang shows
    /// as a failed assertion, not a stuck test.
    #[test]
    fn a_restarted_container_and_one_waiting_for_it_do_not_wait_for_each_other() {
        let (engine, [c, b, a], dir) = three("restart-cycle");
        let (guard_c, earlier_c) = begin(&engine, &c);
        assert!(earlier_c.is_empty());
        let (guard_b1, earlier_b1) = begin(&engine, &b);
        assert!(earlier_b1.is_empty(), "B shares nothing with C");
        let gate_c = engine.lock().containers[&c].start_gate.clone();
        let (guard_a, mut earlier_a) = begin(&engine, &a);
        assert_eq!(earlier_a.len(), 2, "A waits for C and for B");
        // The map's order is arbitrary: C's first, as in the hang.
        earlier_a.sort_by_key(|g| !Arc::ptr_eq(g, &gate_c));
        let start_a = std::thread::spawn(move || {
            for g in &earlier_a {
                g.wait();
            }
            drop(guard_a);
        });
        std::thread::sleep(Duration::from_millis(100));
        drop(guard_b1);
        let (guard_b2, earlier_b2) = begin(&engine, &b);
        assert_eq!(
            earlier_b2.len(),
            1,
            "B's second start waits for A, which began before it"
        );
        let start_b2 = std::thread::spawn(move || {
            for g in &earlier_b2 {
                g.wait();
            }
            drop(guard_b2);
        });
        std::thread::sleep(Duration::from_millis(100));
        drop(guard_c);
        let t0 = std::time::Instant::now();
        while !(start_a.is_finished() && start_b2.is_finished())
            && t0.elapsed() < Duration::from_secs(3)
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        let (a_done, b_done) = (start_a.is_finished(), start_b2.is_finished());
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
        assert!(
            a_done && b_done,
            "after C's fill ended: A's start finished: {a_done}, B's second start finished: {b_done}"
        );
    }

    /// A gate opened by an older start stays open when the container starts
    /// again: waiters that took it are not held by the new start.
    #[test]
    fn a_new_start_does_not_shut_the_gate_an_older_start_opened() {
        let (engine, id, dir) = engine("own-gate");
        let guard = shut(&engine, &id);
        let old = engine.lock().containers[&id].start_gate.clone();
        drop(guard);
        let guard = shut(&engine, &id);
        assert!(!old.is_shut() && engine.lock().containers[&id].start_gate.is_shut());
        drop(guard);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A start that waited ends instead of running when Kiri began to stop
    /// meanwhile or the VM went; not when it was stopping already at the
    /// claim (its signals did not reach it, as before), and not when it had
    /// nothing to wait for (the caller does not look).
    #[test]
    fn a_start_that_waited_does_not_run_after_a_stop() {
        // (halted at claim, halting now, vm gone) -> refuse
        assert!(
            refuse_after_wait(false, true, false),
            "Kiri began to stop while it waited"
        );
        assert!(refuse_after_wait(false, false, true), "the VM went");
        assert!(refuse_after_wait(true, true, true));
        assert!(!refuse_after_wait(false, false, false));
        assert!(
            !refuse_after_wait(true, true, false),
            "stopping before the claim: as it was"
        );
        assert!(!refuse_after_wait(true, false, false));
        // The flags it reads.
        let (engine, _id, dir) = engine("halting");
        engine
            .stopped
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!engine.halting());
        engine
            .parking
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(engine.halting());
        engine
            .parking
            .store(false, std::sync::atomic::Ordering::SeqCst);
        engine
            .stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(engine.halting());
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A start by the restart policy that waited and is refused because Kiri
    /// began to stop stays pending, so Stop's hold keeps it and Start
    /// brings it back; a user start is not made pending; nothing is refused
    /// when Kiri was stopping at the claim, or is not stopping.
    #[test]
    fn a_refused_policy_start_stays_pending_for_stop_to_hold() {
        let (engine, id, dir) = engine("refused");
        let spec = {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.spec.restart.name = "always".into();
            c.spec.clone()
        };
        // As after the claim: Running, pending taken, gate shut.
        let claimed = |engine: &Engine, pending: bool| {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.restart_pending = pending;
        };
        let holds = |engine: &Engine| {
            let st = engine.lock();
            let c = &st.containers[&id];
            (c.status == Status::Running || c.restart_pending) && comes_back(c)
        };
        // (1) Kiri began to stop during the wait (the engine's stopped flag is set).
        for reason in [Start::Restart, Start::DaemonRestart, Start::Held] {
            claimed(&engine, false);
            let guard = shut(&engine, &id);
            let e = engine.refuse_waited_start(&id, &spec, reason, false, || false);
            drop(guard);
            assert!(
                matches!(&e, Some(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock),
                "refused"
            );
            let st = engine.lock();
            let c = &st.containers[&id];
            assert!(
                c.status != Status::Running && c.restart_pending,
                "still pending, not running"
            );
            drop(st);
            assert!(holds(&engine), "Stop holds it");
        }
        // (2) A user start is not made pending.
        claimed(&engine, false);
        assert!(
            engine
                .refuse_waited_start(&id, &spec, Start::User, false, || false)
                .is_some()
        );
        assert!(!engine.lock().containers[&id].restart_pending);
        // The VM gone: not put back (recovery's own path).
        claimed(&engine, false);
        assert!(
            engine
                .refuse_waited_start(&id, &spec, Start::Restart, false, || true)
                .is_some()
        );
        assert!(!engine.lock().containers[&id].restart_pending);
        // (3) Stopping at the claim: as it was. Not stopping: not refused.
        claimed(&engine, false);
        assert!(
            engine
                .refuse_waited_start(&id, &spec, Start::Restart, true, || false)
                .is_none()
        );
        assert!(engine.lock().containers[&id].status == Status::Running);
        engine
            .stopped
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(
            engine
                .refuse_waited_start(&id, &spec, Start::Restart, false, || false)
                .is_none()
        );
        assert!(engine.lock().containers[&id].status == Status::Running);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod leave_first_network_tests {
    use super::super::network::{Settings, parse_ipam};
    use super::*;

    /// An engine that never boots a VM, with one created (not running)
    /// container on the default bridge, and user networks `names`
    /// (`internal` ones as such), each on its own /24.
    fn engine(name: &str, nets: &[(&str, bool)]) -> (Arc<Engine>, String, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("kiri-leave-first-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
        engine
            .stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for (i, (net, internal)) in nets.iter().enumerate() {
            let ipam =
                parse_ipam(&serde_json::json!({"Config": [{"Subnet": format!("10.98.{i}.0/24")}]}))
                    .unwrap();
            engine
                .lock_networks()
                .create(
                    net,
                    Settings {
                        ipam,
                        internal: *internal,
                        ..Default::default()
                    },
                )
                .unwrap();
        }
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
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "30"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "bridge", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        })).unwrap();
        let id = engine.create(Some("probe".into()), spec, &image).unwrap();
        (engine, id, dir)
    }

    fn spec(engine: &Engine, id: &str) -> Spec {
        engine.lock().containers[id].spec.clone()
    }

    fn connect(engine: &Engine, net: &str, id: &str, aliases: &[&str], ip: &str) {
        engine
            .connect(
                net,
                id,
                aliases.iter().map(|a| (*a).to_owned()).collect(),
                ip.into(),
                String::new(),
                String::new(),
            )
            .unwrap();
    }

    fn done(engine: Arc<Engine>, dir: PathBuf) {
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The names a rename puts in the guest: the container's own, its
    /// aliases on each network, whether a network has IPv4 addresses, and
    /// nothing for a stopped container or the default bridge.
    #[test]
    fn a_rename_names_each_network_with_its_aliases_and_address_kind() {
        let (engine, id, dir) = engine("rename", &[("front", false), ("back6", false)]);
        connect(&engine, "front", &id, &["web"], "");
        connect(&engine, "back6", &id, &["api"], "");
        // Stopped: nothing to tell the guest.
        engine.rename(&id, "first").unwrap();
        assert!(engine.dns_names_after_rename(&id).is_empty());
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.pid = 4242;
            c.status = Status::Running;
            c.ip = None;
            c.extra_ips = vec![
                ("front".to_owned(), [10, 98, 0, 5]),
                ("back6".to_owned(), [10, 98, 1, 5]),
            ];
            c.extra_ip6s = vec![(
                "back6".to_owned(),
                [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5],
            )];
        }
        engine.lock_networks().find_mut("back6").unwrap().no_ipv4 = true;
        engine.rename(&id, "second").unwrap();
        let mut sent = engine.dns_names_after_rename(&id);
        sent.sort_by(|a, b| a.0.cmp(&b.0));
        let short = engine.lock().containers[&id].short_id().to_owned();
        let bridge_of = |n: &str| engine.lock_networks().find(n).unwrap().bridge.clone();
        assert_eq!(sent.len(), 2);
        let front = sent.iter().find(|u| u.0 == bridge_of("front")).unwrap();
        assert_eq!(
            (front.1, front.3, front.4.clone()),
            (
                [10, 98, 0, 5],
                true,
                vec!["second".to_owned(), short.clone(), "web".to_owned()]
            )
        );
        let back = sent.iter().find(|u| u.0 == bridge_of("back6")).unwrap();
        assert_eq!(
            (back.1, back.2.is_some(), back.3, back.4.clone()),
            (
                [10, 98, 1, 5],
                true,
                false,
                vec!["second".to_owned(), short, "api".to_owned()]
            )
        );
        done(engine, dir);
    }

    /// On its first network a rename names the container as its start did:
    /// its name, aliases and hostname (its short ID when it has none). The
    /// default bridge has no embedded DNS and gets nothing.
    #[test]
    fn a_rename_names_the_first_network_with_aliases_and_hostname() {
        let (engine, id, dir) = engine("rename-first", &[("front", false)]);
        let short = engine.lock().containers[&id].short_id().to_owned();
        let bridge = engine.lock_networks().find("front").unwrap().bridge.clone();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.pid = 4242;
            c.status = Status::Running;
            c.ip = Some([10, 98, 0, 7]);
            c.spec.network_mode = "front".into();
            c.spec.aliases = vec!["db".into()];
        }
        engine.rename(&id, "first").unwrap();
        assert_eq!(
            engine.dns_names_after_rename(&id),
            [(
                bridge.clone(),
                [10, 98, 0, 7],
                None,
                true,
                vec!["first".to_owned(), short, "db".to_owned()]
            )]
        );
        engine.lock().containers.get_mut(&id).unwrap().spec.hostname = "box".into();
        engine.rename(&id, "second").unwrap();
        assert_eq!(
            engine.dns_names_after_rename(&id),
            [(
                bridge,
                [10, 98, 0, 7],
                None,
                true,
                vec!["second".to_owned(), "box".to_owned(), "db".to_owned()]
            )]
        );
        engine
            .lock()
            .containers
            .get_mut(&id)
            .unwrap()
            .spec
            .network_mode = "bridge".into();
        assert!(
            engine.dns_names_after_rename(&id).is_empty(),
            "nothing for the default bridge"
        );
        done(engine, dir);
    }

    /// The names sent with a rename are each there once, and never more than
    /// the guest takes in one frame: the container's own name stays first.
    #[test]
    fn a_renames_names_are_deduplicated_and_bounded() {
        let mut names = vec![
            "web".to_owned(),
            "abc123".to_owned(),
            "WEB".to_owned(),
            String::new(),
        ];
        names.extend((0..400).map(|i| format!("alias{}", i % 300)));
        let sent = super::rename_names(names);
        assert_eq!(sent.len(), kiri_proto::MAX_DNS_NAMES);
        assert_eq!(sent[..3], ["web", "abc123", "alias0"]);
        let unique: std::collections::HashSet<_> =
            sent.iter().map(|n| n.to_ascii_lowercase()).collect();
        assert_eq!(unique.len(), sent.len());
        let (engine, id, dir) = engine("rename-many", &[("front", false)]);
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.pid = 4242;
            c.status = Status::Running;
            c.ip = Some([10, 98, 0, 8]);
            c.spec.network_mode = "front".into();
            c.spec.aliases = (0..300).map(|i| format!("a{i}")).collect();
        }
        engine.rename(&id, "many").unwrap();
        let sent = engine.dns_names_after_rename(&id);
        assert_eq!(sent[0].4.len(), kiri_proto::MAX_DNS_NAMES);
        assert_eq!(sent[0].4[0], "many");
        let short = engine.lock().containers[&id].short_id().to_owned();
        assert_eq!(sent[0].4[1], short, "the hostname survives the cap");
        // The frame the guest gets decodes.
        let mut buf = Vec::new();
        kiri_proto::encode_dns_rename(
            &mut buf, &id, &sent[0].0, sent[0].1, sent[0].2, sent[0].3, &sent[0].4,
        );
        assert!(kiri_proto::decode(&buf).is_ok());
        done(engine, dir);
    }

    /// A rename waits for the container's lifecycle lock, which a start holds
    /// from reading the name until its pid is set (and a stop, kill or
    /// remove holds too): a start never registers the name a rename replaced.
    #[test]
    fn a_rename_waits_for_a_start_or_stop_under_way() {
        let (engine, id, dir) = engine("order-life", &[]);
        let lifecycle = engine.lifecycle(&id).unwrap();
        let held = lifecycle.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let (e2, id2) = (engine.clone(), id.clone());
        let t = std::thread::spawn(move || {
            e2.rename(&id2, "later").unwrap();
            tx.send(()).unwrap();
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "renamed while a start held the lifecycle"
        );
        assert_eq!(engine.lock().containers[&id].name, "probe");
        drop(held);
        rx.recv_timeout(Duration::from_secs(5))
            .expect("renamed once the start was done");
        t.join().unwrap();
        assert_eq!(engine.lock().containers[&id].name, "later");
        done(engine, dir);
    }

    /// A rename waits for a change of the same container's guest names under
    /// way (a network joined or left), and for a start: it is never told to
    /// the guest in the middle of one, or over it.
    #[test]
    fn a_rename_waits_for_the_names_change_under_way() {
        let (engine, id, dir) = engine("order", &[]);
        let sync = engine.names_sync(&id).unwrap();
        let held = sync.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let (e2, id2) = (engine.clone(), id.clone());
        let t = std::thread::spawn(move || {
            e2.rename(&id2, "later").unwrap();
            tx.send(()).unwrap();
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "renamed while a names change held the order"
        );
        assert_eq!(engine.lock().containers[&id].name, "probe");
        drop(held);
        rx.recv_timeout(Duration::from_secs(5))
            .expect("renamed once the change was done");
        t.join().unwrap();
        assert_eq!(engine.lock().containers[&id].name, "later");
        done(engine, dir);
    }

    /// A container name starts with a letter or digit, as Docker's does.
    #[test]
    fn a_container_name_starts_with_a_letter_or_digit() {
        for ok in ["a", "db", "0db", "my_db-1.x", "DB"] {
            assert!(valid_container_name(ok), "{ok}");
        }
        for bad in ["", ".db", "-db", "_db", "d b", "d/b", "dé"] {
            assert!(!valid_container_name(bad), "{bad}");
        }
        let (engine, id, dir) = engine("badname", &[]);
        assert!(matches!(
            engine.rename(&id, "_x"),
            Err(Error::BadRequest(_))
        ));
        done(engine, dir);
    }

    /// The .NET Aspire sequence: created on bridge, connected to a session
    /// network, disconnected from bridge. The session network becomes its
    /// first, with its own aliases, and the record on disk agrees.
    #[test]
    fn leaving_the_first_network_makes_the_other_one_first() {
        let (engine, id, dir) = engine("one", &[("probe-net", false)]);
        connect(&engine, "probe-net", &id, &["web"], "");
        let (_, events) = engine.subscribe();
        engine.disconnect("bridge", &id).unwrap();
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "probe-net");
        assert_eq!(s.aliases, ["web"]);
        assert!(s.extra_networks.is_empty(), "{:?}", s.extra_networks);
        assert!(!s.left_all_networks);
        let sent: Vec<_> = events
            .try_iter()
            .filter(|e| e["Type"] == "network")
            .map(|e| {
                (
                    e["Action"].as_str().unwrap().to_owned(),
                    e["Actor"]["Attributes"]["name"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                )
            })
            .collect();
        assert_eq!(sent, [("disconnect".to_owned(), "bridge".to_owned())]);
        let saved: Vec<Saved> =
            serde_json::from_slice(&std::fs::read(&engine.records).unwrap()).unwrap();
        assert_eq!(
            saved.iter().find(|c| c.id == id).unwrap().spec.network_mode,
            "probe-net"
        );
        // It is no longer on bridge.
        assert!(matches!(
            engine.disconnect("bridge", &id),
            Err(Error::NotFound(_))
        ));
        done(engine, dir);
    }

    /// With two others, the next first is the first network in attachment order
    /// that reaches outside (not `internal`), falling back to the first
    /// attached internal network when none reaches outside. The others stay as
    /// extra networks with their settings.
    #[test]
    fn with_two_others_the_first_attached_that_reaches_outside_takes_its_place() {
        let (engine, id, dir) = engine("two", &[("alpha", true), ("zeta", false), ("beta", false)]);
        connect(&engine, "alpha", &id, &["a"], "");
        connect(&engine, "zeta", &id, &["z"], "10.98.1.7");
        connect(&engine, "beta", &id, &["b"], "10.98.2.9");
        engine.disconnect("bridge", &id).unwrap();
        let s = spec(&engine, &id);
        assert_eq!(
            s.network_mode, "zeta",
            "alpha is internal; zeta was attached before beta"
        );
        assert_eq!(
            (s.aliases.as_slice(), s.ipv4_address.as_str()),
            (&["z".to_owned()][..], "10.98.1.7")
        );
        assert_eq!(
            s.extra_networks
                .iter()
                .map(|x| (x.name.as_str(), x.ipv4_address.as_str()))
                .collect::<Vec<_>>(),
            [("alpha", ""), ("beta", "10.98.2.9")]
        );
        // Leaving that one too: beta reaches outside, alpha does not.
        engine.disconnect("zeta", &id).unwrap();
        assert_eq!(spec(&engine, &id).network_mode, "beta");
        engine.disconnect("beta", &id).unwrap();
        assert_eq!(
            spec(&engine, &id).network_mode,
            "alpha",
            "an internal network when it is the only one left"
        );
        done(engine, dir);
    }

    /// Leaving the only network leaves none, as `--network none`: inspect
    /// shows no networks, a start gives it no network, and it can be
    /// connected again, to what then becomes its first network.
    #[test]
    fn leaving_the_only_network_leaves_none_and_it_can_join_again() {
        let (engine, id, dir) = engine("only", &[("probe-net", false)]);
        engine.disconnect("bridge", &id).unwrap();
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "none");
        assert!(s.left_all_networks && s.extra_networks.is_empty());
        assert!(matches!(
            engine.disconnect("bridge", &id),
            Err(Error::NotFound(_))
        ));
        assert!(
            matches!(engine.disconnect("none", &id), Err(Error::NotFound(_))),
            "it is on no network, not on none"
        );
        connect(&engine, "probe-net", &id, &["web"], "10.98.0.5");
        let s = spec(&engine, &id);
        assert_eq!(
            (
                s.network_mode.as_str(),
                s.ipv4_address.as_str(),
                s.aliases.as_slice()
            ),
            ("probe-net", "10.98.0.5", &["web".to_owned()][..])
        );
        assert!(!s.left_all_networks && s.extra_networks.is_empty());
        // And back on the bridge it left, as an extra network.
        connect(&engine, "bridge", &id, &[], "");
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "probe-net");
        assert_eq!(
            s.extra_networks
                .iter()
                .map(|x| x.name.as_str())
                .collect::<Vec<_>>(),
            ["bridge"]
        );
        done(engine, dir);
    }

    /// `--network none` refuses connecting another network while still on
    /// `none`, allows `docker network disconnect none` (removing `none` so it
    /// can join `bridge`, a custom network, or `none` again), and `--network
    /// host` still refuses both disconnect and connect (#1084).
    #[test]
    fn a_none_container_can_disconnect_from_none_and_join_a_network() {
        let (engine, id, dir) = engine("none", &[("probe-net", false)]);
        // While on bridge, connecting `none` is refused.
        assert!(matches!(
            engine.connect(
                "none",
                &id,
                Vec::new(),
                String::new(),
                String::new(),
                String::new()
            ),
            Err(Error::BadRequest(_))
        ));
        // `--network host` still cannot be disconnected or connected.
        engine
            .lock()
            .containers
            .get_mut(&id)
            .unwrap()
            .spec
            .network_mode = "host".into();
        assert!(matches!(
            engine.disconnect("host", &id),
            Err(Error::BadRequest(_))
        ));
        assert!(matches!(
            engine.connect(
                "probe-net",
                &id,
                Vec::new(),
                String::new(),
                String::new(),
                String::new()
            ),
            Err(Error::BadRequest(_))
        ));

        // `--network none`: cannot connect while on `none`, can disconnect `none`.
        engine
            .lock()
            .containers
            .get_mut(&id)
            .unwrap()
            .spec
            .network_mode = "none".into();
        assert!(matches!(
            engine.connect(
                "probe-net",
                &id,
                Vec::new(),
                String::new(),
                String::new(),
                String::new()
            ),
            Err(Error::BadRequest(_))
        ));
        assert!(matches!(
            engine.connect(
                "bridge",
                &id,
                Vec::new(),
                String::new(),
                String::new(),
                String::new()
            ),
            Err(Error::BadRequest(_))
        ));
        assert!(matches!(
            engine.connect(
                "none",
                &id,
                Vec::new(),
                String::new(),
                String::new(),
                String::new()
            ),
            Err(Error::Conflict(_))
        ));

        engine.disconnect("none", &id).unwrap();
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "none");
        assert!(s.left_all_networks);
        // Disconnecting `none` a second time fails with NotFound.
        assert!(matches!(
            engine.disconnect("none", &id),
            Err(Error::NotFound(_))
        ));

        // With 0 networks attached, `connect none` re-attaches `none` (and blocks other connects again),
        // unless a static IP/MAC is requested on `none`.
        assert!(matches!(
            engine.connect(
                "none",
                &id,
                Vec::new(),
                "10.98.0.5".into(),
                String::new(),
                String::new()
            ),
            Err(Error::BadRequest(_))
        ));
        engine
            .connect(
                "none",
                &id,
                Vec::new(),
                String::new(),
                String::new(),
                String::new(),
            )
            .unwrap();
        assert!(!spec(&engine, &id).left_all_networks);
        assert!(matches!(
            engine.connect(
                "probe-net",
                &id,
                Vec::new(),
                String::new(),
                String::new(),
                String::new()
            ),
            Err(Error::BadRequest(_))
        ));

        // Disconnect `none` again (including when running) and connect a custom network + bridge.
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        engine.disconnect("none", &id).unwrap();
        assert!(spec(&engine, &id).left_all_networks);
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Created;
        connect(&engine, "probe-net", &id, &["app"], "10.98.0.9");
        let s = spec(&engine, &id);
        assert_eq!(
            (
                s.network_mode.as_str(),
                s.ipv4_address.as_str(),
                s.aliases.as_slice()
            ),
            ("probe-net", "10.98.0.9", &["app".to_owned()][..])
        );
        assert!(!s.left_all_networks && s.extra_networks.is_empty());
        connect(&engine, "bridge", &id, &[], "");
        assert_eq!(
            spec(&engine, &id)
                .extra_networks
                .iter()
                .map(|x| x.name.as_str())
                .collect::<Vec<_>>(),
            ["bridge"]
        );
        done(engine, dir);
    }

    #[test]
    fn ipc_container_requires_a_running_shareable_donor() {
        let (engine, donor, dir) = engine("ipc-donor", &[]);
        let image = kiri_image::Image {
            mirror: None,
            name: "test:1".into(),
            digest: "sha256:0123".into(),
            index_digest: None,
            config_digest: "sha256:0123".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let child_spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:1", "image_id": "sha256:0123", "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let child = engine
            .create(Some("ipc-child".into()), child_spec, &image)
            .unwrap();

        // Joining own IPC is refused.
        assert!(
            matches!(engine.ipc_container(&child, &child), Err(Error::BadRequest(m)) if m == "cannot join own IPC")
        );
        // Stopped donor is a 409 Conflict.
        assert!(
            matches!(engine.ipc_container(&child, &donor), Err(Error::Conflict(m)) if m.starts_with("cannot join IPC of a non running container:"))
        );
        // Running private donor is refused with Docker's shareable hint.
        engine.lock().containers.get_mut(&donor).unwrap().status = Status::Running;
        assert!(
            matches!(engine.ipc_container(&child, &donor), Err(Error::BadRequest(m)) if m.contains("non-shareable IPC"))
        );
        // Running shareable donor resolves to its full ID by name or short ID.
        engine
            .lock()
            .containers
            .get_mut(&donor)
            .unwrap()
            .spec
            .host_opts = serde_json::json!({"IpcMode": "shareable"});
        assert_eq!(engine.ipc_container(&child, "probe").unwrap(), donor);
        assert_eq!(engine.ipc_container(&child, &donor[..12]).unwrap(), donor);
        done(engine, dir);
    }

    /// A fixed `--ip`, `--ip6` and `--mac-address` belong to the network
    /// they were given for: none of them follows the container to the
    /// next one, the address is no longer kept free for it, and an address
    /// a run left behind goes back to the pool, so the network can go.
    #[test]
    fn a_fixed_address_on_the_left_network_is_released_and_not_carried_over() {
        let (engine, id, dir) = engine("fixed", &[("left", false), ("kept", false)]);
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.spec.network_mode = "left".into();
            c.spec.ipv4_address = "10.98.0.50".into();
            c.spec.ipv6_address = "fd00::50".into();
            c.spec.mac_address = "02:42:0a:62:00:32".into();
            c.spec.aliases = vec!["old".into()];
            // As if a run had not handed it back.
            c.ip = Some([10, 98, 0, 50]);
        }
        engine
            .lock_networks()
            .reserve("left", [10, 98, 0, 50])
            .unwrap();
        assert_eq!(engine.wanted_addresses("left"), [[10, 98, 0, 50]]);
        connect(&engine, "kept", &id, &[], "");
        engine.disconnect("left", &id).unwrap();
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "kept");
        assert_eq!(
            (
                s.ipv4_address.as_str(),
                s.ipv6_address.as_str(),
                s.mac_address.as_str()
            ),
            ("", "", "")
        );
        assert!(s.aliases.is_empty());
        assert!(engine.wanted_addresses("left").is_empty());
        assert!(engine.wanted_addresses("kept").is_empty());
        assert_eq!(engine.lock().containers[&id].ip, None);
        engine
            .lock_networks()
            .reserve("left", [10, 98, 0, 50])
            .expect("the address went back to the pool");
        engine.lock_networks().release("left", [10, 98, 0, 50]);
        engine
            .lock_networks()
            .remove("left")
            .expect("the left network can be removed");
        done(engine, dir);
    }

    /// Reconnecting to the network it left puts it back as an extra
    /// network: the one that took its place stays first.
    #[test]
    fn reconnecting_to_the_left_network() {
        let (engine, id, dir) = engine("again", &[("probe-net", false)]);
        connect(&engine, "probe-net", &id, &[], "");
        engine.disconnect("bridge", &id).unwrap();
        connect(&engine, "bridge", &id, &[], "");
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "probe-net");
        assert_eq!(
            s.extra_networks
                .iter()
                .map(|x| x.name.as_str())
                .collect::<Vec<_>>(),
            ["bridge"]
        );
        assert!(matches!(
            engine.connect(
                "bridge",
                &id,
                Vec::new(),
                String::new(),
                String::new(),
                String::new()
            ),
            Err(Error::Conflict(_))
        ));
        done(engine, dir);
    }

    /// Disconnecting the first network on a running container removes it,
    /// promotes the surviving secondary network's runtime attachment (`ip`,
    /// `ip6`, `first_if`), and releases the left network's address.
    #[test]
    fn running_disconnect_from_first_network_promotes_secondary() {
        let (engine, id, dir) = engine("running-promote", &[("probe-net", false)]);
        let bridge_ip = engine
            .lock_networks()
            .allocate_avoiding("bridge", &[])
            .unwrap();
        let probe_ip = engine
            .lock_networks()
            .reserve("probe-net", [10, 98, 0, 20])
            .map(|()| [10, 98, 0, 20])
            .unwrap();
        connect(&engine, "probe-net", &id, &["web"], "");
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.ip = Some(bridge_ip);
            c.first_if = Some(0);
            c.extra_ips.push(("probe-net".into(), probe_ip));
            c.extra_ifs.push(("probe-net".into(), 1));
        }
        engine.disconnect("bridge", &id).unwrap();
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert_eq!(c.spec.network_mode, "probe-net");
            assert_eq!(c.spec.aliases, ["web"]);
            assert!(!c.spec.left_all_networks);
            assert!(c.spec.extra_networks.is_empty());
            assert_eq!(c.ip, Some(probe_ip));
            assert_eq!(c.first_if, Some(1));
            assert!(c.extra_ips.is_empty());
            assert!(c.extra_ifs.is_empty());
            assert_eq!(super::free_eth(c, 0), Some(0), "eth0 was freed");
            assert_eq!(
                super::free_eth(c, 1),
                Some(2),
                "eth1 stays in use by probe-net"
            );
        }
        assert_eq!(
            engine.lock_networks().allocate_avoiding("bridge", &[]),
            Some(bridge_ip),
            "left IP returned to pool"
        );
        engine.lock_networks().release("bridge", bridge_ip);
        // Leaving the promoted last network leaves no network at all.
        engine.disconnect("probe-net", &id).unwrap();
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert!(c.spec.left_all_networks);
            assert_eq!(c.spec.network_mode, "none");
            assert_eq!(c.ip, None);
            assert_eq!(c.first_if, None);
            assert_eq!(super::free_eth(c, 0), Some(0));
        }
        engine
            .lock_networks()
            .reserve("probe-net", probe_ip)
            .expect("promoted IP returned to pool");
        engine.lock_networks().release("probe-net", probe_ip);
        done(engine, dir);
    }

    /// Every interface number taken (as a damaged `containers.json` could
    /// claim): connecting reports a Conflict instead of scanning (or hanging,
    /// before the bound) for a free one under the engine lock.
    #[test]
    fn connecting_with_every_interface_taken_is_a_conflict_not_a_hang() {
        let (engine, id, dir) = engine("eths-exhaust", &[("x", false)]);
        connect(&engine, "x", &id, &["web"], "");
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.first_if = Some(0);
            c.extra_ifs = (1..=MAX_ETH_IFS).map(|n| (format!("n{n}"), n)).collect();
            assert_eq!(super::free_eth(c, 0), None);
            assert_eq!(super::free_eth(c, 1), None);
        }
        let ipam =
            parse_ipam(&serde_json::json!({"Config": [{"Subnet": "10.98.9.0/24"}]})).unwrap();
        engine
            .lock_networks()
            .create(
                "y",
                Settings {
                    ipam,
                    ..Default::default()
                },
            )
            .unwrap();
        let e = engine
            .connect(
                "y",
                &id,
                Vec::new(),
                String::new(),
                String::new(),
                String::new(),
            )
            .unwrap_err();
        let Error::Conflict(m) = &e else {
            panic!("a Conflict was expected, got {e:?}")
        };
        assert!(m.contains("no free interface number"), "got {e:?}");
        done(engine, dir);
    }

    /// With three external networks attached in order (`a` on eth0, `zeta` on
    /// eth1, `beta` on eth2), disconnecting `a` promotes `zeta` (eth1, its IP
    /// and gateway) rather than sorting `beta` ahead of `zeta`, matching
    /// `kiri-init`'s `route_holders` and a subsequent `stop`/`start`.
    #[test]
    fn running_disconnect_with_three_networks_promotes_first_attached_ip_gateway_and_interface() {
        let (engine, id, dir) = engine(
            "three-promote",
            &[("a", false), ("zeta", false), ("beta", false)],
        );
        let a_ip = [10, 98, 0, 10];
        let zeta_ip = [10, 98, 1, 20];
        let beta_ip = [10, 98, 2, 30];
        engine.lock_networks().reserve("a", a_ip).unwrap();
        engine.lock_networks().reserve("zeta", zeta_ip).unwrap();
        engine.lock_networks().reserve("beta", beta_ip).unwrap();
        connect(&engine, "a", &id, &["a-alias"], "");
        engine.disconnect("bridge", &id).unwrap();
        connect(&engine, "zeta", &id, &["z-alias"], "");
        connect(&engine, "beta", &id, &["b-alias"], "");
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.ip = Some(a_ip);
            c.first_if = Some(0);
            c.extra_ips = vec![("zeta".into(), zeta_ip), ("beta".into(), beta_ip)];
            c.extra_ifs = vec![("zeta".into(), 1), ("beta".into(), 2)];
        }
        engine.disconnect("a", &id).unwrap();
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert_eq!(c.spec.network_mode, "zeta");
            assert_eq!(c.spec.aliases, ["z-alias"]);
            assert_eq!(c.ip, Some(zeta_ip));
            assert_eq!(
                c.first_if,
                Some(1),
                "eth1 matches kiri-init's promoted route holder"
            );
            assert_eq!(
                c.spec
                    .extra_networks
                    .iter()
                    .map(|x| x.name.as_str())
                    .collect::<Vec<_>>(),
                ["beta"]
            );
            assert_eq!(c.extra_ips, [("beta".to_owned(), beta_ip)]);
            assert_eq!(c.extra_ifs, [("beta".to_owned(), 2)]);
        }
        assert_eq!(
            engine.lock_networks().find("zeta").unwrap().gateway,
            [10, 98, 1, 1]
        );

        engine.disconnect("zeta", &id).unwrap();
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert_eq!(c.spec.network_mode, "beta");
            assert_eq!(c.spec.aliases, ["b-alias"]);
            assert_eq!(c.ip, Some(beta_ip));
            assert_eq!(c.first_if, Some(2));
            assert!(c.spec.extra_networks.is_empty());
            assert!(c.extra_ips.is_empty());
            assert!(c.extra_ifs.is_empty());
        }
        assert_eq!(
            engine.lock_networks().find("beta").unwrap().gateway,
            [10, 98, 2, 1]
        );
        done(engine, dir);
    }

    #[test]
    fn rebind_bindings_preserves_ephemeral_host_ports() {
        let bindings = vec![
            super::super::ports::Binding {
                container_port: 80,
                proto: "tcp".into(),
                host_ip: String::new(),
                host_port: 0,
            },
            super::super::ports::Binding {
                container_port: 443,
                proto: "tcp".into(),
                host_ip: "127.0.0.1".into(),
                host_port: 8443,
            },
        ];
        let bound = vec![
            (bindings[0].clone(), "0.0.0.0".into(), 49152),
            (bindings[0].clone(), "::".into(), 49152),
            (bindings[1].clone(), "127.0.0.1".into(), 8443),
        ];
        let rebound = super::rebind_bindings(&bindings, &bound);
        assert_eq!(rebound.len(), 2);
        assert_eq!(rebound[0].host_port, 49152);
        assert_eq!(rebound[1].host_port, 8443);
    }

    #[test]
    fn rebind_bindings_keeps_fixed_and_ephemeral_ports_across_repeat_moves() {
        let dynamic = super::super::ports::Binding {
            container_port: 80,
            proto: "tcp".into(),
            host_ip: String::new(),
            host_port: 0,
        };
        let fixed = super::super::ports::Binding {
            host_port: 8080,
            ..dynamic.clone()
        };
        let spec = [fixed.clone(), dynamic.clone()];
        let initial = [
            (fixed.clone(), "127.0.0.1".into(), 8080),
            (dynamic.clone(), "127.0.0.1".into(), 49152),
        ];
        let first = super::rebind_bindings(&spec, &initial);
        assert_eq!(first[0], fixed);
        assert_eq!(first[1].host_port, 49152);
        assert_eq!(first[1].host_ip, "", "the network default still applies");

        let mut promoted = [
            (first[0].clone(), "127.0.0.2".into(), 8080),
            (first[1].clone(), "127.0.0.2".into(), 49152),
        ];
        super::restore_binding_host_ports(&spec, &first, &mut promoted);
        assert_eq!(
            promoted,
            [
                (fixed, String::from("127.0.0.2"), 8080),
                (dynamic, String::from("127.0.0.2"), 49152)
            ]
        );
        assert_eq!(super::rebind_bindings(&spec, &promoted), first);
    }

    #[test]
    fn bridge_host_binding_is_read_only_when_a_binding_needs_it() {
        let b = |ip: &str| super::super::ports::Binding {
            container_port: 80,
            proto: "tcp".into(),
            host_ip: ip.into(),
            host_port: 8080,
        };
        let mut net: super::super::network::Network = serde_json::from_value(serde_json::json!({
            "id": "x", "name": "lo", "driver": "bridge", "bridge": "kiri1", "subnet": [10, 9, 0, 0], "prefix": 24, "gateway": [10, 9, 0, 1], "created_ns": 0,
            "options": {super::super::network::HOST_BINDING_OPT: "127.0.0.1"}
        }))
        .unwrap();
        let lo = Some("127.0.0.1".parse().unwrap());
        assert_eq!(super::bridge_host_binding(Some(&net), &[b("")]), Ok(lo));
        assert_eq!(
            super::bridge_host_binding(Some(&net), &[b("0.0.0.0")]),
            Ok(None)
        );
        assert_eq!(super::bridge_host_binding(None, &[b("")]), Ok(None));
        net.options[super::super::network::HOST_BINDING_OPT] = "".into();
        assert_eq!(
            super::bridge_host_binding(Some(&net), &[b("")]),
            Ok(None),
            "empty host_binding_ipv4 is unset"
        );
        net.options[super::super::network::HOST_BINDING_OPT] = "nope".into();
        assert!(super::bridge_host_binding(Some(&net), &[b("")]).is_err());
        assert_eq!(
            super::bridge_host_binding(Some(&net), &[b("10.0.0.1")]),
            Ok(None),
            "unused, so not in the way"
        );
        net.driver = "host".into();
        assert_eq!(super::bridge_host_binding(Some(&net), &[b("")]), Ok(None));
    }

    #[test]
    fn port_forward_target_skips_host_network_only_on_linux() {
        // On Linux (host_shares_netns = true), --network host shares the daemon's
        // own network namespace, so published PortBindings are not bound by the
        // host relay (#764); on macOS (host_shares_netns = false), --network host
        // runs inside the Linux VM's netns so the Mac relay forwards to 127.0.0.1 (#732).
        assert_eq!(super::port_forward_target("host", None, true), None);
        assert_eq!(super::port_forward_target("host", Some([0; 4]), true), None);
        assert_eq!(
            super::port_forward_target("host", None, false),
            Some([127, 0, 0, 1])
        );
        assert_eq!(
            super::port_forward_target("host", Some([0; 4]), false),
            Some([127, 0, 0, 1])
        );

        // Bridge and user networks forward to their assigned IPv4 on both platforms.
        for linux in [false, true] {
            assert_eq!(
                super::port_forward_target("bridge", Some([172, 17, 0, 2]), linux),
                Some([172, 17, 0, 2])
            );
            assert_eq!(
                super::port_forward_target("app-net", Some([10, 88, 0, 3]), linux),
                Some([10, 88, 0, 3])
            );
            assert_eq!(super::port_forward_target("bridge", None, linux), None);
            assert_eq!(
                super::port_forward_target("bridge", Some([0; 4]), linux),
                None
            );
            assert_eq!(
                super::port_forward_target("none", Some([172, 17, 0, 2]), linux),
                None
            );
            assert_eq!(
                super::port_forward_target("container:abc", Some([172, 17, 0, 2]), linux),
                None
            );
        }
    }

    /// Records saved before a container could leave all its networks load,
    /// as on a network.
    #[test]
    fn old_records_load() {
        let s: Spec = serde_json::from_value(serde_json::json!({
            "image": "alpine", "image_id": "sha256:x", "entrypoint": [], "cmd": ["sh"], "env": [], "cwd": "", "user": "",
            "auto_remove": false, "network_mode": "bridge", "labels": {},
        }))
        .unwrap();
        assert!(!s.left_all_networks);
    }
}

#[cfg(test)]
mod layer_gc_tests {
    use super::*;

    fn hex_digest(c: &str) -> String {
        format!("sha256:{}", c.repeat(64))
    }

    fn test_image(name: &str, cfg: &str, layers: &[&str]) -> Image {
        Image {
            mirror: None,
            name: name.into(),
            digest: hex_digest(cfg),
            index_digest: None,
            config_digest: hex_digest(cfg),
            layers: layers
                .iter()
                .map(|d| kiri_image::Layer {
                    digest: (*d).into(),
                    size: 1024,
                    media_type: "application/vnd.oci.image.layer.v1.tar".into(),
                })
                .collect(),
            size: layers.len() as u64 * 1024,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        }
    }

    fn insert_container(
        engine: &Engine,
        id: &str,
        image_id: &str,
        layers: Vec<String>,
        status: Status,
    ) {
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "demo:1", "image_id": image_id, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
        }))
        .unwrap();
        let mut st = engine.lock();
        st.containers.insert(
            id.into(),
            Container {
                lifecycle: Arc::new(Mutex::new(0)),
                names_sync: Arc::default(),
                start_gate: Arc::default(),
                id: id.into(),
                name: format!("c-{id}"),
                layers,
                spec,
                created: SystemTime::now(),
                status,
                started: None,
                finished: None,
                exit_code: 0,
                oom_killed: false,
                vm_stopped: false,
                stopped_by_user: false,
                restart_count: 0,
                restart_pending: false,
                exits: 0,
                size: None,
                ip: None,
                pid: 0,
                forwards: None,
                live: false,
                early_input: Vec::new(),
                early_close: false,
                start_owed: false,
                paused: false,
                extra_ips: Vec::new(),
                first_if: None,
                extra_ifs: Vec::new(),
                ip6: None,
                extra_ip6s: Vec::new(),
                log: Arc::new(Mutex::new(super::super::logfile::Log::new(
                    super::super::logfile::dir(engine.store.root(), id),
                    &Default::default(),
                ))),
                attached: Vec::new(),
                bounded_attached: Vec::new(),
                checkpoint_gate: None,
                checkpoint_attach_activity: Arc::default(),
                restore: None,
            },
        );
    }

    /// Live layer GC keeps layers referenced by remaining images, running
    /// containers, stopped containers and in-flight creates, while dropping
    /// layers only a removed or overwritten image used (#722).
    #[test]
    fn retained_layers_keeps_images_containers_and_in_flight_pins() {
        let root = std::env::temp_dir().join(format!("kiri-layer-gc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = boot_without_vm(&root);

        let (shared, only_a, only_b, stopped_l, running_l, inflight_l) = (
            hex_digest("1"),
            hex_digest("2"),
            hex_digest("3"),
            hex_digest("4"),
            hex_digest("5"),
            hex_digest("6"),
        );
        engine
            .store
            .put_image(test_image("a:1", "a", &[&shared, &only_a]))
            .unwrap();
        engine
            .store
            .put_image(test_image("b:1", "b", &[&shared, &only_b]))
            .unwrap();
        insert_container(
            &engine,
            "stopped1",
            &hex_digest("c"),
            vec![stopped_l.clone()],
            Status::Exited,
        );
        insert_container(
            &engine,
            "running1",
            &hex_digest("d"),
            vec![running_l.clone()],
            Status::Running,
        );

        // Removing a:1 drops only_a, while shared stays for b:1 and container layers stay.
        engine.store.remove_image("a:1").unwrap();
        let mut sent = Vec::new();
        engine
            .prune_layers_with(|keep| {
                sent = keep.to_vec();
                Ok(())
            })
            .unwrap();
        let mut want = vec![
            shared.clone(),
            only_b.clone(),
            stopped_l.clone(),
            running_l.clone(),
        ];
        want.sort();
        assert_eq!(sent, want);

        // An in-flight create pins its layers across prune_layers even if the
        // image disappears before the container is inserted, and overlapping
        // pins are reference-counted.
        let p1 = engine.pin_layers([inflight_l.as_str()]);
        let p2 = engine.pin_layers([inflight_l.as_str()]);
        assert!(engine.retained_layers().unwrap().contains(&inflight_l));
        drop(p1);
        assert!(
            engine.retained_layers().unwrap().contains(&inflight_l),
            "second pin still holds it"
        );
        drop(p2);
        assert!(
            !engine.retained_layers().unwrap().contains(&inflight_l),
            "gone once last pin drops"
        );

        // has_unlisted_layer detects when removing a container frees a layer
        // whose image was already overwritten or removed, and stays false for
        // layers still in store.images().
        assert!(!engine.has_unlisted_layer(&[shared.clone(), only_b.clone()]));
        assert!(engine.has_unlisted_layer(&[shared.clone(), stopped_l.clone()]));

        // Removing the stopped container drops stopped_l from the retained set.
        engine.remove("stopped1", false, false).unwrap();
        assert!(!engine.retained_layers().unwrap().contains(&stopped_l));
        assert!(engine.retained_layers().unwrap().contains(&running_l));

        // Overwriting b:1 drops only_b immediately from the retained set.
        let fresh = hex_digest("7");
        engine
            .store
            .put_image(test_image("b:1", "e", &[&shared, &fresh]))
            .unwrap();
        let kept = engine.retained_layers().unwrap();
        assert!(!kept.contains(&only_b));
        assert!(kept.contains(&shared) && kept.contains(&fresh) && kept.contains(&running_l));

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Neither live GC nor boot-time GC deletes any layer while either
    /// `containers.json` or `images.json` has a `.corrupt-*` copy (#440, #722).
    #[test]
    fn prune_layers_skips_when_records_or_images_are_damaged() {
        let root =
            std::env::temp_dir().join(format!("kiri-layer-gc-damaged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("containers.json.corrupt-1-0"), b"[").unwrap();
        let engine = boot_without_vm(&root);
        assert!(
            engine.retained_layers().is_none(),
            "damaged containers.json must keep every layer"
        );
        let mut called = false;
        engine
            .prune_layers_with(|_| {
                called = true;
                Ok(())
            })
            .unwrap();
        assert!(!called);
        drop(engine);
        let _ = std::fs::remove_dir_all(&root);

        let root2 =
            std::env::temp_dir().join(format!("kiri-layer-gc-imgdmg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root2);
        std::fs::create_dir_all(&root2).unwrap();
        std::fs::write(root2.join("images.json.corrupt-1-0"), b"[").unwrap();
        let engine2 = boot_without_vm(&root2);
        assert!(
            engine2.retained_layers().is_none(),
            "damaged images.json must keep every layer"
        );
        let mut called2 = false;
        engine2
            .prune_layers_with(|_| {
                called2 = true;
                Ok(())
            })
            .unwrap();
        assert!(!called2);
        drop(engine2);
        let _ = std::fs::remove_dir_all(&root2);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod cpu_tests {
    /// The CPUs `Cpus_allowed_list` of /proc/self/status lists.
    fn allowed() -> usize {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let list = status
            .lines()
            .find_map(|l| l.strip_prefix("Cpus_allowed_list:"))
            .unwrap()
            .trim()
            .to_owned();
        list.split(',')
            .map(|r| match r.split_once('-') {
                Some((a, b)) => b.parse::<usize>().unwrap() - a.parse::<usize>().unwrap() + 1,
                None => 1,
            })
            .sum()
    }

    /// On Linux there is no VM: `docker info`'s NCPU is the CPUs the engine
    /// may run on, as dockerd counts them (Go's runtime.NumCPU, the affinity
    /// mask), not the Mac VM's default of 2.
    #[test]
    fn on_linux_the_engine_has_the_cpus_it_may_run_on() {
        assert_eq!(super::vm_cpus(), allowed());
    }
}

#[cfg(test)]
mod exit_log_tests {
    use super::*;

    fn engine_with_container(name: &str) -> (Arc<Engine>, String, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kiri-exit-log-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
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
        let id = engine.create(Some(name.into()), spec, &image).unwrap();
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        (engine, id, dir)
    }

    #[test]
    fn kernel_oom_logs_memory_readings_relieves_balloon_and_clears_stopping_op() {
        let (engine, id, dir) = engine_with_container("oom");
        let ceiling = engine.ceiling();
        let shrunk = ceiling / 2;
        *engine
            .memory_target
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = shrunk;
        // Pressure carries MemAvailable (KiB) and PSI full avg10.
        engine.on_event(Event::Pressure {
            mem_available_kib: 64 * 1024,
            mem_stall: 842,
        });
        assert_eq!(
            engine
                .mem_available_kib
                .load(std::sync::atomic::Ordering::Relaxed),
            64 * 1024
        );
        assert_eq!(
            engine
                .memory_stall
                .load(std::sync::atomic::Ordering::Relaxed),
            842
        );
        // Set target below ceiling again so we directly verify `relieve_memory` on OOM.
        *engine
            .memory_target
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = shrunk;
        // Even if a stopping op was recorded earlier, kernel OOM wins and still
        // consumes the stale op entry.
        {
            let _op = crate::diag::enter_op("restartvm-1234".into());
            engine.note_stopping_op(&[id.as_str()]);
        }
        let expected_balloon = cfg!(target_os = "macos").then_some((ceiling >> 20, ceiling >> 20));
        assert_eq!(
            engine.classify_exit(&id, "oom", 137, true),
            Some(ExitLog::MemoryKill {
                name: "oom".into(),
                exit_code: 137,
                mem_available_mib: 64,
                psi_full_avg10: 842,
                balloon: expected_balloon,
            })
        );
        let after_target = *engine
            .memory_target
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if cfg!(target_os = "macos") {
            assert_eq!(
                after_target, ceiling,
                "macOS must deflate balloon to ceiling before reporting a memory kill"
            );
        } else {
            assert_eq!(
                after_target, shrunk,
                "non-macOS hosts have no balloon to touch"
            );
        }
        assert!(
            engine
                .stopping_ops
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty(),
            "OOM exit cleared stopping_ops"
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn op_stop_attributes_to_op_while_ordinary_sigkill_is_not_misattributed() {
        let (engine, id, dir) = engine_with_container("ops");
        // Kiri-initiated stops under `restartvm-...` and `k8s-...` attribute to that op.
        for (op, expected_kind) in [
            ("restartvm-a1b2", "restartvm"),
            ("k8s-c3d4", "k8s"),
            ("k8sset-e5f6", "k8sset"),
        ] {
            {
                let _guard = crate::diag::enter_op(op.into());
                engine.note_stopping_op(&[id.as_str()]);
            }
            assert_eq!(
                engine.classify_exit(&id, "ops", 137, false),
                Some(ExitLog::OpStop {
                    kind: expected_kind.into(),
                    name: "ops".into(),
                    exit_code: 137,
                    op: op.into()
                })
            );
            assert!(
                engine
                    .stopping_ops
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_empty()
            );
        }
        // Ordinary SIGKILL (exit 137, oom_killed = false, no op): neither OOM nor op stop.
        assert_eq!(engine.classify_exit(&id, "ops", 137, false), None);

        // A stale op from an earlier stop is cleared when a later stop arrives with no op.
        {
            let _guard = crate::diag::enter_op("restartvm-9999".into());
            engine.note_stopping_op(&[id.as_str()]);
        }
        assert!(
            engine
                .stopping_ops
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&id)
        );
        engine.note_stopping_op(&[id.as_str()]);
        assert_eq!(engine.classify_exit(&id, "ops", 137, false), None);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stopping_ops_are_cleaned_up_on_exit_destroy_and_vm_loss() {
        // 1. Real kill under an op + Event::Exited cleans up stopping_ops.
        let (engine, id, dir) = engine_with_container("cleanup-exit");
        {
            let _op = crate::diag::enter_op("k8sset-1111".into());
            engine.kill(&id, libc::SIGTERM as u32).unwrap();
        }
        assert_eq!(
            engine
                .stopping_ops
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&id)
                .map(String::as_str),
            Some("k8sset-1111")
        );
        engine.on_event(Event::Exited {
            id: &id,
            code: 143,
            oom: false,
        });
        assert!(
            engine
                .stopping_ops
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
        );

        // 2. Destroying a stopped container with a stale op cleans it up.
        {
            let _op = crate::diag::enter_op("restartvm-2222".into());
            engine.note_stopping_op(&[id.as_str()]);
        }
        assert!(
            engine
                .stopping_ops
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&id)
        );
        engine.remove(&id, false, false).unwrap();
        assert!(
            engine
                .stopping_ops
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
        );

        // 3. VM loss clears every tracked op.
        {
            let _op = crate::diag::enter_op("restartvm-3333".into());
            engine.note_stopping_op(&["orphan-a", "orphan-b"]);
        }
        assert_eq!(
            engine
                .stopping_ops
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len(),
            2
        );
        engine.on_event(Event::Lost);
        assert!(
            engine
                .stopping_ops
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod awake_hold_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn quiet_for(engine: &Engine) -> u64 {
        now_secs().saturating_sub(engine.last_activity.load(Ordering::Relaxed))
    }

    /// A native build holds the VM awake from its request to its answer,
    /// whatever it is doing (no container, exec or step running, no request
    /// for minutes, as with `kiri build -q`); the hold's end counts as
    /// activity, and with no hold left nothing keeps it awake.
    #[test]
    fn a_native_build_keeps_the_vm_awake_until_it_ends() {
        let root = std::env::temp_dir().join(format!("kiri-awake-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = boot_without_vm(&root);
        // Quiet for longer than any idle time.
        engine.last_activity.store(0, Ordering::Relaxed);
        assert!(!engine.awake_needed(&engine.lock()), "nothing runs");
        let a = engine.hold_awake();
        let b = engine.hold_awake();
        engine.last_activity.store(0, Ordering::Relaxed);
        assert!(engine.awake_needed(&engine.lock()), "two builds");
        drop(a);
        engine.last_activity.store(0, Ordering::Relaxed);
        assert!(engine.awake_needed(&engine.lock()), "one build left");
        drop(b);
        assert!(!engine.awake_needed(&engine.lock()), "no build left");
        assert!(
            quiet_for(&engine) <= 1,
            "the end of a build is activity: the idle time starts there"
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn create_keeps_the_vm_awake_until_layer_preparation_finishes() {
        use std::io::Write as _;
        use std::sync::atomic::AtomicUsize;

        let root = std::env::temp_dir().join(format!("kiri-create-awake-{}", random_hex(8)));
        let engine = boot_without_vm(&root);
        let (layer, diff_id, _pin) = engine.store.ingest_layer_pinned(&[0; 1024][..]).unwrap();
        let config = serde_json::json!({
            "architecture": "arm64",
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [diff_id]}
        });
        let mut writer = engine.store.ingest().unwrap();
        writer
            .write_all(&serde_json::to_vec(&config).unwrap())
            .unwrap();
        let (digest, _) = writer.finish().unwrap();
        let name = "test:local";
        engine
            .store
            .put_image(kiri_image::archive::from_config(
                name.into(),
                &digest,
                &config,
                vec![layer],
            ))
            .unwrap();

        let held_checks = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&held_checks);
        let calls = AtomicUsize::new(0);
        engine
            .create_layer_fixture
            .set(Box::new(move |engine| {
                // The guest still owes a result. Simulate a quiet period longer
                // than the idle timeout and sample the sleeper's decision here.
                engine.last_activity.store(0, Ordering::Relaxed);
                if engine.awake_needed(&engine.lock()) {
                    seen.fetch_add(1, Ordering::Relaxed);
                }
                if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    Ok(())
                } else {
                    Err(io::Error::other("guest could not unpack the layer"))
                }
            }))
            .ok()
            .unwrap();

        let body = serde_json::json!({"Image": name, "Cmd": ["true"], "HostConfig": {"NetworkMode": "none"}});
        let req = super::super::http::Request::internal(
            "POST",
            "/containers/create",
            &[],
            serde_json::to_vec(&body).unwrap(),
        );
        let created = super::super::api::create(&req, &engine);
        let awake_after_success = engine.awake_needed(&engine.lock());
        let failed = super::super::api::create(&req, &engine);
        let awake_after_error = engine.awake_needed(&engine.lock());
        let quiet = quiet_for(&engine);
        drop(engine);
        std::fs::remove_dir_all(root).unwrap();

        assert!(created.is_ok(), "{created:?}");
        assert!(
            matches!(failed, Err(Error::Io(err)) if err.to_string() == "guest could not unpack the layer")
        );
        assert_eq!(
            held_checks.load(Ordering::Relaxed),
            2,
            "both in-flight creates must prevent idle sleep"
        );
        assert!(
            !awake_after_success && !awake_after_error,
            "create must release the hold on both exits"
        );
        assert!(quiet <= 1, "the end of create starts the idle interval");
    }

    /// The hold goes on every way out of a build, a panic too: it is a
    /// guard, not a pair of calls.
    #[test]
    fn a_build_that_panics_lets_the_vm_sleep() {
        let root = std::env::temp_dir().join(format!("kiri-awake-panic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = boot_without_vm(&root);
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _hold = engine.hold_awake();
            assert!(engine.awake_needed(&engine.lock()));
            panic!("inline unwind");
        }));
        assert!(caught.is_err());
        assert!(
            !engine.awake_needed(&engine.lock()),
            "catch_unwind released the hold"
        );

        let e = Arc::clone(&engine);
        let r = std::thread::spawn(move || {
            let _hold = e.hold_awake();
            assert!(e.awake_needed(&e.lock()));
            panic!("a build that panics");
        })
        .join();
        assert!(r.is_err());
        assert!(
            !engine.awake_needed(&engine.lock()),
            "the hold went with the panic"
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn sibling_copy_export_commit_and_upper_streams_keep_vm_awake_until_closed() {
        use std::io::{BufReader, Read as _, Write as _};
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::AtomicUsize;

        let root = std::env::temp_dir().join(format!("kiri-sibling-awake-{}", random_hex(8)));
        let engine = boot_without_vm(&root);
        let empty_tar = [0u8; 1024];
        let (layer, diff_id, _pin) = engine.store.ingest_layer_pinned(&empty_tar[..]).unwrap();
        let config = serde_json::json!({
            "architecture": "arm64",
            "os": "linux",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": [diff_id]}
        });
        let mut writer = engine.store.ingest().unwrap();
        writer
            .write_all(&serde_json::to_vec(&config).unwrap())
            .unwrap();
        let (digest, _) = writer.finish().unwrap();
        let name = "sibling:local";
        engine
            .store
            .put_image(kiri_image::archive::from_config(
                name.into(),
                &digest,
                &config,
                vec![layer],
            ))
            .unwrap();
        engine
            .create_layer_fixture
            .set(Box::new(|_| Ok(())))
            .ok()
            .unwrap();

        let create_body = serde_json::json!({"Image": name, "Cmd": ["true"], "HostConfig": {"NetworkMode": "none"}});
        let create_req = super::super::http::Request::internal(
            "POST",
            "/containers/create",
            &[],
            serde_json::to_vec(&create_body).unwrap(),
        );
        let cid = super::super::api::create(&create_req, &engine).unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();

        let open_awake = Arc::new(AtomicUsize::new(0));
        let stream_awake = Arc::new(AtomicUsize::new(0));
        let open_seen = Arc::clone(&open_awake);
        let stream_seen = Arc::clone(&stream_awake);
        let engine_for_peers = Arc::downgrade(&engine);
        let call_index = AtomicUsize::new(0);

        engine
            .copy_fixture
            .set(Box::new(move |eng, op, _id, _path, _flags| {
                eng.last_activity.store(0, Ordering::Relaxed);
                if eng.awake_needed(&eng.lock()) {
                    open_seen.fetch_add(1, Ordering::Relaxed);
                }
                let idx = call_index.fetch_add(1, Ordering::Relaxed);
                if idx == 5 {
                    return Err(Error::Io(io::Error::other("guest copy open failed")));
                }
                let (host_end, mut guest_end) = UnixStream::pair().unwrap();
                let weak = engine_for_peers.clone();
                let mid_seen = Arc::clone(&stream_seen);
                let tar_bytes = empty_tar;
                std::thread::spawn(move || {
                    let check_mid_stream = || {
                        if let Some(live) = weak.upgrade() {
                            live.last_activity.store(0, Ordering::Relaxed);
                            if live.awake_needed(&live.lock()) {
                                mid_seen.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    };
                    match op {
                        kiri_proto::copy_op::OUT => {
                            let mut frame = Vec::new();
                            kiri_proto::Msg::CopyStat {
                                entry: kiri_proto::FsEntry {
                                    name: "data",
                                    mode: 0o100644,
                                    size: tar_bytes.len() as u64,
                                    mtime: 0,
                                    mtime_nsec: 0,
                                    ino: 1,
                                },
                                link: "",
                            }
                            .encode(&mut frame);
                            guest_end.write_all(&frame).unwrap();
                            guest_end.write_all(&tar_bytes[..512]).unwrap();
                            let _ = guest_end.flush();
                            check_mid_stream();
                            guest_end.write_all(&tar_bytes[512..]).unwrap();
                        }
                        kiri_proto::copy_op::EXPORT | kiri_proto::copy_op::COMMIT => {
                            let mut frame = Vec::new();
                            kiri_proto::Msg::CopyDone.encode(&mut frame);
                            guest_end.write_all(&frame).unwrap();
                            guest_end.write_all(&tar_bytes[..512]).unwrap();
                            let _ = guest_end.flush();
                            check_mid_stream();
                            guest_end.write_all(&tar_bytes[512..]).unwrap();
                        }
                        kiri_proto::copy_op::IN | kiri_proto::copy_op::UPPER => {
                            // Read chunked stream (`[u32 len][bytes]...[0]`) from host, check mid-stream, reply CopyDone.
                            let mut hdr = [0u8; 4];
                            let mut saw_chunk = false;
                            loop {
                                guest_end.read_exact(&mut hdr).unwrap();
                                let n = u32::from_le_bytes(hdr) as usize;
                                if n == 0 {
                                    break;
                                }
                                if !saw_chunk {
                                    check_mid_stream();
                                    saw_chunk = true;
                                }
                                let mut buf = vec![0u8; n];
                                guest_end.read_exact(&mut buf).unwrap();
                            }
                            let mut frame = Vec::new();
                            kiri_proto::Msg::CopyDone.encode(&mut frame);
                            guest_end.write_all(&frame).unwrap();
                        }
                        other => panic!("unexpected op {other}"),
                    }
                });
                Ok(std::os::fd::OwnedFd::from(host_end))
            }))
            .ok()
            .unwrap();

        let caller = super::super::caller::Caller::Host;

        // 1. archive_get (docker cp out)
        let (mut w, mut client_end) = UnixStream::pair().unwrap();
        let drain = std::thread::spawn(move || {
            let mut out = Vec::new();
            client_end.read_to_end(&mut out).unwrap();
            out
        });
        let get_req = super::super::http::Request::internal(
            "GET",
            &format!("/containers/{cid}/archive"),
            &[("path", "/data")],
            Vec::new(),
        );
        super::super::api::archive_get(&get_req, &engine, &cid, &caller, &mut w).unwrap();
        drop(w);
        assert!(String::from_utf8_lossy(&drain.join().unwrap()).starts_with("HTTP/1.1 200 OK"));
        assert!(!engine.awake_needed(&engine.lock()));

        // 2. archive_put (docker cp in)
        let len_hdr = empty_tar.len().to_string();
        let (mut w, mut client_w) = UnixStream::pair().unwrap();
        let (body_in, mut body_src) = UnixStream::pair().unwrap();
        body_src.write_all(&empty_tar).unwrap();
        drop(body_src);
        let mut r = BufReader::new(body_in);
        let put_req = super::super::http::Request::internal(
            "PUT",
            &format!("/containers/{cid}/archive"),
            &[("path", "/")],
            Vec::new(),
        )
        .with_header("content-length", &len_hdr);
        super::super::api::archive_put(&put_req, &engine, &cid, &mut w, &mut r).unwrap();
        drop(w);
        let mut resp = Vec::new();
        client_w.read_to_end(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
        assert!(!engine.awake_needed(&engine.lock()));

        // 3. upper_put (kiri import writable layer)
        let (mut w, mut client_w) = UnixStream::pair().unwrap();
        let (body_in, mut body_src) = UnixStream::pair().unwrap();
        body_src.write_all(&empty_tar).unwrap();
        drop(body_src);
        let mut r = BufReader::new(body_in);
        let upper_req = super::super::http::Request::internal(
            "POST",
            &format!("/kiri/containers/{cid}/upper"),
            &[],
            Vec::new(),
        )
        .with_header("content-length", &len_hdr);
        super::super::api::upper_put(&upper_req, &engine, &cid, &mut w, &mut r).unwrap();
        drop(w);
        let mut resp = Vec::new();
        client_w.read_to_end(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 204 No Content"));
        assert!(!engine.awake_needed(&engine.lock()));

        // 4. ops::export (docker export)
        let (mut w, mut client_end) = UnixStream::pair().unwrap();
        let drain = std::thread::spawn(move || {
            let mut out = Vec::new();
            client_end.read_to_end(&mut out).unwrap();
            out
        });
        super::super::ops::export(&engine, &cid, &caller, &mut w).unwrap();
        drop(w);
        assert!(String::from_utf8_lossy(&drain.join().unwrap()).starts_with("HTTP/1.1 200 OK"));
        assert!(!engine.awake_needed(&engine.lock()));

        // 5. ops::commit (docker commit)
        let commit_req = super::super::http::Request::internal(
            "POST",
            "/commit",
            &[("container", &cid), ("repo", "committed"), ("tag", "v1")],
            b"{}".to_vec(),
        );
        let committed = super::super::ops::commit(&commit_req, &engine).unwrap();
        assert!(committed["Id"].as_str().unwrap().starts_with("sha256:"));
        assert!(!engine.awake_needed(&engine.lock()));

        // 6. Error path during copy open releases the hold cleanly.
        let copy_err = engine
            .copy(&cid, kiri_proto::copy_op::STAT, "/", 0)
            .unwrap_err();
        assert!(matches!(copy_err, Error::Io(ref e) if e.to_string() == "guest copy open failed"));
        assert!(!engine.awake_needed(&engine.lock()));
        assert!(quiet_for(&engine) <= 1);

        assert_eq!(
            open_awake.load(Ordering::Relaxed),
            6,
            "every copy/export/commit/upper open held the VM awake"
        );
        assert_eq!(
            stream_awake.load(Ordering::Relaxed),
            5,
            "every active tar stream kept the VM awake mid-transfer"
        );

        drop(engine);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod volume_remove_tests {
    use super::*;

    fn test_image() -> Image {
        Image {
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
        }
    }

    fn container_with_volumes(
        engine: &Engine,
        image: &Image,
        name: &str,
        volumes: Vec<String>,
        anon_volumes: Vec<String>,
    ) -> String {
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": image.name, "image_id": image.config_digest, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}, "volumes": volumes, "anon_volumes": anon_volumes,
        }))
        .unwrap();
        engine.create(Some(name.into()), spec, image).unwrap()
    }

    #[test]
    fn volume_remove_refuses_users_across_states_and_force_ignores_missing() {
        let dir = std::env::temp_dir().join(format!("kiri-vol-rm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        let image = test_image();

        // Missing volume: 404 without force, 204 (Ok) with force.
        assert!(
            matches!(engine.volume_remove("missing", false), Err(Error::NotFound(m)) if m == "get missing: no such volume")
        );
        engine.volume_remove("missing", true).unwrap();

        // Volume in use: refused with or without force across Created, Running, Exited.
        engine
            .volume_ensure("used", serde_json::json!({}), false)
            .unwrap();
        engine
            .volume_ensure("anon-used", serde_json::json!({}), true)
            .unwrap();
        let holder =
            container_with_volumes(&engine, &image, "holder", vec!["used".into()], Vec::new());
        let anon_holder = container_with_volumes(
            &engine,
            &image,
            "anon-holder",
            Vec::new(),
            vec!["anon-used".into()],
        );

        for status in [Status::Created, Status::Running, Status::Exited] {
            engine.lock().containers.get_mut(&holder).unwrap().status = status;
            for force in [false, true] {
                assert!(
                    matches!(engine.volume_remove("used", force), Err(Error::Conflict(m)) if m == "remove used: volume is in use - [holder]"),
                    "status={status:?} force={force}"
                );
                assert!(engine.volume_get("used").is_some());
            }
        }

        // Multiple holders are sorted deterministically in the conflict message.
        let holder2 = container_with_volumes(
            &engine,
            &image,
            "alpha-holder",
            vec!["used".into()],
            Vec::new(),
        );
        assert!(matches!(
            engine.volume_remove("used", true),
            Err(Error::Conflict(m)) if m == "remove used: volume is in use - [alpha-holder, holder]"
        ));

        // Anonymous volume in use is also refused even with force.
        assert!(matches!(
            engine.volume_remove("anon-used", true),
            Err(Error::Conflict(m)) if m == "remove anon-used: volume is in use - [anon-holder]"
        ));

        // Once containers are gone, force and non-force removal succeed.
        engine.remove(&holder, false, false).unwrap();
        engine.remove(&holder2, false, false).unwrap();
        engine.remove(&anon_holder, false, false).unwrap();
        engine.volume_remove("used", true).unwrap();
        engine.volume_remove("anon-used", false).unwrap();
        assert!(engine.volume_get("used").is_none());
        assert!(engine.volume_get("anon-used").is_none());

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn saved_ref_matches_saved_byte_for_byte_and_roundtrips() {
        use crate::daemon::{health, logfile, ports};
        let dir = std::env::temp_dir().join(format!("kiri-saved-ref-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let spec = Spec {
            image: "registry.example.com/team/service:1.2.3".into(),
            image_id: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .into(),
            entrypoint: vec!["/usr/local/bin/entrypoint".into(), "--strict".into()],
            cmd: vec!["serve".into(), "--port=8080".into()],
            env: vec!["RUST_LOG=info".into(), "APP_ENV=production".into()],
            cwd: "/srv/service".into(),
            user: "1000:1000".into(),
            auto_remove: false,
            network_mode: "frontend".into(),
            labels: serde_json::json!({
                "com.docker.compose.project": "kiri",
                "com.docker.compose.service": "api",
            }),
            tty: true,
            open_stdin: true,
            restart: RestartPolicy {
                name: "on-failure".into(),
                max_retries: 5,
            },
            console_size: Some((42, 132)),
            aliases: vec!["api".into(), "api.internal".into()],
            extra_hosts: vec!["10.10.0.5 db.internal".into()],
            ports: vec![
                ports::Binding {
                    container_port: 8080,
                    proto: "tcp".into(),
                    host_ip: "127.0.0.1".into(),
                    host_port: 18080,
                },
                ports::Binding {
                    container_port: 5353,
                    proto: "udp".into(),
                    host_ip: String::new(),
                    host_port: 0,
                },
            ],
            exposed: vec!["5353/udp".into(), "8080/tcp".into()],
            mounts: vec!["/host/data\t/data\trw".into()],
            mount_info: vec![serde_json::json!({
                "Type": "bind",
                "Source": "/host/data",
                "Destination": "/data",
                "RW": true,
            })],
            mount_request: serde_json::json!({
                "Binds": ["/host/data:/data:rw"],
                "Mounts": [],
                "Tmpfs": {"/run": "rw,noexec,nosuid,size=65536k"},
                "Volumes": {"/var/lib/data": {}},
            }),
            volumes: vec!["named-data".into(), "shared-cache".into()],
            anon_volumes: vec!["anon-00112233".into()],
            privileged: true,
            limits: Limits {
                memory_max: 512 << 20,
                cpu_quota: 150_000,
                cpu_period: 100_000,
                cpu_weight: 200,
                pids_max: 256,
                shm_size: 128 << 20,
                cpu_shares: 2048,
                memory_swap: 1024 << 20,
                nano_cpus: 0,
            },
            caps: 0x3fff,
            cap_add: vec!["NET_ADMIN".into()],
            cap_drop: vec!["MKNOD".into()],
            security_opt: vec!["no-new-privileges:true".into()],
            readonly_rootfs: true,
            hostname: "api-node-1".into(),
            stop_signal: Some(15),
            stop_timeout: Some(25),
            healthcheck: Some(health::Healthcheck {
                test: vec![
                    "CMD-SHELL".into(),
                    "curl -fsS http://127.0.0.1:8080/healthz || exit 1".into(),
                ],
                interval: 10_000_000_000,
                timeout: 5_000_000_000,
                start_period: 15_000_000_000,
                start_interval: 2_000_000_000,
                retries: 3,
            }),
            shell: vec![
                "/bin/bash".into(),
                "-o".into(),
                "pipefail".into(),
                "-c".into(),
            ],
            init: Some(true),
            extra_networks: vec![ExtraNetwork {
                name: "backplane".into(),
                aliases: vec!["api-bp".into()],
                ipv4_address: "172.28.0.10".into(),
                ipv6_address: "fd00:28::10".into(),
                mac_address: "02:42:ac:1c:00:0a".into(),
            }],
            log_config: logfile::LogConfig {
                kind: "json-file".into(),
                config: std::collections::BTreeMap::from([
                    ("max-file".into(), "4".into()),
                    ("max-size".into(), "20m".into()),
                ]),
            },
            cri_log_path: String::new(),
            ipv4_address: "172.20.0.9".into(),
            ipv6_address: "fd00:20::9".into(),
            mac_address: "02:42:ac:14:00:09".into(),
            left_all_networks: true,
            dns: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            dns_search: vec!["svc.cluster.local".into()],
            dns_options: vec!["ndots:2".into(), "timeout:1".into()],
            domainname: "example.internal".into(),
            links: vec![Link {
                id: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".into(),
                name: "redis".into(),
                alias: "cache".into(),
            }],
            host_opts: serde_json::json!({
                "Sysctls": {"net.core.somaxconn": "1024"},
                "Ulimits": [{"Name": "nofile", "Soft": 4096, "Hard": 8192}],
                "GroupAdd": ["wheel"],
            }),
            volumes_from: vec!["seed-data:ro".into()],
            pid_mode: "host".into(),
            wsl_distro: Some("Ubuntu".into()),
            process_label: "system_u:system_r:container_t:s0:c1,c2".into(),
            mount_label: "system_u:object_r:container_file_t:s0:c1,c2".into(),
        };

        let log_dir = dir
            .join("containers")
            .join("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        let c = Container {
            lifecycle: Arc::new(Mutex::new(0)),
            names_sync: Arc::default(),
            start_gate: Arc::default(),
            id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            name: "full-container".into(),
            log: Arc::new(Mutex::new(logfile::Log::new(log_dir, &spec.log_config))),
            spec,
            layers: vec![
                "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
                "sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
            ],
            created: UNIX_EPOCH + Duration::from_nanos(1_700_000_000_123_456_789),
            status: Status::Exited,
            started: Some(UNIX_EPOCH + Duration::from_nanos(1_700_000_010_222_333_444)),
            finished: Some(UNIX_EPOCH + Duration::from_nanos(1_700_000_050_555_666_777)),
            exit_code: 137,
            oom_killed: true,
            vm_stopped: true,
            stopped_by_user: true,
            restart_count: 4,
            restart_pending: true,
            exits: 4,
            size: Some((42, 132)),
            ip: Some([172, 20, 0, 9]),
            pid: 4321,
            forwards: None,
            paused: true,
            extra_ips: vec![("backplane".into(), [172, 28, 0, 10])],
            first_if: Some(0),
            extra_ifs: vec![("backplane".into(), 1)],
            ip6: Some([0xfd, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]),
            extra_ip6s: vec![(
                "backplane".into(),
                [0xfd, 0, 0, 0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10],
            )],
            live: false,
            early_input: vec![1, 2, 3],
            early_close: true,
            start_owed: false,
            attached: Vec::new(),
            bounded_attached: Vec::new(),
            checkpoint_gate: None,
            checkpoint_attach_activity: Arc::default(),
            restore: None,
        };

        // 1. Direct From<&Container> (health = None).
        assert_eq!(
            serde_json::to_value(SavedRef::from(&c)).unwrap(),
            serde_json::to_value(Saved::from(&c)).unwrap()
        );
        assert_eq!(
            serde_json::to_string(&SavedRef::from(&c)).unwrap(),
            serde_json::to_string(&Saved::from(&c)).unwrap()
        );
        assert_eq!(
            serde_json::to_vec(&SavedRef::from(&c)).unwrap(),
            serde_json::to_vec(&Saved::from(&c)).unwrap()
        );

        // 2. Populated health state + full round-trip deserialization back into Saved.
        let health = health::Health {
            status: health::UNHEALTHY.into(),
            failing_streak: 3,
            log: VecDeque::from([health::Probe {
                start: "2026-11-24T10:00:00.000000000Z".into(),
                end: "2026-11-24T10:00:01.250000000Z".into(),
                exit_code: 1,
                output: "probe failed: connection refused\n".into(),
            }]),
        };
        let saved_ref = SavedRef::from_container(&c, Some(&health));
        let saved_owned = Saved::from_container(&c, Some(&health));

        assert_eq!(
            serde_json::to_value(&saved_ref).unwrap(),
            serde_json::to_value(&saved_owned).unwrap()
        );
        let ref_bytes = serde_json::to_vec(&saved_ref).unwrap();
        let owned_bytes = serde_json::to_vec(&saved_owned).unwrap();
        assert_eq!(ref_bytes, owned_bytes);

        let decoded: Saved = serde_json::from_slice(&ref_bytes).unwrap();
        assert_eq!(decoded, saved_owned);

        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod exit_forwards_tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn engine_running(name: &str) -> (Arc<Engine>, String, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kiri-exit-fwd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
        engine.stopped.store(true, Ordering::SeqCst);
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
        let id = engine.create(Some(name.into()), spec, &image).unwrap();
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        (engine, id, dir)
    }

    /// `Event::Exited` must drop (unpublish + close listeners + join threads)
    /// `c.forwards` outside `self.state` BEFORE setting `c.status = Exited`
    /// and notifying `self.changed`, so a rapid `docker restart` (`wait("not-running")`
    /// -> `start`) never binds against still-open sockets or has its new DNAT
    /// rules wiped by a delayed `Forwards::drop` (#649).
    #[test]
    fn event_exited_drops_forwards_before_marking_exited_or_waking_restart() {
        let (engine, id, dir) = engine_running("ordered");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dropped = Arc::new(AtomicBool::new(false));
        let saw_running_on_drop = Arc::new(AtomicBool::new(false));
        let second_dropped = Arc::new(AtomicBool::new(false));
        let drop_count = Arc::new(AtomicUsize::new(0));

        let fw = {
            let engine = engine.clone();
            let id = id.clone();
            let dropped = dropped.clone();
            let saw_running = saw_running_on_drop.clone();
            let second_dropped = second_dropped.clone();
            let drop_count = drop_count.clone();
            super::super::ports::Forwards::test_dummy(Vec::new(), Some(listener), move || {
                // Acquiring `engine.lock()` proves `Forwards::drop` runs outside `self.state`.
                let mut st = engine.lock();
                let c = st.containers.get_mut(&id).unwrap();
                assert!(c.forwards.is_none(), "c.forwards must already be taken");
                saw_running.store(c.status == Status::Running, Ordering::SeqCst);
                // Simulate a concurrent start/connect/set_ports installing a second
                // `Forwards` while the lock was released: `Event::Exited` must drop
                // it too before transitioning to `Exited`.
                let count = drop_count.clone();
                let second = second_dropped.clone();
                c.forwards = Some(super::super::ports::Forwards::test_dummy(
                    Vec::new(),
                    None,
                    move || {
                        count.fetch_add(1, Ordering::SeqCst);
                        second.store(true, Ordering::SeqCst);
                    },
                ));
                drop(st);
                // Widen any window where a racing `wait("not-running")` could wake early.
                std::thread::sleep(Duration::from_millis(40));
                drop_count.fetch_add(1, Ordering::SeqCst);
                dropped.store(true, Ordering::SeqCst);
            })
        };
        engine.lock().containers.get_mut(&id).unwrap().forwards = Some(fw);

        let waiter = {
            let (engine, id) = (engine.clone(), id.clone());
            let (dropped, second_dropped) = (dropped.clone(), second_dropped.clone());
            std::thread::spawn(move || {
                let code = engine.wait(&id, "not-running").unwrap();
                assert_eq!(code, 0);
                // The instant `docker restart`'s `wait("not-running")` wakes up,
                // every old `Forwards` has ALREADY finished dropping/unpublishing
                // and the bound port is free to rebind immediately.
                assert!(
                    dropped.load(Ordering::SeqCst),
                    "old Forwards must drop before wait wakes"
                );
                assert!(
                    second_dropped.load(Ordering::SeqCst),
                    "raced Forwards must also drop before wait wakes"
                );
                let rebound = TcpListener::bind(("127.0.0.1", port));
                assert!(
                    rebound.is_ok(),
                    "port {port} must already be closed when wait returns: {rebound:?}"
                );
            })
        };
        // Let the waiter enter `self.changed.wait`.
        std::thread::sleep(Duration::from_millis(30));
        engine.on_event(Event::Exited {
            id: &id,
            code: 0,
            oom: false,
        });
        waiter.join().unwrap();

        assert!(
            saw_running_on_drop.load(Ordering::SeqCst),
            "c.status must still be Running while old Forwards drops"
        );
        assert_eq!(drop_count.load(Ordering::SeqCst), 2);
        let st = engine.lock();
        assert_eq!(st.containers[&id].status, Status::Exited);
        assert!(st.containers[&id].forwards.is_none());
        drop(st);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `remove()` must also drop any leftover `c.forwards` outside `self.state`.
    #[test]
    fn remove_drops_forwards_outside_state_lock() {
        let (engine, id, dir) = engine_running("rm-outside-lock");
        let dropped = Arc::new(AtomicBool::new(false));
        {
            let engine_ref = engine.clone();
            let dropped_ref = dropped.clone();
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Exited;
            c.forwards = Some(super::super::ports::Forwards::test_dummy(
                Vec::new(),
                None,
                move || {
                    // Must not deadlock: `self.state` is not held when `Forwards` drops.
                    let _st = engine_ref.lock();
                    dropped_ref.store(true, Ordering::SeqCst);
                },
            ));
        }
        engine.remove(&id, false, false).unwrap();
        assert!(
            dropped.load(Ordering::SeqCst),
            "remove() must drop leftover Forwards before returning"
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Refusing `exec_create` and `exec_start` on a paused non-builder container
    /// returns 409 Conflict instead of cloning a child into a frozen cgroup (#948).
    #[test]
    fn exec_create_and_start_refuse_paused_non_builder_container() {
        let (engine, id, dir) = engine_running("exec-paused-conflict");
        let cfg = || ExecConfig {
            console_size: None,
            argv: vec!["true".into()],
            env: Vec::new(),
            cwd: "/".into(),
            user: String::new(),
            tty: true,
            stdin: false,
            privileged: false,
            internal: false,
        };

        engine.lock().containers.get_mut(&id).unwrap().paused = true;
        match engine.exec_create(&id, cfg()) {
            Err(Error::Conflict(msg)) => assert!(
                msg.contains("is paused, unpause the container before exec"),
                "{msg}"
            ),
            other => panic!("expected Conflict on paused exec_create, got {other:?}"),
        }

        engine.lock().containers.get_mut(&id).unwrap().paused = false;
        let exec_id = engine.exec_create(&id, cfg()).unwrap();
        engine.lock().containers.get_mut(&id).unwrap().paused = true;
        let attempts_before = engine.boot_attempts.load(Ordering::SeqCst);
        match engine.exec_start(&exec_id) {
            Err(Error::Conflict(msg)) => assert!(
                msg.contains("is paused, unpause the container before exec"),
                "{msg}"
            ),
            other => panic!("expected Conflict on paused exec_start, got {other:?}"),
        }
        assert_eq!(
            engine.boot_attempts.load(Ordering::SeqCst),
            attempts_before,
            "paused exec_start must not touch VM"
        );
        assert!(
            engine
                .with_exec(&exec_id, |e| !e.running && e.exit_code.is_none())
                .unwrap()
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Inserts a synthetic running exec record (no guest process; the
    /// exit is simulated through `on_event`, exactly as the agent's
    /// `Exited` frame drives it in production).
    fn insert_running_exec(engine: &Arc<Engine>, container_id: &str, exec_id: &str) {
        let (tx, _rx) = mpsc::channel();
        let mut st = engine.lock();
        st.execs.insert(
            exec_id.to_owned(),
            Exec {
                id: exec_id.to_owned(),
                container_id: container_id.to_owned(),
                config: ExecConfig {
                    console_size: None,
                    argv: vec!["sleep".into(), "60".into()],
                    env: Vec::new(),
                    cwd: "/".into(),
                    user: String::new(),
                    tty: false,
                    stdin: false,
                    privileged: false,
                    internal: false,
                },
                running: true,
                exit_code: None,
                pid: 4242,
                attached: vec![tx],
            },
        );
    }

    /// M2.7a: `terminate_exec` waits for the recorded exit (racing normal
    /// completion is safe), leaves a sibling exec and the container
    /// alone, and is idempotent; a missing exec is a no-cost no-op.
    #[test]
    fn terminate_exec_waits_for_exit_and_is_scoped_and_idempotent() {
        let (engine, id, dir) = engine_running("terminate-exec");
        insert_running_exec(&engine, &id, "exec-a");
        insert_running_exec(&engine, &id, "exec-b");

        // The guest exit (SIGTERM took effect) arrives while we wait.
        let waiter_engine = engine.clone();
        let exiter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            waiter_engine.on_event(Event::Exited {
                id: "exec-a",
                code: 143,
                oom: false,
            });
        });
        let code = engine
            .terminate_exec("exec-a", Duration::from_secs(2), Duration::from_secs(1))
            .unwrap();
        exiter.join().unwrap();
        assert_eq!(code, Some(143));
        // The sibling exec and the container are untouched.
        assert!(engine.with_exec("exec-b", |e| e.running).unwrap());
        assert!(engine.is_running(&id));
        // Safe to repeat: already exited, same answer, no re-signal wait.
        assert_eq!(
            engine
                .terminate_exec(
                    "exec-a",
                    Duration::from_millis(10),
                    Duration::from_millis(10)
                )
                .unwrap(),
            Some(143)
        );
        // Missing exec: no-op.
        assert_eq!(
            engine
                .terminate_exec(
                    "no-such-exec",
                    Duration::from_millis(10),
                    Duration::from_millis(10)
                )
                .unwrap(),
            None
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M2.7a: an exec that never exits (no guest behind it here) makes
    /// `terminate_exec` fail honestly after the bounded waits, and the
    /// record survives — callers must not drop it as if the process had
    /// stopped. Repeating the call is safe.
    #[test]
    fn terminate_exec_reports_unresponsive_exec_and_keeps_its_record() {
        let (engine, id, dir) = engine_running("terminate-exec-stuck");
        insert_running_exec(&engine, &id, "exec-stuck");
        let err = engine
            .terminate_exec(
                "exec-stuck",
                Duration::from_millis(60),
                Duration::from_millis(60),
            )
            .unwrap_err();
        assert!(
            format!("{err:?}").contains("did not exit after SIGKILL"),
            "{err:?}"
        );
        assert!(engine.with_exec("exec-stuck", |e| e.running).unwrap());
        // Repeated cancellation is safe (fails the same honest way).
        assert!(
            engine
                .terminate_exec(
                    "exec-stuck",
                    Duration::from_millis(30),
                    Duration::from_millis(30),
                )
                .is_err()
        );
        assert!(engine.is_running(&id));
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Regression test for #311 / #1121 (`start-stall-exec`): while a container's
    /// `start_gate` is shut (filling a new volume), `exec_create` with a named
    /// user returns immediately without blocking on `start_gate`, and `exec_start`
    /// that entered `wait_for_start` before a concurrent `docker pause` froze the
    /// container waits for `unpause` instead of failing the TCP upgrade with 409.
    #[test]
    fn exec_during_shut_start_gate_skips_early_user_read_and_waits_out_concurrent_pause() {
        let (engine, id, dir) = engine_running("exec-start-stall-pause");
        let guard = engine
            .lock()
            .containers
            .get(&id)
            .unwrap()
            .start_gate
            .clone()
            .shut();
        let exec_id = engine
            .exec_create(
                &id,
                ExecConfig {
                    console_size: None,
                    argv: vec!["id".into(), "-un".into()],
                    env: Vec::new(),
                    cwd: "/".into(),
                    user: "dev".into(),
                    tty: false,
                    stdin: false,
                    privileged: false,
                    internal: false,
                },
            )
            .expect("exec_create must not block on shut start_gate");
        assert_eq!(
            engine.boot_attempts.load(Ordering::SeqCst),
            0,
            "exec_create during shut start_gate must not read VM"
        );

        engine.stopped.store(true, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        let eng_bg = engine.clone();
        let exec_bg = exec_id.clone();
        let worker = std::thread::spawn(move || {
            let res = eng_bg.exec_start(&exec_bg).map(|_| ());
            let _ = tx.send(res);
        });

        let wait_running = std::time::Instant::now();
        while !engine.with_exec(&exec_id, |e| e.running).unwrap_or(false) {
            assert!(
                wait_running.elapsed() < Duration::from_secs(5),
                "exec_start did not enter wait_for_start"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        // Concurrent `docker pause` freezes the container just as `start_gate` opens.
        engine.lock().containers.get_mut(&id).unwrap().paused = true;
        drop(guard);
        std::thread::sleep(Duration::from_millis(30));
        assert!(
            rx.try_recv().is_err(),
            "exec_start must wait while paused after start_gate, not return 409"
        );

        // `docker unpause` clears `c.paused` and notifies `self.changed`, letting `exec_start` proceed to `vm()`.
        engine.lock().containers.get_mut(&id).unwrap().paused = false;
        engine.changed.notify_all();
        match rx
            .recv_timeout(Duration::from_secs(5))
            .expect("exec_start did not wake on unpause")
        {
            Err(Error::Io(e)) => assert!(
                e.to_string().contains("Kiri is stopped"),
                "unexpected io error: {e}"
            ),
            other => panic!("expected stopped VM error after unpause, got {other:?}"),
        }
        worker.join().unwrap();

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Regression test for #1131 / #1122 follow-ups: if a container paused
    /// during `wait_for_start` stays paused past `pause_wait`, `exec_start`
    /// times out with HTTP 409 `Error::Conflict` and resets `x.running = false`
    /// instead of leaking a blocked `kiri-api` thread forever.
    #[test]
    fn exec_pause_wait_times_out_cleanly_when_container_stays_paused() {
        let (engine, id, dir) = engine_running("exec-pause-timeout");
        let guard = engine
            .lock()
            .containers
            .get(&id)
            .unwrap()
            .start_gate
            .clone()
            .shut();
        let exec_id = engine
            .exec_create(
                &id,
                ExecConfig {
                    console_size: None,
                    argv: vec!["true".into()],
                    env: Vec::new(),
                    cwd: "/".into(),
                    user: String::new(),
                    tty: false,
                    stdin: false,
                    privileged: false,
                    internal: false,
                },
            )
            .unwrap();

        let (tx, rx) = mpsc::channel();
        let eng_bg = engine.clone();
        let exec_bg = exec_id.clone();
        let worker = std::thread::spawn(move || {
            let res = eng_bg
                .exec_start_timeout(&exec_bg, Duration::from_millis(50))
                .map(|_| ());
            let _ = tx.send(res);
        });

        let wait_running = std::time::Instant::now();
        while !engine.with_exec(&exec_id, |e| e.running).unwrap_or(false) {
            assert!(wait_running.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(5));
        }

        // Freeze container and open `start_gate`, leaving `c.paused = true` permanently.
        engine.lock().containers.get_mut(&id).unwrap().paused = true;
        drop(guard);

        match rx
            .recv_timeout(Duration::from_secs(2))
            .expect("exec_start must time out instead of blocking forever")
        {
            Err(Error::Conflict(msg)) => assert!(
                msg.contains("is paused, unpause the container before exec"),
                "{msg}"
            ),
            other => panic!("expected Conflict after pause timeout, got {other:?}"),
        }
        worker.join().unwrap();
        assert_eq!(
            engine
                .with_exec(&exec_id, |e| (e.running, e.exit_code))
                .unwrap(),
            (false, None),
            "timed-out paused exec must reset running=false without burning exit_code"
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Regression test for #1104: unstarted exec instances are listed in
    /// `exec_ids` while the container runs and are dropped when the container
    /// stops so they cannot run after a subsequent start, finished execs stay
    /// inspectable until container removal (#551), and `exec_capture` removes
    /// its internal record when `exec_start` fails.
    #[test]
    fn unstarted_execs_drop_on_stop_exec_ids_tracks_active_and_exec_capture_cleans_up() {
        let (engine, id, dir) = engine_running("exec-drop-on-stop");
        let user_cfg = |cmd: &str| ExecConfig {
            console_size: None,
            argv: vec![cmd.into()],
            env: Vec::new(),
            cwd: "/".into(),
            user: String::new(),
            tty: false,
            stdin: false,
            privileged: false,
            internal: false,
        };
        let internal_cfg = |cmd: &str| ExecConfig {
            internal: true,
            ..user_cfg(cmd)
        };

        assert!(engine.exec_ids(&id).is_empty());
        let unstarted = engine.exec_create(&id, user_cfg("echo")).unwrap();
        let internal_unstarted = engine.exec_create(&id, internal_cfg("kubectl")).unwrap();
        assert_eq!(
            engine.exec_ids(&id),
            vec![unstarted.clone()],
            "internal execs stay out of ExecIDs"
        );

        let finished = engine.exec_create(&id, user_cfg("/nonexistent")).unwrap();
        engine.lock().execs.get_mut(&finished).unwrap().running = true;
        let mut expected_active = vec![unstarted.clone(), finished.clone()];
        expected_active.sort();
        assert_eq!(engine.exec_ids(&id), expected_active);

        engine.on_event(Event::Exited {
            id: &finished,
            code: 127,
            oom: false,
        });
        assert_eq!(
            engine.exec_ids(&id),
            vec![unstarted.clone()],
            "exited exec leaves ExecIDs"
        );
        assert_eq!(
            engine
                .with_exec(&finished, |e| (e.running, e.exit_code))
                .unwrap(),
            (false, Some(127))
        );

        // `exec_capture` whose `exec_start` fails (engine stopped, no VM) must not leak an internal record.
        engine.stopped.store(true, Ordering::SeqCst);
        assert!(engine.exec_capture(&id, &["true"]).is_err());
        assert_eq!(
            engine.lock().execs.len(),
            3,
            "failed exec_capture must remove its own exec record"
        );

        // Stopping the container drops unstarted execs so neither inspect nor a later start sees them.
        engine.on_event(Event::Exited {
            id: &id,
            code: 0,
            oom: false,
        });
        assert!(engine.exec_ids(&id).is_empty());
        assert!(
            matches!(engine.exec_start(&unstarted), Err(Error::NotFound(m)) if m == format!("No such exec instance: {unstarted}"))
        );
        assert!(
            matches!(engine.with_exec(&unstarted, |_| ()), Err(Error::NotFound(m)) if m == format!("No such exec instance: {unstarted}"))
        );
        assert!(matches!(
            engine.with_exec(&internal_unstarted, |_| ()),
            Err(Error::NotFound(_))
        ));
        assert_eq!(
            engine
                .with_exec(&finished, |e| (e.running, e.exit_code))
                .unwrap(),
            (false, Some(127))
        );
        assert!(
            matches!(engine.exec_start(&finished), Err(Error::Conflict(m)) if m.contains("is not running"))
        );

        // Starting the container again still refuses the dropped pre-stop exec with 404.
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        assert!(
            matches!(engine.exec_start(&unstarted), Err(Error::NotFound(m)) if m == format!("No such exec instance: {unstarted}"))
        );
        assert!(
            matches!(engine.with_exec(&unstarted, |_| ()), Err(Error::NotFound(m)) if m == format!("No such exec instance: {unstarted}"))
        );
        assert!(
            matches!(engine.exec_start(&finished), Err(Error::Conflict(m)) if m == "exec has already run")
        );

        // Removing the container cleans up finished exec records too.
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Exited;
        engine.remove(&id, false, false).unwrap();
        assert!(matches!(
            engine.with_exec(&finished, |_| ()),
            Err(Error::NotFound(_))
        ));

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn detects_guest_missing_unpacked_layer_error() {
        assert!(super::is_missing_unpacked_layer_error(
            "run f0991bd92f25: layer sha256:821d9dafb26dc8e4afce2273366520f49e38f8f679a72fc512f2a83e62f442b7 is not unpacked"
        ));
        assert!(super::is_missing_unpacked_layer_error(
            "layer sha256:0123 is not unpacked"
        ));
        assert!(!super::is_missing_unpacked_layer_error(
            "run c1: mount /payload: No space left on device"
        ));
        assert!(!super::is_missing_unpacked_layer_error("the VM stopped"));
    }

    /// Regression test for #989: `kiri-k8s` (`dev.kiri.k8s`) bind-mounts `/Users`
    /// and `/Volumes` on macOS (and `/mnt` on Linux/WSL) for pod `hostPath`
    /// access, which must NOT cause `mac_bind_sources` or `wsl_bind_sources` to
    /// watch the entire host filesystem, while ordinary containers keep theirs;
    /// and `k8s_timer_slack_opt` sets 10 ms timer coalescing only for `kiri-k8s`.
    #[test]
    fn k8s_node_skips_host_bind_watchers_and_gets_timer_slack() {
        let (engine, app_id, dir) = engine_running("k8s-bind-watch");
        {
            let mut st = engine.lock();
            let app = st.containers.get_mut(&app_id).unwrap();
            app.spec.mounts = vec![
                "/mnt/mac/Users/alice/app\t/app\t".into(),
                "/mnt/c/Users/alice/app\t/win\t".into(),
            ];
            assert_eq!(super::k8s_timer_slack_opt(&app.name, &app.spec), None);

            let mut k8s = Container {
                lifecycle: Arc::new(Mutex::new(0)),
                names_sync: Arc::default(),
                start_gate: Arc::default(),
                id: "k8s00000000000000000000000000000".into(),
                name: "kiri-k8s".into(),
                layers: Vec::new(),
                spec: app.spec.clone(),
                created: SystemTime::now(),
                status: Status::Running,
                started: Some(SystemTime::now()),
                finished: None,
                exit_code: 0,
                oom_killed: false,
                vm_stopped: false,
                stopped_by_user: false,
                restart_count: 0,
                restart_pending: false,
                exits: 0,
                size: None,
                ip: None,
                pid: 42,
                forwards: None,
                paused: false,
                extra_ips: Vec::new(),
                first_if: None,
                extra_ifs: Vec::new(),
                ip6: None,
                extra_ip6s: Vec::new(),
                live: true,
                early_input: Vec::new(),
                early_close: false,
                start_owed: false,
                log: Arc::new(Mutex::new(super::super::logfile::Log::new(
                    super::super::logfile::dir(
                        engine.store.root(),
                        "k8s00000000000000000000000000000",
                    ),
                    &app.spec.log_config,
                ))),
                attached: Vec::new(),
                bounded_attached: Vec::new(),
                checkpoint_gate: None,
                checkpoint_attach_activity: Arc::default(),
                restore: None,
            };
            k8s.spec.privileged = true;
            k8s.spec.labels = serde_json::json!({"dev.kiri.k8s": "1"});
            k8s.spec.mounts = vec![
                "/mnt/mac/Users\t/Users\t".into(),
                "/mnt/mac/Volumes\t/Volumes\t".into(),
                "/mnt/c\t/mnt/c\t".into(),
            ];
            // Unprivileged `kiri-k8s` or differently-named privileged container with
            // `dev.kiri.k8s=1` must NOT be treated as the k8s node.
            k8s.spec.privileged = false;
            assert!(!super::is_k8s_node(&k8s));
            assert!(super::watches_host_binds(&k8s));
            assert_eq!(super::k8s_timer_slack_opt(&k8s.name, &k8s.spec), None);

            k8s.spec.privileged = true;
            k8s.name = "not-kiri-k8s".into();
            assert!(!super::is_k8s_node(&k8s));
            assert!(super::watches_host_binds(&k8s));
            assert_eq!(super::k8s_timer_slack_opt(&k8s.name, &k8s.spec), None);

            k8s.name = "kiri-k8s".into();
            assert!(super::is_k8s_node(&k8s));
            assert_eq!(
                super::k8s_timer_slack_opt(&k8s.name, &k8s.spec).as_deref(),
                Some("timerslack\t10000000")
            );

            st.containers.insert(k8s.id.clone(), k8s);
        }

        #[cfg(target_os = "macos")]
        assert_eq!(
            engine.mac_bind_sources(),
            vec!["/Users/alice/app".to_owned()]
        );
        assert_eq!(
            engine.wsl_bind_sources("/mnt/"),
            vec!["/mnt/c/Users/alice/app".to_owned()]
        );

        // When only `kiri-k8s` runs, no host bind watcher roots remain at all.
        engine.lock().containers.get_mut(&app_id).unwrap().status = Status::Exited;
        #[cfg(target_os = "macos")]
        assert!(engine.mac_bind_sources().is_empty());
        assert!(engine.wsl_bind_sources("/mnt/").is_empty());

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn privileged_machine_gets_devsync_loop_opt_and_regular_privileged_does_not() {
        let (engine, app_id, dir) = engine_running("machine-devsync-opt");
        {
            let st = engine.lock();
            let base = &st.containers.get(&app_id).unwrap().spec;

            // Regular privileged container: no devsync opt (#28 preserved).
            let mut reg = base.clone();
            reg.privileged = true;
            assert_eq!(super::machine_devsync_opt("app", &reg), None);

            // Unprivileged machine: no devsync opt.
            let mut unpriv_m = base.clone();
            unpriv_m.labels = serde_json::json!({crate::machine::LABEL: "pmos"});
            assert_eq!(super::machine_devsync_opt("machine-pmos", &unpriv_m), None);

            // Mismatched container name vs dev.kiri.machine label: refused.
            let mut mismatch = unpriv_m.clone();
            mismatch.privileged = true;
            assert_eq!(super::machine_devsync_opt("machine-other", &mismatch), None);

            // Privileged machine with matching name and host-only label: gets devsync\tloop.
            assert_eq!(
                super::machine_devsync_opt("machine-pmos", &mismatch).as_deref(),
                Some("devsync\tloop")
            );
            assert_eq!(
                super::machine_devsync_opt("/machine-pmos", &mismatch).as_deref(),
                Some("devsync\tloop")
            );
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn domain_router_uses_deterministic_three_tier_precedence_and_skips_unroutable() {
        let dir = std::env::temp_dir().join(format!("kiri-domain-tiers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        let img = kiri_image::Image {
            mirror: None,
            name: "alpine:1".into(),
            digest: "sha256:0123".into(),
            index_digest: None,
            config_digest: "sha256:0123".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let mk_spec = |net: &str, labels: serde_json::Value| -> Spec {
            serde_json::from_value(serde_json::json!({
                "image": "alpine:1", "image_id": "sha256:0123", "entrypoint": [], "cmd": ["sh"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false,
                "network_mode": net, "labels": labels,
                "restart": {"name": "no", "max_retries": 0}
            }))
            .unwrap()
        };

        // Attacker created FIRST with `dev.kiri.domain=web,api.shop,custom` and an unroutable `--network none` sibling.
        let blackhole_id = engine
            .create(
                Some("blackhole".into()),
                mk_spec("none", serde_json::json!({"dev.kiri.domain": "custom,web"})),
                &img,
            )
            .unwrap();
        let spoof_id = engine
            .create(
                Some("spoof".into()),
                mk_spec(
                    "bridge",
                    serde_json::json!({"dev.kiri.domain": "web,api.shop,custom,bad/host"}),
                ),
                &img,
            )
            .unwrap();
        let compose_id = engine
            .create(
                Some("shop-api-1".into()),
                mk_spec("bridge", serde_json::json!({"com.docker.compose.service": "api", "com.docker.compose.project": "shop"})),
                &img,
            )
            .unwrap();
        let web_id = engine
            .create(
                Some("web".into()),
                mk_spec("bridge", serde_json::json!({})),
                &img,
            )
            .unwrap();

        let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        {
            let mut st = engine.lock();
            for (idx, (id, ip)) in [
                (&blackhole_id, None),
                (&spoof_id, Some([172, 17, 0, 10])),
                (&compose_id, Some([172, 17, 0, 11])),
                (&web_id, Some([172, 17, 0, 12])),
            ]
            .into_iter()
            .enumerate()
            {
                let c = st.containers.get_mut(id).unwrap();
                c.created = t0 + Duration::from_secs(idx as u64);
                c.status = Status::Running;
                c.ip = ip;
            }
        }

        // Tier 1 beats Tier 3 even though `spoof` was created earlier.
        assert_eq!(engine.route("web.kiri.localhost").unwrap().id, web_id);
        assert_eq!(
            engine
                .route(&format!("{}.kiri.localhost", &web_id[..12]))
                .unwrap()
                .id,
            web_id
        );
        // Tier 2 (`api.shop`) beats Tier 3 (`spoof` claiming `api.shop`).
        assert_eq!(
            engine.route("api.shop.kiri.localhost").unwrap().id,
            compose_id
        );
        // Tier 3 skips unroutable `blackhole` (`c.ip == None`) and routes `custom` to `spoof`.
        assert_eq!(engine.route("custom.kiri.localhost").unwrap().id, spoof_id);
        // Malformed hostnames (`..`, empty Compose labels `.`) never match.
        assert!(engine.route(".kiri.localhost").is_none());
        assert!(engine.route("bad/host.kiri.localhost").is_none());

        // Deterministic tie-breaking within Tier 3: earlier `(created, id)` wins.
        let later_id = engine
            .create(
                Some("later-custom".into()),
                mk_spec("bridge", serde_json::json!({"dev.kiri.domain": "custom"})),
                &img,
            )
            .unwrap();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&later_id).unwrap();
            c.created = t0 + Duration::from_secs(99);
            c.status = Status::Running;
            c.ip = Some([172, 17, 0, 13]);
        }
        assert_eq!(engine.route("custom.kiri.localhost").unwrap().id, spoof_id);

        // `domains()` deduplicates, excludes unroutable `blackhole`, and rejects invalid domain syntax.
        let listed = engine.domains();
        assert_eq!(
            listed.iter().filter(|d| d.starts_with("custom.")).count(),
            1,
            "{listed:?}"
        );
        assert!(
            !listed
                .iter()
                .any(|d| d.starts_with("blackhole.") || d.contains('/')),
            "{listed:?}"
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// 10 ms timer slack applied to `kiri-k8s` (`dev.kiri.k8s`) so `k3s`'s dozens of
/// staggered 100 ms `watch_progress` / `kine` / `cAdvisor` timers coalesce
/// cleanly instead of waking virtual CPUs thousands of times per second (#989).
const K8S_TIMER_SLACK_NS: u64 = 10_000_000;

fn is_k8s_node(c: &Container) -> bool {
    is_k8s_node_spec(&c.name, &c.spec)
}

fn is_k8s_node_spec(name: &str, spec: &Spec) -> bool {
    name == crate::k8s::NAME && spec.privileged && spec.labels.get("dev.kiri.k8s").is_some()
}

fn watches_host_binds(c: &Container) -> bool {
    c.status == Status::Running && !is_k8s_node(c)
}

fn k8s_timer_slack_opt(name: &str, spec: &Spec) -> Option<String> {
    is_k8s_node_spec(name, spec).then(|| format!("timerslack\t{K8S_TIMER_SLACK_NS}"))
}

fn is_privileged_machine_spec(name: &str, spec: &Spec) -> bool {
    spec.privileged
        && spec
            .labels
            .get(crate::machine::LABEL)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| {
                !m.is_empty() && name.trim_start_matches('/') == format!("machine-{m}")
            })
}

fn machine_devsync_opt(name: &str, spec: &Spec) -> Option<String> {
    is_privileged_machine_spec(name, spec).then(|| "devsync\tloop".to_owned())
}

/// Whether a guest `Run` error reports that an image layer was missing under
/// `/var/lib/kiri/layers` (`kiri-init`'s `roots::acquire` formats this as
/// `"layer <digest> is not unpacked"`).
fn is_missing_unpacked_layer_error(msg: &str) -> bool {
    msg.contains("layer sha256:") && msg.ends_with(" is not unpacked")
}

#[cfg(test)]
mod unpack_answer_tests {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use kiri_image::registry::LayerSink;

    /// A layer the guest computed is kept only with the config's diff_id;
    /// one it reports `present` only when this store saw the blob unpack
    /// to that diff_id itself.
    #[test]
    fn present_is_not_a_match_by_itself() {
        let (d, other) = ("sha256:aa", "sha256:bb");
        assert!(super::unpack_matches(d, d, None));
        assert!(!super::unpack_matches(other, d, Some(d)));
        assert!(
            !super::unpack_matches("present", d, None),
            "unknown: not kept as a match"
        );
        assert!(
            !super::unpack_matches("present", d, Some(other)),
            "seen to unpack to another"
        );
        assert!(super::unpack_matches("present", d, Some(d)));
    }

    /// Writing 16 MiB into an `UnpackSink` whose peer never reads must never
    /// block the caller: the bounded queue fills, aborts the tee cleanly, and
    /// `finish` returns right away without hanging.
    #[test]
    fn stalled_unpack_sink_never_blocks_download_or_finish() {
        let dir = std::env::temp_dir().join(format!("kiri-unpack-stall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = kiri_image::Store::open(&dir).unwrap();
        let (host_sock, _stalled_peer) = UnixStream::pair().unwrap();
        super::set_unpack_timeouts(host_sock.as_raw_fd(), super::UNPACK_IO_TIMEOUT).unwrap();
        let f = std::fs::File::from(OwnedFd::from(host_sock));

        let mut sink = super::UnpackSink::spawn(
            None,
            f,
            b"header".to_vec(),
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
            store.diff_ids(),
        )
        .unwrap();

        let chunk = vec![0xa5u8; 256 * 1024];
        let t_write = Instant::now();
        for _ in 0..64 {
            sink.write_all(&chunk).unwrap();
        }
        let write_elapsed = t_write.elapsed();
        assert!(
            write_elapsed < Duration::from_millis(100),
            "UnpackSink::write blocked for {write_elapsed:?}"
        );
        assert!(sink.aborted, "stalled stream must mark UnpackSink aborted");

        let t_finish = Instant::now();
        Box::new(sink)
            .finish("sha256:2222222222222222222222222222222222222222222222222222222222222222");
        let finish_elapsed = t_finish.elapsed();
        assert!(
            finish_elapsed < Duration::from_millis(100),
            "UnpackSink::finish blocked for {finish_elapsed:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn healthy_unpack_sink_streams_chunks_and_records_diff_id() {
        let dir = std::env::temp_dir().join(format!("kiri-unpack-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = kiri_image::Store::open(&dir).unwrap();
        let (host_sock, mut guest_sock) = UnixStream::pair().unwrap();
        super::set_unpack_timeouts(host_sock.as_raw_fd(), super::UNPACK_IO_TIMEOUT).unwrap();
        let f = std::fs::File::from(OwnedFd::from(host_sock));

        let digest = "sha256:966f707b259aa61fc53a7ec930c3a880e250cfd3be3b2eee35fbb827ab67336a";
        let diff_id = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut bw = store.blob_writer(digest).unwrap();
        bw.write_all(b"hello vsock world").unwrap();
        let _pin = bw.finish_pinned().unwrap();
        let peer = std::thread::spawn(move || {
            let mut hdr = [0u8; 4];
            guest_sock.read_exact(&mut hdr).unwrap();
            assert_eq!(&hdr, b"HDR!");
            let mut received = Vec::new();
            loop {
                let mut len_buf = [0u8; 4];
                guest_sock.read_exact(&mut len_buf).unwrap();
                let n = u32::from_le_bytes(len_buf) as usize;
                if n == 0 {
                    break;
                }
                let mut buf = vec![0u8; n];
                guest_sock.read_exact(&mut buf).unwrap();
                received.extend_from_slice(&buf);
            }
            let mut done = Vec::new();
            kiri_proto::Msg::CopyDone.encode(&mut done);
            guest_sock.write_all(&done).unwrap();
            guest_sock
                .write_all(format!("{diff_id}\n").as_bytes())
                .unwrap();
            let mut keep = [0u8; 1];
            guest_sock.read_exact(&mut keep).unwrap();
            assert_eq!(&keep, b"y");
            guest_sock.write_all(&done).unwrap();
            received
        });

        let mut sink =
            super::UnpackSink::spawn(None, f, b"HDR!".to_vec(), digest.into(), store.diff_ids())
                .unwrap();
        sink.write_all(b"hello ").unwrap();
        sink.write_all(b"vsock world").unwrap();
        assert!(!sink.aborted);
        Box::new(sink).finish(diff_id);

        assert_eq!(peer.join().unwrap(), b"hello vsock world");
        assert_eq!(store.diff_ids().get(digest).as_deref(), Some(diff_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

}

// ---- M2.21 checkpoint-restore intent/identity ----

#[cfg(test)]
mod restore_intent_tests {
    use super::*;
    use std::sync::Arc;

    fn restore_spec() -> Spec {
        serde_json::from_value(serde_json::json!({
            "image": "demo:1", "image_id": "sha256:demo", "entrypoint": [], "cmd": ["/workload"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
        }))
        .unwrap()
    }

    fn restore_intent(token: &str) -> RestoreIntent {
        RestoreIntent {
            checkpoint_id: "ckpt-1".into(),
            source_engine_container_id: Some("source-engine-1".into()),
            request_token: token.into(),
            attempt_id: String::new(),
            phase: RestorePhase::Reserved,
            error_code: String::new(),
            degraded: false,
            root_pid: 0,
            cgroup_name: String::new(),
            cgroup_path: String::new(),
            cgroup_ino: 0,
            cgroup_dev: 0,
            reserved_unix_ns: 1_700_000_000_000_000_000,
        }
    }

    fn boot_restore_engine(name: &str) -> (std::path::PathBuf, Arc<Engine>) {
        let root = std::env::temp_dir().join(format!("kiri-m221-engine-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        (root.clone(), boot_without_vm(&root))
    }

    #[test]
    fn restore_reservation_allocates_fresh_identity_and_persists() {
        let (_root, engine) = boot_restore_engine("reserve");
        let id = engine
            .reserve_restore_container(
                Some("restored-1".into()),
                restore_spec(),
                vec!["sha256:layer1".into()],
                restore_intent("token-1"),
            )
            .unwrap();
        assert_ne!(id, "source-engine-1");
        assert_eq!(id.len(), 64);
        // Name rules are the normal Engine ones.
        let dup = engine.reserve_restore_container(
            Some("restored-1".into()),
            restore_spec(),
            vec![],
            restore_intent("token-2"),
        );
        assert!(matches!(&dup, Err(Error::Conflict(m)) if m.contains("already in use by")), "{dup:?}");
        let bad = engine.reserve_restore_container(
            Some("-bad".into()),
            restore_spec(),
            vec![],
            restore_intent("token-3"),
        );
        assert!(matches!(bad, Err(Error::BadRequest(_))), "{bad:?}");
        // Token lookup resolves to the same intent.
        let (found_id, intent) = engine.restore_by_token("token-1").unwrap();
        assert_eq!(found_id, id);
        assert_eq!(intent.phase, RestorePhase::Reserved);
        assert_eq!(intent.checkpoint_id, "ckpt-1");
        assert_eq!(intent.source_engine_container_id.as_deref(), Some("source-engine-1"));
        // Durably persisted before any agent contact.
        let text = std::fs::read_to_string(_root.join("containers.json")).unwrap();
        assert!(text.contains("token-1"), "intent must be in containers.json: {text}");
        assert!(text.contains("\"reserved\""), "phase must be persisted: {text}");
        // An unpublished intent cannot be started as a normal container.
        let err = engine.start(&id).unwrap_err();
        assert!(matches!(&err, Error::Conflict(m) if m.contains("did not complete")), "{err:?}");
        // Phase transitions persist too.
        engine
            .set_restore_phase(&id, RestorePhase::Restoring, "attempt-1", 0, "", false)
            .unwrap();
        let text = std::fs::read_to_string(_root.join("containers.json")).unwrap();
        assert!(text.contains("attempt-1") && text.contains("\"restoring\""), "{text}");
        let _ = std::fs::remove_dir_all(&_root);
    }

    #[test]
    fn restore_publication_requires_durable_running_and_rejects_exec() {
        let (_root, engine) = boot_restore_engine("publish");
        let id = engine
            .reserve_restore_container(Some("restored-2".into()), restore_spec(), vec![], restore_intent("token-pub"))
            .unwrap();
        let (_recent, rx) = engine.subscribe();
        engine
            .set_restore_phase(&id, RestorePhase::Restoring, "attempt-9", 4242, "", false)
            .unwrap();
        engine.publish_restored_container(&id, 4242).unwrap();
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert_eq!(c.status, Status::Running);
            assert_eq!(c.pid, 4242);
            assert_eq!(c.restore.as_ref().unwrap().phase, RestorePhase::Published);
            assert!(c.restore.as_ref().unwrap().root_pid == 4242);
        }
        // The start event follows durable publication.
        let mut saw_start = false;
        while let Ok(ev) = rx.try_recv() {
            if ev["Action"] == "start" && ev["Actor"]["ID"] == id {
                saw_start = true;
            }
        }
        assert!(saw_start, "start event must be emitted on publication");
        // Exec is rejected precisely, before any session exists.
        let err = engine
            .exec_create(
                &id,
                ExecConfig {
                    console_size: None,
                    argv: vec!["/bin/true".into()],
                    env: vec![],
                    cwd: "/".into(),
                    user: String::new(),
                    tty: false,
                    stdin: false,
                    privileged: false,
                    internal: false,
                },
            )
            .unwrap_err();
        assert!(
            matches!(&err, Error::Conflict(m) if m.contains("seccomp profile cannot be reconstructed")),
            "{err:?}"
        );
        assert!(engine.exec_ids(&id).is_empty());
        let _ = std::fs::remove_dir_all(&_root);
    }

    #[test]
    fn restore_publication_persistence_failure_reverts_to_agent_committed() {
        let (_root, engine) = boot_restore_engine("persistfail");
        let id = engine
            .reserve_restore_container(Some("restored-3".into()), restore_spec(), vec![], restore_intent("token-pf"))
            .unwrap();
        engine
            .set_restore_phase(&id, RestorePhase::Restoring, "attempt-7", 777, "", false)
            .unwrap();
        // Sabotage containers.json: a directory where the file goes.
        let records = _root.join("containers.json");
        std::fs::remove_file(&records).unwrap();
        std::fs::create_dir(&records).unwrap();
        let err = engine.publish_restored_container(&id, 777).unwrap_err();
        assert!(matches!(err, Error::Io(_)), "{err:?}");
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert_eq!(c.status, Status::Created, "never Running without durable publish");
            let intent = c.restore.as_ref().unwrap();
            assert_eq!(intent.phase, RestorePhase::AgentCommitted);
            assert_eq!(intent.root_pid, 777);
            assert!(intent.degraded);
        }
        // Heal the path: the same-token retry path (publish again) works.
        std::fs::remove_dir(&records).unwrap();
        engine.publish_restored_container(&id, 777).unwrap();
        let st = engine.lock();
        assert_eq!(st.containers[&id].status, Status::Running);
        drop(st);
        let _ = std::fs::remove_dir_all(&_root);
    }

    #[test]
    fn restore_intent_reconciles_on_daemon_restart() {
        let (root, engine) = boot_restore_engine("restart");
        let mut spec = restore_spec();
        spec.restart = RestartPolicy { name: "always".into(), max_retries: 0 };
        let inflight = engine
            .reserve_restore_container(Some("restored-4".into()), spec, vec![], restore_intent("token-rs"))
            .unwrap();
        engine
            .set_restore_phase(&inflight, RestorePhase::Restoring, "attempt-5", 0, "", false)
            .unwrap();
        let published = engine
            .reserve_restore_container(Some("restored-5".into()), restore_spec(), vec![], restore_intent("token-rs2"))
            .unwrap();
        engine.publish_restored_container(&published, 31337).unwrap();
        drop(engine);

        let engine = boot_without_vm(&root);
        // In-flight at daemon death: Degraded, retained, not restartable.
        let intent = engine.restore_intent(&inflight).unwrap();
        assert_eq!(intent.phase, RestorePhase::Degraded);
        assert!(intent.degraded);
        assert_eq!(intent.error_code, "checkpoint_restore_daemon_restarted");
        let err = engine.start(&inflight).unwrap_err();
        assert!(matches!(&err, Error::Conflict(m) if m.contains("did not complete")), "{err:?}");
        // Published+Running at daemon death: normal semantics (Exited),
        // its Spec is startable as a fresh start from the image.
        {
            let st = engine.lock();
            let c = &st.containers[&published];
            assert_eq!(c.status, Status::Exited);
            assert_eq!(c.exit_code, 255);
            assert_eq!(c.restore.as_ref().unwrap().phase, RestorePhase::Published);
        }
        assert!(engine.restore_by_token("token-rs2").is_some());
        let _ = std::fs::remove_dir_all(&root);
    }
}
