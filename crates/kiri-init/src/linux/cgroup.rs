//! A container's cgroup: limits (`--memory`, `--cpus`, `--pids-limit`,
//! `docker update`), freezing (`docker pause`), and what `docker stats` and
//! `docker top` read.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use kiri_proto::{ContainerStats, Limits, avail};

use super::sys;

/// Writes a single cgroup v2 control file without `O_CREAT`: on kernfs,
/// `O_CREAT` against a missing control file fails with `EACCES` instead of
/// `ENOENT`. When a controller is held by cgroup v1 (stock WSL 2 hybrid
/// tree) or not delegated to this cgroup, its control files do not exist;
/// skip them instead of failing container start, and note when an explicit
/// limit could not be applied.
fn write_control(dir: &Path, file: &str, value: &str, requested: bool) -> io::Result<()> {
    match OpenOptions::new().write(true).truncate(true).open(dir.join(file)) {
        Ok(mut f) => f.write_all(value.as_bytes()).map_err(|e| io::Error::new(e.kind(), format!("{file}: {e}"))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if requested {
                eprintln!("kiri-init: {file} unavailable in this cgroup v2 hierarchy (controller held by cgroup v1 or not delegated); skipping limit");
            }
            Ok(())
        }
        Err(e) => Err(io::Error::new(e.kind(), format!("{file}: {e}"))),
    }
}

/// Writes the limits into the cgroup. Zero fields mean "no limit".
pub fn apply_limits(dir: &Path, l: &Limits) -> io::Result<()> {
    if !dir.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{}: cgroup directory not found", dir.display())));
    }
    let mem = if l.memory_max == 0 { "max".into() } else { l.memory_max.to_string() };
    write_control(dir, "memory.max", &mem, l.memory_max != 0)?;
    // Docker's `--memory-swap`, worked out by the daemon. The VM has no swap,
    // so it matters on a Linux host, which may. A kernel without swap or a
    // hybrid cgroup tree without the memory controller has no such file; open
    // without `O_CREAT` so we never create fake files or hit kernfs `EACCES`.
    if let Ok(mut f) = OpenOptions::new().write(true).truncate(true).open(dir.join("memory.swap.max")) {
        let swap = if l.swap_max == kiri_proto::NO_LIMIT { "max".into() } else { l.swap_max.to_string() };
        let _ = f.write_all(swap.as_bytes());
    }
    let period = if l.cpu_period == 0 { 100_000 } else { l.cpu_period };
    let cpu_max = if l.cpu_quota == 0 { format!("max {period}") } else { format!("{} {period}", l.cpu_quota) };
    write_control(dir, "cpu.max", &cpu_max, l.cpu_quota != 0)?;
    let cpu_weight = if l.cpu_weight == 0 { "100".into() } else { l.cpu_weight.clamp(1, 10_000).to_string() };
    write_control(dir, "cpu.weight", &cpu_weight, l.cpu_weight != 0)?;
    let pids = if l.pids_max == 0 { "max".into() } else { l.pids_max.to_string() };
    write_control(dir, "pids.max", &pids, l.pids_max != 0)?;
    Ok(())
}

/// Writes CRI unified cgroup entries (`memory.high`, `memory.oom.group`,
/// …) into the container cgroup (M2.6c). Same missing-controller
/// semantics as the fixed limits: a control file the hierarchy does
/// not delegate is skipped with a note, never fabricated.
pub fn apply_unified(dir: &Path, entries: &[(String, String)]) -> io::Result<()> {
    if !dir.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{}: cgroup directory not found", dir.display())));
    }
    for (key, value) in entries {
        write_control(dir, key, value, true)?;
    }
    Ok(())
}

/// Freezes or thaws every process in the cgroup, and waits until it is so.
pub fn freeze(dir: &Path, frozen: bool) -> io::Result<()> {
    fs::write(dir.join("cgroup.freeze"), if frozen { "1" } else { "0" })?;
    let want = if frozen { "frozen 1" } else { "frozen 0" };
    for _ in 0..200 {
        if fs::read_to_string(dir.join("cgroup.events"))?.lines().any(|l| l == want) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "the container did not freeze in time"))
}

fn keyed_opt(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| l.strip_prefix(key).and_then(|v| v.strip_prefix(' '))).and_then(|v| v.trim().parse().ok())
}

fn keyed(text: &str, key: &str) -> u64 {
    keyed_opt(text, key).unwrap_or(0)
}

/// One `key value` line's value, by exact first token. `None` when the
/// key is absent *or* its value does not parse — a malformed field is
/// unavailable, never a genuine zero. (Unlike [`keyed_opt`], the key
/// must be the whole first token, so `kernel` cannot match
/// `kernel_stack`.)
fn keyed_token(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next() == Some(key))
            .then(|| it.next()?.parse().ok())
            .flatten()
    })
}

/// What one `cpu.stat` reading actually contained, per field. A field
/// is `Some` only when its own key was present and parsed; one field
/// being present says nothing about the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct CpuStat {
    usage: Option<u64>,
    user: Option<u64>,
    system: Option<u64>,
    periods: Option<u64>,
    throttled_periods: Option<u64>,
    throttled_usec: Option<u64>,
}

fn parse_cpu_stat(cpu_stat: &str) -> CpuStat {
    // cgroup v2 reports `throttled_usec` in microseconds; cgroup v1
    // reports `throttled_time` in nanoseconds.
    let throttled_usec = keyed_token(cpu_stat, "throttled_usec")
        .or_else(|| keyed_token(cpu_stat, "throttled_time").map(|ns| ns / 1000));
    CpuStat {
        usage: keyed_token(cpu_stat, "usage_usec"),
        user: keyed_token(cpu_stat, "user_usec"),
        system: keyed_token(cpu_stat, "system_usec"),
        periods: keyed_token(cpu_stat, "nr_periods"),
        throttled_periods: keyed_token(cpu_stat, "nr_throttled"),
        throttled_usec,
    }
}

/// CPU throttling counters from `cpu.stat`: `(nr_periods, nr_throttled, throttled_usec)`.
/// cgroup v2 reports `throttled_usec` in microseconds; cgroup v1 reports
/// `throttled_time` in nanoseconds. Missing fields read as 0 here; the
/// availability-aware path is [`parse_cpu_stat`] via [`stats`].
fn cpu_throttling(cpu_stat: &str) -> (u64, u64, u64) {
    let p = parse_cpu_stat(cpu_stat);
    (
        p.periods.unwrap_or(0),
        p.throttled_periods.unwrap_or(0),
        p.throttled_usec.unwrap_or(0),
    )
}

/// The `memory.max` limit, as read: a finite byte limit, successfully
/// determined-unlimited (`max`), or unavailable (file unreadable — the
/// caller handles the read error — or malformed). Unavailable is
/// deliberately distinct from unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemMax {
    Finite(u64),
    Unlimited,
    Unavailable,
}

fn parse_memory_max(content: &str) -> MemMax {
    match content.trim() {
        "max" => MemMax::Unlimited,
        v => v.parse::<u64>().map_or(MemMax::Unavailable, MemMax::Finite),
    }
}

/// Aggregated `(read_bytes, write_bytes)` from `io.stat` content, each
/// tracked independently. A family is `None` (unavailable) when:
///
/// - any device line carries a malformed `rbytes=`/`wbytes=` value, or
/// - any device line lacks that family's field entirely (the kernel
///   writes both fields on every device line, so a missing field means
///   the aggregate would be incomplete rather than a genuine zero).
///
/// An empty (zero-byte) but successfully read file is a legitimate
/// fully-available zero: the `io` controller is present and accounts
/// no devices yet. A caller that could not read the file at all passes
/// no content and must report both families unavailable.
fn parse_io_stat(content: &str) -> (Option<u64>, Option<u64>) {
    let mut read: Option<u64> = Some(0);
    let mut write: Option<u64> = Some(0);
    for line in content.lines().filter(|l| !l.trim().is_empty()) {
        // `Some(Some(v))` = field present and parsed; `Some(None)` =
        // present but malformed; `None` = absent on this line.
        let (mut line_read, mut line_write): (Option<Option<u64>>, Option<Option<u64>>) =
            (None, None);
        for field in line.split_whitespace().skip(1) {
            if let Some(v) = field.strip_prefix("rbytes=") {
                line_read = Some(v.parse().ok());
            } else if let Some(v) = field.strip_prefix("wbytes=") {
                line_write = Some(v.parse().ok());
            }
        }
        read = match (read, line_read) {
            (Some(total), Some(Some(v))) => Some(total.saturating_add(v)),
            _ => None,
        };
        write = match (write, line_write) {
            (Some(total), Some(Some(v))) => Some(total.saturating_add(v)),
            _ => None,
        };
    }
    (read, write)
}

/// Aggregated `(rx_bytes, rx_packets, tx_bytes, tx_packets)` from
/// `/proc/<pid>/net/dev` content, summed over every interface but
/// loopback (as Docker sums them). `None` when the content is not a
/// well-formed `net/dev` table: fewer than the two header lines, a
/// non-loopback line with fewer than ten fields, or a needed counter
/// that does not parse. Fields are taken positionally from the token
/// stream, exactly as the kernel writes them. A successfully read
/// namespace with only loopback (or no) interfaces is `Some` zeros —
/// a genuine measurement of an idle namespace, distinct from an
/// unreadable one, which the caller signals by not calling this.
fn parse_net_dev(content: &str) -> Option<(u64, u64, u64, u64)> {
    let mut lines = content.lines();
    lines.next()?;
    lines.next()?;
    let (mut rx_bytes, mut rx_packets, mut tx_bytes, mut tx_packets) = (0u64, 0u64, 0u64, 0u64);
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let (name, rest) = line.split_once(':')?;
        if name.trim() == "lo" {
            continue;
        }
        let v: Vec<&str> = rest.split_whitespace().collect();
        if v.len() < 10 {
            return None;
        }
        let field = |i: usize| v[i].parse::<u64>().ok();
        rx_bytes = rx_bytes.saturating_add(field(0)?);
        rx_packets = rx_packets.saturating_add(field(1)?);
        tx_bytes = tx_bytes.saturating_add(field(8)?);
        tx_packets = tx_packets.saturating_add(field(9)?);
    }
    Some((rx_bytes, rx_packets, tx_bytes, tx_packets))
}

/// What the cgroup holds and cannot give back, in bytes: anonymous, shared
/// and kernel memory from memory.stat. The page cache is left out (the
/// kernel drops it when asked), and so are a balloon's pages, which belong
/// to a driver and are charged nowhere: MemTotal minus MemAvailable counts
/// both as used, which is why the window read nonsense. None when the
/// cgroup has no memory.stat (the root's came with Linux 5.8).
pub fn held(dir: &Path) -> Option<u64> {
    let stat = fs::read_to_string(dir.join("memory.stat")).ok()?;
    // "kernel" sums the rest since 5.18; before that, add them up.
    let kernel = match keyed(&stat, "kernel") {
        0 => ["kernel_stack", "pagetables", "percpu", "sock", "vmalloc", "slab"].iter().map(|k| keyed(&stat, k)).sum(),
        k => k,
    };
    Some(keyed(&stat, "anon") + keyed(&stat, "shmem") + kernel)
}

/// Whether the kernel killed a process in the cgroup (or below it) for
/// memory: its own limit, or the whole VM running out.
pub fn oom_killed(dir: &Path) -> bool {
    fs::read_to_string(dir.join("memory.events")).is_ok_and(|e| keyed(&e, "oom_kill") > 0)
}

/// How starved of memory the guest is: PSI's "full avg10" (the share of the
/// last 10 s in which every task waited on memory), in hundredths of a
/// percent, and the processes killed for memory since boot.
pub fn memory_trouble() -> (u64, u64) {
    let stall = fs::read_to_string("/proc/pressure/memory").ok().and_then(|p| full_avg10(&p));
    let kills = fs::read_to_string("/proc/vmstat").map(|v| keyed(&v, "oom_kill")).unwrap_or(0);
    (stall.unwrap_or(0), kills)
}

/// "full avg10" from a PSI file, in hundredths of a percent.
fn full_avg10(psi: &str) -> Option<u64> {
    let full = psi.lines().find(|l| l.starts_with("full "))?;
    let avg = full.split_whitespace().find_map(|f| f.strip_prefix("avg10="))?;
    avg.parse::<f64>().ok().map(|v| (v * 100.0).round() as u64)
}

/// What `docker stats` shows, from the cgroup and the process's network namespace.
///
/// Every field is measured independently: its [`avail`] bit in
/// `ContainerStats::available` is set only when its own source was
/// successfully read and parsed (a parsed zero sets the bit; a missing,
/// unreadable or malformed source leaves the bit clear and the value
/// at 0, which consumers must not report as a measurement). No
/// filesystem walk: each source is one small documented file.
pub fn stats(dir: &Path, pid: libc::pid_t) -> io::Result<ContainerStats> {
    let mut s = ContainerStats {
        read_ns: sys::boottime_ns(),
        // SAFETY: sysconf has no preconditions.
        online_cpus: unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.max(1) as u32,
        ..Default::default()
    };
    let mut available: u64 = 0;

    if let Ok(cpu) = fs::read_to_string(dir.join("cpu.stat")) {
        let p = parse_cpu_stat(&cpu);
        if let Some(v) = p.usage {
            s.cpu_usage_usec = v;
            available |= avail::CPU_USAGE;
        }
        if let Some(v) = p.user {
            s.cpu_user_usec = v;
            available |= avail::CPU_USER;
        }
        if let Some(v) = p.system {
            s.cpu_system_usec = v;
            available |= avail::CPU_SYSTEM;
        }
        if let Some(v) = p.periods {
            s.cpu_periods = v;
            available |= avail::CPU_PERIODS;
        }
        if let Some(v) = p.throttled_periods {
            s.cpu_throttled_periods = v;
            available |= avail::CPU_THROTTLED_PERIODS;
        }
        if let Some(v) = p.throttled_usec {
            s.cpu_throttled_usec = v;
            available |= avail::CPU_THROTTLED_USEC;
        }
    }
    if let Ok(v) = fs::read_to_string(dir.join("memory.current")) {
        if let Ok(v) = v.trim().parse::<u64>() {
            s.mem_current = v;
            available |= avail::MEM_CURRENT;
        }
    }
    if let Ok(mem_stat) = fs::read_to_string(dir.join("memory.stat")) {
        if let Some(v) = keyed_token(&mem_stat, "inactive_file") {
            s.mem_inactive_file = v;
            available |= avail::MEM_INACTIVE_FILE;
        }
    }
    if let Ok(content) = fs::read_to_string(dir.join("memory.max")) {
        match parse_memory_max(&content) {
            MemMax::Finite(v) => {
                s.mem_max = v;
                available |= avail::MEM_LIMIT;
            }
            // Successfully read `max`: the limit was determined to be
            // unlimited — available, with the conventional 0 encoding.
            MemMax::Unlimited => {
                s.mem_max = 0;
                available |= avail::MEM_LIMIT;
            }
            MemMax::Unavailable => {}
        }
    }
    if let Ok(v) = fs::read_to_string(dir.join("pids.current")) {
        if let Ok(v) = v.trim().parse::<u32>() {
            s.pids = v;
            available |= avail::PIDS;
        }
    }
    if let Ok(content) = fs::read_to_string(dir.join("io.stat")) {
        let (read, write) = parse_io_stat(&content);
        if let Some(v) = read {
            s.io_read_bytes = v;
            available |= avail::IO_READ;
        }
        if let Some(v) = write {
            s.io_write_bytes = v;
            available |= avail::IO_WRITE;
        }
    }
    // The first line of /proc/stat: total ticks the VM's CPUs spent.
    if let Some(line) = fs::read_to_string("/proc/stat")?.lines().next() {
        s.system_ticks = line
            .split_whitespace()
            .skip(1)
            .filter_map(|v| v.parse::<u64>().ok())
            .sum();
    }
    // Every interface but loopback, as Docker sums them. An unreadable
    // namespace (no such process, permission) claims nothing; a parsed
    // one claims all four counters, zeros included.
    if let Ok(content) = fs::read_to_string(format!("/proc/{pid}/net/dev")) {
        if let Some((rx_bytes, rx_packets, tx_bytes, tx_packets)) = parse_net_dev(&content) {
            s.rx_bytes = rx_bytes;
            s.rx_packets = rx_packets;
            s.tx_bytes = tx_bytes;
            s.tx_packets = tx_packets;
            available |= avail::NET_RX_BYTES
                | avail::NET_RX_PACKETS
                | avail::NET_TX_BYTES
                | avail::NET_TX_PACKETS;
        }
    }
    s.available = available;
    Ok(s)
}

/// Every process in the cgroup and the ones below it.
fn pids(dir: &Path, out: &mut Vec<libc::pid_t>) {
    for line in fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default().lines() {
        if let Ok(p) = line.trim().parse() {
            out.push(p);
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                pids(&e.path(), out);
            }
        }
    }
}

/// `docker top`: one tab-separated line per process. The first seven fields
/// are `ps -ef`'s (user pid ppid c stime tty time); then what other `ps_args`
/// columns need (comm stat rss-KiB vsz-KiB %cpu %mem elapsed-secs cpu-secs
/// uid, then `-l`'s F, kernel priority, nice and SZ in pages); the command
/// line last. The host picks and formats the columns.
pub fn top(dir: &Path) -> Vec<String> {
    let mut list = Vec::new();
    pids(dir, &mut list);
    list.sort_unstable();
    // SAFETY: sysconf has no preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    // SAFETY: as above.
    let page_kib = (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1024) as u64) / 1024;
    let mem_kib = super::meminfo().0.max(1);
    let uptime_secs: f64 = fs::read_to_string("/proc/uptime").ok().and_then(|u| u.split_whitespace().next()?.parse().ok()).unwrap_or(0.0);
    let boot_unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0) - uptime_secs;
    let mut out = Vec::with_capacity(list.len());
    for pid in list {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
        // The command name is in parentheses and may hold spaces.
        let Some(close) = stat.rfind(')') else { continue };
        let f: Vec<&str> = stat[close + 2..].split_whitespace().collect();
        if f.len() < 22 {
            continue;
        }
        let num = |i: usize| f[i].parse::<i64>().unwrap_or(0);
        let ppid = f[1];
        let tty_nr = num(4) as u32;
        let ticks = (num(11) + num(12)).max(0) as u64;
        let start_ticks = num(19).max(0) as u64;
        let started = boot_unix + start_ticks as f64 / hz as f64;
        let elapsed = (uptime_secs - start_ticks as f64 / hz as f64).max(0.01);
        let cpu = (ticks as f64 / hz as f64) / elapsed * 100.0;
        let c = cpu as u64;
        let uid = fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("Uid:").and_then(|v| v.split_whitespace().next().map(str::to_owned))))
            .unwrap_or_default();
        let user = if uid == "0" { "root".to_owned() } else { uid.clone() };
        let comm = stat[stat.find('(').map_or(0, |i| i + 1)..close].replace('\t', " ");
        let cmd = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let mut cmd = String::from_utf8_lossy(&cmd).replace(['\0', '\t'], " ").trim().to_owned();
        if cmd.is_empty() {
            cmd = format!("[{comm}]");
        }
        let secs = ticks / hz;
        let time = format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60);
        let stime = {
            let t = started as i64;
            let day = t.rem_euclid(86_400);
            format!("{:02}:{:02}", day / 3600, day / 60 % 60)
        };
        let tty = if tty_nr == 0 { "?".to_owned() } else { format!("pts/{}", tty_nr & 0xff) };
        // ps's STAT: the state, then < or N (nice), s (session leader), l
        // (threads), + (foreground).
        let mut stat_col = f[0].to_owned();
        let nice = num(16);
        if nice < 0 {
            stat_col.push('<');
        } else if nice > 0 {
            stat_col.push('N');
        }
        if num(3) == pid as i64 {
            stat_col.push('s');
        }
        if num(17) > 1 {
            stat_col.push('l');
        }
        if num(5) > 0 && num(5) == num(2) {
            stat_col.push('+');
        }
        let rss = num(21).max(0) as u64 * page_kib;
        let vsz = num(20).max(0) as u64 / 1024;
        let mem = rss as f64 * 100.0 / mem_kib as f64;
        // ps's F: forked but not exec'd (1), used superuser privileges (4).
        let flags = (f[6].parse::<u64>().unwrap_or(0) >> 6) & 7;
        let prio = num(15);
        // ps prints no nice value for a real-time policy (not OTHER or BATCH).
        let ni = match f.get(38).map(|p| p.parse::<i64>().unwrap_or(0)) {
            Some(p) if p != 0 && p != 3 => "-".to_owned(),
            _ => nice.to_string(),
        };
        let sz = vsz / page_kib;
        out.push(format!(
            "{user}\t{pid}\t{ppid}\t{c}\t{stime}\t{tty}\t{time}\t{comm}\t{stat_col}\t{rss}\t{vsz}\t{cpu:.1}\t{mem:.1}\t{}\t{secs}\t{uid}\t{flags}\t{prio}\t{ni}\t{sz}\t{cmd}",
            elapsed as u64
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_pressure_reads_full_avg10() {
        let psi = "some avg10=100.00 avg60=100.00 avg300=98.32 total=1712105326\nfull avg10=91.73 avg60=94.09 avg300=81.92 total=1200142082\n";
        assert_eq!(full_avg10(psi), Some(9173));
        assert_eq!(full_avg10("some avg10=1.00 avg60=0 avg300=0 total=1\n"), None, "no full line");
    }

    #[test]
    fn oom_kills_come_from_their_line() {
        assert_eq!(keyed("low 0\nhigh 0\nmax 3\noom 2\noom_kill 1\noom_group_kill 0\n", "oom_kill"), 1);
        assert_eq!(keyed("pgfault 9\noom_kill 0\n", "oom_kill"), 0);
    }

    fn temp_cgroup(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kiri-cg-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn apply_limits_writes_all_files_when_controllers_exist() {
        let dir = temp_cgroup("all");
        for f in ["memory.max", "memory.swap.max", "cpu.max", "cpu.weight", "pids.max"] {
            fs::write(dir.join(f), "").unwrap();
        }
        let lim = Limits { memory_max: 67_108_864, cpu_quota: 50_000, cpu_period: 100_000, cpu_weight: 250, pids_max: 64, shm_size: 0, swap_max: 67_108_864 };
        apply_limits(&dir, &lim).unwrap();
        assert_eq!(fs::read_to_string(dir.join("memory.max")).unwrap(), "67108864");
        assert_eq!(fs::read_to_string(dir.join("memory.swap.max")).unwrap(), "67108864");
        assert_eq!(fs::read_to_string(dir.join("cpu.max")).unwrap(), "50000 100000");
        assert_eq!(fs::read_to_string(dir.join("cpu.weight")).unwrap(), "250");
        assert_eq!(fs::read_to_string(dir.join("pids.max")).unwrap(), "64");

        // Zero swap (`--memory-swap == --memory`) and unlimited swap (`-1`).
        apply_limits(&dir, &Limits { swap_max: 0, ..lim }).unwrap();
        assert_eq!(fs::read_to_string(dir.join("memory.swap.max")).unwrap(), "0");
        apply_limits(&dir, &Limits { swap_max: kiri_proto::NO_LIMIT, ..lim }).unwrap();
        assert_eq!(fs::read_to_string(dir.join("memory.swap.max")).unwrap(), "max");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_unified_writes_entries_and_skips_missing_files() {
        let dir = temp_cgroup("unified");
        fs::write(dir.join("memory.high"), "").unwrap();
        fs::write(dir.join("memory.oom.group"), "").unwrap();
        apply_unified(
            &dir,
            &[
                ("memory.high".to_string(), "max".to_string()),
                ("memory.oom.group".to_string(), "1".to_string()),
                // Not delegated in this fake tree: skipped, not created.
                ("memory.min".to_string(), "0".to_string()),
            ],
        )
        .unwrap();
        assert_eq!(fs::read_to_string(dir.join("memory.high")).unwrap(), "max");
        assert_eq!(fs::read_to_string(dir.join("memory.oom.group")).unwrap(), "1");
        assert!(!dir.join("memory.min").exists(), "missing control files are never fabricated");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_limits_skips_missing_controllers_on_hybrid_tree() {
        // Hybrid cgroup v2 directory whose controllers are bound to v1: none of
        // memory.max, memory.swap.max, cpu.max, cpu.weight or pids.max exist.
        let dir = temp_cgroup("hybrid");
        let lim = Limits { memory_max: 67_108_864, cpu_quota: 50_000, cpu_period: 100_000, cpu_weight: 250, pids_max: 64, shm_size: 134_217_728, swap_max: 67_108_864 };
        apply_limits(&dir, &lim).unwrap();
        // OpenOptions without O_CREAT must not create fake files either.
        assert!(!dir.join("memory.max").exists());
        assert!(!dir.join("memory.swap.max").exists());
        assert!(!dir.join("cpu.max").exists());
        assert!(!dir.join("pids.max").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_limits_skips_missing_swap_file_when_memory_exists() {
        // Kernel without swap accounting (or VM kernel with no swap): memory.max
        // exists, memory.swap.max does not.
        let dir = temp_cgroup("no-swap");
        fs::write(dir.join("memory.max"), "").unwrap();
        let lim = Limits { memory_max: 67_108_864, swap_max: 33_554_432, ..Default::default() };
        apply_limits(&dir, &lim).unwrap();
        assert_eq!(fs::read_to_string(dir.join("memory.max")).unwrap(), "67108864");
        assert!(!dir.join("memory.swap.max").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_limits_writes_available_subset_of_controllers() {
        let dir = temp_cgroup("subset");
        fs::write(dir.join("pids.max"), "").unwrap();
        let lim = Limits { memory_max: 67_108_864, pids_max: 32, ..Default::default() };
        apply_limits(&dir, &lim).unwrap();
        assert_eq!(fs::read_to_string(dir.join("pids.max")).unwrap(), "32");
        assert!(!dir.join("memory.max").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cpu_throttling_reads_v2_and_v1_formats() {
        let v2 = "usage_usec 12345\nuser_usec 10000\nsystem_usec 2345\nnr_periods 12\nnr_throttled 5\nthrottled_usec 43210\n";
        assert_eq!(cpu_throttling(v2), (12, 5, 43_210));

        let v2_zero = "usage_usec 500\nnr_periods 4\nnr_throttled 0\nthrottled_usec 0\n";
        assert_eq!(cpu_throttling(v2_zero), (4, 0, 0));

        let v1 = "nr_periods 12\nnr_throttled 5\nthrottled_time 43210000\n";
        assert_eq!(cpu_throttling(v1), (12, 5, 43_210));

        assert_eq!(cpu_throttling(""), (0, 0, 0));
    }

    #[test]
    fn cpu_stat_fields_are_tracked_independently() {
        // Valid nonzeros and a valid zero all parse.
        let full = "usage_usec 10\nuser_usec 0\nsystem_usec 4\nnr_periods 3\nnr_throttled 0\nthrottled_usec 25\n";
        let p = parse_cpu_stat(full);
        assert_eq!(p.usage, Some(10));
        assert_eq!(p.user, Some(0), "a parsed zero is a measurement");
        assert_eq!(p.system, Some(4));
        assert_eq!(p.periods, Some(3));
        assert_eq!(p.throttled_periods, Some(0));
        assert_eq!(p.throttled_usec, Some(25));

        // Missing keys: only the missing field is unavailable.
        let p = parse_cpu_stat("usage_usec 10\nsystem_usec 4\n");
        assert_eq!(p.usage, Some(10));
        assert_eq!(p.user, None);
        assert_eq!(p.periods, None);
        assert_eq!(p.throttled_usec, None);

        // Malformed values are unavailable, not zero.
        let p = parse_cpu_stat("usage_usec nope\nuser_usec 5\nsystem_usec 4.5\n");
        assert_eq!(p.usage, None);
        assert_eq!(p.user, Some(5));
        assert_eq!(p.system, None);

        // cgroup v1 throttled_time (nanoseconds) converts to microseconds
        // and still counts as available.
        let p = parse_cpu_stat("throttled_time 43210000\n");
        assert_eq!(p.throttled_usec, Some(43_210));

        // Exact-token matching: `user_usec` must not be read out of a
        // longer key, and nothing parses from empty content.
        assert_eq!(parse_cpu_stat(""), CpuStat::default());
        assert_eq!(parse_cpu_stat("xuser_usec 9\n").user, None);
    }

    #[test]
    fn memory_max_distinguishes_finite_unlimited_and_unavailable() {
        assert_eq!(parse_memory_max("4096\n"), MemMax::Finite(4096));
        assert_eq!(parse_memory_max("max\n"), MemMax::Unlimited);
        assert_eq!(parse_memory_max("max"), MemMax::Unlimited);
        assert_eq!(parse_memory_max(""), MemMax::Unavailable);
        assert_eq!(parse_memory_max("soon\n"), MemMax::Unavailable);
        assert_eq!(parse_memory_max("-1\n"), MemMax::Unavailable);
    }

    #[test]
    fn io_stat_aggregates_and_tracks_families_independently() {
        let two = "8:0 rbytes=100 wbytes=40 rios=3 wios=2\n8:16 rbytes=23 wbytes=7 rios=1 wios=1\n";
        assert_eq!(parse_io_stat(two), (Some(123), Some(47)));

        // Successfully read but empty: a legitimate available zero.
        assert_eq!(parse_io_stat(""), (Some(0), Some(0)));
        assert_eq!(parse_io_stat("\n"), (Some(0), Some(0)));

        // One malformed read value poisons only the read family.
        let bad_read = "8:0 rbytes=many wbytes=40\n8:16 rbytes=23 wbytes=7\n";
        assert_eq!(parse_io_stat(bad_read), (None, Some(47)));

        // A device line missing wbytes makes the write aggregate
        // incomplete rather than silently partial.
        let missing_write = "8:0 rbytes=100 wbytes=40\n8:16 rbytes=23 rios=1\n";
        assert_eq!(parse_io_stat(missing_write), (Some(123), None));

        // Genuine zero counters on real device lines stay available.
        let zeros = "8:0 rbytes=0 wbytes=0 rios=0 wios=0\n";
        assert_eq!(parse_io_stat(zeros), (Some(0), Some(0)));
    }

    #[test]
    fn net_dev_aggregates_non_loopback_and_rejects_malformed() {
        // Header lines, then lo (skipped), eth0, eth1.
        let content = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 999 9 0 0 0 0 0 0 999 9 0 0 0 0 0 0\n  eth0: 1000 10 1 2 0 0 0 0 2000 20 3 4 0 0 0 0\n  eth1:    5  1 0 0 0 0 0 0    6  2 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(content), Some((1005, 11, 2006, 22)));

        // Only loopback: a genuine, available zero measurement.
        let lo_only = "h1\nh2\n    lo: 999 9 0 0 0 0 0 0 999 9 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(lo_only), Some((0, 0, 0, 0)));

        // Headers but no interfaces at all: also an available zero.
        assert_eq!(parse_net_dev("h1\nh2\n"), Some((0, 0, 0, 0)));

        // Unreadable-source shapes: no headers, short lines, and a
        // malformed needed counter are all unavailable, not zero.
        assert_eq!(parse_net_dev(""), None);
        assert_eq!(parse_net_dev("only-one-line\n"), None);
        assert_eq!(parse_net_dev("h1\nh2\n  eth0: 100 10 0\n"), None);
        assert_eq!(
            parse_net_dev("h1\nh2\n  eth0: many 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n"),
            None
        );
    }

    #[test]
    fn stats_marks_only_successfully_parsed_measurements_available() {
        // A full fake cgroup tree: every source present and valid.
        let dir = temp_cgroup("full-stats");
        fs::write(dir.join("cpu.stat"), "usage_usec 100\nuser_usec 60\nsystem_usec 40\nnr_periods 2\nnr_throttled 1\nthrottled_usec 5\n").unwrap();
        fs::write(dir.join("memory.current"), "8000\n").unwrap();
        fs::write(dir.join("memory.stat"), "anon 100\ninactive_file 3000\n").unwrap();
        fs::write(dir.join("memory.max"), "16000\n").unwrap();
        fs::write(dir.join("pids.current"), "4\n").unwrap();
        fs::write(
            dir.join("io.stat"),
            "8:0 rbytes=10 wbytes=20 rios=1 wios=1\n",
        )
        .unwrap();
        let s = stats(&dir, std::process::id() as libc::pid_t).unwrap();
        assert_eq!(s.cpu_usage_usec, 100);
        assert_eq!(s.mem_current, 8000);
        assert_eq!(s.mem_inactive_file, 3000);
        assert_eq!(s.mem_max, 16000);
        assert_eq!(s.pids, 4);
        assert_eq!(s.io_read_bytes, 10);
        assert_eq!(s.io_write_bytes, 20);
        for flag in [
            avail::CPU_USAGE,
            avail::CPU_USER,
            avail::CPU_SYSTEM,
            avail::CPU_PERIODS,
            avail::CPU_THROTTLED_PERIODS,
            avail::CPU_THROTTLED_USEC,
            avail::MEM_CURRENT,
            avail::MEM_INACTIVE_FILE,
            avail::MEM_LIMIT,
            avail::PIDS,
            avail::IO_READ,
            avail::IO_WRITE,
        ] {
            assert!(s.has(flag), "flag {flag:#x} set");
        }
        let _ = fs::remove_dir_all(&dir);

        // An empty directory: nothing is measured (network is the test
        // process's own real namespace, so only cgroup bits are judged).
        let dir = temp_cgroup("empty-stats");
        let s = stats(&dir, std::process::id() as libc::pid_t).unwrap();
        assert_eq!(
            s.available
                & (avail::ALL
                    & !avail::NET_RX_BYTES
                    & !avail::NET_RX_PACKETS
                    & !avail::NET_TX_BYTES
                    & !avail::NET_TX_PACKETS),
            0
        );
        assert_eq!(s.mem_current, 0);
        assert_eq!(s.pids, 0);
        let _ = fs::remove_dir_all(&dir);

        // Unlimited limit: MEM_LIMIT set with the 0 encoding; a malformed
        // pids.current claims nothing; a malformed cpu.stat field claims
        // only itself missing.
        let dir = temp_cgroup("unlimited-stats");
        fs::write(dir.join("cpu.stat"), "usage_usec 7\nuser_usec bogus\n").unwrap();
        fs::write(dir.join("memory.max"), "max\n").unwrap();
        fs::write(dir.join("pids.current"), "many\n").unwrap();
        let s = stats(&dir, std::process::id() as libc::pid_t).unwrap();
        assert!(s.has(avail::CPU_USAGE));
        assert!(
            !s.has(avail::CPU_USER),
            "malformed user_usec is unavailable, not zero"
        );
        assert!(
            s.has(avail::MEM_LIMIT),
            "read `max` is a determined-unlimited limit"
        );
        assert_eq!(s.mem_max, 0);
        assert!(!s.has(avail::PIDS), "malformed pids.current is unavailable");
        assert!(
            !s.has(avail::MEM_CURRENT),
            "missing memory.current is unavailable"
        );
        let _ = fs::remove_dir_all(&dir);

        // Source files that cannot be read (here: a directory where a
        // file belongs, which read_to_string rejects) claim nothing.
        let dir = temp_cgroup("unreadable-stats");
        fs::create_dir(dir.join("memory.current")).unwrap();
        fs::create_dir(dir.join("pids.current")).unwrap();
        let s = stats(&dir, std::process::id() as libc::pid_t).unwrap();
        assert!(!s.has(avail::MEM_CURRENT));
        assert!(!s.has(avail::PIDS));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_limits_errors_when_cgroup_dir_is_missing() {
        let missing = std::env::temp_dir().join(format!("kiri-cg-missing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&missing);
        let err = apply_limits(&missing, &Limits { memory_max: 67_108_864, ..Default::default() }).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
