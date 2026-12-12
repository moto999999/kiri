//! Fd-relative, no-follow extraction of a verified upper-layer tar
//! (M2.19 §6 steps 4–9).
//!
//! The archive is untrusted input even after its SHA-256 verifies
//! (a checksum proves integrity, not safety): every path is
//! validated component-wise (no absolute paths, no `..`, no interior
//! `.`), every directory is opened with `openat(O_NOFOLLOW)`, files
//! are created with `O_EXCL|O_NOFOLLOW` relative to a parent dirfd,
//! hardlinks may only target regular files already extracted inside
//! the tree, and device nodes other than the overlay whiteout
//! (char 0:0) are rejected. Symlink *contents* are never followed by
//! the extractor (a symlink entry is created, never traversed);
//! symlink targets are container-internal names, safe by overlay
//! construction once mounted.
//!
//! Directory metadata (mode/owner/xattrs/times) is applied after
//! all entries, deepest first, so creating children cannot clobber
//! a parent dir's recorded mtime. Ownership/xattr failures are
//! errors, never silent skips: an upper that cannot be reproduced
//! faithfully must not be mounted quietly degraded.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
use std::path::Path;

use tar::{Archive, EntryType};

/// Extraction bounds (fault-injection tests shrink them).
#[derive(Debug, Clone, Copy)]
pub struct ExtractLimits {
    pub max_entries: usize,
    pub max_logical_bytes: u64,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        ExtractLimits {
            max_entries: 1_000_000,
            max_logical_bytes: 64 << 30,
        }
    }
}

/// Fault-injection seam for tests (production: all `None`/`false`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ExtractFaults {
    /// Fail after this many entries were extracted.
    pub after_entries: Option<usize>,
    /// Fail the first xattr application.
    pub xattr_fail: bool,
    /// Fail with ENOSPC once logical bytes written exceed this.
    pub enospc_after_bytes: Option<u64>,
}

#[derive(Debug)]
pub enum ExtractError {
    /// Archive structure/paths are unsafe or malformed.
    Corrupt(String),
    /// Entry kind or metadata we refuse to reproduce.
    Unsupported(String),
    Io(io::Error),
}

impl From<io::Error> for ExtractError {
    fn from(e: io::Error) -> Self {
        ExtractError::Io(e)
    }
}

impl std::fmt::Display for ExtractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExtractError::Corrupt(s) => write!(f, "corrupt archive: {s}"),
            ExtractError::Unsupported(s) => write!(f, "unsupported archive entry: {s}"),
            ExtractError::Io(e) => write!(f, "{e}"),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ExtractStats {
    pub entries: u32,
    pub logical_bytes: u64,
}

fn component(s: &str) -> Result<std::ffi::CString, ExtractError> {
    std::ffi::CString::new(s)
        .map_err(|_| ExtractError::Corrupt(format!("path component {s:?} contains NUL")))
}

fn open_at(dir: &File, name: &std::ffi::CStr, flags: i32, mode: u32) -> io::Result<File> {
    // SAFETY: `dir` is a live fd we own; `name` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC,
            mode as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor owned by us now.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn mkdir_at(dir: &File, name: &std::ffi::CStr, mode: u32) -> io::Result<()> {
    // SAFETY: as above.
    let ret = unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;

/// Opens (creating when `create`) the directory chain `comps` under
/// `root`, returning a fd for the deepest directory. Symlink
/// components fail: `O_NOFOLLOW` on a symlink-to-dir yields ELOOP.
fn ensure_dir_chain(
    root: &File,
    comps: &[String],
    create: bool,
) -> Result<File, ExtractError> {
    // SAFETY: dup of a live descriptor we own.
    let dup = unsafe { libc::dup(root.as_raw_fd()) };
    if dup < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fresh dup descriptor.
    let mut cur_file = unsafe { File::from_raw_fd(dup) };
    for comp in comps {
        let name = component(comp)?;
        match open_at(&cur_file, &name, DIR_FLAGS, 0) {
            Ok(dir) => cur_file = dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
                mkdir_at(&cur_file, &name, 0o755)?;
                cur_file = open_at(&cur_file, &name, DIR_FLAGS, 0)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(cur_file)
}

/// Normalizes and validates one tar entry path into components.
/// Empty result = the archive root entry (`./`), which is skipped.
fn normalized_components(raw: &str, is_dir: bool) -> Result<Vec<String>, ExtractError> {
    if raw.starts_with('/') {
        return Err(ExtractError::Corrupt(format!(
            "absolute entry path {raw:?}"
        )));
    }
    let trimmed = if is_dir {
        raw.trim_end_matches('/')
    } else {
        raw
    };
    let mut comps: Vec<String> = Vec::new();
    for part in trimmed.split('/') {
        if comps.is_empty() && part == "." {
            continue; // leading "./" prefix from `tar -C dir .`
        }
        if part.is_empty() || part == "." || part == ".." {
            return Err(ExtractError::Corrupt(format!(
                "unsafe entry path {raw:?}"
            )));
        }
        if part.contains('\\') && part.contains("..") {
            return Err(ExtractError::Corrupt(format!(
                "unsafe entry path {raw:?}"
            )));
        }
        comps.push(part.to_string());
    }
    Ok(comps)
}

fn set_xattrs(
    file: &File,
    xattrs: &[(String, Vec<u8>)],
    faults: &ExtractFaults,
) -> Result<(), ExtractError> {
    for (name, value) in xattrs {
        if faults.xattr_fail {
            return Err(ExtractError::Io(io::Error::new(
                io::ErrorKind::Other,
                "fault injected: xattr failure",
            )));
        }
        let cname = component(name)?;
        // SAFETY: fd/value are valid for the call duration.
        let ret = unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                cname.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}

fn apply_meta(
    file: &File,
    mode: u32,
    uid: u64,
    gid: u64,
    xattrs: &[(String, Vec<u8>)],
    mtime: (i64, i64),
    atime: (i64, i64),
    faults: &ExtractFaults,
) -> Result<(), ExtractError> {
    // SAFETY: plain fd syscalls on a descriptor we own.
    let ret = unsafe {
        libc::fchown(
            file.as_raw_fd(),
            uid as libc::uid_t,
            gid as libc::gid_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error().into());
    }
    set_xattrs(file, xattrs, faults)?;
    // SAFETY: as above.
    let ret = unsafe { libc::fchmod(file.as_raw_fd(), (mode & 0o7777) as libc::mode_t) };
    if ret != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let times = [
        libc::timespec { tv_sec: atime.0 as _, tv_nsec: atime.1 as _ },
        libc::timespec { tv_sec: mtime.0 as _, tv_nsec: mtime.1 as _ },
    ];
    // SAFETY: `times` outlives the call.
    let ret = unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) };
    if ret != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

struct DeferredDir {
    comps: Vec<String>,
    mode: u32,
    uid: u64,
    gid: u64,
    xattrs: Vec<(String, Vec<u8>)>,
    mtime: (i64, i64),
    atime: (i64, i64),
}

/// Extracts pax `SCHILY.xattr.*` extensions; rejects POSIX ACL pax
/// keys (recorded by `tar --acls`): reproducing an ACL faithfully
/// needs the binary `system.posix_acl_*` encoding, and silently
/// dropping one would weaken the tree — refuse instead.
fn pax_xattrs(
    entry: &mut tar::Entry<'_, File>,
) -> Result<Vec<(String, Vec<u8>)>, ExtractError> {
    let mut out = Vec::new();
    let Some(exts) = entry.pax_extensions()? else {
        return Ok(out);
    };
    for ext in exts {
        let ext = ext?;
        let key = String::from_utf8_lossy(ext.key_bytes()).into_owned();
        if let Some(name) = key.strip_prefix("SCHILY.xattr.") {
            out.push((name.to_string(), ext.value_bytes().to_vec()));
        } else if key.starts_with("SCHILY.acl.") {
            return Err(ExtractError::Unsupported(format!(
                "POSIX ACL metadata ({key}) cannot be reproduced by this extractor"
            )));
        }
    }
    Ok(out)
}

fn pax_time(
    entry: &mut tar::Entry<'_, File>,
    key: &str,
) -> Option<(i64, i64)> {
    let exts = entry.pax_extensions().ok()??;
    for ext in exts.flatten() {
        if ext.key_bytes() == key.as_bytes() {
            let text = String::from_utf8_lossy(ext.value_bytes()).into_owned();
            let (sec, frac) = text.split_once('.')?;
            let s: i64 = sec.parse().ok()?;
            let mut digits = frac.to_string();
            while digits.len() < 9 {
                digits.push('0');
            }
            digits.truncate(9);
            let nanos: i64 = digits.parse().ok()?;
            return Some((s, nanos));
        }
    }
    None
}

/// Parses a tar numeric field (octal ASCII; base-256 yields large
/// values that simply fail the whiteout 0:0 check downstream).
fn tar_numeric(bytes: &[u8]) -> Option<u64> {
    if bytes.first().map(|b| b & 0x80 != 0).unwrap_or(false) {
        return Some(u64::MAX);
    }
    let text = std::str::from_utf8(bytes).ok()?.trim_matches(|c| c == '\0' || c == ' ');
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

/// Extracts the (already hash-verified) upper tar at `archive_path`
/// into the existing, empty directory `dest_dir`, fd-relatively.
pub fn extract_upper_tar(
    archive_path: &Path,
    dest_dir: &Path,
    limits: &ExtractLimits,
    faults: &ExtractFaults,
) -> Result<ExtractStats, ExtractError> {
    let archive_file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(archive_path)?;
    if !archive_file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err(ExtractError::Corrupt(format!(
            "{} is not a regular file",
            archive_path.display()
        )));
    }
    let root = fs::File::open(dest_dir)?;
    {
        let md = root.metadata()?;
        if !md.is_dir() {
            return Err(ExtractError::Corrupt(format!(
                "{} is not a directory",
                dest_dir.display()
            )));
        }
    }
    let mut archive = Archive::new(archive_file);
    let mut stats = ExtractStats::default();
    let mut deferred_dirs: Vec<DeferredDir> = Vec::new();
    let mut created_files: HashSet<String> = HashSet::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        stats.entries += 1;
        if stats.entries as usize > limits.max_entries {
            return Err(ExtractError::Corrupt("entry count exceeds bound".into()));
        }
        let entry_type = entry.header().entry_type();
        let (mode_h, uid_h, gid_h, mtime_h, dev_major, dev_minor) = {
            let header = entry.header();
            let gnu = header.as_gnu();
            (
                header.mode().unwrap_or(0o644),
                header.uid().unwrap_or(0),
                header.gid().unwrap_or(0),
                header.mtime().unwrap_or(0) as i64,
                gnu.map(|g| tar_numeric(&g.dev_major)).flatten().unwrap_or(u64::MAX),
                gnu.map(|g| tar_numeric(&g.dev_minor)).flatten().unwrap_or(u64::MAX),
            )
        };
        let is_dir = entry_type == EntryType::Directory;
        let raw_path = entry
            .path()
            .map_err(|e| ExtractError::Corrupt(format!("entry path: {e}")))?
            .to_str()
            .ok_or_else(|| ExtractError::Corrupt("non-UTF8 entry path".into()))?
            .to_string();
        let comps = normalized_components(&raw_path, is_dir)?;
        if comps.is_empty() {
            continue; // archive root "./" entry
        }
        let mode = mode_h;
        let uid = uid_h;
        let gid = gid_h;
        let mtime_sec = mtime_h;
        let mtime = pax_time(&mut entry, "mtime").unwrap_or((mtime_sec, 0));
        let atime = pax_time(&mut entry, "atime").unwrap_or(mtime);
        let xattrs = pax_xattrs(&mut entry)?;
        let (name, parents) = comps.split_last().expect("non-empty");
        let parent_dir = ensure_dir_chain(&root, parents, true)?;
        let name_c = component(name)?;

        match entry_type {
            EntryType::Directory => {
                match mkdir_at(&parent_dir, &name_c, 0o755) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        // Created implicitly as a parent above; the
                        // deferred metadata below still applies.
                        let existing = open_at(&parent_dir, &name_c, DIR_FLAGS, 0)?;
                        if !existing.metadata()?.is_dir() {
                            return Err(ExtractError::Corrupt(format!(
                                "directory entry {raw_path:?} collides with a non-directory"
                            )));
                        }
                    }
                    Err(e) => return Err(e.into()),
                }
                deferred_dirs.push(DeferredDir {
                    comps: comps.clone(),
                    mode,
                    uid,
                    gid,
                    xattrs,
                    mtime,
                    atime,
                });
            }
            EntryType::Regular | EntryType::GNUSparse => {
                let size = entry.size();
                stats.logical_bytes = stats.logical_bytes.saturating_add(size);
                if stats.logical_bytes > limits.max_logical_bytes {
                    return Err(ExtractError::Corrupt(
                        "extracted size exceeds bound".into(),
                    ));
                }
                let flags = libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW;
                let mut file = open_at(&parent_dir, &name_c, flags, 0o600)?;
                let mut remaining = size;
                let mut buf = vec![0u8; 64 * 1024];
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    match entry.read(&mut buf[..want]) {
                        Ok(0) => {
                            return Err(ExtractError::Corrupt(format!(
                                "short read on {raw_path:?}"
                            )))
                        }
                        Ok(n) => {
                            if let Some(cap) = faults.enospc_after_bytes
                                && stats.logical_bytes > cap + size - remaining
                            {
                                return Err(io::Error::from_raw_os_error(libc::ENOSPC).into());
                            }
                            if buf[..n].iter().all(|b| *b == 0) {
                                file.seek(SeekFrom::Current(n as i64))?;
                            } else {
                                file.write_all(&buf[..n])?;
                            }
                            remaining -= n as u64;
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                file.set_len(size)?;
                apply_meta(&file, mode, uid, gid, &xattrs, mtime, atime, faults)?;
                created_files.insert(comps.join("/"));
            }
            EntryType::Symlink => {
                let target = entry
                    .link_name()
                    .ok()
                    .flatten()
                    .and_then(|p| p.to_str().map(str::to_string))
                    .ok_or_else(|| {
                        ExtractError::Corrupt(format!("symlink {raw_path:?} without target"))
                    })?;
                let target_c = component(&target)?;
                // SAFETY: valid dirfd + C strings.
                let ret = unsafe {
                    libc::symlinkat(target_c.as_ptr(), parent_dir.as_raw_fd(), name_c.as_ptr())
                };
                if ret != 0 {
                    return Err(io::Error::last_os_error().into());
                }
                // Owner + times on the link itself (never followed).
                // SAFETY: fchownat with AT_SYMLINK_NOFOLLOW.
                let ret = unsafe {
                    libc::fchownat(
                        parent_dir.as_raw_fd(),
                        name_c.as_ptr(),
                        uid as libc::uid_t,
                        gid as libc::gid_t,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if ret != 0 {
                    return Err(io::Error::last_os_error().into());
                }
                let times = [
                    libc::timespec { tv_sec: atime.0 as _, tv_nsec: atime.1 as _ },
                    libc::timespec { tv_sec: mtime.0 as _, tv_nsec: mtime.1 as _ },
                ];
                // SAFETY: valid pointers for the call.
                let ret = unsafe {
                    libc::utimensat(
                        parent_dir.as_raw_fd(),
                        name_c.as_ptr(),
                        times.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if ret != 0 {
                    let e = io::Error::last_os_error();
                    // Some filesystems cannot stamp symlink times;
                    // the link content is what mounts, so tolerate
                    // only EOPNOTSUPP here.
                    if e.raw_os_error() != Some(libc::EOPNOTSUPP) {
                        return Err(e.into());
                    }
                }
            }
            EntryType::Link => {
                let target_raw = entry
                    .link_name()
                    .ok()
                    .flatten()
                    .and_then(|p| p.to_str().map(str::to_string))
                    .ok_or_else(|| {
                        ExtractError::Corrupt(format!("hardlink {raw_path:?} without target"))
                    })?;
                let target_comps = normalized_components(&target_raw, false)?;
                if target_comps.is_empty()
                    || !created_files.contains(&target_comps.join("/"))
                {
                    return Err(ExtractError::Corrupt(format!(
                        "hardlink {raw_path:?} targets {target_raw:?} outside the extracted tree"
                    )));
                }
                let (tname, tparents) = target_comps.split_last().expect("non-empty");
                let target_dir = ensure_dir_chain(&root, tparents, false)?;
                let tname_c = component(tname)?;
                // SAFETY: valid dirfds + C strings.
                let ret = unsafe {
                    libc::linkat(
                        target_dir.as_raw_fd(),
                        tname_c.as_ptr(),
                        parent_dir.as_raw_fd(),
                        name_c.as_ptr(),
                        0,
                    )
                };
                if ret != 0 {
                    return Err(io::Error::last_os_error().into());
                }
                created_files.insert(comps.join("/"));
            }
            EntryType::Char => {
                let major = dev_major;
                let minor = dev_minor;
                if major != 0 || minor != 0 {
                    return Err(ExtractError::Unsupported(format!(
                        "device node {raw_path:?} ({major}:{minor})"
                    )));
                }
                // Char 0:0 is the overlayfs whiteout representation.
                let ret = unsafe {
                    libc::mknodat(
                        parent_dir.as_raw_fd(),
                        name_c.as_ptr(),
                        (libc::S_IFCHR | (mode & 0o7777)) as libc::mode_t,
                        libc::makedev(0, 0),
                    )
                };
                if ret != 0 {
                    return Err(io::Error::last_os_error().into());
                }
                let file = open_at(
                    &parent_dir,
                    &name_c,
                    libc::O_RDONLY | libc::O_NOFOLLOW,
                    0,
                )?;
                // Ownership/xattrs only: whiteout timestamps are
                // meaningless (the kernel synthesizes the node).
                set_xattrs(&file, &xattrs, faults)?;
                // SAFETY: fd syscall.
                let ret = unsafe {
                    libc::fchown(file.as_raw_fd(), uid as libc::uid_t, gid as libc::gid_t)
                };
                if ret != 0 {
                    return Err(io::Error::last_os_error().into());
                }
            }
            EntryType::Fifo => {
                let ret = unsafe {
                    libc::mknodat(
                        parent_dir.as_raw_fd(),
                        name_c.as_ptr(),
                        (libc::S_IFIFO | (mode & 0o7777)) as libc::mode_t,
                        0,
                    )
                };
                if ret != 0 {
                    return Err(io::Error::last_os_error().into());
                }
                created_files.insert(comps.join("/"));
            }
            EntryType::Block => {
                return Err(ExtractError::Unsupported(format!(
                    "block device {raw_path:?}"
                )));
            }
            other => {
                return Err(ExtractError::Unsupported(format!(
                    "entry {raw_path:?} type {other:?}"
                )));
            }
        }

        if let Some(after) = faults.after_entries
            && stats.entries as usize >= after
        {
            return Err(ExtractError::Io(io::Error::new(
                io::ErrorKind::Other,
                "fault injected: extraction aborted after entry",
            )));
        }
    }

    // Deferred directory metadata, deepest first.
    deferred_dirs.sort_by_key(|d| std::cmp::Reverse(d.comps.len()));
    for dir in &deferred_dirs {
        let fd = ensure_dir_chain(&root, &dir.comps, false)?;
        apply_meta(&fd, dir.mode, dir.uid, dir.gid, &dir.xattrs, dir.mtime, dir.atime, faults)?;
    }
    let _ = fs::metadata(dest_dir.join(".")).map_err(|e| ExtractError::Io(e))?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kiri-m219-extract-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    fn my_ids() -> (u64, u64) {
        // SAFETY: getuid/getgid are plain syscalls.
        (unsafe { libc::getuid() } as u64, unsafe { libc::getgid() } as u64)
    }

    fn patch_header_name(tar: &mut [u8], from: &str, to: &str) {
        assert!(to.len() <= from.len(), "replacement must fit the placeholder");
        for offset in (0..tar.len()).step_by(512) {
            if tar[offset..].starts_with(from.as_bytes()) {
                tar[offset..offset + to.len()].copy_from_slice(to.as_bytes());
                for b in &mut tar[offset + to.len()..offset + from.len()] {
                    *b = 0;
                }
                tar[offset + 148..offset + 156].fill(b' ');
                let sum: u32 = tar[offset..offset + 512].iter().map(|b| *b as u32).sum();
                let chk = format!("{sum:06o}\0 ");
                tar[offset + 148..offset + 156].copy_from_slice(chk.as_bytes());
                return;
            }
        }
        panic!("header name {from:?} not found at a block boundary");
    }

    fn build_tar(entries: &[(&str, EntryType, &[u8], Option<&str>)]) -> Vec<u8> {
        let (uid, gid) = my_ids();
        let mut builder = tar::Builder::new(Vec::new());
        for (path, ty, data, link) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(if *ty == EntryType::Directory { 0o755 } else { 0o644 });
            header.set_uid(uid);
            header.set_gid(gid);
            header.set_mtime(1_700_000_000);
            header.set_entry_type(*ty);
            if let Some(link) = link {
                header.set_link_name(Path::new(link)).unwrap();
            }
            builder.append_data(&mut header, Path::new(path), *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn run_extract(
        name: &str,
        tar_bytes: &[u8],
        faults: &ExtractFaults,
    ) -> Result<(ExtractStats, std::path::PathBuf), ExtractError> {
        let root = scratch(name);
        let archive = root.join("upper.tar");
        fs::write(&archive, tar_bytes).unwrap();
        let dest = root.join("upper");
        fs::create_dir(&dest).unwrap();
        let stats = extract_upper_tar(&archive, &dest, &ExtractLimits::default(), faults)?;
        Ok((stats, dest))
    }

    #[test]
    fn extracts_files_dirs_symlinks_and_hardlinks() {
        let tar = build_tar(&[
            ("./", EntryType::Directory, b"" as &[u8], None),
            ("data/", EntryType::Directory, b"" as &[u8], None),
            ("data/hello.txt", EntryType::Regular, b"hello world", None),
            ("data/link.txt", EntryType::Symlink, b"" as &[u8], Some("hello.txt")),
            ("data/hard.txt", EntryType::Link, b"" as &[u8], Some("data/hello.txt")),
            ("empty.bin", EntryType::Regular, b"" as &[u8], None),
        ]);
        let (stats, dest) = run_extract("happy", &tar, &ExtractFaults::default()).unwrap();
        assert_eq!(fs::read(dest.join("data/hello.txt")).unwrap(), b"hello world");
        assert_eq!(fs::read_link(dest.join("data/link.txt")).unwrap(), Path::new("hello.txt"));
        let a = fs::metadata(dest.join("data/hello.txt")).unwrap();
        let b = fs::metadata(dest.join("data/hard.txt")).unwrap();
        assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()), "hardlink shares inode");
        assert!(dest.join("empty.bin").exists());
        assert!(stats.entries >= 5);
    }

    #[test]
    fn whiteout_char_device_preserved_other_devices_rejected() {
        let mut tar = Vec::new();
        {
            let (uid, gid) = my_ids();
            let mut b = tar::Builder::new(&mut tar);
            let mut h = tar::Header::new_gnu();
            h.set_size(0);
            h.set_uid(uid);
            h.set_gid(gid);
            h.set_mode(0);
            h.set_entry_type(EntryType::Char);
            h.set_device_major(0);
            h.set_device_minor(0);
            b.append_data(&mut h, Path::new(".wh.deleted"), b"" as &[u8]).unwrap();
        }
        // mknod of a device node needs privilege (the production
        // agent runs as root); unprivileged runs still prove the
        // rejection path below and skip the creation assertion.
        if unsafe { libc::geteuid() } == 0 {
            let (_s, dest) = run_extract("whiteout", &tar, &ExtractFaults::default()).unwrap();
            let md = fs::symlink_metadata(dest.join(".wh.deleted")).unwrap();
            assert_eq!(md.mode() & libc::S_IFMT, libc::S_IFCHR as u32);
        }
        // rdev 0:0 is the whiteout; a real device node is refused.
        let mut tar = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar);
            let mut h = tar::Header::new_gnu();
            h.set_size(0);
            h.set_mode(0o666);
            h.set_entry_type(EntryType::Char);
            h.set_device_major(1);
            h.set_device_minor(3);
            b.append_data(&mut h, Path::new("devnull"), b"" as &[u8]).unwrap();
        }
        match run_extract("device", &tar, &ExtractFaults::default()) {
            Err(ExtractError::Unsupported(_)) => {}
            other => panic!("device node must be rejected, got {other:?}"),
        }
    }

    #[test]
    fn rejects_traversal_absolute_and_symlink_escape() {
        for bad in ["../evil.txt", "a/../../evil.txt", "/abs.txt", "a/../b.txt"] {
            // The tar Builder itself refuses traversal names, so build
            // with a placeholder and patch the raw header (checksum
            // recomputed) — exactly the bytes a hostile archive carries.
            let placeholder = "badpath0000000000000001";
            let mut tar = build_tar(&[(placeholder, EntryType::Regular, b"x", None)]);
            patch_header_name(&mut tar, placeholder, bad);
            match run_extract("traversal", &tar, &ExtractFaults::default()) {
                Err(ExtractError::Corrupt(_)) => {}
                other => panic!("{bad:?} must be rejected, got {other:?}"),
            }
        }
        // A symlink dir entry followed by a file through it: the
        // file must not write outside (openat O_NOFOLLOW refuses).
        let tar = build_tar(&[
            ("esc", EntryType::Symlink, b"" as &[u8], Some("/tmp")),
            ("esc/pwned.txt", EntryType::Regular, b"x", None),
        ]);
        match run_extract("symlink-escape", &tar, &ExtractFaults::default()) {
            Err(ExtractError::Io(_)) | Err(ExtractError::Corrupt(_)) => {}
            other => panic!("symlink traversal must fail, got {other:?}"),
        }
        assert!(!Path::new("/tmp/pwned.txt").exists());
        // Hardlink to a file outside the tree is rejected.
        let tar = build_tar(&[("h", EntryType::Link, b"" as &[u8], Some("/etc/hosts"))]);
        match run_extract("hardlink-escape", &tar, &ExtractFaults::default()) {
            Err(ExtractError::Corrupt(_)) => {}
            other => panic!("hardlink escape must be rejected, got {other:?}"),
        }
    }

    #[test]
    fn xattr_fault_and_preservation() {
        // Build a tar carrying a user xattr via pax extensions.
        let (uid, gid) = my_ids();
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([("SCHILY.xattr.user.kiri-test", b"value1".as_slice())])
            .unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_size(3);
        h.set_mode(0o644);
        h.set_uid(uid);
        h.set_gid(gid);
        h.set_mtime(1_700_000_000);
        builder.append_data(&mut h, Path::new("x.txt"), b"abc".as_slice()).unwrap();
        let tar = builder.into_inner().unwrap();
        // Injected xattr failure must surface, never silently skip.
        let faults = ExtractFaults { xattr_fail: true, ..Default::default() };
        match run_extract("xattr-fault", &tar, &faults) {
            Err(ExtractError::Io(_)) => {}
            other => panic!("xattr fault must fail extraction, got {other:?}"),
        }
        // Without injection: either the xattr landed (checked) or the
        // filesystem refused it loudly (also acceptable in this
        // unprivileged dev environment — never a silent skip).
        match run_extract("xattr-ok", &tar, &ExtractFaults::default()) {
            Ok((_stats, dest)) => {
                let path = dest.join("x.txt");
                let mut buf = [0u8; 16];
                // SAFETY: getxattr on our own extracted file.
                let file = fs::File::open(&path).unwrap();
                let ret = unsafe {
                    libc::fgetxattr(
                        file.as_raw_fd(),
                        b"user.kiri-test\0".as_ptr().cast(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                assert_eq!(ret, 6, "xattr value length");
                assert_eq!(&buf[..6], b"value1");
            }
            Err(ExtractError::Io(_)) => {}
            Err(e) => panic!("unexpected extract error: {e:?}"),
        }
    }

    #[test]
    fn fault_injection_points_fail() {
        let tar = build_tar(&[
            ("a.txt", EntryType::Regular, b"aaa", None),
            ("b.txt", EntryType::Regular, b"bbb", None),
        ]);
        let faults = ExtractFaults { after_entries: Some(1), ..Default::default() };
        assert!(run_extract("fault-after", &tar, &faults).is_err());
        let faults = ExtractFaults { enospc_after_bytes: Some(1), ..Default::default() };
        match run_extract("fault-enospc", &tar, &faults) {
            Err(ExtractError::Io(e)) => {
                assert_eq!(e.raw_os_error(), Some(libc::ENOSPC));
            }
            other => panic!("expected ENOSPC fault, got {other:?}"),
        }
        let _ = io::sink().write_all(b"" as &[u8]);
    }
}
