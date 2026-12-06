//! Linux's files in /etc, for bind mounts on a Mac.
//!
//! Compose files and tools written for a Linux host mount /etc/passwd,
//! /etc/group, /etc/resolv.conf, /etc/os-release, /etc/machine-id and
//! /etc/timezone, and expect Linux's. The VM keeps next to nothing in /etc,
//! and the Mac's own are macOS's: its passwd has neither the person's
//! account (those are in Directory Services) nor Linux's `nobody`. So Kiri
//! keeps plain Linux ones in its data folder, written again whenever one is
//! mounted, and a mount of those paths gets them. /etc/hosts and
//! /etc/localtime are the Mac's own (see `api::mac_source`).

use std::io;
use std::path::{Path, PathBuf};

/// The files kept, by their name in /etc.
pub const FILES: &[&str] = &[
    "passwd",
    "group",
    "resolv.conf",
    "os-release",
    "machine-id",
    "timezone",
];

/// The person running Kiri, who gets a line in passwd and group: what
/// `--user $(id -u):$(id -g)` with a mounted /etc/passwd is for.
pub struct Who {
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

impl Who {
    fn current() -> Who {
        // SAFETY: getuid and getgid take no arguments and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let var = |k: &str| {
            std::env::var(k)
                .ok()
                .filter(|v| !v.is_empty() && !v.contains([':', '\n']))
        };
        Who {
            user: var("USER").unwrap_or_else(|| "kiri".into()),
            uid,
            gid,
            home: var("HOME").unwrap_or_else(|| "/".into()),
        }
    }
}

/// Where the files are kept: `etc` in Kiri's data folder, which the VM
/// sees with the rest of the Mac.
pub fn dir() -> io::Result<PathBuf> {
    Ok(kiri_image::Store::default_root()?.join("etc"))
}

/// One of `FILES`, written as it should read now; its path.
pub fn file(name: &str) -> io::Result<PathBuf> {
    file_in(&dir()?, name, &Who::current())
}

/// All of them, for a mount of /etc itself; the folder.
pub fn all() -> io::Result<PathBuf> {
    let (dir, who) = (dir()?, Who::current());
    for name in FILES {
        file_in(&dir, name, &who)?;
    }
    // The VM's own name, as its /etc/hostname has it.
    put(&dir.join("hostname"), "kiri\n")?;
    Ok(dir)
}

fn file_in(dir: &Path, name: &str, who: &Who) -> io::Result<PathBuf> {
    let path = dir.join(name);
    let text = match name {
        // Made once and kept: a machine-id that changed would not be one.
        "machine-id" => match std::fs::symlink_metadata(&path)
            .ok()
            .filter(|m| m.is_file())
            .and_then(|_| std::fs::read_to_string(&path).ok())
        {
            Some(id) if is_machine_id(&id) => return Ok(path),
            _ => format!("{}\n", super::engine::random_hex(16)),
        },
        "timezone" => format!(
            "{}\n",
            zone_of(std::fs::read_link("/etc/localtime").ok().as_deref())
        ),
        _ => contents(name, who)
            .ok_or_else(|| io::Error::other(format!("no /etc/{name} is kept")))?,
    };
    put(&path, &text)?;
    Ok(path)
}

static NEXT_TMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Writes `text` unless a regular file at `path` says it already, so a mount
/// does not change a file other containers have open for nothing.
///
/// The text goes to an exclusively created temporary file beside `path` and is
/// renamed into place: a container that reads one of these files while another
/// starts sees the old text or the new one, never a truncated file, and a link
/// left at `path` (or at a predictable `.tmp` name) is replaced or skipped
/// rather than written through.
fn put(path: &Path, text: &str) -> io::Result<()> {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
        && std::fs::read_to_string(path).is_ok_and(|old| old == text)
    {
        return Ok(());
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    // The mode an earlier write gave a regular file, or 0644 on Unix when
    // creating fresh: a rename would otherwise reset an existing mode, and a
    // restrictive daemon umask would block non-root containers reading /etc/passwd.
    let existing_mode = std::fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.permissions());
    let pid = std::process::id();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let mut opened = None;
    for _ in 0..4096 {
        let n = NEXT_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let cand = dir.join(format!(".{name}.{pid}-{n}.tmp"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&cand)
        {
            Ok(f) => {
                opened = Some((cand, f));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let Some((tmp, mut file)) = opened else {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free temporary name for /etc write",
        ));
    };
    let res = (|| -> io::Result<()> {
        use std::io::Write as _;
        file.write_all(text.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let perms = existing_mode.unwrap_or_else(|| std::fs::Permissions::from_mode(0o644));
            file.set_permissions(perms)?;
        }
        #[cfg(not(unix))]
        if let Some(perms) = existing_mode {
            file.set_permissions(perms)?;
        }
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn is_machine_id(id: &str) -> bool {
    let id = id.trim_end_matches('\n');
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The zone's name from where /etc/localtime leads
/// (`/var/db/timezone/zoneinfo/Africa/Lagos`); UTC when it says nothing.
fn zone_of(link: Option<&Path>) -> String {
    link.and_then(Path::to_str)
        .and_then(|l| l.split_once("zoneinfo/"))
        .map(|(_, zone)| zone.to_owned())
        .filter(|z| !z.is_empty())
        .unwrap_or_else(|| "UTC".into())
}

/// What a file says, for those that depend on nothing on disk.
fn contents(name: &str, who: &Who) -> Option<String> {
    // The accounts every Linux has, with Debian's numbers, then the person.
    const USERS: &[(&str, u32, u32, &str)] = &[
        ("root", 0, 0, "/root"),
        ("daemon", 1, 1, "/usr/sbin"),
        ("bin", 2, 2, "/bin"),
        ("sys", 3, 3, "/dev"),
        ("www-data", 33, 33, "/var/www"),
        ("nobody", 65534, 65534, "/nonexistent"),
    ];
    const GROUPS: &[(&str, u32)] = &[
        ("root", 0),
        ("daemon", 1),
        ("bin", 2),
        ("sys", 3),
        ("tty", 5),
        ("www-data", 33),
        ("nogroup", 65534),
    ];
    Some(match name {
        "passwd" => {
            let mut out = String::new();
            for (user, uid, gid, home) in USERS {
                let shell = if *uid == 0 {
                    "/bin/sh"
                } else {
                    "/usr/sbin/nologin"
                };
                out.push_str(&format!("{user}:x:{uid}:{gid}:{user}:{home}:{shell}\n"));
            }
            if !USERS
                .iter()
                .any(|(u, id, ..)| *id == who.uid || *u == who.user)
            {
                out.push_str(&format!(
                    "{}:x:{}:{}:{}:{}:/bin/sh\n",
                    who.user, who.uid, who.gid, who.user, who.home
                ));
            }
            out
        }
        "group" => {
            let mut out = String::new();
            for (group, gid) in GROUPS {
                out.push_str(&format!("{group}:x:{gid}:\n"));
            }
            // The person's group, under the Mac's name for it (20 is staff).
            if !GROUPS.iter().any(|(_, id)| *id == who.gid) {
                let group = if who.gid == 20 {
                    "staff"
                } else {
                    who.user.as_str()
                };
                out.push_str(&format!("{group}:x:{}:{}\n", who.gid, who.user));
            }
            out
        }
        // The Mac, which answers DNS for every container network.
        "resolv.conf" => format!("nameserver {}\n", super::ports::HOST_ADDR),
        "os-release" => {
            let v = env!("CARGO_PKG_VERSION");
            format!(
                "NAME=\"Kiri\"\nID=kiri\nID_LIKE=linux\nVERSION_ID=\"{v}\"\nPRETTY_NAME=\"Kiri {v}\"\n"
            )
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> Who {
        Who {
            user: "ada".into(),
            uid: 501,
            gid: 20,
            home: "/Users/ada".into(),
        }
    }

    #[test]
    fn passwd_and_group_are_linuxs_with_the_person_added() {
        // Account lines only (name, ids, home, shell): no secrets are in
        // these files. The messages still leave their text out.
        let accounts = contents("passwd", &me()).unwrap();
        assert!(
            accounts.starts_with("root:x:0:0:root:/root:/bin/sh\n"),
            "root comes first"
        );
        assert!(
            accounts.contains("\nnobody:x:65534:65534:"),
            "Linux's nobody is listed"
        );
        assert!(
            accounts.ends_with("ada:x:501:20:ada:/Users/ada:/bin/sh\n"),
            "the person comes last"
        );
        assert!(
            accounts.lines().all(|l| l.split(':').count() == 7),
            "every line has seven fields"
        );
        let groups = contents("group", &me()).unwrap();
        assert!(
            groups.contains("root:x:0:\n") && groups.contains("nogroup:x:65534:\n"),
            "Linux's groups are listed"
        );
        assert!(
            groups.ends_with("staff:x:20:ada\n"),
            "the person's group comes last"
        );
        // root running Kiri (a Linux host's layout, or sudo) is not listed twice.
        let root = Who {
            user: "root".into(),
            uid: 0,
            gid: 0,
            home: "/root".into(),
        };
        assert_eq!(
            contents("passwd", &root)
                .unwrap()
                .matches("\nroot:")
                .count()
                + 1,
            1
        );
        assert_eq!(
            contents("group", &root)
                .unwrap()
                .lines()
                .filter(|l| l.split(':').nth(2) == Some("0"))
                .count(),
            1
        );
    }

    #[test]
    fn the_rest_say_what_a_linux_host_would() {
        assert_eq!(
            contents("resolv.conf", &me()).unwrap(),
            format!("nameserver {}\n", super::super::ports::HOST_ADDR)
        );
        let os = contents("os-release", &me()).unwrap();
        assert!(
            os.contains("ID=kiri\n") && os.contains("PRETTY_NAME=\"Kiri "),
            "{os}"
        );
        assert_eq!(contents("hosts", &me()), None);
        assert_eq!(
            zone_of(Some(Path::new("/var/db/timezone/zoneinfo/Africa/Lagos"))),
            "Africa/Lagos"
        );
        assert_eq!(zone_of(Some(Path::new("/usr/share/zoneinfo/UTC"))), "UTC");
        assert_eq!(zone_of(Some(Path::new("/somewhere/else"))), "UTC");
        assert_eq!(zone_of(None), "UTC");
    }

    #[test]
    fn files_are_written_once_and_the_machine_id_is_kept() {
        let dir = std::env::temp_dir().join(format!("kiri-hostetc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for name in FILES {
            let path = file_in(&dir, name, &me()).unwrap();
            assert!(std::fs::metadata(&path).unwrap().len() > 0, "{name}");
        }
        let id = std::fs::read_to_string(dir.join("machine-id")).unwrap();
        assert!(is_machine_id(&id), "{id}");
        file_in(&dir, "machine-id", &me()).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("machine-id")).unwrap(), id);
        // A container that changed a mounted file does not change the next one's.
        std::fs::write(dir.join("passwd"), "gone\n").unwrap();
        file_in(&dir, "passwd", &me()).unwrap();
        assert!(
            std::fs::read_to_string(dir.join("passwd"))
                .unwrap()
                .starts_with("root:x:0:0:")
        );
        assert!(file_in(&dir, "shadow", &me()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A link left at the path (whether its target differs or already matches
    /// the text) is replaced with a regular file, never written through.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_path_is_replaced_not_written_through() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let dir = std::env::temp_dir().join(format!("kiri-hostetc-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Target has different text: target stays untouched, link becomes a regular file.
        let victim = dir.join("victim");
        std::fs::write(&victim, "keep me\n").unwrap();
        let path = dir.join("passwd");
        symlink(&victim, &path).unwrap();
        put(&path, "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "keep me\n",
            "the link's target was written through"
        );
        assert!(
            !std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link should have been replaced"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .starts_with("root:x:0:0:")
        );

        // 2. Target already has identical text: link must STILL be replaced with a regular file!
        let _ = std::fs::remove_file(&path);
        let same_target = dir.join("same-target");
        let same_text = "identical:x:1000:1000:identical:/home/id:/bin/sh\n";
        std::fs::write(&same_target, same_text).unwrap();
        let target_ino = std::fs::metadata(&same_target).unwrap().ino();
        symlink(&same_target, &path).unwrap();
        put(&path, same_text).unwrap();
        assert!(
            !std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "identical-target link must still be replaced"
        );
        assert_ne!(
            std::fs::metadata(&path).unwrap().ino(),
            target_ino,
            "must be a separate regular file"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), same_text);
        assert_eq!(std::fs::read_to_string(&same_target).unwrap(), same_text);

        // 3. machine-id symlink pointing to a valid hex id is also replaced with a regular file.
        let valid_id = "0123456789abcdef0123456789abcdef\n";
        let id_target = dir.join("id-target");
        std::fs::write(&id_target, valid_id).unwrap();
        let mid = dir.join("machine-id");
        symlink(&id_target, &mid).unwrap();
        file_in(&dir, "machine-id", &me()).unwrap();
        assert!(
            !std::fs::symlink_metadata(&mid)
                .unwrap()
                .file_type()
                .is_symlink(),
            "machine-id link must be replaced"
        );
        assert!(is_machine_id(&std::fs::read_to_string(&mid).unwrap()));
        assert_eq!(std::fs::read_to_string(&id_target).unwrap(), valid_id);

        assert!(
            std::fs::read_dir(&dir).unwrap().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")),
            "a temporary file was left behind"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn preexisting_tmp_collision_and_symlink_are_skipped_without_writing_through() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let dir = std::env::temp_dir().join(format!("kiri-hostetc-tmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let victim = dir.join("victim");
        std::fs::write(&victim, "untouched\n").unwrap();
        let pid = std::process::id();
        let base = NEXT_TMP.load(std::sync::atomic::Ordering::Relaxed);
        // Pre-plant both a symlink and a regular file at the next candidate `.tmp` names.
        let planted_link = dir.join(format!(".passwd.{pid}-{base}.tmp"));
        let planted_file = dir.join(format!(".passwd.{pid}-{}.tmp", base + 1));
        symlink(&victim, &planted_link).unwrap();
        std::fs::write(&planted_file, "preexisting\n").unwrap();

        let path = dir.join("passwd");
        put(&path, "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "untouched\n",
            "planted .tmp symlink must not be followed"
        );
        assert_eq!(
            std::fs::read_to_string(&planted_file).unwrap(),
            "preexisting\n",
            "planted .tmp file must not be overwritten"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "root:x:0:0:root:/root:/bin/sh\n"
        );

        // Identical regular file is skipped without changing its inode; rewrite preserves mode.
        let ino_before = std::fs::metadata(&path).unwrap().ino();
        put(&path, "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().ino(),
            ino_before,
            "identical regular file must not be rewritten"
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        put(
            &path,
            "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640,
            "the rewrite changed the mode"
        );
        assert_ne!(
            std::fs::metadata(&path).unwrap().ino(),
            ino_before,
            "rewrite must swap in a new file"
        );

        let _ = std::fs::remove_file(&planted_link);
        let _ = std::fs::remove_file(&planted_file);
        assert!(
            std::fs::read_dir(&dir).unwrap().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")),
            "own temporary file was left behind"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concurrent_readers_never_observe_empty_or_partial_files() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = std::env::temp_dir().join(format!("kiri-hostetc-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = Arc::new(dir.join("passwd"));
        let a = contents("passwd", &me()).unwrap();
        let b = contents(
            "passwd",
            &Who {
                user: "grace".into(),
                uid: 502,
                gid: 20,
                home: "/Users/grace".into(),
            },
        )
        .unwrap();
        put(&path, &a).unwrap();

        let done = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..4 {
            let (p, done, a, b) = (path.clone(), done.clone(), a.clone(), b.clone());
            readers.push(std::thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    let got = std::fs::read_to_string(&*p).unwrap();
                    assert!(
                        got == a || got == b,
                        "observed partial or corrupted /etc/passwd: {got:?}"
                    );
                }
            }));
        }
        for i in 0..200 {
            put(&path, if i % 2 == 0 { &b } else { &a }).unwrap();
        }
        done.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
