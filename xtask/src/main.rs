//! Build tasks for Kiri. Run with `cargo xtask <task>`.
//!
//!   guest    build kiri-init for the guest and pack guest/out/initramfs.cpio
//!   kernel   build the guest kernel into guest/out/Image (needs a Docker engine)
//!   disk     make the empty data disk template guest/out/data.img (needs a Docker engine)
//!   host     build the `kiri` binary and sign it with the virtualization entitlement
//!   app      host + target/Kiri.app: the guest, the icon and a bundled docker CLI,
//!            Compose and buildx
//!   app-dev  app + target/dev/Kiri Dev.app: the same app as a second Kiri, with
//!            its own engine, containers and settings (crates/kiri/src/flavor.rs)
//!            and a DEV band on its icon; never notarized. `app-dev builds`
//!            makes Kiri Builds.app instead: one more, for one feature
//!   release  app + target/Kiri-<version>-arm64.tar.gz and its update feed
//!            (latest-mac-arm64.json)
//!   linux    `kiri` and `kiri-init` for a Linux host, in target/linux/release
//!            (built in a Linux container: needs a Docker engine, Kiri works)
//!   windows  target/kiri-windows-x86_64: the x86-64 Linux engine for WSL2,
//!            kiri-win.exe, the docker CLI, Compose and buildx, and the
//!            scripts (contrib/windows: kiri.ps1, setup-tools.ps1, kiri-admin.ps1)
//!   windows-dev  the same bundle with a debug kiri-win.exe for development
//!   msi      windows + target/Kiri-<version>-x86_64.msi, the per-user installer
//!            (installer/windows/kiri.wxs; needs the wix dotnet tool)
//!   msi-pack the MSI from the bundle already in target/kiri-windows-x86_64
//!            The four Windows tasks take `--arch arm64` for Windows on Arm:
//!            target/kiri-windows-aarch64 and Kiri-<version>-arm64.msi
//!   docker-win-arm64  only the arm64 docker.exe, built from docker/cli's
//!            source (Docker publishes none), checked against its pin
//!   all      guest + host
//!
//! `--arch x86_64` (or `intel`) makes guest, kernel, host, app, app-lite,
//! dmg, release and pack build Kiri for Intel Macs instead: an x86-64 guest
//! in guest/out/x86_64, the host binary for x86_64-apple-darwin, and
//! target/intel/Kiri.app with Intel builds of the docker CLI, Compose and
//! buildx; its DMG, tarball and feed carry `-x86_64` in their names
//! (latest-mac-x86_64.json), as Apple silicon's carry `-arm64`.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// How the host binary is compiled. `Release` is what ships: one whole-program
/// pass on one core, the smallest and fastest binary. `Fast` is for feature
/// builds (`app-dev`, `linux-dev`, `windows-dev`): Cargo.toml's [profile.fast], on every core and
/// incremental, so a rebuild after an edit takes seconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Profile {
    Release,
    Fast,
}

impl Profile {
    fn dir(self) -> &'static str {
        match self {
            Profile::Release => "release",
            Profile::Fast => "fast",
        }
    }

    fn cargo_args(self) -> [&'static str; 2] {
        match self {
            Profile::Release => ["--profile", "release"],
            Profile::Fast => ["--profile", "fast"],
        }
    }
}

/// Which Mac a build is for. Kiri ships one app per architecture rather
/// than a universal one: the bundled docker CLI, Compose and buildx are most
/// of the download, and a universal app would carry both builds of each.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Arch {
    Arm64,
    X86_64,
}

impl Arch {
    /// `--arch x86_64` (`amd64`, `intel`) anywhere after the task; arm64 otherwise.
    fn from_args() -> Arch {
        let args = std::env::args().skip(2).collect::<Vec<_>>();
        let intel = args.windows(2).any(|w| w[0] == "--arch" && matches!(w[1].as_str(), "x86_64" | "amd64" | "intel"));
        if intel { Arch::X86_64 } else { Arch::Arm64 }
    }

    fn guest_target(self) -> &'static str {
        match self {
            Arch::Arm64 => "aarch64-unknown-linux-musl",
            Arch::X86_64 => "x86_64-unknown-linux-musl",
        }
    }

    fn host_target(self) -> &'static str {
        match self {
            Arch::Arm64 => "aarch64-apple-darwin",
            Arch::X86_64 => "x86_64-apple-darwin",
        }
    }

    /// The kernel file in guest/out and in the app (crates/kiri/src/guest.rs).
    fn kernel(self) -> &'static str {
        match self {
            Arch::Arm64 => "Image",
            Arch::X86_64 => "bzImage",
        }
    }

    /// guest/out for Apple Silicon, guest/out/x86_64 for Intel.
    fn guest_out(self, root: &Path) -> io::Result<PathBuf> {
        let out = match self {
            Arch::Arm64 => root.join("guest/out"),
            Arch::X86_64 => root.join("guest/out/x86_64"),
        };
        fs::create_dir_all(&out)?;
        Ok(out)
    }

    /// Where the host binary lands: target/<profile> when it is this Mac's own
    /// architecture (so `cargo run` and the Apple Silicon build stay as they
    /// were), target/<triple>/<profile> when cross-built.
    fn host_bin(self, root: &Path, profile: Profile) -> PathBuf {
        let base = target_dir(root);
        let p = profile.dir();
        if self.native() { base.join(p).join("kiri") } else { base.join(self.host_target()).join(p).join("kiri") }
    }

    fn socket_helper_bin(self, root: &Path, profile: Profile) -> PathBuf {
        let base = target_dir(root);
        let p = profile.dir();
        if self.native() {
            base.join(p).join("kiri-docker-socket")
        } else {
            base.join(self.host_target()).join(p).join("kiri-docker-socket")
        }
    }

    fn native(self) -> bool {
        (self == Arch::X86_64) == cfg!(target_arch = "x86_64")
    }

    /// In release file names: every one says which Mac it's for.
    fn suffix(self) -> &'static str {
        match self {
            Arch::Arm64 => "-arm64",
            Arch::X86_64 => "-x86_64",
        }
    }

    /// The app's folder under target/.
    fn app_dir(self, lite: bool) -> &'static str {
        match (self, lite) {
            (Arch::Arm64, false) => "target/Kiri.app",
            (Arch::Arm64, true) => "target/lite/Kiri.app",
            (Arch::X86_64, false) => "target/intel/Kiri.app",
            (Arch::X86_64, true) => "target/intel/lite/Kiri.app",
        }
    }

    fn cli(self) -> cli_pins::MacArch {
        match self {
            Arch::Arm64 => cli_pins::MacArch::Arm64,
            Arch::X86_64 => cli_pins::MacArch::X86_64,
        }
    }
}

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_default();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let arch = Arch::from_args();
    let result = match task.as_str() {
        "guest" => guest(&root, arch),
        "kernel" => kernel(&root, arch),
        "disk" => disk(&root),
        "host" => host(&root, arch, Profile::Release),
        "linux" => linux(&root, Profile::Release),
        // The same Linux build with the fast profile, for testing a change.
        "linux-dev" => linux(&root, Profile::Fast),
        "windows" | "windows-dev" | "msi" | "msi-pack" => match WinArch::from_args() {
            Ok(win) => match task.as_str() {
                "windows" => windows(&root, false, win),
                "windows-dev" => windows(&root, true, win),
                "msi" => windows(&root, false, win).and_then(|()| msi(&root, win)),
                _ => msi(&root, win),
            },
            Err(e) => Err(e),
        },
        "docker-win-arm64" => docker_cli_arm64(&root.join("target/cli-cache")).map(|p| println!("{}", p.display())),
        "app" => app(&root, arch, false, Profile::Release).map(drop),
        "app-lite" => app(&root, arch, true, Profile::Release).map(drop),
        // `app-dev builds`: Kiri Builds.app, a Kiri Dev of its own for one feature.
        "app-dev" => match std::env::args().nth(2) {
            Some(f) if f.is_empty() || !f.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) || f == "dev" => {
                eprintln!("a feature name is lower-case letters and digits, not `dev`");
                return ExitCode::FAILURE;
            }
            feature => app(&root, Arch::Arm64, false, Profile::Fast).and_then(|a| app_dev(&root, &a, feature.as_deref())),
        },
        // The disk image of the app already built, signed but not notarized (to look at it).
        "dmg" => dmg(&root, &root.join(arch.app_dir(false)), arch, false).map(|d| println!("{}", d.display())),
        "release" => app(&root, arch, false, Profile::Release).and_then(|a| release(&root, &a, arch)),
        // Signs the app already built (on a Mac without the identity).
        "sign" => sign_app(&root, &root.join(arch.app_dir(false)), arch, false, Profile::Release),
        // Packs the app already built, without rebuilding it.
        "pack" => release(&root, &root.join(arch.app_dir(false)), arch),
        "all" => guest(&root, arch).and_then(|()| host(&root, arch, Profile::Release)),
        "cri-proto" => cri_proto(&root),
        _ => {
            eprintln!("usage: cargo xtask <guest|kernel|disk|host|linux|linux-dev|windows|windows-dev|msi|msi-pack|docker-win-arm64|app|app-lite|app-dev|release|sign|pack|all|cri-proto> [--arch arm64]");
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask {task}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cmd: &mut Command) -> io::Result<()> {
    let status = cmd.status()?;
    if !status.success() {
        return Err(io::Error::other(format!("{cmd:?} failed: {status}")));
    }
    Ok(())
}

fn target_dir(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"))
}

fn guest(root: &Path, arch: Arch) -> io::Result<()> {
    let target = arch.guest_target();
    // kiri-init is pure Rust: rust-lld links it against Rust's own musl, as
    // .cargo/config.toml does for arm64. Set here, not there, so the Linux
    // and Windows engine builds (which link C) keep their own linker.
    run(Command::new(env!("CARGO"))
        .current_dir(root)
        .env("CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER", "rust-lld")
        .args(["build", "--release", "-p", "kiri-init", "--target", target]))?;
    let init = fs::read(target_dir(root).join(target).join("release/kiri-init"))?;
    let tools = guest_fs_tools(root, arch)?;

    // Uncompressed on purpose: it is small, and the kernel skips decompression.
    let mut cpio = Cpio::default();
    for dir in ["dev", "proc", "sys", "run", "tmp", "etc", "sbin", "lib", "usr", "usr/lib"] {
        cpio.dir(dir);
    }
    // The kernel opens /dev/console for PID 1 before any filesystem is mounted.
    cpio.char_dev("dev/console", 0o600, 5, 1);
    cpio.file("init", 0o755, &init);
    for (dest, bytes) in &tools {
        cpio.file(dest, 0o755, bytes);
    }
    let path = arch.guest_out(root)?.join("initramfs.cpio");
    fs::write(&path, cpio.finish())?;
    println!("{} ({} KiB)", path.display(), fs::metadata(&path)?.len() / 1024);
    Ok(())
}

/// Fetches, SHA-256 checks and extracts the pinned Alpine `e2fsck`, `resize2fs`
/// and musl runtime closure for `arch` into `(dest_in_initramfs, bytes)` pairs.
fn guest_fs_tools(root: &Path, arch: Arch) -> io::Result<Vec<(&'static str, Vec<u8>)>> {
    let (alpine_arch, pins) = match arch {
        Arch::Arm64 => ("aarch64", cli_pins::GUEST_FS_TOOLS_AARCH64),
        Arch::X86_64 => ("x86_64", cli_pins::GUEST_FS_TOOLS_X86_64),
    };
    let cache = shared_cli_cache(root)
        .join(format!("alpine-{}", cli_pins::ALPINE_GUEST_BRANCH))
        .join(alpine_arch);
    let mut out = Vec::new();
    for pin in pins {
        let apk = fetch(&cache, pin.apk, &cli_pins::alpine_main_apk_url(alpine_arch, pin.apk))?;
        verify(&apk, pin.sha256)?;
        let tar_bytes = gunzip_all(&apk)?;
        for &(src_member, dest) in pin.files {
            let bytes = tar_extract_file(&tar_bytes, src_member)
                .ok_or_else(|| io::Error::other(format!("{}: missing member {src_member}", apk.display())))?;
            out.push((dest, bytes));
        }
    }
    Ok(out)
}

/// Decompresses all concatenated gzip streams of `path` (such as an Alpine `.apk`).
fn gunzip_all(path: &Path) -> io::Result<Vec<u8>> {
    let out = Command::new("gzip").args(["-dc"]).arg(path).output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "gzip -dc {} failed: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

/// Extracts a regular file `wanted` from a USTAR/PAX tar byte slice.
fn tar_extract_file(tar: &[u8], wanted: &str) -> Option<Vec<u8>> {
    let wanted = wanted.trim_start_matches("./");
    let mut pos = 0usize;
    let mut pax_path: Option<String> = None;
    let mut gnu_long_name: Option<String> = None;
    while pos + 512 <= tar.len() {
        let hdr = &tar[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let size = parse_tar_octal(&hdr[124..136])?;
        let padded = size.checked_add(511)? & !511;
        let data = tar.get(pos..pos + size)?;
        pos = pos.checked_add(padded)?;
        let typeflag = hdr[156];
        if typeflag == b'x' {
            pax_path = parse_pax_path(data);
            continue;
        }
        if typeflag == b'L' {
            let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
            gnu_long_name = std::str::from_utf8(&data[..end]).ok().map(str::to_owned);
            continue;
        }
        if typeflag == b'g' {
            continue;
        }
        let raw_name = pax_path
            .take()
            .or_else(|| gnu_long_name.take())
            .or_else(|| parse_ustar_name(hdr))?;
        let clean = raw_name.trim_start_matches("./");
        if matches!(typeflag, 0 | b'0') && clean == wanted {
            return Some(data.to_vec());
        }
    }
    None
}

fn parse_tar_octal(field: &[u8]) -> Option<usize> {
    if field.first().copied() == Some(0x80) {
        let mut n = 0usize;
        for &b in &field[1..] {
            n = n.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        return Some(n);
    }
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let text = std::str::from_utf8(&field[..end]).ok()?.trim();
    if text.is_empty() { Some(0) } else { usize::from_str_radix(text, 8).ok() }
}

fn parse_ustar_name(hdr: &[u8]) -> Option<String> {
    fn nul_str(b: &[u8]) -> Option<&str> {
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        std::str::from_utf8(&b[..end]).ok()
    }
    let name = nul_str(&hdr[..100])?;
    let is_ustar = &hdr[257..262] == b"ustar";
    let prefix = if is_ustar { nul_str(&hdr[345..500])? } else { "" };
    if prefix.is_empty() {
        Some(name.to_owned())
    } else {
        Some(format!("{prefix}/{name}"))
    }
}

fn parse_pax_path(mut data: &[u8]) -> Option<String> {
    let mut found = None;
    while !data.is_empty() {
        let sp = data.iter().position(|&b| b == b' ')?;
        let len: usize = std::str::from_utf8(&data[..sp]).ok()?.parse().ok()?;
        if len <= sp + 1 || len > data.len() {
            break;
        }
        let rec = &data[sp + 1..len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(val) = rec.strip_prefix(b"path=") {
            found = std::str::from_utf8(val).ok().map(str::to_owned);
        }
        data = &data[len..];
    }
    found
}

/// The arm64 kernel builds in the cached tree in the `kiri-kbuild` volume;
/// the x86-64 one in its own, `kiri-kbuild-x86_64`, since both build in the
/// source tree. On Apple Silicon the x86-64 kernel is cross-compiled.
fn kernel(root: &Path, arch: Arch) -> io::Result<()> {
    let src = root.join("guest/kernel");
    let out = arch.guest_out(root)?;
    let (karch, cache) = match arch {
        Arch::Arm64 => ("KARCH=arm64", "kiri-kbuild:/build"),
        Arch::X86_64 => ("KARCH=x86_64", "kiri-kbuild-x86_64:/build"),
    };
    run(Command::new("docker").args([
        "run",
        "--rm",
        "-e",
        "DEBIAN_FRONTEND=noninteractive",
        "-e",
        karch,
        "-v",
        cache,
        "-v",
        &format!("{}:/src:ro", src.display()),
        "-v",
        &format!("{}:/out", out.display()),
        "debian:trixie",
        "sh",
        "/src/build.sh",
    ]))
}

/// A sparse 64 GiB ext4 image with lazily initialised inode tables: it uses a
/// few MB on the Mac until data is written. Each install copies it (an APFS
/// clone, so instant) into its data directory on first boot.
/// The same ext4 image serves both architectures.
fn disk(root: &Path) -> io::Result<()> {
    let out = Arch::Arm64.guest_out(root)?;
    run(Command::new("docker").args([
        "run",
        "--rm",
        "-v",
        &format!("{}:/out", out.display()),
        "debian:trixie",
        "sh",
        "-c",
        "set -e; apt-get update -qq >/dev/null && apt-get install -y -qq e2fsprogs >/dev/null; \
         rm -f /out/data.img; truncate -s 64G /out/data.img; \
         mkfs.ext4 -q -F -m 0 -O ^sparse_super2 -L kiri-data -E lazy_itable_init=1,lazy_journal_init=1 /out/data.img",
    ]))?;
    let img = out.join("data.img");
    verify_ext4_template(&img)?;
    let meta = fs::metadata(&img)?;
    println!("{} ({} GiB sparse)", img.display(), meta.len() >> 30);
    Ok(())
}

/// Verifies that a freshly formatted `data.img` has a clean ext4 superblock
/// with `resize_inode` enabled and `sparse_super2` disabled (so both offline
/// `resize2fs` and online `EXT4_IOC_RESIZE_FS` work).
fn verify_ext4_template(path: &Path) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = fs::File::open(path)?;
    f.seek(SeekFrom::Start(1024))?;
    let mut sb = [0u8; 1024];
    f.read_exact(&mut sb)?;
    check_ext4_template_superblock(&sb, path)
}

fn check_ext4_template_superblock(sb: &[u8; 1024], path: &Path) -> io::Result<()> {
    let magic = u16::from_le_bytes([sb[0x38], sb[0x39]]);
    if magic != 0xEF53 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: unexpected ext4 superblock magic 0x{magic:04x}", path.display()),
        ));
    }
    let state = u16::from_le_bytes([sb[0x3a], sb[0x3b]]);
    if state & 0x0002 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: ext4 template superblock has error state 0x{state:04x}", path.display()),
        ));
    }
    let compat = u32::from_le_bytes([sb[0x5c], sb[0x5d], sb[0x5e], sb[0x5f]]);
    if compat & 0x0200 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: ext4 template must not enable sparse_super2 (compat 0x{compat:08x})", path.display()),
        ));
    }
    if compat & 0x0010 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: ext4 template is missing resize_inode (compat 0x{compat:08x})", path.display()),
        ));
    }
    Ok(())
}

fn host(root: &Path, arch: Arch, profile: Profile) -> io::Result<()> {
    let mut build = Command::new(env!("CARGO"));
    build.current_dir(root).arg("build").args(profile.cargo_args()).args(["-p", "kiri"]);
    if !arch.native() {
        build.args(["--target", arch.host_target()]);
    }
    run(&mut build)?;
    let bin = arch.host_bin(root, profile);
    let socket_helper = arch.socket_helper_bin(root, profile);
    if cfg!(target_os = "macos") {
        // Virtualization.framework refuses to start a VM without this entitlement.
        run(Command::new("codesign").args(["--force", "--sign", "-", "--entitlements"])
            .arg(root.join("crates/kiri/kiri.entitlements"))
            .arg(&bin))?;
        run(Command::new("codesign")
            .args(["--force", "--sign", "-", "--identifier", "dev.kiri.docker-socket"])
            .arg(&socket_helper))?;
    }
    println!("{} ({} KiB)", bin.display(), fs::metadata(&bin)?.len() / 1024);
    Ok(())
}

/// The Linux host build: native, in a Rust container, so C dependencies
/// (ring) find a compiler. The cargo registry is cached in a volume.
/// `--arch amd64` builds x86-64 binaries (on Apple silicon the container
/// runs under Rosetta), for Linux PCs and WSL2 on Windows. `linux-dev`
/// builds with the fast profile, into target/linux/fast.
fn linux(root: &Path, profile: Profile) -> io::Result<()> {
    let amd64 = std::env::args().skip(2).collect::<Vec<_>>().windows(2).any(|w| w[0] == "--arch" && (w[1] == "amd64" || w[1] == "x86_64"));
    linux_build(root, amd64, profile)
}

fn linux_build(root: &Path, amd64: bool, profile: Profile) -> io::Result<()> {
    let (platform, out, cache) = if amd64 { ("linux/amd64", "linux-x86_64", "kiri-cargo-amd64") } else { ("linux/arm64", "linux", "kiri-cargo") };
    run(Command::new("docker").args(["run", "--rm", "--platform", platform, "-v"]).arg(format!("{}:/src", root.display())).args([
        "-v",
        &format!("{cache}:/usr/local/cargo/registry"),
        "-w",
        "/src",
        "-e",
        &format!("CARGO_TARGET_DIR=/src/target/{out}"),
        // The repo's cross-linking setting is for the guest build from macOS.
        "-e",
        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=cc",
        "rust:1-alpine",
        "sh",
        "-c",
        &format!("apk add -q musl-dev && cargo build --profile {} -p kiri -p kiri-init", profile.dir()),
    ]))?;
    for b in ["kiri", "kiri-init"] {
        let p = root.join("target").join(out).join(profile.dir()).join(b);
        println!("{} ({} KiB)", p.display(), fs::metadata(&p)?.len() / 1024);
    }
    Ok(())
}

/// Which Windows a bundle is for: x86-64 PCs, or Windows on Arm (Snapdragon
/// laptops, a Windows 11 VM on a Mac), where WSL2's Linux is arm64 too.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WinArch {
    X64,
    Arm64,
}

impl WinArch {
    /// `--arch arm64` (or aarch64) after the task; x86-64 without one.
    fn from_args() -> io::Result<WinArch> {
        let args: Vec<String> = std::env::args().skip(2).collect();
        match args.windows(2).find(|w| w[0] == "--arch").map(|w| w[1].as_str()) {
            None | Some("x86_64" | "x64" | "amd64") => Ok(WinArch::X64),
            Some("arm64" | "aarch64") => Ok(WinArch::Arm64),
            Some(a) => Err(io::Error::other(format!("--arch {a}: Windows builds are x86_64 or arm64"))),
        }
    }

    /// The machine this xtask runs on, which builds kiri-win without --target.
    fn host() -> WinArch {
        if cfg!(target_arch = "aarch64") { WinArch::Arm64 } else { WinArch::X64 }
    }

    /// The Linux engine's architecture: target/kiri-windows-<this>, the musl
    /// target and Alpine's name for it.
    fn linux(self) -> &'static str {
        match self {
            WinArch::X64 => "x86_64",
            WinArch::Arm64 => "aarch64",
        }
    }

    /// The MSI's name, as Windows says it (Kiri-<version>-arm64.msi).
    fn msi(self) -> &'static str {
        match self {
            WinArch::X64 => "x86_64",
            WinArch::Arm64 => "arm64",
        }
    }

    /// `wix build -arch`: the package's Platform.
    fn wix(self) -> &'static str {
        match self {
            WinArch::X64 => "x64",
            WinArch::Arm64 => "arm64",
        }
    }

    fn msvc(self) -> &'static str {
        match self {
            WinArch::X64 => "x86_64-pc-windows-msvc",
            WinArch::Arm64 => "aarch64-pc-windows-msvc",
        }
    }

    /// The update feed kiri-win of this architecture reads (crates/kiri-win/src/update.rs).
    fn feed(self) -> &'static str {
        match self {
            WinArch::X64 => "latest-windows-x86_64.json",
            WinArch::Arm64 => "latest-windows-arm64.json",
        }
    }
}

/// The Windows bundle, in target/kiri-windows-x86_64 (or -aarch64): what
/// contrib/windows/kiri.ps1 installs. On Windows the Linux half is built
/// with cargo in WSL (the default distro, with Rust installed); elsewhere
/// as `linux --arch amd64` is, and kiri-win.exe needs the
/// x86_64-pc-windows-gnu target and MinGW.
fn windows(root: &Path, debug: bool, arch: WinArch) -> io::Result<()> {
    // The static (musl) engine, which runs in Kiri Linux and in Ubuntu, and
    // Kiri Linux itself (scripts/kiri-linux.sh), built in WSL: on Windows,
    // the default distro, with Rust installed. zig cross-compiles, so
    // either architecture builds in either WSL. `windows-dev` builds the
    // engine with the fast profile; the release bundle with the release one.
    let linux = root.join(format!("target/linux-{}-musl", arch.linux()));
    if !cfg!(windows) {
        return Err(io::Error::other("the Windows bundle is built on Windows, in WSL"));
    }
    fs::create_dir_all(&linux)?;
    let wsl = |path: &Path| -> io::Result<String> {
        let out = Command::new("wsl.exe").args(["wslpath", "-a"]).arg(path.to_string_lossy().replace('\\', "/")).output()?;
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let (src, out_dir) = (wsl(root)?, wsl(&linux)?);
    let profile = if debug { Profile::Fast } else { Profile::Release };
    run(Command::new("wsl.exe").args(["--", "bash", &format!("{src}/scripts/windows-engine.sh"), &src, &out_dir, arch.linux(), profile.dir()]))?;
    let forge_bin = if let Some(found) = find_forge_for(root, &format!("{}-unknown-linux-musl", arch.linux()), profile, false) {
        found
    } else {
        let (pair, pin) = match arch {
            WinArch::X64 => ("linux-x86_64", cli_pins::FORGE_LINUX_X86_64),
            WinArch::Arm64 => ("linux-aarch64", cli_pins::FORGE_LINUX_AARCH64),
        };
        ensure_pinned_forge(root, pair, pin)?
    };
    fs::copy(&forge_bin, linux.join("kiri-forge"))?;
    run(Command::new("wsl.exe").args(["--", "sh", &format!("{src}/scripts/kiri-linux.sh"), &src, &out_dir, &format!("{out_dir}/kiri-linux.tar.gz"), arch.linux()]))?;
    // Assemble the bundle first: the engine, Kiri Linux, the docker CLI,
    // Compose and buildx (pinned, checked, as Kiri.app bundles them) and the
    // install scripts. kiri-win is built last, with the SHA-256 of each of
    // these embedded, so setup can refuse a bundle file that was tampered
    // with in the unzipped folder.
    let out = root.join(format!("target/kiri-windows-{}", arch.linux()));
    fs::create_dir_all(out.join("bin/cli-plugins"))?;
    for b in ["kiri", "kiri-init", "kiri-linux.tar.gz"] {
        fs::copy(linux.join(b), out.join(b))?;
    }
    let has_forge = linux.join("kiri-forge").is_file();
    if has_forge {
        fs::copy(linux.join("kiri-forge"), out.join("kiri-forge"))?;
    }
    let cache = root.join("target/cli-cache");
    if arch == WinArch::Arm64 {
        windows_arm64_cli(&cache, &out)?;
    } else {
        let (docker_v, docker_sum) = WIN_DOCKER_CLI;
        let zip = fetch(&cache, &format!("docker-{docker_v}-windows.zip"), &cli_pins::win_docker_url(docker_v))?;
        verify(&zip, docker_sum)?;
        let unzip_dir = cache.join("docker-windows");
        fs::create_dir_all(&unzip_dir)?;
        // bsdtar reads zips (Windows and macOS have it as tar); GNU tar does not.
        if cfg!(target_os = "linux") {
            run(Command::new("unzip").args(["-o", "-q"]).arg(&zip).arg("docker/docker.exe").arg("-d").arg(&unzip_dir))?;
        } else {
            run(Command::new("tar").args(["-xf"]).arg(&zip).arg("-C").arg(&unzip_dir).arg("docker/docker.exe"))?;
        }
        fs::copy(unzip_dir.join("docker/docker.exe"), out.join("bin/docker.exe"))?;
        let (compose_v, compose_sum) = WIN_COMPOSE;
        let compose = fetch(&cache, &format!("docker-compose-windows-x86_64-{compose_v}.exe"), &cli_pins::win_compose_url(compose_v))?;
        verify(&compose, compose_sum)?;
        fs::copy(&compose, out.join("bin/cli-plugins/docker-compose.exe"))?;
        let (buildx_v, buildx_sum) = WIN_BUILDX;
        let buildx = fetch(&cache, &format!("buildx-{buildx_v}.windows-amd64.exe"), &cli_pins::win_buildx_url(buildx_v))?;
        verify(&buildx, buildx_sum)?;
        fs::copy(&buildx, out.join("bin/cli-plugins/docker-buildx.exe"))?;
    }
    fs::copy(root.join("contrib/wsl/install.sh"), out.join("install.sh"))?;
    // The PowerShell scripts kiri-win runs, from their files beside it with
    // -File: kiri.ps1 (update, uninstall), setup-tools.ps1 (setup's tools
    // step) and kiri-admin.ps1 (the elevated steps: WSL, the DNS rule). Never
    // script text inside kiri-win.exe, which Defender's heuristics take for
    // a dropper (crates/kiri-win/src/win.rs).
    for s in ["kiri.ps1", "setup-tools.ps1", "kiri-admin.ps1"] {
        fs::copy(root.join("contrib/windows").join(s), out.join(s))?;
    }
    fs::copy(root.join("LICENSE"), out.join("LICENSE"))?;
    fs::copy(root.join("NOTICE"), out.join("NOTICE"))?;
    // bin\kiri.exe, the `kiri` command: Share on Windows itself, docker's
    // commands through docker.exe, the engine's own by the `kiri` in WSL
    // (crates/kiri/src/wsl.rs). Built before kiri-win, so its hash goes in
    // the manifest too.
    fs::copy(windows_exe(root, debug, arch, "kiri", None)?, out.join("bin/kiri.exe"))?;

    // `name=sha256;…` for every file setup uses or kiri-win runs, embedded in kiri-win.exe.
    let mut hashed = vec!["kiri", "kiri-init", "kiri-linux.tar.gz", "install.sh", "kiri.ps1", "setup-tools.ps1", "kiri-admin.ps1", "bin/docker.exe", "bin/kiri.exe", "bin/cli-plugins/docker-compose.exe", "bin/cli-plugins/docker-buildx.exe"];
    if has_forge {
        hashed.push("kiri-forge");
    }
    let mut manifest = Vec::new();
    for f in hashed {
        manifest.push(format!("{f}={}", sha256(&out.join(f))?));
    }
    let manifest = manifest.join(";");
    let exe = windows_exe(root, debug, arch, "kiri-win", Some(&manifest))?;
    fs::copy(&exe, out.join("kiri-win.exe"))?;
    println!("{}", out.display());
    Ok(())
}

/// The arm64 docker CLI, Compose and buildx into `out`/bin, pinned as the
/// x86-64 ones are; docker.exe is built, as Docker publishes none.
fn windows_arm64_cli(cache: &Path, out: &Path) -> io::Result<()> {
    let docker = docker_cli_arm64(cache)?;
    fs::copy(&docker, out.join("bin/docker.exe"))?;
    let (compose_v, compose_sum) = WIN_ARM64_COMPOSE;
    let compose = fetch(cache, &format!("docker-compose-windows-aarch64-{compose_v}.exe"), &cli_pins::win_arm64_compose_url(compose_v))?;
    verify(&compose, compose_sum)?;
    fs::copy(&compose, out.join("bin/cli-plugins/docker-compose.exe"))?;
    let (buildx_v, buildx_sum) = WIN_ARM64_BUILDX;
    let buildx = fetch(cache, &format!("buildx-{buildx_v}.windows-arm64.exe"), &cli_pins::win_arm64_buildx_url(buildx_v))?;
    verify(&buildx, buildx_sum)?;
    fs::copy(&buildx, out.join("bin/cli-plugins/docker-buildx.exe"))?;
    Ok(())
}

/// docker.exe for Windows on Arm, from docker/cli's source at the pinned
/// commit, as its own scripts/build/binary builds it but with cgo off (the
/// Windows CLI needs none) and every input fixed: the toolchain is the Go
/// docker/cli's Dockerfile names, fetched by `go` itself (GOTOOLCHAIN,
/// checked against sum.golang.org), the dependencies are the vendored ones
/// in the commit, the paths trimmed and the build time the commit's. Go
/// builds the same bytes that way on any host, so the result must match
/// WIN_ARM64_DOCKER_SRC's SHA-256 like any download. Needs git and a Go of
/// 1.21 or later on PATH; cached in target/cli-cache.
fn docker_cli_arm64(cache: &Path) -> io::Result<PathBuf> {
    let pin = &WIN_ARM64_DOCKER_SRC;
    let exe = cache.join(format!("docker-{}-windows-arm64.exe", pin.version));
    if exe.is_file() && sha256(&exe)? == pin.sha256 {
        return Ok(exe);
    }
    let src = cache.join(format!("docker-cli-{}", pin.version));
    // Checked out byte for byte: Git for Windows' core.autocrlf would turn the
    // sources' LF into CRLF, and Go builds other bytes from them. A clone made
    // without this setting is made again.
    let lf = Command::new("git").arg("-C").arg(&src).args(["config", "--local", "core.autocrlf"]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim() == "false").unwrap_or(false);
    if !src.join(".git").is_dir() || !lf {
        let _ = fs::remove_dir_all(&src);
        fs::create_dir_all(cache)?;
        run(Command::new("git").args(["-c", "advice.detachedHead=false", "clone", "-q", "--config", "core.autocrlf=false", "--config", "core.eol=lf", "--depth", "1", "--branch", &format!("v{}", pin.version), cli_pins::DOCKER_CLI_GIT]).arg(&src))?;
    }
    let git = |args: &[&str]| -> io::Result<String> {
        let o = Command::new("git").arg("-C").arg(&src).args(args).output()?;
        if !o.status.success() {
            return Err(io::Error::other(format!("git {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim())));
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    };
    let head = git(&["rev-parse", "HEAD"])?;
    if head.trim() != pin.commit {
        return Err(io::Error::other(format!("{}: at {}, not docker/cli v{}'s {}; delete it and run again", src.display(), head.trim(), pin.version, pin.commit)));
    }
    // docker/cli is not a Go module yet: its scripts link go.mod and go.sum
    // to vendor.mod and vendor.sum. Copies here (a symlink on Windows needs
    // Developer Mode). Nothing else may differ from the commit, since an
    // untracked .go file would be compiled in.
    fs::copy(src.join("vendor.mod"), src.join("go.mod"))?;
    fs::copy(src.join("vendor.sum"), src.join("go.sum"))?;
    let status = git(&["status", "--porcelain", "--ignored"])?;
    if let Some(l) = status.lines().find(|l| *l != "?? go.mod" && *l != "?? go.sum" && *l != "!! go.mod" && *l != "!! go.sum") {
        return Err(io::Error::other(format!("{}: `{l}` is not docker/cli's commit; delete the folder and run again", src.display())));
    }
    let short = &pin.commit[..7];
    let ldflags = format!(
        "-buildid= -X \"github.com/docker/cli/cli/version.GitCommit={short}\" -X \"github.com/docker/cli/cli/version.BuildTime={}\" -X \"github.com/docker/cli/cli/version.Version={}\"",
        pin.time, pin.version
    );
    let part = cache.join(format!("docker-{}-windows-arm64.exe.part", pin.version));
    let mut go = Command::new("go");
    go.current_dir(&src)
        .env("GOTOOLCHAIN", pin.go)
        .env("GOOS", "windows")
        .env("GOARCH", "arm64")
        .env("GOARM64", "v8.0")
        .env("CGO_ENABLED", "0")
        .env("GO111MODULE", "on")
        .env("GOFLAGS", "-mod=vendor")
        .env("GOWORK", "off")
        .env("GOEXPERIMENT", "")
        .args(["build", "-trimpath", "-buildvcs=false", "-tags", "grpcnotrace", "-ldflags", &ldflags, "-o"])
        .arg(&part)
        .arg("./cmd/docker");
    run(&mut go)?;
    let got = sha256(&part)?;
    if got != pin.sha256 {
        let _ = fs::remove_file(&part);
        return Err(io::Error::other(format!("docker.exe for arm64 built from {} has SHA-256 {got}, expected {}", pin.commit, pin.sha256)));
    }
    fs::rename(&part, &exe)?;
    Ok(exe)
}

/// The bytes of every file under a folder.
fn dir_size(dir: &Path) -> io::Result<u64> {
    let mut total = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        total += if meta.is_dir() { dir_size(&entry.path())? } else { meta.len() };
    }
    Ok(total)
}

/// target/Kiri-<version>-x86_64.msi (or -arm64.msi): the per-user Windows
/// installer (installer/windows/kiri.wxs) around the bundle in
/// target/kiri-windows-x86_64 (or -aarch64). Both share one UpgradeCode, so
/// either replaces the other (kiri.wxs says why); each has its own feed.
/// Needs WiX 5 (`dotnet tool install -g wix`, with the UI and Util
/// extensions: `wix extension add -g WixToolset.UI.wixext/5.0.2`,
/// `WixToolset.Util.wixext/5.0.2`).
/// Builds `package` (kiri-win, or kiri for bin\kiri.exe) for Windows on
/// `arch` and returns its exe: natively on Windows, or the x86-64 one with
/// MinGW elsewhere. `manifest` is the bundle's hashes, embedded in a
/// release kiri-win.exe.
fn windows_exe(root: &Path, debug: bool, arch: WinArch, package: &str, manifest: Option<&str>) -> io::Result<PathBuf> {
    let mut build = Command::new(env!("CARGO"));
    build.current_dir(root).args(["build", "-p", package, "--bin", package]);
    if let Some(m) = manifest.filter(|_| !debug) {
        build.env("KIRI_BUNDLE_SHA256", m);
    }
    if !debug {
        build.arg("--release");
    }
    let mut dir = root.join("target");
    if cfg!(windows) {
        // The other architecture's kiri-win (arm64 from an x64 PC, or the
        // reverse) needs its rustup target and Visual Studio's MSVC build
        // tools for it ("MSVC ... ARM64 build tools").
        if arch != WinArch::host() {
            build.args(["--target", arch.msvc()]);
            dir = dir.join(arch.msvc());
        }
    } else if arch == WinArch::Arm64 {
        return Err(io::Error::other("the arm64 kiri-win.exe is built on Windows (or checked from here with cargo xwin)"));
    } else {
        build.args(["--target", "x86_64-pc-windows-gnu"]);
        dir = dir.join("x86_64-pc-windows-gnu");
    }
    run(&mut build)?;
    Ok(dir.join(if debug { "debug" } else { "release" }).join(format!("{package}.exe")))
}

fn msi(root: &Path, arch: WinArch) -> io::Result<()> {
    let bundle = root.join(format!("target/kiri-windows-{}", arch.linux()));
    if !bundle.join("kiri-win.exe").is_file() {
        return Err(io::Error::other(format!("no bundle in {}: run cargo xtask windows (or msi) first", bundle.display())));
    }
    let version = env!("CARGO_PKG_VERSION");
    let name = format!("Kiri-{version}-{}.msi", arch.msi());
    let out = root.join("target").join(&name);
    // The dialog art (brand/installer/windows, committed) gets this build's
    // version stamped onto a copy in target/wix-assets, with System.Drawing
    // only, so CI needs nothing beyond the checkout; if that fails the
    // committed, unstamped bitmaps serve.
    let assets = root.join("target/wix-assets");
    let drawn = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-File"])
        .arg(root.join("brand/installer/windows/make-bitmaps.ps1"))
        .arg("-Stamp")
        .arg("-Version")
        .arg(version)
        .arg("-Out")
        .arg(&assets)
        .status()
        .is_ok_and(|s| s.success());
    if !drawn {
        eprintln!("xtask: make-bitmaps.ps1 -Stamp failed; using the committed installer bitmaps as they are");
    }
    // The ready page says what the install takes: the bundle's files, in
    // the MB Apps & features uses (1024 by 1024).
    let on_disk = dir_size(&bundle)? as f64 / (1024.0 * 1024.0);
    let mut wix = Command::new("wix");
    wix.current_dir(root.join("installer/windows"))
        .args(["build", "-arch", arch.wix(), "-ext", "WixToolset.UI.wixext", "-ext", "WixToolset.Util.wixext"])
        .arg("-d")
        // Windows Installer takes numbers only: a test build's 0.1.8-dev.42 is 0.1.8.
        .arg(format!("Version={}", version.split('-').next().unwrap_or(version)))
        .arg("-d")
        .arg(format!("Bundle={}", bundle.display()))
        .arg("-d")
        .arg(format!("Size={on_disk:.1} MB"));
    if drawn {
        wix.arg("-d").arg(format!("Assets={}", assets.display()));
    }
    if bundle.join("kiri-forge").is_file() {
        wix.arg("-d").arg("HasForge=1");
    }
    run(wix.args(["-loc", "kiri.wxl", "-o"]).arg(&out).arg("kiri.wxs"))?;
    // The update feed entry kiri-win reads (crates/kiri-win/src/update.rs),
    // as `release` writes the Mac's.
    let size = fs::metadata(&out)?.len();
    let sum = sha256(&out)?;
    let base = std::env::var("KIRI_RELEASE_BASE").unwrap_or_else(|_| "https://download.runkiri.com".to_owned());
    let extra = feed_notes()?;
    let feed = format!("{{\"version\":\"{version}\",\"url\":\"{base}/{name}\",\"sha256\":\"{sum}\",\"size\":{size}{extra}}}\n");
    let feed_path = root.join("target").join(arch.feed());
    fs::write(&feed_path, &feed)?;
    println!("{} ({} KiB)\n{}", out.display(), size / 1024, feed_path.display());
    Ok(())
}

/// The docker CLI tools bundled into Kiri.app, pinned.
/// SHA-256s from the releases (GitHub's asset digests; the docker tarball
/// as download.docker.com served it), checked before anything is bundled.
#[path = "../../crates/kiri/src/cli_pins.rs"]
mod cli_pins;
mod macho;
use cli_pins::{WIN_ARM64_BUILDX, WIN_ARM64_COMPOSE, WIN_ARM64_DOCKER_SRC, WIN_BUILDX, WIN_COMPOSE, WIN_DOCKER_CLI};

/// Downloads `url` into the cache once; returns the cached path.
fn fetch(cache: &Path, name: &str, url: &str) -> io::Result<PathBuf> {
    let path = cache.join(name);
    if !path.is_file() {
        fs::create_dir_all(cache)?;
        // Per process: two checkouts filling the shared cache at once each
        // write their own part, and the rename is atomic.
        let tmp = cache.join(format!("{name}.{}.part", std::process::id()));
        run(Command::new("curl").args(["-fsSL", "--retry", "3", "-o"]).arg(&tmp).arg(url))?;
        fs::rename(&tmp, &path)?;
    }
    Ok(path)
}

/// The download cache all checkouts share: `KIRI_CLI_CACHE`, else the user's
/// cache folder (~/Library/Caches/kiri-build/cli on a Mac,
/// $XDG_CACHE_HOME or ~/.cache/kiri-build/cli elsewhere), else target/cli-cache.
fn shared_cli_cache(root: &Path) -> PathBuf {
    if let Some(dir) = std::env::var_os("KIRI_CLI_CACHE").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from);
    let base = if cfg!(target_os = "macos") {
        home.map(|h| h.join("Library/Caches"))
    } else {
        std::env::var_os("XDG_CACHE_HOME").filter(|d| !d.is_empty()).map(PathBuf::from).or_else(|| home.map(|h| h.join(".cache")))
    };
    base.map_or_else(|| root.join("target/cli-cache"), |b| b.join("kiri-build/cli"))
}

fn sha256(path: &Path) -> io::Result<String> {
    if cfg!(windows) {
        // certutil prints a header line, the hash, then a footer.
        let out = Command::new("certutil").args(["-hashfile"]).arg(path).arg("SHA256").output()?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        return Ok(text.lines().nth(1).unwrap_or_default().replace(' ', "").to_ascii_lowercase());
    }
    let out = Command::new("shasum").args(["-a", "256"]).arg(path).output()?;
    Ok(String::from_utf8_lossy(&out.stdout).split_whitespace().next().unwrap_or_default().to_owned())
}

/// Checks a download against its pinned SHA-256; a mismatch deletes it.
fn verify(file: &Path, want: &str) -> io::Result<()> {
    let got = sha256(file)?;
    if got != want {
        let _ = fs::remove_file(file);
        return Err(io::Error::other(format!("{}: SHA-256 {got}, expected {want}", file.display())));
    }
    Ok(())
}

fn find_forge_for(root: &Path, target: &str, profile: Profile, native: bool) -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("KIRI_FORGE_BIN").filter(|p| !p.is_empty()).map(PathBuf::from).filter(|p| p.is_file()) {
        return Some(explicit);
    }
    let target_base = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|| root.join("target"));
    let p = profile.dir();
    let mut candidates = vec![target_base.join(target).join(p).join("kiri-forge")];
    if native {
        candidates.push(target_base.join(p).join("kiri-forge"));
        candidates.push(target_base.join("release/kiri-forge"));
    }
    candidates.into_iter().find(|c| c.is_file())
}

fn find_forge_bin(root: &Path, arch: Arch, profile: Profile) -> Option<PathBuf> {
    find_forge_for(root, arch.host_target(), profile, arch.native())
}

/// Extracts `kiri-forge` from `archive` into `unpacked_dir` and marks it executable.
fn unpack_forge_archive(archive: &Path, unpacked_dir: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(unpacked_dir)?;
    let bin = unpacked_dir.join("kiri-forge");
    let _ = fs::remove_file(&bin);
    run(Command::new("tar").args(["-xzf"]).arg(archive).arg("-C").arg(unpacked_dir).arg("kiri-forge"))?;
    if !bin.is_file() {
        return Err(io::Error::other(format!("{}: unpacked archive is missing kiri-forge", archive.display())));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;
    }
    Ok(bin)
}

/// Downloads, SHA-256 verifies, and unpacks the pinned standalone `kiri-forge` release.
fn ensure_pinned_forge(root: &Path, pair: &str, pin: (&str, &str)) -> io::Result<PathBuf> {
    let (version, want_sha) = pin;
    let cache = shared_cli_cache(root);
    let archive_name = cli_pins::forge_archive_name(version, pair);
    let tgz = fetch(&cache, &archive_name, &cli_pins::forge_url(version, pair))?;
    verify(&tgz, want_sha)?;
    let unpacked = root.join(format!("target/cli-unpacked/forge-{pair}"));
    unpack_forge_archive(&tgz, &unpacked)
}

/// target/Kiri.app, signed with the virtualization entitlement. `lite`:
/// target/lite/Kiri.app, without the docker CLI, Compose and buildx, which
/// Kiri Lite downloads on first launch (src/tools.rs).
fn app(root: &Path, arch: Arch, lite: bool, profile: Profile) -> io::Result<PathBuf> {
    guest(root, arch)?;
    host(root, arch, profile)?;
    let version = env!("CARGO_PKG_VERSION");
    // Info.plist's versions are numbers only: a test build's 0.1.8-dev.42 is 0.1.8 there.
    let plain = version.split('-').next().unwrap_or(version);
    let app = root.join(arch.app_dir(lite));
    let _ = fs::remove_dir_all(&app);
    let contents = app.join("Contents");
    let (macos, res) = (contents.join("MacOS"), contents.join("Resources"));
    for d in [&macos, &res.join("guest"), &res.join("bin")] {
        fs::create_dir_all(d)?;
    }
    if !lite {
        fs::create_dir_all(res.join("bin/cli-plugins"))?;
    }
    fs::copy(arch.host_bin(root, profile), macos.join("kiri"))?;
    fs::copy(arch.socket_helper_bin(root, profile), res.join("bin/kiri-docker-socket"))?;
    run(Command::new("chmod").arg("755").arg(res.join("bin/kiri-docker-socket")))?;
    // In Resources, not loose in Contents: codesign refuses a file there
    // ("code object is not signed at all ... In subcomponent: Contents/LICENSE").
    fs::copy(root.join("LICENSE"), res.join("LICENSE"))?;
    fs::copy(root.join("NOTICE"), res.join("NOTICE"))?;
    fs::copy(root.join("guest/kernel/SOURCE_OFFER.md"), res.join("KERNEL_SOURCE_OFFER.md"))?;
    let out = arch.guest_out(root)?;
    for f in [arch.kernel(), "initramfs.cpio"] {
        fs::copy(out.join(f), res.join("guest").join(f))?;
    }
    // The disk template is 64 GiB sparse. Packed as a sparse tarball it is a
    // few hundred KB, and zips, notarization and downloads never see the
    // 64 GiB; Kiri unpacks it on first boot.
    run(Command::new("tar").args(["-cSzf"]).arg(res.join("guest/data.img.tgz")).arg("-C").arg(Arch::Arm64.guest_out(root)?).arg("data.img"))?;

    if !lite {
        // Intel downloads in their own folder: the docker tarball has the
        // same name for both architectures.
        // Downloads go to a cache every checkout shares (each file is checked
        // against its pinned SHA-256), so a new worktree doesn't fetch the
        // same 150 MB again. The docker binary is unpacked in this one.
        let cache = shared_cli_cache(root).join(if arch == Arch::X86_64 { "x86_64" } else { "arm64" });
        let mac = arch.cli();
        let [(docker_v, docker_sum), (compose_v, compose_sum), (buildx_v, buildx_sum)] = mac.tools();
        let tgz = fetch(&cache, &format!("docker-{docker_v}.tgz"), &mac.docker_url(docker_v))?;
        verify(&tgz, docker_sum)?;
        let unpacked = root.join(if arch == Arch::X86_64 { "target/cli-unpacked/x86_64" } else { "target/cli-unpacked/arm64" });
        fs::create_dir_all(&unpacked)?;
        run(Command::new("tar").args(["-xzf"]).arg(&tgz).arg("-C").arg(&unpacked).arg("docker/docker"))?;
        fs::copy(unpacked.join("docker/docker"), res.join("bin/docker"))?;
        let compose = fetch(&cache, &format!("docker-compose-darwin-{}-{compose_v}", mac.compose_arch()), &mac.compose_url(compose_v))?;
        verify(&compose, compose_sum)?;
        fs::copy(&compose, res.join("bin/cli-plugins/docker-compose"))?;
        let buildx = fetch(&cache, &mac.buildx_name(buildx_v), &mac.buildx_url(buildx_v))?;
        verify(&buildx, buildx_sum)?;
        fs::copy(&buildx, res.join("bin/cli-plugins/docker-buildx"))?;
        for f in ["bin/docker", "bin/cli-plugins/docker-compose", "bin/cli-plugins/docker-buildx"] {
            run(Command::new("chmod").arg("755").arg(res.join(f)))?;
        }
    }
    let forge_bin = if let Some(found) = find_forge_bin(root, arch, profile) {
        Some(found)
    } else if !lite {
        let (pair, pin) = match arch {
            Arch::Arm64 => ("darwin-arm64", cli_pins::FORGE_DARWIN_ARM64),
            Arch::X86_64 => ("darwin-x86_64", cli_pins::FORGE_DARWIN_X86_64),
        };
        Some(ensure_pinned_forge(root, pair, pin)?)
    } else {
        None
    };
    if let Some(forge_bin) = forge_bin {
        fs::create_dir_all(res.join("bin"))?;
        fs::copy(&forge_bin, res.join("bin/kiri-forge"))?;
        run(Command::new("chmod").arg("755").arg(res.join("bin/kiri-forge")))?;
    }

    // The icon, from the brand PNGs.
    let iconset = root.join("target/Kiri.iconset");
    let _ = fs::remove_dir_all(&iconset);
    fs::create_dir_all(&iconset)?;
    let png = root.join("brand/icon/png");
    for (size, scale) in [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)] {
        let px = size * scale;
        let name = if scale == 1 { format!("icon_{size}x{size}.png") } else { format!("icon_{size}x{size}@2x.png") };
        fs::copy(png.join(format!("kiri-app-icon-{px}.png")), iconset.join(name))?;
    }
    run(Command::new("iconutil").args(["-c", "icns", "-o"]).arg(res.join("Kiri.icns")).arg(&iconset))?;
    fs::remove_dir_all(&iconset)?;

    fs::write(
        contents.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Kiri</string>
  <key>CFBundleDisplayName</key><string>Kiri</string>
  <key>CFBundleIdentifier</key><string>dev.kiri.app</string>
  <key>CFBundleExecutable</key><string>kiri</string>
  <key>CFBundleIconFile</key><string>Kiri</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>{plain}</string>
  <key>CFBundleVersion</key><string>{plain}</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSLocalNetworkUsageDescription</key><string>Kiri lets containers reach devices and services on your network, and serves the ports they publish.</string>
  <key>NSDesktopFolderUsageDescription</key><string>Kiri shares this folder with containers you mount it into.</string>
  <key>NSDocumentsFolderUsageDescription</key><string>Kiri shares this folder with containers you mount it into.</string>
  <key>NSDownloadsFolderUsageDescription</key><string>Kiri saves files you download from containers here, and shares the folder with containers you mount it into.</string>
  <key>NSRemovableVolumesUsageDescription</key><string>Kiri shares this drive with containers you mount it into.</string>
  <key>NSNetworkVolumesUsageDescription</key><string>Kiri shares this network drive with containers you mount it into.</string>
</dict>
</plist>
"#
        ),
    )?;
    sign_app(root, &app, arch, lite, profile)?;
    let size = Command::new("du").args(["-sh"]).arg(&app).output()?;
    println!("{} ({})", app.display(), String::from_utf8_lossy(&size.stdout).split_whitespace().next().unwrap_or("?"));
    Ok(app)
}

/// target/dev/Kiri Dev.app, from the app just built: its own name and
/// bundle identifier, which make the binary Kiri Dev, and the icon with a
/// DEV band. Signed again without the hardened runtime or a timestamp: it
/// is never notarized, and the timestamp asks Apple's server on every build.
/// With a feature, `builds`: target/dev/Kiri Builds.app, `dev.kiri.app.builds`,
/// a BUILDS band, and its own engine beside Kiri's and Kiri Dev's.
fn app_dev(root: &Path, built: &Path, feature: Option<&str>) -> io::Result<()> {
    let (name, id, band, state) = match feature {
        None => ("Kiri Dev".to_owned(), "dev.kiri.app.dev".to_owned(), "DEV".to_owned(), "kiri-dev".to_owned()),
        Some(f) => (format!("Kiri {}{}", f[..1].to_ascii_uppercase(), &f[1..]), format!("dev.kiri.app.{f}"), f.to_ascii_uppercase(), format!("kiri-{f}")),
    };
    let dir = root.join("target/dev");
    let app = dir.join(format!("{name}.app"));
    let _ = fs::remove_dir_all(&app);
    fs::create_dir_all(&dir)?;
    run(Command::new("ditto").arg(built).arg(&app))?;
    let contents = app.join("Contents");
    let plist = fs::read_to_string(contents.join("Info.plist"))?
        .replace("<key>CFBundleName</key><string>Kiri</string>", &format!("<key>CFBundleName</key><string>{name}</string>"))
        .replace("<key>CFBundleDisplayName</key><string>Kiri</string>", &format!("<key>CFBundleDisplayName</key><string>{name}</string>"))
        .replace("<string>dev.kiri.app</string>", &format!("<string>{id}</string>"));
    fs::write(contents.join("Info.plist"), plist)?;

    // The banded icon is drawn once per band and kept: the Swift script and
    // ten resizes take seconds, and the icon only changes with its inputs.
    let icns = root.join(format!("target/dev-icon-{band}.icns"));
    let (script, source) = (root.join("xtask/dev-icon.swift"), root.join("brand/icon/png/kiri-app-icon-1024.png"));
    let modified = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).ok();
    if modified(&icns).is_none_or(|i| [&script, &source].iter().any(|p| modified(p).is_none_or(|m| m > i))) {
        let png = root.join("target/dev-icon.png");
        run(Command::new("swift").arg(&script).arg(&source).arg(&png).arg(&band))?;
        let iconset = root.join("target/KiriDev.iconset");
        let _ = fs::remove_dir_all(&iconset);
        fs::create_dir_all(&iconset)?;
        for (size, scale) in [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)] {
            let name = if scale == 1 { format!("icon_{size}x{size}.png") } else { format!("icon_{size}x{size}@2x.png") };
            let px = (size * scale).to_string();
            run(Command::new("sips").args(["-z", &px, &px]).arg(&png).arg("--out").arg(iconset.join(name)).stdout(std::process::Stdio::null()))?;
        }
        run(Command::new("iconutil").args(["-c", "icns", "-o"]).arg(&icns).arg(&iconset))?;
        fs::remove_dir_all(&iconset)?;
    }
    fs::copy(&icns, contents.join("Resources/Kiri.icns"))?;

    // An executable UUID of its own (macho.rs): macOS's Local Network
    // permission follows it, and the copies of one build would share it.
    let exe = contents.join("MacOS/kiri");
    let mut bin = fs::read(&exe)?;
    macho::restamp_uuid(&mut bin, &id)?;
    fs::write(&exe, &bin)?;

    let identity = signing_identity();
    let entitlements = root.join("crates/kiri/kiri.entitlements");
    let socket_helper = contents.join("Resources/bin/kiri-docker-socket");
    if socket_helper.is_file() {
        run(Command::new("codesign")
            .args(["--force", "--sign", &identity, "--identifier", "dev.kiri.docker-socket"])
            .arg(&socket_helper))?;
    }
    for target in [exe, app.clone()] {
        run(Command::new("codesign").args(["--force", "--sign", &identity, "--entitlements"]).arg(&entitlements).arg(target))?;
    }
    run(Command::new("codesign").args(["--verify", "--deep", "--strict"]).arg(&app))?;
    println!("{}: its own engine (~/.{state}, docker context {state}); open it from there or copy it to /Applications", app.display());
    Ok(())
}

/// `KIRI_SIGN_IDENTITY`, else the keychain's Developer ID Application
/// identity, else ad hoc ("-"), which runs only on this Mac.
fn signing_identity() -> String {
    if let Ok(id) = std::env::var("KIRI_SIGN_IDENTITY") {
        return id;
    }
    let out = Command::new("security").args(["find-identity", "-v", "-p", "codesigning"]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    out.lines()
        .find_map(|l| l.split('"').nth(1).filter(|n| n.starts_with("Developer ID Application:")).map(str::to_owned))
        .unwrap_or_else(|| "-".to_owned())
}

/// codesign with the hardened runtime and a secure timestamp, which
/// notarization requires; ad hoc signatures get neither.
fn sign(identity: &str, entitlements: Option<&Path>) -> Command {
    let mut c = Command::new("codesign");
    c.args(["--force", "--sign", identity]);
    if identity != "-" {
        c.args(["--options", "runtime", "--timestamp"]);
    }
    if let Some(e) = entitlements {
        c.arg("--entitlements").arg(e);
    }
    c
}

/// target/Kiri-<version>-arm64.dmg (-x86_64 for Intel): the app and an Applications shortcut, signed,
/// then notarized by Apple in one submission, with the ticket stapled to the
/// DMG and the app so Gatekeeper opens both offline. `KIRI_NOTARY_PROFILE`
/// names credentials stored with `xcrun notarytool store-credentials`;
/// unset or empty (as CI sets it when not notarizing) skips this.
/// The drag-to-install disk image: a fixed
/// Finder window with Kiri on the left, Applications on the right and an
/// arrow between them (scripts/dmg-background.swift draws it,
/// scripts/dmg-settings.py places the icons). dmgbuild writes the window's
/// .DS_Store directly, with no Finder or AppleScript; it is installed,
/// pinned, in a throwaway virtualenv under target/. Signed, not notarized.
/// Signs an app `app` built (here, or on a Mac without the Developer ID
/// identity, such as the Intel CI Mac), and notarizes it if
/// KIRI_NOTARY_PROFILE names a profile.
fn sign_app(root: &Path, app: &Path, arch: Arch, lite: bool, profile: Profile) -> io::Result<()> {
    let (macos, res) = (app.join("Contents/MacOS"), app.join("Contents/Resources"));
    // Inside out: the helper binaries first, then the app with the
    // entitlement Virtualization.framework requires. A feature build is
    // never notarized, so it is signed ad hoc: no hardened runtime and no
    // timestamp, which asks Apple's server once per file. app_dev signs the
    // finished app with the identity afterwards.
    let identity = if profile == Profile::Fast { "-".to_owned() } else { signing_identity() };
    if !lite {
        for f in ["bin/docker", "bin/cli-plugins/docker-compose", "bin/cli-plugins/docker-buildx"] {
            run(sign(&identity, None).arg(res.join(f)))?;
        }
    }
    if res.join("bin/kiri-forge").is_file() {
        run(sign(&identity, None).arg(res.join("bin/kiri-forge")))?;
    }
    if res.join("bin/kiri-docker-socket").is_file() {
        run(sign(&identity, None)
            .args(["--identifier", "dev.kiri.docker-socket"])
            .arg(res.join("bin/kiri-docker-socket")))?;
    }
    run(sign(&identity, Some(&root.join("crates/kiri/kiri.entitlements"))).arg(macos.join("kiri")))?;
    run(sign(&identity, Some(&root.join("crates/kiri/kiri.entitlements"))).arg(app))?;
    run(Command::new("codesign").args(["--verify", "--deep", "--strict"]).arg(app))?;
    if profile == Profile::Fast {
        return Ok(());
    }
    println!("signed: {}", if identity == "-" { "ad hoc (no Developer ID identity found)" } else { identity.as_str() });
    if let Some(profile) = std::env::var("KIRI_NOTARY_PROFILE").ok().filter(|p| !p.is_empty()) {
        notarize(root, app, &profile, arch, lite)?;
    }
    Ok(())
}

fn dmg(root: &Path, app: &Path, arch: Arch, lite: bool) -> io::Result<PathBuf> {
    const DMGBUILD: &str = "1.6.7";
    let version = env!("CARGO_PKG_VERSION");
    let venv = root.join(format!("target/dmgbuild-venv-{DMGBUILD}"));
    let dmgbuild = venv.join("bin/dmgbuild");
    if !Command::new(&dmgbuild).arg("--help").stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success()) {
        let _ = fs::remove_dir_all(&venv);
        run(Command::new("python3").args(["-m", "venv"]).arg(&venv))?;
        run(Command::new(venv.join("bin/pip")).args(["install", "--quiet", "--disable-pip-version-check", &format!("dmgbuild=={DMGBUILD}")]))?;
    }
    let bg = root.join("target/dmg-background");
    fs::create_dir_all(&bg)?;
    run(Command::new("swift").arg(root.join("scripts/dmg-background.swift")).arg(bg.join("background")))?;
    let dmg = root.join(format!("target/Kiri-{}{version}{}.dmg", if lite { "Lite-" } else { "" }, arch.suffix()));
    let _ = fs::remove_file(&dmg);
    run(Command::new(&dmgbuild)
        .arg("-s")
        .arg(root.join("scripts/dmg-settings.py"))
        .arg("-D")
        .arg(format!("app={}", app.display()))
        .arg("-D")
        .arg(format!("background={}", bg.join("background.png").display()))
        .arg(match (lite, arch) {
            (false, Arch::Arm64) => "Kiri",
            (true, Arch::Arm64) => "Kiri Lite",
            (false, Arch::X86_64) => "Kiri for Intel",
            (true, Arch::X86_64) => "Kiri Lite for Intel",
        })
        .arg(&dmg))?;
    run(sign(&signing_identity(), None).arg(&dmg))?;
    Ok(dmg)
}

fn notarize(root: &Path, app: &Path, profile: &str, arch: Arch, lite: bool) -> io::Result<()> {
    let dmg = dmg(root, app, arch, lite)?;
    run(Command::new("xcrun").args(["notarytool", "submit"]).arg(&dmg).args(["--keychain-profile", profile, "--wait"]))?;
    run(Command::new("xcrun").args(["stapler", "staple"]).arg(&dmg))?;
    run(Command::new("xcrun").args(["stapler", "staple"]).arg(app))?;
    println!("notarized and stapled: {}", dmg.display());
    Ok(())
}

/// A string's JSON form, without the quotes.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out += "\\\"",
            '\\' => out += "\\\\",
            '\n' => out += "\\n",
            '\r' => out += "\\r",
            '\t' => out += "\\t",
            c if (c as u32) < 0x20 => out += &format!("\\u{:04x}", c as u32),
            c => out.push(c),
        }
    }
    out
}

/// A release's announcement as the feed carries it: the file's JSON object,
/// as written. It is checked to be whole JSON first: the feed is one JSON
/// file, and a broken announcement would break updates for everyone.
fn announce_json(text: &str) -> Result<&str, String> {
    let t = text.trim();
    let b = t.as_bytes();
    if b.first() != Some(&b'{') {
        return Err("an announcement is a JSON object".into());
    }
    let end = json_value(b, 0, 0)?;
    if end != b.len() {
        return Err(format!("text after the JSON object, at byte {end}"));
    }
    if !(t.contains("\"blocks\"") && (t.contains("\"narrow\"") || t.contains("\"wide\""))) {
        return Err("an announcement has \"style\" (\"narrow\" or \"wide\") and \"blocks\"".into());
    }
    Ok(t)
}

/// Reads one JSON value starting at `i` and returns where it ends. xtask has
/// no dependencies, so this is the whole reader: enough to say the text is
/// JSON, nothing more.
fn json_value(b: &[u8], i: usize, depth: usize) -> Result<usize, String> {
    let ws = |mut i: usize| {
        while b.get(i).is_some_and(|c| b" \t\r\n".contains(c)) {
            i += 1;
        }
        i
    };
    let bad = |i: usize| format!("not JSON at byte {i}");
    if depth > 32 {
        return Err("nested too deep".into());
    }
    let i = ws(i);
    match b.get(i) {
        Some(b'{') | Some(b'[') => {
            let (object, close) = (b[i] == b'{', if b[i] == b'{' { b'}' } else { b']' });
            let mut j = ws(i + 1);
            if b.get(j) == Some(&close) {
                return Ok(j + 1);
            }
            loop {
                if object {
                    if b.get(j) != Some(&b'"') {
                        return Err(bad(j));
                    }
                    j = ws(json_value(b, j, depth + 1)?);
                    if b.get(j) != Some(&b':') {
                        return Err(bad(j));
                    }
                    j += 1;
                }
                j = ws(json_value(b, j, depth + 1)?);
                match b.get(j) {
                    Some(b',') => j = ws(j + 1),
                    Some(c) if *c == close => return Ok(j + 1),
                    _ => return Err(bad(j)),
                }
            }
        }
        Some(b'"') => {
            let mut j = i + 1;
            loop {
                match b.get(j) {
                    Some(b'"') => return Ok(j + 1),
                    Some(b'\\') => match b.get(j + 1) {
                        Some(b'u') if b.get(j + 2..j + 6).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) => j += 6,
                        Some(c) if b"\"\\/bfnrt".contains(c) => j += 2,
                        _ => return Err(bad(j)),
                    },
                    Some(c) if *c >= 0x20 => j += 1,
                    _ => return Err(bad(j)),
                }
            }
        }
        Some(_) => {
            for word in [&b"true"[..], b"false", b"null"] {
                if b[i..].starts_with(word) {
                    return Ok(i + word.len());
                }
            }
            let mut j = i + usize::from(b[i] == b'-');
            let digits = |mut j: usize| {
                let from = j;
                while b.get(j).is_some_and(u8::is_ascii_digit) {
                    j += 1;
                }
                (j > from).then_some(j)
            };
            j = digits(j).ok_or_else(|| bad(i))?;
            if b.get(j) == Some(&b'.') {
                j = digits(j + 1).ok_or_else(|| bad(j))?;
            }
            if b.get(j).is_some_and(|c| *c == b'e' || *c == b'E') {
                let k = j + 1 + usize::from(b.get(j + 1).is_some_and(|c| *c == b'+' || *c == b'-'));
                j = digits(k).ok_or_else(|| bad(j))?;
            }
            Ok(j)
        }
        None => Err(bad(i)),
    }
}

#[cfg(test)]
mod announce_tests {
    use super::announce_json;

    #[test]
    fn an_announcement_is_whole_json_with_a_style_and_blocks() {
        let good = r#" {"style": "wide", "blocks": [{"type": "title", "text": "Kiri \"Forge\" \u00d7 2"}, {"type": "figures", "items": [{"value": "23×", "n": -1.5e3, "ok": true, "x": null}]}, []]} "#;
        assert_eq!(announce_json(good).unwrap(), good.trim());
        for bad in [
            "",
            "[]",
            r#"{"style": "wide", "blocks": [}"#,
            r#"{"style": "wide", "blocks": [1,]}"#,
            r#"{"style": "wide", "blocks": []} trailing"#,
            r#"{"style": "wide", "blocks": ["unclosed]}"#,
            r#"{"style": "wide", "blocks": ["bad \x escape"]}"#,
            r#"{"style": "wide" "blocks": []}"#,
            r#"{"style": "loud", "blocks": []}"#,
            r#"{"style": "wide"}"#,
        ] {
            assert!(announce_json(bad).is_err(), "{bad}");
        }
    }
}

/// What's new, for a feed (Mac's and Windows'): KIRI_RELEASE_NOTES names a
/// Markdown file ("## New", "- a line") shown in the window's What's new;
/// KIRI_RELEASE_NOTES_URL a runkiri.com page or the release on GitHub;
/// KIRI_RELEASE_ANNOUNCE a JSON file, a big release's announcement (`style`
/// "narrow" or "wide", and `blocks`: crates/kiri/src/ui/announce.rs). Empty
/// when none is set.
fn feed_notes() -> io::Result<String> {
    let mut extra = String::new();
    if let Ok(path) = std::env::var("KIRI_RELEASE_NOTES") {
        extra += &format!(",\"notes\":\"{}\"", json_escape(&fs::read_to_string(&path)?));
    }
    if let Ok(url) = std::env::var("KIRI_RELEASE_NOTES_URL") {
        extra += &format!(",\"notes_url\":\"{}\"", json_escape(&url));
    }
    if let Ok(path) = std::env::var("KIRI_RELEASE_ANNOUNCE") {
        extra += &format!(",\"announce\":{}", announce_json(&fs::read_to_string(&path)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{path}: {e}")))?);
    }
    Ok(extra)
}

/// target/Kiri-<version>-arm64.tar.gz (sparse-aware, so the disk template
/// stays small) and target/latest-mac-arm64.json, the feed that Mac's app
/// reads (crates/kiri/src/update.rs); for Intel, -x86_64 in both.
fn release(root: &Path, app: &Path, arch: Arch) -> io::Result<()> {
    let version = env!("CARGO_PKG_VERSION");
    let suffix = arch.suffix();
    let tarball = root.join(format!("target/Kiri-{version}{suffix}.tar.gz"));
    run(Command::new("tar").args(["-cSzf"]).arg(&tarball).arg("-C").arg(app.parent().unwrap_or(root)).arg("Kiri.app"))?;
    let sum = sha256(&tarball)?;
    let base = std::env::var("KIRI_RELEASE_BASE").unwrap_or_else(|_| "https://download.runkiri.com".to_owned());
    let extra = feed_notes()?;
    let feed = format!("{{\"version\":\"{version}\",\"url\":\"{base}/Kiri-{version}{suffix}.tar.gz\",\"sha256\":\"{sum}\"{extra}}}\n");
    let feed_path = root.join(format!("target/latest-mac{suffix}.json"));
    fs::write(&feed_path, &feed)?;
    println!("{} ({} KiB)\n{}", tarball.display(), fs::metadata(&tarball)?.len() / 1024, feed_path.display());
    Ok(())
}

/// Minimal writer for the "newc" cpio format the kernel unpacks as initramfs.
#[derive(Default)]
struct Cpio {
    buf: Vec<u8>,
    ino: u32,
}

impl Cpio {
    fn dir(&mut self, name: &str) {
        self.entry(name, 0o040_755, 2, (0, 0), &[]);
    }

    fn char_dev(&mut self, name: &str, perm: u32, major: u32, minor: u32) {
        self.entry(name, 0o020_000 | perm, 1, (major, minor), &[]);
    }

    fn file(&mut self, name: &str, perm: u32, data: &[u8]) {
        self.entry(name, 0o100_000 | perm, 1, (0, 0), data);
    }

    fn entry(&mut self, name: &str, mode: u32, nlink: u32, rdev: (u32, u32), data: &[u8]) {
        self.ino += 1;
        let fields = [
            self.ino,
            mode,
            0, // uid
            0, // gid
            nlink,
            0, // mtime: fixed, so builds are reproducible
            data.len() as u32,
            0, // devmajor
            0, // devminor
            rdev.0,
            rdev.1,
            name.len() as u32 + 1,
            0, // check
        ];
        self.buf.extend_from_slice(b"070701");
        for f in fields {
            write!(self.buf, "{f:08x}").unwrap();
        }
        self.buf.extend_from_slice(name.as_bytes());
        self.buf.push(0);
        self.pad();
        self.buf.extend_from_slice(data);
        self.pad();
    }

    fn pad(&mut self) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.ino = 0;
        self.entry("TRAILER!!!", 0, 1, (0, 0), &[]);
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_forge_urls_and_checksums_cover_all_targets() {
        let cases = [
            ("darwin-arm64", cli_pins::FORGE_DARWIN_ARM64, "4adf4d9d83c18d215920472f382714bd8b70d7d98c65431609eb92343ce8f89d"),
            ("darwin-x86_64", cli_pins::FORGE_DARWIN_X86_64, "a86c30b349ca3e3be6fed2bcbf4f95a0cc464cf5372b0772a74e4b9858a85925"),
            ("linux-aarch64", cli_pins::FORGE_LINUX_AARCH64, "93c9314e678a431f8c911bfcdd9fd6ad143089292e3d2357b6136debb472bfa9"),
            ("linux-x86_64", cli_pins::FORGE_LINUX_X86_64, "b8da0457c4dc5a3d794327e71e8974d0600aa0e225f66ed68c28dc590dbf7ae7"),
        ];
        for (pair, (ver, sum), want_sum) in cases {
            assert_eq!(ver, "0.1.1");
            assert_eq!(sum, want_sum);
            assert_eq!(
                cli_pins::forge_url(ver, pair),
                format!("https://download.runkiri.com/forge/0.1.1/kiri-forge-0.1.1-{pair}.tar.gz")
            );
        }
    }

    #[test]
    fn verify_and_unpack_forge_archive_round_trip() {
        let dir = std::env::temp_dir().join(format!("kiri-xtask-forge-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let stage = dir.join("stage");
        fs::create_dir_all(&stage).unwrap();

        let src_bin = stage.join("kiri-forge");
        fs::write(&src_bin, b"#!/bin/sh\necho forge-0.1.0\n").unwrap();
        let tgz = dir.join("kiri-forge-0.1.0-test.tar.gz");
        run(Command::new("tar").args(["-czf"]).arg(&tgz).arg("-C").arg(&stage).arg("kiri-forge")).unwrap();

        let sum = sha256(&tgz).unwrap();
        verify(&tgz, &sum).unwrap();

        let unpacked = dir.join("unpacked");
        let bin = unpack_forge_archive(&tgz, &unpacked).unwrap();
        assert_eq!(fs::read(&bin).unwrap(), b"#!/bin/sh\necho forge-0.1.0\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(fs::metadata(&bin).unwrap().permissions().mode() & 0o777, 0o755);
        }

        // SHA-256 mismatch must error and remove the invalid cached file.
        assert!(verify(&tgz, "0000000000000000000000000000000000000000000000000000000000000000").is_err());
        assert!(!tgz.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_apk_pins_and_tar_extractor_cover_both_architectures() {
        for (arch, pins) in [("aarch64", cli_pins::GUEST_FS_TOOLS_AARCH64), ("x86_64", cli_pins::GUEST_FS_TOOLS_X86_64)] {
            let mut dests = Vec::new();
            for pin in pins {
                assert_eq!(pin.sha256.len(), 64, "{arch}: {}", pin.apk);
                assert!(pin.sha256.bytes().all(|b| b.is_ascii_hexdigit()), "{arch}: {}", pin.apk);
                let url = cli_pins::alpine_main_apk_url(arch, pin.apk);
                assert!(url.starts_with("https://dl-cdn.alpinelinux.org/alpine/v3.24/main/"));
                for &(_, dest) in pin.files {
                    dests.push(dest);
                }
            }
            assert!(dests.contains(&"sbin/e2fsck"));
            assert!(dests.contains(&"sbin/resize2fs"));
        }

        let dir = std::env::temp_dir().join(format!("kiri-xtask-apk-tar-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("stage/sbin")).unwrap();
        fs::write(dir.join("stage/sbin/e2fsck"), b"fake-e2fsck-binary").unwrap();
        let tgz = dir.join("sample.tar.gz");
        run(Command::new("tar").args(["-czf"]).arg(&tgz).arg("-C").arg(dir.join("stage")).arg("sbin/e2fsck")).unwrap();
        let raw_tar = gunzip_all(&tgz).unwrap();
        assert_eq!(tar_extract_file(&raw_tar, "sbin/e2fsck").as_deref(), Some(&b"fake-e2fsck-binary"[..]));
        assert_eq!(tar_extract_file(&raw_tar, "sbin/missing"), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ext4_template_superblock_validator_checks_magic_state_and_features() {
        let p = Path::new("data.img");
        let mut sb = [0u8; 1024];
        assert!(check_ext4_template_superblock(&sb, p).is_err(), "bad magic rejected");

        sb[0x38..0x3a].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[0x3a..0x3c].copy_from_slice(&0x0001u16.to_le_bytes());
        sb[0x5c..0x60].copy_from_slice(&0x0010u32.to_le_bytes());
        check_ext4_template_superblock(&sb, p).unwrap();

        // sparse_super2 (0x0200) must be rejected.
        sb[0x5c..0x60].copy_from_slice(&(0x0010u32 | 0x0200u32).to_le_bytes());
        assert!(check_ext4_template_superblock(&sb, p).is_err());

        // Missing resize_inode (0x0010) must be rejected.
        sb[0x5c..0x60].copy_from_slice(&0u32.to_le_bytes());
        assert!(check_ext4_template_superblock(&sb, p).is_err());

        // Error state (0x0002) must be rejected.
        sb[0x5c..0x60].copy_from_slice(&0x0010u32.to_le_bytes());
        sb[0x3a..0x3c].copy_from_slice(&0x0003u16.to_le_bytes());
        assert!(check_ext4_template_superblock(&sb, p).is_err());
    }
}

/// Regenerates the checked-in CRI v1 protobuf definitions for the daemon
/// (`crates/kiri/src/daemon/cri/generated/`). This is a documented, reproducible
/// dev-time task: same proto source + same tonic-prost-build version => same
/// generated code. The definitions are checked in rather than generated at
/// build time so `cargo build -p kiri` never needs protoc; run this task only
/// when the pinned proto source (`proto/runtime/v1/api.proto`) changes.
/// Requires `protoc` on PATH (tonic-prost-build shells out to it).
fn cri_proto(root: &Path) -> io::Result<()> {
    let proto = root.join("proto/runtime/v1/api.proto");
    let include = root.join("proto/runtime/v1");
    let out_dir = root.join("crates/kiri/src/daemon/cri/generated");
    std::fs::create_dir_all(&out_dir)?;
    tonic_prost_build::configure()
        // Keep the generated file self-contained: no `_shares` submodule,
        // no extra directory of plumbing.
        .out_dir(&out_dir)
        // Default stubs: every RPC except the three M2.2-implemented ones
        // returns `Status::unimplemented` automatically; hand-implementing
        // each method would add ~40 boilerplate methods to maintain.
        .generate_default_stubs(true)
        .compile_protos(&[&proto], &[&include])
        .map_err(|e| io::Error::other(format!("tonic-prost-build failed: {e}")))?;
    Ok(())
}
