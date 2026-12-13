//! Dedicated CRI Mount translation (M2.3d).
//!
//! Translates the `Mount` entries of a `ContainerConfig` into validated
//! Kiri mount records (`pod::MountRecord`) — HostPath bind mounts only,
//! with the OCI security options this runtime can faithfully enforce
//! (`noexec`, `nodev`, `nosuid`) and the CRI readonly/writable contract.
//!
//! This is the single CRI-side mount interpretation point: the Engine then
//! carries the resolved flags through `kiri-proto` to the Linux agent,
//! which applies them on the actual bind-mount remount. The adapter never
//! duplicates Engine mount application logic — it only validates and
//! translates.
//!
//! Rejections are honest (never a silently weaker mount):
//! - `image` / `image_sub_path` (image volume mounts) — unimplemented;
//! - `selinux_relabel=true` on an SELinux host — unimplemented (on a
//!   host without SELinux it is a no-op and accepted, M2.23);
//! - `recursive_read_only=true` — unimplemented (the recursive semantics
//!   are not claimed for CRI mounts; rejected honestly rather than faked);
//! - uid/gid mappings — unimplemented (no user namespace support);
//! - propagation `HOST_TO_CONTAINER`/`BIDIRECTIONAL` — applied by the
//!   agent as rslave/rshared after the bind (M2.23);
//! - more than one mount entry targeting the same destination — rejected;
//! - unknown, malformed or contradictory option words — `invalid_argument`;
//! - invalid paths — `invalid_argument`.

use tonic::Status;

use crate::daemon::cri::generated::runtime_v1::{Mount, MountPropagation};
use crate::daemon::cri::pod::MountRecord;

/// The OCI option words this module accepts for HostPath bind mounts.
///
/// The OCI contract maps these onto Linux mount flags; Kiri enforces the
/// `noexec`/`nodev`/`nosuid` trio and the readonly/writable contract
/// (`ro`/`rw`). The positive words (`exec`, `dev`, `suid`, `rw`) are the
/// Linux defaults and are accepted as no-ops — they are recorded verbatim
/// (the record reports what the caller asked for) but serialize to the
/// Engine as no flag, matching the Linux default state.
const KNOWN_WORDS: [&str; 8] = [
    "ro", "rw", "noexec", "exec", "nodev", "dev", "nosuid", "suid",
];

/// The mutually exclusive word pairs — both present means the request is
/// self-contradictory.
const MUTUALLY_EXCLUSIVE_PAIRS: [(&str, &str); 4] = [
    ("ro", "rw"),
    ("noexec", "exec"),
    ("nodev", "dev"),
    ("nosuid", "suid"),
];

/// Parses the OCI mount-option words of `mount` into the deduped token
/// list (first-occurrence order) and the resolved `readonly` value.
///
/// Behaviour, deterministic:
/// - duplicate tokens are idempotent (first occurrence wins);
/// - empty, whitespace-padded or unknown tokens are `invalid_argument`;
/// - a mutually exclusive pair present on both sides is `invalid_argument`;
/// - the CRI `readonly` field and `ro`/`rw` words must agree — a mismatch
///   is `invalid_argument` (never silently re-resolved).
fn parse_options(mount: &Mount) -> Result<(Vec<String>, bool), Status> {
    let mut seen: Vec<&str> = Vec::new();
    for raw in &mount.mount_options {
        let word = raw.as_str();
        if word.is_empty() {
            return Err(Status::invalid_argument(
                "empty mount option word is not allowed",
            ));
        }
        if word.trim() != word {
            return Err(Status::invalid_argument(format!(
                "mount option {word:?} must not contain whitespace"
            )));
        }
        if !KNOWN_WORDS.contains(&word) {
            return Err(Status::invalid_argument(format!(
                "mount option {word:?} is not supported; supported words are: {}",
                KNOWN_WORDS.join(", ")
            )));
        }
        if !seen.contains(&word) {
            seen.push(word);
        }
    }
    let has = |word: &str| seen.contains(&word);

    for (a, b) in MUTUALLY_EXCLUSIVE_PAIRS {
        if has(a) && has(b) {
            return Err(Status::invalid_argument(format!(
                "contradictory mount options {a:?} and {b:?} cannot both be requested"
            )));
        }
    }

    let readonly_field = mount.readonly;
    if readonly_field && has("rw") {
        return Err(Status::invalid_argument(
            "mount readonly=true contradicts mount option \"rw\"",
        ));
    }
    if !readonly_field && has("ro") {
        return Err(Status::invalid_argument(
            "mount readonly=false contradicts mount option \"ro\"",
        ));
    }

    // Resolved final readonly: the CRI field or an explicit `ro` word (the
    // pair agrees with the CRI field by construction, so either signals
    // the same resolved value).
    let readonly = readonly_field || has("ro");

    Ok((seen.into_iter().map(str::to_string).collect(), readonly))
}

/// Rejects a tab/newline/CR/NUL in a mount source/target — the Engine's
/// mount line format is `source\ttarget\tflags`.
pub(crate) fn wire_text(what: &str, s: &str) -> Result<(), Status> {
    let Some(b) = s.bytes().find(|b| matches!(b, b'\t' | b'\n' | b'\r' | 0)) else {
        return Ok(());
    };
    let named = match b {
        b'\t' => "a tab",
        b'\n' => "a newline",
        b'\r' => "a carriage return",
        _ => "NUL",
    };
    Err(Status::invalid_argument(format!(
        "invalid {what} {s:?}: {named} is not allowed"
    )))
}

/// Translates one CRI `Mount` entry into a validated `MountRecord`.
///
/// Behaviour, in order (every rejection is honest, never a silently
/// weaker mount):
/// 1. image/image_sub_path/image-volume mounts — rejected;
/// 2. selinux_relabel (on an SELinux host) / uid/gid mappings /
///    recursive_read_only — rejected;
/// 3. propagation — PRIVATE/HOST_TO_CONTAINER/BIDIRECTIONAL recorded
///    (M2.23), unknown wire values rejected;
/// 4. container_path — required, absolute, control-character-free;
/// 5. host_path — required, absolute, control-character-free;
/// 6. mount_options — parsed and resolved (unknown/contradictory/
///    whitespace-padded words rejected);
/// 7. returned as a `MountRecord` ready to persist.
pub(crate) fn translate_mount(mount: &Mount) -> Result<MountRecord, Status> {
    if mount.image.is_some() {
        return Err(Status::unimplemented(
            "image-based mounts are not supported at M2.3d",
        ));
    }
    if !mount.image_sub_path.trim().is_empty() {
        return Err(Status::unimplemented(
            "image_sub_path mounts are not supported at M2.3d",
        ));
    }
    if mount.selinux_relabel
        && !matches!(
            crate::daemon::selinux::host(),
            crate::daemon::selinux::Host::Absent
        )
    {
        // M2.23: on a host without SELinux the relabel request is a
        // no-op (nothing to relabel) and is accepted; on an SELinux
        // host it stays honestly unimplemented (CRI mounts carry no
        // per-mount label machinery here).
        return Err(Status::unimplemented(
            "selinux_relabel mounts are not supported at M2.3d",
        ));
    }
    let propagation = match MountPropagation::try_from(mount.propagation) {
        Ok(p) => p as i32,
        Err(_) => {
            return Err(Status::unimplemented(format!(
                "mount propagation {} is not supported at M2.3d",
                mount.propagation
            )));
        }
    };
    if !mount.uid_mappings.is_empty() || !mount.gid_mappings.is_empty() {
        return Err(Status::unimplemented(
            "uid/gid mapping mounts are not supported at M2.3d",
        ));
    }
    if mount.recursive_read_only {
        return Err(Status::unimplemented(
            "recursive_read_only mounts are not supported at M2.3d",
        ));
    }

    // Validate the raw path first (control characters rejected at any
    // position); then trim for the stored canonical value.
    let raw_container = mount.container_path.as_str();
    wire_text("mount target", raw_container)?;
    let container_path = raw_container.trim().to_string();
    if container_path.is_empty() {
        return Err(Status::invalid_argument("mount container_path is required"));
    }
    if !container_path.starts_with('/') {
        return Err(Status::invalid_argument(format!(
            "mount container_path {container_path:?} must be absolute"
        )));
    }

    let raw_host = mount.host_path.as_str();
    wire_text("mount source", raw_host)?;
    let host_path = raw_host.trim().to_string();
    if host_path.is_empty() {
        return Err(Status::invalid_argument("mount host_path is required"));
    }
    if !host_path.starts_with('/') {
        return Err(Status::invalid_argument(format!(
            "mount host_path {host_path:?} must be absolute"
        )));
    }

    let (mount_options, readonly) = parse_options(mount)?;

    Ok(MountRecord {
        container_path,
        host_path,
        readonly,
        mount_options,
        propagation,
    })
}

/// Translates the whole mount list, rejecting duplicate destination
/// targets (and rejecting the list at the first bad entry). Mounts target
/// per-container, never pod-shared.
pub(crate) fn translate_mounts(mounts: &[Mount]) -> Result<Vec<MountRecord>, Status> {
    let mut records = Vec::new();
    let mut destinations: std::collections::HashSet<std::path::PathBuf> =
        std::collections::HashSet::new();
    for mount in mounts {
        let record = translate_mount(mount)?;
        // PathBuf equality normalizes trailing slashes and redundant
        // separators without rewriting the stored path.
        if !destinations.insert(std::path::PathBuf::from(&record.container_path)) {
            return Err(Status::invalid_argument(format!(
                "duplicate mount destination {dest:?}; mount destinations must be distinct",
                dest = record.container_path
            )));
        }
        records.push(record);
    }
    Ok(records)
}

/// Renders the Engine `source\ttarget\tflags` line for one validated
/// mount record, serializing exactly the flags the record resolved:
/// `ro` for the readonly contract, plus the `noexec`/`nodev`/`nosuid`
/// trio in first-occurrence order (security flags only — the positive
/// words `rw`/`exec`/`dev`/`suid` are Linux defaults and serialize as no
/// flag, matching the Linux default state). Deterministic.
pub(crate) fn engine_flags(record: &MountRecord) -> String {
    let mut flags = Vec::new();
    if record.readonly {
        flags.push("ro");
    }
    for word in &record.mount_options {
        if matches!(word.as_str(), "noexec" | "nodev" | "nosuid") {
            flags.push(word.as_str());
        }
    }
    // M2.23: propagation rides the same flag words; the agent turns
    // rslave/rshared into the matching make-slave/make-shared call
    // after the bind (PRIVATE is the Linux default — no word).
    match record.propagation {
        1 => flags.push("rslave"),
        2 => flags.push("rshared"),
        _ => {}
    }
    flags.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount_with(options: &[&str]) -> Mount {
        Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            readonly: false,
            mount_options: options.iter().map(|s| s.to_string()).collect(),
            ..Mount::default()
        }
    }

    #[test]
    fn basic_source_and_destination() {
        let record = translate_mount(&Mount::default()).unwrap_err();
        assert_eq!(record.code(), tonic::Code::InvalidArgument);
        let record = translate_mount(&mount_with(&[])).unwrap();
        assert_eq!(record.container_path, "/data");
        assert_eq!(record.host_path, "/host/data");
        assert!(!record.readonly);
        assert!(record.mount_options.is_empty());
    }

    #[test]
    fn read_write_default() {
        let record = translate_mount(&mount_with(&[])).unwrap();
        assert!(!record.readonly);
        assert_eq!(engine_flags(&record), "");
    }

    #[test]
    fn read_only() {
        let mut mount = mount_with(&[]);
        mount.readonly = true;
        let record = translate_mount(&mount).unwrap();
        assert!(record.readonly);
        assert!(record.mount_options.is_empty());
        assert_eq!(engine_flags(&record), "ro");
    }

    #[test]
    fn readonly_from_ro_word() {
        let record = translate_mount(&mount_with(&["ro"])).unwrap_err();
        assert_eq!(record.code(), tonic::Code::InvalidArgument);
        let mut mount = mount_with(&["ro"]);
        mount.readonly = true;
        let record = translate_mount(&mount).unwrap();
        assert!(record.readonly);
        assert_eq!(record.mount_options, vec!["ro"]);
        assert_eq!(engine_flags(&record), "ro");
    }

    #[test]
    fn noexec() {
        let record = translate_mount(&mount_with(&["noexec"])).unwrap();
        assert!(!record.readonly);
        assert_eq!(engine_flags(&record), "noexec");
    }

    #[test]
    fn nodev() {
        let record = translate_mount(&mount_with(&["nodev"])).unwrap();
        assert_eq!(engine_flags(&record), "nodev");
    }

    #[test]
    fn nosuid() {
        let record = translate_mount(&mount_with(&["nosuid"])).unwrap();
        assert_eq!(engine_flags(&record), "nosuid");
    }

    #[test]
    fn all_three_combined() {
        let record = translate_mount(&mount_with(&["noexec", "nodev", "nosuid"])).unwrap();
        assert_eq!(engine_flags(&record), "noexec,nodev,nosuid");
    }

    #[test]
    fn read_only_plus_all_three() {
        let mut mount = mount_with(&["noexec", "nodev", "nosuid"]);
        mount.readonly = true;
        let record = translate_mount(&mount).unwrap();
        assert!(record.readonly);
        assert_eq!(engine_flags(&record), "ro,noexec,nodev,nosuid");
    }

    #[test]
    fn duplicate_options_are_idempotent() {
        let record = translate_mount(&mount_with(&["noexec", "noexec"])).unwrap();
        assert_eq!(record.mount_options, vec!["noexec"]);
        assert_eq!(engine_flags(&record), "noexec");
        let record = translate_mount(&mount_with(&["ro", "ro"])).unwrap_err();
        assert_eq!(record.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn contradictory_pairs_rejected() {
        let err = translate_mount(&mount_with(&["ro", "rw"])).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("contradictory"), "{}", err.message());
        let err = translate_mount(&mount_with(&["noexec", "exec"])).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = translate_mount(&mount_with(&["nodev", "dev"])).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = translate_mount(&mount_with(&["nosuid", "suid"])).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn readonly_field_must_agree_with_words() {
        // readonly=true forbids rw
        let mut mount = mount_with(&["rw"]);
        mount.readonly = true;
        let err = translate_mount(&mount).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("contradicts"), "{}", err.message());
        // readonly=false forbids ro
        let mount = mount_with(&["ro"]);
        let err = translate_mount(&mount).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("contradicts"), "{}", err.message());
    }

    #[test]
    fn unknown_options_rejected() {
        let err = translate_mount(&mount_with(&["rshared"])).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("not supported"), "{}", err.message());
        let err = translate_mount(&mount_with(&["size=64m"])).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn empty_and_whitespace_options_rejected() {
        let err = translate_mount(&Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            mount_options: vec![String::new()],
            ..Mount::default()
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = translate_mount(&mount_with(&[" noexec"])).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = translate_mount(&mount_with(&["noexec "])).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn invalid_paths_rejected() {
        let err = translate_mount(&Mount {
            container_path: String::new(),
            host_path: "/host/data".into(),
            ..Mount::default()
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = translate_mount(&Mount {
            container_path: "data".into(),
            host_path: "/host/data".into(),
            ..Mount::default()
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = translate_mount(&Mount {
            container_path: "/data".into(),
            host_path: String::new(),
            ..Mount::default()
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = translate_mount(&Mount {
            container_path: "/data".into(),
            host_path: "host/data".into(),
            ..Mount::default()
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let err = translate_mount(&Mount {
            container_path: "/data\t".into(),
            host_path: "/host/data".into(),
            ..Mount::default()
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn unsupported_fields_rejected() {
        // selinux_relabel: accepted as a no-op on this host (no
        // SELinux — the daemon-wide host probe is Absent here and in
        // the M2.23 VM); still rejected where SELinux is active.
        let record = translate_mount(&Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            selinux_relabel: true,
            ..Mount::default()
        })
        .unwrap();
        assert_eq!(record.propagation, 0);
        // recursive_read_only
        let err = translate_mount(&Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            recursive_read_only: true,
            ..Mount::default()
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        // image
        let err = translate_mount(&Mount {
            container_path: "/data".into(),
            image: Some(crate::daemon::cri::generated::runtime_v1::ImageSpec {
                image: "img:1".into(),
                ..crate::daemon::cri::generated::runtime_v1::ImageSpec::default()
            }),
            ..Mount::default()
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        // image_sub_path
        let err = translate_mount(&Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            image_sub_path: "sub".into(),
            ..Mount::default()
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        // propagation HOST_TO_CONTAINER is accepted (M2.23) and
        // recorded; unknown wire values stay rejected (below).
        let record = translate_mount(&Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            propagation: 1,
            ..Mount::default()
        })
        .unwrap();
        assert_eq!(record.propagation, 1);
        assert_eq!(engine_flags(&record), "rslave");
        // unknown propagation wire value
        let err = translate_mount(&Mount {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            propagation: 42,
            ..Mount::default()
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
    }

    #[test]
    fn duplicate_destinations_rejected() {
        let mut mounts = vec![mount_with(&[]), mount_with(&["noexec"])];
        mounts[1].container_path = "/data/".into();
        let err = translate_mounts(&mounts).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("duplicate"), "{}", err.message());
    }

    #[test]
    fn engine_flags_serialize_only_enforced_flags() {
        let record = MountRecord {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            readonly: false,
            mount_options: vec!["rw".into(), "exec".into(), "dev".into(), "suid".into()],
            propagation: 0,
        };
        assert_eq!(engine_flags(&record), "");
        let record = MountRecord {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            readonly: false,
            mount_options: vec!["noexec".into(), "exec".into()],
            propagation: 0,
        };
        assert_eq!(engine_flags(&record), "noexec");
        let record = MountRecord {
            container_path: "/data".into(),
            host_path: "/host/data".into(),
            readonly: true,
            mount_options: vec!["ro".into(), "nosuid".into()],
            propagation: 2,
        };
        assert_eq!(engine_flags(&record), "ro,nosuid,rshared");
    }
}
