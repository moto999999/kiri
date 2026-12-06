//! Proxies, for networks that need one. Settings → Network picks the mode
//! (`~/.kiri/proxy.json`): the system's own settings (the default: macOS's;
//! on Windows, Windows' as kiri-win sends them; on a Linux host, the proxy
//! variables), a custom proxy, or none. Image pulls, pushes, search and login go through it, and
//! when "pass to containers" is on, new containers get `HTTP_PROXY`,
//! `HTTPS_PROXY` and `NO_PROXY`, as Docker Desktop does. VPNs need nothing
//! here: container traffic leaves through macOS's own networking.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// The proxy in effect: URLs for http and https, and the hosts that skip it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Effective {
    pub http: Option<String>,
    pub https: Option<String>,
    pub no_proxy: Vec<String>,
    /// macOS uses a PAC file, which Kiri does not run.
    pub pac: bool,
}

#[cfg(test)]
static TEST_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

pub fn path() -> Option<PathBuf> {
    #[cfg(test)]
    {
        TEST_PATH.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    #[cfg(not(test))]
    {
        super::state_dir().ok().map(|d| d.join("proxy.json"))
    }
}

#[cfg(test)]
pub fn set_test_path(p: Option<PathBuf>) {
    *TEST_PATH.lock().unwrap_or_else(|e| e.into_inner()) = p;
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(test)]
pub fn reset_for_test() {
    *HOST.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *RELAY.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *TEST_PATH.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

pub fn settings() -> Value {
    let saved = path()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .unwrap_or(Value::Null);
    json!({
        "mode": saved["mode"].as_str().filter(|m| ["system", "custom", "none"].contains(m)).unwrap_or("system"),
        "http": saved["http"].as_str().unwrap_or(""),
        "https": saved["https"].as_str().unwrap_or(""),
        "no_proxy": saved["no_proxy"].as_str().unwrap_or(""),
        "containers": saved["containers"].as_bool().unwrap_or(false),
    })
}

pub fn save(v: &Value) -> std::io::Result<()> {
    let path = path().ok_or_else(|| std::io::Error::other("HOME is not set"))?;
    let tmp = path.with_extension("json.tmp");
    write_private(&tmp, v.to_string().as_bytes())?;
    std::fs::rename(&tmp, &path)?;
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    Ok(())
}

/// The last answer and the settings it came from, so a burst of layer
/// downloads asks `scutil` once, and changed settings apply at once.
static CACHE: Mutex<Option<(Instant, Value, Effective)>> = Mutex::new(None);

pub fn effective() -> Effective {
    let s = settings();
    let mode = s["mode"].as_str().unwrap_or("system");
    let use_cache = matches!(mode, "custom" | "none")
        || (cfg!(all(target_os = "macos", not(test)))
            && HOST.lock().unwrap_or_else(|e| e.into_inner()).is_none()
            && !has_env_proxy());
    if use_cache {
        let c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, from, e)) = c.as_ref()
            && at.elapsed() < Duration::from_secs(10)
            && *from == s
        {
            return e.clone();
        }
    }
    let list = |v: &str| {
        v.split([',', ' '])
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let e = match mode {
        "custom" => Effective {
            http: normalize_proxy_url(s["http"].as_str().unwrap_or("")),
            https: normalize_proxy_url(s["https"].as_str().unwrap_or("")),
            no_proxy: list(s["no_proxy"].as_str().unwrap_or("")),
            pac: false,
        },
        "none" => Effective::default(),
        _ => system(),
    };
    if use_cache {
        *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), s, e.clone()));
    }
    e
}

/// Whether proxy use is explicitly turned off in Settings -> Network.
pub fn is_disabled() -> bool {
    settings()["mode"].as_str() == Some("none")
}

/// Like [`effective`], with loopback proxy URLs rewritten through `kiri-win`'s
/// WSL relay (`dialled`) so subprocesses such as `grype` reach a Windows proxy.
pub fn effective_dialled() -> Effective {
    let mut e = effective();
    e.http = e.http.map(dialled);
    e.https = e.https.map(dialled);
    e
}

/// The host's own settings when the daemon runs in WSL2: kiri-win reads
/// Windows' and sends them (`PUT /kiri/proxy/system`).
static HOST: Mutex<Option<Effective>> = Mutex::new(None);

pub fn set_host(e: Effective) {
    *HOST.lock().unwrap_or_else(|e| e.into_inner()) = Some(e);
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn has_env_proxy() -> bool {
    [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ]
    .into_iter()
    .any(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()))
}

pub(super) fn normalize_proxy_url(raw: &str) -> Option<String> {
    let v = raw.trim();
    if v.is_empty() {
        return None;
    }
    if let Some((scheme, rest)) = v.split_once("://") {
        if scheme.eq_ignore_ascii_case("socks") {
            return Some(format!("socks5h://{rest}"));
        }
        return Some(format!("{}://{rest}", scheme.to_ascii_lowercase()));
    }
    Some(format!("http://{v}"))
}

fn env_effective() -> Effective {
    let var = |k: &str| {
        std::env::var(k)
            .or_else(|_| std::env::var(k.to_ascii_lowercase()))
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let all = var("ALL_PROXY").and_then(|v| normalize_proxy_url(&v));
    let no_proxy = var("NO_PROXY")
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Effective {
        http: var("HTTP_PROXY")
            .and_then(|v| normalize_proxy_url(&v))
            .or_else(|| all.clone()),
        https: var("HTTPS_PROXY")
            .and_then(|v| normalize_proxy_url(&v))
            .or(all),
        no_proxy,
        pac: false,
    }
}

/// Windows' settings if kiri-win sent them, else this machine's proxy
/// variables, as Linux programs take them.
#[cfg(any(not(target_os = "macos"), test))]
fn system() -> Effective {
    if let Some(e) = HOST.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return e;
    }
    env_effective()
}

/// macOS's proxy settings for the current network, from `scutil --proxy`,
/// falling back to proxy environment variables when macOS sets none.
#[cfg(all(target_os = "macos", not(test)))]
fn system() -> Effective {
    if let Some(e) = HOST.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return e;
    }
    let sc = std::process::Command::new("/usr/sbin/scutil")
        .arg("--proxy")
        .output()
        .map(|out| parse_scutil(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or_default();
    if sc.http.is_some() || sc.https.is_some() || sc.pac {
        return sc;
    }
    env_effective()
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_scutil(text: &str) -> Effective {
    let field = |k: &str| {
        text.lines().find_map(|l| {
            let (key, v) = l.split_once(" : ")?;
            (key.trim() == k).then(|| v.trim().to_owned())
        })
    };
    let host_for_uri = |h: &str| {
        if h.contains(':') && !h.starts_with('[') {
            format!("[{h}]")
        } else {
            h.to_owned()
        }
    };
    let proxy = |kind: &str, scheme: &str, default_port: &str| {
        (field(&format!("{kind}Enable")).as_deref() == Some("1")).then_some(())?;
        let host = field(&format!("{kind}Proxy")).filter(|h| !h.is_empty())?;
        let port = field(&format!("{kind}Port"))
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| default_port.into());
        Some(format!("{scheme}://{}:{port}", host_for_uri(&host)))
    };
    let socks = proxy("SOCKS", "socks5h", "1080");
    // ExceptionsList : <array> { 0 : *.local ... }
    let mut no_proxy = Vec::new();
    let mut inside = false;
    for l in text.lines() {
        if l.contains("ExceptionsList") {
            inside = true;
        } else if inside && l.trim() == "}" {
            inside = false;
        } else if inside {
            if let Some((_, v)) = l.split_once(" : ") {
                no_proxy.push(v.trim().to_owned());
            }
        }
    }
    Effective {
        http: proxy("HTTP", "http", "8080").or_else(|| socks.clone()),
        https: proxy("HTTPS", "http", "8080").or(socks),
        no_proxy,
        pac: field("ProxyAutoConfigEnable").as_deref() == Some("1"),
    }
}

/// Windows loopback ports and the distro ports that lead to them, from
/// kiri-win's relay (crates/kiri/src/hostrelay.rs): in WSL2, a proxy on
/// Windows' 127.0.0.1 is reached there.
static RELAY: Mutex<Option<HashMap<u16, u16>>> = Mutex::new(None);

pub fn set_relay(map: HashMap<u16, u16>) {
    *RELAY.lock().unwrap_or_else(|e| e.into_inner()) = Some(map);
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// The address a proxy is dialled at: through kiri-win's relay when it is
/// on Windows' loopback, else as set.
fn dialled(url: String) -> String {
    let relay = RELAY.lock().unwrap_or_else(|e| e.into_inner());
    relay
        .as_ref()
        .and_then(|m| crate::hostrelay::relayed(&url, m))
        .unwrap_or(url)
}

/// For kiri-image: the proxy registry requests use. Registries are https.
pub fn for_registry() -> kiri_image::ProxyChoice {
    let s = settings();
    if s["mode"].as_str() == Some("none") {
        return Some(None);
    }
    let e = effective();
    match e.https.or(e.http) {
        Some(url) => Some(Some((dialled(url), e.no_proxy))),
        None if s["mode"].as_str() == Some("custom")
            || HOST.lock().unwrap_or_else(|e| e.into_inner()).is_some() =>
        {
            Some(None)
        }
        None => None,
    }
}

/// Proxy choice for Kiri's HTTP clients (`forge_mgr`, `tools`, `update`,
/// `ui::announce`): honours Settings -> Network (`custom` and `none`), Windows
/// `HOST` + `RELAY` inside WSL2, and daemon `scutil` settings, while preserving
/// `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY` for standalone CLI runs.
pub fn for_client() -> kiri_image::ProxyChoice {
    let s = settings();
    match s["mode"].as_str() {
        Some("none") => return Some(None),
        Some("custom") => {
            let e = effective();
            return Some(e.https.or(e.http).map(|url| (dialled(url), e.no_proxy)));
        }
        _ => {}
    }
    if HOST.lock().unwrap_or_else(|e| e.into_inner()).is_some() || kiri_image::has_proxy_source() {
        return for_registry();
    }
    if has_env_proxy() {
        if RELAY.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
            return None;
        }
        let e = env_effective();
        return e
            .https
            .or(e.http)
            .map(|url| Some((dialled(url), e.no_proxy)));
    }
    for_registry()
}

/// `ureq` proxy configuration from [`for_client`].
pub fn ureq_proxy() -> Option<Option<ureq::Proxy>> {
    kiri_image::ureq_proxy(for_client())
}

/// `ureq` proxy configuration from [`for_client`] for a specific `url`,
/// evaluating `no_proxy` (including `host:port` entries).
pub fn ureq_for_url(url: &str) -> Option<Option<ureq::Proxy>> {
    kiri_image::ureq_proxy_for_url(for_client(), url)
}

/// The proxy pulls go through, as set (not as relayed) and without a
/// password, for messages.
pub fn shown() -> Option<String> {
    let e = effective();
    e.https.or(e.http).map(without_password)
}

fn without_password(url: String) -> String {
    let start = url.find("://").map_or(0, |i| i + 3);
    let end = url[start..].find('/').map_or(url.len(), |i| start + i);
    match url[start..end].rfind('@') {
        Some(at) => format!("{}{}", &url[..start], &url[start + at + 1..]),
        None => url,
    }
}

/// The variables a new container gets when "pass to containers" is on. A
/// proxy on this Mac's loopback is `host.docker.internal` from inside.
pub fn container_env() -> Vec<String> {
    if settings()["containers"] != true {
        return Vec::new();
    }
    container_env_for(&effective())
}

pub(super) fn container_env_for(e: &Effective) -> Vec<String> {
    let inside = |u: &str| match crate::hostrelay::loopback(u) {
        Some((port, span)) => format!(
            "{}host.docker.internal:{port}{}",
            &u[..span.start],
            &u[span.end..]
        ),
        None => u
            .replace("://127.0.0.1", "://host.docker.internal")
            .replace("://localhost", "://host.docker.internal"),
    };
    let mut env = Vec::new();
    for (k, v) in [
        ("HTTP_PROXY", e.http.as_deref()),
        ("HTTPS_PROXY", e.https.as_deref().or(e.http.as_deref())),
    ] {
        if let Some(v) = v {
            env.push(format!("{k}={}", inside(v)));
            env.push(format!("{}={}", k.to_ascii_lowercase(), inside(v)));
        }
    }
    if !env.is_empty() {
        let mut skip = e.no_proxy.clone();
        skip.extend(
            [
                "localhost",
                "127.0.0.1",
                ".kiri.local",
                ".kiri.localhost",
                "host.docker.internal",
            ]
            .map(str::to_owned),
        );
        let skip = skip.join(",");
        env.push(format!("NO_PROXY={skip}"));
        env.push(format!("no_proxy={skip}"));
    }
    env
}

pub fn report() -> Value {
    report_for(&super::caller::Caller::Host)
}

/// Proxy settings and effective URLs for `GET /kiri/proxy`. Credentials
/// (`user:password@`) are preserved only for `Caller::Host` (the Settings UI)
/// and stripped for `Caller::Container` and `Caller::Wsl`.
pub fn report_for(caller: &super::caller::Caller) -> Value {
    redact_report(report_raw(), *caller != super::caller::Caller::Host)
}

fn report_raw() -> Value {
    let e = effective();
    json!({"settings": settings(), "effective": {"http": e.http, "https": e.https, "no_proxy": e.no_proxy, "pac": e.pac}})
}

fn redact_report(mut v: Value, strip_credentials: bool) -> Value {
    if !strip_credentials {
        return v;
    }
    for k in ["http", "https"] {
        if let Some(s) = v["settings"][k].as_str().filter(|s| !s.is_empty()) {
            v["settings"][k] = Value::String(without_password(s.to_owned()));
        }
        if let Some(s) = v["effective"][k].as_str() {
            v["effective"][k] = Value::String(without_password(s.to_owned()));
        }
    }
    v
}

/// Writes a file only this user can read: proxy settings may carry a
/// `http://user:pass@host` credential.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_proxy_is_shown_without_its_password() {
        let shown = |u: &str| super::without_password(u.into());
        assert_eq!(
            shown("http://me:se@cret@127.0.0.1:7892"),
            "http://127.0.0.1:7892"
        );
        assert_eq!(shown("me:pw@proxy.corp:3128"), "proxy.corp:3128");
        assert_eq!(
            shown("http://proxy.corp:3128/a@b"),
            "http://proxy.corp:3128/a@b"
        );

        let raw = serde_json::json!({
            "settings": {"mode": "custom", "http": "http://alice:s3cr3t@127.0.0.1:8080", "https": "user:pw@proxy.corp:8443", "no_proxy": "localhost", "containers": false},
            "effective": {"http": "http://alice:s3cr3t@127.0.0.1:8080", "https": "http://user:pw@proxy.corp:8443", "no_proxy": ["localhost"], "pac": false}
        });
        assert_eq!(super::redact_report(raw.clone(), false), raw);
        let redacted = super::redact_report(raw, true);
        assert_eq!(redacted["settings"]["http"], "http://127.0.0.1:8080");
        assert_eq!(redacted["settings"]["https"], "proxy.corp:8443");
        assert_eq!(redacted["effective"]["http"], "http://127.0.0.1:8080");
        assert_eq!(redacted["effective"]["https"], "http://proxy.corp:8443");
    }

    #[test]
    fn reads_scutil() {
        let text = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  FTPPassive : 1\n  HTTPEnable : 1\n  HTTPPort : 3128\n  HTTPProxy : proxy.corp\n  HTTPSEnable : 1\n  HTTPSPort : 3129\n  HTTPSProxy : proxy.corp\n}\n";
        let e = super::parse_scutil(text);
        assert_eq!(e.http.as_deref(), Some("http://proxy.corp:3128"));
        assert_eq!(e.https.as_deref(), Some("http://proxy.corp:3129"));
        assert_eq!(e.no_proxy, ["*.local", "169.254/16"]);
        assert!(!e.pac);
        let none = super::parse_scutil(
            "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n  }\n  FTPPassive : 1\n}\n",
        );
        assert_eq!((none.http, none.https), (None, None));
    }

    #[test]
    fn scutil_and_custom_urls_support_socks5_and_container_loopback_rewrite() {
        let socks_only = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n  }\n  SOCKSEnable : 1\n  SOCKSPort : 10808\n  SOCKSProxy : 127.0.0.1\n}\n";
        let e = super::parse_scutil(socks_only);
        assert_eq!(e.http.as_deref(), Some("socks5h://127.0.0.1:10808"));
        assert_eq!(e.https.as_deref(), Some("socks5h://127.0.0.1:10808"));
        assert_eq!(e.no_proxy, ["*.local"]);
        assert!(!e.pac);

        // Default SOCKS port (1080) and raw IPv6 address bracketing.
        let socks_v6 = "<dictionary> {\n  SOCKSEnable : 1\n  SOCKSProxy : ::1\n}\n";
        let e_v6 = super::parse_scutil(socks_v6);
        assert_eq!(e_v6.http.as_deref(), Some("socks5h://[::1]:1080"));
        assert_eq!(e_v6.https.as_deref(), Some("socks5h://[::1]:1080"));

        // Explicit HTTP proxy keeps HTTP while unset HTTPS falls back to SOCKS5h.
        let mixed = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 3128\n  HTTPProxy : 127.0.0.1\n  SOCKSEnable : 1\n  SOCKSPort : 1080\n  SOCKSProxy : 127.0.0.1\n}\n";
        let e_mixed = super::parse_scutil(mixed);
        assert_eq!(e_mixed.http.as_deref(), Some("http://127.0.0.1:3128"));
        assert_eq!(e_mixed.https.as_deref(), Some("socks5h://127.0.0.1:1080"));

        // Explicit HTTP and HTTPS proxies take precedence over SOCKS.
        let both = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 3128\n  HTTPProxy : proxy.corp\n  HTTPSEnable : 1\n  HTTPSPort : 3129\n  HTTPSProxy : proxy.corp\n  SOCKSEnable : 1\n  SOCKSPort : 1080\n  SOCKSProxy : 127.0.0.1\n}\n";
        let e_both = super::parse_scutil(both);
        assert_eq!(e_both.http.as_deref(), Some("http://proxy.corp:3128"));
        assert_eq!(e_both.https.as_deref(), Some("http://proxy.corp:3129"));

        // PAC without static proxy sets pac = true and no http/https URLs.
        let pac = "<dictionary> {\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://wpad.corp/proxy.pac\n}\n";
        let e_pac = super::parse_scutil(pac);
        assert_eq!((e_pac.http, e_pac.https, e_pac.pac), (None, None, true));

        // Normalization preserves socks5:// and socks5h://, maps socks:// -> socks5h://, and adds http:// when bare.
        assert_eq!(
            super::normalize_proxy_url(" socks5://127.0.0.1:1080 "),
            Some("socks5://127.0.0.1:1080".into())
        );
        assert_eq!(
            super::normalize_proxy_url("SOCKS5H://alice:pw@127.0.0.1:1080"),
            Some("socks5h://alice:pw@127.0.0.1:1080".into())
        );
        assert_eq!(
            super::normalize_proxy_url("socks://127.0.0.1:1080"),
            Some("socks5h://127.0.0.1:1080".into())
        );
        assert_eq!(
            super::normalize_proxy_url("127.0.0.1:7890"),
            Some("http://127.0.0.1:7890".into())
        );
        assert_eq!(super::normalize_proxy_url("   "), None);

        // Container env rewrites loopback SOCKS5 URLs (including user:pass@ and [::1]) to host.docker.internal.
        let env = super::container_env_for(&super::Effective {
            http: Some("socks5h://alice:pw@127.0.0.1:1080".into()),
            https: Some("socks5h://[::1]:10808".into()),
            no_proxy: vec!["*.local".into()],
            pac: false,
        });
        assert!(
            env.contains(&"HTTP_PROXY=socks5h://alice:pw@host.docker.internal:1080".to_owned()),
            "{env:?}"
        );
        assert!(
            env.contains(&"HTTPS_PROXY=socks5h://host.docker.internal:10808".to_owned()),
            "{env:?}"
        );
    }
}
