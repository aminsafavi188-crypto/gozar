//! Profile model and share-link parsing.
//!
//! `parse_uri` recognizes the common share-link schemes and normalizes
//! them into a [`Profile`]. Engine-specific config generation lives in
//! the engine modules (e.g. `singbox`), which re-parse [`Profile::uri`].

use base64::engine::general_purpose::{
    STANDARD as B64, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use url::Url;

use crate::engine::EngineKind;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub engine: EngineKind,
    pub server: String,
    /// Raw share link / config text as imported by the user.
    pub uri: String,
    /// Built-in subscription id that owns this profile (empty for manual profiles).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<i64>,
}

/// Parsed pieces of a share link, shared by profile normalization and
/// per-engine config builders.
#[derive(Debug, Clone)]
pub struct ParsedLink {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub query: HashMap<String, String>,
    pub name: String,
    /// VMess links carry the real config in base64 JSON instead of the URL.
    pub vmess_json: Option<serde_json::Value>,
}

impl ParsedLink {
    pub fn q(&self, key: &str) -> Option<&str> {
        // Share-link query keys vary in casing between clients
        // (`dialMode` vs `dialmode`, `allowInsecure`, ...), so fall back to a
        // case-insensitive match after the exact one.
        if let Some(v) = self.query.get(key) {
            return Some(v.as_str());
        }
        self.query
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

/// Map a share-link scheme to the engine that will run it.
pub fn engine_for_scheme(scheme: &str) -> Option<EngineKind> {
    Some(match scheme {
        "vless" | "vmess" | "trojan" | "ss" | "hysteria2" | "hy2" | "tuic" | "wireguard"
        | "wg" => EngineKind::SingBox,
        "xray" => EngineKind::Xray,
        "psiphon" => EngineKind::Psiphon,
        "aether" => EngineKind::Aether,
        "lantern" => EngineKind::Lantern,
        "proton" => EngineKind::Proton,
        _ => return None,
    })
}

/// Whether a share link relies on Xray-only features that stock sing-box
/// cannot run (XHTTP, VLESS Encryption/ML-KEM, finalmask, dialMode, custom
/// TLS cipher suites, the `unsafe` uTLS fingerprint, ...).
pub fn link_needs_xray(link: &ParsedLink) -> bool {
    if link.scheme == "xray" {
        return true;
    }
    if link.scheme == "ss" || link.scheme == "shadowsocks" {
        // sing-box only supports the IETF chacha20 variant; legacy
        // `chacha20-poly1305` Shadowsocks links run on Xray.
        return matches!(
            crate::singbox::ss_credentials(link),
            Ok((method, _)) if method == "chacha20-poly1305"
        );
    }
    if !matches!(link.scheme.as_str(), "vless" | "vmess" | "trojan") {
        return false;
    }
    let q = |k: &str| link.q(k).unwrap_or("").trim().to_ascii_lowercase();
    let mut net = q("type");
    if net.is_empty() {
        net = q("network");
    }
    if net == "xhttp" || net == "splithttp" {
        return true;
    }
    if link.scheme == "vless" {
        let enc = q("encryption");
        if !enc.is_empty() && enc != "none" {
            return true;
        }
    }
    for k in ["fm", "dialmode", "dial_mode", "cs"] {
        if !q(k).is_empty() {
            return true;
        }
    }
    if q("fp") == "unsafe" {
        return true;
    }
    if link.scheme == "vmess" {
        if let Some(v) = &link.vmess_json {
            let vnet = v
                .get("net")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if vnet == "xhttp" || vnet == "splithttp" {
                return true;
            }
        }
    }
    false
}

pub(crate) fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn decode_name(fragment: Option<&str>, fallback: &str) -> String {
    match fragment {
        Some(f) if !f.is_empty() => percent_decode(f).unwrap_or_else(|| f.to_string()),
        _ => fallback.to_string(),
    }
}

/// Parse any supported share link into [`ParsedLink`] parts.
pub fn parse_link(raw: &str) -> Result<ParsedLink, String> {
    let (scheme, _) = raw
        .split_once("://")
        .ok_or_else(|| "missing scheme separator (://)".to_string())?;
    let scheme = scheme.to_lowercase();

    if scheme == "vmess" {
        return parse_vmess(raw);
    }
    if scheme == "aether" {
        // Hiddify-style query-only links: aether://?protocol=masque&...
        let after = raw.split_once("://").map(|(_, r)| r).unwrap_or("");
        let path_part = after.split('#').next().unwrap_or(after);
        let authority = path_part.split('?').next().unwrap_or("");
        if authority.trim_matches('/').trim().is_empty() {
            let mut query = HashMap::new();
            if let Some((_, qs)) = path_part.split_once('?') {
                for pair in qs.split('&').filter(|s| !s.is_empty()) {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    let kd = percent_decode(k).unwrap_or_else(|| k.to_string());
                    let vd = percent_decode(&v.replace('+', " ")).unwrap_or_else(|| v.to_string());
                    query.insert(kd, vd);
                }
            }
            let name = decode_name(raw.split_once('#').map(|(_, f)| f), "");
            return Ok(ParsedLink {
                scheme,
                host: String::new(),
                port: 443,
                username: String::new(),
                password: String::new(),
                query,
                name,
                vmess_json: None,
            });
        }
    }

    let url = Url::parse(raw).map_err(|e| format!("invalid link: {e}"))?;
    let host = url.host_str().unwrap_or("").to_string();
    let port = url.port().unwrap_or(443);
    let query: HashMap<String, String> =
        url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    Ok(ParsedLink {
        scheme,
        host,
        port,
        username: percent_decode(url.username()).unwrap_or_else(|| url.username().to_string()),
        password: percent_decode(url.password().unwrap_or("")).unwrap_or_default(),
        name: decode_name(url.fragment(), ""),
        query,
        vmess_json: None,
    })
}

fn parse_vmess(raw: &str) -> Result<ParsedLink, String> {
    let b64part = raw
        .split_once("://")
        .map(|(_, rest)| rest.split('#').next().unwrap_or(""))
        .unwrap_or("")
        .trim();
    let trimmed = b64part.trim_end_matches('=');
    let json_bytes = B64
        .decode(b64part)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(b64part))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| format!("vmess payload is not valid base64: {e}"))?;
    let v: serde_json::Value = serde_json::from_slice(&json_bytes)
        .map_err(|e| format!("vmess payload is not valid JSON: {e}"))?;
    let get = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let port = v
        .get("port")
        .and_then(|p| {
            p.as_str()
                .and_then(|s| s.parse().ok())
                .or_else(|| p.as_u64().map(|n| n as u16))
        })
        .unwrap_or(443);
    let ps = get("ps");
    Ok(ParsedLink {
        scheme: "vmess".into(),
        host: get("add"),
        port,
        username: get("id"),
        password: String::new(),
        query: HashMap::new(),
        name: if ps.is_empty() { "vmess".into() } else { ps },
        vmess_json: Some(v),
    })
}

/// Parse a share link into a normalized [`Profile`].
pub fn parse_uri(raw: &str) -> Result<Profile, String> {
    let link = parse_link(raw)?;
    let base_engine = engine_for_scheme(&link.scheme)
        .ok_or_else(|| format!("unsupported scheme: {}", link.scheme))?;
    let engine = if base_engine == EngineKind::SingBox && link_needs_xray(&link) {
        EngineKind::Xray
    } else {
        base_engine
    };
    Ok(Profile {
        id: format!("{}-{}", link.scheme, link.host),
        name: if link.name.is_empty() {
            format!("{} · {}", link.scheme, if link.host.is_empty() { "profile" } else { &link.host })
        } else {
            link.name.clone()
        },
        engine,
        server: link.host.clone(),
        uri: raw.to_string(),
        source: String::new(),
        latency_ms: None,
    })
}

/// Built-in example profiles shown by the UI until the user adds their own.
pub fn example_profiles() -> Vec<Profile> {
    [
        "vless://00000000-0000-0000-0000-000000000000@example.com:443?security=reality&pbk=examplepublickey&sid=ab&fp=chrome#Netherlands · VLESS",
        "hysteria2://password@example.com:8443#Germany · Hysteria2",
        "trojan://password@example.com:443#Trojan · Example",
        "aether://masque#Cloudflare WARP · Aether",
        "psiphon://#Psiphon · Auto",
        "lantern://auto#Lantern · Auto",
        "proton://auto#Proton VPN · Auto",
    ]
    .iter()
    .filter_map(|u| parse_uri(u).ok())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_link() {
        let p = parse_uri("vless://uuid@example.com:443?security=reality#My%20Server").unwrap();
        assert_eq!(p.engine, EngineKind::SingBox);
        assert_eq!(p.server, "example.com");
        assert_eq!(p.name, "My Server");
        assert!(p.uri.starts_with("vless://"));
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert!(parse_uri("foo://bar").is_err());
    }

    #[test]
    fn parses_vmess_base64_json() {
        let payload = B64.encode(
            br#"{"v":"2","ps":"VMess Test","add":"vm.example.com","port":"8443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","host":"cdn.example.com","path":"/ray","tls":"tls"}"#,
        );
        let p = parse_uri(&format!("vmess://{payload}")).unwrap();
        assert_eq!(p.server, "vm.example.com");
        assert_eq!(p.name, "VMess Test");
    }

    #[test]
    fn examples_cover_all_engines() {
        let profiles = example_profiles();
        assert!(profiles.iter().any(|p| p.engine == EngineKind::Aether));
        assert!(profiles.iter().any(|p| p.engine == EngineKind::Psiphon));
        assert!(profiles.iter().any(|p| p.engine == EngineKind::Proton));
        assert!(profiles.iter().filter(|p| p.engine == EngineKind::SingBox).count() >= 2);
    }
}

// ---------------------------------------------------------------------------
// Persistent profile store (JSON on disk, see settings.rs for the dir rule)
// ---------------------------------------------------------------------------

pub fn store_path() -> std::path::PathBuf {
    crate::paths::base_dir().join("profiles.json")
}

pub fn load_from(path: &std::path::Path) -> Vec<Profile> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_else(|_| example_profiles()),
        Err(_) => example_profiles(),
    }
}

pub fn save_to(path: &std::path::Path, profiles: &[Profile]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("profiles dir: {e}"))?;
    }
    let text = serde_json::to_string_pretty(profiles).map_err(|e| format!("profiles encode: {e}"))?;
    std::fs::write(path, text).map_err(|e| format!("profiles write: {e}"))
}

pub fn load_store() -> Vec<Profile> {
    let path = store_path();
    let mut profiles = if path.exists() {
        load_from(&path)
    } else {
        // Adopt a store left by an older build in the temp dir.
        let legacy = crate::paths::legacy_dir().join("profiles.json");
        if legacy.exists() && legacy != path {
            let old = load_from(&legacy);
            if save_to(&path, &old).is_ok() {
                old
            } else {
                old
            }
        } else {
            // First run: seed the example profiles to disk so CRUD works on them.
            let examples = example_profiles();
            let _ = save_to(&path, &examples);
            examples
        }
    };
    // Refresh engine classification for profiles saved by older builds
    // (e.g. VLESS-XHTTP profiles stored as `sing_box` before Xray support).
    for p in &mut profiles {
        if let Ok(np) = parse_uri(&p.uri) {
            if np.engine == EngineKind::Xray && p.engine != EngineKind::Xray {
                p.engine = EngineKind::Xray;
            }
        }
    }
    profiles
}

pub fn save_store(profiles: &[Profile]) -> Result<(), String> {
    save_to(&store_path(), profiles)
}

pub(crate) fn unique_id(base: &str, existing: &[Profile]) -> String {
    if !existing.iter().any(|p| p.id == base) {
        return base.to_string();
    }
    for n in 2..1000 {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|p| p.id == candidate) {
            return candidate;
        }
    }
    format!("{base}-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
}

/// Add a profile from a share link and persist it.
pub fn add_uri(uri: &str) -> Result<Profile, String> {
    let mut profiles = load_store();
    let mut profile = parse_uri(uri)?;
    profile.id = unique_id(&profile.id, &profiles);
    profiles.push(profile.clone());
    save_store(&profiles)?;
    Ok(profile)
}

/// Add/edit a profile from structured form fields.
pub fn upsert_fields(
    id: Option<&str>,
    protocol: &str,
    fields: &std::collections::HashMap<String, String>,
) -> Result<Profile, String> {
    let uri = build_uri_from_fields(protocol, fields)?;
    let mut profiles = load_store();
    if let Some(id) = id {
        if let Some(existing) = profiles.iter_mut().find(|p| p.id == id) {
            let parsed = parse_uri(&uri)?;
            existing.name = parsed.name;
            existing.server = parsed.server;
            existing.engine = parsed.engine;
            existing.uri = uri;
            existing.latency_ms = None;
            let updated = existing.clone();
            save_store(&profiles)?;
            return Ok(updated);
        }
    }
    let mut profile = parse_uri(&uri)?;
    profile.id = unique_id(&profile.id, &profiles);
    profiles.push(profile.clone());
    save_store(&profiles)?;
    Ok(profile)
}

pub fn delete(id: &str) -> Result<(), String> {
    let mut profiles = load_store();
    let before = profiles.len();
    profiles.retain(|p| p.id != id);
    if profiles.len() == before {
        return Err(format!("profile not found: {id}"));
    }
    save_store(&profiles)
}

pub fn set_latency(id: &str, ms: i64) -> Result<(), String> {
    let mut profiles = load_store();
    if let Some(p) = profiles.iter_mut().find(|p| p.id == id) {
        p.latency_ms = Some(ms);
    }
    save_store(&profiles)
}

pub fn clear_latency(id: &str) -> Result<(), String> {
    let mut profiles = load_store();
    if let Some(p) = profiles.iter_mut().find(|p| p.id == id) {
        p.latency_ms = None;
    }
    save_store(&profiles)
}

/// TCP connect probe toward `host:port`. Returns elapsed milliseconds.
fn probe_tcp(host: &str, port: u16, timeout: std::time::Duration) -> Result<i64, String> {
    if host.is_empty() {
        return Err("profile has no server".into());
    }
    use std::net::ToSocketAddrs;
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("dns: {e}"))?
        .next()
        .ok_or("dns: no address")?;
    let started = std::time::Instant::now();
    std::net::TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect: {e}"))?;
    Ok(started.elapsed().as_millis() as i64)
}

/// Probe a profile. Xray profiles get a real tunnel test (an HTTP request
/// through a temporary Xray instance), because a TCP connect to the shared
/// Cloudflare edge succeeds even for dead configs. Other engines use a plain
/// TCP-connect probe toward the server. Returns milliseconds.
pub fn ping_profile(id: &str) -> Result<i64, String> {
    let profiles = load_store();
    let profile = profiles
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| format!("profile not found: {id}"))?;
    if profile.engine == EngineKind::Xray {
        return match crate::xray::probe_uri(&profile.uri, std::time::Duration::from_secs(8)) {
            Ok(ms) => {
                let _ = set_latency(id, ms);
                Ok(ms)
            }
            Err(e) => {
                let _ = clear_latency(id);
                Err(e)
            }
        };
    }
    let link = parse_link(&profile.uri)?;
    let ms = probe_tcp(&link.host, link.port, std::time::Duration::from_secs(3))?;
    let _ = set_latency(id, ms);
    Ok(ms)
}

/// Ping many profiles concurrently and persist the latencies in one store
/// write. Xray profiles run a real tunnel probe (limited to 8 concurrent
/// Xray processes); other engines use TCP connect probes. Returns
/// `(id, Option<ms>)` for every requested id; `None` means unreachable.
pub fn ping_many(ids: &[String]) -> Vec<(String, Option<i64>)> {
    let profiles = load_store();
    let mut tcp_targets: Vec<(String, String, u16)> = Vec::new();
    let mut xray_targets: Vec<(String, String)> = Vec::new();
    let mut out: Vec<(String, Option<i64>)> = Vec::new();
    for id in ids {
        let Some(profile) = profiles.iter().find(|p| &p.id == id) else {
            out.push((id.clone(), None));
            continue;
        };
        if profile.engine == EngineKind::Xray {
            xray_targets.push((profile.id.clone(), profile.uri.clone()));
        } else {
            match parse_link(&profile.uri) {
                Ok(link) if !link.host.is_empty() => {
                    tcp_targets.push((profile.id.clone(), link.host.clone(), link.port))
                }
                _ => out.push((profile.id.clone(), None)),
            }
        }
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    if !tcp_targets.is_empty() {
        let next = AtomicUsize::new(0);
        let collected: Mutex<Vec<(String, Option<i64>)>> = Mutex::new(Vec::new());
        let workers = 16usize.min(tcp_targets.len());
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= tcp_targets.len() {
                        break;
                    }
                    let (id, host, port) = &tcp_targets[i];
                    let ms = probe_tcp(host, *port, std::time::Duration::from_millis(2500)).ok();
                    collected.lock().unwrap().push((id.clone(), ms));
                });
            }
        });
        out.extend(collected.into_inner().unwrap());
    }
    if !xray_targets.is_empty() {
        let next = AtomicUsize::new(0);
        let collected: Mutex<Vec<(String, Option<i64>)>> = Mutex::new(Vec::new());
        let workers = 8usize.min(xray_targets.len());
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= xray_targets.len() {
                        break;
                    }
                    let (id, uri) = &xray_targets[i];
                    let ms = crate::xray::probe_uri(uri, std::time::Duration::from_secs(8)).ok();
                    collected.lock().unwrap().push((id.clone(), ms));
                });
            }
        });
        out.extend(collected.into_inner().unwrap());
    }
    let mut store = load_store();
    let mut changed = false;
    for (id, ms) in &out {
        if let Some(p) = store.iter_mut().find(|p| &p.id == id) {
            if let Some(ms) = ms {
                if p.latency_ms != Some(*ms) {
                    p.latency_ms = Some(*ms);
                    changed = true;
                }
            } else if p.latency_ms.is_some() {
                p.latency_ms = None;
                changed = true;
            }
        }
    }
    if changed {
        let _ = save_store(&store);
    }
    let order: std::collections::HashMap<&str, usize> = ids
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), i))
        .collect();
    out.sort_by_key(|(id, _)| order.get(id.as_str()).copied().unwrap_or(usize::MAX));
    out
}

fn q(params: &mut Vec<String>, key: &str, value: &str) {
    if !value.is_empty() {
        params.push(format!("{key}={}", urlencoding(value)));
    }
}

fn urlencoding(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn field<'a>(f: &'a std::collections::HashMap<String, String>, key: &str) -> &'a str {
    f.get(key).map(|s| s.as_str()).unwrap_or("")
}

/// Build a canonical share URI from dynamic form fields.
pub fn build_uri_from_fields(
    protocol: &str,
    f: &std::collections::HashMap<String, String>,
) -> Result<String, String> {
    let name = field(f, "name");
    let host = field(f, "host");
    if host.is_empty() {
        return Err("server address is required".into());
    }
    let default_port = match protocol {
        "vless" | "vmess" | "trojan" => 443,
        "hysteria2" => 8443,
        "tuic" => 443,
        "ss" => 8388,
        _ => 443,
    };
    let port: u16 = field(f, "port").parse().unwrap_or(default_port);
    let frag = if name.is_empty() {
        String::new()
    } else {
        format!("#{}", urlencoding(name))
    };
    let security = field(f, "security");
    let transport = field(f, "transport");
    let mut params: Vec<String> = Vec::new();

    let uri = match protocol {
        "vless" => {
            let uuid = field(f, "uuid");
            if uuid.is_empty() {
                return Err("uuid is required".into());
            }
            q(&mut params, "security", if security.is_empty() { "tls" } else { security });
            q(&mut params, "sni", field(f, "sni"));
            q(&mut params, "fp", field(f, "fp"));
            q(&mut params, "flow", field(f, "flow"));
            q(&mut params, "pbk", field(f, "pbk"));
            q(&mut params, "sid", field(f, "sid"));
            if !transport.is_empty() && transport != "tcp" {
                q(&mut params, "type", transport);
            }
            q(&mut params, "path", field(f, "path"));
            q(&mut params, "host", field(f, "ws_host"));
            if field(f, "allow_insecure") == "1" {
                q(&mut params, "allowInsecure", "1");
            }
            format!("vless://{uuid}@{host}:{port}?{} {frag}", params.join("&")).replace(" ?", "?")
        }
        "trojan" => {
            let password = field(f, "password");
            if password.is_empty() {
                return Err("password is required".into());
            }
            q(&mut params, "security", if security.is_empty() { "tls" } else { security });
            q(&mut params, "sni", field(f, "sni"));
            q(&mut params, "fp", field(f, "fp"));
            if !transport.is_empty() && transport != "tcp" {
                q(&mut params, "type", transport);
            }
            q(&mut params, "path", field(f, "path"));
            q(&mut params, "host", field(f, "ws_host"));
            format!("trojan://{}@{host}:{port}?{}{frag}", urlencoding(password), params.join("&"))
        }
        "hysteria2" => {
            let password = field(f, "password");
            if password.is_empty() {
                return Err("password is required".into());
            }
            q(&mut params, "sni", field(f, "sni"));
            if field(f, "insecure") == "1" {
                q(&mut params, "insecure", "1");
            }
            q(&mut params, "obfs-password", field(f, "obfs_password"));
            let suffix = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!("hysteria2://{}@{host}:{port}{suffix}{frag}", urlencoding(password))
        }
        "tuic" => {
            let uuid = field(f, "uuid");
            if uuid.is_empty() {
                return Err("uuid is required".into());
            }
            q(&mut params, "sni", field(f, "sni"));
            q(&mut params, "congestion_control", field(f, "congestion"));
            let suffix = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "tuic://{uuid}:{}@{host}:{port}{suffix}{frag}",
                urlencoding(field(f, "password"))
            )
        }
        "vmess" => {
            let uuid = field(f, "uuid");
            if uuid.is_empty() {
                return Err("uuid is required".into());
            }
            let v = serde_json::json!({
                "v": "2",
                "ps": name,
                "add": host,
                "port": port.to_string(),
                "id": uuid,
                "aid": if field(f, "alter_id").is_empty() { "0" } else { field(f, "alter_id") },
                "net": if transport.is_empty() { "tcp" } else { transport },
                "host": field(f, "ws_host"),
                "path": field(f, "path"),
                "tls": if field(f, "tls") == "1" { "tls" } else { "" },
                "sni": field(f, "sni"),
            });
            format!("vmess://{}{frag}", B64.encode(v.to_string()))
        }
        "ss" => {
            let method = field(f, "method");
            let password = field(f, "password");
            if method.is_empty() || password.is_empty() {
                return Err("method and password are required".into());
            }
            let userinfo = B64.encode(format!("{method}:{password}"));
            format!("ss://{}@{host}:{port}{frag}", urlencoding(&userinfo))
        }
        other => return Err(format!("unsupported protocol: {other}")),
    };
    Ok(uri)
}

#[cfg(test)]
mod store_tests {
    use super::*;

    #[test]
    fn json_store_roundtrips() {
        let dir = std::env::temp_dir().join("multivpn-test-store");
        let path = dir.join("profiles.json");
        let profiles = vec![parse_uri("vless://u@h.example.com:443#X").unwrap()];
        save_to(&path, &profiles).unwrap();
        let loaded = load_from(&path);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].server, "h.example.com");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classifies_xray_only_links() {
        let xhttp = parse_uri(
            "vless://uuid@example.com:443?encryption=none&security=tls&type=xhttp&path=%2Fx#X",
        )
        .unwrap();
        assert_eq!(xhttp.engine, EngineKind::Xray);
        let ws = parse_uri(
            "vless://uuid@example.com:443?encryption=none&security=tls&type=ws&path=%2Fws#W",
        )
        .unwrap();
        assert_eq!(ws.engine, EngineKind::SingBox);
        let dial = parse_uri(
            "vless://uuid@example.com:443?security=tls&type=ws&fp=unsafe&dialMode=oob.0%2C0#D",
        )
        .unwrap();
        assert_eq!(dial.engine, EngineKind::Xray);
        let enc = parse_uri(
            "vless://uuid@example.com:443?encryption=mlkem768x25519plus.native.0rtt.k&security=tls#E",
        )
        .unwrap();
        assert_eq!(enc.engine, EngineKind::Xray);
    }

    #[test]
    fn query_only_aether_link_is_parsed() {
        let p = parse_link("aether://?protocol=masque&handshake_via=DE#Aether").unwrap();
        assert_eq!(p.scheme, "aether");
        assert_eq!(p.q("protocol"), Some("masque"));
        assert_eq!(p.q("handshake_via"), Some("DE"));
    }

    #[test]
    fn legacy_chacha20_shadowsocks_uses_xray() {
        let p = parse_uri(
            "ss://Y2hhY2hhMjAtcG9seTEzMDU6azFkQk9tT0I0b3FpN1VtcDM3YTFiUQ==@82.38.31.189:8080#Legacy",
        )
        .unwrap();
        assert_eq!(p.engine, EngineKind::Xray);
        let ietf = parse_uri(
            "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTprMWRCT21PQjRvcWk3VW1wMzdhMWJR@82.38.31.208:8080#IETF",
        )
        .unwrap();
        assert_eq!(ietf.engine, EngineKind::SingBox);
    }

    #[test]
    fn dial_mode_key_is_case_insensitive() {
        // Patterniha Decoy222 links use camelCase `dialMode`; they must be
        // classified as Xray (sing-box cannot honor dialMode and the TLS
        // handshake gets reset by DPI without the decoy SNI dial).
        let p = parse_uri(
            "vless://uuid@188.114.99.0:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws&sni=cdn.example.com&fp=chrome&encryption=none&dialMode=Decoy222.auto.chatgpt.com&alpn=http%2F1.1#Decoy WS",
        )
        .unwrap();
        assert_eq!(p.engine, EngineKind::Xray);
    }

    #[test]
    fn builds_vless_uri_from_fields() {
        let mut f = std::collections::HashMap::new();
        f.insert("name".into(), "NL VLESS".into());
        f.insert("host".into(), "nl.example.com".into());
        f.insert("port".into(), "443".into());
        f.insert("uuid".into(), "11111111-2222-3333-4444-555555555555".into());
        f.insert("security".into(), "reality".into());
        f.insert("pbk".into(), "PUB".into());
        f.insert("sid".into(), "ab".into());
        f.insert("fp".into(), "chrome".into());
        let uri = build_uri_from_fields("vless", &f).unwrap();
        let p = parse_uri(&uri).unwrap();
        assert_eq!(p.server, "nl.example.com");
        assert_eq!(p.name, "NL VLESS");
    }

    #[test]
    fn builds_ss_and_hysteria2_uris() {
        let mut f = std::collections::HashMap::new();
        f.insert("host".into(), "ss.example.com".into());
        f.insert("method".into(), "aes-256-gcm".into());
        f.insert("password".into(), "secret".into());
        let uri = build_uri_from_fields("ss", &f).unwrap();
        assert!(uri.starts_with("ss://"));

        let mut g = std::collections::HashMap::new();
        g.insert("host".into(), "hy.example.com".into());
        g.insert("password".into(), "pw".into());
        g.insert("insecure".into(), "1".into());
        let uri2 = build_uri_from_fields("hysteria2", &g).unwrap();
        assert!(uri2.contains("insecure=1"));
    }
}
