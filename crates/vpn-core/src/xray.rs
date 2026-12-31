//! Xray-core provider (Linux sidecar).
//!
//! Runs an Xray-core binary (Patterniha/XTLS fork) as a Provider hop: the
//! process exposes a local SOCKS5 endpoint that the sing-box composer dials
//! through. This covers Xray-only features that stock sing-box cannot run:
//! XHTTP / SplitHTTP, VLESS Encryption (ML-KEM), `streamSettings.finalmask`
//! (`fm` share-link parameter), `sockopt.dialMode` and `tlsSettings.cipherSuites`
//! (`cs` share-link parameter).
//!
//! The Xray config format targets Xray v26+ flat outbound settings
//! (`settings.address/port/id/...` instead of the removed `vnext`/`servers`).

use serde_json::{json, Map, Value};
use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::chain::{Endpoint, Hop, Provider};
use crate::engine::EngineKind;
use crate::profile::{parse_link, ParsedLink};

pub const DEFAULT_XRAY_PORT: u16 = 18196;
const READY_TIMEOUT_SECS: u64 = 15;

/// Find the Xray binary: `$XRAY_PATH`, installed cores dir, then
/// `cores/xray/bin/xray` or target binaries walking up from the cwd, then `$PATH`.
pub fn resolve_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("XRAY_PATH") {
        let pb = PathBuf::from(&p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Ok(cores) = std::env::var("MULTIVPN_CORES_DIR") {
        let candidate = Path::new(&cores).join("xray").join("bin").join("xray");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    for base_dir in ["/usr/local/lib/multivpn/cores", "/opt/multivpn/cores"] {
        let candidate = Path::new(base_dir).join("xray").join("bin").join("xray");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let mut dir = std::env::current_dir().ok();
    for _ in 0..6 {
        let Some(d) = dir else { break };
        for rel in ["cores/xray/bin/xray", "target/release/xray", "target/debug/xray"] {
            let candidate = d.join(rel);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    if let Ok(path) = std::env::var("PATH") {
        for part in path.split(':') {
            let candidate = Path::new(part).join("xray");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn data_dir() -> PathBuf {
    let dir = crate::paths::base_dir().join("xray");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Name of the physical default-route interface (Linux). Provider processes
/// bind their outbound sockets to it (`sockopt.interface`) so their traffic
/// bypasses the sing-box TUN even when TUN process-name matching is
/// unavailable (no CAP_NET_ADMIN / searcher failure); otherwise the
/// provider's own dial to the proxy server gets captured by the TUN, looped
/// back into sing-box, and sent to the provider again.
#[cfg(target_os = "linux")]
fn default_interface() -> Option<String> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 8 && cols[1] == "00000000" {
            let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
            // RTF_UP = 0x1
            if flags & 0x1 != 0 && cols[0] != "lo" {
                return Some(cols[0].to_string());
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn default_interface() -> Option<String> {
    None
}

fn q<'a>(link: &'a ParsedLink, key: &str) -> &'a str {
    link.q(key).unwrap_or("").trim()
}

fn q_opt(link: &ParsedLink, key: &str) -> Option<String> {
    let v = q(link, key);
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

fn normalize_network(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => "raw".into(),
        "ws" | "websocket" => "ws".into(),
        "grpc" | "gun" => "grpc".into(),
        "xhttp" | "splithttp" => "xhttp".into(),
        "httpupgrade" => "httpupgrade".into(),
        "kcp" | "mkcp" => "mkcp".into(),
        "h2" | "http" => "xhttp".into(),
        other => other.to_string(),
    }
}

fn is_truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

fn normalize_security(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "none" | "off" => "none".into(),
        "tls" => "tls".into(),
        "reality" => "reality".into(),
        "xtls" => "tls".into(),
        other => other.to_string(),
    }
}

fn build_tls_settings(link: &ParsedLink, sni: &str) -> Map<String, Value> {
    let mut tls = Map::new();
    if !sni.is_empty() {
        tls.insert("serverName".into(), json!(sni));
    }
    if let Some(fp) = q_opt(link, "fp") {
        tls.insert("fingerprint".into(), json!(fp));
    }
    if let Some(alpn) = q_opt(link, "alpn") {
        let arr: Vec<String> = alpn
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !arr.is_empty() {
            tls.insert("alpn".into(), json!(arr));
        }
    }
    if let Some(cs) = q_opt(link, "cs") {
        tls.insert("cipherSuites".into(), json!(cs));
    }
    if is_truthy(q(link, "allowInsecure")) || is_truthy(q(link, "insecure")) {
        tls.insert("allowInsecure".into(), json!(true));
    }
    tls
}

fn build_reality_settings(link: &ParsedLink, sni: &str) -> Map<String, Value> {
    let mut r = Map::new();
    if !sni.is_empty() {
        r.insert("serverName".into(), json!(sni));
    }
    let fp = q_opt(link, "fp").unwrap_or_else(|| "chrome".into());
    r.insert("fingerprint".into(), json!(fp));
    if let Some(pbk) = q_opt(link, "pbk") {
        r.insert("publicKey".into(), json!(pbk));
    }
    if let Some(sid) = q_opt(link, "sid") {
        r.insert("shortId".into(), json!(sid));
    }
    let spx = q_opt(link, "spx").unwrap_or_else(|| "/".into());
    r.insert("spiderX".into(), json!(spx));
    if let Some(m) = q_opt(link, "mldsa65Verify") {
        r.insert("mldsa65Verify".into(), json!(m));
    }
    r
}

fn add_sockopt_and_masks(link: &ParsedLink, stream: &mut Map<String, Value>) -> Result<(), String> {
    if let Some(dm) = q_opt(link, "dialMode").or_else(|| q_opt(link, "dial_mode")) {
        let sockopt = stream
            .entry("sockopt".to_string())
            .or_insert_with(|| json!({}));
        if !sockopt.is_object() {
            *sockopt = json!({});
        }
        if let Some(obj) = sockopt.as_object_mut() {
            obj.insert("dialMode".into(), json!(dm));
        }
    }
    if let Some(fm) = q_opt(link, "fm") {
        let parsed: Value = serde_json::from_str(&fm)
            .map_err(|e| format!("invalid fm (finalmask) parameter: {e}"))?;
        stream.insert("finalmask".into(), parsed);
    }
    Ok(())
}

fn build_stream(link: &ParsedLink) -> Result<Map<String, Value>, String> {
    let net_raw = {
        let t = q(link, "type");
        if t.is_empty() {
            q(link, "network")
        } else {
            t
        }
    };
    let network = normalize_network(net_raw);
    let security = normalize_security({
        let s = q(link, "security");
        if s.is_empty() {
            "none"
        } else {
            s
        }
    });
    let host_q = q_opt(link, "host");
    let sni = {
        let s = q_opt(link, "sni")
            .or_else(|| host_q.clone())
            .unwrap_or_default();
        if s.is_empty() {
            link.host.clone()
        } else {
            s
        }
    };

    let mut st = Map::new();
    st.insert("network".into(), json!(network));
    st.insert("security".into(), json!(security));
    match security.as_str() {
        "tls" => {
            let tls = build_tls_settings(link, &sni);
            if !tls.is_empty() {
                st.insert("tlsSettings".into(), Value::Object(tls));
            }
        }
        "reality" => {
            st.insert(
                "realitySettings".into(),
                Value::Object(build_reality_settings(link, &sni)),
            );
        }
        _ => {}
    }

    match network.as_str() {
        "ws" => {
            let mut ws = Map::new();
            let path = q_opt(link, "path").unwrap_or_else(|| "/".into());
            ws.insert("path".into(), json!(path));
            if let Some(h) = host_q.clone().or_else(|| {
                if sni.is_empty() {
                    None
                } else {
                    Some(sni.clone())
                }
            }) {
                ws.insert("host".into(), json!(h));
            }
            if let Some(hdrs) = q_opt(link, "headers") {
                if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&hdrs) {
                    let mut out = Map::new();
                    for (k, v) in obj {
                        if k.eq_ignore_ascii_case("host") {
                            continue;
                        }
                        out.insert(k, v);
                    }
                    if !out.is_empty() {
                        ws.insert("headers".into(), Value::Object(out));
                    }
                }
            }
            st.insert("wsSettings".into(), Value::Object(ws));
        }
        "xhttp" => {
            let mut xs = Map::new();
            let path = q_opt(link, "path").unwrap_or_else(|| "/".into());
            xs.insert("path".into(), json!(path));
            if let Some(h) = host_q.clone().or_else(|| {
                if sni.is_empty() {
                    None
                } else {
                    Some(sni.clone())
                }
            }) {
                xs.insert("host".into(), json!(h));
            }
            let mut mode = q_opt(link, "mode").unwrap_or_else(|| "auto".into());
            if net_raw.eq_ignore_ascii_case("h2") || net_raw.eq_ignore_ascii_case("http") {
                if q(link, "mode").is_empty() {
                    mode = "stream-one".into();
                }
            }
            xs.insert("mode".into(), json!(mode));
            for (src, dst) in [
                ("x_padding_bytes", "xPaddingBytes"),
                ("xPaddingBytes", "xPaddingBytes"),
                ("sc_max_each_post_bytes", "scMaxEachPostBytes"),
                ("scMaxEachPostBytes", "scMaxEachPostBytes"),
                ("sc_min_posts_interval_millis", "scMinPostsIntervalMs"),
                ("scMinPostsIntervalMs", "scMinPostsIntervalMs"),
                ("sc_max_buffered_posts", "scMaxBufferedPosts"),
                ("sc_stream_up_server_secs", "scStreamUpServerSecs"),
                ("uplinkHTTPMethod", "uplinkHTTPMethod"),
                ("uplink_http_method", "uplinkHTTPMethod"),
                ("sessionIDPlacement", "sessionIDPlacement"),
                ("session_id_placement", "sessionIDPlacement"),
                ("seqPlacement", "seqPlacement"),
                ("seq_placement", "seqPlacement"),
                ("x_padding_method", "xPaddingMethod"),
            ] {
                if let Some(v) = q_opt(link, src) {
                    if dst == "scMaxBufferedPosts" {
                        if let Ok(n) = v.parse::<i64>() {
                            xs.insert(dst.into(), json!(n));
                        }
                    } else {
                        xs.insert(dst.into(), json!(v));
                    }
                }
            }
            if let Some(xmux) = q_opt(link, "xmux") {
                if let Ok(v) = serde_json::from_str::<Value>(&xmux) {
                    xs.insert("xmux".into(), v);
                }
            }
            if let Some(extra) = q_opt(link, "extra") {
                if let Ok(v) = serde_json::from_str::<Value>(&extra) {
                    xs.insert("extra".into(), v);
                }
            }
            st.insert("xhttpSettings".into(), Value::Object(xs));
        }
        "grpc" => {
            let mut g = Map::new();
            if let Some(sn) = q_opt(link, "serviceName").or_else(|| q_opt(link, "path")) {
                let sn = sn.trim_start_matches('/').to_string();
                if !sn.is_empty() {
                    g.insert("serviceName".into(), json!(sn));
                }
            }
            if q(link, "mode").eq_ignore_ascii_case("multi") {
                g.insert("multiMode".into(), json!(true));
            }
            st.insert("grpcSettings".into(), Value::Object(g));
        }
        "httpupgrade" => {
            let mut h = Map::new();
            h.insert(
                "path".into(),
                json!(q_opt(link, "path").unwrap_or_else(|| "/".into())),
            );
            if let Some(host) = host_q.clone().or_else(|| {
                if sni.is_empty() {
                    None
                } else {
                    Some(sni.clone())
                }
            }) {
                h.insert("host".into(), json!(host));
            }
            st.insert("httpupgradeSettings".into(), Value::Object(h));
        }
        "raw" => {
            if q(link, "headerType").eq_ignore_ascii_case("http") {
                let path = q_opt(link, "path").unwrap_or_else(|| "/".into());
                let host = host_q.clone().unwrap_or_else(|| sni.clone());
                let mut headers = Map::new();
                if !host.is_empty() {
                    headers.insert("Host".into(), json!([host]));
                }
                st.insert(
                    "rawSettings".into(),
                    json!({
                        "header": {
                            "type": "http",
                            "request": {
                                "path": [path],
                                "headers": Value::Object(headers)
                            }
                        }
                    }),
                );
            }
        }
        _ => {}
    }

    add_sockopt_and_masks(link, &mut st)?;
    Ok(st)
}

fn build_vmess(link: &ParsedLink) -> Result<(Value, Map<String, Value>), String> {
    let v = link
        .vmess_json
        .as_ref()
        .ok_or_else(|| "vmess link is missing its JSON payload".to_string())?;
    let get = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let host = if link.host.is_empty() {
        get("add")
    } else {
        link.host.clone()
    };
    if host.is_empty() {
        return Err("vmess link has no server address".into());
    }
    let port = if link.port != 0 {
        link.port
    } else {
        get("port").parse::<u16>().unwrap_or(443)
    };
    let id = if link.username.is_empty() {
        get("id")
    } else {
        link.username.clone()
    };
    let scy = {
        let s = get("scy");
        let s = if s.is_empty() { get("security") } else { s };
        if s.is_empty() {
            "auto".to_string()
        } else {
            s
        }
    };
    let mut settings = Map::new();
    settings.insert("address".into(), json!(host));
    settings.insert("port".into(), json!(port));
    settings.insert("id".into(), json!(id));
    settings.insert("security".into(), json!(scy));

    let net_raw = get("net");
    let network = normalize_network(if net_raw.is_empty() { "tcp" } else { &net_raw });
    let tls_on = matches!(
        get("tls").to_ascii_lowercase().as_str(),
        "tls" | "true" | "1"
    );
    let host_hdr = get("host");
    let sni = {
        let s = get("sni");
        if s.is_empty() {
            if !host_hdr.is_empty() {
                host_hdr.clone()
            } else {
                host.clone()
            }
        } else {
            s
        }
    };

    let mut st = Map::new();
    st.insert("network".into(), json!(network));
    st.insert("security".into(), json!(if tls_on { "tls" } else { "none" }));
    if tls_on {
        let mut tls = Map::new();
        tls.insert("serverName".into(), json!(sni));
        if let Some(fp) = {
            let f = get("fp");
            if f.is_empty() {
                None
            } else {
                Some(f)
            }
        } {
            tls.insert("fingerprint".into(), json!(fp));
        }
        let alpn = get("alpn");
        if !alpn.is_empty() {
            let arr: Vec<String> = alpn
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !arr.is_empty() {
                tls.insert("alpn".into(), json!(arr));
            }
        }
        if is_truthy(&get("allowInsecure")) || is_truthy(&get("skip-cert-verify")) {
            tls.insert("allowInsecure".into(), json!(true));
        }
        st.insert("tlsSettings".into(), Value::Object(tls));
    }
    match network.as_str() {
        "ws" => {
            let mut ws = Map::new();
            let path = get("path");
            ws.insert(
                "path".into(),
                json!(if path.is_empty() { "/".to_string() } else { path }),
            );
            if !host_hdr.is_empty() {
                ws.insert("host".into(), json!(host_hdr));
            }
            st.insert("wsSettings".into(), Value::Object(ws));
        }
        "xhttp" => {
            let mut xs = Map::new();
            let path = get("path");
            xs.insert(
                "path".into(),
                json!(if path.is_empty() { "/".to_string() } else { path }),
            );
            if !host_hdr.is_empty() {
                xs.insert("host".into(), json!(host_hdr));
            }
            xs.insert("mode".into(), json!("auto"));
            st.insert("xhttpSettings".into(), Value::Object(xs));
        }
        "grpc" => {
            let mut g = Map::new();
            let p = get("path");
            if !p.is_empty() {
                g.insert("serviceName".into(), json!(p.trim_start_matches('/')));
            }
            st.insert("grpcSettings".into(), Value::Object(g));
        }
        "httpupgrade" => {
            let mut h = Map::new();
            let path = get("path");
            h.insert(
                "path".into(),
                json!(if path.is_empty() { "/".to_string() } else { path }),
            );
            if !host_hdr.is_empty() {
                h.insert("host".into(), json!(host_hdr));
            }
            st.insert("httpupgradeSettings".into(), Value::Object(h));
        }
        _ => {}
    }
    let outbound = json!({
        "tag": "proxy",
        "protocol": "vmess",
        "settings": Value::Object(settings),
    });
    Ok((outbound, st))
}

fn parse_upstream(url: &str) -> Result<(String, u16), String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("socks5://")
        .or_else(|| trimmed.strip_prefix("socks://"))
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let hostport = rest.split('/').next().unwrap_or(rest);
    let (host, port_s) = hostport
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid upstream proxy URL: {url}"))?;
    let port = port_s
        .parse::<u16>()
        .map_err(|e| format!("invalid upstream proxy port: {e}"))?;
    Ok((host.trim_matches(['[', ']']).to_string(), port))
}

/// Build a complete Xray JSON config for one share-link URI.
pub fn build_config(uri: &str, port: u16, upstream: Option<&str>) -> Result<Value, String> {
    let link = parse_link(uri)?;
    let (mut outbound, stream) = match link.scheme.as_str() {
        "vless" => {
            if link.username.is_empty() {
                return Err("vless link is missing uuid".into());
            }
            let mut settings = Map::new();
            settings.insert("address".into(), json!(link.host));
            settings.insert("port".into(), json!(link.port));
            settings.insert("id".into(), json!(link.username));
            let enc = {
                let e = q(&link, "encryption");
                if e.is_empty() {
                    "none".to_string()
                } else {
                    e.to_string()
                }
            };
            settings.insert("encryption".into(), json!(enc));
            if let Some(flow) = q_opt(&link, "flow") {
                if !flow.eq_ignore_ascii_case("none") {
                    settings.insert("flow".into(), json!(flow));
                }
            }
            let stream = build_stream(&link)?;
            (
                json!({
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": Value::Object(settings),
                }),
                stream,
            )
        }
        "trojan" => {
            let password = if !link.password.is_empty() {
                link.password.clone()
            } else {
                link.username.clone()
            };
            if password.is_empty() {
                return Err("trojan link is missing password".into());
            }
            let mut stream = build_stream(&link)?;
            if !stream.contains_key("security") || stream.get("security") == Some(&json!("none")) {
                // Trojan defaults to TLS when the link omits security.
                if q(&link, "security").is_empty() {
                    stream.insert("security".into(), json!("tls"));
                    let sni = q_opt(&link, "sni").unwrap_or_else(|| link.host.clone());
                    let tls = build_tls_settings(&link, &sni);
                    stream.insert("tlsSettings".into(), Value::Object(tls));
                }
            }
            (
                json!({
                    "tag": "proxy",
                    "protocol": "trojan",
                    "settings": {
                        "address": link.host,
                        "port": link.port,
                        "password": password,
                    },
                }),
                stream,
            )
        }
        "vmess" => build_vmess(&link)?,
        "ss" | "shadowsocks" => {
            // Shadowsocks links: ss://base64(method:password)@host:port#name
            let (method, password) = crate::singbox::ss_credentials(&link)?;
            (
                json!({
                    "tag": "proxy",
                    "protocol": "shadowsocks",
                    "settings": {
                        "address": link.host,
                        "port": link.port,
                        "method": method,
                        "password": password,
                    },
                }),
                Map::new(),
            )
        }
        other => return Err(format!("xray provider does not support scheme: {other}")),
    };
    if !stream.is_empty() {
        outbound["streamSettings"] = Value::Object(stream);
    }

    let has_upstream = upstream.map(str::trim).filter(|s| !s.is_empty()).is_some();
    if !has_upstream {
        if let Some(iface) = default_interface() {
            let obj = outbound.as_object_mut().unwrap();
            let st = obj
                .entry("streamSettings".to_string())
                .or_insert_with(|| json!({}));
            if let Some(st_obj) = st.as_object_mut() {
                let sockopt = st_obj
                    .entry("sockopt".to_string())
                    .or_insert_with(|| json!({}));
                if let Some(so) = sockopt.as_object_mut() {
                    so.entry("interface".to_string())
                        .or_insert_with(|| json!(iface));
                }
            }
        }
    }

    let mut outbounds = vec![outbound];
    if let Some(up) = upstream.map(str::trim).filter(|s| !s.is_empty()) {
        let (uh, up_port) = parse_upstream(up)?;
        outbounds.push(json!({
            "tag": "xray-upstream",
            "protocol": "socks",
            "settings": {
                "address": uh,
                "port": up_port,
            },
        }));
        let obj = outbounds[0].as_object_mut().unwrap();
        let st = obj
            .entry("streamSettings".to_string())
            .or_insert_with(|| json!({}));
        if !st.is_object() {
            *st = json!({});
        }
        let st_obj = st.as_object_mut().unwrap();
        let sockopt = st_obj
            .entry("sockopt".to_string())
            .or_insert_with(|| json!({}));
        if !sockopt.is_object() {
            *sockopt = json!({});
        }
        sockopt
            .as_object_mut()
            .unwrap()
            .insert("dialerProxy".into(), json!("xray-upstream"));
    }

    Ok(json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {
                "auth": "noauth",
                "udp": true,
            },
        }],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{
                "type": "field",
                "inboundTag": ["socks-in"],
                "outboundTag": "proxy",
            }],
        },
    }))
}

/// Validate a share-link by generating its Xray config and running
/// `xray run -test -c`.
pub fn check_uri(uri: &str) -> Result<(), String> {
    let binary = resolve_binary()
        .ok_or_else(|| "xray binary not found (set XRAY_PATH or install cores/xray/bin/xray)".to_string())?;
    let cfg = build_config(uri, DEFAULT_XRAY_PORT, None)?;
    let dir = data_dir();
    let tmp = dir.join(format!(
        "check-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(
        &tmp,
        serde_json::to_string_pretty(&cfg).map_err(|e| format!("config encode: {e}"))?,
    )
    .map_err(|e| format!("cannot write xray check config: {e}"))?;
    let mut cmd = Command::new(&binary);
    cmd.args(["run", "-test", "-c", &tmp.to_string_lossy()]);
    if let Some(parent) = binary.parent() {
        cmd.env("XRAY_LOCATION_ASSET", parent);
    }
    let out = cmd.output().map_err(|e| format!("cannot run xray: {e}"));
    let _ = std::fs::remove_file(&tmp);
    let out = out?;
    if out.status.success() {
        Ok(())
    } else {
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let tail: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).rev().take(4).collect();
        Err(format!(
            "xray config check failed: {}",
            tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
        ))
    }
}

fn log_tail(path: &Path) -> String {
    let text = crate::singbox::read_tail(path, 8 * 1024);
    let tail: Vec<&str> = text.lines().rev().take(4).collect();
    let mut joined = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
    if joined.len() > 400 {
        joined.truncate(400);
    }
    if joined.is_empty() {
        "no log output".into()
    } else {
        joined
    }
}

fn socks_ready_on(port: u16) -> bool {
    let mut stream = match TcpStream::connect(("127.0.0.1", port)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
    if stream.write_all(&[5, 1, 0]).is_err() {
        return false;
    }
    let mut buf = [0u8; 2];
    matches!(stream.read_exact(&mut buf), Ok(())) && buf == [5, 0]
}

// --- Tunnel reachability probes -------------------------------------------
//
// A TCP connect to the proxy host:port (188.114.99.0:443, the Cloudflare
// edge shared by all Patterniha configs) always succeeds even when the
// tunnel is dead. These probes do a real HTTP GET through the tunnel to
// `cp.cloudflare.com/generate_204` (fixed IP 104.16.133.229:80) and require
// an actual HTTP 204/200 response, so dead configs are reported as failed.

const PROBE_IP: [u8; 4] = [104, 16, 133, 229];
const PROBE_PORT: u16 = 80;

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn read_http_get_ok(stream: &mut TcpStream, pre: &[u8]) -> Result<(), String> {
    let mut buf = pre.to_vec();
    let mut tmp = [0u8; 256];
    loop {
        if buf.windows(4).any(|w| w == b"HTTP") {
            let text = String::from_utf8_lossy(&buf);
            if let Some(line) = text.lines().next() {
                if line.contains(" 204") || line.contains(" 200") {
                    return Ok(());
                }
                return Err(format!("unexpected HTTP response: {line}"));
            }
            return Ok(());
        }
        match stream.read(&mut tmp) {
            Ok(0) => return Err("tunnel closed before HTTP response".into()),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err("tunnel probe timed out".into())
            }
            Err(e) => return Err(format!("tunnel probe read: {e}")),
        }
    }
}

fn http_get_204(stream: &mut TcpStream) -> Result<(), String> {
    stream
        .write_all(b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("probe write: {e}"))
}

/// Probe an existing local SOCKS5 endpoint (Xray sidecar) by tunneling a real
/// HTTP GET to `cp.cloudflare.com/generate_204`. Returns round-trip ms.
pub fn probe_via_socks_port(socks_port: u16, timeout: Duration) -> Result<i64, String> {
    use std::net::SocketAddr;
    let addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("socks connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(&[5, 1, 0])
        .map_err(|e| format!("socks hello: {e}"))?;
    let mut hello = [0u8; 2];
    stream
        .read_exact(&mut hello)
        .map_err(|e| format!("socks hello reply: {e}"))?;
    if hello != [5, 0] {
        return Err("socks auth rejected".into());
    }
    let mut req = vec![5u8, 1, 0, 1];
    req.extend_from_slice(&PROBE_IP);
    req.extend_from_slice(&PROBE_PORT.to_be_bytes());
    let started = Instant::now();
    stream
        .write_all(&req)
        .map_err(|e| format!("socks connect write: {e}"))?;
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("socks connect reply: {e}"))?;
    if hdr[0] != 5 || hdr[1] != 0 {
        return Err(format!("socks connect failed (code {})", hdr[1]));
    }
    let skip = match hdr[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .map_err(|e| format!("socks addr len: {e}"))?;
            l[0] as usize
        }
        other => return Err(format!("socks bad atyp {other}")),
    };
    let mut rest = vec![0u8; skip + 2];
    stream
        .read_exact(&mut rest)
        .map_err(|e| format!("socks addr: {e}"))?;
    http_get_204(&mut stream)?;
    read_http_get_ok(&mut stream, &[])?;
    Ok(started.elapsed().as_millis() as i64)
}

/// Probe the sing-box mixed (HTTP proxy) endpoint with a real HTTP GET through
/// the tunnel. Used as a post-connect health check for Xray chains.
pub fn probe_via_http_proxy(proxy_port: u16, timeout: Duration) -> Result<i64, String> {
    use std::net::SocketAddr;
    let addr = SocketAddr::from(([127, 0, 0, 1], proxy_port));
    let started = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("proxy connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let connect_req = format!(
        "CONNECT 104.16.133.229:80 HTTP/1.1\r\nHost: 104.16.133.229:80\r\n\r\n"
    );
    stream
        .write_all(connect_req.as_bytes())
        .map_err(|e| format!("proxy connect write: {e}"))?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    let header_end = loop {
        let n = stream
            .read(&mut tmp)
            .map_err(|e| format!("proxy header read: {e}"))?;
        if n == 0 {
            return Err("proxy closed before CONNECT reply".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = find_header_end(&buf) {
            break p;
        }
        if buf.len() > 16384 {
            return Err("proxy header too large".into());
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200") {
        return Err(format!("proxy CONNECT rejected: {status_line}"));
    }
    http_get_204(&mut stream)?;
    read_http_get_ok(&mut stream, &buf[header_end..])?;
    Ok(started.elapsed().as_millis() as i64)
}

/// Test one share-link by starting a temporary Xray instance on an ephemeral
/// local SOCKS port and probing a real HTTP request through it. Returns ms.
pub fn probe_uri(uri: &str, timeout: Duration) -> Result<i64, String> {
    let binary = resolve_binary().ok_or_else(|| "xray binary not found".to_string())?;
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("ephemeral port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("ephemeral addr: {e}"))?
        .port();
    drop(listener);
    let cfg = build_config(uri, port, None)?;
    let dir = data_dir();
    let tmp = dir.join(format!(
        "probe-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(
        &tmp,
        serde_json::to_string(&cfg).map_err(|e| format!("probe config encode: {e}"))?,
    )
    .map_err(|e| format!("probe config write: {e}"))?;
    let mut cmd = Command::new(&binary);
    cmd.args(["run", "-c", &tmp.to_string_lossy()]);
    if let Some(parent) = binary.parent() {
        cmd.env("XRAY_LOCATION_ASSET", parent);
    }
    let mut child = match cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot start xray: {e}"));
        }
    };
    let ready_deadline = Instant::now() + Duration::from_secs(3).min(timeout);
    let mut ready = false;
    while Instant::now() < ready_deadline {
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        if socks_ready_on(port) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let result = if ready {
        probe_via_socks_port(port, timeout)
    } else {
        Err("xray did not start listening".to_string())
    };
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&tmp);
    result
}

pub struct XrayProvider {
    binary: Option<PathBuf>,
    port: u16,
    data_dir: PathBuf,
    log_path: PathBuf,
    child: Mutex<Option<Child>>,
    last_strategy: Mutex<Option<String>>,
}

impl XrayProvider {
    pub fn new() -> Self {
        Self::with_port(DEFAULT_XRAY_PORT)
    }

    pub fn with_port(port: u16) -> Self {
        let data_dir = data_dir();
        Self {
            binary: resolve_binary(),
            port,
            log_path: data_dir.join("xray.log"),
            data_dir,
            child: Mutex::new(None),
            last_strategy: Mutex::new(None),
        }
    }

    pub fn binary_available(&self) -> bool {
        self.binary.is_some()
    }

    pub fn last_strategy(&self) -> Option<String> {
        self.last_strategy.lock().unwrap().clone()
    }

    pub fn logs(&self) -> String {
        let text = crate::singbox::read_tail(&self.log_path, 48 * 1024);
        if text.trim().is_empty() {
            "no log available".into()
        } else {
            text
        }
    }

    fn config_path(&self) -> PathBuf {
        self.data_dir.join("config.json")
    }

    fn stop_inner(&self) {
        let mut guard = self.child.lock().unwrap();
        if let Some(mut child) = guard.take() {
            #[cfg(unix)]
            {
                let _ = Command::new("kill")
                    .args(["-TERM", &child.id().to_string()])
                    .output();
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    _ if Instant::now() >= deadline => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    _ => std::thread::sleep(Duration::from_millis(50)),
                }
            }
        }
    }

    pub fn start_uri(&self, uri: &str, upstream: Option<&str>) -> Result<Endpoint, String> {
        self.stop_inner();
        let binary = self
            .binary
            .clone()
            .ok_or_else(|| "xray binary not found (set XRAY_PATH or install cores/xray/bin/xray)".to_string())?;
        let _ = std::fs::create_dir_all(&self.data_dir);
        let cfg = build_config(uri, self.port, upstream)?;
        let cfg_path = self.config_path();
        std::fs::write(
            &cfg_path,
            serde_json::to_string_pretty(&cfg).map_err(|e| format!("xray config encode: {e}"))?,
        )
        .map_err(|e| format!("cannot write xray config: {e}"))?;
        let log_file = File::create(&self.log_path)
            .map_err(|e| format!("cannot create xray log: {e}"))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("cannot clone xray log: {e}"))?;
        let mut cmd = Command::new(&binary);
        cmd.args(["run", "-c", &cfg_path.to_string_lossy()]);
        if let Some(parent) = binary.parent() {
            cmd.env("XRAY_LOCATION_ASSET", parent);
        }
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("cannot spawn xray: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(READY_TIMEOUT_SECS);
        let gen = crate::engine::connect_generation();
        loop {
            if crate::engine::connect_cancelled(gen) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(crate::engine::CANCELLED_ERROR.into());
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("xray exited ({status}): {}", log_tail(&self.log_path)));
            }
            if socks_ready_on(self.port) {
                break;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "xray did not become ready: {}",
                    log_tail(&self.log_path)
                ));
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        *self.child.lock().unwrap() = Some(child);
        *self.last_strategy.lock().unwrap() = Some(format!(
            "Xray · {}",
            parse_link(uri)
                .map(|l| {
                    if l.name.is_empty() {
                        format!("{}://{}", l.scheme, l.host)
                    } else {
                        l.name
                    }
                })
                .unwrap_or_else(|_| "profile".into())
        ));
        Ok(Endpoint::Socks { port: self.port })
    }

    pub fn stop(&self) {
        self.stop_inner();
    }

    pub fn running(&self) -> bool {
        let mut guard = self.child.lock().unwrap();
        match guard.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(None) => true,
                _ => {
                    *guard = None;
                    false
                }
            },
            None => false,
        }
    }

    pub fn status_state(&self) -> &'static str {
        if self.running() {
            "connected"
        } else {
            "stopped"
        }
    }
}

impl Default for XrayProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl Provider for XrayProvider {
    fn kind(&self) -> EngineKind {
        EngineKind::Xray
    }

    fn start(&self, hop: &Hop) -> Result<Endpoint, String> {
        self.start_uri(&hop.uri, None)
    }

    fn supports_upstream(&self) -> bool {
        true
    }

    fn start_with_upstream(
        &self,
        hop: &Hop,
        upstream: Option<&str>,
    ) -> Result<Endpoint, String> {
        self.start_uri(&hop.uri, upstream)
    }

    fn stop(&self) {
        self.stop_inner();
    }

    fn running(&self) -> bool {
        XrayProvider::running(self)
    }
}

fn global_arc() -> &'static std::sync::Arc<XrayProvider> {
    static PROVIDER: OnceLock<std::sync::Arc<XrayProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| std::sync::Arc::new(XrayProvider::new()))
}

pub fn global_provider_arc() -> std::sync::Arc<XrayProvider> {
    global_arc().clone()
}

pub fn global_provider() -> &'static XrayProvider {
    global_arc().as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_vless_xhttp_config() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=mlkem768x25519plus.native.0rtt.abc&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=pubkey&sid=aa&type=xhttp&mode=auto&host=www.cloudflare.com&path=%2Fx#Test";
        let cfg = build_config(uri, 18196, None).unwrap();
        let out = &cfg["outbounds"][0];
        assert_eq!(out["protocol"], "vless");
        assert_eq!(out["settings"]["address"], "example.com");
        assert_eq!(out["settings"]["port"], 443);
        assert_eq!(out["settings"]["encryption"], "mlkem768x25519plus.native.0rtt.abc");
        assert_eq!(out["streamSettings"]["network"], "xhttp");
        assert_eq!(out["streamSettings"]["security"], "reality");
        assert_eq!(out["streamSettings"]["xhttpSettings"]["path"], "/x");
    }

    #[test]
    fn builds_vless_ws_with_finalmask_and_dial_mode() {
        let fm = r#"{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["0","104","1"],"delays":["0"],"maxSplit":"0"}}]}"#;
        let encoded: String = fm
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect();
        let uri = format!(
            "vless://11111111-2222-3333-4444-555555555555@188.114.99.0:443?security=tls&type=ws&host=example.com&path=%2Fws&sni=example.com&fp=unsafe&cs=TLS_AES_256_GCM_SHA384&dialMode=oob.0%2C0&fm={encoded}#T"
        );
        let cfg = build_config(&uri, 18196, None).unwrap();
        let st = &cfg["outbounds"][0]["streamSettings"];
        assert_eq!(st["network"], "ws");
        assert_eq!(st["tlsSettings"]["fingerprint"], "unsafe");
        assert_eq!(st["tlsSettings"]["cipherSuites"], "TLS_AES_256_GCM_SHA384");
        assert_eq!(st["sockopt"]["dialMode"], "oob.0,0");
        assert!(st["finalmask"]["tcp"].is_array());
    }

    #[test]
    fn builds_shadowsocks_legacy_chacha_config() {
        let uri = "ss://Y2hhY2hhMjAtcG9seTEzMDU6azFkQk9tT0I0b3FpN1VtcDM3YTFiUQ==@82.38.31.189:8080#Legacy";
        let cfg = build_config(uri, 18196, None).unwrap();
        let out = &cfg["outbounds"][0];
        assert_eq!(out["protocol"], "shadowsocks");
        assert_eq!(out["settings"]["method"], "chacha20-poly1305");
        assert_eq!(out["settings"]["password"], "k1dBOmOB4oqi7Ump37a1bQ");
    }

    #[test]
    fn wires_upstream_dialer_proxy() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=ws&path=%2F#T";
        let cfg = build_config(uri, 18196, Some("socks5://127.0.0.1:1819")).unwrap();
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["outbounds"][1]["protocol"], "socks");
        assert_eq!(cfg["outbounds"][1]["settings"]["port"], 1819);
        assert_eq!(
            cfg["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"],
            "xray-upstream"
        );
    }
}
