//! sing-box engine (Phase 1).
//!
//! Responsibilities:
//! - turn a share-link [`Profile`] into a sing-box client config
//! - locate / spawn / stop the `sing-box` binary as a child process
//! - report status and traffic stats via the Clash API
//!
//! Modes:
//! - [`Mode::Proxy`] — mixed SOCKS/HTTP inbound on localhost (no privileges needed)
//! - [`Mode::Tun`] — TUN inbound; needs the privileged linux-daemon (Phase 1b),
//!   so `start` in Tun mode returns a clear error for now. Config generation
//!   for TUN is implemented and validated by the tests.

use serde::Serialize;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::engine::{Engine, EngineKind, EngineStatus, Stats};
use crate::profile::{parse_link, ParsedLink, Profile};

pub const DEFAULT_MIXED_PORT: u16 = 18080;
pub const DEFAULT_CLASH_PORT: u16 = 9090;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Proxy,
    Tun,
}

impl Mode {
    pub fn from_str(s: &str) -> Mode {
        match s {
            "tun" => Mode::Tun,
            _ => Mode::Proxy,
        }
    }
}

// ---------------------------------------------------------------------------
// Config generation
// ---------------------------------------------------------------------------

fn tls_block(link: &ParsedLink, security: &str) -> Option<serde_json::Value> {
    if security == "none" || security == "" {
        return None;
    }
    let server_name = link
        .q("sni")
        .map(|s| s.to_string())
        .unwrap_or_else(|| link.host.clone());
    let mut tls = serde_json::json!({
        "enabled": true,
        "server_name": server_name,
    });
    if let Some(fp) = link.q("fp").filter(|s| !s.is_empty()) {
        tls["utls"] = serde_json::json!({"enabled": true, "fingerprint": fp});
    } else if security == "reality" {
        // sing-box requires a uTLS fingerprint for REALITY links.
        tls["utls"] = serde_json::json!({"enabled": true, "fingerprint": "chrome"});
    }
    if security == "reality" {
        tls["reality"] = serde_json::json!({
            "enabled": true,
            "public_key": link.q("pbk").unwrap_or(""),
            "short_id": link.q("sid").unwrap_or(""),
        });
    }
    if link.q("allowInsecure").map(|v| v == "1").unwrap_or(false) {
        tls["insecure"] = serde_json::Value::Bool(true);
    }
    Some(tls)
}

fn ws_transport(link: &ParsedLink) -> Option<serde_json::Value> {
    if link.q("type").unwrap_or("tcp") != "ws" && link.q("network").unwrap_or("tcp") != "ws" {
        return None;
    }
    let mut t = serde_json::json!({
        "type": "ws",
        "path": link.q("path").unwrap_or("/"),
    });
    if let Some(host) = link.q("host").filter(|s| !s.is_empty()) {
        t["headers"] = serde_json::json!({"Host": host});
    }
    Some(t)
}

fn build_outbound(link: &ParsedLink) -> Result<serde_json::Value, String> {
    let mut out = serde_json::json!({
        "type": link.scheme,
        "tag": "proxy",
        "server": link.host,
        "server_port": link.port,
    });

    match link.scheme.as_str() {
        "vless" => {
            // The bundled sing-box has no XHTTP transport and no VLESS
            // encryption (ML-KEM): both are Xray-only features. Fail with a
            // clear reason instead of starting a tunnel that cannot carry
            // traffic.
            let ty = link.q("type").unwrap_or("");
            if ty == "xhttp" || ty == "splithttp" {
                return Err(
                    "VLESS XHTTP is not supported by sing-box (Xray-only feature)".into(),
                );
            }
            if let Some(enc) = link.q("encryption") {
                if !enc.is_empty() && enc != "none" {
                    return Err(
                        "VLESS encryption (ML-KEM) is not supported by sing-box (Xray-only feature)".into(),
                    );
                }
            }
            out["uuid"] = serde_json::json!(link.username);
            if let Some(flow) = link.q("flow").filter(|f| !f.is_empty() && *f != "none") {
                out["flow"] = serde_json::json!(flow);
            }
            let security = link.q("security").unwrap_or("none");
            if let Some(tls) = tls_block(link, security) {
                out["tls"] = tls;
            }
            if let Some(t) = ws_transport(link) {
                out["transport"] = t;
            }
        }
        "vmess" => {
            let v = link
                .vmess_json
                .clone()
                .ok_or("vmess link missing decoded payload")?;
            out["type"] = serde_json::json!("vmess");
            out["uuid"] = serde_json::json!(link.username);
            out["alter_id"] = v.get("aid").and_then(|a| a.as_str()).and_then(|s| s.parse::<i64>().ok()).map(|n| serde_json::json!(n)).unwrap_or_else(|| serde_json::json!(0));
            out["security"] = serde_json::json!("auto");
            let tls_on = v.get("tls").and_then(|t| t.as_str()) == Some("tls");
            if tls_on {
                let sni = v.get("sni").and_then(|s| s.as_str()).unwrap_or(&link.host);
                out["tls"] = serde_json::json!({"enabled": true, "server_name": sni});
            }
            if v.get("net").and_then(|n| n.as_str()) == Some("ws") {
                let mut t = serde_json::json!({
                    "type": "ws",
                    "path": v.get("path").and_then(|p| p.as_str()).unwrap_or("/"),
                });
                let host = v.get("host").and_then(|h| h.as_str()).unwrap_or("");
                if !host.is_empty() {
                    t["headers"] = serde_json::json!({"Host": host});
                }
                out["transport"] = t;
            }
            // vmess JSON carries its own add/port; they win over URL parts.
            out["server"] = serde_json::json!(link.host);
            out["server_port"] = serde_json::json!(link.port);
        }
        "trojan" => {
            out["password"] = serde_json::json!(if !link.password.is_empty() {
                link.password.clone()
            } else {
                link.username.clone()
            });
            let security = link.q("security").unwrap_or("tls");
            if let Some(mut tls) = tls_block(link, security) {
                // Trojan links usually carry sni explicitly; tls_block already handled it.
                if let Some(t) = ws_transport(link) {
                    out["transport"] = t;
                }
                out["tls"] = std::mem::take(&mut tls);
            }
        }
        "hysteria2" | "hy2" => {
            out["type"] = serde_json::json!("hysteria2");
            out["password"] = serde_json::json!(if !link.password.is_empty() {
                link.password.clone()
            } else {
                link.username.clone()
            });
            let mut tls = tls_block(link, "tls").unwrap_or_else(|| {
                serde_json::json!({"enabled": true, "server_name": link.host})
            });
            if link.q("insecure").map(|v| v == "1").unwrap_or(false) {
                tls["insecure"] = serde_json::Value::Bool(true);
            }
            out["tls"] = tls;
            if let Some(obfs_pw) = link.q("obfs-password").filter(|s| !s.is_empty()) {
                out["obfs"] = serde_json::json!({"type": "salamander", "password": obfs_pw});
            }
        }
        "tuic" => {
            out["uuid"] = serde_json::json!(link.username);
            out["password"] = serde_json::json!(link.password);
            out["congestion_control"] = serde_json::json!(link.q("congestion_control").unwrap_or("bbr"));
            let mut tls = tls_block(link, "tls")
                .unwrap_or_else(|| serde_json::json!({"enabled": true, "server_name": link.host}));
            tls["alpn"] = serde_json::json!(["h3"]);
            out["tls"] = tls;
        }
        "ss" => {
            out["type"] = serde_json::json!("shadowsocks");
            let (method, password) = ss_credentials(link)?;
            out["method"] = serde_json::json!(method);
            out["password"] = serde_json::json!(password);
        }
        other => {
            return Err(format!(
                "scheme '{other}' is not supported by the sing-box engine yet"
            ))
        }
    }
    Ok(out)
}

pub(crate) fn ss_credentials(link: &ParsedLink) -> Result<(String, String), String> {
    use base64::Engine as _;
    // Form 1: ss://method:password@host (username=method, password set)
    if !link.password.is_empty() && !link.username.is_empty() {
        return Ok((link.username.clone(), link.password.clone()));
    }
    // Form 2: ss://base64(method:password)@host (username is base64 blob).
    // Subscriptions often omit base64 padding and/or use the URL-safe
    // alphabet, so normalize both before decoding.
    let normalized: String = link
        .username
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let normalized = normalized.trim_end_matches('=');
    let decoded = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(normalized.as_bytes())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(normalized.as_bytes()))
        .map_err(|e| format!("shadowsocks userinfo is not valid base64: {e}"))?;
    let text = String::from_utf8(decoded).map_err(|_| "shadowsocks userinfo is not UTF-8".to_string())?;
    let (m, p) = text
        .split_once(':')
        .ok_or("shadowsocks userinfo must be method:password")?;
    Ok((m.to_string(), p.to_string()))
}

/// Build a complete sing-box client config for `profile`.
/// Assemble a full sing-box config from ready-made outbounds.
///
/// Used both for single-profile configs and for chained configs
/// (see `crate::chain`), where outbounds carry `detour` links.
pub fn assemble_config(
    mut outbounds: Vec<serde_json::Value>,
    final_tag: &str,
    mode: Mode,
    mixed_port: u16,
    clash_port: u16,
) -> serde_json::Value {
    let mut inbounds = vec![serde_json::json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": mixed_port,
    })];
    let settings = crate::settings::snapshot();
    if mode == Mode::Tun {
        let mut tun = serde_json::json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "singtun0",
            "address": ["172.19.0.1/30"],
            "auto_route": true,
            "strict_route": true,
            "stack": settings.tun_stack,
        });
        if settings.tun_mtu > 0 {
            tun["mtu"] = serde_json::json!(settings.tun_mtu);
        }
        inbounds.push(tun);
    }
    outbounds.push(serde_json::json!({"type": "direct", "tag": "direct"}));
    let final_is_socks = outbounds.iter().any(|o| {
        o.get("tag").and_then(|v| v.as_str()) == Some(final_tag)
            && o.get("type").and_then(|v| v.as_str()) == Some("socks")
    });
    let mut config = serde_json::json!({
        "log": {"level": "info", "timestamp": true},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"final": final_tag, "auto_detect_interface": true},
        "experimental": {
            "clash_api": {"external_controller": format!("127.0.0.1:{clash_port}")}
        }
    });
    if mode == Mode::Tun {
        // In TUN mode sing-box hijacks the system's DNS packets. Without an
        // explicit DNS config it would answer them via the local resolver,
        // which on a censored network means poisoned answers (e.g. YouTube
        // resolving to 10.10.34.35). Route DNS through DoH over the tunnel's
        // final outbound instead.
        let remote = remote_doh_server(&settings.dns_server, final_tag);
        config["dns"] = serde_json::json!({
            "servers": [
                {"type": "local", "tag": "local"},
                remote,
            ],
            "final": "remote",
            "strategy": "prefer_ipv4",
        });
        if let Some(route) = config["route"].as_object_mut() {
            // Outbound server hostnames (if any) bootstrap via the local
            // resolver; client queries still go to `final` (remote DoH).
            route.insert(
                "default_domain_resolver".into(),
                serde_json::json!("local"),
            );
            // A blanket sniff rewrites upstream destinations from IP to the
            // sniffed hostname, breaking SOCKS final outbounds (Aether /
            // Psiphon) and their DNS handling. Keep full sniffing opt-in, skip
            // it for SOCKS finals, and sniff only DNS on port 53 so
            // hijack-dns catches system resolver queries even when the
            // sniffing toggle is off.
            let mut rules = Vec::new();
            if settings.sniffing && !final_is_socks {
                rules.push(serde_json::json!({"action": "sniff"}));
            }
            rules.push(serde_json::json!({"port": 53, "action": "sniff"}));
            rules.push(serde_json::json!({"protocol": "dns", "action": "hijack-dns"}));
            route.insert("rules".into(), serde_json::json!(rules));
        }
    } else if !settings.dns_server.is_empty() {
        let url = settings.dns_server.clone();
        config["dns"] = serde_json::json!({
            "servers": [{"type": "https", "tag": "remote", "server": url}],
            "final": "remote",
        });
    }
    config
}

/// Build a sing-box DoH server entry that dials through `final_tag`.
/// `raw` may be empty (Cloudflare 1.1.1.1), a host, or a full URL.
fn remote_doh_server(raw: &str, final_tag: &str) -> serde_json::Value {
    let raw = raw.trim();
    let url = if raw.is_empty() {
        "https://1.1.1.1/dns-query".to_string()
    } else if raw.contains("://") {
        raw.to_string()
    } else if raw.contains('/') {
        format!("https://{raw}")
    } else {
        format!("https://{raw}/dns-query")
    };
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(&url);
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/dns-query".to_string()),
    };
    let (host, port) = if authority.starts_with('[') {
        match authority.split_once(']') {
            Some((h, tail)) => (
                format!("{h}]"),
                tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()),
            ),
            None => (authority.to_string(), None),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => match p.parse::<u16>() {
                Ok(port) => (h.to_string(), Some(port)),
                Err(_) => (authority.to_string(), None),
            },
            None => (authority.to_string(), None),
        }
    };
    let bare_host = host.trim_matches(|c| c == '[' || c == ']');
    let is_ip = bare_host.parse::<std::net::IpAddr>().is_ok();
    let server_name = if bare_host == "1.1.1.1" {
        "cloudflare-dns.com".to_string()
    } else {
        bare_host.to_string()
    };
    let mut server = serde_json::json!({
        "type": "https",
        "tag": "remote",
        "server": bare_host,
        "server_port": port.unwrap_or(443),
        "path": path,
        "detour": final_tag,
        "tls": {"enabled": true, "server_name": server_name},
    });
    if !is_ip {
        // Bootstrap the DoH hostname via the local resolver.
        server["domain_resolver"] = serde_json::json!("local");
    }
    server
}

/// Build one outbound (tag `proxy`) from a raw share link.
pub fn build_outbound_from_uri(uri: &str) -> Result<serde_json::Value, String> {
    let link = parse_link(uri)?;
    build_outbound(&link)
}

pub fn build_config(
    profile: &Profile,
    mode: Mode,
    mixed_port: u16,
    clash_port: u16,
) -> Result<serde_json::Value, String> {
    let outbound = build_outbound_from_uri(&profile.uri)?;
    Ok(assemble_config(
        vec![outbound],
        "proxy",
        mode,
        mixed_port,
        clash_port,
    ))
}

// ---------------------------------------------------------------------------
// Binary resolution
// ---------------------------------------------------------------------------

/// Find the sing-box binary: `$SING_BOX_PATH`, then `cores/sing-box/bin`
/// walking up from the cwd, then `$PATH`.
pub fn resolve_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("SING_BOX_PATH") {
        let pb = PathBuf::from(&p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    // System install (root-owned) first: the privileged daemon cannot
    // traverse a 0750 home directory to exec dev copies.
    let engine_dir = "sing-box";
    if let Ok(cores) = std::env::var("MULTIVPN_CORES_DIR") {
        let candidate = Path::new(&cores).join(engine_dir).join("bin").join("sing-box");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    for base_dir in ["/usr/local/lib/multivpn/cores", "/opt/multivpn/cores"] {
        let candidate = Path::new(base_dir).join(engine_dir).join("bin").join("sing-box");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let mut dir = std::env::current_dir().ok();
    for _ in 0..6 {
        let Some(d) = dir else { break };
        let candidate = d.join("cores/sing-box/bin/sing-box");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    if let Ok(path) = std::env::var("PATH") {
        for part in path.split(':') {
            let candidate = Path::new(part).join("sing-box");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Engine (child process lifecycle)
// ---------------------------------------------------------------------------

pub struct SingBoxEngine {
    binary: Option<PathBuf>,
    override_ports: Option<(u16, u16)>,
    workdir: PathBuf,
    config_path: PathBuf,
    log_path: PathBuf,
    child: Mutex<Option<Child>>,
    cached_status: Mutex<EngineStatus>,
    started_at: Mutex<Option<Instant>>,
    daemon_owned: Mutex<bool>,
    last_fallback: Mutex<Option<String>>,
}

impl SingBoxEngine {
    pub fn new() -> Self {
        let workdir = std::env::temp_dir().join("multivpn-singbox");
        let _ = std::fs::create_dir_all(&workdir);
        Self {
            binary: resolve_binary(),
            override_ports: None,
            config_path: workdir.join("config.json"),
            log_path: workdir.join("sing-box.log"),
            workdir,
            child: Mutex::new(None),
            cached_status: Mutex::new(EngineStatus::Stopped),
            started_at: Mutex::new(None),
            daemon_owned: Mutex::new(false),
            last_fallback: Mutex::new(None),
        }
    }

    pub fn with_ports(mixed_port: u16, clash_port: u16) -> Self {
        let mut e = Self::new();
        e.override_ports = Some((mixed_port, clash_port));
        e
    }

    /// Like `with_ports`, but isolates config/log/workdir so a helper instance
    /// can run alongside the main sing-box engine.
    pub fn with_ports_and_workdir(mixed_port: u16, clash_port: u16, name: &str) -> Self {
        let mut e = Self::with_ports(mixed_port, clash_port);
        let workdir = std::env::temp_dir().join(format!("multivpn-singbox-{name}"));
        let _ = std::fs::create_dir_all(&workdir);
        e.config_path = workdir.join("config.json");
        e.log_path = workdir.join("sing-box.log");
        e.workdir = workdir;
        e
    }

    fn effective_ports(&self) -> (u16, u16) {
        if let Some(ports) = self.override_ports {
            ports
        } else {
            let s = crate::settings::snapshot();
            (s.mixed_port, s.clash_port)
        }
    }

    pub fn binary_available(&self) -> bool {
        self.binary.is_some()
    }

    pub fn is_running(&self) -> bool {
        let mut guard = self.child.lock().unwrap();
        match guard.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(None) => true,
                Ok(Some(_)) => {
                    *guard = None;
                    false
                }
                Err(_) => false,
            },
            None => false,
        }
    }

    /// Write the config for `profile` and validate it with `sing-box check`.
    pub fn check_config(&self, profile: &Profile, mode: Mode) -> Result<(), String> {
        let (mixed_port, clash_port) = self.effective_ports();
        let config = build_config(profile, mode, mixed_port, clash_port)?;
        self.check_config_value(&config)
    }

    /// Validate an already-built sing-box config value with `sing-box check`.
    pub fn check_config_value(&self, config: &serde_json::Value) -> Result<(), String> {
        let binary = self
            .binary
            .as_ref()
            .ok_or("sing-box binary not found (set SING_BOX_PATH or place it in cores/sing-box/bin/)")?;
        let tmp = self.workdir.join("check-config.json");
        std::fs::write(&tmp, config.to_string())
            .map_err(|e| format!("cannot write temp config: {e}"))?;
        let out = Command::new(binary)
            .args(["check", "-c"])
            .arg(&tmp)
            .arg("-D")
            .arg(&self.workdir)
            .output()
            .map_err(|e| format!("cannot run sing-box check: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "sing-box check failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    pub fn start(&self, profile: &Profile, mode: Mode) -> Result<(), String> {
        let (mixed_port, clash_port) = self.effective_ports();
        let config = build_config(profile, mode, mixed_port, clash_port)?;
        self.start_with_config(config, mode)
    }

    /// Start sing-box with an already-built config (single or chained).
    pub fn start_with_config(
        &self,
        config: serde_json::Value,
        mode: Mode,
    ) -> Result<(), String> {
        *self.last_fallback.lock().unwrap() = None;
        if mode == Mode::Tun {
            match self.start_via_daemon(config.clone()) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if e.contains("unreachable") {
                        // No privileged daemon: fall back to Proxy mode instead
                        // of failing the whole connection.
                        let mut proxy_cfg = config;
                        if let Some(inbounds) =
                            proxy_cfg.get_mut("inbounds").and_then(|v| v.as_array_mut())
                        {
                            inbounds.retain(|i| {
                                i.get("type").and_then(|t| t.as_str()) != Some("tun")
                            });
                        }
                        *self.last_fallback.lock().unwrap() =
                            Some("tun-daemon-unreachable".into());
                        return self.start_with_config_inner(proxy_cfg);
                    }
                    return Err(e);
                }
            }
        }
        self.start_with_config_inner(config)
    }

    fn start_with_config_inner(&self, config: serde_json::Value) -> Result<(), String> {
        let binary = self
            .binary
            .as_ref()
            .ok_or("sing-box binary not found (set SING_BOX_PATH or place it in cores/sing-box/bin/)")?
            .clone();
        self.stop_child();

        std::fs::write(&self.config_path, config.to_string())
            .map_err(|e| format!("cannot write config: {e}"))?;

        let log_file = File::create(&self.log_path)
            .map_err(|e| format!("cannot create log file: {e}"))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("cannot clone log handle: {e}"))?;
        let mut child = Command::new(&binary)
            .args(["run", "-c"])
            .arg(&self.config_path)
            .arg("-D")
            .arg(&self.workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("cannot spawn sing-box: {e}"))?;

        // Wait until the Clash API answers (engine is up) or the process dies.
        let deadline = Instant::now() + Duration::from_secs(8);
        let gen = crate::engine::connect_generation();
        loop {
            if crate::engine::connect_cancelled(gen) {
                let _ = child.kill();
                *self.cached_status.lock().unwrap() = EngineStatus::Stopped;
                return Err(crate::engine::CANCELLED_ERROR.into());
            }
            if let Ok(Some(status)) = child.try_wait() {
                let reason = self.log_tail();
                *self.cached_status.lock().unwrap() =
                    EngineStatus::Failed { reason: reason.clone() };
                return Err(format!("sing-box exited ({status}): {reason}"));
            }
            if self.clash_version().is_some() {
                break;
            }
            if Instant::now() > deadline {
                let reason = self.log_tail();
                let _ = child.kill();
                *self.cached_status.lock().unwrap() =
                    EngineStatus::Failed { reason: reason.clone() };
                return Err(format!("sing-box did not become ready: {reason}"));
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        *self.child.lock().unwrap() = Some(child);
        *self.cached_status.lock().unwrap() = EngineStatus::Connected;
        *self.started_at.lock().unwrap() = Some(Instant::now());
        Ok(())
    }

    /// Send one JSON-line request to the privileged linux-daemon.
    pub(crate) fn daemon_call(req: &serde_json::Value) -> Result<serde_json::Value, String> {
        Self::daemon_call_timeout(req, Duration::from_secs(5))
    }

    pub(crate) fn daemon_call_timeout(
        req: &serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value, String> {
        use std::io::{BufRead, BufReader};
        let sock = std::env::var("MULTIVPN_DAEMON_SOCK")
            .unwrap_or_else(|_| "/run/multivpn/multivpn.sock".to_string());
        let mut stream = std::os::unix::net::UnixStream::connect(&sock)
            .map_err(|e| format!("linux-daemon unreachable at {sock}: {e} (is multivpn-daemon running?)"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        writeln!(stream, "{req}").map_err(|e| format!("daemon write: {e}"))?;
        let mut line = String::new();
        BufReader::new(stream)
            .read_line(&mut line)
            .map_err(|e| format!("daemon read: {e}"))?;
        serde_json::from_str(line.trim()).map_err(|e| format!("daemon response: {e}"))
    }

    fn start_via_daemon(&self, config: serde_json::Value) -> Result<(), String> {
        let binary = self
            .binary
            .as_ref()
            .ok_or("sing-box binary not found (set SING_BOX_PATH or place it in cores/sing-box/bin/)")?
            .clone();
        std::fs::write(&self.config_path, config.to_string())
            .map_err(|e| format!("cannot write config: {e}"))?;
        let kill_switch = crate::settings::snapshot().kill_switch;
        let req = serde_json::json!({
            "cmd": "start",
            "binary": binary.to_string_lossy(),
            "config": self.config_path.to_string_lossy(),
            "workdir": self.workdir.to_string_lossy(),
            "kill_switch": kill_switch,
        });
        let resp = match Self::daemon_call(&req) {
            Ok(r) => r,
            Err(e) => return Err(e),
        };
        if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            // A failed start may still have applied the kill-switch; clear it.
            let _ = Self::daemon_call(&serde_json::json!({"cmd": "stop"}));
            return Err(format!(
                "linux-daemon refused TUN start: {}",
                resp.get("error").and_then(|e| e.as_str()).unwrap_or("unknown error")
            ));
        }
        // Poll the Clash API (served by the daemon-spawned sing-box).
        let deadline = Instant::now() + Duration::from_secs(8);
        let gen = crate::engine::connect_generation();
        loop {
            if crate::engine::connect_cancelled(gen) {
                let _ = Self::daemon_call(&serde_json::json!({"cmd": "stop"}));
                return Err(crate::engine::CANCELLED_ERROR.into());
            }
            if self.clash_version().is_some() {
                break;
            }
            if Instant::now() > deadline {
                // Never leave the machine without network if the tunnel died.
                let _ = Self::daemon_call(&serde_json::json!({"cmd": "stop"}));
                return Err("sing-box (via daemon) did not become ready".into());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        *self.daemon_owned.lock().unwrap() = true;
        *self.cached_status.lock().unwrap() = EngineStatus::Connected;
        *self.started_at.lock().unwrap() = Some(Instant::now());
        Ok(())
    }

    fn daemon_running(&self) -> bool {
        Self::daemon_call(&serde_json::json!({"cmd": "status"}))
            .map(|v| v.get("running").and_then(|r| r.as_bool()).unwrap_or(false))
            .unwrap_or(false)
    }

    pub fn stop(&self) {
        if *self.daemon_owned.lock().unwrap() || self.daemon_running() {
            let _ = Self::daemon_call(&serde_json::json!({"cmd": "stop"}));
            *self.daemon_owned.lock().unwrap() = false;
        }
        self.stop_child();
        *self.cached_status.lock().unwrap() = EngineStatus::Stopped;
        *self.started_at.lock().unwrap() = None;
    }

    fn stop_child(&self) {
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
                    _ if Instant::now() > deadline => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    _ => std::thread::sleep(Duration::from_millis(100)),
                }
            }
        }
    }

    fn log_tail(&self) -> String {
        let text = read_tail(&self.log_path, 16 * 1024);
        let tail: Vec<&str> = text.lines().rev().take(3).collect();
        let mut joined = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
        if joined.len() > 300 {
            joined.truncate(300);
        }
        if joined.is_empty() {
            "no log output".into()
        } else {
            joined
        }
    }

    fn clash_get(&self, path: &str) -> Option<serde_json::Value> {
        let (_, clash_port) = self.effective_ports();
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], clash_port));
        let mut stream =
            TcpStream::connect_timeout(&addr, Duration::from_millis(250)).ok()?;
        let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
        let _ = stream.set_read_timeout(Some(Duration::from_millis(450)));
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).ok()?;
        let mut buf = String::new();
        stream.read_to_string(&mut buf).ok()?;
        let body = buf.split("\r\n\r\n").nth(1)?;
        serde_json::from_str(body).ok()
    }

    fn clash_version(&self) -> Option<serde_json::Value> {
        self.clash_get("/version")
    }

    pub fn stats(&self) -> Stats {
        let uptime = self
            .started_at
            .lock()
            .unwrap()
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);
        let mut stats = Stats {
            uptime_secs: uptime,
            ..Stats::default()
        };
        if self.is_running() || *self.daemon_owned.lock().unwrap() {
            if let Some(v) = self.clash_get("/connections") {
                stats.download_bytes_unused(&v);
            }
        }
        stats
    }
}

/// Last `max_bytes` of a log file, read with a seek so a huge log cannot
/// stall a status poll (the old code loaded the whole file).
pub(crate) fn read_tail(path: &Path, max_bytes: u64) -> String {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return String::new(),
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if len > max_bytes && file.seek(SeekFrom::Start(len - max_bytes)).is_err() {
        return String::new();
    }
    let mut buf = Vec::with_capacity(max_bytes.min(len) as usize);
    if file.take(max_bytes).read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    if len > max_bytes {
        // We cut mid-line: drop the partial first line.
        match text.find('\n') {
            Some(idx) => text[idx + 1..].to_string(),
            None => text,
        }
    } else {
        text
    }
}

trait StatsExt {
    fn download_bytes_unused(&mut self, _v: &serde_json::Value);
}
impl StatsExt for Stats {
    fn download_bytes_unused(&mut self, v: &serde_json::Value) {
        self.down_bytes = v.get("downloadTotal").and_then(|n| n.as_u64()).unwrap_or(0);
        self.up_bytes = v.get("uploadTotal").and_then(|n| n.as_u64()).unwrap_or(0);
    }
}

impl Default for SingBoxEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine for SingBoxEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn status(&self) -> EngineStatus {
        if *self.daemon_owned.lock().unwrap() {
            if self.daemon_running() {
                return EngineStatus::Connected;
            }
            *self.daemon_owned.lock().unwrap() = false;
            *self.cached_status.lock().unwrap() = EngineStatus::Stopped;
            return EngineStatus::Stopped;
        }
        if self.is_running() {
            EngineStatus::Connected
        } else if self.daemon_running() {
            *self.daemon_owned.lock().unwrap() = true;
            EngineStatus::Connected
        } else {
            self.cached_status.lock().unwrap().clone()
        }
    }
}

/// Free-function facade so other modules (lantern provider) can talk to
/// the privileged linux-daemon without importing the engine type.
pub(crate) fn daemon_call(req: &serde_json::Value) -> Result<serde_json::Value, String> {
    SingBoxEngine::daemon_call(req)
}

pub(crate) fn daemon_call_timeout(
    req: &serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    SingBoxEngine::daemon_call_timeout(req, timeout)
}

impl SingBoxEngine {
    /// Take the fallback reason recorded by the last start (if any).
    pub fn take_fallback(&self) -> Option<String> {
        self.last_fallback.lock().unwrap().take()
    }
}

/// Process-wide engine used by the FFI bridge.
pub fn global_engine() -> &'static SingBoxEngine {
    static ENGINE: OnceLock<SingBoxEngine> = OnceLock::new();
    ENGINE.get_or_init(SingBoxEngine::new)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse_uri;

    fn profile(uri: &str) -> Profile {
        parse_uri(uri).unwrap()
    }

    #[test]
    fn builds_shadowsocks_with_unpadded_and_urlsafe_userinfo() {
        // aes-256-gcm:ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4= (unpadded userinfo)
        let p = profile(
            "ss://YWVzLTI1Ni1nY206WlJwZ2FCZUd4dEVOSVhndmhwa1pCS3o5R25XUlMyZFljeDlPK2EyaXdOND0@89.222.112.206:19999#%40flyv2ray",
        );
        let link = parse_link(&p.uri).unwrap();
        let (m, pw) = ss_credentials(&link).unwrap();
        assert_eq!(m, "aes-256-gcm");
        assert_eq!(pw, "ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=");
        let out = build_outbound(&link).unwrap();
        assert_eq!(out["type"], "shadowsocks");
        assert_eq!(out["method"], "aes-256-gcm");
    }

    #[test]
    fn builds_vless_reality_config() {
        let p = profile("vless://11111111-2222-3333-4444-555555555555@nw.example.com:443?security=reality&pbk=PUBKEY&sid=ab12&fp=chrome&flow=xtls-rprx-vision#NW");
        let cfg = build_config(&p, Mode::Proxy, 18080, 9090).unwrap();
        let out = &cfg["outbounds"][0];
        assert_eq!(out["type"], "vless");
        assert_eq!(out["server"], "nw.example.com");
        assert_eq!(out["flow"], "xtls-rprx-vision");
        assert_eq!(out["tls"]["reality"]["public_key"], "PUBKEY");
        assert_eq!(out["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 18080);
        assert_eq!(cfg["route"]["final"], "proxy");
    }

    #[test]
    fn rejects_xhttp_and_vless_encryption() {
        let p = profile(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=PUBKEY&type=xhttp#X",
        );
        let err = build_config(&p, Mode::Proxy, 18080, 9090).unwrap_err();
        assert!(err.contains("XHTTP"), "got: {err}");
        let p = profile(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=PUBKEY&encryption=mlkem768x25519plus.native.0rtt.abc#X",
        );
        let err = build_config(&p, Mode::Proxy, 18080, 9090).unwrap_err();
        assert!(err.contains("encryption"), "got: {err}");
    }

    #[test]
    fn builds_hysteria2_config() {
        let p = profile("hysteria2://secret@de.example.com:8443#DE");
        let cfg = build_config(&p, Mode::Proxy, 18080, 9090).unwrap();
        let out = &cfg["outbounds"][0];
        assert_eq!(out["type"], "hysteria2");
        assert_eq!(out["password"], "secret");
        assert_eq!(out["tls"]["enabled"], true);
    }

    #[test]
    fn tun_mode_adds_tun_inbound() {
        let p = profile("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#X");
        let cfg = build_config(&p, Mode::Tun, 18080, 9090).unwrap();
        assert!(cfg["inbounds"].as_array().unwrap().iter().any(|i| i["type"] == "tun"));
        // DNS must detour through the tunnel's final outbound, not local.
        assert_eq!(cfg["dns"]["final"], "remote");
        let remote = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "remote")
            .unwrap();
        assert_eq!(remote["type"], "https");
        assert_eq!(remote["detour"], "proxy");
        assert_eq!(remote["server"], "1.1.1.1");
        assert_eq!(remote["tls"]["server_name"], "cloudflare-dns.com");
        assert_eq!(cfg["route"]["default_domain_resolver"], "local");
    }

    #[test]
    fn remote_doh_server_parses_custom_url() {
        let s = remote_doh_server("https://dns.google/dns-query", "hop1-sing-box");
        assert_eq!(s["server"], "dns.google");
        assert_eq!(s["server_port"], 443);
        assert_eq!(s["path"], "/dns-query");
        assert_eq!(s["detour"], "hop1-sing-box");
        assert_eq!(s["domain_resolver"], "local");
        let s = remote_doh_server("9.9.9.9:8443/custom", "proxy");
        assert_eq!(s["server"], "9.9.9.9");
        assert_eq!(s["server_port"], 8443);
        assert_eq!(s["path"], "/custom");
        assert!(s.get("domain_resolver").is_none());
    }

    #[test]
    fn binary_check_passes_when_binary_present() {
        let engine = SingBoxEngine::new();
        if !engine.binary_available() {
            eprintln!("sing-box binary not found; skipping binary check");
            return;
        }
        let p = profile("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#X");
        engine.check_config(&p, Mode::Proxy).unwrap();
        engine.check_config(&p, Mode::Tun).unwrap();
    }

    #[test]
    fn engine_tracks_live_settings_ports() {
        let _env_guard = crate::test_env::lock();
        let dir = std::env::temp_dir().join("multivpn-sb-ports-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("MULTIVPN_DATA_DIR", &dir);
        let prev = crate::settings::snapshot();
        let engine = SingBoxEngine::new();
        let mut modified = prev.clone();
        modified.mixed_port = 19991;
        modified.clash_port = 19992;
        crate::settings::update(&modified).unwrap();
        assert_eq!(engine.effective_ports(), (19991, 19992));

        let custom = SingBoxEngine::with_ports(17001, 17002);
        assert_eq!(custom.effective_ports(), (17001, 17002));
        let _ = crate::settings::update(&prev);
        std::env::remove_var("MULTIVPN_DATA_DIR");
    }
}

// Keep EngineStatus serialization import used in all builds.
#[allow(dead_code)]
fn _assert_serializable(s: EngineStatus) -> EngineStatus {
    s
}

impl Serialize for Mode {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(match self {
            Mode::Proxy => "proxy",
            Mode::Tun => "tun",
        })
    }
}
