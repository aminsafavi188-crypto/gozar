//! Lantern provider for Linux (Owner engine).
//!
//! Lantern is not a chain hop: radiance/lanternd owns the whole tunnel stack
//! (TUN, server selection, smart routing). This provider drives the official
//! `lanternd` daemon over its IPC channel: HTTP/2 over the Unix socket
//! `/var/run/lantern/lanternd.sock` (GET /vpn/status, POST /vpn/connect,
//! /vpn/disconnect, /settings, /servers, ...).
//!
//! `lanternd` needs root to create its TUN device, so it is spawned through
//! our privileged linux-daemon. Because lanternd only authorizes root/sudoers
//! peers, IPC requests are relayed through that same root daemon
//! (`lantern_ipc`); a direct h2c fallback is used when lanternd runs as the
//! same user (dev/tests).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::chain::{Endpoint, Hop, Provider};
use crate::engine::EngineKind;
use crate::lantern_profile::LanternProfile;
use crate::profile::parse_link;

const DEFAULT_SOCKET: &str = "/var/run/lantern/lanternd.sock";
const DAEMON_LOG: &str = "/run/multivpn/lanternd.log";
const CONNECT_TIMEOUT_SECS: u64 = 120;

/// Find the lanternd binary: `$LANTERND_PATH`, then system core dirs, then
/// `cores/lantern/bin` walking up from cwd, then `$PATH`.
pub fn resolve_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("LANTERND_PATH") {
        let pb = PathBuf::from(&p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let engine_dir = "lantern";
    if let Ok(cores) = std::env::var("MULTIVPN_CORES_DIR") {
        let candidate = Path::new(&cores).join(engine_dir).join("bin").join("lanternd");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    for base_dir in ["/usr/local/lib/multivpn/cores", "/opt/multivpn/cores"] {
        let candidate = Path::new(base_dir).join(engine_dir).join("bin").join("lanternd");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let mut dir = std::env::current_dir().ok();
    for _ in 0..6 {
        let Some(d) = dir else { break };
        let candidate = d.join("cores/lantern/bin/lanternd");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    if let Ok(path) = std::env::var("PATH") {
        for part in path.split(':') {
            let candidate = Path::new(part).join("lanternd");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn socket_path() -> String {
    std::env::var("LANTERND_SOCK").unwrap_or_else(|_| DEFAULT_SOCKET.to_string())
}

fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("MULTIVPN_DATA_DIR") {
        return PathBuf::from(p).join("lantern");
    }
    crate::paths::base_dir().join("lantern")
}

fn normalize_env(env: &str) -> &'static str {
    if env == "staging" {
        "staging"
    } else {
        "prod"
    }
}

fn normalize_level(level: &str) -> &'static str {
    match level {
        "trace" => "trace",
        "debug" => "debug",
        "warn" => "warn",
        "error" => "error",
        _ => "info",
    }
}

fn decode_ipc(raw: &str) -> Result<Value, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Value::Null);
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(v);
    }
    if trimmed == "permission denied" {
        return Err(
            "lanternd denied IPC access (permission denied): update linux-daemon so it can \
             forward Lantern IPC (sudo install + restart multivpn-daemon)"
                .into(),
        );
    }
    Err(format!("lanternd: {trimmed}"))
}

/// Low-level IPC call: try the privileged daemon relay first (peer uid 0 is
/// authorized by lanternd), then fall back to a direct h2c request.
fn ipc_raw(
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout_secs: u64,
) -> Result<Value, String> {
    let body_str = body.map(|b| b.to_string());
    let req = json!({
        "cmd": "lantern_ipc",
        "method": method,
        "path": path,
        "body": body_str,
        "timeout_secs": timeout_secs,
    });
    match crate::singbox::daemon_call_timeout(&req, Duration::from_secs(timeout_secs + 5)) {
        Ok(resp) => {
            if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                let raw = resp.get("body").and_then(|v| v.as_str()).unwrap_or("");
                return decode_ipc(raw);
            }
            let err = resp
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error")
                .to_string();
            // Old daemon without lantern_ipc: fall through to a direct call.
            if !err.contains("unknown cmd") {
                return Err(err);
            }
        }
        Err(_) => {
            // Daemon unreachable (dev / unprivileged): try direct IPC.
        }
    }
    let raw = crate::lantern_h2::request(
        &socket_path(),
        method,
        path,
        body_str.as_deref(),
        timeout_secs,
    )?;
    decode_ipc(&raw)
}

fn ipc_get(path: &str) -> Result<Value, String> {
    ipc_raw("GET", path, None, 20)
}

fn ipc_post(path: &str, body: Option<&Value>, timeout_secs: u64) -> Result<Value, String> {
    ipc_raw("POST", path, body, timeout_secs)
}

fn read_tail(path: &Path, max_bytes: u64) -> String {
    let Ok(mut f) = File::open(path) else {
        return String::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        if let Some(pos) = text.find('\n') {
            text = text[pos + 1..].to_string();
        }
    }
    text
}

pub struct LanternProvider {
    binary: Option<PathBuf>,
    data_dir: PathBuf,
    log_path: PathBuf,
    child: Mutex<Option<Child>>,
    spawned: Mutex<bool>,
    spawn_opts: Mutex<(String, String)>,
    active_profile: Mutex<Option<String>>,
    since: Mutex<Option<Instant>>,
}

impl LanternProvider {
    pub fn new() -> Self {
        let data_dir = data_dir();
        let _ = std::fs::create_dir_all(&data_dir);
        let log_path = data_dir.join("lanternd.log");
        Self {
            binary: resolve_binary(),
            data_dir,
            log_path,
            child: Mutex::new(None),
            spawned: Mutex::new(false),
            spawn_opts: Mutex::new(("prod".into(), "info".into())),
            active_profile: Mutex::new(None),
            since: Mutex::new(None),
        }
    }

    pub fn binary_available(&self) -> bool {
        self.binary.is_some()
    }

    /// Current VPN status string from lanternd ("connected", "disconnected", ...)
    pub fn vpn_status(&self) -> Option<String> {
        let active = *self.spawned.lock().unwrap() || self.child.lock().unwrap().is_some();
        if !active && !Path::new(&socket_path()).exists() {
            return None;
        }
        let v = ipc_raw("GET", "/vpn/status", None, 2).ok()?;
        v.as_str().map(|s| s.to_string())
    }

    pub fn running(&self) -> bool {
        self.vpn_status().as_deref() == Some("connected")
    }

    pub fn status_state(&self) -> &'static str {
        match self.vpn_status().as_deref() {
            Some("connected") => "connected",
            Some("connecting") | Some("restarting") => "starting",
            Some("error") => "failed",
            _ => "stopped",
        }
    }

    fn daemon_reachable(&self) -> bool {
        crate::singbox::daemon_call(&json!({"cmd": "ping"})).is_ok()
    }

    /// Whether the installed linux-daemon understands the `lantern_ipc`
    /// relay command (older daemon builds answer `unknown cmd`).
    fn daemon_supports_lantern_ipc(&self) -> bool {
        match crate::singbox::daemon_call_timeout(
            &json!({
                "cmd": "lantern_ipc",
                "method": "GET",
                "path": "/vpn/status",
                "timeout_secs": 3,
            }),
            Duration::from_secs(5),
        ) {
            Ok(v) => {
                let err = v.get("error").and_then(|e| e.as_str()).unwrap_or("");
                !err.contains("unknown cmd")
            }
            Err(_) => false,
        }
    }

    fn generic_running(&self) -> bool {
        crate::singbox::daemon_call(&json!({"cmd": "status_generic"}))
            .ok()
            .and_then(|v| v.get("running").and_then(|r| r.as_bool()))
            .unwrap_or(false)
    }

    fn log_tail(&self) -> String {
        let daemon_log = Path::new(DAEMON_LOG);
        let text = if daemon_log.is_file() {
            let t = read_tail(daemon_log, 4096);
            if t.trim().is_empty() {
                read_tail(&self.log_path, 4096)
            } else {
                t
            }
        } else {
            read_tail(&self.log_path, 4096)
        };
        let tail: Vec<&str> = text.lines().rev().take(4).collect();
        let mut joined = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
        if joined.len() > 500 {
            joined.truncate(500);
        }
        if joined.is_empty() {
            "no log output".into()
        } else {
            joined
        }
    }

    fn spawn_daemon(&self, env: &str, level: &str) -> Result<(), String> {
        let binary = self
            .binary
            .clone()
            .ok_or("lanternd binary not found (set LANTERND_PATH or place it in cores/lantern/bin/)")?;
        let args = json!([
            "run",
            "--data-path",
            "/run/multivpn/lantern-data",
            "--log-path",
            "/run/multivpn/lantern-logs",
            "--log-level",
            level,
            "--environment",
            env,
        ]);
        let resp = crate::singbox::daemon_call_timeout(
            &json!({
                "cmd": "spawn_generic",
                "binary": binary.to_string_lossy(),
                "args": args,
                // The daemon runs without CAP_DAC_OVERRIDE, so it cannot enter
                // a 0700 home directory; cwd must be a root-owned path.
                "workdir": "/run/multivpn",
                "log_name": "lanternd.log",
            }),
            Duration::from_secs(15),
        )?;
        if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!(
                "linux-daemon refused to spawn lanternd: {}",
                resp.get("error").and_then(|e| e.as_str()).unwrap_or("unknown error")
            ));
        }
        *self.spawned.lock().unwrap() = true;
        Ok(())
    }

    fn spawn_direct(&self, env: &str, level: &str) -> Result<(), String> {
        let binary = self
            .binary
            .clone()
            .ok_or("lanternd binary not found (set LANTERND_PATH or place it in cores/lantern/bin/)")?;
        let _ = std::fs::create_dir_all(&self.data_dir);
        let log_file = File::create(&self.log_path)
            .map_err(|e| format!("cannot create lanternd log: {e}"))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("cannot clone lanternd log handle: {e}"))?;
        let child = Command::new(&binary)
            .args([
                "run",
                "--data-path",
                &self.data_dir.to_string_lossy(),
                "--log-path",
                &self.data_dir.to_string_lossy(),
                "--log-level",
                level,
                "--environment",
                env,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("cannot spawn lanternd: {e}"))?;
        *self.child.lock().unwrap() = Some(child);
        *self.spawned.lock().unwrap() = true;
        Ok(())
    }

    /// Stop the lanternd process itself (daemon slot and/or direct child).
    fn stop_process(&self) {
        if self.daemon_reachable() {
            let _ = crate::singbox::daemon_call(&json!({"cmd": "stop_generic"}));
        }
        if let Some(mut child) = self.child.lock().unwrap().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        *self.spawned.lock().unwrap() = false;
    }

    fn wait_ipc_ready(&self) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(50);
        let gen = crate::engine::connect_generation();
        loop {
            crate::engine::check_cancelled(gen)?;
            match ipc_raw("GET", "/vpn/status", None, 5) {
                Ok(_) => return Ok(()),
                Err(e) => {
                    if e.contains("permission denied") || e.contains("needs updating") {
                        return Err(format!(
                            "{e} — update multivpn-daemon (install the new linux-daemon \
                             binary and restart the service)"
                        ));
                    }
                }
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "lanternd IPC did not become ready (socket {}): {}",
                    socket_path(),
                    self.log_tail()
                ));
            }
            std::thread::sleep(Duration::from_millis(400));
        }
    }

    /// Make sure lanternd is running with the requested launch options.
    pub fn ensure_started(&self, environment: &str, log_level: &str) -> Result<(), String> {
        let env = normalize_env(environment);
        let level = normalize_level(log_level);
        let ipc_up = ipc_raw("GET", "/vpn/status", None, 5).is_ok();
        if ipc_up {
            let cur = self.spawn_opts.lock().unwrap().clone();
            if cur.0 == env && cur.1 == level {
                return Ok(());
            }
            // Different launch options: stop and respawn.
            let _ = ipc_raw("POST", "/vpn/disconnect", None, 8);
            self.stop_process();
            std::thread::sleep(Duration::from_millis(400));
        } else if self.generic_running() || self.child.lock().unwrap().is_some() {
            self.stop_process();
            std::thread::sleep(Duration::from_millis(400));
        }

        if self.daemon_reachable() {
            if !self.daemon_supports_lantern_ipc() {
                return Err(
                    "linux-daemon is outdated (missing lantern_ipc): install the new \
                     multivpn-daemon binary and restart the service"
                        .into(),
                );
            }
            self.spawn_daemon(env, level)?;
        } else {
            self.spawn_direct(env, level)?;
        }
        *self.spawn_opts.lock().unwrap() = (env.into(), level.into());
        self.wait_ipc_ready()
    }

    pub fn ensure_default(&self) -> Result<(), String> {
        self.ensure_started("prod", "info")
    }

    pub fn connect(&self, uri: &str) -> Result<(), String> {
        let link = parse_link(uri)?;
        let tag = link.q("tag").unwrap_or("").to_string();
        let env = link
            .q("environment")
            .map(|s| s.to_string())
            .unwrap_or_else(|| "prod".into());
        let level = link
            .q("log_level")
            .map(|s| s.to_string())
            .unwrap_or_else(|| "info".into());
        *self.active_profile.lock().unwrap() = None;
        self.connect_opts(&tag, &env, &level)
    }

    pub fn connect_profile(&self, profile: &LanternProfile) -> Result<(), String> {
        let res = self.connect_opts(&profile.tag, &profile.environment, &profile.log_level);
        if res.is_ok() {
            *self.active_profile.lock().unwrap() = Some(profile.id.clone());
        }
        res
    }

    pub fn connect_opts(&self, tag: &str, environment: &str, log_level: &str) -> Result<(), String> {
        *self.active_profile.lock().unwrap() = None;
        // A running tunnel must be disconnected before new options / tag apply.
        if matches!(
            self.vpn_status().as_deref(),
            Some("connected") | Some("connecting") | Some("restarting")
        ) {
            let _ = ipc_raw("POST", "/vpn/disconnect", None, 10);
            let deadline = Instant::now() + Duration::from_secs(10);
            while matches!(
                self.vpn_status().as_deref(),
                Some("connected") | Some("connecting") | Some("disconnecting") | Some("restarting")
            ) {
                if Instant::now() > deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        }
        self.ensure_started(environment, log_level)?;
        let tag = tag.trim();
        ipc_post("/vpn/connect", Some(&json!({"tag": tag})), CONNECT_TIMEOUT_SECS + 10)?;

        let deadline = Instant::now() + Duration::from_secs(CONNECT_TIMEOUT_SECS);
        let gen = crate::engine::connect_generation();
        loop {
            crate::engine::check_cancelled(gen)?;
            match self.vpn_status().as_deref() {
                Some("connected") => {
                    *self.since.lock().unwrap() = Some(Instant::now());
                    return Ok(());
                }
                Some("error") => {
                    return Err(format!(
                        "lanternd reports VPN error; log: {}",
                        self.log_tail()
                    ))
                }
                _ => {}
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "lantern connect timed out (status={:?})",
                    self.vpn_status()
                ));
            }
            std::thread::sleep(Duration::from_millis(400));
        }
    }

    pub fn disconnect(&self) {
        let _ = ipc_raw("POST", "/vpn/disconnect", None, 8);
        let deadline = Instant::now() + Duration::from_secs(6);
        while matches!(
            self.vpn_status().as_deref(),
            Some("connected") | Some("connecting") | Some("disconnecting") | Some("restarting")
        ) {
            if Instant::now() > deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        self.stop_process();
        *self.active_profile.lock().unwrap() = None;
        *self.since.lock().unwrap() = None;
    }

    pub fn restart(&self) -> Result<(), String> {
        self.ensure_default()?;
        match self.vpn_status().as_deref() {
            Some("connected") | Some("connecting") | Some("restarting") => {}
            _ => return Err("Lantern is not connected".into()),
        }
        ipc_post("/vpn/restart", None, CONNECT_TIMEOUT_SECS + 10)?;
        let deadline = Instant::now() + Duration::from_secs(CONNECT_TIMEOUT_SECS);
        let gen = crate::engine::connect_generation();
        loop {
            crate::engine::check_cancelled(gen)?;
            match self.vpn_status().as_deref() {
                Some("connected") => {
                    *self.since.lock().unwrap() = Some(Instant::now());
                    return Ok(());
                }
                Some("error") => {
                    return Err(format!(
                        "lanternd reports VPN error; log: {}",
                        self.log_tail()
                    ))
                }
                _ => {}
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "lantern restart timed out (status={:?})",
                    self.vpn_status()
                ));
            }
            std::thread::sleep(Duration::from_millis(400));
        }
    }

    pub fn active_profile(&self) -> Option<String> {
        self.active_profile.lock().unwrap().clone()
    }

    pub fn uptime_secs(&self) -> u64 {
        self.since
            .lock()
            .unwrap()
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0)
    }

    fn slim_server(s: &Value) -> Value {
        let loc = s.get("location").cloned().unwrap_or(Value::Null);
        let hist = s.get("selection_history");
        let latency = hist
            .and_then(|h| h.get("last_success_delay_ms"))
            .and_then(|v| v.as_i64());
        let failures = hist
            .and_then(|h| h.get("consecutive_failures"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        json!({
            "tag": s.get("tag").and_then(|v| v.as_str()).unwrap_or(""),
            "type": s.get("type").and_then(|v| v.as_str()).unwrap_or(""),
            "is_lantern": s.get("isLantern").and_then(|v| v.as_bool()).unwrap_or(false),
            "city": loc.get("city").and_then(|v| v.as_str()).unwrap_or(""),
            "country": loc.get("country").and_then(|v| v.as_str()).unwrap_or(""),
            "country_code": loc.get("country_code").and_then(|v| v.as_str()).unwrap_or(""),
            "latency_ms": latency,
            "failures": failures,
        })
    }

    pub fn servers(&self) -> Result<Vec<Value>, String> {
        self.ensure_default()?;
        let v = ipc_get("/servers")?;
        let out = v
            .as_array()
            .map(|arr| arr.iter().map(Self::slim_server).collect())
            .unwrap_or_default();
        Ok(out)
    }

    /// Run Lantern's offline URL test across all servers (only while
    /// disconnected) and return the refreshed server list with latencies.
    pub fn test_servers(&self) -> Result<Vec<Value>, String> {
        self.ensure_default()?;
        if matches!(
            self.vpn_status().as_deref(),
            Some("connected") | Some("connecting") | Some("restarting")
        ) {
            return Err("Lantern is connected; disconnect first to test servers".into());
        }
        ipc_post("/vpn/offline-tests", None, 45)?;
        self.servers()
    }

    fn sanitize_settings(raw: &Value, features: &Value) -> Value {
        let b = |k: &str, default: bool| {
            raw.get(k).and_then(|v| v.as_bool()).unwrap_or(default)
        };
        let s = |k: &str, default: &str| {
            raw.get(k)
                .and_then(|v| v.as_str())
                .unwrap_or(default)
                .to_string()
        };
        json!({
            "ad_block": b("ad_block", false),
            "smart_routing": b("smart_routing", false),
            "proxyless": b("proxyless", true),
            "split_tunnel": b("split_tunnel", false),
            "split_tunnel_policy": s("split_tunnel_policy", "exclude"),
            "peer_share_enabled": b("peer_share_enabled", false),
            "features": {
                "proxyless": features.get("proxyless").and_then(|v| v.as_bool()).unwrap_or(false),
                "direct_exit": features.get("direct_exit").and_then(|v| v.as_bool()).unwrap_or(false),
            },
            "account": {
                "user_level": s("user_level", "free"),
                "user_id": raw.get("user_id").and_then(|v| v.as_i64()).unwrap_or(0),
                "email": s("email", ""),
                "country_code": s("country_code", ""),
                "referral": s("user_data.legacyUserData.referral", ""),
                "device_id": s("device_id", ""),
            },
        })
    }

    pub fn settings(&self) -> Result<Value, String> {
        self.ensure_default()?;
        let raw = ipc_get("/settings")?;
        let features = ipc_get("/settings/features").unwrap_or(Value::Null);
        Ok(Self::sanitize_settings(&raw, &features))
    }

    pub fn patch_settings(&self, updates: &Value) -> Result<Value, String> {
        self.ensure_default()?;
        let obj = updates
            .as_object()
            .ok_or("updates must be a JSON object")?;
        let mut clean = serde_json::Map::new();
        for (k, v) in obj {
            match k.as_str() {
                "ad_block" | "smart_routing" | "proxyless" | "split_tunnel"
                | "peer_share_enabled" | "smart_routing_skip_direct" => {
                    let b = v.as_bool().ok_or_else(|| format!("{k} must be a boolean"))?;
                    clean.insert(k.clone(), json!(b));
                }
                "split_tunnel_policy" => {
                    let p = v.as_str().ok_or("split_tunnel_policy must be a string")?;
                    if p != "exclude" && p != "include" {
                        return Err("split_tunnel_policy must be exclude or include".into());
                    }
                    clean.insert(k.clone(), json!(p));
                }
                other => return Err(format!("unsupported Lantern setting: {other}")),
            }
        }
        if clean.is_empty() {
            return self.settings();
        }
        let raw = ipc_raw("PATCH", "/settings", Some(&Value::Object(clean)), 20)?;
        let features = ipc_get("/settings/features").unwrap_or(Value::Null);
        Ok(Self::sanitize_settings(&raw, &features))
    }

    pub fn select_server(&self, tag: &str) -> Result<(), String> {
        self.ensure_default()?;
        ipc_post("/server/selected", Some(&json!({"tag": tag})), 20)?;
        Ok(())
    }

    pub fn selected_server(&self) -> Option<Value> {
        let v = ipc_raw("GET", "/server/selected", None, 10).ok()?;
        let exists = v.get("exists").and_then(|e| e.as_bool()).unwrap_or(false);
        if !exists {
            return None;
        }
        let srv = v.get("server")?;
        if srv.is_null() {
            return None;
        }
        Some(Self::slim_server(srv))
    }

    pub fn info(&self) -> Value {
        let status = self.vpn_status().unwrap_or_else(|| "disconnected".into());
        let selected = if status != "disconnected" || self.generic_running() {
            self.selected_server()
        } else {
            None
        };
        json!({
            "ok": true,
            "status": status,
            "selected": selected,
            "active_profile": self.active_profile(),
            "uptime_secs": self.uptime_secs(),
        })
    }

    pub fn stats(&self) -> Value {
        if !matches!(self.vpn_status().as_deref(), Some("connected") | Some("connecting") | Some("restarting")) {
            return json!({
                "up_rate": 0, "down_rate": 0, "active_connections": 0,
                "uptime_secs": 0, "month_up": 0, "month_down": 0,
                "life_up": 0, "life_down": 0,
            });
        }
        let tp = ipc_raw("GET", "/vpn/throughput", None, 10).unwrap_or(Value::Null);
        let usage = ipc_raw("GET", "/vpn/usage", None, 10).unwrap_or(Value::Null);
        let up_rate = tp.pointer("/global/up").and_then(|v| v.as_i64()).unwrap_or(0);
        let down_rate = tp.pointer("/global/down").and_then(|v| v.as_i64()).unwrap_or(0);
        let active = tp
            .get("active_connections")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let sum = |period: &str| -> (i64, i64) {
            let mut up = 0;
            let mut down = 0;
            if let Some(obj) = usage.get(period).and_then(|p| p.as_object()) {
                for v in obj.values() {
                    up += v.get("up").and_then(|x| x.as_i64()).unwrap_or(0);
                    down += v.get("down").and_then(|x| x.as_i64()).unwrap_or(0);
                }
            }
            (up, down)
        };
        let (mu, md) = sum("this_month");
        let (lu, ld) = sum("lifetime");
        json!({
            "up_rate": up_rate,
            "down_rate": down_rate,
            "active_connections": active,
            "uptime_secs": self.uptime_secs(),
            "month_up": mu,
            "month_down": md,
            "life_up": lu,
            "life_down": ld,
        })
    }

    /// Tail of lanternd's log (daemon-owned log when spawned as root).
    pub fn logs(&self) -> String {
        let daemon_log = Path::new(DAEMON_LOG);
        let text = if daemon_log.is_file() {
            let t = read_tail(daemon_log, 48_000);
            if t.trim().is_empty() {
                read_tail(&self.log_path, 48_000)
            } else {
                t
            }
        } else {
            read_tail(&self.log_path, 48_000)
        };
        if text.is_empty() {
            "no log available".into()
        } else {
            text
        }
    }
}

impl Default for LanternProvider {
    fn default() -> Self {
        Self::new()
    }
}

/// Process-wide Lantern provider used by the FFI bridge.
pub fn global_provider() -> &'static LanternProvider {
    static PROVIDER: OnceLock<LanternProvider> = OnceLock::new();
    PROVIDER.get_or_init(LanternProvider::new)
}

// ---------------------------------------------------------------------------
// Lantern as a chain hop (novpn build exposing a local mixed proxy)
// ---------------------------------------------------------------------------

/// Local SOCKS/HTTP port the novpn lanternd exposes for the sing-box chain.
pub const HOP_SOCKS_PORT: u16 = 18121;

/// Find the novpn `lanternd-novpn` binary: `$LANTERND_NOVPN_PATH`, system
/// core dirs, then `cores/lantern/bin` walking up from cwd.
pub fn resolve_novpn_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("LANTERND_NOVPN_PATH") {
        let pb = PathBuf::from(&p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Ok(cores) = std::env::var("MULTIVPN_CORES_DIR") {
        let candidate = Path::new(&cores)
            .join("lantern")
            .join("bin")
            .join("lanternd-novpn");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    for base_dir in ["/usr/local/lib/multivpn/cores", "/opt/multivpn/cores"] {
        let candidate = Path::new(base_dir)
            .join("lantern")
            .join("bin")
            .join("lanternd-novpn");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let mut dir = std::env::current_dir().ok();
    for _ in 0..8 {
        let Some(d) = dir else { break };
        let candidate = d.join("cores/lantern/bin/lanternd-novpn");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    None
}

fn hop_socks_ready(port: u16) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    if stream.write_all(&[5, 1, 0]).is_err() {
        return false;
    }
    let mut buf = [0u8; 2];
    matches!(stream.read_exact(&mut buf), Ok(())) && buf == [5, 0]
}

fn hop_paths() -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let base = crate::paths::base_dir();
    (
        base.join("lantern-hop-data"),
        base.join("lantern-hop-logs"),
        base.join("lantern-hop-logs").join("lanternd.out"),
        base.join("lantern-hop.sock"),
    )
}

struct LanternHopProvider {
    child: Mutex<Option<Child>>,
    sock_path: Mutex<Option<PathBuf>>,
}

impl LanternHopProvider {
    fn new() -> Self {
        Self {
            child: Mutex::new(None),
            sock_path: Mutex::new(None),
        }
    }

    fn tail() -> String {
        let (_, _, log, _) = hop_paths();
        let text = read_tail(&log, 1500);
        let tail: Vec<&str> = text.lines().rev().take(3).collect();
        let joined = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
        if joined.is_empty() {
            "no log output".into()
        } else {
            joined
        }
    }

    fn hop_ipc(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        let sock = self
            .sock_path
            .lock()
            .unwrap()
            .clone()
            .ok_or("lantern hop is not running")?;
        let body_str = body.map(|b| b.to_string());
        let raw = crate::lantern_h2::request(
            &sock.to_string_lossy(),
            method,
            path,
            body_str.as_deref(),
            timeout_secs,
        )?;
        decode_ipc(&raw)
    }

    fn hop_status(&self) -> Option<String> {
        let v = self.hop_ipc("GET", "/vpn/status", None, 5).ok()?;
        v.as_str().map(|s| s.to_string())
    }

    fn spawn_novpn(&self, env: &str, level: &str) -> Result<(), String> {
        let binary = resolve_novpn_binary().ok_or(
            "lanternd-novpn binary not found: build it into cores/lantern/bin/lanternd-novpn",
        )?;
        let (data_dir, log_dir, log_path, sock) = hop_paths();
        let _ = std::fs::create_dir_all(&data_dir);
        let _ = std::fs::create_dir_all(&log_dir);
        let _ = std::fs::remove_file(&sock);
        let log_file = File::create(&log_path)
            .map_err(|e| format!("cannot create lantern-hop log: {e}"))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("cannot clone lantern-hop log handle: {e}"))?;
        let mut cmd = Command::new(&binary);
        cmd.args([
            "run",
            "--data-path",
            &data_dir.to_string_lossy(),
            "--log-path",
            &log_dir.to_string_lossy(),
            "--log-level",
            level,
            "--environment",
            env,
        ]);
        cmd.env("LANTERN_IPC_SOCK", &sock);
        cmd.env("RADIANCE_SOCKS_ADDRESS", format!("127.0.0.1:{HOP_SOCKS_PORT}"));
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err));
        let child = cmd
            .spawn()
            .map_err(|e| format!("cannot spawn lanternd-novpn: {e}"))?;
        *self.child.lock().unwrap() = Some(child);
        *self.sock_path.lock().unwrap() = Some(sock);
        Ok(())
    }

    fn wait_ipc(&self) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(50);
        loop {
            if self.hop_status().is_some() {
                return Ok(());
            }
            if let Some(child) = self.child.lock().unwrap().as_mut() {
                if let Ok(Some(st)) = child.try_wait() {
                    return Err(format!(
                        "lanternd-novpn exited ({st}): {}",
                        Self::tail()
                    ));
                }
            }
            if Instant::now() > deadline {
                return Err(format!("lantern hop IPC did not become ready: {}", Self::tail()));
            }
            std::thread::sleep(Duration::from_millis(350));
        }
    }
}

impl Provider for LanternHopProvider {
    fn kind(&self) -> EngineKind {
        EngineKind::Lantern
    }

    fn start(&self, hop: &Hop) -> Result<Endpoint, String> {
        let link = parse_link(&hop.uri)?;
        let (tag, env, level) =
            if let Some(id) = crate::lantern_profile::profile_id_from_uri(&hop.uri) {
                let p = crate::lantern_profile::get(&id)
                    .ok_or_else(|| format!("unknown lantern profile: {id}"))?;
                (p.tag, p.environment, p.log_level)
            } else {
                (
                    link.q("tag").unwrap_or("").to_string(),
                    link.q("environment").unwrap_or("prod").to_string(),
                    link.q("log_level").unwrap_or("info").to_string(),
                )
            };
        self.stop();
        self.spawn_novpn(normalize_env(&env), normalize_level(&level))?;
        self.wait_ipc()?;
        self.hop_ipc(
            "POST",
            "/vpn/connect",
            Some(&json!({"tag": tag.trim()})),
            CONNECT_TIMEOUT_SECS + 10,
        )?;
        let deadline = Instant::now() + Duration::from_secs(CONNECT_TIMEOUT_SECS);
        loop {
            match self.hop_status().as_deref() {
                Some("connected") => break,
                Some("error") => {
                    let tail = Self::tail();
                    self.stop();
                    return Err(format!("lantern hop reports VPN error: {tail}"));
                }
                _ => {}
            }
            if Instant::now() > deadline {
                let st = self.hop_status();
                self.stop();
                return Err(format!("lantern hop connect timed out (status={st:?})"));
            }
            std::thread::sleep(Duration::from_millis(350));
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        while !hop_socks_ready(HOP_SOCKS_PORT) {
            if Instant::now() > deadline {
                let tail = Self::tail();
                self.stop();
                return Err(format!(
                    "lantern hop proxy did not start on 127.0.0.1:{HOP_SOCKS_PORT}: {tail}"
                ));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(Endpoint::Socks {
            port: HOP_SOCKS_PORT,
        })
    }

    fn stop(&self) {
        let _ = self.hop_ipc("POST", "/vpn/disconnect", None, 4);
        if let Some(mut child) = self.child.lock().unwrap().take() {
            let pid = child.id().to_string();
            let _ = Command::new("kill").args(["-TERM", &pid]).status();
            let deadline = Instant::now() + Duration::from_secs(4);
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
        if let Some(sock) = self.sock_path.lock().unwrap().take() {
            let _ = std::fs::remove_file(sock);
        }
    }

    fn running(&self) -> bool {
        self.child
            .lock()
            .unwrap()
            .as_mut()
            .map(|c| matches!(c.try_wait(), Ok(None)))
            .unwrap_or(false)
            && self.hop_status().as_deref() == Some("connected")
    }
}

/// Process-wide Lantern chain-hop provider (shared with the FFI registry so
/// `disconnect` stops the spawned novpn process).
pub fn global_hop_provider_arc() -> std::sync::Arc<dyn Provider> {
    static HOP: OnceLock<std::sync::Arc<LanternHopProvider>> = OnceLock::new();
    let arc = HOP.get_or_init(|| std::sync::Arc::new(LanternHopProvider::new()));
    arc.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_ipc_handles_json_and_errors() {
        assert_eq!(decode_ipc("\"connected\"").unwrap(), json!("connected"));
        assert!(decode_ipc("permission denied").unwrap_err().contains("permission denied"));
        assert!(decode_ipc("login required").is_err());
        assert_eq!(decode_ipc("").unwrap(), Value::Null);
    }

    #[test]
    fn slim_server_keeps_public_fields_only() {
        let raw = json!({
            "tag": "srv-1",
            "type": "hysteria2x",
            "isLantern": true,
            "outbound": {"server": "1.2.3.4", "password": "secret"},
            "location": {"city": "Stockholm", "country": "Sweden", "country_code": "SE"},
            "selection_history": {"last_success_delay_ms": 887}
        });
        let slim = LanternProvider::slim_server(&raw);
        assert_eq!(slim["tag"], "srv-1");
        assert_eq!(slim["city"], "Stockholm");
        assert_eq!(slim["latency_ms"], 887);
        assert!(slim.get("outbound").is_none());
    }

    #[test]
    fn sanitize_settings_hides_tokens() {
        let raw = json!({
            "token": "secret",
            "jwt_token": "secret2",
            "user_level": "pro",
            "user_id": 42,
            "ad_block": true,
            "proxyless": false,
            "user_data.legacyUserData.referral": "ABC"
        });
        let features = json!({"proxyless": true});
        let s = LanternProvider::sanitize_settings(&raw, &features);
        assert_eq!(s["ad_block"], true);
        assert_eq!(s["proxyless"], false);
        assert_eq!(s["smart_routing"], false);
        assert_eq!(s["account"]["referral"], "ABC");
        assert!(s.get("token").is_none());
        assert!(s.to_string().find("secret").is_none());
    }

    #[test]
    fn binary_resolves_when_present() {
        let p = LanternProvider::new();
        if !p.binary_available() {
            eprintln!("lanternd not found; skipping");
        }
    }
}
