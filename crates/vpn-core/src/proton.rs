//! Proton VPN provider (sidecar `proton`).
//!
//! Runs the `proton` sidecar binary as a Provider hop: it authenticates a
//! saved Proton account (guest or login), establishes WireGuard + in-tunnel
//! local-agent authorization, optionally carrying the inner WireGuard UDP
//! through a TCP underlay (`--upstream socks5://...`), and exposes a local
//! SOCKS5 endpoint (CONNECT + UDP ASSOCIATE) for the sing-box composer.

use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::chain::{Endpoint, Hop, Provider};
use crate::engine::EngineKind;
use crate::profile::parse_link;
use crate::proton_profile::{ProtonProfile, DEFAULT_PROTON_PORT};

const READY_TIMEOUT_SECS: u64 = 180;

/// Best-effort check that an ELF executable matches the host architecture.
/// Guards against an Android/ARM sidecar (e.g. an Android build copied into
/// `cores/proton/bin/proton`) being picked on Linux.
fn binary_arch_compatible(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        let Ok(mut file) = File::open(path) else {
            return false;
        };
        let mut header = [0u8; 20];
        if file.read_exact(&mut header).is_err() {
            return false;
        }
        if &header[0..4] != b"\x7fELF" || header[5] != 1 {
            // Not a little-endian ELF (e.g. a wrapper script): accept.
            return !header.starts_with(b"\x7fELF");
        }
        let machine = u16::from_le_bytes([header[18], header[19]]);
        let expected: u16 = if cfg!(target_arch = "x86_64") {
            62
        } else if cfg!(target_arch = "aarch64") {
            183
        } else {
            return true;
        };
        machine == expected
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        true
    }
}

fn existing_binary(candidate: PathBuf) -> Option<PathBuf> {
    if candidate.is_file() && binary_arch_compatible(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

/// Find the proton sidecar binary: `$PROTON_PATH`, installed cores dir,
/// then `cores/proton/bin/proton` or target binaries walking up from cwd,
/// then `$PATH`.
pub fn resolve_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("PROTON_PATH") {
        if let Some(pb) = existing_binary(PathBuf::from(&p)) {
            return Some(pb);
        }
    }
    let engine_dir = "proton";
    if let Ok(cores) = std::env::var("MULTIVPN_CORES_DIR") {
        for name in ["proton", "libproton.so"] {
            let candidate = Path::new(&cores)
                .join(engine_dir)
                .join("bin")
                .join(name);
            if let Some(pb) = existing_binary(candidate) {
                return Some(pb);
            }
        }
    }
    for base_dir in ["/usr/local/lib/multivpn/cores", "/opt/multivpn/cores"] {
        for name in ["proton", "libproton.so"] {
            let candidate = Path::new(base_dir)
                .join(engine_dir)
                .join("bin")
                .join(name);
            if let Some(pb) = existing_binary(candidate) {
                return Some(pb);
            }
        }
    }
    let mut dir = std::env::current_dir().ok();
    for _ in 0..6 {
        let Some(d) = dir else { break };
        for rel in [
            "cores/proton/bin/proton",
            "target/release/proton",
            "target/debug/proton",
        ] {
            if let Some(pb) = existing_binary(d.join(rel)) {
                return Some(pb);
            }
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    if let Ok(path) = std::env::var("PATH") {
        for part in path.split(':') {
            for name in ["proton", "libproton.so"] {
                if let Some(pb) = existing_binary(Path::new(part).join(name)) {
                    return Some(pb);
                }
            }
        }
    }
    None
}

/// Persistent Proton sidecar data directory (accounts.json, session certs).
pub fn data_dir() -> PathBuf {
    let dir = crate::paths::base_dir().join("proton");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn tail_of(path: &Path) -> String {
    let text = crate::singbox::read_tail(path, 16 * 1024);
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

fn terminate_child(child: &mut Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .output();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                _ if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                _ => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Run a one-shot proton CLI command and return its parsed JSON response.
/// Used by the desktop FFI bridge for account management.
pub fn account_command(args: &[String], password: Option<&str>) -> Value {
    let dir = data_dir();
    account_command_in(&dir, args, password)
}

fn account_command_in(dir: &Path, args: &[String], password: Option<&str>) -> Value {
    let Some(binary) = resolve_binary() else {
        return json!({
            "ok": false,
            "error": "proton binary not found (set PROTON_PATH or build crates/proton-core)"
        });
    };
    let mut cmd = Command::new(binary);
    cmd.args(args);
    if !args.iter().any(|a| a == "--data-dir") {
        cmd.arg("--data-dir").arg(dir.to_string_lossy().as_ref());
    }
    if let Some(password) = password {
        cmd.env("PROTON_PASSWORD", password);
    }
    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) => {
            return json!({"ok": false, "error": format!("cannot run proton: {e}")});
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    if let Some(line) = stdout
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
    {
        if let Ok(value) = serde_json::from_str::<Value>(line.trim()) {
            return value;
        }
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    json!({
        "ok": false,
        "error": if stderr.trim().is_empty() {
            format!("proton command failed ({})", output.status)
        } else {
            stderr.trim().to_string()
        }
    })
}

pub struct ProtonProvider {
    binary: Option<PathBuf>,
    port: u16,
    data_dir: PathBuf,
    log_path: PathBuf,
    child: Mutex<Option<Child>>,
    active_profile: Mutex<Option<String>>,
    last_error: Arc<Mutex<Option<String>>>,
    snapshot: Mutex<Option<Value>>,
    started_at: Mutex<Option<Instant>>,
}

impl ProtonProvider {
    pub fn new() -> Self {
        Self::with_port(DEFAULT_PROTON_PORT)
    }

    pub fn with_port(port: u16) -> Self {
        let data_dir = data_dir();
        Self {
            binary: resolve_binary(),
            port,
            log_path: data_dir.join("proton-sidecar.log"),
            data_dir,
            child: Mutex::new(None),
            active_profile: Mutex::new(None),
            last_error: Arc::new(Mutex::new(None)),
            snapshot: Mutex::new(None),
            started_at: Mutex::new(None),
        }
    }

    pub fn binary_available(&self) -> bool {
        self.binary.is_some()
    }

    pub fn active_profile(&self) -> Option<String> {
        self.active_profile.lock().unwrap().clone()
    }

    pub fn last_strategy(&self) -> Option<String> {
        self.snapshot
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|v| v.get("node_name").and_then(Value::as_str))
            .map(|s| format!("WireGuard · {s}"))
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at
            .lock()
            .unwrap()
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0)
    }

    pub fn child_alive(&self) -> bool {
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

    pub fn running(&self) -> bool {
        self.child_alive()
    }

    pub fn status_state(&self) -> &'static str {
        if self.child_alive() {
            "connected"
        } else {
            "stopped"
        }
    }

    pub fn info(&self) -> Value {
        let running = self.child_alive();
        let snapshot = self.snapshot.lock().unwrap().clone();
        let port = snapshot
            .as_ref()
            .and_then(|v| v.get("port").and_then(Value::as_u64))
            .map(|p| p as u16)
            .unwrap_or(self.port);
        let error = self.last_error.lock().unwrap().clone();
        json!({
            "ok": true,
            "status": if running { "connected" } else { "disconnected" },
            "running": running,
            "port": port,
            "active_profile": self.active_profile(),
            "uptime_secs": self.uptime_secs(),
            "node": snapshot,
            "error": error,
        })
    }

    pub fn logs(&self) -> String {
        let text = crate::singbox::read_tail(&self.log_path, 48 * 1024);
        if text.trim().is_empty() {
            "no log available".into()
        } else {
            text
        }
    }

    fn stop_inner(&self) {
        let mut guard = self.child.lock().unwrap();
        if let Some(mut child) = guard.take() {
            terminate_child(&mut child);
        }
        *self.active_profile.lock().unwrap() = None;
        *self.snapshot.lock().unwrap() = None;
        *self.started_at.lock().unwrap() = None;
    }

    pub fn stop(&self) {
        self.stop_inner();
    }

    fn first_account_id(&self) -> Result<String, String> {
        let result = account_command(&["list".to_string()], None);
        if result.get("ok").and_then(Value::as_bool) == Some(false) {
            return Err(result
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("cannot list Proton accounts")
                .to_string());
        }
        result
            .get("accounts")
            .and_then(Value::as_array)
            .and_then(|accounts| accounts.first())
            .and_then(|account| account.get("id").and_then(Value::as_str))
            .map(str::to_string)
            .ok_or_else(|| {
                "no Proton account configured (add a guest or Proton account first)".to_string()
            })
    }

    /// Start a saved profile, optionally overriding the upstream SOCKS proxy
    /// with an earlier chain hop's local SOCKS endpoint.
    pub fn start_profile_with_upstream(
        &self,
        profile: &ProtonProfile,
        upstream_override: Option<&str>,
    ) -> Result<Endpoint, String> {
        self.stop_inner();
        let account_id = if profile.account_id.trim().is_empty() {
            self.first_account_id()?
        } else {
            profile.account_id.trim().to_string()
        };
        let port = profile.normalized_socks_port();
        let mtu = profile.normalized_mtu();
        let upstream = upstream_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let value = profile.upstream_proxy_url.trim();
                (!value.is_empty()).then_some(value)
            });
        let mut args: Vec<String> = vec![
            "tunnel".into(),
            "--data-dir".into(),
            self.data_dir.to_string_lossy().into_owned(),
            "--account".into(),
            account_id,
            "--bind".into(),
            format!("127.0.0.1:{port}"),
            "--mtu".into(),
            mtu.to_string(),
        ];
        if !profile.server_id.trim().is_empty() {
            args.push("--server".into());
            args.push(profile.server_id.trim().to_string());
        }
        if let Some(upstream) = upstream {
            args.push("--upstream".into());
            args.push(upstream.to_string());
        }
        let ep = self.launch(&args, port)?;
        *self.active_profile.lock().unwrap() = Some(profile.id.clone());
        Ok(ep)
    }

    fn launch(&self, args: &[String], port: u16) -> Result<Endpoint, String> {
        let binary = self
            .binary
            .clone()
            .ok_or("proton binary not found (set PROTON_PATH or build crates/proton-core)")?;
        *self.last_error.lock().unwrap() = None;
        *self.snapshot.lock().unwrap() = None;
        *self.started_at.lock().unwrap() = Some(Instant::now());
        let log_file = File::create(&self.log_path)
            .map_err(|e| format!("cannot create proton log file: {e}"))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("cannot clone proton log handle: {e}"))?;
        let mut child = Command::new(&binary)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("cannot spawn proton: {e}"))?;

        let stdout = child
            .stdout
            .take()
            .ok_or("cannot capture proton stdout")?;
        let (tx, rx) = mpsc::channel::<String>();
        let last_error = self.last_error.clone();
        let log_path = self.log_path.clone();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
                    match value.get("event").and_then(Value::as_str) {
                        Some("error") => {
                            if let Some(err) = value.get("error").and_then(Value::as_str) {
                                *last_error.lock().unwrap() = Some(err.to_string());
                            }
                        }
                        Some("key_rotated") => {
                            if let Ok(mut file) =
                                OpenOptions::new().append(true).open(&log_path)
                            {
                                let _ = writeln!(file, "[event] {trimmed}");
                            }
                        }
                        _ => {}
                    }
                }
                // Keep draining even after the launcher stops listening so the
                // sidecar never blocks on a full stdout pipe.
                let _ = tx.send(trimmed.to_string());
            }
        });

        let deadline = Instant::now() + Duration::from_secs(READY_TIMEOUT_SECS);
        let gen = crate::engine::connect_generation();
        loop {
            if crate::engine::connect_cancelled(gen) {
                terminate_child(&mut child);
                *self.started_at.lock().unwrap() = None;
                return Err(crate::engine::CANCELLED_ERROR.into());
            }
            if let Ok(Some(status)) = child.try_wait() {
                *self.started_at.lock().unwrap() = None;
                return Err(format!(
                    "proton exited ({status}): {}",
                    tail_of(&self.log_path)
                ));
            }
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(line) => {
                    if let Ok(value) = serde_json::from_str::<Value>(&line) {
                        match value.get("event").and_then(Value::as_str) {
                            Some("ready") => {
                                *self.snapshot.lock().unwrap() = Some(value);
                                break;
                            }
                            Some("error") => {
                                let reason = value
                                    .get("error")
                                    .and_then(Value::as_str)
                                    .unwrap_or("proton tunnel failed")
                                    .to_string();
                                terminate_child(&mut child);
                                *self.started_at.lock().unwrap() = None;
                                return Err(format!("proton tunnel failed: {reason}"));
                            }
                            _ => {}
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            if Instant::now() > deadline {
                terminate_child(&mut child);
                *self.started_at.lock().unwrap() = None;
                return Err(format!(
                    "proton did not become ready: {}",
                    tail_of(&self.log_path)
                ));
            }
        }
        *self.child.lock().unwrap() = Some(child);
        Ok(Endpoint::Socks { port })
    }
}

impl Default for ProtonProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl Provider for ProtonProvider {
    fn kind(&self) -> EngineKind {
        EngineKind::Proton
    }

    fn start(&self, hop: &Hop) -> Result<Endpoint, String> {
        self.start_with_upstream(hop, None)
    }

    fn supports_upstream(&self) -> bool {
        true
    }

    fn start_with_upstream(&self, hop: &Hop, upstream: Option<&str>) -> Result<Endpoint, String> {
        if let Some(id) = crate::proton_profile::profile_id_from_uri(&hop.uri) {
            let profile = crate::proton_profile::get(&id)
                .ok_or_else(|| format!("unknown proton profile: {id}"))?;
            return self.start_profile_with_upstream(&profile, upstream);
        }
        let mut profile = ProtonProfile {
            id: "proton-auto".into(),
            name: "Proton VPN · Auto".into(),
            ..Default::default()
        };
        if let Ok(link) = parse_link(&hop.uri) {
            if let Some(v) = link.q("account").filter(|s| !s.trim().is_empty()) {
                profile.account_id = v.trim().to_string();
            }
            if let Some(v) = link.q("server").filter(|s| !s.trim().is_empty()) {
                profile.server_id = v.trim().to_string();
            }
            if let Some(v) = link.q("upstream").filter(|s| !s.trim().is_empty()) {
                profile.upstream_proxy_url = v.trim().to_string();
            }
            if let Some(port) = link
                .q("port")
                .or_else(|| link.q("socks_port"))
                .and_then(|v| v.parse::<u16>().ok())
            {
                profile.socks_port = port;
            }
            if let Some(mtu) = link.q("mtu").and_then(|v| v.parse::<u16>().ok()) {
                profile.mtu = mtu;
            }
        }
        self.start_profile_with_upstream(&profile, upstream)
    }

    fn stop(&self) {
        self.stop_inner();
    }

    fn running(&self) -> bool {
        self.child_alive()
    }
}

fn global_arc() -> &'static Arc<ProtonProvider> {
    static PROVIDER: OnceLock<Arc<ProtonProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| Arc::new(ProtonProvider::new()))
}

pub fn global_provider_arc() -> Arc<ProtonProvider> {
    global_arc().clone()
}

pub fn global_provider() -> &'static ProtonProvider {
    global_arc().as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_command_returns_json_without_touching_user_data_dir() {
        let dir = std::env::temp_dir().join(format!(
            "multivpn-proton-cli-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let value = account_command_in(&dir, &["list".into()], None);
        if resolve_binary().is_some() {
            assert_eq!(value["ok"], true);
            assert!(value.get("accounts").is_some());
        } else {
            assert_eq!(value["ok"], false);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
