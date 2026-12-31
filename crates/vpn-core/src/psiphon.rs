//! Psiphon provider (Phase 3, Linux).
//!
//! Runs the official psiphon-tunnel-core ConsoleClient binary as a
//! Provider hop: it terminates a Psiphon tunnel and exposes a local
//! SOCKS5 endpoint for the sing-box composer.
//!
//! The client fetches the signed remote server list itself
//! (`RemoteServerListURLs` + `RemoteServerListSignaturePublicKey`), so no
//! bundled server list is required. The public constants below (channel,
//! sponsor, server-list URL and signature key) are Psiphon network-wide
//! defaults, as used by other clients embedding the core.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};
use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::chain::{Endpoint, Hop, Provider};
use crate::engine::EngineKind;
use crate::profile::parse_link;
use crate::psiphon_profile::PsiphonProfile;

pub const DEFAULT_PSIPHON_PORT: u16 = 1080;
/// Local SOCKS port used by per-server connectivity tests.
pub const TEST_SOCKS_PORT: u16 = 18193;
const READY_TIMEOUT_SECS: u64 = 180;

const PROPAGATION_CHANNEL_ID: &str = "FFFFFFFFFFFFFFFF";
const SPONSOR_ID: &str = "FFFFFFFFFFFFFFFF";
const SERVER_LIST_URL: &str =
    "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed";
const SERVER_LIST_SIGNATURE_KEY: &str = concat!(
    "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH",
    "5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5",
    "OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot",
    "LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6",
    "/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G",
    "stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O",
    "geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8",
    "u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz",
    "31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal",
    "KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
);

/// Non-inproxy tunnel protocols (kept for future chained mode;
/// the shipped ConsoleClient binary validates this list strictly, so
/// standalone mode currently omits LimitTunnelProtocols entirely).
#[allow(dead_code)]
const NON_INPROXY_PROTOCOLS: &[&str] = &[
    "SSH",
    "OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
    "QUIC-OSSH",
    "SHADOWSOCKS-OSSH",
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
    "FRONTED-MEEK-CDN-QUIC-OSSH",
];

/// Find the ConsoleClient binary: `$PSIPHON_PATH`, then
/// `cores/psiphon/bin` walking up from cwd, then `$PATH`.
pub fn resolve_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("PSIPHON_PATH") {
        let pb = PathBuf::from(&p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    // System install (root-owned) first: the privileged daemon cannot
    // traverse a 0750 home directory to exec dev copies.
    let engine_dir = "psiphon";
    if let Ok(cores) = std::env::var("MULTIVPN_CORES_DIR") {
        let candidate = Path::new(&cores).join(engine_dir).join("bin").join("psiphon-tunnel-core");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    for base_dir in ["/usr/local/lib/multivpn/cores", "/opt/multivpn/cores"] {
        let candidate = Path::new(base_dir).join(engine_dir).join("bin").join("psiphon-tunnel-core");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let mut dir = std::env::current_dir().ok();
    for _ in 0..6 {
        let Some(d) = dir else { break };
        let candidate = d.join("cores/psiphon/bin/psiphon-tunnel-core");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    if let Ok(path) = std::env::var("PATH") {
        for part in path.split(':') {
            let candidate = Path::new(part).join("psiphon-tunnel-core");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Persistent data directory (remote server list cache lives here).
/// Migrates the legacy temp-dir cache (`/tmp/multivpn/psiphon`) once.
pub fn data_dir() -> PathBuf {
    let base = crate::paths::base_dir().join("psiphon");
    if !base.join("remote_server_list").exists() {
        if let Ok(p) = std::env::var("MULTIVPN_DATA_DIR") {
            if !p.is_empty() {
                let _ = std::fs::create_dir_all(&base);
                return base;
            }
        }
        let legacy = std::env::temp_dir().join("multivpn").join("psiphon");
        if legacy.join("remote_server_list").exists() {
            copy_tree(&legacy, &base);
        }
    }
    let _ = std::fs::create_dir_all(&base);
    base
}

fn copy_tree(src: &Path, dst: &Path) {
    let Ok(entries) = std::fs::read_dir(src) else {
        return;
    };
    let _ = std::fs::create_dir_all(dst);
    for entry in entries.flatten() {
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            copy_tree(&from, &to);
        } else {
            let _ = std::fs::copy(&from, &to);
        }
    }
}

fn csv_codes(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Build the ConsoleClient config JSON for a hop URI (legacy generic links).
pub fn build_config(hop: &Hop, port: u16, data_root: &Path) -> Result<serde_json::Value, String> {
    let link = parse_link(&hop.uri)?;
    let mut profile = PsiphonProfile {
        socks_port: port,
        ..Default::default()
    };
    if let Some(egress) = link.q("egress").filter(|s| !s.is_empty()) {
        profile.egress_region = egress.to_string();
    }
    if let Some(v) = link.q("upstream").filter(|s| !s.is_empty()) {
        profile.upstream_proxy_url = v.to_string();
    }
    Ok(build_config_from_profile(&profile, data_root))
}

/// Build the ConsoleClient config JSON from a saved profile. Only non-default
/// fields are emitted so the binary's strict validation stays happy.
pub fn build_config_from_profile(
    profile: &PsiphonProfile,
    data_root: &Path,
) -> serde_json::Value {
    let mut cfg = serde_json::json!({
        "PropagationChannelId": PROPAGATION_CHANNEL_ID,
        "SponsorId": SPONSOR_ID,
        "ClientPlatform": "Linux_multivpn",
        "ClientVersion": "1",
        "RemoteServerListURLs": [{ "URL": B64.encode(SERVER_LIST_URL) }],
        "RemoteServerListSignaturePublicKey": SERVER_LIST_SIGNATURE_KEY,
        "DataRootDirectory": data_root.to_string_lossy(),
        "LocalSocksProxyPort": profile.normalized_socks_port(),
        "EmitDiagnosticNotices": true,
        "EmitBytesTransferred": true,
        "EmitServerAlerts": true,
        "InproxyTunnelProtocolPreferProbability": 0.0,
        "InproxyTunnelProtocolSelectionProbability": 0.0,
    });
    if profile.http_port > 0 {
        cfg["LocalHttpProxyPort"] = json!(profile.http_port);
    } else {
        cfg["DisableLocalHTTPProxy"] = json!(true);
    }
    let region = profile.egress_region.trim().to_uppercase();
    if !region.is_empty() {
        cfg["EgressRegion"] = json!(region);
    }
    if profile.split_tunnel_own_region {
        cfg["SplitTunnelOwnRegion"] = json!(true);
    }
    let split = csv_codes(&profile.split_tunnel_regions);
    if !split.is_empty() {
        cfg["SplitTunnelRegions"] = json!(split);
    }
    let upstream = profile.upstream_proxy_url.trim();
    if !upstream.is_empty() {
        cfg["UpstreamProxyURL"] = json!(upstream);
    }
    let protocols: Vec<String> = profile
        .tunnel_protocols
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !protocols.is_empty() {
        cfg["LimitTunnelProtocols"] = json!(protocols);
    }
    if profile.tunnel_pool_size > 0 {
        cfg["TunnelPoolSize"] = json!(profile.tunnel_pool_size);
    }
    if profile.connection_worker_pool_size > 0 {
        cfg["ConnectionWorkerPoolSize"] = json!(profile.connection_worker_pool_size);
    }
    if profile.establish_timeout_secs > 0 {
        cfg["EstablishTunnelTimeoutSeconds"] = json!(profile.establish_timeout_secs);
    }
    if profile.establish_pause_secs > 0 {
        cfg["EstablishTunnelPausePeriodSeconds"] = json!(profile.establish_pause_secs);
    }
    if profile.network_latency_multiplier >= 1.0 {
        cfg["NetworkLatencyMultiplier"] = json!(profile.network_latency_multiplier);
    }
    if profile.limit_cpu_threads {
        cfg["LimitCPUThreads"] = json!(true);
    }
    cfg
}

/// Live state parsed from the notice log.
#[derive(Debug, Default, Clone)]
pub struct PsStatus {
    pub connected: bool,
    pub region: String,
    pub protocol: String,
    pub sent: u64,
    pub received: u64,
    pub regions: Vec<String>,
}

/// Scan notice-log text (JSON lines) for the latest tunnel state.
pub fn scan_notices(text: &str) -> PsStatus {
    let mut st = PsStatus::default();
    let mut delta_sent: u64 = 0;
    let mut delta_received: u64 = 0;
    let mut saw_total = false;
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(data) = v.get("data") else { continue };
        match v.get("noticeType").and_then(|n| n.as_str()) {
            Some("ConnectedServerRegion") => {
                if let Some(r) = data.get("serverRegion").and_then(|r| r.as_str()) {
                    if !r.is_empty() {
                        st.region = r.to_string();
                    }
                }
            }
            Some("ActiveTunnel") => {
                st.connected = true;
                if let Some(pr) = data.get("protocol").and_then(|p| p.as_str()) {
                    st.protocol = pr.to_string();
                }
            }
            Some("Tunnels") => {
                if data.get("count").and_then(|c| c.as_i64()).unwrap_or(0) == 0 {
                    st.connected = false;
                }
            }
            Some("BytesTransferred") => {
                // Delta since the previous such notice: accumulate.
                delta_sent += data.get("sent").and_then(|x| x.as_u64()).unwrap_or(0);
                delta_received += data.get("received").and_then(|x| x.as_u64()).unwrap_or(0);
            }
            Some("TotalBytesTransferred") => {
                saw_total = true;
                st.sent = data.get("sent").and_then(|x| x.as_u64()).unwrap_or(st.sent);
                st.received = data
                    .get("received")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(st.received);
            }
            Some("AvailableEgressRegions") => {
                if let Some(arr) = data.get("regions").and_then(|r| r.as_array()) {
                    if !arr.is_empty() {
                        st.regions = arr
                            .iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect();
                    }
                }
            }
            _ => {}
        }
    }
    if !saw_total {
        st.sent = delta_sent;
        st.received = delta_received;
    }
    st
}

/// One entry from the signed remote server list cached by the core.
#[derive(Debug, Clone)]
pub struct PsServerEntry {
    pub tag: String,
    pub region: String,
    pub ip_address: String,
    pub capabilities: Vec<String>,
    /// Legacy encoded form (`0 0 0 0 {json}`) used for TargetServerEntry.
    segment: String,
}

impl PsServerEntry {
    pub fn diagnostic_id(&self) -> &str {
        &self.tag[..self.tag.len().min(8)]
    }

    pub fn slim(&self) -> Value {
        json!({
            "tag": self.tag,
            "diagnostic_id": self.diagnostic_id(),
            "region": self.region,
            "ip_address": self.ip_address,
            "capabilities": self.capabilities,
        })
    }

    fn target_hex(&self) -> String {
        hex_encode(self.segment.as_bytes())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    // The payload wraps hex lines with newlines; skip whitespace.
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() % 2 != 0 {
        return Err("odd-length hex in server list".into());
    }
    let val = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("invalid hex in server list".into()),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Ok(out)
}

/// Parse the decoded signed server-list text into entries. The payload is a
/// sequence of `0 0 0 0 {json}` legacy-encoded entries.
pub fn parse_segments(text: &str) -> Result<Vec<PsServerEntry>, String> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while let Some(rel) = text[idx..].find('{') {
        let start = idx + rel;
        let mut stream = serde_json::Deserializer::from_str(&text[start..]).into_iter::<Value>();
        let Some(next) = stream.next() else { break };
        let Ok(entry) = next else { break };
        let end = start + stream.byte_offset();
        let tag = entry
            .get("tag")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string();
        if !tag.is_empty() {
            out.push(PsServerEntry {
                tag,
                region: entry
                    .get("region")
                    .and_then(|r| r.as_str())
                    .unwrap_or("")
                    .to_string(),
                ip_address: entry
                    .get("ipAddress")
                    .and_then(|r| r.as_str())
                    .unwrap_or("")
                    .to_string(),
                capabilities: entry
                    .get("capabilities")
                    .and_then(|c| c.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|c| c.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default(),
                segment: format!("0 0 0 0 {}", &text[start..end]),
            });
        }
        idx = end;
    }
    if out.is_empty() {
        return Err("no psiphon servers found in server list".into());
    }
    Ok(out)
}

/// Load every server entry from the core's cached signed server list.
pub fn load_server_entries() -> Result<Vec<PsServerEntry>, String> {
    let path = data_dir()
        .join("ca.psiphon.PsiphonTunnel.tunnel-core")
        .join("remote_server_list");
    let raw = std::fs::read(&path).map_err(|e| {
        format!("psiphon server list not available yet (connect once first): {e}")
    })?;
    let mut dec = flate2::read::ZlibDecoder::new(&raw[..]);
    let mut text = Vec::new();
    dec.read_to_end(&mut text)
        .map_err(|e| format!("cannot decompress psiphon server list: {e}"))?;
    let outer: Value =
        serde_json::from_slice(&text).map_err(|e| format!("server list envelope: {e}"))?;
    let hexdata = outer
        .get("data")
        .and_then(|d| d.as_str())
        .ok_or("server list has no data")?;
    let decoded = hex_decode(hexdata)?;
    let text = String::from_utf8_lossy(&decoded).into_owned();
    parse_segments(&text)
}

pub struct PsiphonProvider {
    binary: Option<PathBuf>,
    port: u16,
    data_dir: PathBuf,
    log_path: PathBuf,
    child: Mutex<Option<Child>>,
    status: Mutex<PsStatus>,
    started_at: Mutex<Option<Instant>>,
    active_profile: Mutex<Option<String>>,
    testing: Mutex<bool>,
}

impl PsiphonProvider {
    pub fn new() -> Self {
        Self::with_port(DEFAULT_PSIPHON_PORT)
    }

    pub fn with_port(port: u16) -> Self {
        let data_dir = data_dir();
        let _ = std::fs::create_dir_all(&data_dir);
        Self {
            binary: resolve_binary(),
            port,
            log_path: data_dir.join("psiphon.log"),
            data_dir,
            child: Mutex::new(None),
            status: Mutex::new(PsStatus::default()),
            started_at: Mutex::new(None),
            active_profile: Mutex::new(None),
            testing: Mutex::new(false),
        }
    }

    pub fn binary_available(&self) -> bool {
        self.binary.is_some()
    }

    fn config_path(&self) -> PathBuf {
        self.data_dir.join("psiphon.config.json")
    }

    fn log_tail(&self) -> String {
        let text = crate::singbox::read_tail(&self.log_path, 16 * 1024);
        let tail: Vec<&str> = text.lines().rev().take(3).collect();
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

    /// True only when a real SOCKS5 CONNECT through Psiphon succeeds.
    /// The local proxy port accepts connections before any tunnel exists,
    /// so a bare greeting is not a readiness signal.
    fn socks_ready_on(port: u16) -> bool {
        let mut stream = match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => s,
            Err(_) => return false,
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
        // Greeting: version 5, one method (no auth).
        if stream.write_all(&[5, 1, 0]).is_err() {
            return false;
        }
        let mut buf = [0u8; 2];
        if stream.read_exact(&mut buf).is_err() || buf != [5, 0] {
            return false;
        }
        // CONNECT www.cloudflare.com:443
        let host = b"www.cloudflare.com";
        let mut req = vec![5u8, 1, 0, 3, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&443u16.to_be_bytes());
        if stream.write_all(&req).is_err() {
            return false;
        }
        let mut reply = [0u8; 2];
        matches!(stream.read_exact(&mut reply), Ok(())) && reply == [5, 0]
    }

    /// Refresh the cached live status from the notice log tail.
    pub fn refresh_status(&self) -> PsStatus {
        let text = crate::singbox::read_tail(&self.log_path, 512 * 1024);
        let found = scan_notices(&text);
        let mut st = self.status.lock().unwrap();
        // Keep the last known non-empty values; the log tail may start
        // mid-stream after a restart without fresh notices yet.
        if !found.region.is_empty() {
            st.region = found.region;
        }
        if !found.protocol.is_empty() {
            st.protocol = found.protocol;
        }
        if found.sent > 0 {
            st.sent = found.sent;
        }
        if found.received > 0 {
            st.received = found.received;
        }
        if !found.regions.is_empty() {
            st.regions = found.regions;
        }
        st.connected = found.connected;
        st.clone()
    }

    pub fn child_alive(&self) -> bool {
        self.child
            .lock()
            .unwrap()
            .as_mut()
            .map(|c| matches!(c.try_wait(), Ok(None)))
            .unwrap_or(false)
    }

    pub fn status_state(&self) -> &'static str {
        if !self.child_alive() {
            return "stopped";
        }
        if self.refresh_status().connected {
            "connected"
        } else {
            "starting"
        }
    }

    pub fn active_profile(&self) -> Option<String> {
        self.active_profile.lock().unwrap().clone()
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at
            .lock()
            .unwrap()
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0)
    }

    pub fn info(&self) -> Value {
        let st = self.refresh_status();
        let alive = self.child_alive();
        let status = if st.connected && alive {
            "connected"
        } else if alive {
            "connecting"
        } else {
            "disconnected"
        };
        json!({
            "ok": true,
            "status": status,
            "region": st.region,
            "protocol": st.protocol,
            "regions": st.regions,
            "sent_bytes": st.sent,
            "received_bytes": st.received,
            "active_profile": self.active_profile(),
            "uptime_secs": self.uptime_secs(),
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

    /// Start Psiphon from a saved profile (all of its settings applied).
    pub fn start_profile(&self, profile: &PsiphonProfile) -> Result<Endpoint, String> {
        let port = profile.normalized_socks_port();
        let config = build_config_from_profile(profile, &self.data_dir);
        let res = self.launch(&config, port);
        if res.is_ok() {
            *self.active_profile.lock().unwrap() = Some(profile.id.clone());
        }
        res
    }

    fn launch(&self, config: &Value, port: u16) -> Result<Endpoint, String> {
        let binary = self
            .binary
            .clone()
            .ok_or("psiphon-tunnel-core binary not found (set PSIPHON_PATH or place it in cores/psiphon/bin/)")?;
        self.stop();
        {
            let mut st = self.status.lock().unwrap();
            let regions = std::mem::take(&mut st.regions);
            *st = PsStatus {
                regions,
                ..Default::default()
            };
        }
        *self.started_at.lock().unwrap() = Some(Instant::now());
        std::fs::write(self.config_path(), config.to_string())
            .map_err(|e| format!("cannot write psiphon config: {e}"))?;

        let log_file = File::create(&self.log_path)
            .map_err(|e| format!("cannot create psiphon log file: {e}"))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("cannot clone psiphon log handle: {e}"))?;
        let mut child = Command::new(&binary)
            .args([
                "-config",
                &self.config_path().to_string_lossy(),
                "-dataRootDirectory",
                &self.data_dir.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("cannot spawn psiphon-tunnel-core: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(READY_TIMEOUT_SECS);
        let gen = crate::engine::connect_generation();
        loop {
            if crate::engine::connect_cancelled(gen) {
                let _ = child.kill();
                *self.started_at.lock().unwrap() = None;
                return Err(crate::engine::CANCELLED_ERROR.into());
            }
            if let Ok(Some(status)) = child.try_wait() {
                *self.started_at.lock().unwrap() = None;
                return Err(format!("psiphon exited ({status}): {}", self.log_tail()));
            }
            if Self::socks_ready_on(port) {
                break;
            }
            if Instant::now() > deadline {
                let tail = self.log_tail();
                let _ = child.kill();
                *self.started_at.lock().unwrap() = None;
                return Err(format!("psiphon did not become ready: {tail}"));
            }
            std::thread::sleep(Duration::from_millis(500));
        }

        *self.child.lock().unwrap() = Some(child);
        self.refresh_status();
        Ok(Endpoint::Socks { port })
    }

    /// Slim list of every server in the signed remote server list.
    pub fn servers(&self) -> Result<Vec<Value>, String> {
        Ok(load_server_entries()?
            .iter()
            .map(|e| e.slim())
            .collect())
    }

    fn test_one_on(
        binary: &Path,
        entry: &PsServerEntry,
        timeout_secs: u64,
        port: u16,
        workdir: &Path,
    ) -> Value {
        let started = Instant::now();
        let gen = crate::engine::connect_generation();
        let fail = |err: String| {
            json!({
                "tag": entry.tag,
                "region": entry.region,
                "connected": false,
                "ms": Value::Null,
                "protocol": "",
                "error": err,
            })
        };
        let _ = std::fs::create_dir_all(workdir);
        let profile = PsiphonProfile {
            socks_port: port,
            establish_timeout_secs: timeout_secs.min(u16::MAX as u64) as u16,
            establish_pause_secs: 1,
            ..Default::default()
        };
        let mut cfg = build_config_from_profile(&profile, workdir);
        cfg["TargetServerEntry"] = json!(entry.target_hex());
        let cfg_path = workdir.join("psiphon-test.config.json");
        let log_path = workdir.join("psiphon-test.log");
        if let Err(e) = std::fs::write(&cfg_path, cfg.to_string()) {
            return fail(format!("cannot write test config: {e}"));
        }
        let log_file = match File::create(&log_path) {
            Ok(f) => f,
            Err(e) => return fail(format!("cannot create test log: {e}")),
        };
        let log_err = match log_file.try_clone() {
            Ok(f) => f,
            Err(e) => return fail(format!("cannot clone test log handle: {e}")),
        };
        let mut child = match Command::new(binary)
            .args([
                "-config",
                &cfg_path.to_string_lossy(),
                "-dataRootDirectory",
                &workdir.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return fail(format!("cannot spawn psiphon: {e}")),
        };
        let deadline = Instant::now() + Duration::from_secs(timeout_secs + 6);
        let mut outcome: Option<Value> = None;
        loop {
            if crate::engine::connect_cancelled(gen) {
                outcome = Some(fail(crate::engine::CANCELLED_ERROR.into()));
                break;
            }
            if let Ok(Some(status)) = child.try_wait() {
                let text = crate::singbox::read_tail(&log_path, 64 * 1024);
                let tail: Vec<&str> = text.lines().rev().take(2).collect();
                let hint = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
                outcome = Some(fail(format!("psiphon exited ({status}): {hint}")));
                break;
            }
            if Self::socks_ready_on(port) {
                let ms = started.elapsed().as_millis() as u64;
                let st = scan_notices(&crate::singbox::read_tail(&log_path, 128 * 1024));
                outcome = Some(json!({
                    "tag": entry.tag,
                    "region": entry.region,
                    "connected": true,
                    "ms": ms,
                    "protocol": st.protocol,
                    "error": Value::Null,
                }));
                break;
            }
            if Instant::now() > deadline {
                outcome = Some(fail("timeout".into()));
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let dl = Instant::now() + Duration::from_secs(3);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                _ if Instant::now() > dl => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                _ => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        outcome.unwrap_or_else(|| fail("unknown test failure".into()))
    }

    /// Test one server by tag: pin the core to it (TargetServerEntry) and
    /// check whether a real SOCKS CONNECT succeeds within the timeout.
    pub fn test_server(&self, tag: &str, timeout_secs: u64) -> Result<Value, String> {
        if self.child_alive() {
            return Err("disconnect psiphon first to test a single server".into());
        }
        let timeout_secs = timeout_secs.clamp(5, 60);
        let Ok(mut testing) = self.testing.try_lock() else {
            return Err("a server test is already running".into());
        };
        *testing = true;
        let res = (|| {
            let binary = self
                .binary
                .clone()
                .ok_or("psiphon binary not found")?;
            let list = load_server_entries()?;
            let entry = list
                .iter()
                .find(|e| e.tag == tag)
                .ok_or_else(|| format!("unknown psiphon server tag: {tag}"))?;
            Ok(Self::test_one_on(
                &binary,
                entry,
                timeout_secs,
                TEST_SOCKS_PORT,
                &self.data_dir,
            ))
        })();
        *testing = false;
        res
    }

    /// Test many servers in parallel (4 workers, one temp data dir each).
    /// Results come back in the same order as `tags`. Honours cancellation:
    /// untested entries are reported with the cancelled error.
    pub fn test_servers(&self, tags: &[String], timeout_secs: u64) -> Result<Vec<Value>, String> {
        if self.child_alive() {
            return Err("disconnect psiphon first to test servers".into());
        }
        let timeout_secs = timeout_secs.clamp(5, 60);
        let Ok(mut testing) = self.testing.try_lock() else {
            return Err("a server test is already running".into());
        };
        *testing = true;
        let result = self.test_servers_inner(tags, timeout_secs);
        *testing = false;
        result
    }

    fn test_servers_inner(
        &self,
        tags: &[String],
        timeout_secs: u64,
    ) -> Result<Vec<Value>, String> {
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let binary = self
            .binary
            .clone()
            .ok_or("psiphon binary not found")?;
        let list = load_server_entries()?;
        let by_tag: HashMap<String, &PsServerEntry> =
            list.iter().map(|e| (e.tag.clone(), e)).collect();
        let gen = crate::engine::connect_generation();
        let mut results: Vec<Value> = tags
            .iter()
            .map(|t| {
                json!({
                    "tag": t, "region": "", "connected": false,
                    "ms": Value::Null, "protocol": "", "error": "not tested",
                })
            })
            .collect();
        let mut queue: Vec<usize> = Vec::new();
        for (i, t) in tags.iter().enumerate() {
            match by_tag.get(t.as_str()) {
                Some(e) => {
                    results[i]["region"] = json!(e.region);
                    queue.push(i);
                }
                None => {
                    results[i]["error"] = json!(format!("unknown psiphon server tag: {t}"));
                }
            }
        }
        if queue.is_empty() {
            return Ok(results);
        }
        let results = Mutex::new(results);
        let next = AtomicUsize::new(0);
        let workers = 4usize.min(queue.len());
        std::thread::scope(|scope| {
            for slot in 0..workers {
                let next = &next;
                let results = &results;
                let queue = &queue;
                let by_tag = &by_tag;
                let binary = &binary;
                scope.spawn(move || {
                    let port = TEST_SOCKS_PORT + slot as u16;
                    let workdir = std::env::temp_dir().join(format!(
                        "multivpn-psitest-{slot}-{}",
                        std::process::id()
                    ));
                    let _ = std::fs::remove_dir_all(&workdir);
                    loop {
                        let qi = next.fetch_add(1, Ordering::SeqCst);
                        if qi >= queue.len() {
                            break;
                        }
                        let idx = queue[qi];
                        let tag = &tags[idx];
                        if crate::engine::connect_cancelled(gen) {
                            results.lock().unwrap()[idx] = json!({
                                "tag": tag,
                                "region": by_tag[tag.as_str()].region,
                                "connected": false,
                                "ms": Value::Null,
                                "protocol": "",
                                "error": crate::engine::CANCELLED_ERROR,
                            });
                            continue;
                        }
                        let res = Self::test_one_on(
                            binary,
                            by_tag[tag.as_str()],
                            timeout_secs,
                            port,
                            &workdir,
                        );
                        results.lock().unwrap()[idx] = res;
                    }
                    let _ = std::fs::remove_dir_all(&workdir);
                });
            }
        });
        Ok(results.into_inner().unwrap())
    }

}

impl Default for PsiphonProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl Provider for PsiphonProvider {
    fn kind(&self) -> EngineKind {
        EngineKind::Psiphon
    }

    fn start(&self, hop: &Hop) -> Result<Endpoint, String> {
        if let Some(id) = crate::psiphon_profile::profile_id_from_uri(&hop.uri) {
            let profile = crate::psiphon_profile::get(&id)
                .ok_or_else(|| format!("unknown psiphon profile: {id}"))?;
            return self.start_profile(&profile);
        }
        let config = build_config(hop, self.port, &self.data_dir)?;
        self.launch(&config, self.port)
    }

    fn stop(&self) {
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
                        break;
                    }
                    _ => std::thread::sleep(Duration::from_millis(100)),
                }
            }
        }
        self.status.lock().unwrap().connected = false;
        *self.started_at.lock().unwrap() = None;
        *self.active_profile.lock().unwrap() = None;
    }

    fn running(&self) -> bool {
        self.child_alive() && self.refresh_status().connected
    }
}

/// One shared Arc backs both `global_provider()` and the provider registry,
/// so status queries and `disconnect` always act on the same child process.
fn global_arc() -> &'static Arc<PsiphonProvider> {
    static PROVIDER: OnceLock<Arc<PsiphonProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| Arc::new(PsiphonProvider::new()))
}

pub fn global_provider() -> &'static PsiphonProvider {
    global_arc().as_ref()
}

/// Shared provider handle for the chain registry.
pub fn global_provider_arc() -> Arc<dyn Provider> {
    global_arc().clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_carries_server_list_and_socks_port() {
        let hop = Hop {
            engine: EngineKind::Psiphon,
            uri: "psiphon://#Auto".into(),
            label: "Psiphon".into(),
        };
        let cfg = build_config(&hop, 1080, Path::new("/tmp/psi-data")).unwrap();
        assert_eq!(cfg["LocalSocksProxyPort"], 1080);
        assert_eq!(cfg["PropagationChannelId"], "FFFFFFFFFFFFFFFF");
        let url_b64 = cfg["RemoteServerListURLs"][0]["URL"].as_str().unwrap();
        let decoded = B64.decode(url_b64).unwrap();
        assert_eq!(decoded, SERVER_LIST_URL.as_bytes());
        // Standalone mode omits LimitTunnelProtocols (binary validates strictly).
        assert!(cfg.get("LimitTunnelProtocols").is_none());
    }

    #[test]
    fn egress_param_maps_to_region() {
        let hop = Hop {
            engine: EngineKind::Psiphon,
            uri: "psiphon://?egress=DE#DE".into(),
            label: "DE".into(),
        };
        let cfg = build_config(&hop, 1080, Path::new("/tmp/psi-data")).unwrap();
        assert_eq!(cfg["EgressRegion"], "DE");
    }

    #[test]
    fn binary_resolves_when_present() {
        let p = PsiphonProvider::new();
        if !p.binary_available() {
            eprintln!("psiphon binary not found; skipping");
        }
    }

    #[test]
    fn profile_config_maps_all_fields() {
        let profile = PsiphonProfile {
            egress_region: "de".into(),
            split_tunnel_own_region: true,
            split_tunnel_regions: "IR, cn".into(),
            socks_port: 18108,
            http_port: 18109,
            upstream_proxy_url: " socks5://127.0.0.1:1080 ".into(),
            tunnel_protocols: "OSSH, TLS-OSSH".into(),
            tunnel_pool_size: 2,
            connection_worker_pool_size: 4,
            establish_timeout_secs: 60,
            establish_pause_secs: 3,
            network_latency_multiplier: 1.5,
            limit_cpu_threads: true,
            ..Default::default()
        };
        let cfg = build_config_from_profile(&profile, Path::new("/tmp/psi-data"));
        assert_eq!(cfg["EgressRegion"], "DE");
        assert_eq!(cfg["SplitTunnelOwnRegion"], true);
        assert_eq!(cfg["SplitTunnelRegions"][0], "IR");
        assert_eq!(cfg["SplitTunnelRegions"][1], "CN");
        assert_eq!(cfg["LocalSocksProxyPort"], 18108);
        assert_eq!(cfg["LocalHttpProxyPort"], 18109);
        assert_eq!(cfg["UpstreamProxyURL"], "socks5://127.0.0.1:1080");
        assert_eq!(cfg["LimitTunnelProtocols"][1], "TLS-OSSH");
        assert_eq!(cfg["TunnelPoolSize"], 2);
        assert_eq!(cfg["ConnectionWorkerPoolSize"], 4);
        assert_eq!(cfg["EstablishTunnelTimeoutSeconds"], 60);
        assert_eq!(cfg["EstablishTunnelPausePeriodSeconds"], 3);
        assert_eq!(cfg["NetworkLatencyMultiplier"], 1.5);
        assert_eq!(cfg["LimitCPUThreads"], true);
    }

    #[test]
    fn default_profile_config_omits_optional_fields() {
        let cfg = build_config_from_profile(
            &PsiphonProfile::default(),
            Path::new("/tmp/psi-data"),
        );
        assert_eq!(cfg["LocalSocksProxyPort"], 1080);
        assert_eq!(cfg["DisableLocalHTTPProxy"], true);
        assert!(cfg.get("EgressRegion").is_none());
        assert!(cfg.get("LimitTunnelProtocols").is_none());
        assert!(cfg.get("NetworkLatencyMultiplier").is_none());
    }

    #[test]
    fn parse_segments_extracts_entries() {
        let text = concat!(
            "0 0 0 0 {\"tag\":\"abc12345xyz\",\"region\":\"DE\",\"ipAddress\":\"1.2.3.4\",",
            "\"capabilities\":[\"SSH\",\"QUIC\"]} ",
            "0 0 0 0 {\"tag\":\"def67890qwe\",\"region\":\"US\",\"ipAddress\":\"5.6.7.8\"}"
        );
        let entries = parse_segments(text).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].region, "DE");
        assert_eq!(entries[0].diagnostic_id(), "abc12345");
        assert_eq!(entries[0].capabilities, vec!["SSH", "QUIC"]);
        assert!(entries[0].target_hex().starts_with("3020302030203020"));
    }

    #[test]
    fn scan_notices_extracts_live_state() {
        let text = [
            r#"{"data":{"regions":[]},"noticeType":"AvailableEgressRegions"}"#,
            r#"{"data":{"regions":["DE","US"]},"noticeType":"AvailableEgressRegions"}"#,
            r#"{"data":{"diagnosticID":"x","protocol":"TLS-OSSH"},"noticeType":"ActiveTunnel"}"#,
            r#"{"data":{"serverRegion":"US"},"noticeType":"ConnectedServerRegion"}"#,
            r#"{"data":{"received":4712,"sent":1981},"noticeType":"TotalBytesTransferred"}"#,
            "not json",
        ]
        .join("\n");
        let st = scan_notices(&text);
        assert!(st.connected);
        assert_eq!(st.region, "US");
        assert_eq!(st.protocol, "TLS-OSSH");
        assert_eq!(st.sent, 1981);
        assert_eq!(st.received, 4712);
        assert_eq!(st.regions, vec!["DE", "US"]);
    }
}
