//! Aether provider (Phase 2).
//!
//! Aether runs as a Provider hop: it terminates its own tunnel
//! (MASQUE/WireGuard to Cloudflare WARP) and exposes a local SOCKS5
//! endpoint that the sing-box composer dials through (ARCHITECTURE.md §4.8).
//!
//! Identity files (`aether.toml`, `aether-masque.toml`, last-connection)
//! are written next to the config path Aether is started with, so the
//! provider always passes an explicit `--config` inside a persistent
//! data directory. Deleting those files would re-register the device on
//! every start and eventually get rate-limited by Cloudflare.

use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::chain::{Endpoint, Hop, Provider};
use crate::engine::EngineKind;
use crate::profile::parse_link;

pub const DEFAULT_AETHER_PORT: u16 = 1819;
const READY_TIMEOUT_SECS: u64 = 120;

/// Find the aether binary: `$AETHER_PATH`, then `cores/aether/bin` walking
/// up from the cwd, then `$PATH`.
pub fn resolve_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("AETHER_PATH") {
        let pb = PathBuf::from(&p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    // System install (root-owned) first: the privileged daemon cannot
    // traverse a 0750 home directory to exec dev copies.
    let engine_dir = "aether";
    if let Ok(cores) = std::env::var("MULTIVPN_CORES_DIR") {
        let candidate = Path::new(&cores).join(engine_dir).join("bin").join("aether");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    for base_dir in ["/usr/local/lib/multivpn/cores", "/opt/multivpn/cores"] {
        let candidate = Path::new(base_dir).join(engine_dir).join("bin").join("aether");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let mut dir = std::env::current_dir().ok();
    for _ in 0..6 {
        let Some(d) = dir else { break };
        let candidate = d.join("cores/aether/bin/aether");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    if let Ok(path) = std::env::var("PATH") {
        for part in path.split(':') {
            let candidate = Path::new(part).join("aether");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Persistent data directory holding Aether identity files.
pub fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("MULTIVPN_DATA_DIR") {
        return PathBuf::from(p);
    }
    std::env::temp_dir().join("multivpn").join("aether")
}

/// Build CLI args for an Aether hop from its share link query params.
///
/// Recognized params: `protocol`/`mode` (masque|wg|wg-over-masque/gool|gool-classic|mim),
/// `transport` (h3|h2), `scan` (smart|turbo|balanced|thorough|verified|ironclad),
/// `h2=1`, `peer=ip:port`, `sni=<csv>`, `noize=<profile>`, `fragment=1`,
/// `opener=<what>`, `nat64=<spec>`, `handshake_via=<CC|url>`, `exit_loc=<spec>`.
pub fn build_args(hop: &Hop, port: u16, config_path: &Path) -> Result<Vec<String>, String> {
    let link = parse_link(&hop.uri)?;
    let q = |k: &str| {
        link.q(k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let has_query_protocol = q("protocol").is_some();
    let mode_raw = q("protocol")
        .or_else(|| q("mode"))
        .unwrap_or_else(|| {
            let host = link.host.trim();
            if matches!(host, "masque" | "wg" | "gool" | "gool-classic" | "mim") {
                host.to_string()
            } else {
                "masque".to_string()
            }
        });
    let mode_flag = match mode_raw.to_ascii_lowercase().as_str() {
        "wg" | "wireguard" => "wg",
        "gool" | "wg-over-masque" | "wg_over_masque" | "wiw" => "gool",
        "gool-classic" => "gool-classic",
        "mim" | "masque-in-masque" => "mim",
        "masque" => "masque",
        _ => "masque",
    }
    .to_string();
    let scan_raw = q("scan").unwrap_or_else(|| {
        if has_query_protocol {
            "turbo".into()
        } else {
            "balanced".into()
        }
    });
    let scan = if scan_raw == "smart" {
        "verified".to_string()
    } else {
        scan_raw
    };

    let mut args = vec![
        format!("--{mode_flag}"),
        "--scan".to_string(),
        scan,
        "-4".to_string(),
        "--bind".to_string(),
        format!("127.0.0.1:{port}"),
        "--config".to_string(),
        config_path.to_string_lossy().into_owned(),
        "--quick-reconnect".to_string(),
    ];
    if q("h2").as_deref() == Some("1") || q("transport").as_deref() == Some("h2") {
        args.push("--h2".to_string());
    }
    for (key, flag) in [
        ("peer", "--peer"),
        ("wg_peer", "--wg-peer"),
        ("h2_peer", "--h2-peer"),
        ("gool_peer", "--gool-peer"),
        ("nat64", "--nat64"),
        ("wiw_outer", "--wiw-outer"),
        ("wiw_inner", "--wiw-inner"),
        ("mim_outer", "--mim-outer"),
        ("mim_inner", "--mim-inner"),
    ] {
        if let Some(v) = q(key) {
            args.push(flag.to_string());
            args.push(v);
        }
    }
    if let Some(sni) = q("sni").or_else(|| q("masque_sni")).or_else(|| q("masque-sni")) {
        args.push("--masque-sni".to_string());
        args.push(sni);
    }
    if let Some(noize) = q("noize") {
        args.push("--noize".to_string());
        args.push(noize);
    }
    if matches!(q("fragment").as_deref(), Some("1") | Some("true")) {
        args.push("--fragment".to_string());
    }
    if let Some(opener) = q("opener") {
        args.push("--opener".to_string());
        args.push(opener);
    }
    if let Some(hv) = q("handshake_via").or_else(|| q("handshake-via")) {
        args.push("--handshake-via".to_string());
        args.push(hv);
    }
    if let Some(el) = q("exit_loc").or_else(|| q("exit-loc")) {
        args.push("--exit-loc".to_string());
        args.push(el);
    }
    Ok(args)
}

pub struct AetherProvider {
    binary: Option<PathBuf>,
    port: u16,
    data_dir: PathBuf,
    log_path: PathBuf,
    child: Mutex<Option<Child>>,
    last_strategy: Mutex<Option<String>>,
}

impl AetherProvider {
    pub fn new() -> Self {
        Self::with_port(DEFAULT_AETHER_PORT)
    }

    pub fn with_port(port: u16) -> Self {
        let data_dir = data_dir();
        let _ = std::fs::create_dir_all(&data_dir);
        Self {
            binary: resolve_binary(),
            port,
            log_path: data_dir.join("aether.log"),
            data_dir,
            child: Mutex::new(None),
            last_strategy: Mutex::new(None),
        }
    }

    pub fn last_strategy(&self) -> Option<String> {
        self.last_strategy.lock().unwrap().clone()
    }

    pub fn binary_available(&self) -> bool {
        self.binary.is_some()
    }

    fn config_path(&self) -> PathBuf {
        self.data_dir.join("aether.toml")
    }

    /// SOCKS5 greeting probe on an arbitrary port: true once Aether serves
    /// its local proxy there.
    fn socks_ready_on(port: u16) -> bool {
        let mut stream = match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => s,
            Err(_) => return false,
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        if stream.write_all(&[5, 1, 0]).is_err() {
            return false;
        }
        let mut buf = [0u8; 2];
        matches!(stream.read_exact(&mut buf), Ok(())) && buf == [5, 0]
    }

    /// Start Aether from a saved profile (with optional smart pre-probe & fallback cascade).
    pub fn start_profile(
        &self,
        profile: &crate::aether_profile::AetherProfile,
    ) -> Result<Endpoint, String> {
        self.stop();
        *self.last_strategy.lock().unwrap() = None;
        let log_path = profile.identity_dir().join("aether.log");
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        if profile.smart_fallback || profile.scan == "smart" {
            return self.start_smart_cascade(profile, &log_path);
        }

        let args = profile.to_args();
        let ep = self.launch_with_timeout(
            &args,
            profile.socks_port(),
            &log_path,
            Duration::from_secs(READY_TIMEOUT_SECS),
        )?;
        *self.last_strategy.lock().unwrap() = Some(format!(
            "{} ({})",
            profile.protocol.to_uppercase(),
            profile.transport
        ));
        Ok(ep)
    }

    fn start_smart_cascade(
        &self,
        base: &crate::aether_profile::AetherProfile,
        log_path: &Path,
    ) -> Result<Endpoint, String> {
        let gen = crate::engine::connect_generation();
        if crate::engine::connect_cancelled(gen) {
            return Err(crate::engine::CANCELLED_ERROR.into());
        }

        // Fast ~2.5s pre-probe on the user's current network to rank clean SNIs,
        // detect ClientHello DPI resets (--fragment), and spot working H2/UDP edges.
        let plan = crate::aether_probe::build_smart_plan(&base.masque_sni);
        if crate::engine::connect_cancelled(gen) {
            return Err(crate::engine::CANCELLED_ERROR.into());
        }

        let port = base.socks_port();
        let mut sni_parts: Vec<String> = Vec::new();
        for part in base.masque_sni.split(',') {
            let p = part.trim();
            if !p.is_empty() && !sni_parts.iter().any(|x| x == p) {
                sni_parts.push(p.to_string());
            }
        }
        for part in plan.sni_csv.split(',') {
            let p = part.trim();
            if !p.is_empty() && !sni_parts.iter().any(|x| x == p) {
                sni_parts.push(p.to_string());
            }
        }
        let sni_csv = sni_parts.join(",");
        let use_fragment = base.fragment || plan.needs_fragment;

        let mut candidates: Vec<(String, crate::aether_profile::AetherProfile, u64)> = Vec::new();

        // 1. User's primary strategy enriched with probed clean SNI + fragmentation hint.
        // NOTE: do not force `plan.best_h2_peer`/`best_udp_peer` here. Those come from
        // a TLS-ServerHello-only probe and can pick a Cloudflare CDN edge that answers
        // MASQUE connect-ip with HTTP 400/403; Aether's own deep scan verifies connect-ip
        // and the data plane before selecting a gateway.
        let mut primary = base.clone();
        if primary.masque_sni.trim().is_empty() {
            primary.masque_sni = sni_csv.clone();
        }
        if plan.needs_fragment {
            primary.fragment = true;
        }
        if primary.noize.trim().is_empty() {
            primary.noize = if primary.protocol == "wg" {
                "gfw".into()
            } else {
                "firewall".into()
            };
        }
        candidates.push((
            format!("Primary {}/{}", primary.protocol.to_uppercase(), primary.transport),
            primary,
            24,
        ));

        // 2. If primary used H3 (or non-H2), fallback to MASQUE H2 verified scan.
        if !(base.protocol == "masque" && base.transport == "h2") {
            let mut h2_probed = base.clone();
            h2_probed.protocol = "masque".into();
            h2_probed.transport = "h2".into();
            h2_probed.scan = "verified".into();
            h2_probed.noize = "firewall".into();
            h2_probed.fragment = use_fragment;
            h2_probed.masque_sni = sni_csv.clone();
            h2_probed.peer = String::new();
            h2_probed.startup_secs = 18;
            h2_probed.validate_secs = 8;
            candidates.push(("Fallback MASQUE H2 Verified".into(), h2_probed, 24));
        }

        // 3. MASQUE H2 fresh deep scan (turbo: stops at the first connect-ip + data-plane
        // verified gateway). Balanced mode sweeps thousands of candidates and blows the
        // startup budget, so turbo is used here; fragment is only enabled when DPI detected it.
        let mut h2_scan = base.clone();
        h2_scan.protocol = "masque".into();
        h2_scan.transport = "h2".into();
        h2_scan.scan = "turbo".into();
        h2_scan.noize = "firewall".into();
        h2_scan.fragment = use_fragment;
        h2_scan.quick_reconnect = false;
        h2_scan.peer = String::new();
        h2_scan.masque_sni = sni_csv.clone();
        h2_scan.startup_secs = 30;
        candidates.push(("Fallback MASQUE H2 Fresh Scan".into(), h2_scan, 36));

        // 4. WireGuard + GFW obfuscation fallback (turbo scan: first verified endpoint).
        if base.protocol != "wg" {
            let mut wg = base.clone();
            wg.protocol = "wg".into();
            wg.noize = "gfw".into();
            wg.scan = "turbo".into();
            wg.peer = String::new();
            wg.quick_reconnect = false;
            candidates.push(("Fallback WireGuard (gfw noize)".into(), wg, 36));
        }

        let mut errors = Vec::new();
        for (label, cand, wait_secs) in candidates {
            if crate::engine::connect_cancelled(gen) {
                self.stop();
                return Err(crate::engine::CANCELLED_ERROR.into());
            }
            let args = cand.to_args();
            match self.launch_with_timeout(&args, port, log_path, Duration::from_secs(wait_secs)) {
                Ok(ep) => {
                    *self.last_strategy.lock().unwrap() = Some(format!(
                        "{label} · SNI={}",
                        cand.masque_sni.split(',').next().unwrap_or("auto")
                    ));
                    return Ok(ep);
                }
                Err(e) if e == crate::engine::CANCELLED_ERROR => return Err(e),
                Err(e) => {
                    self.stop();
                    errors.push(format!("{label}: {e}"));
                }
            }
        }
        Err(format!(
            "Smart Aether failed all strategies ({})",
            errors.join(" | ")
        ))
    }

    /// Spawn `aether` with `args` and wait until its local SOCKS5 port answers.
    fn launch(&self, args: &[String], port: u16, log_path: &Path) -> Result<Endpoint, String> {
        self.launch_with_timeout(
            args,
            port,
            log_path,
            Duration::from_secs(READY_TIMEOUT_SECS),
        )
    }

    fn launch_with_timeout(
        &self,
        args: &[String],
        port: u16,
        log_path: &Path,
        timeout: Duration,
    ) -> Result<Endpoint, String> {
        let binary = self
            .binary
            .clone()
            .ok_or("aether binary not found (set AETHER_PATH or place it in cores/aether/bin/)")?;
        let log_file = File::create(log_path)
            .map_err(|e| format!("cannot create aether log file: {e}"))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("cannot clone aether log handle: {e}"))?;
        let mut cmd = Command::new(&binary);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err));
        // `--handshake-via <CC|url>` (region form) starts a local Psiphon
        // helper; point Aether at our bundled psiphon client when available.
        if std::env::var_os("AETHER_PSIPHON_BIN").is_none() {
            if let Some(psiphon) = crate::psiphon::resolve_binary() {
                cmd.env("AETHER_PSIPHON_BIN", psiphon);
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot spawn aether: {e}"))?;

        let deadline = Instant::now() + timeout;
        let gen = crate::engine::connect_generation();
        loop {
            if crate::engine::connect_cancelled(gen) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(crate::engine::CANCELLED_ERROR.into());
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("aether exited ({status}): {}", tail_of(log_path)));
            }
            if Self::socks_ready_on(port) {
                break;
            }
            // Fail fast in smart cascade when a forced peer rejects `connect-ip` (e.g. HTTP 400
            // from a Cloudflare CDN IP instead of a MASQUE edge) instead of looping 24s.
            if args.iter().any(|a| a == "--peer") {
                let tail = crate::singbox::read_tail(log_path, 4096);
                let bad_400 = tail.matches("connect-ip status: 400").count() >= 2
                    || tail.matches("connect-ip status: 403").count() >= 2;
                if bad_400 {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("peer rejected MASQUE connect-ip (HTTP 400/403)".into());
                }
            }
            if Instant::now() > deadline {
                let tail = tail_of(log_path);
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("aether did not become ready: {tail}"));
            }
            std::thread::sleep(Duration::from_millis(300));
        }

        *self.child.lock().unwrap() = Some(child);
        Ok(Endpoint::Socks { port })
    }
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

impl Default for AetherProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl Provider for AetherProvider {
    fn kind(&self) -> EngineKind {
        EngineKind::Aether
    }

    fn start(&self, hop: &Hop) -> Result<Endpoint, String> {
        // Hiddify-style query-only links (`aether://?protocol=...&nat64=...`):
        // map to a full profile and run it through the profile pipeline.
        if let Some(profile) = crate::aether_profile::from_aether_uri(&hop.uri) {
            self.stop();
            return self.start_profile(&profile);
        }
        // `aether://<profile-id>` runs a saved profile with every flag it
        // carries; `aether://auto` runs a smart MASQUE+fallback profile;
        // anything else keeps the query-string builder.
        if let Some(id) = crate::aether_profile::profile_id_from_uri(&hop.uri) {
            self.stop();
            let profile = crate::aether_profile::get(&id)
                .ok_or_else(|| format!("unknown aether profile: {id}"))?;
            return self.start_profile(&profile);
        }
        if hop.uri.starts_with("aether://auto") {
            let smart = crate::aether_profile::AetherProfile {
                id: "smart-hop".into(),
                name: "Smart Auto".into(),
                protocol: "masque".into(),
                transport: "h3".into(),
                scan: "smart".into(),
                smart_fallback: true,
                noize: "firewall".into(),
                bind: format!("127.0.0.1:{}", self.port),
                ..Default::default()
            };
            return self.start_profile(&smart);
        }
        self.stop();
        let args = build_args(hop, self.port, &self.config_path())?;
        self.launch(&args, self.port, &self.log_path)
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
    }

    fn running(&self) -> bool {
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
}

/// Process-wide Aether provider used by the FFI bridge.
/// One shared Arc backs both `global_provider()` and the provider registry,
/// so `disconnect` really stops the child this provider spawned.
fn global_arc() -> &'static std::sync::Arc<AetherProvider> {
    static PROVIDER: OnceLock<std::sync::Arc<AetherProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| std::sync::Arc::new(AetherProvider::new()))
}

pub fn global_provider_arc() -> std::sync::Arc<AetherProvider> {
    global_arc().clone()
}

pub fn global_provider() -> &'static AetherProvider {
    global_arc().as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_resolves_when_present() {
        let p = AetherProvider::new();
        if !p.binary_available() {
            eprintln!("aether binary not found; skipping");
            return;
        }
        let hop = Hop {
            engine: EngineKind::Aether,
            uri: "aether://masque#Test".into(),
            label: "Test".into(),
        };
        let args = build_args(&hop, 1819, &p.config_path()).unwrap();
        assert!(args.contains(&"--masque".to_string()));
        assert!(args.contains(&"127.0.0.1:1819".to_string()));
        assert!(args.iter().any(|a| a.ends_with("aether.toml")));
    }

    #[test]
    fn wg_mode_and_peer_are_mapped() {
        let hop = Hop {
            engine: EngineKind::Aether,
            uri: "aether://wg?mode=wg&scan=turbo&peer=162.159.192.1:2408#WG".into(),
            label: "WG".into(),
        };
        let args = build_args(&hop, 1819, Path::new("/tmp/aether.toml")).unwrap();
        assert!(args.contains(&"--wg".to_string()));
        assert!(args.contains(&"turbo".to_string()));
        assert!(args.contains(&"162.159.192.1:2408".to_string()));
    }
}
