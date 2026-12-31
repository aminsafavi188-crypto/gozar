//! Saved Psiphon configurations ("profiles").
//!
//! Each profile maps onto a ConsoleClient config: egress region, split
//! tunnel, local proxy ports, upstream proxy, tunnel protocol limits and
//! connection tuning. Profiles are persisted as JSON in
//! `$MULTIVPN_DATA_DIR/psiphon-profiles.json`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PsiphonProfile {
    pub id: String,
    pub name: String,
    /// ISO alpha-2 egress country code. Empty = best-performing server.
    pub egress_region: String,
    /// Tunnel traffic destined to the client's own country goes direct.
    pub split_tunnel_own_region: bool,
    /// Comma-separated ISO codes whose traffic goes direct (split tunnel).
    pub split_tunnel_regions: String,
    /// Local SOCKS5 port the core exposes (0 normalizes to 1080).
    pub socks_port: u16,
    /// Local HTTP proxy port. 0 = disabled.
    pub http_port: u16,
    /// Upstream proxy URL override (e.g. `socks5://127.0.0.1:1080`).
    pub upstream_proxy_url: String,
    /// Comma-separated tunnel protocol whitelist. Empty = all protocols.
    pub tunnel_protocols: String,
    /// Parallel tunnels to keep open. 0 = core default.
    pub tunnel_pool_size: u16,
    /// Parallel connection attempts. 0 = core default.
    pub connection_worker_pool_size: u16,
    /// Seconds before giving up establishing a tunnel. 0 = core default.
    pub establish_timeout_secs: u16,
    /// Seconds between establishment attempts. 0 = core default.
    pub establish_pause_secs: u16,
    /// Network latency multiplier (>= 1). 0 = core default.
    pub network_latency_multiplier: f64,
    /// Minimize CPU threads (low-power devices).
    pub limit_cpu_threads: bool,
}

impl Default for PsiphonProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            egress_region: String::new(),
            split_tunnel_own_region: false,
            split_tunnel_regions: String::new(),
            socks_port: 1080,
            http_port: 0,
            upstream_proxy_url: String::new(),
            tunnel_protocols: String::new(),
            tunnel_pool_size: 0,
            connection_worker_pool_size: 0,
            establish_timeout_secs: 0,
            establish_pause_secs: 0,
            network_latency_multiplier: 0.0,
            limit_cpu_threads: false,
        }
    }
}

impl PsiphonProfile {
    pub fn normalized_socks_port(&self) -> u16 {
        if self.socks_port == 0 {
            1080
        } else {
            self.socks_port
        }
    }
}

fn store_path() -> PathBuf {
    crate::paths::base_dir().join("psiphon-profiles.json")
}

fn load_from(path: &std::path::Path) -> Vec<PsiphonProfile> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_else(|_| seeded()),
        Err(_) => seeded(),
    }
}

fn save_to(path: &std::path::Path, profiles: &[PsiphonProfile]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let text = serde_json::to_string_pretty(profiles).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("cannot write psiphon profiles: {e}"))
}

pub fn load_store() -> Vec<PsiphonProfile> {
    load_from(&store_path())
}

pub fn save_store(profiles: &[PsiphonProfile]) -> Result<(), String> {
    save_to(&store_path(), profiles)
}

pub fn seeded() -> Vec<PsiphonProfile> {
    let mk = |id: &str, name: &str, region: &str| PsiphonProfile {
        id: id.into(),
        name: name.into(),
        egress_region: region.into(),
        ..Default::default()
    };
    vec![
        mk("psiphon-auto", "Psiphon · Auto", ""),
        mk("psiphon-de", "Psiphon · Germany", "DE"),
        mk("psiphon-us", "Psiphon · United States", "US"),
        mk("psiphon-nl", "Psiphon · Netherlands", "NL"),
    ]
}

fn slug(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn unique_id(base: &str, existing: &[PsiphonProfile]) -> String {
    let base = if base.trim().is_empty() {
        "psiphon"
    } else {
        base.trim()
    };
    if !existing.iter().any(|p| p.id == base) {
        return base.to_string();
    }
    for n in 2..1000 {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|p| p.id == candidate) {
            return candidate;
        }
    }
    format!(
        "{base}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    )
}

pub fn upsert(mut profile: PsiphonProfile) -> Result<PsiphonProfile, String> {
    let mut all = load_store();
    if profile.name.trim().is_empty() {
        profile.name = "Psiphon".into();
    }
    profile.egress_region = profile
        .egress_region
        .trim()
        .to_uppercase();
    if profile.socks_port == 0 {
        profile.socks_port = 1080;
    }
    if profile.network_latency_multiplier < 0.0 {
        profile.network_latency_multiplier = 0.0;
    }
    if profile.id.trim().is_empty() {
        profile.id = unique_id(&slug(&profile.name), &all);
        all.push(profile.clone());
    } else if let Some(existing) = all.iter_mut().find(|p| p.id == profile.id) {
        *existing = profile.clone();
    } else {
        profile.id = unique_id(&slug(&profile.name), &all);
        all.push(profile.clone());
    }
    save_store(&all)?;
    Ok(profile)
}

pub fn get(id: &str) -> Option<PsiphonProfile> {
    load_store().into_iter().find(|p| p.id == id)
}

/// Extract the saved-profile id from a `psiphon://<id>` chain hop URI.
/// Generic links (`psiphon://auto`, `psiphon://`, ...) return `None` and
/// fall back to the URI query parameters (`egress`, ...).
pub fn profile_id_from_uri(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("psiphon://")?;
    let id = rest
        .trim_start_matches('/')
        .split(['#', '?', '/'])
        .next()
        .unwrap_or("")
        .trim();
    if id.is_empty() || matches!(id, "auto" | "default") {
        return None;
    }
    Some(id.to_string())
}

pub fn delete(id: &str) -> Result<(), String> {
    let mut all = load_store();
    let before = all.len();
    all.retain(|p| p.id != id);
    if all.len() == before {
        return Err(format!("psiphon profile not found: {id}"));
    }
    save_store(&all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_roundtrip() {
        let _env_guard = crate::test_env::lock();
        let dir = std::env::temp_dir().join("multivpn-psiphon-profile-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("MULTIVPN_DATA_DIR", &dir);
        assert_eq!(load_store().len(), 4);
        let saved = upsert(PsiphonProfile {
            name: "DE direct".into(),
            egress_region: "de".into(),
            socks_port: 18108,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(saved.id, "de-direct");
        assert_eq!(saved.egress_region, "DE");
        assert_eq!(load_store().len(), 5);
        delete(&saved.id).unwrap();
        assert_eq!(load_store().len(), 4);
        std::env::remove_var("MULTIVPN_DATA_DIR");
    }

    #[test]
    fn uri_profile_ids_are_parsed() {
        assert_eq!(
            profile_id_from_uri("psiphon://psiphon-de"),
            Some("psiphon-de".into())
        );
        assert_eq!(
            profile_id_from_uri("psiphon:///psiphon-us#x"),
            Some("psiphon-us".into())
        );
        assert_eq!(profile_id_from_uri("psiphon://auto"), None);
        assert_eq!(profile_id_from_uri("psiphon://#Psiphon"), None);
        assert_eq!(profile_id_from_uri("vless://x"), None);
    }
}
