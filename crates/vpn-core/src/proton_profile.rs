//! Saved Proton VPN configurations ("profiles").
//!
//! Each profile references a saved Proton account (guest or login) plus an
//! optional logical server id, local SOCKS5 bind port, optional upstream
//! SOCKS5 proxy URL (TCP underlay for networks where UDP is disrupted) and
//! WireGuard MTU. Profiles are persisted as JSON in
//! `$MULTIVPN_DATA_DIR/proton-profiles.json`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DEFAULT_PROTON_PORT: u16 = 18190;
pub const DEFAULT_PROTON_MTU: u16 = 1280;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtonProfile {
    pub id: String,
    pub name: String,
    /// Saved Proton account id (`accounts.json` in the proton data dir).
    /// Empty = use the first saved account.
    pub account_id: String,
    /// Proton logical server id (`logicals` ID). Empty = automatic (best load).
    pub server_id: String,
    /// Local SOCKS5 port exposed by the Proton sidecar.
    pub socks_port: u16,
    /// Optional SOCKS5 upstream proxy / TCP underlay (e.g. Aether or VLESS
    /// local SOCKS) used to carry Proton's inner WireGuard UDP on networks
    /// where raw UDP is blocked.
    pub upstream_proxy_url: String,
    /// Inner WireGuard MTU (576..=1500).
    pub mtu: u16,
}

impl Default for ProtonProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            account_id: String::new(),
            server_id: String::new(),
            socks_port: DEFAULT_PROTON_PORT,
            upstream_proxy_url: String::new(),
            mtu: DEFAULT_PROTON_MTU,
        }
    }
}

impl ProtonProfile {
    pub fn normalized_socks_port(&self) -> u16 {
        if self.socks_port == 0 {
            DEFAULT_PROTON_PORT
        } else {
            self.socks_port
        }
    }

    pub fn normalized_mtu(&self) -> u16 {
        if (576..=1500).contains(&self.mtu) {
            self.mtu
        } else {
            DEFAULT_PROTON_MTU
        }
    }
}

fn store_path() -> PathBuf {
    crate::paths::base_dir().join("proton-profiles.json")
}

fn load_from(path: &std::path::Path) -> Vec<ProtonProfile> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_else(|_| seeded()),
        Err(_) => seeded(),
    }
}

fn save_to(path: &std::path::Path, profiles: &[ProtonProfile]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let text = serde_json::to_string_pretty(profiles).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("cannot write proton profiles: {e}"))
}

pub fn load_store() -> Vec<ProtonProfile> {
    load_from(&store_path())
}

pub fn save_store(profiles: &[ProtonProfile]) -> Result<(), String> {
    save_to(&store_path(), profiles)
}

pub fn seeded() -> Vec<ProtonProfile> {
    vec![ProtonProfile {
        id: "proton-auto".into(),
        name: "Proton VPN · Auto".into(),
        ..Default::default()
    }]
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

fn unique_id(base: &str, existing: &[ProtonProfile]) -> String {
    let base = if base.trim().is_empty() {
        "proton"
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

pub fn upsert(mut profile: ProtonProfile) -> Result<ProtonProfile, String> {
    let mut all = load_store();
    if profile.name.trim().is_empty() {
        profile.name = "Proton VPN".into();
    }
    profile.name = profile.name.trim().chars().take(64).collect();
    profile.account_id = profile.account_id.trim().to_string();
    profile.server_id = profile.server_id.trim().to_string();
    profile.upstream_proxy_url = profile.upstream_proxy_url.trim().to_string();
    profile.socks_port = if profile.socks_port == 0 {
        DEFAULT_PROTON_PORT
    } else {
        profile.socks_port
    };
    profile.mtu = profile.normalized_mtu();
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

pub fn get(id: &str) -> Option<ProtonProfile> {
    load_store().into_iter().find(|p| p.id == id)
}

/// Extract the saved-profile id from a `proton://<id>` chain hop URI.
/// Generic links (`proton://auto`, `proton://`, ...) return `None` and fall
/// back to the URI query parameters / seeded default profile.
pub fn profile_id_from_uri(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("proton://")?;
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
        return Err(format!("proton profile not found: {id}"));
    }
    save_store(&all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_roundtrip_and_normalization() {
        let dir = std::env::temp_dir().join(format!(
            "multivpn-proton-profile-file-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("proton-profiles.json");
        let mut all = seeded();
        assert_eq!(all.len(), 1);
        all.push(ProtonProfile {
            id: "germany-exit".into(),
            name: "Germany Exit".into(),
            account_id: "acc-1".into(),
            server_id: "de-1".into(),
            socks_port: 18195,
            upstream_proxy_url: "socks5://127.0.0.1:1819".into(),
            mtu: 1400,
        });
        save_to(&path, &all).unwrap();
        let loaded = load_from(&path);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[1].account_id, "acc-1");
        assert_eq!(loaded[1].normalized_socks_port(), 18195);
        assert_eq!(loaded[1].normalized_mtu(), 1400);
        assert_eq!(ProtonProfile::default().normalized_socks_port(), 18190);
        assert_eq!(ProtonProfile { mtu: 0, ..Default::default() }.normalized_mtu(), 1280);
        assert_eq!(slug("My Proton VPN!"), "my-proton-vpn");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uri_profile_ids_are_parsed() {
        assert_eq!(
            profile_id_from_uri("proton://proton-auto"),
            Some("proton-auto".into())
        );
        assert_eq!(
            profile_id_from_uri("proton:///germany-exit#x"),
            Some("germany-exit".into())
        );
        assert_eq!(profile_id_from_uri("proton://auto"), None);
        assert_eq!(profile_id_from_uri("proton://#Proton"), None);
        assert_eq!(profile_id_from_uri("vless://x"), None);
    }
}
