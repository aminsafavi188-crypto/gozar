//! Saved Lantern connection profiles.
//!
//! Lantern (radiance) owns the whole tunnel stack; a profile here selects the
//! server tag (or smart auto) plus the daemon launch options (environment and
//! log level). Profiles are persisted as JSON in
//! `$MULTIVPN_DATA_DIR/lantern-profiles.json`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LanternProfile {
    pub id: String,
    pub name: String,
    /// Server tag from the Lantern server list. Empty = smart auto-select.
    pub tag: String,
    /// prod | staging
    pub environment: String,
    /// trace | debug | info | warn | error
    pub log_level: String,
}

impl Default for LanternProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            tag: String::new(),
            environment: "prod".into(),
            log_level: "info".into(),
        }
    }
}

fn store_path() -> PathBuf {
    crate::paths::base_dir().join("lantern-profiles.json")
}

fn load_from(path: &std::path::Path) -> Vec<LanternProfile> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_else(|_| seeded()),
        Err(_) => seeded(),
    }
}

fn save_to(path: &std::path::Path, profiles: &[LanternProfile]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let text = serde_json::to_string_pretty(profiles).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("cannot write lantern profiles: {e}"))
}

pub fn load_store() -> Vec<LanternProfile> {
    load_from(&store_path())
}

pub fn save_store(profiles: &[LanternProfile]) -> Result<(), String> {
    save_to(&store_path(), profiles)
}

pub fn seeded() -> Vec<LanternProfile> {
    vec![LanternProfile {
        id: "lantern-auto".into(),
        name: "Lantern · Smart (Auto)".into(),
        tag: String::new(),
        environment: "prod".into(),
        log_level: "info".into(),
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

fn unique_id(base: &str, existing: &[LanternProfile]) -> String {
    let base = if base.trim().is_empty() {
        "lantern"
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

pub fn upsert(mut profile: LanternProfile) -> Result<LanternProfile, String> {
    let mut all = load_store();
    if profile.name.trim().is_empty() {
        profile.name = "Lantern".into();
    }
    if profile.environment != "staging" {
        profile.environment = "prod".into();
    }
    if !matches!(
        profile.log_level.as_str(),
        "trace" | "debug" | "info" | "warn" | "error"
    ) {
        profile.log_level = "info".into();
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

pub fn get(id: &str) -> Option<LanternProfile> {
    load_store().into_iter().find(|p| p.id == id)
}

/// Extract the saved-profile id from a `lantern://<id>` chain hop URI.
/// Generic links (`lantern://auto`, `lantern://`, ...) return `None` and fall
/// back to the URI query parameters (`tag`, `environment`, `log_level`).
pub fn profile_id_from_uri(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("lantern://")?;
    let id = rest
        .trim_start_matches('/')
        .split(['#', '?', '/'])
        .next()
        .unwrap_or("")
        .trim();
    if id.is_empty() || matches!(id, "auto" | "smart" | "default") {
        return None;
    }
    Some(id.to_string())
}

pub fn delete(id: &str) -> Result<(), String> {
    let mut all = load_store();
    let before = all.len();
    all.retain(|p| p.id != id);
    if all.len() == before {
        return Err(format!("lantern profile not found: {id}"));
    }
    save_store(&all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_roundtrip() {
        let _env_guard = crate::test_env::lock();
        let dir = std::env::temp_dir().join("multivpn-lantern-profile-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("MULTIVPN_DATA_DIR", &dir);
        assert_eq!(load_store().len(), 1);
        let saved = upsert(LanternProfile {
            name: "Sweden".into(),
            tag: "srv-1".into(),
            log_level: "debug".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(saved.id, "sweden");
        assert_eq!(load_store().len(), 2);
        delete(&saved.id).unwrap();
        assert_eq!(load_store().len(), 1);
        std::env::remove_var("MULTIVPN_DATA_DIR");
    }
}
