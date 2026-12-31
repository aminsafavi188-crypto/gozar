//! Built-in subscription synchronisation (Patterniha, Mahsa, ...).
//!
//! Profiles fetched from a remote subscription are tagged with `source`, so a
//! later refresh can update/remove them in place while keeping stable profile
//! ids (and chains/selection referencing them) and leaving manual profiles
//! untouched. Fetching happens in the Flutter UI (it owns the HTTP client and
//! proxy mode); this module consumes the fetched bodies, extracts share links
//! (plain text or base64 subscription blobs) and persists the result atomically.

use crate::profile::{self, Profile};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SourceState {
    #[serde(default)]
    pub last_updated: u64,
    #[serde(default)]
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncReport {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub total: usize,
    pub skipped: usize,
}

pub fn states_path() -> PathBuf {
    crate::paths::base_dir().join("subscriptions.json")
}

pub fn load_states() -> HashMap<String, SourceState> {
    std::fs::read_to_string(states_path())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

pub fn save_states(states: &HashMap<String, SourceState>) -> Result<(), String> {
    let path = states_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("subscriptions dir: {e}"))?;
    }
    let text =
        serde_json::to_string_pretty(states).map_err(|e| format!("subscriptions encode: {e}"))?;
    std::fs::write(path, text).map_err(|e| format!("subscriptions write: {e}"))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Split a fetched subscription body into share-link lines. Plain-text bodies
/// are returned as-is; base64 blobs (with or without padding) are decoded
/// first.
fn decode_text_lines(text: &str) -> Vec<String> {
    use base64::Engine as _;
    let t = text.trim();
    if t.is_empty() {
        return Vec::new();
    }
    if !t.contains("://") {
        let norm: String = t.chars().filter(|c| !c.is_whitespace()).collect();
        let norm = norm.trim_end_matches('=');
        let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(norm.as_bytes())
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(norm.as_bytes()));
        if let Ok(bytes) = bytes {
            if let Ok(decoded) = String::from_utf8(bytes) {
                if decoded.contains("://") {
                    return decoded.lines().map(|l| l.trim().to_string()).collect();
                }
            }
        }
    }
    t.lines().map(|l| l.trim().to_string()).collect()
}

fn unique_id_against(base: &str, used: &HashSet<String>) -> String {
    if !used.contains(base) {
        return base.to_string();
    }
    for n in 2..1000 {
        let candidate = format!("{base}-{n}");
        if !used.contains(&candidate) {
            return candidate;
        }
    }
    format!("{base}-{}", now_secs())
}

/// Identity key of a share link: the URI without its `#fragment` (display
/// name). Subscription refreshes often rename entries; matching on the key
/// keeps the profile id stable across renames.
fn uri_key(uri: &str) -> &str {
    uri.split('#').next().unwrap_or(uri).trim()
}

/// Sync one subscription source from fetched bodies.
///
/// - `full = true`: the bodies are the complete source; same-source profiles
///   that are no longer present are removed.
/// - `full = false`: partial fetch; same-source profiles missing from this
///   batch are kept.
///
/// Existing matching URIs (including a manually imported copy of the same
/// link) keep their profile id and cached latency, so selection and chains
/// remain valid after refreshes. URIs owned by a *different* subscription are
/// left alone.
pub fn sync(source: &str, texts: &[String], full: bool) -> Result<SyncReport, String> {
    let source = source.trim();
    if source.is_empty() {
        return Err("source is required".into());
    }
    let profiles = profile::load_store();
    let mut kept: Vec<Profile> = Vec::new();
    let mut old_same: HashMap<String, Profile> = HashMap::new();
    for p in profiles {
        if p.source == source {
            old_same.insert(uri_key(&p.uri).to_string(), p);
        } else {
            kept.push(p);
        }
    }
    let mut used_ids: HashSet<String> = kept.iter().map(|p| p.id.clone()).collect();
    let mut new_same: Vec<Profile> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let (mut added, mut updated, mut skipped) = (0usize, 0usize, 0usize);
    for text in texts {
        for raw in decode_text_lines(text) {
            let l = raw.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with("//") {
                continue;
            }
            if !l.contains("://") || l.starts_with("http://") || l.starts_with("https://") {
                skipped += 1;
                continue;
            }
            if !seen.insert(uri_key(l).to_string()) {
                skipped += 1;
                continue;
            }
            let parsed = match profile::parse_uri(l) {
                Ok(p) => p,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            let key = uri_key(l);
            // Adopt a manual profile with the same URI into this subscription;
            // links owned by another subscription are left untouched.
            if let Some(pos) = kept
                .iter()
                .position(|p| p.source.is_empty() && uri_key(&p.uri) == key)
            {
                let adopted = kept.remove(pos);
                old_same.insert(key.to_string(), adopted);
            }
            if let Some(mut old) = old_same.remove(key) {
                let changed = old.name != parsed.name
                    || old.engine != parsed.engine
                    || old.server != parsed.server
                    || old.uri != l
                    || old.source != source;
                old.name = parsed.name;
                old.engine = parsed.engine;
                old.server = parsed.server;
                old.uri = l.to_string();
                old.source = source.to_string();
                new_same.push(old);
                if changed {
                    updated += 1;
                }
            } else {
                let mut p = parsed;
                p.id = unique_id_against(&p.id, &used_ids);
                used_ids.insert(p.id.clone());
                p.source = source.to_string();
                p.latency_ms = None;
                new_same.push(p);
                added += 1;
            }
        }
    }
    if new_same.is_empty() {
        return Err("no valid configs found".into());
    }
    let mut removed = 0usize;
    if full {
        removed = old_same.len();
    } else {
        let present: HashSet<String> = new_same
            .iter()
            .map(|p| uri_key(&p.uri).to_string())
            .collect();
        for (uri, p) in old_same {
            if !present.contains(&uri) {
                new_same.push(p);
            }
        }
    }
    kept.extend(new_same);
    profile::save_store(&kept)?;
    let count = kept.iter().filter(|p| p.source == source).count();
    let mut states = load_states();
    states.insert(
        source.to_string(),
        SourceState {
            last_updated: now_secs(),
            count,
        },
    );
    save_states(&states)?;
    Ok(SyncReport {
        added,
        updated,
        removed,
        total: count,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("multivpn-sub-test-{tag}"));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn sync_replaces_source_profiles_and_keeps_ids() {
        let _guard = crate::test_env::lock();
        let dir = tmp_dir("sync");
        std::env::set_var("MULTIVPN_DATA_DIR", &dir);
        // Seed a manual profile that will later be adopted.
        profile::add_uri("trojan://pw@manual.example.com:443#Manual").unwrap();

        let first = vec![
            "# comment\nhttps://example.com/not-a-config\nvless://u@a.example.com:443?security=tls#A\ntrojan://pw@b.example.com:443#B\n".to_string(),
        ];
        let r1 = sync("patterniha", &first, true).unwrap();
        assert_eq!((r1.added, r1.updated, r1.removed), (2, 0, 0));
        assert_eq!(r1.total, 2);
        let store = profile::load_store();
        let a_id = store
            .iter()
            .find(|p| p.uri.contains("a.example.com"))
            .unwrap()
            .id
            .clone();
        profile::set_latency(&a_id, 42).unwrap();

        let second = vec![
            "vless://u@a.example.com:443?security=tls#A2\ntrojan://pw@manual.example.com:443#Manual\nss://YWVzLTI1Ni1nY206cGFzcw==@c.example.com:8388#C\n".to_string(),
        ];
        let r2 = sync("patterniha", &second, true).unwrap();
        assert_eq!(r2.added, 1); // C
        assert_eq!(r2.updated, 2); // A + adopted manual
        assert_eq!(r2.removed, 1); // B
        assert_eq!(r2.total, 3);
        let r2b = sync("patterniha", &second, true).unwrap();
        assert_eq!((r2b.added, r2b.updated, r2b.removed), (0, 0, 0));
        let store = profile::load_store();
        let a = store
            .iter()
            .find(|p| p.uri.contains("a.example.com"))
            .unwrap();
        assert_eq!(a.id, a_id);
        assert_eq!(a.name, "A2");
        assert_eq!(a.latency_ms, Some(42));
        let adopted = store
            .iter()
            .find(|p| p.uri.contains("manual.example.com"))
            .unwrap();
        assert_eq!(adopted.source, "patterniha");
        assert!(!store.iter().any(|p| p.uri.contains("b.example.com")));
        assert_eq!(load_states()["patterniha"].count, 3);

        // Partial sync keeps missing same-source profiles.
        let r3 = sync(
            "patterniha",
            &["vless://u@a.example.com:443?security=tls#A2".to_string()],
            false,
        )
        .unwrap();
        assert_eq!(r3.removed, 0);
        assert_eq!(r3.total, 3);

        // Empty/failed sync never wipes existing profiles.
        assert!(sync("patterniha", &[], true).is_err());
        assert_eq!(
            profile::load_store()
                .iter()
                .filter(|p| p.source == "patterniha")
                .count(),
            3
        );

        // Base64 subscription blob (Mahsa style) is decoded.
        use base64::Engine as _;
        let blob = base64::engine::general_purpose::STANDARD.encode(
            "ss://YWVzLTI1Ni1nY206cGFzcw==@m.example.com:19999#M\n",
        );
        let r4 = sync("mahsa", &[blob], true).unwrap();
        assert_eq!(r4.added, 1);
        assert_eq!(r4.total, 1);

        std::env::remove_var("MULTIVPN_DATA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
