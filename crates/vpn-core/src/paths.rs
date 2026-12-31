//! Where user data lives.
//!
//! Saved profiles/identities must survive a reboot, so they go in a real
//! user data directory. `MULTIVPN_DATA_DIR` still overrides everything
//! (tests and the daemon use it); the temp dir is only the last resort.

use std::path::PathBuf;

/// Root for saved profiles, Aether identities and settings.
pub fn base_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("MULTIVPN_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("multivpn");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".local/share/multivpn");
        }
    }
    std::env::temp_dir().join("multivpn")
}

/// Old location used by earlier builds; adopted once on first load.
pub fn legacy_dir() -> PathBuf {
    std::env::temp_dir().join("multivpn")
}
