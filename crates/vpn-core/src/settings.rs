//! Persistent app settings (Phase: Settings UI).
//!
//! Stored as JSON under the app data directory so mode/ports/kill-switch
//! choices survive restarts and are applied by the FFI bridge on connect.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// UI language: "fa" or "en".
    pub language: String,
    /// Connection mode forwarded to engines: "proxy" or "tun".
    pub mode: String,
    /// Local mixed SOCKS/HTTP inbound port (sing-box composer).
    pub mixed_port: u16,
    /// sing-box Clash API port.
    pub clash_port: u16,
    /// Apply the nftables kill-switch in TUN mode (via linux-daemon).
    pub kill_switch: bool,
    /// UI accent color name: purple | blue | green | teal | pink.
    #[serde(default = "default_accent")]
    pub accent: String,
    /// DNS-over-HTTPS endpoint used by tunnel DNS (empty = sing-box default).
    #[serde(default)]
    pub dns_server: String,
    /// TUN interface MTU (0 = sing-box default).
    #[serde(default)]
    pub tun_mtu: u16,
    /// TUN stack: system | gvisor | mixed.
    #[serde(default = "default_tun_stack")]
    pub tun_stack: String,
    /// Enable traffic sniffing in the composer.
    #[serde(default)]
    pub sniffing: bool,
}

fn default_tun_stack() -> String {
    "gvisor".into()
}

fn default_accent() -> String {
    "purple".into()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: "fa".into(),
            mode: "proxy".into(),
            mixed_port: 18080,
            clash_port: 9090,
            kill_switch: false,
            accent: default_accent(),
            dns_server: String::new(),
            tun_mtu: 0,
            tun_stack: default_tun_stack(),
            sniffing: false,
        }
    }
}

fn settings_path() -> PathBuf {
    let dir = std::env::var("MULTIVPN_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("multivpn"));
    dir.join("settings.json")
}

pub fn load() -> Settings {
    let path = settings_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
        Err(_) => Settings::default(),
    }
}

pub fn save(settings: &Settings) -> Result<(), String> {
    let path = settings_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("settings dir: {e}"))?;
    }
    let text = serde_json::to_string_pretty(settings).map_err(|e| format!("settings encode: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("settings write: {e}"))
}

/// Process-wide cached settings (loaded once, updated on save).
pub fn current() -> &'static std::sync::Mutex<Settings> {
    static SETTINGS: OnceLock<std::sync::Mutex<Settings>> = OnceLock::new();
    SETTINGS.get_or_init(|| std::sync::Mutex::new(load()))
}

pub fn snapshot() -> Settings {
    current().lock().unwrap().clone()
}

pub fn update(incoming: &Settings) -> Result<Settings, String> {
    let mut guard = current().lock().unwrap();
    *guard = incoming.clone();
    save(incoming)?;
    Ok(incoming.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let s = Settings::default();
        assert_eq!(s.language, "fa");
        assert_eq!(s.mode, "proxy");
        assert_eq!(s.mixed_port, 18080);
        assert!(!s.kill_switch);
    }
}
