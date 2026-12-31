//! `vpn-core` — shared Rust core of the multi-engine VPN client.
//!
//! Phase 0 scaffold: engine trait + stubs, profile model, and the C ABI
//! JSON bridge used by Flutter (`dart:ffi`). See `ARCHITECTURE.md`.

pub mod aether;
pub mod aether_probe;
pub mod aether_profile;
pub mod chain;
pub mod engine;
pub mod ffi;
pub mod lantern;
pub mod lantern_h2;
pub mod lantern_profile;
pub mod paths;
pub mod profile;
pub mod proton;
pub mod proton_profile;
pub mod psiphon;
pub mod psiphon_profile;
pub mod settings;
pub mod singbox;
pub mod subscription;
pub mod xray;

/// Shared mutex for tests that mutate process environment variables
/// (`MULTIVPN_DATA_DIR`, etc.) while other tests read them in parallel.
#[cfg(test)]
pub(crate) mod test_env {
    use std::sync::{Mutex, MutexGuard, OnceLock};

    pub fn lock() -> MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }
}
