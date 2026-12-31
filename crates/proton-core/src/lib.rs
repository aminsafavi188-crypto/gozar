pub mod api;
pub mod ipc;
pub mod local_agent;
pub mod socks5;
pub mod tunnel;
pub mod workflow;
pub mod auth;
pub mod client;
pub mod netstack;
pub mod nodes;
pub mod store;
pub mod upstream;
pub mod wireguard;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Whether verbose diagnostic logging to stderr is enabled (`PROTON_DEBUG=1`).
pub fn debug_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("PROTON_DEBUG")
            .map(|v| !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false"))
            .unwrap_or(false)
    })
}

/// Write one diagnostic line to stderr when `PROTON_DEBUG` is set.
pub fn debug_log(message: impl AsRef<str>) {
    if debug_enabled() {
        eprintln!("[proton:dbg] {}", message.as_ref());
    }
}
