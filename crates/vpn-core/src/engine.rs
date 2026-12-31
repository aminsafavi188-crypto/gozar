//! Engine abstraction for `vpn-core` (Phase 0 scaffold).
//!
//! Every bundled core (sing-box, Xray, Psiphon, Aether) implements the
//! [`Engine`] trait. Real implementations land in later phases; the stubs
//! here only report status and refuse to start, so the UI and the command
//! protocol can be exercised end-to-end before any core is wired in.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

/// Which bundled core a profile runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    SingBox,
    Xray,
    Psiphon,
    Aether,
    Lantern,
    Proton,
}

/// Error returned by a connect attempt that the user cancelled mid-flight.
pub const CANCELLED_ERROR: &str = "connection cancelled";

static CONNECT_GENERATION: AtomicU64 = AtomicU64::new(1);
static CANCELLED_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Start a new connect generation. Called at the beginning of every connect
/// attempt so a cancel issued for a previous attempt cannot leak into it.
pub fn begin_connect() -> u64 {
    CONNECT_GENERATION.fetch_add(1, Ordering::SeqCst) + 1
}

pub fn connect_generation() -> u64 {
    CONNECT_GENERATION.load(Ordering::SeqCst)
}

/// Cancel whatever connect attempt is currently in flight (if any).
pub fn cancel_current_connect() {
    CANCELLED_GENERATION.store(connect_generation(), Ordering::SeqCst);
}

pub fn connect_cancelled(gen: u64) -> bool {
    gen != 0 && CANCELLED_GENERATION.load(Ordering::SeqCst) >= gen
}

pub fn check_cancelled(gen: u64) -> Result<(), String> {
    if connect_cancelled(gen) {
        Err(CANCELLED_ERROR.into())
    } else {
        Ok(())
    }
}

impl EngineKind {
    pub fn all() -> [EngineKind; 6] {
        [
            EngineKind::SingBox,
            EngineKind::Xray,
            EngineKind::Psiphon,
            EngineKind::Aether,
            EngineKind::Lantern,
            EngineKind::Proton,
        ]
    }

    pub fn label(&self) -> &'static str {
        match self {
            EngineKind::SingBox => "sing-box",
            EngineKind::Xray => "Xray-core",
            EngineKind::Psiphon => "Psiphon",
            EngineKind::Aether => "Aether",
            EngineKind::Lantern => "Lantern",
            EngineKind::Proton => "Proton VPN",
        }
    }

    /// Binary/library name expected on disk once the engine is wired in.
    pub fn core_binary_name(&self) -> &'static str {
        match self {
            EngineKind::SingBox => "sing-box",
            EngineKind::Xray => "xray",
            EngineKind::Psiphon => "psiphon-tunnel-core",
            EngineKind::Aether => "aether",
            EngineKind::Lantern => "lantern-core",
            EngineKind::Proton => "proton",
        }
    }
}

/// Lifecycle state reported to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EngineStatus {
    Stopped,
    Starting,
    Connected,
    Failed { reason: String },
}

/// Connection statistics shown in the UI.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub uptime_secs: u64,
    pub latency_ms: Option<i64>,
}

/// Common interface implemented by every engine.
pub trait Engine: Send + Sync {
    fn kind(&self) -> EngineKind;
    fn status(&self) -> EngineStatus;
    fn stats(&self) -> Stats {
        Stats::default()
    }
    /// Phase 0 stub: real engines override this in their phase.
    fn start_stub(&self) -> Result<(), String> {
        Err(format!(
            "{} engine is not wired in yet (phase 0 stub)",
            self.kind().label()
        ))
    }
}

/// Placeholder engine used until a real core is integrated.
pub struct StubEngine {
    kind: EngineKind,
}

impl StubEngine {
    pub fn new(kind: EngineKind) -> Self {
        Self { kind }
    }
}

impl Engine for StubEngine {
    fn kind(&self) -> EngineKind {
        self.kind
    }
    fn status(&self) -> EngineStatus {
        EngineStatus::Stopped
    }
}

/// All engines known to the core, in canonical order.
pub fn all_engines() -> Vec<Box<dyn Engine>> {
    EngineKind::all()
        .into_iter()
        .map(|k| Box::new(StubEngine::new(k)) as Box<dyn Engine>)
        .collect()
}

/// Snapshot of every engine's kind + status, serialized for the UI layer.
pub fn engine_statuses() -> Vec<serde_json::Value> {
    all_engines()
        .iter()
        .map(|e| {
            serde_json::json!({
                "kind": e.kind(),
                "label": e.kind().label(),
                "core_binary": e.kind().core_binary_name(),
                "status": e.status(),
                "stats": e.stats(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_engines_are_listed() {
        let statuses = engine_statuses();
        assert_eq!(statuses.len(), 6);
        assert_eq!(statuses[0]["label"], "sing-box");
        assert_eq!(statuses[2]["label"], "Psiphon");
        assert_eq!(statuses[5]["label"], "Proton VPN");
    }
}
