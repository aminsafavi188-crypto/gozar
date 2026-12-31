//! Engine chaining (see ARCHITECTURE.md §4.8).
//!
//! A [`ChainProfile`] is an ordered list of hops. Traffic enters hop 0
//! first and exits through the last hop. sing-box is the composer: every
//! hop becomes an outbound, and each outbound (except the first) gets a
//! `detour` pointing at the previous outbound, so its connection is dialed
//! through the previous tunnel.
//!
//! Hop classes:
//! - Native (sing-box understands the protocol): outbound built directly
//!   from the share link — no extra process.
//! - Provider (Aether / Psiphon / Xray-sidecar / future Lantern endpoint):
//!   the engine process exposes a local SOCKS/HTTP endpoint; the hop
//!   becomes a `socks`/`http` outbound to that endpoint. Endpoint
//!   resolution happens in the runner once providers are wired in.
//! - Owner (Lantern/radiance): cannot be a hop; it replaces the whole chain.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

use crate::engine::EngineKind;
use crate::profile::parse_uri;
use crate::singbox::{assemble_config, build_outbound_from_uri, Mode};

/// One hop of a chain: an engine plus its raw config/link.
#[derive(Debug, Clone, Serialize)]
pub struct Hop {
    pub engine: EngineKind,
    pub uri: String,
    pub label: String,
}

/// A user profile made of ordered hops (single-engine = chain of one).
#[derive(Debug, Clone, Serialize)]
pub struct ChainProfile {
    pub id: String,
    pub name: String,
    pub hops: Vec<Hop>,
}

/// Local endpoint exposed by a running Provider hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    Socks { port: u16 },
    Http { port: u16 },
}

/// A Provider engine: starts its own tunnel and exposes a local endpoint
/// for the sing-box composer to dial through. Implementations: Aether
/// (Phase 2), Psiphon proxy mode and Xray-sidecar (later phases).
pub trait Provider: Send + Sync {
    fn kind(&self) -> EngineKind;
    fn start(&self, hop: &Hop) -> Result<Endpoint, String>;
    /// Whether this provider can carry its own tunnel traffic through an
    /// upstream local SOCKS5 proxy (e.g. Proton's WireGuard UDP over a TCP
    /// underlay supplied by the previous chain hop).
    fn supports_upstream(&self) -> bool {
        false
    }
    /// Start the provider hop with an optional upstream SOCKS5 URL from the
    /// previous hop in the chain. Providers that do not support an upstream
    /// proxy ignore the argument and behave like `start`.
    fn start_with_upstream(&self, hop: &Hop, upstream: Option<&str>) -> Result<Endpoint, String> {
        let _ = upstream;
        self.start(hop)
    }
    fn stop(&self);
    fn running(&self) -> bool;
}

/// Resolved Provider hops for a chain.
pub struct ResolvedProviders {
    pub endpoints: HashMap<usize, Endpoint>,
    /// Hops that consumed the previous provider's SOCKS endpoint as their own
    /// upstream; the composer must not add a sing-box `detour` for these.
    pub self_upstreamed: std::collections::HashSet<usize>,
    pub providers: Vec<std::sync::Arc<dyn Provider>>,
    /// TUN-less sing-box listeners that expose a native prefix (for example
    /// `VLESS -> Proton`) as a local SOCKS5 upstream carrying UDP over the
    /// prefix's TCP tunnel. Callers must keep them alive for the connection.
    pub helpers: Vec<std::sync::Arc<crate::singbox::SingBoxEngine>>,
}

/// Resolve Provider endpoints for every non-native hop of a chain.
///
/// `provider_for` returns the running-provider handle for an engine kind
/// (or `None` if that engine is not wired in yet). Native (sing-box)
/// hops need no endpoint. On any failure the already-started providers
/// are stopped again so a half-started chain never leaks processes.
pub fn resolve_endpoints(
    chain: &ChainProfile,
    provider_for: &dyn Fn(EngineKind) -> Option<std::sync::Arc<dyn Provider>>,
) -> Result<(HashMap<usize, Endpoint>, Vec<std::sync::Arc<dyn Provider>>), String> {
    let resolved = resolve_endpoints_with_upstream(chain, provider_for)?;
    // This legacy entry point cannot hand helpers back to the caller, so stop
    // them immediately. Use `resolve_endpoints_with_upstream` when the chain
    // may contain a native prefix before an upstream-capable provider.
    for helper in &resolved.helpers {
        helper.stop();
    }
    Ok((resolved.endpoints, resolved.providers))
}

/// Pick two distinct free loopback TCP ports for a helper sing-box listener
/// and its Clash API.
fn free_ports() -> Result<(u16, u16), String> {
    let a = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind helper port: {e}"))?;
    let b = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind helper clash port: {e}"))?;
    let pa = a
        .local_addr()
        .map_err(|e| format!("helper port addr: {e}"))?
        .port();
    let pb = b
        .local_addr()
        .map_err(|e| format!("helper clash port addr: {e}"))?
        .port();
    drop(a);
    drop(b);
    if pa == 0 || pb == 0 || pa == pb {
        return Err("could not allocate helper ports".into());
    }
    Ok((pa, pb))
}

fn stop_all(
    started: &[std::sync::Arc<dyn Provider>],
    helpers: &[std::sync::Arc<crate::singbox::SingBoxEngine>],
) {
    for p in started {
        p.stop();
    }
    for h in helpers {
        h.stop();
    }
}

/// Like `resolve_endpoints`, but tracks hops that consumed the previous
/// provider's local SOCKS endpoint as their own upstream (for example an
/// `Aether -> Proton` chain where Proton's WireGuard UDP travels through
/// Aether's TCP underlay). Those hops must not get a sing-box `detour`.
pub fn resolve_endpoints_with_upstream(
    chain: &ChainProfile,
    provider_for: &dyn Fn(EngineKind) -> Option<std::sync::Arc<dyn Provider>>,
) -> Result<ResolvedProviders, String> {
    let mut endpoints = HashMap::new();
    let mut self_upstreamed = std::collections::HashSet::new();
    let mut started: Vec<std::sync::Arc<dyn Provider>> = Vec::new();
    let mut helpers: Vec<std::sync::Arc<crate::singbox::SingBoxEngine>> = Vec::new();
    let mut previous_socks: Option<String> = None;
    for (i, hop) in chain.hops.iter().enumerate() {
        if hop.engine == EngineKind::SingBox {
            // A native sing-box hop has no local SOCKS endpoint of its own;
            // a following provider hop cannot reuse the previous endpoint.
            previous_socks = None;
            continue;
        }
        let provider = match provider_for(hop.engine) {
            Some(p) => p,
            None => {
                stop_all(&started, &helpers);
                return Err(format!(
                    "{} provider is not wired in yet",
                    hop.engine.label()
                ));
            }
        };
        let upstream_owned: Option<String> = if provider.supports_upstream() {
            if let Some(prev) = previous_socks.clone() {
                Some(prev)
            } else if i > 0 {
                // The prefix contains a native sing-box hop (e.g. VLESS) that
                // has no local SOCKS endpoint. Start a TUN-less sing-box helper
                // exposing the prefix as local SOCKS5 so the provider's inner
                // UDP can travel over the prefix's TCP transport.
                let prefix = ChainProfile {
                    id: format!("prefix-{i}"),
                    name: format!("prefix-{i}"),
                    hops: chain.hops[..i].to_vec(),
                };
                let (helper_port, helper_clash) = match free_ports() {
                    Ok(v) => v,
                    Err(e) => {
                        stop_all(&started, &helpers);
                        return Err(e);
                    }
                };
                let cfg = match build_chain_config_with_detours(
                    &prefix,
                    &endpoints,
                    &self_upstreamed,
                    Mode::Proxy,
                    helper_port,
                    helper_clash,
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        stop_all(&started, &helpers);
                        return Err(format!("prefix helper config failed: {e}"));
                    }
                };
                let helper = std::sync::Arc::new(
                    crate::singbox::SingBoxEngine::with_ports_and_workdir(
                        helper_port,
                        helper_clash,
                        &format!("helper-{i}"),
                    ),
                );
                if let Err(e) = helper.start_with_config(cfg, Mode::Proxy) {
                    stop_all(&started, &helpers);
                    return Err(format!("prefix helper failed: {e}"));
                }
                helpers.push(helper);
                Some(format!("socks5://127.0.0.1:{helper_port}"))
            } else {
                None
            }
        } else {
            None
        };
        match provider.start_with_upstream(hop, upstream_owned.as_deref()) {
            Ok(ep) => {
                if upstream_owned.is_some() {
                    self_upstreamed.insert(i);
                }
                endpoints.insert(i, ep);
                started.push(provider);
                previous_socks = match ep {
                    Endpoint::Socks { port } => Some(format!("socks5://127.0.0.1:{port}")),
                    Endpoint::Http { .. } => None,
                };
            }
            Err(e) => {
                stop_all(&started, &helpers);
                return Err(format!("{} provider failed: {e}", hop.engine.label()));
            }
        }
    }
    Ok(ResolvedProviders {
        endpoints,
        self_upstreamed,
        providers: started,
        helpers,
    })
}

impl ChainProfile {
    /// Build a chain from raw share links, deriving engine + label per hop.
    pub fn from_uris(name: &str, uris: &[String]) -> Result<ChainProfile, String> {
        if uris.is_empty() {
            return Err("chain needs at least one hop".into());
        }
        let mut hops = Vec::with_capacity(uris.len());
        for (i, uri) in uris.iter().enumerate() {
            let p = parse_uri(uri)?;
            if p.engine == EngineKind::Lantern && i > 0 {
                // Lantern owns its own outbound connection, so it can only be
                // the entry hop: later hops are dialed through its local proxy.
                return Err(
                    "Lantern can only be the first hop (entry) in a chain".into(),
                );
            }
            hops.push(Hop {
                engine: p.engine,
                uri: uri.clone(),
                label: if p.engine == EngineKind::Aether {
                    crate::aether_profile::profile_id_from_uri(uri)
                        .and_then(|id| crate::aether_profile::get(&id))
                        .map(|prof| prof.name)
                        .unwrap_or_else(|| p.name.clone())
                } else if p.engine == EngineKind::Lantern {
                    crate::lantern_profile::profile_id_from_uri(uri)
                        .and_then(|id| crate::lantern_profile::get(&id))
                        .map(|prof| format!("Lantern · {}", prof.name))
                        .unwrap_or_else(|| p.name.clone())
                } else if p.engine == EngineKind::Psiphon {
                    crate::psiphon_profile::profile_id_from_uri(uri)
                        .and_then(|id| crate::psiphon_profile::get(&id))
                        .map(|prof| format!("Psiphon · {}", prof.name))
                        .unwrap_or_else(|| p.name.clone())
                } else if p.engine == EngineKind::Proton {
                    crate::proton_profile::profile_id_from_uri(uri)
                        .and_then(|id| crate::proton_profile::get(&id))
                        .map(|prof| format!("Proton VPN · {}", prof.name))
                        .unwrap_or_else(|| p.name.clone())
                } else {
                    p.name.clone()
                },
            });
        }
        Ok(ChainProfile {
            id: format!("chain-{}", hops.len()),
            name: name.to_string(),
            hops,
        })
    }
}

fn hop_tag(index: usize, engine: EngineKind) -> String {
    format!("hop{index}-{}", engine.label().to_lowercase().replace(' ', ""))
}

/// Build the sing-box config for a chain.
///
/// `endpoints` maps hop index → running Provider endpoint. Native hops
/// (sing-box protocols) ignore it. Missing endpoint for a Provider hop is
/// an error, so a half-started chain can never silently bypass a hop.
pub fn build_chain_config(
    chain: &ChainProfile,
    endpoints: &HashMap<usize, Endpoint>,
    mode: Mode,
    mixed_port: u16,
    clash_port: u16,
) -> Result<serde_json::Value, String> {
    build_chain_config_with_detours(
        chain,
        endpoints,
        &std::collections::HashSet::new(),
        mode,
        mixed_port,
        clash_port,
    )
}

/// Build the sing-box chain config, omitting `detour` for provider hops that
/// already route their own tunnel through the previous hop (`self_upstreamed`).
pub fn build_chain_config_with_detours(
    chain: &ChainProfile,
    endpoints: &HashMap<usize, Endpoint>,
    self_upstreamed: &std::collections::HashSet<usize>,
    mode: Mode,
    mixed_port: u16,
    clash_port: u16,
) -> Result<serde_json::Value, String> {
    if chain.hops.is_empty() {
        return Err("chain needs at least one hop".into());
    }

    let mut outbounds: Vec<serde_json::Value> = Vec::with_capacity(chain.hops.len());
    let mut tags: Vec<String> = Vec::with_capacity(chain.hops.len());

    for (i, hop) in chain.hops.iter().enumerate() {
        let tag = hop_tag(i, hop.engine);
        let mut outbound = match hop.engine {
            EngineKind::SingBox => {
                let mut o = build_outbound_from_uri(&hop.uri)?;
                o["tag"] = serde_json::json!(tag);
                o
            }
            _ => {
                let ep = endpoints.get(&i).ok_or_else(|| {
                    format!(
                        "provider endpoint not resolved for hop {i} ({})",
                        hop.engine.label()
                    )
                })?;
                match *ep {
                    Endpoint::Socks { port } => serde_json::json!({
                        "type": "socks",
                        "tag": tag,
                        "server": "127.0.0.1",
                        "server_port": port,
                    }),
                    Endpoint::Http { port } => serde_json::json!({
                        "type": "http",
                        "tag": tag,
                        "server": "127.0.0.1",
                        "server_port": port,
                    }),
                }
            }
        };

        if i > 0 && !self_upstreamed.contains(&i) {
            outbound["detour"] = serde_json::json!(tags[i - 1]);
        }
        tags.push(tag);
        outbounds.push(outbound);
    }

    let final_tag = tags.last().expect("non-empty chain").clone();
    Ok(assemble_config(
        outbounds,
        &final_tag,
        mode,
        mixed_port,
        clash_port,
    ))
}

/// Example chains shown in the UI / used by tests.
pub fn example_chains() -> Vec<ChainProfile> {
    let mk = |name: &str, uris: &[&str]| {
        ChainProfile::from_uris(name, &uris.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .expect("example chain must parse")
    };
    vec![
        mk(
            "Aether → VLESS",
            &[
                "aether://masque#Aether",
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#VLESS",
            ],
        ),
        mk(
            "Hysteria2 → Psiphon",
            &[
                "hysteria2://secret@example.com:8443#Hysteria2",
                "psiphon://#Psiphon",
            ],
        ),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredHop {
    uri: String,
    #[serde(default)]
    label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredChain {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    hops: Vec<StoredHop>,
}

fn store_path() -> PathBuf {
    crate::paths::base_dir().join("chains.json")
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
    if out.is_empty() {
        "chain".into()
    } else {
        out
    }
}

fn unique_chain_id(base: &str, existing: &[ChainProfile]) -> String {
    if !existing.iter().any(|c| c.id == base) {
        return base.to_string();
    }
    for n in 2..1000 {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|c| c.id == candidate) {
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

/// Load persisted user chains from `$MULTIVPN_DATA_DIR/chains.json`.
pub fn load_store() -> Vec<ChainProfile> {
    let Ok(text) = std::fs::read_to_string(store_path()) else {
        return Vec::new();
    };
    let stored: Vec<StoredChain> = serde_json::from_str(&text).unwrap_or_default();
    let mut out = Vec::new();
    for s in stored {
        let mut hops = Vec::new();
        for h in &s.hops {
            let uri = h.uri.trim();
            if uri.is_empty() {
                continue;
            }
            let Ok(p) = parse_uri(uri) else {
                continue;
            };
            let label = if h.label.trim().is_empty() {
                p.name.clone()
            } else {
                h.label.trim().to_string()
            };
            hops.push(Hop {
                engine: p.engine,
                uri: uri.to_string(),
                label,
            });
        }
        if hops.is_empty() {
            continue;
        }
        out.push(ChainProfile {
            id: if s.id.trim().is_empty() {
                format!("chain-{}", out.len() + 1)
            } else {
                s.id
            },
            name: if s.name.trim().is_empty() {
                "Chain".into()
            } else {
                s.name
            },
            hops,
        });
    }
    out
}

pub fn save_store(chains: &[ChainProfile]) -> Result<(), String> {
    let path = store_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("chains dir: {e}"))?;
    }
    let stored: Vec<StoredChain> = chains
        .iter()
        .map(|c| StoredChain {
            id: c.id.clone(),
            name: c.name.clone(),
            hops: c
                .hops
                .iter()
                .map(|h| StoredHop {
                    uri: h.uri.clone(),
                    label: h.label.clone(),
                })
                .collect(),
        })
        .collect();
    let text = serde_json::to_string_pretty(&stored).map_err(|e| format!("chains encode: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("chains write: {e}"))
}

pub fn upsert_chain(id: Option<&str>, name: &str, uris: &[String]) -> Result<ChainProfile, String> {
    let mut chain = ChainProfile::from_uris(name, uris)?;
    let mut all = load_store();
    let requested = id.unwrap_or("").trim();
    let target_id = if requested.is_empty() {
        unique_chain_id(&slug(name), &all)
    } else {
        requested.to_string()
    };
    chain.id = target_id.clone();
    if let Some(existing) = all.iter_mut().find(|c| c.id == target_id) {
        *existing = chain.clone();
    } else {
        all.push(chain.clone());
    }
    save_store(&all)?;
    Ok(chain)
}

pub fn delete_chain(id: &str) -> Result<(), String> {
    let mut all = load_store();
    let before = all.len();
    all.retain(|c| c.id != id);
    if all.len() == before {
        return Err(format!("chain not found: {id}"));
    }
    save_store(&all)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vless() -> String {
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#VLESS"
            .to_string()
    }

    #[test]
    fn aether_then_vless_detours_through_aether() {
        let chain = ChainProfile::from_uris(
            "test",
            &["aether://masque#Aether".into(), vless()],
        )
        .unwrap();
        let endpoints = HashMap::from([(0, Endpoint::Socks { port: 1819 })]);
        let cfg = build_chain_config(&chain, &endpoints, Mode::Proxy, 18080, 9090).unwrap();
        let outs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(outs[0]["type"], "socks");
        assert_eq!(outs[0]["server_port"], 1819);
        assert_eq!(outs[1]["type"], "vless");
        assert_eq!(outs[1]["detour"], outs[0]["tag"]);
        assert_eq!(cfg["route"]["final"], outs[1]["tag"]);
    }

    #[test]
    fn aether_profile_then_hysteria2_is_chained() {
        let chain = ChainProfile::from_uris(
            "test",
            &[
                "aether://masque-h2".into(),
                "hysteria2://secret@example.com:8443#HY2".into(),
            ],
        )
        .unwrap();
        assert_eq!(chain.hops[0].engine, EngineKind::Aether);
        assert_eq!(chain.hops[1].engine, EngineKind::SingBox);
        let endpoints = HashMap::from([(0, Endpoint::Socks { port: 1819 })]);
        let cfg = build_chain_config(&chain, &endpoints, Mode::Proxy, 18080, 9090).unwrap();
        let outs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(outs[0]["type"], "socks");
        assert_eq!(outs[0]["server_port"], 1819);
        assert_eq!(outs[1]["type"], "hysteria2");
        assert_eq!(outs[1]["detour"], outs[0]["tag"]);
        assert_eq!(cfg["route"]["final"], outs[1]["tag"]);
    }

    #[test]
    fn psiphon_as_final_egress() {
        let chain = ChainProfile::from_uris(
            "test",
            &[
                "hysteria2://secret@example.com:8443#HY2".into(),
                "psiphon://#Psiphon".into(),
            ],
        )
        .unwrap();
        let endpoints = HashMap::from([(1, Endpoint::Socks { port: 1080 })]);
        let cfg = build_chain_config(&chain, &endpoints, Mode::Proxy, 18080, 9090).unwrap();
        let outs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(cfg["route"]["final"], outs[1]["tag"]);
        assert_eq!(outs[1]["detour"], outs[0]["tag"]);
    }

    #[test]
    fn missing_provider_endpoint_is_an_error() {
        let chain =
            ChainProfile::from_uris("test", &["aether://masque#A".into(), vless()]).unwrap();
        let err = build_chain_config(&chain, &HashMap::new(), Mode::Proxy, 18080, 9090)
            .unwrap_err();
        assert!(err.contains("endpoint not resolved"), "got: {err}");
    }

    #[test]
    fn lantern_can_only_be_the_entry_hop() {
        let chain = ChainProfile::from_uris(
            "test",
            &["lantern://auto#Lantern".into(), vless()],
        )
        .unwrap();
        let endpoints = HashMap::from([(0, Endpoint::Socks { port: 18121 })]);
        let cfg = build_chain_config(&chain, &endpoints, Mode::Proxy, 18080, 9090).unwrap();
        let outs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(outs[0]["type"], "socks");
        assert_eq!(outs[0]["server_port"], 18121);
        assert_eq!(outs[1]["type"], "vless");
        assert_eq!(outs[1]["detour"], outs[0]["tag"]);
        assert_eq!(cfg["route"]["final"], outs[1]["tag"]);

        let err = ChainProfile::from_uris(
            "test",
            &[vless(), "lantern://auto#Lantern".into()],
        )
        .unwrap_err();
        assert!(err.contains("first hop"), "got: {err}");
    }

    #[test]
    fn empty_chain_is_an_error() {
        assert!(ChainProfile::from_uris("test", &[]).is_err());
    }

    struct MockProvider {
        kind: EngineKind,
        port: u16,
        supports_upstream: bool,
        seen_upstreams: std::sync::Mutex<Vec<Option<String>>>,
        stopped: std::sync::atomic::AtomicBool,
    }

    impl Provider for MockProvider {
        fn kind(&self) -> EngineKind {
            self.kind
        }
        fn start(&self, _hop: &Hop) -> Result<Endpoint, String> {
            self.start_with_upstream(_hop, None)
        }
        fn supports_upstream(&self) -> bool {
            self.supports_upstream
        }
        fn start_with_upstream(
            &self,
            _hop: &Hop,
            upstream: Option<&str>,
        ) -> Result<Endpoint, String> {
            self.seen_upstreams
                .lock()
                .unwrap()
                .push(upstream.map(|s| s.to_string()));
            Ok(Endpoint::Socks { port: self.port })
        }
        fn stop(&self) {
            self.stopped
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        fn running(&self) -> bool {
            !self.stopped.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[test]
    fn proton_after_aether_receives_upstream_and_omits_detour() {
        let aether = std::sync::Arc::new(MockProvider {
            kind: EngineKind::Aether,
            port: 18191,
            supports_upstream: false,
            seen_upstreams: std::sync::Mutex::new(Vec::new()),
            stopped: std::sync::atomic::AtomicBool::new(false),
        });
        let proton = std::sync::Arc::new(MockProvider {
            kind: EngineKind::Proton,
            port: 18190,
            supports_upstream: true,
            seen_upstreams: std::sync::Mutex::new(Vec::new()),
            stopped: std::sync::atomic::AtomicBool::new(false),
        });
        let chain = ChainProfile::from_uris(
            "Aether → Proton",
            &["aether://masque#Aether".into(), "proton://auto#Proton".into()],
        )
        .unwrap();
        let a = aether.clone();
        let p = proton.clone();
        let resolved = resolve_endpoints_with_upstream(&chain, &|kind| match kind {
            EngineKind::Aether => Some(a.clone() as std::sync::Arc<dyn Provider>),
            EngineKind::Proton => Some(p.clone() as std::sync::Arc<dyn Provider>),
            _ => None,
        })
        .unwrap();
        assert_eq!(resolved.endpoints.get(&0), Some(&Endpoint::Socks { port: 18191 }));
        assert_eq!(resolved.endpoints.get(&1), Some(&Endpoint::Socks { port: 18190 }));
        assert!(resolved.self_upstreamed.contains(&1));
        assert!(resolved.helpers.is_empty());
        assert_eq!(resolved.providers.len(), 2);
        assert_eq!(
            *proton.seen_upstreams.lock().unwrap(),
            vec![Some("socks5://127.0.0.1:18191".to_string())]
        );
        assert_eq!(*aether.seen_upstreams.lock().unwrap(), vec![None]);

        let cfg = build_chain_config_with_detours(
            &chain,
            &resolved.endpoints,
            &resolved.self_upstreamed,
            Mode::Proxy,
            18080,
            9090,
        )
        .unwrap();
        let outs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(outs[0]["type"], "socks");
        assert_eq!(outs[0]["server_port"], 18191);
        assert!(outs[0].get("detour").is_none());
        assert_eq!(outs[1]["type"], "socks");
        assert_eq!(outs[1]["server_port"], 18190);
        assert!(outs[1].get("detour").is_none());
        assert_eq!(cfg["route"]["final"], outs[1]["tag"]);
    }

    #[test]
    fn proton_after_vless_gets_tcp_prefix_helper() {
        if !crate::singbox::SingBoxEngine::new().binary_available() {
            eprintln!("sing-box binary not found; skipping prefix helper test");
            return;
        }
        let proton = std::sync::Arc::new(MockProvider {
            kind: EngineKind::Proton,
            port: 18190,
            supports_upstream: true,
            seen_upstreams: std::sync::Mutex::new(Vec::new()),
            stopped: std::sync::atomic::AtomicBool::new(false),
        });
        let chain = ChainProfile::from_uris("VLESS → Proton", &[vless(), "proton://auto#Proton".into()])
            .unwrap();
        let p = proton.clone();
        let resolved = resolve_endpoints_with_upstream(&chain, &|kind| match kind {
            EngineKind::Proton => Some(p.clone() as std::sync::Arc<dyn Provider>),
            _ => None,
        })
        .unwrap();
        assert!(resolved.self_upstreamed.contains(&1));
        assert_eq!(resolved.helpers.len(), 1);
        let seen = proton.seen_upstreams.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        let upstream = seen[0].clone().expect("proton must receive a socks5 upstream");
        let addr = upstream
            .strip_prefix("socks5://")
            .expect("socks5 upstream URL");
        // The helper must actually accept TCP connections on the advertised port.
        let sock_addr: std::net::SocketAddr = addr.parse().unwrap();
        std::net::TcpStream::connect_timeout(&sock_addr, std::time::Duration::from_secs(2))
            .expect("prefix helper SOCKS5 listener should accept connections");
        let cfg = build_chain_config_with_detours(
            &chain,
            &resolved.endpoints,
            &resolved.self_upstreamed,
            Mode::Proxy,
            18080,
            9090,
        )
        .unwrap();
        let outs = cfg["outbounds"].as_array().unwrap();
        assert!(outs[1].get("detour").is_none());
        assert_eq!(cfg["route"]["final"], outs[1]["tag"]);
        for helper in &resolved.helpers {
            helper.stop();
        }
        proton.stop();
    }

    #[test]
    fn binary_check_passes_for_chained_config() {
        let engine = crate::singbox::SingBoxEngine::new();
        if !engine.binary_available() {
            eprintln!("sing-box binary not found; skipping chained config check");
            return;
        }
        let chain = ChainProfile::from_uris(
            "test",
            &["aether://masque#Aether".into(), vless()],
        )
        .unwrap();
        let endpoints = HashMap::from([(0, Endpoint::Socks { port: 1819 })]);
        let cfg = build_chain_config(&chain, &endpoints, Mode::Proxy, 18080, 9090).unwrap();
        engine.check_config_value(&cfg).unwrap();
    }
}
