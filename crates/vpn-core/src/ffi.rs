//! C ABI bridge used by the Flutter client via `dart:ffi`.
//!
//! Protocol: one JSON object in, one JSON object out.
//! Commands: `ping`, `engine_statuses`, `list_profiles`, `add_profile`,
//! `connect` (with `uri` + optional `mode`: proxy|tun), `disconnect`,
//! `check_config`, `stats`.
//! Response: always a JSON object; errors are encoded, never panicked across FFI.
//!
//! Phase 1: `connect` for sing-box profiles really spawns the sing-box
//! binary (Proxy mode). Other engines still report "not wired in yet".

use std::ffi::{c_char, CStr, CString};

use crate::chain::Provider as _;
use crate::engine::{Engine, EngineKind};
use crate::singbox::{global_engine, Mode};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn tunnel_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

/// Engine list with the live sing-box status/availability patched in.
fn statuses_json() -> Vec<serde_json::Value> {
    let engine = global_engine();
    crate::engine::engine_statuses()
        .into_iter()
        .map(|mut v| {
            if v.get("kind").and_then(|k| k.as_str()) == Some("sing_box") {
                v["status"] = serde_json::to_value(engine.status()).unwrap();
                v["available"] = serde_json::json!(engine.binary_available());
            }
            if v.get("kind").and_then(|k| k.as_str()) == Some("lantern") {
                let provider = crate::lantern::global_provider();
                v["available"] = serde_json::json!(provider.binary_available());
                v["status"] = serde_json::json!({
                    "state": provider.status_state()
                });
            }
            if v.get("kind").and_then(|k| k.as_str()) == Some("xray") {
                let provider = crate::xray::global_provider();
                v["available"] = serde_json::json!(provider.binary_available());
                v["status"] = serde_json::json!({
                    "state": provider.status_state()
                });
            }
            if v.get("kind").and_then(|k| k.as_str()) == Some("psiphon") {
                let provider = crate::psiphon::global_provider();
                v["available"] = serde_json::json!(provider.binary_available());
                v["status"] = serde_json::json!({
                    "state": provider.status_state()
                });
            }
            if v.get("kind").and_then(|k| k.as_str()) == Some("aether") {
                let provider = crate::aether::global_provider();
                v["available"] = serde_json::json!(provider.binary_available());
                v["status"] = serde_json::json!({
                    "state": if provider.running() { "connected" } else { "stopped" }
                });
            }
            if v.get("kind").and_then(|k| k.as_str()) == Some("proton") {
                let provider = crate::proton::global_provider();
                v["available"] = serde_json::json!(provider.binary_available());
                v["status"] = serde_json::json!({
                    "state": provider.status_state()
                });
            }
            v
        })
        .collect()
}

/// Insert a route rule at the head of the TUN route rules, preserving the
/// DNS sniff/hijack rules `assemble_config` already installed. Replacing the
/// array wholesale silently dropped DNS hijacking for provider engines
/// (Xray/Aether/Psiphon/Proton chains), so system DNS went out poisoned and
/// hostnames failed even though the tunnel "connected".
fn prepend_route_rule(cfg: &mut serde_json::Value, rule: serde_json::Value) {
    match cfg["route"]["rules"].as_array_mut() {
        Some(rules) => rules.insert(0, rule),
        None => cfg["route"]["rules"] = serde_json::json!([rule]),
    }
}

fn handle(request_json: &str) -> serde_json::Value {
    let req: serde_json::Value = match serde_json::from_str(request_json) {
        Ok(v) => v,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "error": format!("invalid request JSON: {e}"),
            })
        }
    };
    let cmd = req.get("cmd").and_then(|c| c.as_str()).unwrap_or("");

    match cmd {
        "ping" => serde_json::json!({
            "ok": true,
            "version": VERSION,
            "engines": statuses_json(),
        }),
        "engine_statuses" => serde_json::json!({
            "ok": true,
            "engines": statuses_json(),
        }),
        "list_profiles" => serde_json::json!({
            "ok": true,
            "profiles": crate::profile::load_store(),
        }),
        "delete_profile" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match crate::profile::delete(id) {
                Ok(()) => serde_json::json!({"ok": true}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "ping_profile" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match crate::profile::ping_profile(id) {
                Ok(ms) => serde_json::json!({"ok": true, "latency_ms": ms}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "ping_many" => {
            let ids: Vec<String> = req
                .get("ids")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let results = crate::profile::ping_many(&ids);
            let mut obj = serde_json::Map::new();
            for (id, ms) in results {
                obj.insert(id, serde_json::json!(ms));
            }
            serde_json::json!({"ok": true, "results": obj})
        }
        "sync_subscription" => {
            let source = req.get("source").and_then(|v| v.as_str()).unwrap_or("");
            let mut texts: Vec<String> = req
                .get("texts")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(t) = req.get("text").and_then(|v| v.as_str()) {
                texts.push(t.to_string());
            }
            let full = req.get("full").and_then(|v| v.as_bool()).unwrap_or(true);
            match crate::subscription::sync(source, &texts, full) {
                Ok(r) => serde_json::json!({
                    "ok": true,
                    "added": r.added,
                    "updated": r.updated,
                    "removed": r.removed,
                    "total": r.total,
                    "skipped": r.skipped,
                    "states": crate::subscription::load_states(),
                }),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "subscription_states" => serde_json::json!({
            "ok": true,
            "states": crate::subscription::load_states(),
        }),
        "upsert_profile" => {
            let protocol = req.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
            let id = req.get("id").and_then(|v| v.as_str());
            let fields: std::collections::HashMap<String, String> = req
                .get("fields")
                .and_then(|f| serde_json::from_value(f.clone()).ok())
                .unwrap_or_default();
            match crate::profile::upsert_fields(id, protocol, &fields) {
                Ok(p) => serde_json::json!({"ok": true, "profile": p}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "add_profile" => {
            let uri = req.get("uri").and_then(|u| u.as_str()).unwrap_or("");
            match crate::profile::add_uri(uri) {
                Ok(p) => serde_json::json!({"ok": true, "profile": p}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "import_uris" => import_uris(&req),
        "aether_parse_uri" => {
            let uri = req.get("uri").and_then(|u| u.as_str()).unwrap_or("");
            match crate::aether_profile::from_aether_uri(uri) {
                Some(p) => serde_json::json!({"ok": true, "profile": p}),
                None => serde_json::json!({"ok": false, "error": "not a recognized aether link"}),
            }
        }
        "list_chains" => serde_json::json!({
            "ok": true,
            "chains": crate::chain::load_store(),
        }),
        "save_chain" => {
            let name = req.get("name").and_then(|n| n.as_str()).unwrap_or("Chain");
            let id = req.get("id").and_then(|v| v.as_str());
            let uris: Vec<String> = req
                .get("uris")
                .and_then(|u| u.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            match crate::chain::upsert_chain(id, name, &uris) {
                Ok(c) => serde_json::json!({"ok": true, "chain": c}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "delete_chain" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match crate::chain::delete_chain(id) {
                Ok(()) => serde_json::json!({"ok": true}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "add_chain" => {
            let name = req.get("name").and_then(|n| n.as_str()).unwrap_or("Chain");
            let uris: Vec<String> = req
                .get("uris")
                .and_then(|u| u.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            match crate::chain::ChainProfile::from_uris(name, &uris) {
                Ok(c) => serde_json::json!({"ok": true, "chain": c}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "check_chain" => check_chain(&req),
        "connect_chain" => {
            let _guard = tunnel_lock().lock().unwrap();
            connect_chain(&req)
        }
        "connect" => {
            let _guard = tunnel_lock().lock().unwrap();
            connect(&req)
        }
        "check_config" => {
            let uri = req.get("uri").and_then(|u| u.as_str()).unwrap_or("");
            let mode = { let m = req.get("mode").and_then(|m| m.as_str()).map(|x| x.to_string()).unwrap_or_else(|| crate::settings::snapshot().mode); Mode::from_str(&m) };
            match crate::profile::parse_uri(uri) {
                Ok(p) if p.engine == EngineKind::SingBox => {
                    match global_engine().check_config(&p, mode) {
                        Ok(()) => serde_json::json!({"ok": true}),
                        Err(e) => serde_json::json!({"ok": false, "error": e}),
                    }
                }
                Ok(p) if p.engine == EngineKind::Xray => match crate::xray::check_uri(uri) {
                    Ok(()) => serde_json::json!({"ok": true}),
                    Err(e) => serde_json::json!({"ok": false, "error": e}),
                },
                Ok(p) => serde_json::json!({
                    "ok": false,
                    "error": format!("check_config is only implemented for sing-box, got {}", p.engine.label()),
                }),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "disconnect" => {
            // Cancel any in-flight connect attempt immediately, then serialize tear-down.
            crate::engine::cancel_current_connect();
            let _guard = tunnel_lock().lock().unwrap();
            reset_active_tunnel();
            serde_json::json!({
                "ok": true,
                "status": {"state": "stopped"},
            })
        }
        "get_settings" => serde_json::json!({
            "ok": true,
            "settings": crate::settings::snapshot(),
        }),
        "set_settings" => {
            match req.get("settings").cloned().map(serde_json::from_value::<crate::settings::Settings>) {
                Some(Ok(incoming)) => match crate::settings::update(&incoming) {
                    Ok(saved) => serde_json::json!({"ok": true, "settings": saved}),
                    Err(e) => serde_json::json!({"ok": false, "error": e}),
                },
                _ => serde_json::json!({"ok": false, "error": "invalid settings payload"}),
            }
        }
        "stats" => {
            let lantern = crate::lantern::global_provider();
            if lantern.running() {
                let s = lantern.stats();
                serde_json::json!({
                    "ok": true,
                    "stats": {
                        "up_bytes": s["month_up"],
                        "down_bytes": s["month_down"],
                        "uptime_secs": s["uptime_secs"],
                        "latency_ms": serde_json::Value::Null,
                    }
                })
            } else {
                serde_json::json!({
                    "ok": true,
                    "stats": global_engine().stats(),
                })
            }
        }
        "list_aether_profiles" => serde_json::json!({
            "ok": true,
            "profiles": crate::aether_profile::load_store(),
        }),
        "upsert_aether_profile" => {
            let parsed: Option<crate::aether_profile::AetherProfile> = req
                .get("profile")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok());
            match parsed {
                Some(p) => match crate::aether_profile::upsert(p) {
                    Ok(saved) => serde_json::json!({"ok": true, "profile": saved}),
                    Err(e) => serde_json::json!({"ok": false, "error": e}),
                },
                None => serde_json::json!({"ok": false, "error": "invalid aether profile payload"}),
            }
        }
        "delete_aether_profile" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match crate::aether_profile::delete(id) {
                Ok(()) => serde_json::json!({"ok": true}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "connect_aether" => {
            let _guard = tunnel_lock().lock().unwrap();
            connect_aether(&req)
        }
        "scan_aether_sni" => {
            let custom = req.get("snis").and_then(|v| v.as_str()).unwrap_or("");
            let edge = req.get("edge").and_then(|v| v.as_str());
            let timeout_ms = req
                .get("timeout_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(1400);
            let report = crate::aether_probe::scan_snis(custom, edge, timeout_ms);
            serde_json::json!({"ok": true, "report": report})
        }
        "scan_aether_endpoints" => {
            let mode = req.get("mode").and_then(|v| v.as_str()).unwrap_or("all");
            let custom_ips = req.get("custom_ips").and_then(|v| v.as_str()).unwrap_or("");
            let sni = req.get("sni").and_then(|v| v.as_str()).unwrap_or("");
            let max_probes = req
                .get("max_probes")
                .and_then(|v| v.as_u64())
                .unwrap_or(48) as usize;
            let timeout_ms = req
                .get("timeout_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(1200);
            let report = crate::aether_probe::scan_endpoints(
                mode,
                custom_ips,
                sni,
                max_probes,
                timeout_ms,
            );
            serde_json::json!({"ok": true, "report": report})
        }
        "list_lantern_profiles" => serde_json::json!({
            "ok": true,
            "profiles": crate::lantern_profile::load_store(),
        }),
        "upsert_lantern_profile" => {
            let parsed: Option<crate::lantern_profile::LanternProfile> = req
                .get("profile")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok());
            match parsed {
                Some(p) => match crate::lantern_profile::upsert(p) {
                    Ok(saved) => serde_json::json!({"ok": true, "profile": saved}),
                    Err(e) => serde_json::json!({"ok": false, "error": e}),
                },
                None => serde_json::json!({"ok": false, "error": "invalid lantern profile payload"}),
            }
        }
        "delete_lantern_profile" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match crate::lantern_profile::delete(id) {
                Ok(()) => serde_json::json!({"ok": true}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "connect_lantern" => {
            let _guard = tunnel_lock().lock().unwrap();
            connect_lantern(&req)
        }
        "connect_lantern_tag" => {
            let _guard = tunnel_lock().lock().unwrap();
            let tag = req.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            let env = req.get("environment").and_then(|v| v.as_str()).unwrap_or("prod");
            let level = req.get("log_level").and_then(|v| v.as_str()).unwrap_or("info");
            crate::engine::begin_connect();
            global_engine().stop();
            stop_started_providers();
            match crate::lantern::global_provider().connect_opts(tag, env, level) {
                Ok(()) => serde_json::json!({
                    "ok": true, "engine": "lantern", "status": {"state": "connected"},
                }),
                Err(e) => serde_json::json!({
                    "ok": false, "error": e, "engine": "lantern", "status": {"state": "failed"},
                }),
            }
        }
        "lantern_info" => crate::lantern::global_provider().info(),
        "lantern_servers" => match crate::lantern::global_provider().servers() {
            Ok(servers) => serde_json::json!({"ok": true, "servers": servers}),
            Err(e) => serde_json::json!({"ok": false, "error": e}),
        },
        "lantern_test_servers" => match crate::lantern::global_provider().test_servers() {
            Ok(servers) => serde_json::json!({"ok": true, "servers": servers}),
            Err(e) => serde_json::json!({"ok": false, "error": e}),
        },
        "lantern_settings" => match crate::lantern::global_provider().settings() {
            Ok(settings) => serde_json::json!({"ok": true, "settings": settings}),
            Err(e) => serde_json::json!({"ok": false, "error": e}),
        },
        "lantern_patch_settings" => {
            let updates = req.get("updates").cloned().unwrap_or(serde_json::Value::Null);
            match crate::lantern::global_provider().patch_settings(&updates) {
                Ok(settings) => serde_json::json!({"ok": true, "settings": settings}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "lantern_select_server" => {
            let tag = req.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            match crate::lantern::global_provider().select_server(tag) {
                Ok(()) => serde_json::json!({"ok": true}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "lantern_restart" => match crate::lantern::global_provider().restart() {
            Ok(()) => serde_json::json!({"ok": true, "status": {"state": "connected"}}),
            Err(e) => serde_json::json!({"ok": false, "error": e}),
        },
        "lantern_stats" => {
            let mut s = crate::lantern::global_provider().stats();
            if let Some(obj) = s.as_object_mut() {
                obj.insert("ok".into(), serde_json::json!(true));
            }
            s
        }
        "lantern_logs" => serde_json::json!({
            "ok": true,
            "logs": crate::lantern::global_provider().logs(),
        }),
        "lantern_stop_service" => {
            let provider = crate::lantern::global_provider();
            provider.disconnect();
            serde_json::json!({"ok": true})
        }
        "list_proton_profiles" => serde_json::json!({
            "ok": true,
            "profiles": crate::proton_profile::load_store(),
        }),
        "upsert_proton_profile" => {
            let parsed: Option<crate::proton_profile::ProtonProfile> = req
                .get("profile")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok());
            match parsed {
                Some(p) => match crate::proton_profile::upsert(p) {
                    Ok(saved) => serde_json::json!({"ok": true, "profile": saved}),
                    Err(e) => serde_json::json!({"ok": false, "error": e}),
                },
                None => serde_json::json!({"ok": false, "error": "invalid proton profile payload"}),
            }
        }
        "delete_proton_profile" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match crate::proton_profile::delete(id) {
                Ok(()) => serde_json::json!({"ok": true}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "connect_proton" => {
            let _guard = tunnel_lock().lock().unwrap();
            connect_proton(&req)
        }
        "proton_info" => crate::proton::global_provider().info(),
        "proton_logs" => serde_json::json!({
            "ok": true,
            "logs": crate::proton::global_provider().logs(),
        }),
        "proton_account_guest" => {
            let mut args = vec!["guest".to_string()];
            if let Some(name) = req.get("name").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                args.push("--name".into());
                args.push(name.trim().to_string());
            }
            if let Some(upstream) = req.get("upstream").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                args.push("--upstream".into());
                args.push(upstream.trim().to_string());
            }
            crate::proton::account_command(&args, None)
        }
        "proton_account_login" => {
            let username = req.get("username").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let password = req.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if username.is_empty() || password.is_empty() {
                serde_json::json!({"ok": false, "error": "unsupported_credentials"})
            } else {
                let mut args = vec!["login".to_string(), "--username".into(), username];
                if let Some(name) = req.get("name").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    args.push("--name".into());
                    args.push(name.trim().to_string());
                }
                if let Some(upstream) = req.get("upstream").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    args.push("--upstream".into());
                    args.push(upstream.trim().to_string());
                }
                if let Some(totp) = req.get("totp").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    args.push("--totp".into());
                    args.push(totp.trim().to_string());
                }
                let mut result = crate::proton::account_command(&args, Some(&password));
                if result.get("ok").and_then(|v| v.as_bool()) != Some(true)
                    && result.get("error").and_then(|v| v.as_str()) == Some("totp_required")
                {
                    if let Some(obj) = result.as_object_mut() {
                        obj.insert("state".into(), serde_json::json!("waiting_totp"));
                    }
                }
                result
            }
        }
        "proton_account_list" => {
            crate::proton::account_command(&["list".to_string()], None)
        }
        "proton_account_servers" => {
            let account = req.get("account_id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if account.is_empty() {
                serde_json::json!({"ok": false, "error": "missing_account_id"})
            } else {
                let mut args = vec!["servers".to_string(), "--account".into(), account];
                if let Some(query) = req.get("query").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    args.push("--query".into());
                    args.push(query.trim().to_string());
                }
                crate::proton::account_command(&args, None)
            }
        }
        "proton_account_choose" => {
            let account = req.get("account_id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if account.is_empty() {
                serde_json::json!({"ok": false, "error": "missing_account_id"})
            } else {
                let mut args = vec!["choose".to_string(), "--account".into(), account];
                if let Some(node) = req.get("node_id").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    args.push("--server".into());
                    args.push(node.trim().to_string());
                }
                crate::proton::account_command(&args, None)
            }
        }
        "proton_account_refresh" => {
            let account = req.get("account_id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if account.is_empty() {
                serde_json::json!({"ok": false, "error": "missing_account_id"})
            } else {
                let args = vec!["refresh".to_string(), "--account".into(), account];
                crate::proton::account_command(&args, None)
            }
        }
        "proton_account_logout" | "proton_account_forget" => {
            let account = req.get("account_id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if account.is_empty() {
                serde_json::json!({"ok": false, "error": "missing_account_id"})
            } else {
                let mut args = vec!["logout".to_string(), "--account".into(), account];
                let forget = cmd == "proton_account_forget"
                    || req.get("forget").and_then(|v| v.as_bool()).unwrap_or(false);
                if forget {
                    args.push("--forget".into());
                }
                crate::proton::account_command(&args, None)
            }
        }
        "list_psiphon_profiles" => serde_json::json!({
            "ok": true,
            "profiles": crate::psiphon_profile::load_store(),
        }),
        "upsert_psiphon_profile" => {
            let parsed: Option<crate::psiphon_profile::PsiphonProfile> = req
                .get("profile")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok());
            match parsed {
                Some(p) => match crate::psiphon_profile::upsert(p) {
                    Ok(saved) => serde_json::json!({"ok": true, "profile": saved}),
                    Err(e) => serde_json::json!({"ok": false, "error": e}),
                },
                None => serde_json::json!({"ok": false, "error": "invalid psiphon profile payload"}),
            }
        }
        "delete_psiphon_profile" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match crate::psiphon_profile::delete(id) {
                Ok(()) => serde_json::json!({"ok": true}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "connect_psiphon" => {
            let _guard = tunnel_lock().lock().unwrap();
            connect_psiphon(&req)
        }
        "psiphon_info" => crate::psiphon::global_provider().info(),
        "psiphon_logs" => serde_json::json!({
            "ok": true,
            "logs": crate::psiphon::global_provider().logs(),
        }),
        "psiphon_servers" => match crate::psiphon::global_provider().servers() {
            Ok(servers) => serde_json::json!({"ok": true, "servers": servers}),
            Err(e) => serde_json::json!({"ok": false, "error": e}),
        },
        "psiphon_test_server" => {
            let tag = req.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            let timeout = req
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(15);
            match crate::psiphon::global_provider().test_server(tag, timeout) {
                Ok(result) => serde_json::json!({"ok": true, "result": result}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "psiphon_test_servers" => {
            let tags: Vec<String> = req
                .get("tags")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let timeout = req
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(10);
            match crate::psiphon::global_provider().test_servers(&tags, timeout) {
                Ok(results) => serde_json::json!({"ok": true, "results": results}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        },
        other => serde_json::json!({
            "ok": false,
            "error": format!("unknown cmd: {other}"),
        }),
    }
}

/// Start a saved Lantern profile (Owner engine, radiance TUN).
fn connect_lantern(req: &serde_json::Value) -> serde_json::Value {
    let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let profile = match crate::lantern_profile::get(id) {
        Some(p) => p,
        None => {
            return serde_json::json!({
                "ok": false,
                "error": format!("unknown lantern profile: {id}"),
            })
        }
    };
    // Stop other engines/providers but keep lanternd itself alive if it is
    // already running (avoids a 4-8s daemon restart when switching servers).
    crate::engine::begin_connect();
    global_engine().stop();
    stop_started_providers();
    match crate::lantern::global_provider().connect_profile(&profile) {
        Ok(()) => serde_json::json!({
            "ok": true,
            "engine": "lantern",
            "status": {"state": "connected"},
        }),
        Err(e) => serde_json::json!({
            "ok": false,
            "error": e,
            "engine": "lantern",
            "status": {"state": "failed"},
        }),
    }
}

/// Start a saved Proton profile and route sing-box through its SOCKS5 port.
fn connect_proton(req: &serde_json::Value) -> serde_json::Value {
    let id = req
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("proton-auto");
    let profile = match crate::proton_profile::get(id) {
        Some(p) => p,
        None if id == "proton-auto" => crate::proton_profile::ProtonProfile {
            id: "proton-auto".into(),
            name: "Proton VPN · Auto".into(),
            ..Default::default()
        },
        None => {
            return serde_json::json!({"ok": false, "error": format!("unknown proton profile: {id}")})
        }
    };
    reset_active_tunnel();
    let endpoint = match crate::proton::global_provider().start_profile_with_upstream(&profile, None) {
        Ok(e) => e,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "error": e,
                "status": {"state": "failed"},
            })
        }
    };
    let port = match endpoint {
        crate::chain::Endpoint::Socks { port } => port,
        crate::chain::Endpoint::Http { port } => port,
    };
    let outbound = serde_json::json!({
        "type": "socks",
        "tag": "proxy",
        "server": "127.0.0.1",
        "server_port": port,
        "version": "5",
    });
    let mode = {
        let m = req
            .get("mode")
            .and_then(|m| m.as_str())
            .map(|x| x.to_string())
            .unwrap_or_else(|| crate::settings::snapshot().mode);
        Mode::from_str(&m)
    };
    let settings = crate::settings::snapshot();
    let mut cfg = crate::singbox::assemble_config(
        vec![outbound],
        "proxy",
        mode,
        settings.mixed_port,
        settings.clash_port,
    );
    if mode == Mode::Tun {
        prepend_route_rule(&mut cfg, serde_json::json!({
            "process_name": ["proton", "libproton.so"],
            "outbound": "direct",
        }));
    }
    match global_engine().start_with_config(cfg, mode) {
        Ok(()) => {
            stop_started_providers();
            if let Some(p) = provider_for(EngineKind::Proton) {
                started_providers().lock().unwrap().push(p);
            }
            serde_json::json!({
                "ok": true,
                "status": {"state": "connected"},
                "fallback": global_engine().take_fallback(),
                "strategy": crate::proton::global_provider().last_strategy(),
                "node": crate::proton::global_provider().info().get("node").cloned(),
                "stats": global_engine().stats(),
            })
        }
        Err(e) => {
            crate::proton::global_provider().stop();
            serde_json::json!({"ok": false, "error": e, "status": {"state": "failed"}})
        }
    }
}

/// Start a saved Psiphon profile and route sing-box through its SOCKS5 port.
fn connect_psiphon(req: &serde_json::Value) -> serde_json::Value {
    let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let profile = match crate::psiphon_profile::get(id) {
        Some(p) => p,
        None => {
            return serde_json::json!({"ok": false, "error": format!("unknown psiphon profile: {id}")})
        }
    };
    reset_active_tunnel();
    let endpoint = match crate::psiphon::global_provider().start_profile(&profile) {
        Ok(e) => e,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "error": e,
                "status": {"state": "failed"},
            })
        }
    };
    let port = match endpoint {
        crate::chain::Endpoint::Socks { port } => port,
        crate::chain::Endpoint::Http { port } => port,
    };
    let outbound = serde_json::json!({
        "type": "socks",
        "tag": "proxy",
        "server": "127.0.0.1",
        "server_port": port,
        "version": "5",
    });
    let mode = {
        let m = req
            .get("mode")
            .and_then(|m| m.as_str())
            .map(|x| x.to_string())
            .unwrap_or_else(|| crate::settings::snapshot().mode);
        Mode::from_str(&m)
    };
    let settings = crate::settings::snapshot();
    let cfg = crate::singbox::assemble_config(
        vec![outbound],
        "proxy",
        mode,
        settings.mixed_port,
        settings.clash_port,
    );
    let mut cfg = cfg;
    if mode == Mode::Tun {
        // Keep the Psiphon process out of the TUN, otherwise its own sockets
        // get captured and loop.
        prepend_route_rule(&mut cfg, serde_json::json!({
            "process_name": ["psiphon-tunnel-core"],
            "outbound": "direct",
        }));
    }
    match global_engine().start_with_config(cfg, mode) {
        Ok(()) => {
            stop_started_providers();
            if let Some(p) = provider_for(EngineKind::Psiphon) {
                started_providers().lock().unwrap().push(p);
            }
            serde_json::json!({
                "ok": true,
                "status": {"state": "connected"},
                "fallback": global_engine().take_fallback(),
                "strategy": crate::aether::global_provider().last_strategy(),
                "stats": global_engine().stats(),
            })
        }
        Err(e) => {
            crate::psiphon::global_provider().stop();
            serde_json::json!({"ok": false, "error": e, "status": {"state": "failed"}})
        }
    }
}

/// Start a saved Aether profile and route sing-box through its SOCKS5 port.
fn connect_aether(req: &serde_json::Value) -> serde_json::Value {
    let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let profile = match crate::aether_profile::get(id) {
        Some(p) => p,
        None => {
            return serde_json::json!({"ok": false, "error": format!("unknown aether profile: {id}")})
        }
    };
    reset_active_tunnel();
    let endpoint = match crate::aether::global_provider().start_profile(&profile) {
        Ok(e) => e,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "error": e,
                "status": {"state": "failed"},
            })
        }
    };
    let port = match endpoint {
        crate::chain::Endpoint::Socks { port } => port,
        crate::chain::Endpoint::Http { port } => port,
    };
    let outbound = serde_json::json!({
        "type": "socks",
        "tag": "proxy",
        "server": "127.0.0.1",
        "server_port": port,
        "version": "5",
    });
    let mode = {
        let m = req
            .get("mode")
            .and_then(|m| m.as_str())
            .map(|x| x.to_string())
            .unwrap_or_else(|| crate::settings::snapshot().mode);
        Mode::from_str(&m)
    };
    let settings = crate::settings::snapshot();
    let cfg = crate::singbox::assemble_config(
        vec![outbound],
        "proxy",
        mode,
        settings.mixed_port,
        settings.clash_port,
    );
    let mut cfg = cfg;
    if mode == Mode::Tun {
        // Keep the Aether process itself out of the tunnel, otherwise its own
        // MASQUE/WireGuard sockets get captured by the TUN device and loop.
        prepend_route_rule(&mut cfg, serde_json::json!({
            "process_name": ["aether"],
            "outbound": "direct",
        }));
    }
    match global_engine().start_with_config(cfg, mode) {
        Ok(()) => {
            stop_started_providers();
            if let Some(p) = provider_for(EngineKind::Aether) {
                started_providers().lock().unwrap().push(p);
            }
            serde_json::json!({
                "ok": true,
                "status": {"state": "connected"},
                "fallback": global_engine().take_fallback(),
                "strategy": crate::aether::global_provider().last_strategy(),
                "stats": global_engine().stats(),
            })
        }
        Err(e) => {
            crate::aether::global_provider().stop();
            serde_json::json!({"ok": false, "error": e, "status": {"state": "failed"}})
        }
    }
}

fn check_chain(req: &serde_json::Value) -> serde_json::Value {
    let uris: Vec<String> = req
        .get("uris")
        .and_then(|u| u.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let chain = match crate::chain::ChainProfile::from_uris("chain", &uris) {
        Ok(c) => c,
        Err(e) => return serde_json::json!({"ok": false, "error": e}),
    };
    // Placeholder endpoints: only used to validate the composed config.
    let mut endpoints = std::collections::HashMap::new();
    for (i, hop) in chain.hops.iter().enumerate() {
        if hop.engine != EngineKind::SingBox {
            endpoints.insert(i, crate::chain::Endpoint::Socks { port: 18090 + i as u16 });
        }
    }
    let mode = { let m = req.get("mode").and_then(|m| m.as_str()).map(|x| x.to_string()).unwrap_or_else(|| crate::settings::snapshot().mode); Mode::from_str(&m) };
    let cfg = match crate::chain::build_chain_config(&chain, &endpoints, mode, crate::settings::snapshot().mixed_port, crate::settings::snapshot().clash_port) {
        Ok(c) => c,
        Err(e) => return serde_json::json!({"ok": false, "error": e}),
    };
    match global_engine().check_config_value(&cfg) {
        Ok(()) => serde_json::json!({"ok": true, "chain": chain}),
        Err(e) => serde_json::json!({"ok": false, "error": e}),
    }
}


/// Providers started for the currently connected chain (stopped on disconnect).
fn started_providers() -> &'static std::sync::Mutex<Vec<std::sync::Arc<dyn crate::chain::Provider>>> {
    static PROVIDERS: std::sync::OnceLock<
        std::sync::Mutex<Vec<std::sync::Arc<dyn crate::chain::Provider>>>,
    > = std::sync::OnceLock::new();
    PROVIDERS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

fn stop_started_providers() {
    let mut guard = started_providers().lock().unwrap();
    for provider in guard.drain(..) {
        provider.stop();
    }
    let mut helpers = started_helpers().lock().unwrap();
    for helper in helpers.drain(..) {
        helper.stop();
    }
}

/// Helper sing-box listeners kept alive for the current chain connection
/// (native prefix hops exposing local SOCKS5 upstream to a Provider hop).
fn started_helpers(
) -> &'static std::sync::Mutex<Vec<std::sync::Arc<crate::singbox::SingBoxEngine>>> {
    static HELPERS: std::sync::OnceLock<
        std::sync::Mutex<Vec<std::sync::Arc<crate::singbox::SingBoxEngine>>>,
    > = std::sync::OnceLock::new();
    HELPERS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Tear down the current engine and any running Provider hops before starting
/// a new connection. This must happen *before* spawning new Providers: if a
/// previous TUN (e.g. a single-profile sing-box) is still active, it captures
/// the new Aether process's own outbound sockets and its MASQUE handshake
/// fails in a loop.
fn reset_active_tunnel() {
    // Every connect path starts a fresh generation so a cancel issued for a
    // previous attempt cannot abort (or be confused with) this one.
    crate::engine::begin_connect();
    global_engine().stop();
    stop_started_providers();
    crate::xray::global_provider().stop();
    crate::lantern::global_provider().disconnect();
}

/// Provider registry: engine kind -> running provider handle.
fn provider_for(kind: EngineKind) -> Option<std::sync::Arc<dyn crate::chain::Provider>> {
    match kind {
        EngineKind::Aether => {
            // Must be the same instance connect_aether started, otherwise
            // disconnect cannot stop the spawned aether child.
            let provider: std::sync::Arc<dyn crate::chain::Provider> =
                crate::aether::global_provider_arc();
            Some(provider)
        }
        EngineKind::Xray => {
            let provider: std::sync::Arc<dyn crate::chain::Provider> =
                crate::xray::global_provider_arc();
            Some(provider)
        }
        EngineKind::Psiphon => {
            // Same instance connect_psiphon starts, so disconnect can stop it.
            Some(crate::psiphon::global_provider_arc())
        }
        EngineKind::Lantern => Some(crate::lantern::global_hop_provider_arc()),
        EngineKind::Proton => Some(crate::proton::global_provider_arc()),
        _ => None,
    }
}

fn connect_chain(req: &serde_json::Value) -> serde_json::Value {
    let uris: Vec<String> = req
        .get("uris")
        .and_then(|u| u.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let chain = match crate::chain::ChainProfile::from_uris("chain", &uris) {
        Ok(c) => c,
        Err(e) => return serde_json::json!({"ok": false, "error": e}),
    };
    // The previous tunnel (e.g. a single TUN profile) must be fully stopped
    // before Provider hops start, otherwise its TUN captures Aether's traffic.
    reset_active_tunnel();
    // Start Provider hops (Aether, Proton, ...) and collect their endpoints.
    let resolved = match crate::chain::resolve_endpoints_with_upstream(&chain, &|k| provider_for(k)) {
        Ok(v) => v,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "error": e,
                "status": {"state": "failed"},
            })
        }
    };
    let crate::chain::ResolvedProviders {
        endpoints,
        self_upstreamed,
        providers: started,
        helpers,
    } = resolved;
    let mode = { let m = req.get("mode").and_then(|m| m.as_str()).map(|x| x.to_string()).unwrap_or_else(|| crate::settings::snapshot().mode); Mode::from_str(&m) };
    let cfg = match crate::chain::build_chain_config_with_detours(
        &chain,
        &endpoints,
        &self_upstreamed,
        mode,
        crate::settings::snapshot().mixed_port,
        crate::settings::snapshot().clash_port,
    ) {
        Ok(c) => c,
        Err(e) => {
            for provider in &started {
                provider.stop();
            }
            for helper in &helpers {
                helper.stop();
            }
            return serde_json::json!({"ok": false, "error": e});
        }
    };
    let mut cfg = cfg;
    if mode == Mode::Tun {
        // Keep Provider processes out of the TUN, otherwise their own
        // outbound sockets get captured by the TUN and loop.
        let mut procs: Vec<&str> = Vec::new();
        if chain.hops.iter().any(|h| h.engine == EngineKind::Aether) {
            procs.push("aether");
        }
        if chain.hops.iter().any(|h| h.engine == EngineKind::Xray) {
            procs.push("xray");
        }
        if chain.hops.iter().any(|h| h.engine == EngineKind::Lantern) {
            procs.push("lanternd-novpn");
            procs.push("lanternd");
        }
        if chain.hops.iter().any(|h| h.engine == EngineKind::Psiphon) {
            procs.push("psiphon-tunnel-core");
        }
        if chain.hops.iter().any(|h| h.engine == EngineKind::Proton) {
            procs.push("proton");
            procs.push("libproton.so");
        }
        if !helpers.is_empty() {
            // Helper sing-box instances carry Proton's UDP over a TCP prefix
            // (e.g. VLESS); their sockets must bypass the main TUN too.
            procs.push("sing-box");
        }
        if !procs.is_empty() {
            prepend_route_rule(&mut cfg, serde_json::json!({
                "process_name": procs,
                "outbound": "direct",
            }));
        }
    }
    match global_engine().start_with_config(cfg, mode) {
        Ok(()) => {
            // Xray configs behind Cloudflare/WARP edges can accept a local
            // process start and TCP socket while the actual tunnel is dead
            // (blocked/misconfigured). Verify real traffic flow through the
            // chain before reporting "connected".
            if chain.hops.iter().any(|h| h.engine == EngineKind::Xray) {
                let mixed = crate::settings::snapshot().mixed_port;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                let mut last_err = String::new();
                let mut healthy = false;
                while std::time::Instant::now() < deadline {
                    let remaining =
                        deadline.saturating_duration_since(std::time::Instant::now());
                    match crate::xray::probe_via_http_proxy(mixed, remaining) {
                        Ok(_) => {
                            healthy = true;
                            break;
                        }
                        Err(e) => last_err = e,
                    }
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(120));
                }
                if !healthy {
                    global_engine().stop();
                    for provider in &started {
                        provider.stop();
                    }
                    for helper in &helpers {
                        helper.stop();
                    }
                    return serde_json::json!({
                        "ok": false,
                        "error": format!(
                            "سرور جواب نداد — کانفیگ مسدود یا خارج از دسترس است / tunnel probe failed: {last_err}"
                        ),
                        "status": {"state": "failed"},
                    });
                }
            }
            *started_providers().lock().unwrap() = started;
            *started_helpers().lock().unwrap() = helpers;
            serde_json::json!({
                "ok": true,
                "status": {"state": "connected"},
                "fallback": global_engine().take_fallback(),
                "strategy": crate::aether::global_provider().last_strategy(),
                "stats": global_engine().stats(),
            })
        }
        Err(e) => {
            for provider in &started {
                provider.stop();
            }
            for helper in &helpers {
                helper.stop();
            }
            serde_json::json!({"ok": false, "error": e, "status": {"state": "failed"}})
        }
    }
}

/// Bulk-import share links from raw text / base64 subscription blobs.
/// Supported schemes are parsed into profiles (Xray-only VLESS/XHTTP links are
/// classified as `xray`); exact duplicates and unsupported lines are skipped.
fn import_uris(req: &serde_json::Value) -> serde_json::Value {
    use base64::Engine as _;
    let mut raw_lines: Vec<String> = Vec::new();
    if let Some(text) = req.get("text").and_then(|v| v.as_str()) {
        let t = text.trim();
        let mut decoded = false;
        if !t.is_empty() && !t.contains("://") {
            let norm: String = t.chars().filter(|c| !c.is_whitespace()).collect();
            let norm = norm.trim_end_matches('=');
            let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(norm)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(norm));
            if let Ok(bytes) = bytes {
                if let Ok(text) = String::from_utf8(bytes) {
                    if text.contains("://") {
                        raw_lines.extend(text.lines().map(|l| l.trim().to_string()));
                        decoded = true;
                    }
                }
            }
        }
        if !decoded {
            raw_lines.extend(t.lines().map(|l| l.trim().to_string()));
        }
    }
    if let Some(arr) = req.get("uris").and_then(|v| v.as_array()) {
        for u in arr {
            if let Some(s) = u.as_str() {
                raw_lines.extend(s.lines().map(|l| l.trim().to_string()));
            }
        }
    }

    let mut profiles = crate::profile::load_store();
    let mut seen: std::collections::HashSet<String> =
        profiles.iter().map(|p| p.uri.clone()).collect();
    let mut added: Vec<crate::profile::Profile> = Vec::new();
    let mut skipped: usize = 0;
    for line in raw_lines {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with("//") {
            continue;
        }
        if l.starts_with("http://") || l.starts_with("https://") || !l.contains("://") {
            skipped += 1;
            continue;
        }
        if seen.contains(l) {
            skipped += 1;
            continue;
        }
        match crate::profile::parse_uri(l) {
            Ok(mut p) => {
                p.id = crate::profile::unique_id(&p.id, &profiles);
                seen.insert(p.uri.clone());
                profiles.push(p.clone());
                added.push(p);
            }
            Err(_) => skipped += 1,
        }
    }
    if !added.is_empty() {
        if let Err(e) = crate::profile::save_store(&profiles) {
            return serde_json::json!({"ok": false, "error": e});
        }
    }
    serde_json::json!({
        "ok": true,
        "added": added.len(),
        "skipped": skipped,
        "profiles": added,
    })
}

fn connect(req: &serde_json::Value) -> serde_json::Value {
    // Preferred: client sends the raw uri. Fallback: profile_id of an example.
    let uri_owned: String;
    let uri: &str = match req.get("uri").and_then(|u| u.as_str()) {
        Some(u) => u,
        None => {
            let pid = req.get("profile_id").and_then(|p| p.as_str()).unwrap_or("");
            let profiles = crate::profile::load_store();
            match profiles.iter().find(|p| p.id == pid) {
                Some(p) => {
                    uri_owned = p.uri.clone();
                    &uri_owned
                }
                None => {
                    return serde_json::json!({
                        "ok": false,
                        "error": format!("unknown profile_id: {pid}"),
                    })
                }
            }
        }
    };

    let profile = match crate::profile::parse_uri(uri) {
        Ok(p) => p,
        Err(e) => return serde_json::json!({"ok": false, "error": e}),
    };

    // Switching from any previous connection: stop the old engine/providers
    // first so no stale TUN or background process interferes with the new one.
    reset_active_tunnel();

    if profile.engine == EngineKind::Aether
        || profile.engine == EngineKind::Psiphon
        || profile.engine == EngineKind::Proton
        || profile.engine == EngineKind::Xray
    {
        // Single-hop Provider engines go through the chain runner (provider + composer).
        let mode = req
            .get("mode")
            .and_then(|m| m.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| crate::settings::snapshot().mode);
        return connect_chain(&serde_json::json!({
            "uris": [profile.uri.clone()],
            "mode": mode,
        }));
    }
    if profile.engine == EngineKind::Lantern {
        return match crate::lantern::global_provider().connect(&profile.uri) {
            Ok(()) => serde_json::json!({
                "ok": true,
                "engine": "lantern",
                "status": {"state": "connected"},
            }),
            Err(e) => serde_json::json!({
                "ok": false,
                "error": e,
                "engine": "lantern",
                "status": {"state": "failed"},
            }),
        };
    }
    if profile.engine != EngineKind::SingBox {
        return serde_json::json!({
            "ok": false,
            "error": format!(
                "{} engine is not wired in yet (Phase 1 supports sing-box)",
                profile.engine.label()
            ),
            "engine": profile.engine,
            "status": {"state": "failed"},
        });
    }

    let mode = { let m = req.get("mode").and_then(|m| m.as_str()).map(|x| x.to_string()).unwrap_or_else(|| crate::settings::snapshot().mode); Mode::from_str(&m) };
    match global_engine().start(&profile, mode) {
        Ok(()) => serde_json::json!({
            "ok": true,
            "engine": "sing_box",
            "status": {"state": "connected"},
            "fallback": global_engine().take_fallback(),
            "stats": global_engine().stats(),
        }),
        Err(e) => serde_json::json!({
            "ok": false,
            "error": e,
            "engine": "sing_box",
            "status": {"state": "failed"},
        }),
    }
}

/// Entry point called from Dart: `vpn_core_handle(const char* json) -> char*`
///
/// # Safety
/// `request` must be a valid null-terminated C string. The returned string
/// must be released with [`vpn_core_free_string`].
#[no_mangle]
pub extern "C" fn vpn_core_handle(request: *const c_char) -> *mut c_char {
    if request.is_null() {
        return CString::new("{}").unwrap().into_raw();
    }
    let req = unsafe { CStr::from_ptr(request) }.to_string_lossy();
    let out = handle(&req).to_string();
    CString::new(out).unwrap().into_raw()
}

/// Release a string returned by [`vpn_core_handle`].
///
/// # Safety
/// `ptr` must have been returned by [`vpn_core_handle`].
#[no_mangle]
pub extern "C" fn vpn_core_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_reports_version_and_engines() {
        let v = handle(r#"{"cmd":"ping"}"#);
        assert_eq!(v["ok"], true);
        assert_eq!(v["version"], VERSION);
        assert_eq!(v["engines"].as_array().unwrap().len(), 6);
    }

    #[test]
    fn unknown_cmd_is_an_error_not_a_panic() {
        let v = handle(r#"{"cmd":"nope"}"#);
        assert_eq!(v["ok"], false);
    }

    #[test]
    fn invalid_json_is_an_error_not_a_panic() {
        let v = handle("not json");
        assert_eq!(v["ok"], false);
    }

    #[test]
    fn connect_unknown_profile_is_an_error() {
        let v = handle(r#"{"cmd":"connect","profile_id":"nope"}"#);
        assert_eq!(v["ok"], false);
    }

    #[test]
    fn check_chain_with_psiphon_hop_validates() {
        // Psiphon is a Provider hop now: check_chain composes psiphon(socks)
        // -> vless detour and validates with sing-box check (fast, no network).
        let v = handle(
            r#"{"cmd":"check_chain","uris":["psiphon://#Psiphon","vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#VLESS"]}"#,
        );
        let ok = v["ok"].as_bool().unwrap_or(false);
        let err = v["error"].as_str().unwrap_or("");
        assert!(ok || err.contains("not found"), "unexpected: {v}");
    }
}
