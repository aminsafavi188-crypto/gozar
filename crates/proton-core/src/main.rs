//! Proton sidecar CLI.
//!
//! Modes:
//!   proton version
//!   proton serve [--data-dir DIR]
//!   proton tunnel --account ID --bind 127.0.0.1:18190 [--upstream socks5://...]
//!                 [--server NODE_ID] [--mtu 1280] [--data-dir DIR]
//!   proton list|guest|login|servers|choose|refresh|logout ... [--json]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use proton_core::ipc::{self, resolve_serve_data_dir};
use proton_core::store::Store;
use proton_core::tunnel::{start_tunnel, TunnelOptions, TunnelStats, DEFAULT_MTU};
use proton_core::workflow::{self, Interaction, Prompt};

struct Parsed {
    sub: String,
    opts: HashMap<String, String>,
}

fn parse_args(args: Vec<String>) -> Result<Parsed, String> {
    let mut sub = String::new();
    let mut opts = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if let Some(body) = arg.strip_prefix("--") {
            if let Some((key, value)) = body.split_once('=') {
                opts.insert(key.to_string(), value.to_string());
            } else if let Some(next) = args.get(i + 1) {
                if next.starts_with("--") {
                    opts.insert(body.to_string(), "true".to_string());
                } else {
                    opts.insert(body.to_string(), next.clone());
                    i += 1;
                }
            } else {
                opts.insert(body.to_string(), "true".to_string());
            }
        } else if sub.is_empty() {
            sub = arg.clone();
        } else {
            return Err(format!("unexpected_argument:{arg}"));
        }
        i += 1;
    }
    Ok(Parsed { sub, opts })
}

fn print_json(value: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string(value).unwrap_or_else(|_| "{}".into())
    );
}

fn print_error(error: &workflow::ProtonError) {
    let mut obj = serde_json::json!({"ok": false, "error": error.reason});
    if let Some(code) = error.code {
        obj["code"] = serde_json::json!(code);
    }
    if let Some(status) = error.status {
        obj["status"] = serde_json::json!(status);
    }
    print_json(&obj);
}

fn opt_string(parsed: &Parsed, key: &str) -> Option<String> {
    parsed
        .opts
        .get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "true")
}

fn data_dir(parsed: &Parsed) -> PathBuf {
    let raw = parsed.opts.get("data-dir").map(String::as_str);
    resolve_serve_data_dir(raw)
}

fn require_account(parsed: &Parsed) -> Result<String, String> {
    opt_string(parsed, "account")
        .or_else(|| opt_string(parsed, "id"))
        .ok_or_else(|| "missing_account_id".to_string())
}

fn account_json(record: &proton_core::store::AccountRecord) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "account": record.summary(),
        "account_id": record.id,
        "server_id": record.server_id,
        "expires_at": record.expires_at,
        "max_tier": record.max_tier
    })
}

#[tokio::main]
async fn main() {
    let parsed = match parse_args(std::env::args().skip(1).collect()) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("proton: {error}");
            std::process::exit(2);
        }
    };
    let sub = if parsed.sub.is_empty() {
        "version".to_string()
    } else {
        parsed.sub.clone()
    };
    match sub.as_str() {
        "version" | "--version" => {
            println!("{}", proton_core::version());
        }
        "serve" => {
            let dir = data_dir(&parsed);
            if let Err(error) = ipc::serve(dir).await {
                eprintln!("proton serve failed: {error}");
                std::process::exit(1);
            }
        }
        "tunnel" => {
            if let Err(error) = run_tunnel(parsed).await {
                eprintln!("proton tunnel failed: {error}");
                print_json(&serde_json::json!({"event": "error", "error": error}));
                std::process::exit(2);
            }
        }
        "list" | "list_accounts" => {
            let store = Store::new(data_dir(&parsed));
            match workflow::list_accounts(&store) {
                Ok(accounts) => print_json(&serde_json::json!({"ok": true, "accounts": accounts})),
                Err(error) => {
                    print_error(&error);
                    std::process::exit(1);
                }
            }
        }
        "guest" => {
            let store = Store::new(data_dir(&parsed));
            let name = opt_string(&parsed, "name");
            let upstream = opt_string(&parsed, "upstream");
            match workflow::guest_account(&store, name.as_deref(), upstream.as_deref(), None).await
            {
                Ok(record) => print_json(&account_json(&record)),
                Err(error) => {
                    print_error(&error);
                    std::process::exit(1);
                }
            }
        }
        "login" => {
            let store = Store::new(data_dir(&parsed));
            let username = match opt_string(&parsed, "username").or_else(|| opt_string(&parsed, "email"))
            {
                Some(v) => v,
                None => {
                    print_error(&workflow::ProtonError::new("unsupported_credentials"));
                    std::process::exit(1);
                }
            };
            let password = opt_string(&parsed, "password")
                .or_else(|| std::env::var("PROTON_PASSWORD").ok().filter(|p| !p.is_empty()))
                .unwrap_or_default();
            let name = opt_string(&parsed, "name");
            let upstream = opt_string(&parsed, "upstream");
            // One-shot CLI login: when `--totp` is supplied, answer the 2FA
            // prompt in-process. Without it, login returns `totp_required`.
            // Interactive human verification needs `proton serve` IPC.
            let totp = opt_string(&parsed, "totp")
                .or_else(|| std::env::var("PROTON_TOTP").ok().filter(|c| !c.is_empty()));
            let (prompts_tx, prompts_rx) = if totp.is_some() {
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                (Some(tx), Some(rx))
            } else {
                (None, None)
            };
            let interaction = prompts_tx.map(|tx| Interaction::new(0, tx));
            let responder = if let (Some(mut rx), Some(code)) = (prompts_rx, totp) {
                Some(tokio::spawn(async move {
                    while let Some(prompt) = rx.recv().await {
                        match prompt {
                            Prompt::Totp { reply, .. } => {
                                let _ = reply.send(Ok(code.clone()));
                            }
                            Prompt::Verify { reply, .. } => {
                                let _ = reply.send(Err("human_verification_required".into()));
                            }
                        }
                    }
                }))
            } else {
                None
            };
            match workflow::login_account(
                &store,
                &username,
                &password,
                name.as_deref(),
                upstream.as_deref(),
                interaction.as_ref(),
            )
            .await
            {
                Ok(record) => {
                    if let Some(handle) = responder {
                        handle.abort();
                    }
                    print_json(&account_json(&record))
                }
                Err(error) => {
                    if let Some(handle) = responder {
                        handle.abort();
                    }
                    print_error(&error);
                    std::process::exit(1);
                }
            }
        }
        "servers" => {
            let store = Store::new(data_dir(&parsed));
            let account = match require_account(&parsed) {
                Ok(id) => id,
                Err(error) => {
                    print_error(&workflow::ProtonError::new(error));
                    std::process::exit(1);
                }
            };
            let query = opt_string(&parsed, "query");
            let offset = parsed
                .opts
                .get("offset")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            let limit = parsed
                .opts
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(2000)
                .clamp(1, 5000);
            match workflow::list_servers(&store, &account, query.as_deref(), offset, limit) {
                Ok((servers, total)) => print_json(
                    &serde_json::json!({"ok": true, "servers": servers, "total": total, "offset": offset}),
                ),
                Err(error) => {
                    print_error(&error);
                    std::process::exit(1);
                }
            }
        }
        "choose" => {
            let store = Store::new(data_dir(&parsed));
            let account = match require_account(&parsed) {
                Ok(id) => id,
                Err(error) => {
                    print_error(&workflow::ProtonError::new(error));
                    std::process::exit(1);
                }
            };
            let server = opt_string(&parsed, "server");
            match workflow::choose_server(&store, &account, server.as_deref()) {
                Ok(record) => print_json(&account_json(&record)),
                Err(error) => {
                    print_error(&error);
                    std::process::exit(1);
                }
            }
        }
        "refresh" => {
            let store = Store::new(data_dir(&parsed));
            let account = match require_account(&parsed) {
                Ok(id) => id,
                Err(error) => {
                    print_error(&workflow::ProtonError::new(error));
                    std::process::exit(1);
                }
            };
            let upstream = opt_string(&parsed, "upstream");
            match workflow::refresh_account(&store, &account, upstream.as_deref(), None).await {
                Ok(record) => print_json(&account_json(&record)),
                Err(error) => {
                    print_error(&error);
                    std::process::exit(1);
                }
            }
        }
        "logout" | "forget" => {
            let store = Store::new(data_dir(&parsed));
            let account = match require_account(&parsed) {
                Ok(id) => id,
                Err(error) => {
                    print_error(&workflow::ProtonError::new(error));
                    std::process::exit(1);
                }
            };
            let forget = sub == "forget"
                || parsed
                    .opts
                    .get("forget")
                    .is_some_and(|v| v == "true" || v == "1");
            let upstream = opt_string(&parsed, "upstream");
            match workflow::logout_account(&store, &account, forget, upstream.as_deref()).await {
                Ok(revoked) => print_json(
                    &serde_json::json!({"ok": true, "revoked": revoked, "account_id": account}),
                ),
                Err(error) => {
                    print_error(&error);
                    std::process::exit(1);
                }
            }
        }
        other => {
            eprintln!("proton: unknown command {other}");
            std::process::exit(2);
        }
    }
}

async fn run_tunnel(parsed: Parsed) -> Result<(), String> {
    let account_id = require_account(&parsed)?;
    let bind: SocketAddr = parsed
        .opts
        .get("bind")
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:0".to_string())
        .parse()
        .map_err(|_| "invalid_bind_address".to_string())?;
    let mtu = parsed
        .opts
        .get("mtu")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(DEFAULT_MTU);
    let upstream = opt_string(&parsed, "upstream");
    let transport = opt_string(&parsed, "transport");
    let server_override = opt_string(&parsed, "server");
    let store = Arc::new(Store::new(data_dir(&parsed)));
    let stats = Arc::new(TunnelStats::new());
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel();
    let printer = tokio::spawn(async move {
        while let Some(event) = ev_rx.recv().await {
            print_json(&ipc::tunnel_event_json(&event));
        }
    });
    let result = start_tunnel(TunnelOptions {
        store,
        account_id,
        server_override,
        bind,
        upstream,
        transport,
        mtu,
        interaction: None,
        events: Some(ev_tx),
        cancel: tokio_util::sync::CancellationToken::new(),
        stats: stats.clone(),
    })
    .await;
    let handle = match result {
        Ok(handle) => handle,
        Err(error) => {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), printer).await;
            return Err(error.reason);
        }
    };
    tokio::select! {
        _ = handle.wait() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), printer).await;
    if stats.snapshot().state == "error" {
        return Err("tunnel_stopped".into());
    }
    Ok(())
}
