//! Persistent JSON-lines IPC server used by the Android sidecar and desktop
//! tooling.
//!
//! Protocol:
//!   request : {"id": 1, "cmd": "<name>", ...fields}
//!   response: {"id": 1, "ok": true, ...} or {"id": 1, "ok": false, "error": "..."}
//!   events  : {"event": "ready"|"phase"|"wireguard"|"agent"|"error"|...}
//!
//! Interactive login/guest jobs answer with
//!   {"id": 1, "ok": false, "state": "waiting_totp"}
//!   {"id": 1, "ok": false, "state": "waiting_verification", "handoff": {...}}
//! and the caller continues with `{"id": 2, "cmd": "totp", "code": "..."}` or
//! `{"id": 3, "cmd": "verify", "token": "...", "type": "captcha"}`. The final
//! job result is then sent with the original id (1).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::store::{resolve_data_dir, Store};
use crate::tunnel::{
    start_tunnel, TunnelEvent, TunnelHandle, TunnelOptions, TunnelSnapshot, TunnelStats,
    DEFAULT_MTU,
};
use crate::workflow::{self, Interaction, Prompt, ProtonError};

const LOG_LIMIT: usize = 400;

pub type LogRing = Arc<Mutex<VecDeque<String>>>;

pub fn new_log_ring() -> LogRing {
    Arc::new(Mutex::new(VecDeque::new()))
}

pub fn log_line(logs: &LogRing, line: impl Into<String>) {
    let line = line.into();
    eprintln!("[proton] {line}");
    if let Ok(mut ring) = logs.lock() {
        if ring.len() >= LOG_LIMIT {
            ring.pop_front();
        }
        ring.push_back(line);
    }
}

pub fn snapshot_logs(logs: &LogRing) -> Vec<String> {
    logs.lock()
        .map(|ring| ring.iter().cloned().collect())
        .unwrap_or_default()
}

fn send_value(out: &mpsc::UnboundedSender<Value>, value: Value) {
    let _ = out.send(value);
}

fn send_ok(out: &mpsc::UnboundedSender<Value>, id: u64, extra: Value) {
    let mut obj = extra.as_object().cloned().unwrap_or_default();
    obj.insert("id".into(), json!(id));
    obj.insert("ok".into(), json!(true));
    let _ = out.send(Value::Object(obj));
}

fn send_err(out: &mpsc::UnboundedSender<Value>, id: u64, error: &ProtonError) {
    let mut obj = json!({"id": id, "ok": false, "error": error.reason});
    if let Some(code) = error.code {
        obj["code"] = json!(code);
    }
    if let Some(status) = error.status {
        obj["status"] = json!(status);
    }
    let _ = out.send(obj);
}

fn send_err_reason(out: &mpsc::UnboundedSender<Value>, id: u64, reason: &str) {
    let _ = out.send(json!({"id": id, "ok": false, "error": reason}));
}

enum PendingKind {
    Totp {
        reply: oneshot::Sender<Result<String, String>>,
    },
    Verify {
        methods: Vec<String>,
        reply: oneshot::Sender<Result<(String, String), String>>,
    },
}

struct PendingInteraction {
    expires: tokio::time::Instant,
    kind: PendingKind,
}

impl PendingInteraction {
    fn fail(self, reason: &str) {
        match self.kind {
            PendingKind::Totp { reply, .. } => {
                let _ = reply.send(Err(reason.to_string()));
            }
            PendingKind::Verify { reply, .. } => {
                let _ = reply.send(Err(reason.to_string()));
            }
        }
    }
}

fn handle_prompt(
    prompt: Prompt,
    out: &mpsc::UnboundedSender<Value>,
    logs: &LogRing,
    pending: &mut Option<PendingInteraction>,
) {
    if let Some(old) = pending.take() {
        old.fail("interaction_superseded");
    }
    match prompt {
        Prompt::Totp { request_id, reply } => {
            log_line(logs, format!("job {request_id}: waiting for TOTP"));
            *pending = Some(PendingInteraction {
                expires: tokio::time::Instant::now() + Duration::from_secs(300),
                kind: PendingKind::Totp { reply },
            });
            send_value(
                out,
                json!({
                    "id": request_id,
                    "ok": false,
                    "state": "waiting_totp",
                    "error": "totp_required"
                }),
            );
        }
        Prompt::Verify {
            request_id,
            methods,
            handoff,
            reply,
            challenge_token: _,
        } => {
            log_line(logs, format!("job {request_id}: waiting for human verification"));
            *pending = Some(PendingInteraction {
                expires: tokio::time::Instant::now() + Duration::from_secs(300),
                kind: PendingKind::Verify {
                    methods: methods.clone(),
                    reply,
                },
            });
            send_value(
                out,
                json!({
                    "id": request_id,
                    "ok": false,
                    "state": "waiting_verification",
                    "error": "verification_required",
                    "methods": methods,
                    "handoff": handoff
                }),
            );
        }
    }
}

fn extract_verification(value: &Value) -> Option<(String, String)> {
    let valid = |token: &str, kind: &str| -> bool {
        !token.is_empty()
            && token.len() <= 8192
            && token.bytes().all(|b| (33..=126).contains(&b))
            && matches!(kind, "captcha" | "sms" | "email")
    };
    if let (Some(token), Some(kind)) = (
        value.get("token").and_then(Value::as_str),
        value.get("type").and_then(Value::as_str),
    ) {
        if valid(token, kind) {
            return Some((token.to_string(), kind.to_string()));
        }
    }
    let result = value.get("result")?;
    if result.get("type").and_then(Value::as_str) != Some("HUMAN_VERIFICATION_SUCCESS") {
        return None;
    }
    let token = result.pointer("/payload/token").and_then(Value::as_str)?;
    let kind = result.pointer("/payload/type").and_then(Value::as_str)?;
    if valid(token, kind) {
        Some((token.to_string(), kind.to_string()))
    } else {
        None
    }
}

pub fn tunnel_event_json(event: &TunnelEvent) -> Value {
    match event {
        TunnelEvent::Phase(phase) => json!({"event": "phase", "phase": phase}),
        TunnelEvent::WireGuard { connected } => {
            json!({"event": "wireguard", "connected": connected})
        }
        TunnelEvent::Agent { state } => json!({"event": "agent", "state": state}),
        TunnelEvent::Ready {
            port,
            node_name,
            node_id,
            country,
            city,
            upstream,
        } => json!({
            "event": "ready",
            "port": port,
            "node_name": node_name,
            "node_id": node_id,
            "country": country,
            "city": city,
            "upstream": upstream
        }),
        TunnelEvent::KeyRotated => json!({"event": "key_rotated"}),
        TunnelEvent::Error { reason, code } => {
            json!({"event": "error", "error": reason, "code": code})
        }
        TunnelEvent::Stopped => json!({"event": "stopped"}),
    }
}

struct ActiveTunnel {
    handle: TunnelHandle,
    stats: Arc<TunnelStats>,
}

fn stop_active(active: &Arc<Mutex<Option<ActiveTunnel>>>, logs: &LogRing) -> bool {
    if let Ok(mut slot) = active.lock() {
        if let Some(tunnel) = slot.take() {
            tunnel.handle.stop();
            tunnel.stats.set_state("stopped");
            log_line(logs, "tunnel stopped");
            return true;
        }
    }
    false
}

fn account_extra(record: &crate::store::AccountRecord) -> Value {
    let summary = record.summary();
    json!({
        "account": summary,
        "account_id": summary.id,
        "server_id": record.server_id,
        "expires_at": record.expires_at,
        "max_tier": record.max_tier
    })
}

fn optional_upstream(value: &Value) -> Option<String> {
    value
        .get("upstream")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn spawn_guest_job(
    out: mpsc::UnboundedSender<Value>,
    store: Arc<Store>,
    logs: LogRing,
    job_lock: Arc<tokio::sync::Mutex<()>>,
    prompts: mpsc::Sender<Prompt>,
    id: u64,
    name: Option<String>,
    upstream: Option<String>,
) {
    tokio::spawn(async move {
        let _guard = job_lock.lock().await;
        log_line(&logs, format!("job {id}: guest provisioning started"));
        let interaction = Interaction::new(id, prompts);
        let result = workflow::guest_account(
            &store,
            name.as_deref(),
            upstream.as_deref(),
            Some(&interaction),
        )
        .await;
        match result {
            Ok(record) => {
                log_line(
                    &logs,
                    format!("job {id}: guest account ready ({})", record.id),
                );
                send_ok(&out, id, account_extra(&record));
            }
            Err(error) => {
                log_line(&logs, format!("job {id}: guest failed: {error}"));
                send_err(&out, id, &error);
            }
        }
    });
}

fn spawn_login_job(
    out: mpsc::UnboundedSender<Value>,
    store: Arc<Store>,
    logs: LogRing,
    job_lock: Arc<tokio::sync::Mutex<()>>,
    prompts: mpsc::Sender<Prompt>,
    id: u64,
    username: String,
    password: String,
    name: Option<String>,
    upstream: Option<String>,
) {
    tokio::spawn(async move {
        let _guard = job_lock.lock().await;
        log_line(&logs, format!("job {id}: login started"));
        let interaction = Interaction::new(id, prompts);
        let result = workflow::login_account(
            &store,
            &username,
            &password,
            name.as_deref(),
            upstream.as_deref(),
            Some(&interaction),
        )
        .await;
        match result {
            Ok(record) => {
                log_line(
                    &logs,
                    format!("job {id}: login account ready ({})", record.id),
                );
                send_ok(&out, id, account_extra(&record));
            }
            Err(error) => {
                log_line(&logs, format!("job {id}: login failed: {error}"));
                send_err(&out, id, &error);
            }
        }
    });
}

fn spawn_refresh_job(
    out: mpsc::UnboundedSender<Value>,
    store: Arc<Store>,
    logs: LogRing,
    job_lock: Arc<tokio::sync::Mutex<()>>,
    prompts: mpsc::Sender<Prompt>,
    id: u64,
    account_id: String,
    upstream: Option<String>,
) {
    tokio::spawn(async move {
        let _guard = job_lock.lock().await;
        log_line(&logs, format!("job {id}: refresh account {account_id}"));
        let interaction = Interaction::new(id, prompts);
        let result =
            workflow::refresh_account(&store, &account_id, upstream.as_deref(), Some(&interaction))
                .await;
        match result {
            Ok(record) => send_ok(&out, id, account_extra(&record)),
            Err(error) => send_err(&out, id, &error),
        }
    });
}

fn spawn_logout_job(
    out: mpsc::UnboundedSender<Value>,
    store: Arc<Store>,
    logs: LogRing,
    job_lock: Arc<tokio::sync::Mutex<()>>,
    id: u64,
    account_id: String,
    forget: bool,
    upstream: Option<String>,
) {
    tokio::spawn(async move {
        let _guard = job_lock.lock().await;
        log_line(&logs, format!("job {id}: logout account {account_id} forget={forget}"));
        match workflow::logout_account(&store, &account_id, forget, upstream.as_deref()).await {
            Ok(revoked) => send_ok(
                &out,
                id,
                json!({"revoked": revoked, "account_id": account_id}),
            ),
            Err(error) => send_err(&out, id, &error),
        }
    });
}

fn spawn_connect_job(
    out: mpsc::UnboundedSender<Value>,
    store: Arc<Store>,
    logs: LogRing,
    job_lock: Arc<tokio::sync::Mutex<()>>,
    prompts: mpsc::Sender<Prompt>,
    active: Arc<Mutex<Option<ActiveTunnel>>>,
    root_cancel: CancellationToken,
    id: u64,
    value: Value,
) {
    let _ = &root_cancel;
    tokio::spawn(async move {
        let _guard = job_lock.lock().await;
        let Some(account_id) = value
            .get("account_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            send_err_reason(&out, id, "missing_account_id");
            return;
        };
        let bind_raw = value
            .get("bind")
            .and_then(Value::as_str)
            .unwrap_or("127.0.0.1:0");
        let bind: SocketAddr = match bind_raw.parse() {
            Ok(addr) => addr,
            Err(_) => {
                send_err_reason(&out, id, "invalid_bind_address");
                return;
            }
        };
        let mtu = value
            .get("mtu")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(DEFAULT_MTU);
        let upstream = optional_upstream(&value);
        let transport = value
            .get("transport")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
        let server_id = value
            .get("server_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let cancel = CancellationToken::new();
        let stats = Arc::new(TunnelStats::new());
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<TunnelEvent>();
        let out_fwd = out.clone();
        let logs_fwd = logs.clone();
        tokio::spawn(async move {
            while let Some(event) = ev_rx.recv().await {
                let json = tunnel_event_json(&event);
                if let TunnelEvent::Error { reason, code } = &event {
                    log_line(
                        &logs_fwd,
                        format!("tunnel error: {reason} ({code:?})"),
                    );
                } else if let TunnelEvent::Ready { port, node_name, .. } = &event {
                    log_line(
                        &logs_fwd,
                        format!("tunnel ready on 127.0.0.1:{port} via {node_name}"),
                    );
                }
                let _ = out_fwd.send(json);
            }
        });
        stop_active(&active, &logs);
        log_line(
            &logs,
            format!("job {id}: connecting Proton account {account_id} (bind {bind}, mtu {mtu})"),
        );
        let interaction = Interaction::new(id, prompts);
        let options = TunnelOptions {
            store: store.clone(),
            account_id: account_id.clone(),
            server_override: server_id,
            bind,
            upstream,
            transport,
            mtu,
            interaction: Some(interaction),
            events: Some(ev_tx),
            cancel: cancel.clone(),
            stats: stats.clone(),
        };
        let result = start_tunnel(options).await;
        match result {
            Ok(handle) => {
                let snapshot = handle.snapshot();
                let extra = json!({
                    "tunnel": {
                        "port": handle.port,
                        "addr": handle.addr.to_string(),
                        "node_name": handle.node_name,
                        "node_id": handle.node_id,
                        "country": handle.country,
                        "city": handle.city,
                        "stats": snapshot
                    }
                });
                if let Ok(mut slot) = active.lock() {
                    *slot = Some(ActiveTunnel {
                        handle,
                        stats,
                    });
                }
                drop(_guard);
                send_ok(&out, id, extra);
            }
            Err(error) => {
                log_line(&logs, format!("job {id}: connect failed: {error}"));
                stats.set_state("error");
                drop(_guard);
                send_err(&out, id, &error);
            }
        }
    });
}

/// Serve JSON-lines commands over stdin/stdout until EOF or `shutdown`.
pub async fn serve(data_dir: PathBuf) -> Result<(), String> {
    let store = Arc::new(Store::new(data_dir.clone()));
    store.ensure_dir()?;
    let logs = new_log_ring();
    log_line(&logs, format!("proton sidecar {} starting", crate::version()));
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(value) = out_rx.recv().await {
            let Ok(line) = serde_json::to_string(&value) else {
                continue;
            };
            if stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdout.write_all(b"\n").await.is_err() {
                break;
            }
            let _ = stdout.flush().await;
        }
    });
    send_value(
        &out_tx,
        json!({"event": "hello", "version": crate::version()}),
    );

    let (prompt_tx, mut prompt_rx) = mpsc::channel::<Prompt>(4);
    let mut pending: Option<PendingInteraction> = None;
    let active: Arc<Mutex<Option<ActiveTunnel>>> = Arc::new(Mutex::new(None));
    let job_lock = Arc::new(tokio::sync::Mutex::new(()));
    let root_cancel = CancellationToken::new();

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    'main: loop {
        tokio::select! {
            biased;
            prompt = prompt_rx.recv() => {
                if let Some(prompt) = prompt {
                    handle_prompt(prompt, &out_tx, &logs, &mut pending);
                }
            }
            line = lines.next_line() => {
                let line = match line {
                    Ok(Some(line)) => line,
                    _ => break,
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let value: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(_) => {
                        send_err_reason(&out_tx, 0, "invalid_json");
                        continue;
                    }
                };
                let id = value.get("id").and_then(Value::as_u64).unwrap_or(0);
                let cmd = value.get("cmd").and_then(Value::as_str).unwrap_or("");
                match cmd {
                    "ping" => send_ok(&out_tx, id, json!({"version": crate::version()})),
                    "list_accounts" => match workflow::list_accounts(&store) {
                        Ok(accounts) => send_ok(&out_tx, id, json!({"accounts": accounts})),
                        Err(error) => send_err(&out_tx, id, &error),
                    },
                    "list_servers" => {
                        let account_id = value
                            .get("account_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if account_id.trim().is_empty() {
                            send_err_reason(&out_tx, id, "missing_account_id");
                            continue;
                        }
                        let query = value.get("query").and_then(Value::as_str);
                        let offset = value.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                        let limit = value
                            .get("limit")
                            .and_then(Value::as_u64)
                            .unwrap_or(2000)
                            .clamp(1, 5000) as usize;
                        match workflow::list_servers(&store, &account_id, query, offset, limit) {
                            Ok((servers, total)) => send_ok(
                                &out_tx,
                                id,
                                json!({"servers": servers, "total": total, "offset": offset}),
                            ),
                            Err(error) => send_err(&out_tx, id, &error),
                        }
                    }
                    "choose_server" => {
                        let account_id = value
                            .get("account_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if account_id.trim().is_empty() {
                            send_err_reason(&out_tx, id, "missing_account_id");
                            continue;
                        }
                        let node_id = value.get("node_id").and_then(Value::as_str);
                        match workflow::choose_server(&store, &account_id, node_id) {
                            Ok(record) => send_ok(&out_tx, id, account_extra(&record)),
                            Err(error) => send_err(&out_tx, id, &error),
                        }
                    }
                    "logs" => {
                        send_ok(&out_tx, id, json!({"lines": snapshot_logs(&logs)}));
                    }
                    "stats" => {
                        let tunnel: Option<TunnelSnapshot> = active
                            .lock()
                            .ok()
                            .and_then(|slot| slot.as_ref().map(|t| t.stats.snapshot()));
                        send_ok(&out_tx, id, json!({"tunnel": tunnel}));
                    }
                    "stop" | "disconnect" => {
                        let stopped = stop_active(&active, &logs);
                        send_ok(&out_tx, id, json!({"stopped": stopped}));
                    }
                    "cancel_interaction" => {
                        if let Some(p) = pending.take() {
                            p.fail("interaction_cancelled");
                            send_ok(&out_tx, id, json!({"cancelled": true}));
                        } else {
                            send_err_reason(&out_tx, id, "no_pending_interaction");
                        }
                    }
                    "totp" => {
                        let code = value
                            .get("code")
                            .or_else(|| value.get("totp"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let expired = pending
                            .as_ref()
                            .is_some_and(|p| tokio::time::Instant::now() >= p.expires);
                        if expired {
                            if let Some(p) = pending.take() {
                                p.fail("totp_timeout");
                            }
                        }
                        if !matches!(
                            pending.as_ref().map(|p| &p.kind),
                            Some(PendingKind::Totp { .. })
                        ) {
                            send_err_reason(&out_tx, id, "not_waiting_for_totp");
                            continue;
                        }
                        if let Some(PendingInteraction {
                            kind: PendingKind::Totp { reply, .. },
                            ..
                        }) = pending.take()
                        {
                            let _ = reply.send(Ok(code));
                            send_ok(&out_tx, id, json!({"accepted": true}));
                        }
                    }
                    "verify" => {
                        let Some((token, kind)) = extract_verification(&value) else {
                            send_err_reason(&out_tx, id, "invalid_verification_result");
                            continue;
                        };
                        let expired = pending
                            .as_ref()
                            .is_some_and(|p| tokio::time::Instant::now() >= p.expires);
                        if expired {
                            if let Some(p) = pending.take() {
                                p.fail("verification_timeout");
                            }
                        }
                        let allowed = match pending.as_ref().map(|p| &p.kind) {
                            Some(PendingKind::Verify { methods, .. }) => {
                                methods.iter().any(|m| m == &kind)
                            }
                            _ => {
                                send_err_reason(&out_tx, id, "not_waiting_for_verification");
                                continue;
                            }
                        };
                        if !allowed {
                            send_err_reason(&out_tx, id, "unsupported_verification_method");
                            continue;
                        }
                        if let Some(PendingInteraction {
                            kind: PendingKind::Verify { reply, .. },
                            ..
                        }) = pending.take()
                        {
                            let _ = reply.send(Ok((token, kind)));
                            send_ok(&out_tx, id, json!({"accepted": true}));
                        }
                    }
                    "guest" => {
                        let name = value
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        spawn_guest_job(
                            out_tx.clone(),
                            store.clone(),
                            logs.clone(),
                            job_lock.clone(),
                            prompt_tx.clone(),
                            id,
                            name,
                            optional_upstream(&value),
                        );
                    }
                    "login" => {
                        let username = value
                            .get("username")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let password = value
                            .get("password")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if username.is_empty() || password.is_empty() {
                            send_err_reason(&out_tx, id, "unsupported_credentials");
                            continue;
                        }
                        let name = value
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        spawn_login_job(
                            out_tx.clone(),
                            store.clone(),
                            logs.clone(),
                            job_lock.clone(),
                            prompt_tx.clone(),
                            id,
                            username,
                            password,
                            name,
                            optional_upstream(&value),
                        );
                    }
                    "refresh_account" => {
                        let account_id = value
                            .get("account_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if account_id.trim().is_empty() {
                            send_err_reason(&out_tx, id, "missing_account_id");
                            continue;
                        }
                        spawn_refresh_job(
                            out_tx.clone(),
                            store.clone(),
                            logs.clone(),
                            job_lock.clone(),
                            prompt_tx.clone(),
                            id,
                            account_id,
                            optional_upstream(&value),
                        );
                    }
                    "logout_account" => {
                        let account_id = value
                            .get("account_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if account_id.trim().is_empty() {
                            send_err_reason(&out_tx, id, "missing_account_id");
                            continue;
                        }
                        let forget = value
                            .get("forget")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        spawn_logout_job(
                            out_tx.clone(),
                            store.clone(),
                            logs.clone(),
                            job_lock.clone(),
                            id,
                            account_id,
                            forget,
                            optional_upstream(&value),
                        );
                    }
                    "connect" => {
                        spawn_connect_job(
                            out_tx.clone(),
                            store.clone(),
                            logs.clone(),
                            job_lock.clone(),
                            prompt_tx.clone(),
                            active.clone(),
                            root_cancel.clone(),
                            id,
                            value,
                        );
                    }
                    "shutdown" => {
                        stop_active(&active, &logs);
                        root_cancel.cancel();
                        send_ok(&out_tx, id, json!({"shutting_down": true}));
                        break 'main;
                    }
                    other => {
                        send_err_reason(&out_tx, id, &format!("unknown_command:{other}"));
                    }
                }
            }
        }
    }
    stop_active(&active, &logs);
    root_cancel.cancel();
    drop(prompt_tx);
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    Ok(())
}

/// Resolve the data directory for the `serve`/CLI entry points.
pub fn resolve_serve_data_dir(cli_dir: Option<&str>) -> PathBuf {
    resolve_data_dir(cli_dir.map(std::path::Path::new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_payload_parsing_accepts_direct_and_window_message() {
        let direct = json!({"token": "tok_123", "type": "captcha"});
        assert_eq!(
            extract_verification(&direct),
            Some(("tok_123".into(), "captcha".into()))
        );
        let window = json!({
            "result": {
                "type": "HUMAN_VERIFICATION_SUCCESS",
                "payload": {"token": "tok_456", "type": "email"}
            }
        });
        assert_eq!(
            extract_verification(&window),
            Some(("tok_456".into(), "email".into()))
        );
        let bad = json!({"token": "tok", "type": "unknown"});
        assert_eq!(extract_verification(&bad), None);
    }
}
