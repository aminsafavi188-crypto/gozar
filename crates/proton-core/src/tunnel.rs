//! Proton tunnel supervisor: WireGuard (BoringTun) -> in-memory netstack ->
//! local-agent mTLS authorization -> local SOCKS5 server, plus certificate
//! renewal and in-tunnel key recovery.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::Serialize;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::auth::unix_now;
use crate::local_agent::{
    self, AgentError, AgentHandle, AgentParams, AgentStatus, RecoveryReply, RecoveryRequest,
    TunnelCredentials,
};
use crate::netstack::{DnsResolver, StackHandle};
use crate::socks5::{self, Socks5Handle, TunnelAccess};
use crate::store::Store;
use crate::upstream::UdpTransport;
use crate::wireguard::{self, WireGuardHandle, WireGuardParams};
use crate::workflow::{self, Interaction, PreparedConnection, ProtonError};

pub const DEFAULT_MTU: u16 = 1280;

#[derive(Clone, Debug)]
pub enum TunnelEvent {
    Phase(String),
    WireGuard { connected: bool },
    Agent { state: String },
    Ready {
        port: u16,
        node_name: String,
        node_id: String,
        country: String,
        city: String,
        upstream: bool,
    },
    KeyRotated,
    Error { reason: String, code: Option<u32> },
    Stopped,
}

pub struct TunnelStats {
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    handshake_age_ms: AtomicU64,
    wireguard_connected: AtomicBool,
    agent_connected: AtomicBool,
    reconnects: AtomicU64,
    meta: Mutex<StatsMeta>,
}

struct StatsMeta {
    state: String,
    account_id: String,
    node_name: String,
    node_id: String,
    country: String,
    city: String,
    upstream: Option<String>,
    port: u16,
}

impl Default for TunnelStats {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct TunnelSnapshot {
    pub state: String,
    pub account_id: String,
    pub node_name: String,
    pub node_id: String,
    pub country: String,
    pub city: String,
    pub port: u16,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub handshake_age_ms: u64,
    pub wireguard_connected: bool,
    pub agent_connected: bool,
    pub reconnects: u64,
    pub upstream: Option<String>,
}

impl TunnelStats {
    pub fn new() -> Self {
        Self {
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            handshake_age_ms: AtomicU64::new(0),
            wireguard_connected: AtomicBool::new(false),
            agent_connected: AtomicBool::new(false),
            reconnects: AtomicU64::new(0),
            meta: Mutex::new(StatsMeta {
                state: "idle".into(),
                account_id: String::new(),
                node_name: String::new(),
                node_id: String::new(),
                country: String::new(),
                city: String::new(),
                upstream: None,
                port: 0,
            }),
        }
    }

    pub fn set_state(&self, state: &str) {
        if let Ok(mut meta) = self.meta.lock() {
            meta.state = state.to_string();
        }
    }

    pub fn set_port(&self, port: u16) {
        if let Ok(mut meta) = self.meta.lock() {
            meta.port = port;
        }
    }

    pub fn snapshot(&self) -> TunnelSnapshot {
        let meta = self.meta.lock().ok();
        TunnelSnapshot {
            state: meta.as_ref().map(|m| m.state.clone()).unwrap_or_default(),
            account_id: meta.as_ref().map(|m| m.account_id.clone()).unwrap_or_default(),
            node_name: meta.as_ref().map(|m| m.node_name.clone()).unwrap_or_default(),
            node_id: meta.as_ref().map(|m| m.node_id.clone()).unwrap_or_default(),
            country: meta.as_ref().map(|m| m.country.clone()).unwrap_or_default(),
            city: meta.as_ref().map(|m| m.city.clone()).unwrap_or_default(),
            port: meta.as_ref().map(|m| m.port).unwrap_or(0),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            handshake_age_ms: self.handshake_age_ms.load(Ordering::Relaxed),
            wireguard_connected: self.wireguard_connected.load(Ordering::Acquire),
            agent_connected: self.agent_connected.load(Ordering::Acquire),
            reconnects: self.reconnects.load(Ordering::Relaxed),
            upstream: meta.and_then(|m| m.upstream.clone()),
        }
    }
}

pub struct TunnelOptions {
    pub store: Arc<Store>,
    pub account_id: String,
    pub server_override: Option<String>,
    pub bind: SocketAddr,
    pub upstream: Option<String>,
    pub transport: Option<String>,
    pub mtu: u16,
    pub interaction: Option<Interaction>,
    pub events: Option<mpsc::UnboundedSender<TunnelEvent>>,
    pub cancel: CancellationToken,
    pub stats: Arc<TunnelStats>,
}

pub struct TunnelHandle {
    pub addr: SocketAddr,
    pub port: u16,
    pub node_name: String,
    pub node_id: String,
    pub country: String,
    pub city: String,
    pub stats: Arc<TunnelStats>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl TunnelHandle {
    pub fn stop(&self) {
        self.cancel.cancel();
        self.task.abort();
    }

    pub fn snapshot(&self) -> TunnelSnapshot {
        self.stats.snapshot()
    }

    /// Wait until the tunnel supervisor exits (error, cancellation or stop).
    /// Consuming `self` transfers the `Drop` cancellation guard into the future.
    pub async fn wait(mut self) {
        let task = std::mem::replace(&mut self.task, tokio::spawn(async {}));
        let _ = task.await;
    }
}

impl Drop for TunnelHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

struct WgRuntime {
    stack: StackHandle,
    #[allow(dead_code)]
    dns: Arc<DnsResolver>,
    wg: WireGuardHandle,
    cancel: CancellationToken,
    recovery_tx: mpsc::Sender<RecoveryRequest>,
    recovery_rx: mpsc::Receiver<RecoveryRequest>,
}

struct AgentRuntime {
    _agent: AgentHandle,
    status: watch::Receiver<AgentStatus>,
    creds_tx: watch::Sender<Arc<TunnelCredentials>>,
}

struct Runtime {
    wg: WgRuntime,
    agent: AgentRuntime,
}

fn emit(events: &Option<mpsc::UnboundedSender<TunnelEvent>>, event: TunnelEvent) {
    if let Some(tx) = events {
        let _ = tx.send(event);
    }
}

fn build_credentials(prep: &PreparedConnection) -> Arc<TunnelCredentials> {
    Arc::new(TunnelCredentials {
        certificate_chain: Zeroizing::new(prep.record.certificate_chain.clone()),
        private_key_pkcs8: prep.keys.pkcs8_der(),
        server_name: prep.node.domain.clone(),
        expires_at: prep.record.expires_at,
        label: prep.node.label.clone(),
    })
}

fn sync_wg_stats(stats: &TunnelStats, wg: &WireGuardHandle) {
    stats
        .bytes_up
        .store(wg.bytes_up.load(Ordering::Relaxed), Ordering::Relaxed);
    stats
        .bytes_down
        .store(wg.bytes_down.load(Ordering::Relaxed), Ordering::Relaxed);
    stats.handshake_age_ms.store(
        wg.handshake_age_ms.load(Ordering::Relaxed),
        Ordering::Relaxed,
    );
}

fn is_transient(error: &ProtonError) -> bool {
    matches!(
        error.reason.as_str(),
        "api_timeout" | "api_connect_failed" | "api_transport_failed" | "rate_limited"
    ) || error
        .status
        .is_some_and(|s| s == 429 || (500..600).contains(&s))
}

fn decode_peer_key(node: &crate::nodes::SelectedNode) -> Result<[u8; 32], ProtonError> {
    let raw = STANDARD
        .decode(&node.public_key)
        .map_err(|_| ProtonError::new("invalid_server_directory"))?;
    let key: [u8; 32] = raw
        .try_into()
        .map_err(|_| ProtonError::new("invalid_server_directory"))?;
    if key.iter().all(|b| *b == 0) {
        return Err(ProtonError::new("invalid_server_directory"));
    }
    Ok(key)
}

async fn spawn_wg_with_transport(
    prep: &PreparedConnection,
    mtu: u16,
    access: &Arc<TunnelAccess>,
    cancel: &CancellationToken,
    upstream: UdpTransport,
) -> Result<WgRuntime, ProtonError> {
    let peer_public_key = decode_peer_key(&prep.node)?;
    let (stack, pipe) = StackHandle::start(mtu).await.map_err(ProtonError::new)?;
    let runtime_cancel = cancel.child_token();
    let private_key = *prep.keys.wireguard_private();
    let wg = wireguard::spawn(WireGuardParams {
        private_key,
        peer_public_key,
        preshared_key: None,
        keepalive: Some(60),
        pipe,
        upstream,
        cancel: runtime_cancel.clone(),
    });
    let dns = Arc::new(DnsResolver::new(stack.clone()));
    access.set_ready(false);
    access.set_net(stack.clone(), dns.clone());
    let (recovery_tx, recovery_rx) = mpsc::channel(4);
    Ok(WgRuntime {
        stack,
        dns,
        wg,
        cancel: runtime_cancel,
        recovery_tx,
        recovery_rx,
    })
}

fn spawn_agent_runtime(
    wg: &WgRuntime,
    prep: &PreparedConnection,
    _cancel: &CancellationToken,
) -> AgentRuntime {
    let creds = build_credentials(prep);
    let (creds_tx, creds_rx) = watch::channel(creds);
    let (agent, status) = local_agent::spawn_agent(AgentParams {
        stack: wg.stack.clone(),
        credentials: creds_rx,
        startup_deadline: tokio::time::Instant::now() + Duration::from_secs(40),
        cancel: wg.cancel.clone(),
        recovery: wg.recovery_tx.clone(),
    });
    AgentRuntime {
        _agent: agent,
        status,
        creds_tx,
    }
}

enum RecoveryAction {
    Continue,
    Restart,
}

async fn handle_recovery(
    prep: &mut PreparedConnection,
    store: &Store,
    agent: &AgentRuntime,
    stats: &TunnelStats,
    req: RecoveryRequest,
    events: &Option<mpsc::UnboundedSender<TunnelEvent>>,
) -> RecoveryAction {
    let code = req.code;
    match prep.recover(store, code, None).await {
        Ok(true) => {
            let _ = req.reply.send(Ok(RecoveryReply::RestartTunnel));
            stats.reconnects.fetch_add(1, Ordering::Relaxed);
            emit(events, TunnelEvent::KeyRotated);
            RecoveryAction::Restart
        }
        Ok(false) => {
            let creds = build_credentials(prep);
            let _ = agent.creds_tx.send(creds);
            let _ = req.reply.send(Ok(RecoveryReply::Reconnected));
            RecoveryAction::Continue
        }
        Err(error) => {
            let _ = req.reply.send(Err(AgentError {
                reason: error.reason,
                code: error.code.or(Some(code)),
                recover_code: None,
            }));
            RecoveryAction::Continue
        }
    }
}

async fn wait_handshake(
    wg: &mut WgRuntime,
    cancel: &CancellationToken,
    timeout: Duration,
) -> Result<(), ProtonError> {
    let wait = wireguard::wait_handshake(&mut wg.wg.handshake, timeout);
    tokio::pin!(wait);
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                wg.cancel.cancel();
                return Err(ProtonError::new("cancelled"));
            }
            _ = wg.cancel.cancelled() => {
                return Err(ProtonError::new("cancelled"));
            }
            result = &mut wait => {
                return result.map_err(|error| {
                    wg.cancel.cancel();
                    let reason = if error.contains("timed out") {
                        "wireguard_handshake_timeout".to_string()
                    } else {
                        error
                    };
                    ProtonError::new(reason)
                });
            }
            changed = wg.wg.error.changed() => {
                if changed.is_ok() {
                    if let Some(error) = wg.wg.error.borrow().clone() {
                        wg.cancel.cancel();
                        return Err(ProtonError::new(error));
                    }
                }
            }
        }
    }
}

async fn establish(
    prep: &mut PreparedConnection,
    store: &Store,
    mtu: u16,
    transport: Option<&str>,
    access: &Arc<TunnelAccess>,
    stats: &TunnelStats,
    cancel: &CancellationToken,
    events: &Option<mpsc::UnboundedSender<TunnelEvent>>,
) -> Result<Runtime, ProtonError> {
    'attempt: loop {
        let udp_addr = prep.node.socket_addr().map_err(ProtonError::new)?;
        let proxy_opt = prep
            .upstream
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut wg = match proxy_opt {
            Some(proxy) => {
                // Fast UDP attempt first (IP-capable prefixes like Aether finish in <2s).
                // If UDP ASSOCIATE fails or times out (TCP-only prefixes like Lantern,
                // Psiphon, or CF workers), fall back automatically to WireGuardTCP.
                let udp_res = match UdpTransport::socks5(proxy, udp_addr).await {
                    Ok(t) => {
                        let mut runtime =
                            spawn_wg_with_transport(prep, mtu, access, cancel, t).await?;
                        match wait_handshake(&mut runtime, cancel, Duration::from_secs(8)).await {
                            Ok(()) => Ok(runtime),
                            Err(err) if err.reason == "cancelled" => return Err(err),
                            Err(err) => {
                                runtime.cancel.cancel();
                                drop(runtime);
                                Err(err)
                            }
                        }
                    }
                    Err(e) => Err(ProtonError::new(e)),
                };
                match udp_res {
                    Ok(runtime) => {
                        tracing::info!("wireguard connected via socks5-udp ({udp_addr})");
                        runtime
                    }
                    Err(udp_err) => {
                        let tcp_addr = prep
                            .node
                            .tcp_socket_addr()
                            .map_err(ProtonError::new)?
                            .unwrap_or_else(|| SocketAddr::new(udp_addr.ip(), 443));
                        tracing::warn!(
                            "wireguard UDP via upstream failed ({}); falling back to WireGuardTCP ({tcp_addr})",
                            udp_err.reason
                        );
                        eprintln!(
                            "[proton] UDP handshake failed ({}); falling back to WireGuardTCP {tcp_addr}",
                            udp_err.reason
                        );
                        let tcp_transport = UdpTransport::socks5_tcp(proxy, tcp_addr)
                            .await
                            .map_err(ProtonError::new)?;
                        let mut runtime =
                            spawn_wg_with_transport(prep, mtu, access, cancel, tcp_transport)
                                .await?;
                        wait_handshake(&mut runtime, cancel, Duration::from_secs(20)).await?;
                        tracing::info!("wireguard connected via WireGuardTCP ({tcp_addr})");
                        eprintln!("[proton] WireGuardTCP handshake complete ({tcp_addr})");
                        runtime
                    }
                }
            }
            None => {
                let want_tcp = transport
                    .map(|t| t.trim().eq_ignore_ascii_case("tcp"))
                    .unwrap_or(false);
                if want_tcp {
                    let tcp_addr = prep
                        .node
                        .tcp_socket_addr()
                        .map_err(ProtonError::new)?
                        .unwrap_or_else(|| SocketAddr::new(udp_addr.ip(), 443));
                    eprintln!("[proton] direct WireGuardTCP connect -> {tcp_addr}");
                    let direct_tcp = UdpTransport::direct_tcp(tcp_addr)
                        .await
                        .map_err(ProtonError::new)?;
                    let mut runtime =
                        spawn_wg_with_transport(prep, mtu, access, cancel, direct_tcp).await?;
                    wait_handshake(&mut runtime, cancel, Duration::from_secs(20)).await?;
                    eprintln!("[proton] direct WireGuardTCP handshake complete ({tcp_addr})");
                    runtime
                } else {
                    let direct = UdpTransport::direct(udp_addr)
                        .await
                        .map_err(ProtonError::new)?;
                    let mut runtime =
                        spawn_wg_with_transport(prep, mtu, access, cancel, direct).await?;
                    wait_handshake(&mut runtime, cancel, Duration::from_secs(25)).await?;
                    runtime
                }
            }
        };
        stats.wireguard_connected.store(true, Ordering::Release);
        sync_wg_stats(stats, &wg.wg);
        emit(events, TunnelEvent::WireGuard { connected: true });

        let mut agent = spawn_agent_runtime(&wg, prep, cancel);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    wg.cancel.cancel();
                    return Err(ProtonError::new("cancelled"));
                }
                _ = wg.cancel.cancelled() => {
                    return Err(ProtonError::new("cancelled"));
                }
                _ = tokio::time::sleep_until(deadline) => {
                    eprintln!(
                        "[proton] agent_authorization_timeout (up={}B down={}B)",
                        wg.wg.bytes_up.load(Ordering::Relaxed),
                        wg.wg.bytes_down.load(Ordering::Relaxed),
                    );
                    wg.cancel.cancel();
                    return Err(ProtonError::new("agent_authorization_timeout"));
                }
                req = wg.recovery_rx.recv() => {
                    if let Some(req) = req {
                        match handle_recovery(prep, store, &agent, stats, req, events).await {
                            RecoveryAction::Continue => {}
                            RecoveryAction::Restart => {
                                break;
                            }
                        }
                    }
                }
                changed = agent.status.changed() => {
                    if changed.is_err() {
                        wg.cancel.cancel();
                        return Err(ProtonError::new("agent_task_stopped"));
                    }
                    let status = agent.status.borrow().clone();
                    match status {
                        AgentStatus::Connected => {
                            stats.agent_connected.store(true, Ordering::Release);
                            emit(events, TunnelEvent::Agent { state: "connected".into() });
                            return Ok(Runtime { wg, agent });
                        }
                        AgentStatus::Failed { reason, code } => {
                            if reason == "key_rotated" {
                                break;
                            }
                            eprintln!(
                                "[proton] agent failed: {} (code={:?}, up={}B, down={}B)",
                                reason,
                                code,
                                wg.wg.bytes_up.load(Ordering::Relaxed),
                                wg.wg.bytes_down.load(Ordering::Relaxed),
                            );
                            wg.cancel.cancel();
                            return Err(ProtonError {
                                reason,
                                code,
                                status: None,
                            });
                        }
                        AgentStatus::Connecting => {}
                    }
                }
                changed = wg.wg.error.changed() => {
                    if changed.is_ok() {
                        if let Some(error) = wg.wg.error.borrow().clone() {
                            wg.cancel.cancel();
                            return Err(ProtonError::new(error));
                        }
                    }
                }
            }
        }
        // Teardown the failed attempt before rebuilding on new keys.
        let _ = &mut agent;
        wg.cancel.cancel();
        drop(agent);
        drop(wg);
        stats.wireguard_connected.store(false, Ordering::Release);
        stats.agent_connected.store(false, Ordering::Release);
        access.set_ready(false);
        emit(events, TunnelEvent::Phase("restarting".into()));
        emit(events, TunnelEvent::WireGuard { connected: false });
        continue 'attempt;
    }
}

async fn supervise(
    mut prep: PreparedConnection,
    store: Arc<Store>,
    mut runtime: Runtime,
    _socks: Socks5Handle,
    access: Arc<TunnelAccess>,
    stats: Arc<TunnelStats>,
    events: Option<mpsc::UnboundedSender<TunnelEvent>>,
    cancel: CancellationToken,
    mtu: u16,
    transport: Option<String>,
) {
    let mut retry_at: Option<tokio::time::Instant> = None;
    let mut retry_delay = Duration::from_secs(30);
    loop {
        sync_wg_stats(&stats, &runtime.wg.wg);
        let now = unix_now();
        if now >= prep.record.expires_at {
            fail_tunnel(
                &stats,
                &access,
                &events,
                &cancel,
                ProtonError::new("credential_expired"),
            );
            return;
        }
        let mut fatal: Option<ProtonError> = None;
        let mut restart = false;
        let tick = Duration::from_millis(500);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                stats.set_state("stopped");
                emit(&events, TunnelEvent::Stopped);
                runtime.wg.cancel.cancel();
                return;
            }
            _ = tokio::time::sleep(tick) => {}
            req = runtime.wg.recovery_rx.recv() => {
                if let Some(req) = req {
                    match handle_recovery(&mut prep, &store, &runtime.agent, &stats, req, &events).await {
                        RecoveryAction::Continue => {}
                        RecoveryAction::Restart => restart = true,
                    }
                }
            }
            changed = runtime.agent.status.changed() => {
                if changed.is_err() {
                    fatal = Some(ProtonError::new("agent_task_stopped"));
                } else {
                    match runtime.agent.status.borrow().clone() {
                        AgentStatus::Connected => {
                            access.set_ready(true);
                            stats.agent_connected.store(true, Ordering::Release);
                            stats.set_state("connected");
                            emit(&events, TunnelEvent::Agent { state: "connected".into() });
                        }
                        AgentStatus::Connecting => {
                            access.set_ready(false);
                            stats.agent_connected.store(false, Ordering::Release);
                            stats.set_state("connecting");
                            emit(&events, TunnelEvent::Agent { state: "connecting".into() });
                        }
                        AgentStatus::Failed { reason, code } => {
                            access.set_ready(false);
                            stats.agent_connected.store(false, Ordering::Release);
                            if reason == "key_rotated" {
                                restart = true;
                            } else {
                                fatal = Some(ProtonError {
                                    reason,
                                    code,
                                    status: None,
                                });
                            }
                        }
                    }
                }
            }
            changed = runtime.wg.wg.error.changed() => {
                if changed.is_ok() {
                    if let Some(error) = runtime.wg.wg.error.borrow().clone() {
                        fatal = Some(ProtonError::new(error));
                    }
                }
            }
        }
        if let Some(error) = fatal {
            fail_tunnel(&stats, &access, &events, &cancel, error);
            return;
        }
        if restart {
            access.set_ready(false);
            stats.agent_connected.store(false, Ordering::Release);
            stats.wireguard_connected.store(false, Ordering::Release);
            stats.set_state("reconnecting");
            runtime.wg.cancel.cancel();
            drop(runtime);
            emit(&events, TunnelEvent::WireGuard { connected: false });
            emit(&events, TunnelEvent::Agent { state: "connecting".into() });
            match establish(
                &mut prep,
                &store,
                mtu,
                transport.as_deref(),
                &access,
                &stats,
                &cancel,
                &events,
            )
            .await
            {
                Ok(new_runtime) => {
                    access.set_ready(true);
                    stats.set_state("connected");
                    emit(&events, TunnelEvent::Agent { state: "connected".into() });
                    runtime = new_runtime;
                    retry_at = None;
                    retry_delay = Duration::from_secs(30);
                }
                Err(error) => {
                    fail_tunnel(&stats, &access, &events, &cancel, error);
                    return;
                }
            }
            continue;
        }
        // Certificate renewal.
        let now = unix_now();
        if now >= prep.record.refresh_at
            && retry_at.is_none_or(|at| tokio::time::Instant::now() >= at)
        {
            match prep.rotate_certificate(&store, None).await {
                Ok(()) => {
                    let creds = build_credentials(&prep);
                    let _ = runtime.agent.creds_tx.send(creds);
                    retry_at = None;
                    retry_delay = Duration::from_secs(30);
                }
                Err(error) => {
                    if prep.record.expires_at <= unix_now() {
                        fail_tunnel(
                            &stats,
                            &access,
                            &events,
                            &cancel,
                            ProtonError::new("credential_expired"),
                        );
                        return;
                    }
                    if is_transient(&error) {
                        retry_at = Some(tokio::time::Instant::now() + retry_delay);
                        retry_delay = (retry_delay * 2).min(Duration::from_secs(300));
                    } else {
                        fail_tunnel(&stats, &access, &events, &cancel, error);
                        return;
                    }
                }
            }
        }
    }
}

fn fail_tunnel(
    stats: &TunnelStats,
    access: &TunnelAccess,
    events: &Option<mpsc::UnboundedSender<TunnelEvent>>,
    cancel: &CancellationToken,
    error: ProtonError,
) {
    access.set_ready(false);
    stats.agent_connected.store(false, Ordering::Release);
    stats.wireguard_connected.store(false, Ordering::Release);
    stats.set_state("error");
    emit(
        events,
        TunnelEvent::Error {
            reason: error.reason,
            code: error.code,
        },
    );
    cancel.cancel();
}

/// Establish the Proton tunnel and start the local SOCKS5 front-end. Returns
/// once WireGuard and the in-tunnel agent are both authorized.
pub async fn start_tunnel(options: TunnelOptions) -> Result<TunnelHandle, ProtonError> {
    if !(576..=1500).contains(&options.mtu) {
        return Err(ProtonError::new("invalid_mtu"));
    }
    let TunnelOptions {
        store,
        account_id,
        server_override,
        bind,
        upstream,
        transport,
        mtu,
        interaction,
        events,
        cancel,
        stats,
    } = options;
    stats.set_state("starting");
    emit(&events, TunnelEvent::Phase("preparing".into()));
    let mut prep = workflow::prepare_connection(
        &store,
        &account_id,
        server_override.as_deref(),
        upstream.as_deref(),
        interaction.as_ref(),
    )
    .await?;
    {
        if let Ok(mut meta) = stats.meta.lock() {
            meta.account_id = account_id.clone();
            meta.node_name = prep.node.metadata.name.clone();
            meta.node_id = prep.node.metadata.id.clone();
            meta.country = prep.node.metadata.country.clone();
            meta.city = prep.node.metadata.city.clone();
            meta.upstream = upstream.clone().filter(|u| !u.trim().is_empty());
        }
    }
    stats.set_state("connecting");
    emit(&events, TunnelEvent::Phase("connecting_wireguard".into()));
    let access = Arc::new(TunnelAccess::new());
    let runtime = establish(
        &mut prep,
        &store,
        mtu,
        transport.as_deref(),
        &access,
        &stats,
        &cancel,
        &events,
    )
    .await?;
    access.set_ready(true);
    stats.set_state("connected");
    let socks = socks5::start_socks5(bind, access.clone())
        .await
        .map_err(ProtonError::new)?;
    let addr = socks.addr;
    stats.set_port(addr.port());
    emit(
        &events,
        TunnelEvent::Ready {
            port: addr.port(),
            node_name: prep.node.metadata.name.clone(),
            node_id: prep.node.metadata.id.clone(),
            country: prep.node.metadata.country.clone(),
            city: prep.node.metadata.city.clone(),
            upstream: prep
                .upstream
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty()),
        },
    );
    let node_name = prep.node.metadata.name.clone();
    let node_id = prep.node.metadata.id.clone();
    let country = prep.node.metadata.country.clone();
    let city = prep.node.metadata.city.clone();
    let task = tokio::spawn(supervise(
        prep,
        store,
        runtime,
        socks,
        access,
        stats.clone(),
        events,
        cancel.clone(),
        mtu,
        transport,
    ));
    Ok(TunnelHandle {
        addr,
        port: addr.port(),
        node_name,
        node_id,
        country,
        city,
        stats,
        cancel,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_stats_snapshot_tracks_defaults() {
        let stats = TunnelStats::new();
        stats.set_state("connected");
        stats.set_port(18190);
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.state, "connected");
        assert_eq!(snapshot.port, 18190);
        assert!(!snapshot.wireguard_connected);
    }

    #[test]
    fn transient_api_errors_are_classified() {
        assert!(is_transient(&ProtonError::new("api_timeout")));
        assert!(is_transient(&ProtonError {
            reason: "api_rejected".into(),
            code: Some(1),
            status: Some(503),
        }));
        assert!(!is_transient(&ProtonError::new("invalid_credentials")));
    }
}
