//! Independent implementation of the Proton in-tunnel local-agent mTLS wire
//! contract over the userspace netstack.
//!
//! Protocol reference: ProtonVPN/local-agent-rs (public wire contract). All TCP
//! flows use the in-memory `ts_netstack_smoltcp` stack; the only reserved flow
//! is the agent control connection to 10.2.0.1:65432. `vpn_ca.pem` contains the
//! public ProtonVPN Root CA and Intermediate CA used to verify the agent.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

use crate::auth::{parse_certificate_der_list, unix_now, MAX_CERTIFICATE_BYTES};
use crate::netstack::{StackHandle, AGENT_SERVER};
use crate::nodes::valid_label;

const MAX_FRAME: usize = 32 * 1024;
const IO_BUDGET: Duration = Duration::from_secs(20);
const STATUS_INTERVAL: Duration = Duration::from_secs(30);
const ROOT_CERTIFICATES: &str = include_str!("vpn_ca.pem");

#[derive(Clone)]
pub struct TunnelCredentials {
    pub certificate_chain: Zeroizing<String>,
    pub private_key_pkcs8: Zeroizing<Vec<u8>>,
    pub server_name: String,
    pub expires_at: i64,
    pub label: Option<String>,
}

impl std::fmt::Debug for TunnelCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelCredentials")
            .field("server_name", &self.server_name)
            .field("expires_at", &self.expires_at)
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentStatus {
    Connecting,
    Connected,
    Failed { reason: String, code: Option<u32> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentError {
    pub reason: String,
    pub code: Option<u32>,
    pub recover_code: Option<u32>,
}

impl AgentError {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            code: None,
            recover_code: None,
        }
    }

    fn protocol() -> Self {
        Self::new("agent_protocol")
    }

    fn certificate() -> Self {
        Self::new("agent_certificate")
    }

    fn transport() -> Self {
        Self::new("agent_transport")
    }

    fn for_code(code: u32) -> Self {
        let recover_code = matches!(code, 86101 | 86102 | 86105).then_some(code);
        Self {
            reason: "agent_status_error".into(),
            code: Some(code),
            recover_code,
        }
    }
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.reason)?;
        if let Some(code) = self.code {
            write!(f, " (code {code})")?;
        }
        Ok(())
    }
}

pub enum RecoveryReply {
    Reconnected,
    RestartTunnel,
}

pub struct RecoveryRequest {
    pub code: u32,
    pub reply: oneshot::Sender<Result<RecoveryReply, AgentError>>,
}

pub struct AgentParams {
    pub stack: StackHandle,
    pub credentials: watch::Receiver<Arc<TunnelCredentials>>,
    pub startup_deadline: tokio::time::Instant,
    pub cancel: CancellationToken,
    pub recovery: mpsc::Sender<RecoveryRequest>,
}

pub struct AgentHandle {
    join: tokio::task::JoinHandle<()>,
}

impl Drop for AgentHandle {
    fn drop(&mut self) {
        self.join.abort();
    }
}

pub fn spawn_agent(params: AgentParams) -> (AgentHandle, watch::Receiver<AgentStatus>) {
    let (status_tx, status_rx) = watch::channel(AgentStatus::Connecting);
    let AgentParams {
        stack,
        credentials,
        startup_deadline,
        cancel,
        recovery,
    } = params;
    let join = tokio::spawn(async move {
        let result = credential_loop(
            credentials,
            stack,
            &status_tx,
            startup_deadline,
            &cancel,
            &recovery,
        )
        .await;
        if let Err(error) = result {
            if !cancel.is_cancelled()
                && !matches!(error.reason.as_str(), "cancelled" | "credentials_closed")
            {
                status_tx.send_replace(AgentStatus::Failed {
                    reason: error.reason,
                    code: error.code,
                });
            }
        }
    });
    (AgentHandle { join }, status_rx)
}

fn certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>, AgentError> {
    if pem.len() > MAX_CERTIFICATE_BYTES || !pem.is_ascii() {
        return Err(AgentError::certificate());
    }
    let ders = parse_certificate_der_list(pem).map_err(|_| AgentError::certificate())?;
    if ders.is_empty() || ders.len() > 8 {
        return Err(AgentError::certificate());
    }
    Ok(ders.into_iter().map(CertificateDer::from).collect())
}

fn tls_config(
    credentials: &TunnelCredentials,
    roots: &str,
) -> Result<Arc<rustls::ClientConfig>, AgentError> {
    if credentials.expires_at <= unix_now() || credentials.private_key_pkcs8.len() > 4096 {
        return Err(AgentError::certificate());
    }
    let mut store = rustls::RootCertStore::empty();
    for root in certificates(roots)? {
        store.add(root).map_err(|_| AgentError::certificate())?;
    }
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        credentials.private_key_pkcs8.to_vec(),
    ));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| AgentError::certificate())?
        .with_root_certificates(store)
        .with_client_auth_cert(
            certificates(&credentials.certificate_chain)?,
            key,
        )
        .map_err(|_| AgentError::certificate())?;
    Ok(Arc::new(config))
}

fn deauthorize(publisher: &watch::Sender<AgentStatus>) {
    publisher.send_if_modified(|state| {
        if *state == AgentStatus::Connecting {
            false
        } else {
            *state = AgentStatus::Connecting;
            true
        }
    });
}

async fn recover_credentials(
    recovery: &mpsc::Sender<RecoveryRequest>,
    code: u32,
    reason: AgentError,
    cancel: &CancellationToken,
) -> Result<RecoveryReply, AgentError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let request = RecoveryRequest {
        code,
        reply: reply_tx,
    };
    let work = async {
        recovery
            .send(request)
            .await
            .map_err(|_| reason.clone())?;
        reply_rx.await.map_err(|_| reason.clone())?
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(AgentError::new("cancelled")),
        result = tokio::time::timeout(Duration::from_secs(35), work) => match result {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(reason),
        }
    }
}

fn client_certificate_alert(error: &std::io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|error| error.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::AlertReceived(
            rustls::AlertDescription::CertificateExpired
                | rustls::AlertDescription::UnknownCA
        ))
    )
}

async fn credential_loop(
    mut credentials: watch::Receiver<Arc<TunnelCredentials>>,
    stack: StackHandle,
    publisher: &watch::Sender<AgentStatus>,
    startup_deadline: tokio::time::Instant,
    cancellation: &CancellationToken,
    recovery: &mpsc::Sender<RecoveryRequest>,
) -> Result<(), AgentError> {
    let mut first = true;
    let mut certificate_recoveries = 0u32;
    loop {
        deauthorize(publisher);
        let current = credentials.borrow_and_update().clone();
        let connect_deadline = if first {
            startup_deadline.min(tokio::time::Instant::now() + IO_BUDGET)
        } else {
            tokio::time::Instant::now() + IO_BUDGET
        };
        first = false;
        let config = tls_config(&current, ROOT_CERTIFICATES)?;
        let name = ServerName::try_from(current.server_name.clone())
            .map_err(|_| AgentError::certificate())?;
        if !matches!(name, ServerName::DnsName(_)) {
            return Err(AgentError::certificate());
        }
        let establish = async {
            eprintln!("[proton] agent tcp_connect -> {AGENT_SERVER}");
            let stream = stack
                .tcp_connect(AGENT_SERVER, IO_BUDGET)
                .await
                .map_err(|e| {
                    eprintln!("[proton] agent tcp_connect failed: {e}");
                    AgentError::transport()
                })?;
            eprintln!("[proton] agent tcp_connect OK; starting mTLS ({})", current.server_name);
            match TlsConnector::from(config).connect(name, stream).await {
                Ok(stream) => {
                    eprintln!("[proton] agent mTLS OK");
                    Ok(stream)
                }
                Err(error) => {
                    eprintln!("[proton] agent mTLS failed: {error}");
                    let alert = client_certificate_alert(&error);
                    Err(AgentError {
                        reason: "agent_tls_failed".into(),
                        code: None,
                        recover_code: alert.then_some(86101),
                    })
                }
            }
        };
        let stream = tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Err(AgentError::new("cancelled")),
            result = tokio::time::timeout_at(connect_deadline, establish) => {
                result.map_err(|_| AgentError::new("agent_connect_timeout"))?
            }
        };
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(error) if error.recover_code.is_some() && certificate_recoveries == 0 => {
                certificate_recoveries += 1;
                let code = error.recover_code.unwrap_or(86101);
                match recover_credentials(recovery, code, error.clone(), cancellation).await? {
                    RecoveryReply::Reconnected => continue,
                    RecoveryReply::RestartTunnel => {
                        return Err(AgentError {
                            reason: "key_rotated".into(),
                            code: Some(code),
                            recover_code: None,
                        });
                    }
                }
            }
            Err(error) => return Err(error),
        };

        let now = unix_now();
        let remaining = current.expires_at.saturating_sub(now);
        if remaining <= 0 {
            return Err(AgentError::new("credential_expired"));
        }
        let expires = tokio::time::Instant::now()
            + Duration::from_secs(u64::try_from(remaining).unwrap_or(0));
        let protocol_deadline = if startup_deadline > tokio::time::Instant::now() {
            startup_deadline
        } else {
            tokio::time::Instant::now() + Duration::from_secs(35)
        };
        let result: Result<(), AgentError> = tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(AgentError::new("cancelled")),
            _ = tokio::time::sleep_until(expires) => Err(AgentError::new("credential_expired")),
            changed = credentials.changed() => {
                if changed.is_err() {
                    Err(AgentError::new("credentials_closed"))
                } else {
                    let latest = credentials.borrow().clone();
                    if latest.private_key_pkcs8 != current.private_key_pkcs8
                        || latest.server_name != current.server_name
                    {
                        Err(AgentError {
                            reason: "key_rotated".into(),
                            code: None,
                            recover_code: None,
                        })
                    } else {
                        Ok(())
                    }
                }
            }
            res = protocol_loop_with_label(
                &mut stream,
                publisher,
                protocol_deadline,
                current.expires_at,
                current.label.as_deref(),
            ) => res,
        };
        drop(stream);
        if let Err(error) = result {
            if let Some(code) = error.recover_code {
                if matches!(code, 86101 | 86102 | 86105) && certificate_recoveries == 0 {
                    certificate_recoveries += 1;
                    deauthorize(publisher);
                    match recover_credentials(recovery, code, error.clone(), cancellation).await? {
                        RecoveryReply::Reconnected => {
                            let latest = credentials.borrow_and_update().clone();
                            if latest.private_key_pkcs8 != current.private_key_pkcs8
                                || latest.server_name != current.server_name
                            {
                                return Err(AgentError {
                                    reason: "key_rotated".into(),
                                    code: Some(code),
                                    recover_code: None,
                                });
                            }
                            continue;
                        }
                        RecoveryReply::RestartTunnel => {
                            return Err(AgentError {
                                reason: "key_rotated".into(),
                                code: Some(code),
                                recover_code: None,
                            });
                        }
                    }
                }
                return Err(error);
            }
            return Err(error);
        }
        // A credential update with the same key was published; reconnect TLS
        // with the refreshed certificate chain.
    }
}

async fn write_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    value: &Value,
) -> Result<(), AgentError> {
    let encoded = serde_json::to_vec(value).map_err(|_| AgentError::protocol())?;
    if encoded.is_empty() || encoded.len() > MAX_FRAME {
        return Err(AgentError::protocol());
    }
    stream
        .write_all(&(encoded.len() as u32).to_be_bytes())
        .await
        .map_err(|_| AgentError::transport())?;
    stream
        .write_all(&encoded)
        .await
        .map_err(|_| AgentError::transport())?;
    stream
        .flush()
        .await
        .map_err(|_| AgentError::transport())
}

async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Value, AgentError> {
    let length = stream
        .read_u32()
        .await
        .map_err(|_| AgentError::transport())? as usize;
    if length == 0 || length > MAX_FRAME {
        return Err(AgentError::protocol());
    }
    let mut body = vec![0u8; length];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|_| AgentError::transport())?;
    serde_json::from_slice(&body).map_err(|_| AgentError::protocol())
}

fn status(value: &Value) -> Result<bool, AgentError> {
    let object = value.as_object().ok_or_else(AgentError::protocol)?;
    if let Some(error) = object.get("error").filter(|v| !v.is_null()) {
        return reason_status(error, false).map(|_| false);
    }
    let status = object
        .get("status")
        .and_then(Value::as_object)
        .ok_or_else(AgentError::protocol)?;
    if let Some(reason) = status.get("reason").filter(|v| !v.is_null()) {
        return reason_status(reason, true).map(|_| false);
    }
    match status.get("state").and_then(Value::as_str) {
        Some("connected") => Ok(true),
        Some("jailed") => Ok(false),
        Some("hard-jailed") => Err(AgentError::for_code(0)),
        _ => Err(AgentError::protocol()),
    }
}

fn reason_status(reason: &Value, has_final: bool) -> Result<(), AgentError> {
    let object = reason.as_object().ok_or_else(AgentError::protocol)?;
    let code = object
        .get("code")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(AgentError::protocol)?;
    let final_error = match object.get("final") {
        None => false,
        Some(Value::Bool(value)) => *value,
        _ => return Err(AgentError::protocol()),
    };
    if code == 86104 {
        return Ok(());
    }
    if code == 0
        || matches!(code, 86100..=86106 | 86110..=86115 | 86120..=86122 | 86150..=86154)
        || has_final && final_error
    {
        return Err(AgentError::for_code(code));
    }
    Ok(())
}

fn features(label: Option<&str>) -> Value {
    let mut value = json!({"netshield-level": 0, "randomized-nat": false, "split-tcp": false});
    if let Some(label) = label {
        value["bouncing"] = json!(label);
    }
    value
}

fn authorization_features(value: &Value, label: Option<&str>) -> Result<bool, AgentError> {
    let received = match &value["status"]["features"] {
        Value::Null => return Ok(label.is_none()),
        Value::Object(received) => received,
        _ => return Err(AgentError::protocol()),
    };
    match received.get("jail") {
        None | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => return Ok(false),
        _ => return Err(AgentError::protocol()),
    }
    let Some(expected) = label else {
        return Ok(true);
    };
    match received.get("bouncing") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::String(actual)) if valid_label(actual) => Ok(actual == expected),
        _ => Err(AgentError::protocol()),
    }
}

async fn protocol_loop_with_label<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    publisher: &watch::Sender<AgentStatus>,
    startup_deadline: tokio::time::Instant,
    expires_at: i64,
    label: Option<&str>,
) -> Result<(), AgentError> {
    if label.is_some_and(|label| !valid_label(label)) {
        return Err(AgentError::protocol());
    }
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut authenticated = false;
    let mut authorization_deadline = startup_deadline;
    let mut waiting_failure = AgentError::transport();
    tokio::time::timeout_at(
        startup_deadline,
        write_frame(
            &mut writer,
            &json!({"status-get": {"features-statistics": false}}),
        ),
    )
    .await
    .map_err(|_| AgentError::transport())??;
    let mut features_sent = false;
    let mut next_poll = tokio::time::Instant::now() + STATUS_INTERVAL;
    loop {
        let mut deadline = if authenticated {
            next_poll + IO_BUDGET
        } else {
            authorization_deadline
        };
        let reading = read_frame(&mut reader);
        tokio::pin!(reading);
        let response = loop {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(if authenticated { AgentError::transport() } else { waiting_failure.clone() });
                }
                response = &mut reading => break response?,
                _ = tokio::time::sleep_until(next_poll) => {
                    tokio::time::timeout_at(
                        tokio::time::Instant::now() + IO_BUDGET,
                        write_frame(&mut writer, &json!({"status-get": {"features-statistics": false}})),
                    )
                    .await
                    .map_err(|_| AgentError::transport())??;
                    next_poll = tokio::time::Instant::now() + STATUS_INTERVAL;
                    if authenticated {
                        deadline = tokio::time::Instant::now() + IO_BUDGET;
                    }
                }
            }
        };
        if unix_now() >= expires_at {
            return Err(AgentError::new("credential_expired"));
        }
        let connected = match status(&response) {
            Ok(connected) => connected,
            Err(reason) => {
                deauthorize(publisher);
                return Err(reason);
            }
        };
        let authorized = if connected {
            match authorization_features(&response, label) {
                Ok(authorized) => authorized,
                Err(reason) => {
                    deauthorize(publisher);
                    return Err(reason);
                }
            }
        } else {
            false
        };
        if !connected {
            deauthorize(publisher);
            if let Some(code) = response["status"]["reason"]["code"]
                .as_u64()
                .or_else(|| response["error"]["code"].as_u64())
                .and_then(|code| u32::try_from(code).ok())
            {
                waiting_failure = AgentError::for_code(code);
            }
        } else if !authorized {
            waiting_failure = AgentError::protocol();
        }
        if !features_sent {
            tokio::time::timeout_at(
                startup_deadline,
                write_frame(&mut writer, &json!({"features-set": features(label)})),
            )
            .await
            .map_err(|_| AgentError::transport())??;
            features_sent = true;
            tokio::time::timeout_at(
                startup_deadline,
                write_frame(
                    &mut writer,
                    &json!({"status-get": {"features-statistics": false}}),
                ),
            )
            .await
            .map_err(|_| AgentError::transport())??;
        }
        if authorized {
            authenticated = true;
            publisher.send_replace(AgentStatus::Connected);
        } else {
            if authenticated {
                authenticated = false;
                authorization_deadline = tokio::time::Instant::now() + Duration::from_secs(35);
            }
            deauthorize(publisher);
        }
    }
}

/// Parse a certificate chain + PKCS#8 key into a rustls config; exposed for
/// module tests and diagnostics.
pub fn validate_credentials_shape(credentials: &TunnelCredentials) -> Result<(), String> {
    tls_config(credentials, ROOT_CERTIFICATES)
        .map(|_| ())
        .map_err(|e| e.reason)
}

#[allow(dead_code)]
fn _assert_socket_addr_type(_: Option<SocketAddr>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_parser_matches_agent_wire_contract() {
        assert!(status(&json!({"status": {"state": "connected"}})).unwrap());
        assert!(!status(&json!({"status": {"state": "jailed"}})).unwrap());
        assert!(status(&json!({"status": {"state": "hard-jailed"}})).is_err());
        // 86104 is a non-fatal acknowledgement.
        assert!(!status(&json!({
            "status": {"state": "jailed", "reason": {"code": 86104, "final": false}}
        }))
        .unwrap());
        // Recoverable certificate error is fatal for the loop but flagged for recovery.
        let err = status(&json!({
            "status": {"state": "jailed", "reason": {"code": 86102, "final": false}}
        }))
        .unwrap_err();
        assert_eq!(err.code, Some(86102));
        assert_eq!(err.recover_code, Some(86102));
        // Top-level error object.
        assert!(!status(&json!({"error": {"code": 86104}})).unwrap());
        let err = status(&json!({"error": {"code": 86110, "final": true}})).unwrap_err();
        assert_eq!(err.code, Some(86110));
        assert_eq!(err.recover_code, None);
    }

    #[test]
    fn authorization_features_require_requested_bouncing_label() {
        let connected = json!({"status": {"state": "connected", "features": {"jail": false}}});
        assert!(authorization_features(&connected, None).unwrap());
        assert!(!authorization_features(&connected, Some("de-1")).unwrap());
        let bounced = json!({
            "status": {"state": "connected", "features": {"jail": false, "bouncing": "de-1"}}
        });
        assert!(authorization_features(&bounced, Some("de-1")).unwrap());
        assert!(!authorization_features(&bounced, Some("nl-1")).unwrap());
        let jailed = json!({
            "status": {"state": "connected", "features": {"jail": true, "bouncing": "de-1"}}
        });
        assert!(!authorization_features(&jailed, Some("de-1")).unwrap());
        let features_json = features(Some("de-1"));
        assert_eq!(features_json["bouncing"], "de-1");
        assert_eq!(features_json["netshield-level"], 0);
    }

    #[test]
    fn trusted_vpn_ca_bundle_parses() {
        let roots = certificates(ROOT_CERTIFICATES).unwrap();
        assert_eq!(roots.len(), 2, "vpn_ca.pem should contain the Proton CA chain");
        assert!(certificates("not a pem").is_err());
    }

    #[tokio::test]
    async fn frame_roundtrip_and_rejects_invalid_lengths() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        write_frame(&mut a, &json!({"hello": 1})).await.unwrap();
        let value = read_frame(&mut b).await.unwrap();
        assert_eq!(value["hello"], 1);
        // Zero length frame is rejected.
        a.write_all(&0u32.to_be_bytes()).await.unwrap();
        assert_eq!(read_frame(&mut b).await.unwrap_err().reason, "agent_protocol");
        // Oversized frame is rejected.
        a.write_all(&((MAX_FRAME as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        assert_eq!(read_frame(&mut b).await.unwrap_err().reason, "agent_protocol");
    }

    #[tokio::test]
    async fn protocol_loop_authorizes_after_features_exchange() {
        let (client_side, mut server_side) = tokio::io::duplex(8192);
        let (publisher, status_rx) = watch::channel(AgentStatus::Connecting);
        let server = tokio::spawn(async move {
            // Initial status-get.
            let first = read_frame(&mut server_side).await.unwrap();
            assert!(first.get("status-get").is_some());
            write_frame(
                &mut server_side,
                &json!({"status": {"state": "connected", "features": {"jail": false}}}),
            )
            .await
            .unwrap();
            // features-set echoed by another status response.
            let features = read_frame(&mut server_side).await.unwrap();
            assert_eq!(features["features-set"]["netshield-level"], 0);
            write_frame(
                &mut server_side,
                &json!({"status": {"state": "connected", "features": {"jail": false}}}),
            )
            .await
            .unwrap();
            let second = read_frame(&mut server_side).await.unwrap();
            assert!(second.get("status-get").is_some());
            write_frame(
                &mut server_side,
                &json!({"status": {"state": "connected", "features": {"jail": false}}}),
            )
            .await
            .unwrap();
            // Hold open until the client loop is cancelled/dropped.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let mut client_side = client_side;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let _ = tokio::time::timeout(
            Duration::from_millis(300),
            protocol_loop_with_label(
                &mut client_side,
                &publisher,
                deadline,
                unix_now() + 3600,
                None,
            ),
        )
        .await;
        assert_eq!(*status_rx.borrow(), AgentStatus::Connected);
        server.abort();
    }
}
