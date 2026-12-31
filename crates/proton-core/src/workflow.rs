//! Proton account provisioning, saved-session recovery and certificate renewal.
//!
//! Implements the same wire flow as usque-app's MIT reference: anonymous session
//! + credentialless guest, SRP v4 login + TOTP, human-verification (9001)
//! challenge loop, logical server directory, and session certificates.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use reqwest::Method;
use serde::Serialize;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::api::{self, ApiAnswer, ApiClient, ApiError, DIRECTORY_PATH};
use crate::auth::{self, CryptoError, KeyMaterial, SrpProofs};
use crate::client::ClientConfig;
use crate::nodes::{self, Node, SelectedNode};
use crate::store::{now_unix, AccountRecord, AccountSummary, DirectoryCache, Store};

pub const CERTIFICATE_STARTUP_MARGIN: i64 = 300;
pub const KEY_RECOVERY_COOLDOWN: i64 = 300;
const DIRECTORY_CACHE_TTL: i64 = 3 * 3600;
const DIRECTORY_REFRESH_TIMEOUT: Duration = Duration::from_secs(15);
const PROMPT_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize)]
pub struct ProtonError {
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

impl ProtonError {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            code: None,
            status: None,
        }
    }

    pub fn with_code(reason: impl Into<String>, code: u32) -> Self {
        Self {
            reason: reason.into(),
            code: Some(code),
            status: None,
        }
    }

    pub fn from_api(err: ApiError) -> Self {
        Self {
            reason: err.reason,
            code: err.code,
            status: err.status,
        }
    }

    pub fn from_crypto(err: CryptoError) -> Self {
        Self::new(err.to_string())
    }
}

impl From<ApiError> for ProtonError {
    fn from(err: ApiError) -> Self {
        Self::from_api(err)
    }
}

impl From<CryptoError> for ProtonError {
    fn from(err: CryptoError) -> Self {
        Self::from_crypto(err)
    }
}

impl From<String> for ProtonError {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl std::fmt::Display for ProtonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.reason)?;
        if let Some(code) = self.code {
            write!(f, " (code {code})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ProtonError {}

/// Prompt emitted by a background login/guest task to the IPC front-end.
pub enum Prompt {
    Totp {
        request_id: u64,
        reply: oneshot::Sender<Result<String, String>>,
    },
    Verify {
        request_id: u64,
        challenge_token: String,
        methods: Vec<String>,
        handoff: Value,
        reply: oneshot::Sender<Result<(String, String), String>>,
    },
}

#[derive(Clone)]
pub struct Interaction {
    request_id: u64,
    prompts: mpsc::Sender<Prompt>,
}

impl Interaction {
    pub fn new(request_id: u64, prompts: mpsc::Sender<Prompt>) -> Self {
        Self {
            request_id,
            prompts,
        }
    }

    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    pub async fn totp(&self) -> Result<Zeroizing<String>, ProtonError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.prompts
            .send(Prompt::Totp {
                request_id: self.request_id,
                reply: reply_tx,
            })
            .await
            .map_err(|_| ProtonError::new("interaction_closed"))?;
        let code = tokio::time::timeout(PROMPT_TIMEOUT, reply_rx)
            .await
            .map_err(|_| ProtonError::new("totp_timeout"))?
            .map_err(|_| ProtonError::new("interaction_cancelled"))?
            .map_err(ProtonError::new)?;
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ProtonError::new("invalid_totp"));
        }
        Ok(Zeroizing::new(code))
    }

    pub async fn verify(
        &self,
        challenge_token: &str,
        methods: &[String],
    ) -> Result<(Zeroizing<String>, String), ProtonError> {
        if !methods
            .iter()
            .any(|m| matches!(m.as_str(), "captcha" | "sms" | "email"))
        {
            return Err(ProtonError::new("unsupported_verification_method"));
        }
        let handoff = api::verification_handoff(challenge_token, methods);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.prompts
            .send(Prompt::Verify {
                request_id: self.request_id,
                challenge_token: challenge_token.to_string(),
                methods: methods.to_vec(),
                handoff,
                reply: reply_tx,
            })
            .await
            .map_err(|_| ProtonError::new("interaction_closed"))?;
        let (token, kind) = tokio::time::timeout(PROMPT_TIMEOUT, reply_rx)
            .await
            .map_err(|_| ProtonError::new("verification_timeout"))?
            .map_err(|_| ProtonError::new("interaction_cancelled"))?
            .map_err(ProtonError::new)?;
        if token.is_empty()
            || token.len() > 8192
            || !token.bytes().all(|b| (33..=126).contains(&b))
        {
            return Err(ProtonError::new("invalid_verification_result"));
        }
        if !methods.iter().any(|m| m == &kind)
            || !matches!(kind.as_str(), "captcha" | "sms" | "email")
        {
            return Err(ProtonError::new("unsupported_verification_method"));
        }
        Ok((Zeroizing::new(token), kind))
    }
}

fn token_value(value: Option<&Value>) -> Result<String, ProtonError> {
    value
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 8192 && s.bytes().all(|b| (33..=126).contains(&b)))
        .map(str::to_string)
        .ok_or_else(|| ProtonError::new("invalid_api_response"))
}

/// Call the Proton API and drive the interactive human-verification loop on
/// 9001 challenges. `client.request` already performs one 401 session recovery.
pub async fn api_request(
    client: &mut ApiClient,
    method: Method,
    path: &str,
    body: Option<&Value>,
    validator: Option<&str>,
    interaction: Option<&Interaction>,
) -> Result<ApiAnswer, ProtonError> {
    let mut response = client
        .request(method.clone(), path, body, validator, None)
        .await;
    let mut invalid_verification_retried = false;
    loop {
        match response {
            Ok(answer) => return Ok(answer),
            Err(err)
                if err.is_verification_required()
                    && err.hv_token.is_some()
                    && !err.hv_methods.is_empty() =>
            {
                let Some(interaction) = interaction else {
                    return Err(ProtonError::from_api(err));
                };
                let challenge = err.hv_token.unwrap_or_default();
                let methods = err.hv_methods;
                let (token, kind) = interaction.verify(&challenge, &methods).await?;
                let submitted = client
                    .request(
                        method.clone(),
                        path,
                        body,
                        validator,
                        Some((token.as_str(), kind.as_str())),
                    )
                    .await;
                match submitted {
                    Err(next) if next.code == Some(12087) && !invalid_verification_retried => {
                        invalid_verification_retried = true;
                        response = client
                            .request(method.clone(), path, body, validator, None)
                            .await;
                    }
                    other => return other.map_err(ProtonError::from_api),
                }
            }
            Err(err) => return Err(ProtonError::from_api(err)),
        }
    }
}

fn sync_session(
    store: &Store,
    record: &mut AccountRecord,
    client: &ApiClient,
) -> Result<(), ProtonError> {
    if client.session == record.session {
        return Ok(());
    }
    if client.session.uid.is_empty()
        || client.session.access_token.is_empty()
        || client.session.refresh_token.is_empty()
    {
        return Ok(());
    }
    client
        .session
        .validate()
        .map_err(|_| ProtonError::new("invalid_session"))?;
    record.session = client.session.clone();
    store
        .upsert_account(record.clone())
        .map_err(ProtonError::new)?;
    Ok(())
}

async fn finish_sync<T>(
    result: Result<T, ProtonError>,
    client: &ApiClient,
    store: &Store,
    record: &mut AccountRecord,
) -> Result<T, ProtonError> {
    let sync = sync_session(store, record, client);
    match result {
        Ok(value) => {
            sync?;
            Ok(value)
        }
        Err(error) => {
            let _ = sync;
            Err(error)
        }
    }
}

async fn ensure_anonymous(
    client: &mut ApiClient,
    interaction: Option<&Interaction>,
) -> Result<(), ProtonError> {
    if !client.session.user_id.is_empty() {
        return Err(ProtonError::new("unexpected_authenticated_session"));
    }
    if client.session.uid.is_empty() {
        let payload = client.config.payload(false);
        let answer = api_request(
            client,
            Method::POST,
            "/auth/v4/sessions",
            Some(&payload),
            None,
            interaction,
        )
        .await?;
        let value = answer
            .value
            .ok_or_else(|| ProtonError::new("invalid_api_response"))?;
        client.accept_session(&value)?;
        if !client.session.user_id.is_empty() {
            return Err(ProtonError::new("unexpected_authenticated_session"));
        }
    }
    Ok(())
}

fn validate_credentials(username: &str, password: &str) -> Result<(), ProtonError> {
    if username.is_empty()
        || username.len() > 320
        || username.chars().any(char::is_control)
        || password.is_empty()
        || password.len() > 72
    {
        return Err(ProtonError::new("unsupported_credentials"));
    }
    Ok(())
}

async fn permissions_raw(
    client: &mut ApiClient,
    interaction: Option<&Interaction>,
    expected_user: Option<&str>,
    guest: bool,
) -> Result<u32, ProtonError> {
    let id = if guest {
        let answer = api_request(
            client,
            Method::GET,
            "/auth/v4/scopes",
            None,
            None,
            interaction,
        )
        .await?;
        let value = answer
            .value
            .ok_or_else(|| ProtonError::new("invalid_api_response"))?;
        let scopes = value
            .get("Scopes")
            .and_then(Value::as_array)
            .filter(|scopes| scopes.len() <= 128)
            .ok_or_else(|| ProtonError::new("invalid_scopes_response"))?;
        for scope in scopes {
            token_value(Some(scope))?;
        }
        client.session.user_id.clone()
    } else {
        let answer = api_request(
            client,
            Method::GET,
            "/core/v4/users",
            None,
            None,
            interaction,
        )
        .await?;
        let value = answer
            .value
            .ok_or_else(|| ProtonError::new("invalid_api_response"))?;
        token_value(value.pointer("/User/ID"))?
    };
    if expected_user.is_some_and(|expected| expected != id)
        || !client.session.user_id.is_empty() && client.session.user_id != id
    {
        return Err(ProtonError::new("protected_user_mismatch"));
    }
    client.session.user_id = id;
    client
        .session
        .validate()
        .map_err(|_| ProtonError::new("invalid_session"))?;
    let answer = api_request(client, Method::GET, "/vpn/v2", None, None, interaction).await?;
    let value = answer
        .value
        .ok_or_else(|| ProtonError::new("invalid_api_response"))?;
    if value.pointer("/VPN/Status").and_then(Value::as_u64) != Some(1)
        || value
            .pointer("/VPN/MaxConnect")
            .and_then(Value::as_u64)
            .is_none_or(|v| v < 1)
        || value.get("Delinquent").and_then(Value::as_u64) != Some(0)
    {
        return Err(ProtonError::new("vpn_permission_denied"));
    }
    let max_tier = value
        .pointer("/VPN/MaxTier")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| ProtonError::new("vpn_permission_denied"))?;
    Ok(max_tier)
}

async fn fetch_directory_raw(
    client: &mut ApiClient,
    store: &Store,
    cache_key: Option<&str>,
    interaction: Option<&Interaction>,
    max_tier: u32,
    force_refresh: bool,
) -> Result<Vec<SelectedNode>, ProtonError> {
    let config_answer = api_request(
        client,
        Method::GET,
        "/vpn/v2/clientconfig",
        None,
        None,
        interaction,
    )
    .await?;
    let config = config_answer
        .value
        .ok_or_else(|| ProtonError::new("invalid_api_response"))?;
    let cached = cache_key.and_then(|key| store.load_directory_cache(key));
    if !force_refresh {
        if let Some(cache) = &cached {
            let age = now_unix().saturating_sub(cache.fetched_at);
            if age >= 0 && age < DIRECTORY_CACHE_TTL {
                crate::debug_log(format!("directory cache hit (age {age}s)"));
                return nodes::collect_for_tier(&cache.directory, &config, max_tier)
                    .map_err(ProtonError::new);
            }
        }
    }
    let validator = cached.as_ref().and_then(|c| c.last_modified.clone());
    let answer = api_request(
        client,
        Method::GET,
        DIRECTORY_PATH,
        None,
        validator.as_deref(),
        interaction,
    )
    .await;
    let directory = match answer {
        Ok(answer) if answer.status == 304 => {
            let Some(cache) = cached else {
                return Err(ProtonError::new("invalid_server_directory"));
            };
            crate::debug_log("directory not modified (304); using cache");
            let updated = DirectoryCache {
                last_modified: answer.last_modified.or(cache.last_modified),
                fetched_at: now_unix(),
                directory: cache.directory,
            };
            if let Some(key) = cache_key {
                if let Err(e) = store.save_directory_cache(key, &updated) {
                    crate::debug_log(format!("directory cache write failed: {e}"));
                }
            }
            updated.directory
        }
        Ok(answer) => {
            let directory = answer
                .value
                .ok_or_else(|| ProtonError::new("invalid_server_directory"))?;
            if let Some(key) = cache_key {
                let cache = DirectoryCache {
                    last_modified: answer.last_modified,
                    fetched_at: now_unix(),
                    directory: directory.clone(),
                };
                if let Err(e) = store.save_directory_cache(key, &cache) {
                    crate::debug_log(format!("directory cache write failed: {e}"));
                }
            }
            directory
        }
        Err(err) => {
            if let (Some(_), Some(cache)) = (cache_key, cached) {
                if err.reason != "verification_required" {
                    crate::debug_log(format!(
                        "directory fetch failed ({}); falling back to stale cache",
                        err.reason
                    ));
                    return nodes::collect_for_tier(&cache.directory, &config, max_tier)
                        .map_err(ProtonError::new);
                }
            }
            return Err(err);
        }
    };
    nodes::collect_for_tier(&directory, &config, max_tier).map_err(ProtonError::new)
}

async fn request_certificate_raw(
    client: &mut ApiClient,
    keys: &KeyMaterial,
    interaction: Option<&Interaction>,
) -> Result<auth::Certificate, ProtonError> {
    let body = json!({
        "ClientPublicKey": keys.spki_pem(),
        "ClientPublicKeyMode": "EC",
        "DeviceName": "Gozar",
        "Mode": "session",
        "Features": [],
    });
    let answer = api_request(
        client,
        Method::POST,
        "/vpn/v1/certificate",
        Some(&body),
        None,
        interaction,
    )
    .await?;
    let value = answer
        .value
        .ok_or_else(|| ProtonError::new("invalid_certificate_response"))?;
    let pem = value
        .get("Certificate")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtonError::new("invalid_certificate_response"))?;
    let expiration_time = value
        .get("ExpirationTime")
        .and_then(Value::as_i64)
        .ok_or_else(|| ProtonError::new("invalid_certificate_response"))?;
    let refresh_time = value
        .get("RefreshTime")
        .and_then(Value::as_i64)
        .ok_or_else(|| ProtonError::new("invalid_certificate_response"))?;
    auth::validate_certificate(pem, keys, expiration_time, refresh_time, now_unix())
        .map_err(ProtonError::from_crypto)
}

fn account_from_record(record: &AccountRecord) -> Result<AccountSummary, ProtonError> {
    Ok(record.summary())
}

fn client_for_record(record: &AccountRecord, upstream: Option<&str>) -> Result<ApiClient, ProtonError> {
    let config = ClientConfig {
        identity: record.api_identity.clone(),
        device: None,
    };
    let mut client = ApiClient::new(None, upstream, config).map_err(ProtonError::new)?;
    client.session = record.session.clone();
    Ok(client)
}

fn sanitize_name(requested: Option<&str>, fallback: &str) -> Result<String, ProtonError> {
    let name = requested
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback);
    if name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(ProtonError::new("invalid_name"));
    }
    Ok(name.to_string())
}

async fn finish_provisioning(
    store: &Store,
    client: &mut ApiClient,
    identity: &str,
    requested_name: Option<&str>,
    default_label: &str,
    max_tier: u32,
    interaction: Option<&Interaction>,
) -> Result<AccountRecord, ProtonError> {
    let existing = if client.session.user_id.is_empty() {
        None
    } else {
        store
            .find_by_user_id(&client.session.user_id)
            .map_err(ProtonError::new)?
    };
    let nodes = fetch_directory_raw(
        client,
        store,
        existing.as_ref().map(|r| r.id.as_str()),
        interaction,
        max_tier,
        true,
    )
    .await?;
    let keys = match &existing {
        Some(record) => KeyMaterial::from_seed(
            record
                .seed_bytes_b64()
                .map_err(ProtonError::new)?,
        )
        .map_err(ProtonError::from_crypto)?,
        None => KeyMaterial::generate().map_err(ProtonError::from_crypto)?,
    };
    let fallback_name = existing
        .as_ref()
        .map(|record| record.name.clone())
        .unwrap_or_else(|| default_label.to_string());
    let name = sanitize_name(requested_name, &fallback_name)?;
    let node = match &existing {
        Some(record) if nodes.iter().any(|n| n.metadata.id == record.node.metadata.id) => {
            record.node.clone()
        }
        _ => nodes[0].clone(),
    };
    let server_id = existing.as_ref().and_then(|record| {
        record
            .server_id
            .as_ref()
            .filter(|id| nodes.iter().any(|n| &n.metadata.id == *id))
            .cloned()
    });
    let tunnel_seed = existing.as_ref().and_then(|record| {
        record
            .tunnel_seed
            .as_ref()
            .filter(|seed| crate::store::decode_seed(seed).is_ok())
            .cloned()
    });
    let record = AccountRecord {
        id: existing
            .as_ref()
            .map(|record| record.id.clone())
            .unwrap_or_else(|| format!("proton-{}", uuid::Uuid::new_v4())),
        name,
        identity: identity.to_string(),
        api_identity: client.config.identity.clone(),
        session: client.session.clone(),
        ed25519_seed: STANDARD.encode(keys.ed25519_seed()),
        certificate_chain: String::new(),
        expires_at: 0,
        refresh_at: 0,
        max_tier,
        node,
        server_id,
        server_catalog: nodes.iter().map(|node| node.metadata.clone()).collect(),
        tunnel_seed,
        key_recovery_at: existing.as_ref().map_or(0, |record| record.key_recovery_at),
        created_at: existing
            .as_ref()
            .map_or_else(now_unix, |record| record.created_at),
    };
    record.validate().map_err(ProtonError::new)?;
    store
        .upsert_account(record.clone())
        .map_err(ProtonError::new)
}

/// Create (or reuse, if the guest UserID already exists) a credentialless
/// Proton guest account and store a fresh session + server catalog.
pub async fn guest_account(
    store: &Store,
    name: Option<&str>,
    upstream: Option<&str>,
    interaction: Option<&Interaction>,
) -> Result<AccountRecord, ProtonError> {
    let config = ClientConfig::synthetic_android();
    let mut client = ApiClient::new(None, upstream, config).map_err(ProtonError::new)?;
    ensure_anonymous(&mut client, interaction).await?;
    let payload = client.config.payload(true);
    let answer = api_request(
        &mut client,
        Method::POST,
        "/auth/v4/credentialless",
        Some(&payload),
        None,
        interaction,
    )
    .await?;
    let value = answer
        .value
        .ok_or_else(|| ProtonError::new("invalid_api_response"))?;
    client.accept_session(&value)?;
    client
        .session
        .validate()
        .map_err(|_| ProtonError::new("invalid_session"))?;
    let max_tier = permissions_raw(&mut client, interaction, None, true).await?;
    finish_provisioning(store, &mut client, "guest", name, "Proton guest", max_tier, interaction)
        .await
}

/// SRP v4 login (optionally TOTP-protected) and store the account.
pub async fn login_account(
    store: &Store,
    username: &str,
    password: &str,
    name: Option<&str>,
    upstream: Option<&str>,
    interaction: Option<&Interaction>,
) -> Result<AccountRecord, ProtonError> {
    validate_credentials(username, password)?;
    let config = ClientConfig::synthetic_android();
    let mut client = ApiClient::new(None, upstream, config).map_err(ProtonError::new)?;
    if !client.session.user_id.is_empty() {
        return Err(ProtonError::new("unexpected_authenticated_session"));
    }
    let info_body = json!({"Username": username, "Intent": "Proton"});
    let info_answer = api_request(
        &mut client,
        Method::POST,
        "/auth/v4/info",
        Some(&info_body),
        None,
        interaction,
    )
    .await?;
    let info = info_answer
        .value
        .ok_or_else(|| ProtonError::new("invalid_api_response"))?;
    let version = info
        .get("Version")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| ProtonError::new("unsupported_srp_version"))?;
    let salt = token_value(info.get("Salt"))?;
    let modulus = info
        .get("Modulus")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtonError::new("invalid_srp_response"))?;
    let server_ephemeral = token_value(info.get("ServerEphemeral"))?;
    let srp_session = token_value(info.get("SRPSession"))?;
    let proofs = SrpProofs::generate(version, password, &salt, modulus, &server_ephemeral)
        .map_err(ProtonError::from_crypto)?;
    let mut payload = client.config.payload(true);
    {
        let fields = payload
            .as_object_mut()
            .ok_or_else(|| ProtonError::new("invalid_challenge"))?;
        fields.insert("Username".into(), Value::String(username.to_string()));
        fields.insert(
            "ClientEphemeral".into(),
            Value::String(proofs.client_ephemeral().to_string()),
        );
        fields.insert(
            "ClientProof".into(),
            Value::String(proofs.client_proof().to_string()),
        );
        fields.insert("SRPSession".into(), Value::String(srp_session));
    }
    let answer = api_request(
        &mut client,
        Method::POST,
        "/auth/v4",
        Some(&payload),
        None,
        interaction,
    )
    .await?;
    let value = answer
        .value
        .ok_or_else(|| ProtonError::new("invalid_api_response"))?;
    client.accept_session(&value)?;
    let server_proof = token_value(value.get("ServerProof"))?;
    proofs
        .verify_server_proof(&server_proof)
        .map_err(ProtonError::from_crypto)?;
    let second_factor = value
        .get("2FA")
        .map(|second| second.get("Enabled").and_then(Value::as_u64));
    match second_factor {
        None => {}
        Some(Some(0)) => {}
        Some(Some(1)) => {
            let Some(interaction) = interaction else {
                return Err(ProtonError::new("totp_required"));
            };
            let code = interaction.totp().await?;
            let body = json!({"TwoFactorCode": code.as_str()});
            let answer = api_request(
                &mut client,
                Method::POST,
                "/auth/v4/2fa",
                Some(&body),
                None,
                Some(interaction),
            )
            .await?;
            if answer.value.is_none() {
                return Err(ProtonError::new("invalid_api_response"));
            }
        }
        _ => return Err(ProtonError::new("unsupported_second_factor")),
    }
    let max_tier = permissions_raw(&mut client, interaction, None, false).await?;
    let default_label: String = username.chars().take(64).collect();
    finish_provisioning(
        store,
        &mut client,
        "login",
        name,
        &default_label,
        max_tier,
        interaction,
    )
    .await
}

pub fn list_accounts(store: &Store) -> Result<Vec<AccountSummary>, ProtonError> {
    let accounts = store.load_accounts().map_err(ProtonError::new)?;
    Ok(accounts.iter().map(account_from_record).collect::<Result<Vec<_>, _>>()?)
}

pub fn account_summary(store: &Store, account_id: &str) -> Result<AccountSummary, ProtonError> {
    let record = store
        .get_account(account_id)
        .map_err(ProtonError::new)?
        .ok_or_else(|| ProtonError::new("account_not_found"))?;
    account_from_record(&record)
}

pub fn list_servers(
    store: &Store,
    account_id: &str,
    query: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<(Vec<Node>, usize), ProtonError> {
    let record = store
        .get_account(account_id)
        .map_err(ProtonError::new)?
        .ok_or_else(|| ProtonError::new("account_not_found"))?;
    let needle = query.map(|q| q.trim().to_ascii_lowercase()).unwrap_or_default();
    let mut catalog = record.server_catalog.clone();
    // Enrich legacy cached catalogs (saved before `tcp_endpoint` existed on `Node`)
    // directly from the local directory cache JSON so all servers immediately have
    // their WireGuardTCP ip:port for fast ping & direct TCP connect.
    if catalog.iter().any(|n| n.tcp_endpoint.is_none()) {
        if let Some(cache) = store.load_directory_cache(account_id) {
            let mut tcp_map = std::collections::HashMap::<String, crate::nodes::Endpoint>::new();
            if let Some(logicals) = cache
                .directory
                .get("LogicalServers")
                .and_then(serde_json::Value::as_array)
            {
                for logical in logicals {
                    let Some(id) = logical.get("ID").and_then(serde_json::Value::as_str) else {
                        continue;
                    };
                    let Some(servers) = logical.get("Servers").and_then(serde_json::Value::as_array)
                    else {
                        continue;
                    };
                    for physical in servers {
                        if physical.get("Status").and_then(serde_json::Value::as_u64) != Some(1) {
                            continue;
                        }
                        let tcp_entry = physical
                            .get("EntryPerProtocol")
                            .and_then(serde_json::Value::as_object)
                            .and_then(|m| m.get("WireGuardTCP"))
                            .and_then(serde_json::Value::as_object);
                        let host = tcp_entry
                            .and_then(|e| e.get("IPv4"))
                            .and_then(serde_json::Value::as_str)
                            .or_else(|| physical.get("EntryIP").and_then(serde_json::Value::as_str));
                        let port = tcp_entry
                            .and_then(|e| e.get("Ports"))
                            .and_then(serde_json::Value::as_array)
                            .and_then(|a| a.first())
                            .and_then(serde_json::Value::as_u64)
                            .and_then(|p| u16::try_from(p).ok())
                            .filter(|p| *p > 0)
                            .unwrap_or(443);
                        if let Some(host) = host {
                            tcp_map.insert(
                                id.to_string(),
                                crate::nodes::Endpoint {
                                    host: host.to_string(),
                                    port,
                                },
                            );
                            break;
                        }
                    }
                }
            }
            for node in &mut catalog {
                if node.tcp_endpoint.is_none() {
                    if let Some(ep) = tcp_map.get(&node.id) {
                        node.tcp_endpoint = Some(ep.clone());
                    }
                }
            }
        }
    }
    let filtered: Vec<Node> = if needle.is_empty() {
        catalog
    } else {
        catalog
            .into_iter()
            .filter(|node| {
                node.name.to_ascii_lowercase().contains(&needle)
                    || node.country.to_ascii_lowercase().contains(&needle)
                    || node.city.to_ascii_lowercase().contains(&needle)
                    || node.id.to_ascii_lowercase().contains(&needle)
                    || node
                        .tcp_endpoint
                        .as_ref()
                        .is_some_and(|ep| ep.host.contains(&needle))
            })
            .collect()
    };
    let total = filtered.len();
    let page = filtered.into_iter().skip(offset).take(limit).collect();
    Ok((page, total))
}

pub fn choose_server(
    store: &Store,
    account_id: &str,
    node_id: Option<&str>,
) -> Result<AccountRecord, ProtonError> {
    let mut record = store
        .get_account(account_id)
        .map_err(ProtonError::new)?
        .ok_or_else(|| ProtonError::new("account_not_found"))?;
    let node_id = node_id.map(str::trim).filter(|s| !s.is_empty());
    if let Some(id) = node_id {
        if !record.server_catalog.iter().any(|node| node.id == id) {
            return Err(ProtonError::new("invalid_node"));
        }
    }
    record.server_id = node_id.map(str::to_string);
    if let Some(id) = node_id {
        if let Some(node) = record
            .server_catalog
            .iter()
            .find(|node| node.id == id)
            .cloned()
        {
            record.node.metadata = node;
        }
    }
    store
        .upsert_account(record.clone())
        .map_err(ProtonError::new)?;
    Ok(record)
}

/// Refresh permissions + server directory for a saved account and persist any
/// rotated session tokens.
pub async fn refresh_account(
    store: &Store,
    account_id: &str,
    upstream: Option<&str>,
    interaction: Option<&Interaction>,
) -> Result<AccountRecord, ProtonError> {
    let mut record = store
        .get_account(account_id)
        .map_err(ProtonError::new)?
        .ok_or_else(|| ProtonError::new("account_not_found"))?;
    record.validate().map_err(ProtonError::new)?;
    let mut client = client_for_record(&record, upstream)?;
    let guest = record.identity == "guest";
    let expected = if record.session.user_id.is_empty() {
        None
    } else {
        Some(record.session.user_id.clone())
    };
    let perm = permissions_raw(&mut client, interaction, expected.as_deref(), guest).await;
    let max_tier = finish_sync(perm, &client, store, &mut record).await?;
    if max_tier != record.max_tier {
        record.max_tier = max_tier;
        record.certificate_chain.clear();
        record.expires_at = 0;
        record.refresh_at = 0;
    }
    let dir = fetch_directory_raw(
        &mut client,
        store,
        Some(account_id),
        interaction,
        record.max_tier,
        true,
    )
    .await;
    let nodes = finish_sync(dir, &client, store, &mut record).await?;
    let selected = match &record.server_id {
        Some(id) => nodes
            .iter()
            .find(|node| &node.metadata.id == id)
            .cloned()
            .ok_or_else(|| ProtonError::new("selected_server_unavailable"))?,
        None => nodes[0].clone(),
    };
    record.node = selected;
    record.server_catalog = nodes.iter().map(|node| node.metadata.clone()).collect();
    store
        .upsert_account(record.clone())
        .map_err(ProtonError::new)?;
    Ok(record)
}

pub struct PreparedConnection {
    pub record: AccountRecord,
    pub node: SelectedNode,
    pub keys: KeyMaterial,
    pub client: ApiClient,
    pub upstream: Option<String>,
}

impl PreparedConnection {
    /// Rotate the session certificate with the current tunnel key.
    /// Updates `self.record` and persists it.
    pub async fn rotate_certificate(
        &mut self,
        store: &Store,
        interaction: Option<&Interaction>,
    ) -> Result<(), ProtonError> {
        let result = request_certificate_raw(&mut self.client, &self.keys, interaction).await;
        let cert = finish_sync(result, &self.client, store, &mut self.record).await?;
        self.record.certificate_chain = cert.pem.to_string();
        self.record.expires_at = cert.expiration_time;
        self.record.refresh_at = cert.refresh_time;
        store
            .upsert_account(self.record.clone())
            .map_err(ProtonError::new)?;
        Ok(())
    }

    /// Handle an in-tunnel agent recovery code. 86101 reissues the certificate
    /// with the same key; 86102/86105 rotate the tunnel key (with cooldown).
    /// Returns `(key_changed, certificate_pem, expires_at, refresh_at)`.
    pub async fn recover(
        &mut self,
        store: &Store,
        code: u32,
        interaction: Option<&Interaction>,
    ) -> Result<bool, ProtonError> {
        let mut key_changed = false;
        if matches!(code, 86102 | 86105) {
            let now = now_unix();
            if self.record.key_recovery_at > 0
                && now.saturating_sub(self.record.key_recovery_at) < KEY_RECOVERY_COOLDOWN
            {
                return Err(ProtonError::with_code("key_recovery_rate_limited", code));
            }
            let keys = KeyMaterial::generate().map_err(ProtonError::from_crypto)?;
            self.record.tunnel_seed = Some(STANDARD.encode(keys.ed25519_seed()));
            self.record.key_recovery_at = now;
            self.record.certificate_chain.clear();
            self.record.expires_at = 0;
            self.record.refresh_at = 0;
            // Persist the new key before asking for its certificate.
            store
                .upsert_account(self.record.clone())
                .map_err(ProtonError::new)?;
            self.keys = keys;
            key_changed = true;
        }
        let result = request_certificate_raw(&mut self.client, &self.keys, interaction).await;
        let cert = finish_sync(result, &self.client, store, &mut self.record).await?;
        self.record.certificate_chain = cert.pem.to_string();
        self.record.expires_at = cert.expiration_time;
        self.record.refresh_at = cert.refresh_time;
        store
            .upsert_account(self.record.clone())
            .map_err(ProtonError::new)?;
        Ok(key_changed)
    }
}

/// Whether the saved node can be reused if the directory cannot be refreshed
/// right now (e.g. a very slow TCP-over-TCP chain).
fn saved_node_reusable(record: &AccountRecord, requested_server: Option<&str>) -> bool {
    if record.node.metadata.id.is_empty()
        || record.node.domain.is_empty()
        || record.node.endpoint.host.is_empty()
        || record.server_catalog.is_empty()
    {
        return false;
    }
    if let Some(sid) = record.server_id.as_deref() {
        if !sid.is_empty() && sid != record.node.metadata.id {
            return false;
        }
    }
    match requested_server.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(id) => id == record.node.metadata.id || Some(id) == record.server_id.as_deref(),
    }
}

fn is_api_unreachable(reason: &str) -> bool {
    matches!(
        reason,
        "api_connect_failed" | "api_timeout" | "api_transport_failed"
    )
}

fn load_cached_nodes(store: &Store, account_id: &str, max_tier: u32) -> Vec<SelectedNode> {
    let Some(cache) = store.load_directory_cache(account_id) else {
        return Vec::new();
    };
    let default_cfg = serde_json::json!({
        "DefaultPorts": {
            "WireGuard": {
                "UDP": [51820, 443, 88, 1224, 500, 4500],
                "TCP": [443, 5995, 8443],
                "TLS": [443]
            }
        }
    });
    nodes::collect_for_tier(&cache.directory, &default_cfg, max_tier).unwrap_or_default()
}

/// Prepare a saved account for a new Proton WireGuard tunnel: validate
/// permissions, refresh the directory, select the node, and ensure a valid
/// session certificate for the tunnel key. When the Proton API is unreachable
/// directly (e.g. censored networks), reuses the valid cached certificate and
/// local directory cache so direct `WireGuardTCP` connections can proceed.
pub async fn prepare_connection(
    store: &Store,
    account_id: &str,
    requested_server: Option<&str>,
    upstream: Option<&str>,
    interaction: Option<&Interaction>,
) -> Result<PreparedConnection, ProtonError> {
    let mut record = store
        .get_account(account_id)
        .map_err(ProtonError::new)?
        .ok_or_else(|| ProtonError::new("account_not_found"))?;
    record.validate().map_err(ProtonError::new)?;
    let mut client = client_for_record(&record, upstream)?;
    let guest = record.identity == "guest";
    let expected = if record.session.user_id.is_empty() {
        None
    } else {
        Some(record.session.user_id.clone())
    };
    let has_valid_cached_cert =
        !record.certificate_chain.is_empty() && record.expires_at > now_unix() + 60;
    let perm = permissions_raw(&mut client, interaction, expected.as_deref(), guest).await;
    let (max_tier, api_offline) = match finish_sync(perm, &client, store, &mut record).await {
        Ok(tier) => (tier, false),
        Err(err) if has_valid_cached_cert && is_api_unreachable(&err.reason) => {
            eprintln!(
                "[proton] API unreachable ({}); using cached cert & local directory",
                err.reason
            );
            (record.max_tier, true)
        }
        Err(err) => return Err(err),
    };
    if !api_offline && max_tier != record.max_tier {
        record.max_tier = max_tier;
        record.certificate_chain.clear();
        record.expires_at = 0;
        record.refresh_at = 0;
    }
    let reuse_saved = saved_node_reusable(&record, requested_server);
    let (nodes, directory_fresh) = if api_offline {
        let cached = load_cached_nodes(store, account_id, max_tier);
        if !cached.is_empty() {
            (cached, false)
        } else if reuse_saved {
            (vec![record.node.clone()], false)
        } else {
            return Err(ProtonError::new("api_connect_failed"));
        }
    } else {
        let dir = if reuse_saved && store.load_directory_cache(account_id).is_none() {
            // On a slow TCP-over-TCP chain the directory download can take longer
            // than the whole connect budget; don't make a known-good saved node
            // wait for it.
            match tokio::time::timeout(
                DIRECTORY_REFRESH_TIMEOUT,
                fetch_directory_raw(
                    &mut client,
                    store,
                    Some(account_id),
                    interaction,
                    record.max_tier,
                    false,
                ),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    crate::debug_log(format!(
                        "directory refresh timed out after {}s; keeping saved node",
                        DIRECTORY_REFRESH_TIMEOUT.as_secs()
                    ));
                    Err(ProtonError::new("directory_timeout"))
                }
            }
        } else {
            fetch_directory_raw(
                &mut client,
                store,
                Some(account_id),
                interaction,
                record.max_tier,
                false,
            )
            .await
        };
        match finish_sync(dir, &client, store, &mut record).await {
            Ok(nodes) => (nodes, true),
            Err(err) if err.reason != "verification_required" => {
                let cached = load_cached_nodes(store, account_id, record.max_tier);
                if !cached.is_empty() && is_api_unreachable(&err.reason) {
                    eprintln!(
                        "[proton] directory unreachable ({}); using local directory cache ({} nodes)",
                        err.reason,
                        cached.len()
                    );
                    sync_session(store, &mut record, &client)?;
                    (cached, false)
                } else if reuse_saved {
                    crate::debug_log(format!(
                        "directory unavailable ({}); keeping saved node {}",
                        err.reason, record.node.metadata.id
                    ));
                    sync_session(store, &mut record, &client)?;
                    (vec![record.node.clone()], false)
                } else {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
    };
    let chosen_id = requested_server
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| record.server_id.clone());
    let node = match chosen_id {
        Some(id) => nodes
            .iter()
            .find(|node| node.metadata.id == id)
            .cloned()
            .ok_or_else(|| ProtonError::new("selected_server_unavailable"))?,
        None => nodes[0].clone(),
    };
    let keys = record.key_material().map_err(ProtonError::new)?;
    let now = now_unix();
    let cert_due = if api_offline {
        false
    } else {
        record.certificate_chain.is_empty()
            || record.expires_at <= now + CERTIFICATE_STARTUP_MARGIN
            || record.refresh_at <= now + 30
    };
    crate::debug_log(format!(
        "prepare: selected node {} ({}:{}) cert_due={cert_due} api_offline={api_offline}",
        node.metadata.name, node.endpoint.host, node.endpoint.port
    ));
    if cert_due {
        let result = request_certificate_raw(&mut client, &keys, interaction).await;
        let cert = finish_sync(result, &client, store, &mut record).await?;
        record.certificate_chain = cert.pem.to_string();
        record.expires_at = cert.expiration_time;
        record.refresh_at = cert.refresh_time;
    }
    record.node = node.clone();
    if directory_fresh {
        record.server_catalog = nodes.iter().map(|n| n.metadata.clone()).collect();
    }
    store
        .upsert_account(record.clone())
        .map_err(ProtonError::new)?;
    Ok(PreparedConnection {
        record,
        node,
        keys,
        client,
        upstream: upstream.map(str::to_string),
    })
}

/// Remove a saved account. If `forget` is false the remote session is revoked
/// first and local removal only happens after revocation succeeds.
pub async fn logout_account(
    store: &Store,
    account_id: &str,
    forget: bool,
    upstream: Option<&str>,
) -> Result<bool, ProtonError> {
    let record = store
        .get_account(account_id)
        .map_err(ProtonError::new)?;
    let Some(record) = record else {
        return Err(ProtonError::new("account_not_found"));
    };
    let mut revoked = false;
    if !forget {
        let mut client = client_for_record(&record, upstream)?;
        if !client.revoke_session().await {
            return Err(ProtonError::new(
                "revocation_failed_remote_state_unknown",
            ));
        }
        revoked = true;
    }
    store
        .delete_account(account_id)
        .map_err(ProtonError::new)?;
    Ok(revoked)
}

pub fn delete_account_local(store: &Store, account_id: &str) -> Result<(), ProtonError> {
    // "forget" style removal used when a remote revoke is impossible.
    let _ = store.delete_account(account_id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    #[test]
    fn name_sanitization_rejects_control_and_long_names() {
        assert_eq!(sanitize_name(Some(" My Proton "), "x").unwrap(), "My Proton");
        assert!(sanitize_name(Some("bad\nname"), "x").is_err());
        assert!(sanitize_name(Some(&"a".repeat(65)), "x").is_err());
    }

    #[test]
    fn server_listing_filters_by_country_city_and_name() {
        let dir = std::env::temp_dir().join(format!("proton-wf-test-{}", uuid::Uuid::new_v4()));
        let store = Store::new(dir.clone());
        let keys = KeyMaterial::generate().unwrap();
        let record = AccountRecord {
            id: "acc".into(),
            name: "Test".into(),
            identity: "guest".into(),
            api_identity: ClientConfig::synthetic_android().identity,
            session: crate::store::SessionSecrets {
                uid: "uid".into(),
                access_token: "access".into(),
                refresh_token: "refresh".into(),
                user_id: "user".into(),
            },
            ed25519_seed: STANDARD.encode(keys.ed25519_seed()),
            certificate_chain: String::new(),
            expires_at: 0,
            refresh_at: 0,
            max_tier: 0,
            node: SelectedNode {
                metadata: Node {
                    id: "nl-1".into(),
                    name: "NL-FREE#1".into(),
                    country: "NL".into(),
                    city: "Amsterdam".into(),
                    load: 10,
                    tcp_endpoint: None,
                },
                state: Some(String::new()),
                domain: "agent.example.invalid".into(),
                endpoint: nodes::Endpoint {
                    host: "8.8.8.8".into(),
                    port: 443,
                },
                tcp_endpoint: None,
                tls_endpoint: None,
                public_key: STANDARD.encode([7u8; 32]),
                label: None,
            },
            server_id: None,
            server_catalog: vec![
                Node {
                    id: "nl-1".into(),
                    name: "NL-FREE#1".into(),
                    country: "NL".into(),
                    city: "Amsterdam".into(),
                    load: 10,
                    tcp_endpoint: None,
                },
                Node {
                    id: "de-1".into(),
                    name: "DE-FREE#2".into(),
                    country: "DE".into(),
                    city: "Frankfurt".into(),
                    load: 20,
                    tcp_endpoint: None,
                },
            ],
            tunnel_seed: None,
            key_recovery_at: 0,
            created_at: 0,
        };
        store.upsert_account(record).unwrap();
        let (all, total) = list_servers(&store, "acc", None, 0, 10).unwrap();
        assert_eq!(total, 2);
        assert_eq!(all.len(), 2);
        let (de, total) = list_servers(&store, "acc", Some("frankfurt"), 0, 10).unwrap();
        assert_eq!(total, 1);
        assert_eq!(de[0].id, "de-1");
        let chosen = choose_server(&store, "acc", Some("de-1")).unwrap();
        assert_eq!(chosen.server_id.as_deref(), Some("de-1"));
        assert!(choose_server(&store, "acc", Some("missing")).is_err());
        let automatic = choose_server(&store, "acc", None).unwrap();
        assert_eq!(automatic.server_id, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn saved_node_reuse_requires_matching_server_and_catalog() {
        let keys = KeyMaterial::generate().unwrap();
        let node = Node {
            id: "nl-1".into(),
            name: "NL-FREE#1".into(),
            country: "NL".into(),
            city: "Amsterdam".into(),
            load: 10,
            tcp_endpoint: None,
        };
        let record = AccountRecord {
            id: "acc".into(),
            name: "Test".into(),
            identity: "guest".into(),
            api_identity: ClientConfig::synthetic_android().identity,
            session: crate::store::SessionSecrets {
                uid: "uid".into(),
                access_token: "access".into(),
                refresh_token: "refresh".into(),
                user_id: "user".into(),
            },
            ed25519_seed: STANDARD.encode(keys.ed25519_seed()),
            certificate_chain: String::new(),
            expires_at: 0,
            refresh_at: 0,
            max_tier: 0,
            node: SelectedNode {
                metadata: node.clone(),
                state: Some(String::new()),
                domain: "agent.example.invalid".into(),
                endpoint: nodes::Endpoint {
                    host: "8.8.8.8".into(),
                    port: 443,
                },
                tcp_endpoint: None,
                tls_endpoint: None,
                public_key: STANDARD.encode([7u8; 32]),
                label: None,
            },
            server_id: None,
            server_catalog: vec![node],
            tunnel_seed: None,
            key_recovery_at: 0,
            created_at: 0,
        };
        assert!(saved_node_reusable(&record, None));
        assert!(saved_node_reusable(&record, Some("nl-1")));
        assert!(!saved_node_reusable(&record, Some("de-1")));
        let mut other_server = record.clone();
        other_server.server_id = Some("de-1".into());
        assert!(!saved_node_reusable(&other_server, None));
        let mut empty_catalog = record.clone();
        empty_catalog.server_catalog.clear();
        assert!(!saved_node_reusable(&empty_catalog, None));
    }
}
