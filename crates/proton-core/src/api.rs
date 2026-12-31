//! Proton HTTPS API client with optional SOCKS5 upstream (for TCP underlays)
//! and common error/session handling.

use crate::client::{ApiIdentity, ClientConfig};
use crate::store::SessionSecrets;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Method;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

pub const DEFAULT_API_ORIGIN: &str = "https://vpn-api.proton.me";
pub const DIRECTORY_PATH: &str =
    "/vpn/v2/logicals?WithEntriesForProtocols=WireGuardUDP,WireGuardTCP,WireGuardTLS&WithState=true";
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ApiError {
    pub reason: String,
    pub code: Option<u32>,
    pub status: Option<u16>,
    pub hv_token: Option<String>,
    pub hv_methods: Vec<String>,
}

impl ApiError {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            code: None,
            status: None,
            hv_token: None,
            hv_methods: Vec::new(),
        }
    }

    pub fn api(reason: impl Into<String>, code: u32, status: u16) -> Self {
        Self {
            reason: reason.into(),
            code: Some(code),
            status: Some(status),
            hv_token: None,
            hv_methods: Vec::new(),
        }
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }

    pub fn is_verification_required(&self) -> bool {
        self.reason == "verification_required"
    }
}

#[derive(Debug)]
pub struct ApiAnswer {
    pub status: u16,
    pub value: Option<Value>,
    pub last_modified: Option<String>,
}

pub struct ApiClient {
    http: reqwest::Client,
    pub origin: String,
    pub config: ClientConfig,
    pub session: SessionSecrets,
    pub upstream: Option<String>,
}

impl ApiClient {
    // ring is used as the TLS provider so Android cross-builds don't need CMake/NASM for aws-lc-rs.
    #[allow(deprecated)]
    pub fn new(
        origin: Option<&str>,
        upstream: Option<&str>,
        config: ClientConfig,
    ) -> Result<Self, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("rustls config: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut builder = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .connect_timeout(Duration::from_secs(20))
            // Total deadline per request. Directory downloads over slow
            // TCP underlays (e.g. CF-worker Trojan -> Proton) can take a
            // while, so keep a generous cap and detect stalls per-read.
            .timeout(Duration::from_secs(200))
            .read_timeout(Duration::from_secs(45))
            .http2_adaptive_window(true);
        let upstream = upstream
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(proxy) = &upstream {
            let url = normalize_proxy_url(proxy);
            let p = reqwest::Proxy::all(&url)
                .map_err(|e| format!("invalid upstream proxy URL ({url}): {e}"))?;
            builder = builder.proxy(p);
        }
        let http = builder
            .build()
            .map_err(|e| format!("http client build failed: {e}"))?;
        Ok(Self {
            http,
            origin: origin
                .unwrap_or(DEFAULT_API_ORIGIN)
                .trim_end_matches('/')
                .to_string(),
            config,
            session: SessionSecrets::default(),
            upstream,
        })
    }

    pub fn accept_session(&mut self, response: &Value) -> Result<(), ApiError> {
        let uid = token(response.get("UID"))?;
        let access_token = token(response.get("AccessToken"))?;
        self.session.uid = uid;
        self.session.access_token = access_token;
        self.session.refresh_token = token(response.get("RefreshToken"))?;
        self.session.user_id = response
            .get("UserID")
            .map(|v| token(Some(v)))
            .transpose()?
            .unwrap_or_default();
        Ok(())
    }

    pub async fn anonymous_session(&mut self) -> Result<(), ApiError> {
        if !self.session.user_id.is_empty() {
            return Err(ApiError::new("unexpected_authenticated_session"));
        }
        let payload = self.config.payload(false);
        let answer = self
            .call_method(Method::POST, "/auth/v4/sessions", Some(&payload), None, None, false)
            .await?;
        let value = answer
            .value
            .ok_or_else(|| ApiError::new("invalid_api_response"))?;
        self.accept_session(&value)?;
        if !self.session.user_id.is_empty() {
            return Err(ApiError::new("unexpected_authenticated_session"));
        }
        Ok(())
    }

    pub async fn refresh_session(&mut self) -> Result<(), ApiError> {
        if self.session.uid.is_empty() || self.session.refresh_token.is_empty() {
            return Err(ApiError::new("reauthentication_required"));
        }
        let body = json!({
            "UID": self.session.uid,
            "RefreshToken": self.session.refresh_token,
            "ResponseType": "token",
            "GrantType": "refresh_token",
            "RedirectURI": "http://protonmail.ch"
        });
        let answer = self
            .call_method(Method::POST, "/auth/v4/refresh", Some(&body), None, None, false)
            .await?;
        let value = answer
            .value
            .ok_or_else(|| ApiError::new("invalid_api_response"))?;
        let expected_user = self.session.user_id.clone();
        self.accept_session(&value)?;
        if !self.session.user_id.is_empty() && self.session.user_id != expected_user {
            return Err(ApiError::new("protected_user_mismatch"));
        }
        self.session.user_id = expected_user;
        Ok(())
    }

    pub async fn revoke_session(&mut self) -> bool {
        if self.session.uid.is_empty() || self.session.access_token.is_empty() {
            return false;
        }
        let result = self
            .send_raw(Method::DELETE, "/auth/v4", None, None, None)
            .await;
        match result {
            Ok((status, value, _)) => {
                (200..300).contains(&status)
                    && value.get("Code").and_then(Value::as_u64) == Some(1000)
            }
            Err(_) => false,
        }
    }

    pub async fn request(
        &mut self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        validator: Option<&str>,
        hv: Option<(&str, &str)>,
    ) -> Result<ApiAnswer, ApiError> {
        self.call_method(method, path, body, validator, hv, true).await
    }

    async fn call_method(
        &mut self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        validator: Option<&str>,
        hv: Option<(&str, &str)>,
        allow_401_recovery: bool,
    ) -> Result<ApiAnswer, ApiError> {
        if !path.starts_with('/') || path.starts_with("//") || path.contains(['\r', '\n', '#']) {
            return Err(ApiError::new("invalid_api_request"));
        }
        let first = self.send_and_parse(method.clone(), path, body, validator, hv).await;
        match first {
            Err(err)
                if allow_401_recovery
                    && err.status == Some(401)
                    && err.code != Some(8002) =>
            {
                if self.session.uid.is_empty() {
                    Box::pin(self.anonymous_session()).await?;
                } else {
                    Box::pin(self.refresh_session()).await?;
                }
                self.send_and_parse(method, path, body, validator, hv).await
            }
            other => other,
        }
    }

    async fn send_and_parse(
        &mut self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        validator: Option<&str>,
        hv: Option<(&str, &str)>,
    ) -> Result<ApiAnswer, ApiError> {
        let mut attempts = 0;
        loop {
            let (status, data, last_modified) = match self
                .send_raw(method.clone(), path, body, validator, hv)
                .await
            {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            if status == 429
                && method == Method::GET
                && hv.is_none()
                && attempts == 0
            {
                // Retry once after a short server-directed delay is handled by reqwest? Keep
                // bounded: sleep 1s and retry.
                attempts += 1;
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            if status == 304 {
                if method != Method::GET || validator.is_none() {
                    return Err(ApiError::new("invalid_api_response"));
                }
                return Ok(ApiAnswer {
                    status,
                    value: None,
                    last_modified,
                });
            }
            let code = data.get("Code").and_then(Value::as_u64);
            if code == Some(9001) && hv.is_none() {
                return Err(parse_hv_challenge(&data, status));
            }
            if code == Some(12087) {
                return Err(ApiError::api("human_verification_invalid", 12087, status));
            }
            let code_u32 = code.and_then(|v| u32::try_from(v).ok());
            if !(200..300).contains(&status) || code != Some(1000) {
                let reason = match code_u32 {
                    Some(9001) => "verification_required",
                    Some(9002) => "device_verification_required",
                    Some(8002) => "invalid_credentials",
                    Some(8004) => "session_not_allowed",
                    Some(10200) => "credentialless_disabled",
                    Some(12087) => "human_verification_invalid",
                    Some(429) => "rate_limited",
                    _ if status == 429 => "rate_limited",
                    _ => "api_rejected",
                };
                let mut err = ApiError::api(reason, code_u32.unwrap_or(0), status);
                err.code = code_u32;
                return Err(err);
            }
            return Ok(ApiAnswer {
                status,
                value: Some(data),
                last_modified,
            });
        }
    }

    async fn send_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        validator: Option<&str>,
        hv: Option<(&str, &str)>,
    ) -> Result<(u16, Value, Option<String>), ApiError> {
        let url = format!("{}{}", self.origin, path);
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("accept"),
            HeaderValue::from_static("application/vnd.protonmail.v1+json"),
        );
        headers.insert(
            HeaderName::from_static("x-pm-appversion"),
            HeaderValue::from_str(&self.config.identity.app_version)
                .map_err(|_| ApiError::new("invalid_client_context"))?,
        );
        headers.insert(
            reqwest::header::USER_AGENT,
            HeaderValue::from_str(&self.config.identity.user_agent)
                .map_err(|_| ApiError::new("invalid_client_context"))?,
        );
        if let Some(validator) = validator {
            headers.insert(
                HeaderName::from_static("if-modified-since"),
                HeaderValue::from_str(validator).map_err(|_| ApiError::new("invalid_api_request"))?,
            );
        }
        if !matches!(method, Method::GET | Method::DELETE) {
            headers.insert(
                reqwest::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
        }
        if !self.config.identity.locale.is_empty() {
            headers.insert(
                HeaderName::from_static("x-pm-locale"),
                HeaderValue::from_str(&self.config.identity.locale)
                    .map_err(|_| ApiError::new("invalid_client_context"))?,
            );
        }
        if !self.session.uid.is_empty() {
            headers.insert(
                HeaderName::from_static("x-pm-uid"),
                HeaderValue::from_str(&self.session.uid)
                    .map_err(|_| ApiError::new("invalid_session"))?,
            );
            let bearer = format!("Bearer {}", self.session.access_token);
            headers.insert(
                reqwest::header::AUTHORIZATION,
                HeaderValue::from_str(&bearer).map_err(|_| ApiError::new("invalid_session"))?,
            );
        }
        if let Some((token, kind)) = hv {
            headers.insert(
                HeaderName::from_static("x-pm-human-verification-token"),
                HeaderValue::from_str(token).map_err(|_| ApiError::new("invalid_verification"))?,
            );
            headers.insert(
                HeaderName::from_static("x-pm-human-verification-token-type"),
                HeaderValue::from_str(kind).map_err(|_| ApiError::new("invalid_verification"))?,
            );
        }
        let mut req = self.http.request(method.clone(), &url).headers(headers);
        if let Some(body) = body {
            if !matches!(method, Method::GET | Method::DELETE) {
                req = req.json(body);
            }
        }
        let started = std::time::Instant::now();
        crate::debug_log(format!(
            "api {method} {path} start (proxy={})",
            if self.upstream.is_some() { "on" } else { "off" }
        ));
        let mut response = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let err = map_reqwest_error(e);
                crate::debug_log(format!(
                    "api {method} {path} send failed after {:?}: {}",
                    started.elapsed(),
                    err.reason
                ));
                return Err(err);
            }
        };
        let status = response.status().as_u16();
        crate::debug_log(format!(
            "api {method} {path} status={status} after {:?}",
            started.elapsed()
        ));
        let last_modified = response
            .headers()
            .get("last-modified")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut bytes = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                        return Err(ApiError::new("api_size_limit"));
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => {
                    let err = map_reqwest_error(e);
                    crate::debug_log(format!(
                        "api {method} {path} body failed after {:?} ({} bytes received): {}",
                        started.elapsed(),
                        bytes.len(),
                        err.reason
                    ));
                    return Err(err);
                }
            }
        }
        crate::debug_log(format!(
            "api {method} {path} body {} bytes after {:?}",
            bytes.len(),
            started.elapsed()
        ));
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|_| ApiError::new("invalid_api_response"))?;
        if !value.is_object() {
            return Err(ApiError::new("invalid_api_response"));
        }
        Ok((status, value, last_modified))
    }
}

fn normalize_proxy_url(url: &str) -> String {
    let trimmed = url.trim();
    if let Some(rest) = trimmed.strip_prefix("socks5://") {
        format!("socks5h://{rest}")
    } else if trimmed.starts_with("socks5h://") {
        trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix("socks://") {
        format!("socks5h://{rest}")
    } else {
        trimmed.to_string()
    }
}

fn map_reqwest_error(err: reqwest::Error) -> ApiError {
    if err.is_timeout() {
        ApiError::new("api_timeout")
    } else if err.is_connect() {
        ApiError::new("api_connect_failed")
    } else {
        ApiError::new("api_transport_failed")
    }
}

fn token(value: Option<&Value>) -> Result<String, ApiError> {
    value
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 8192 && s.bytes().all(|b| (33..=126).contains(&b)))
        .map(str::to_string)
        .ok_or_else(|| ApiError::new("invalid_api_response"))
}

fn parse_hv_challenge(data: &Value, status: u16) -> ApiError {
    let Some(details) = data.get("Details") else {
        return ApiError::api("invalid_verification_challenge", 9001, status);
    };
    let Some(challenge_token) = details
        .get("HumanVerificationToken")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 8192 && s.bytes().all(|b| (33..=126).contains(&b)))
    else {
        return ApiError::api("invalid_verification_challenge", 9001, status);
    };
    let Some(methods_arr) = details
        .get("HumanVerificationMethods")
        .and_then(Value::as_array)
        .filter(|v| !v.is_empty() && v.len() <= 16)
    else {
        return ApiError::api("invalid_verification_challenge", 9001, status);
    };
    let mut methods = Vec::new();
    for item in methods_arr {
        let Some(method) = item.as_str().filter(|s| {
            !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric())
        }) else {
            return ApiError::api("invalid_verification_challenge", 9001, status);
        };
        methods.push(method.to_string());
    }
    if !methods.iter().any(|m| matches!(m.as_str(), "captcha" | "sms" | "email")) {
        return ApiError::api("unsupported_verification_method", 9001, status);
    }
    ApiError {
        reason: "verification_required".into(),
        code: Some(9001),
        status: Some(status),
        hv_token: Some(challenge_token.to_string()),
        hv_methods: methods,
    }
}

/// Build the official Proton human-verification URL and handoff metadata for
/// the Android WebView window.
pub fn verification_handoff(challenge_token: &str, methods: &[String]) -> Value {
    let url = format!(
        "https://verify.proton.me?embed=true&token={}&methods={}&theme=2&vpn=true",
        percent_encode(challenge_token),
        percent_encode(&methods.join(","))
    );
    let digest: String = {
        use sha2::{Digest, Sha256};
        Sha256::digest(challenge_token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let expires_at = crate::store::now_unix() * 1000 + 300_000;
    json!({
        "url": url,
        "expires_at": expires_at,
        "methods": methods,
        "challenge_sha256": digest,
        "version": 1,
    })
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Validate identity fields before saving a session.
pub fn validate_identity(identity: &ApiIdentity) -> Result<(), ApiError> {
    identity.validate().map_err(ApiError::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_urls_use_remote_dns() {
        assert_eq!(normalize_proxy_url("socks5://127.0.0.1:1080"), "socks5h://127.0.0.1:1080");
        assert_eq!(normalize_proxy_url("socks5h://127.0.0.1:1080"), "socks5h://127.0.0.1:1080");
    }

    #[test]
    fn verification_handoff_encodes_token_and_digest() {
        let handoff = verification_handoff("abc+123", &["captcha".into()]);
        assert!(handoff["url"].as_str().unwrap().contains("token=abc%2B123"));
        assert_eq!(handoff["methods"][0], "captcha");
        assert_eq!(handoff["challenge_sha256"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn parses_9001_human_verification_details() {
        let data = json!({
            "Code": 9001,
            "Details": {
                "HumanVerificationToken": "tok_123",
                "HumanVerificationMethods": ["captcha", "email"]
            }
        });
        let err = parse_hv_challenge(&data, 422);
        assert_eq!(err.reason, "verification_required");
        assert_eq!(err.hv_token.as_deref(), Some("tok_123"));
        assert_eq!(err.hv_methods, vec!["captcha", "email"]);
    }
}
