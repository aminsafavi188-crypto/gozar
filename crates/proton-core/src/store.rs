//! Persistent Proton account/session store (JSON file, 0600 on Unix).

use crate::auth::KeyMaterial;
use crate::client::ApiIdentity;
use crate::nodes::{Node, SelectedNode};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionSecrets {
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
    #[serde(default)]
    pub user_id: String,
}

impl fmt::Debug for SessionSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionSecrets([redacted])")
    }
}

impl SessionSecrets {
    pub fn validate(&self) -> Result<(), String> {
        for value in [&self.uid, &self.access_token, &self.refresh_token] {
            if value.is_empty()
                || value.len() > 8192
                || !value.is_ascii()
                || value.bytes().any(|v| !(33..=126).contains(&v))
            {
                return Err("invalid_session".into());
            }
        }
        if !self.user_id.is_empty()
            && (self.user_id.len() > 8192
                || !self.user_id.is_ascii()
                || self.user_id.bytes().any(|v| !(33..=126).contains(&v)))
        {
            return Err("invalid_session".into());
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub id: String,
    pub name: String,
    /// "guest" or "login"
    pub identity: String,
    pub api_identity: ApiIdentity,
    pub session: SessionSecrets,
    /// Base64-encoded 32-byte Ed25519 seed bound to the saved profile.
    pub ed25519_seed: String,
    #[serde(default)]
    pub certificate_chain: String,
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default)]
    pub refresh_at: i64,
    pub max_tier: u32,
    pub node: SelectedNode,
    /// None = automatic selection at connect time.
    #[serde(default)]
    pub server_id: Option<String>,
    #[serde(default)]
    pub server_catalog: Vec<Node>,
    /// Base64-encoded 32-byte recovered tunnel seed after a key recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_seed: Option<String>,
    #[serde(default)]
    pub key_recovery_at: i64,
    #[serde(default)]
    pub created_at: i64,
}

impl fmt::Debug for AccountRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountRecord")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("identity", &self.identity)
            .field("country", &self.node.metadata.country)
            .finish_non_exhaustive()
    }
}

/// Cached Proton logical-server directory response, keyed per saved account.
/// Keeps slow TCP-over-TCP chains (e.g. sing-box Trojan -> Proton) from
/// re-downloading the multi-megabyte directory on every connect.
#[derive(Clone, Serialize, Deserialize)]
pub struct DirectoryCache {
    #[serde(default)]
    pub last_modified: Option<String>,
    pub fetched_at: i64,
    pub directory: serde_json::Value,
}

#[derive(Clone, Debug, Serialize)]
pub struct AccountSummary {
    pub id: String,
    pub name: String,
    pub identity: String,
    pub node_name: String,
    pub node_id: String,
    pub country: String,
    pub city: String,
    pub expires_at: i64,
    pub needs_login: bool,
    pub server_id: Option<String>,
    pub server_count: usize,
    pub max_tier: u32,
}

impl AccountRecord {
    pub fn seed_bytes_b64(&self) -> Result<[u8; 32], String> {
        decode_seed(&self.ed25519_seed)
    }

    pub fn tunnel_seed_bytes(&self) -> Result<[u8; 32], String> {
        match &self.tunnel_seed {
            Some(seed) => decode_seed(seed),
            None => self.seed_bytes_b64(),
        }
    }

    pub fn key_material(&self) -> Result<KeyMaterial, String> {
        let seed = self.tunnel_seed_bytes()?;
        KeyMaterial::from_seed(seed).map_err(|e| e.to_string())
    }

    pub fn set_tunnel_seed(&mut self, keys: &KeyMaterial) {
        self.tunnel_seed = Some(STANDARD.encode(keys.ed25519_seed()));
    }

    pub fn selected_server_id(&self) -> Option<&str> {
        self.server_id.as_deref()
    }

    pub fn selected_node_name(&self) -> String {
        if let Some(id) = self.selected_server_id() {
            if let Some(node) = self.server_catalog.iter().find(|n| n.id == id) {
                return node.name.clone();
            }
            return self.node.metadata.name.clone();
        }
        // Automatic: show the current resolved node.
        self.node.metadata.name.clone()
    }

    pub fn summary(&self) -> AccountSummary {
        AccountSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            identity: self.identity.clone(),
            node_name: self.selected_node_name(),
            node_id: self.node.metadata.id.clone(),
            country: self.node.metadata.country.clone(),
            city: self.node.metadata.city.clone(),
            expires_at: self.expires_at,
            needs_login: false,
            server_id: self.server_id.clone(),
            server_count: self.server_catalog.len(),
            max_tier: self.max_tier,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty() || self.id.len() > 128 {
            return Err("invalid_record".into());
        }
        if self.name.is_empty() || self.name.chars().count() > 64 || self.name.chars().any(char::is_control) {
            return Err("invalid_record".into());
        }
        if !matches!(self.identity.as_str(), "guest" | "login") {
            return Err("invalid_record".into());
        }
        self.api_identity.validate()?;
        self.session.validate()?;
        self.node.validate()?;
        let _ = self.seed_bytes_b64()?;
        if self.tunnel_seed.is_some() {
            let _ = self.tunnel_seed_bytes()?;
        }
        if self.server_id.as_ref().is_some_and(|id| {
            id.is_empty()
                || id.len() > 256
                || !id.is_ascii()
                || id.chars().any(char::is_control)
        }) {
            return Err("invalid_record".into());
        }
        for node in &self.server_catalog {
            node.validate()?;
        }
        Ok(())
    }
}

pub fn decode_seed(value: &str) -> Result<[u8; 32], String> {
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| "invalid_saved_key".to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "invalid_saved_key".to_string())?;
    Ok(arr)
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn resolve_data_dir(cli_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = cli_dir {
        return dir.to_path_buf();
    }
    if let Ok(dir) = std::env::var("PROTON_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Ok(base) = std::env::var("MULTIVPN_DATA_DIR") {
        if !base.trim().is_empty() {
            return PathBuf::from(base).join("proton");
        }
    }
    std::env::temp_dir().join("gozar").join("proton")
}

#[derive(Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn accounts_path(&self) -> PathBuf {
        self.dir.join("accounts.json")
    }

    pub fn ensure_dir(&self) -> Result<(), String> {
        fs::create_dir_all(&self.dir).map_err(|e| format!("cannot create proton data dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    pub fn load_accounts(&self) -> Result<Vec<AccountRecord>, String> {
        let path = self.accounts_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path).map_err(|e| format!("cannot read account store: {e}"))?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        let accounts: Vec<AccountRecord> =
            serde_json::from_str(&raw).map_err(|_| "invalid_account_store".to_string())?;
        Ok(accounts)
    }

    pub fn save_accounts(&self, accounts: &[AccountRecord]) -> Result<(), String> {
        self.ensure_dir()?;
        for account in accounts {
            account.validate()?;
        }
        let path = self.accounts_path();
        let tmp = self.dir.join(format!(".accounts-{}.tmp", uuid::Uuid::new_v4()));
        let text = serde_json::to_string_pretty(accounts)
            .map_err(|e| format!("cannot encode account store: {e}"))?;
        fs::write(&tmp, text).map_err(|e| format!("cannot write account store: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("cannot chmod account store: {e}"))?;
        }
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("cannot replace account store: {e}"));
        }
        Ok(())
    }

    pub fn get_account(&self, id: &str) -> Result<Option<AccountRecord>, String> {
        Ok(self
            .load_accounts()?
            .into_iter()
            .find(|a| a.id == id))
    }

    pub fn upsert_account(&self, record: AccountRecord) -> Result<AccountRecord, String> {
        record.validate()?;
        let mut accounts = self.load_accounts()?;
        if let Some(existing) = accounts.iter_mut().find(|a| a.id == record.id) {
            *existing = record.clone();
        } else {
            accounts.push(record.clone());
        }
        self.save_accounts(&accounts)?;
        Ok(record)
    }

    pub fn delete_account(&self, id: &str) -> Result<(), String> {
        let mut accounts = self.load_accounts()?;
        let before = accounts.len();
        accounts.retain(|a| a.id != id);
        if accounts.len() == before {
            return Err("account_not_found".into());
        }
        let saved = self.save_accounts(&accounts);
        if saved.is_ok() {
            self.remove_directory_cache(id);
        }
        saved
    }

    fn cache_dir(&self) -> PathBuf {
        self.dir.join("cache")
    }

    fn directory_cache_path(&self, account_id: &str) -> Option<PathBuf> {
        if account_id.is_empty()
            || account_id.len() > 128
            || !account_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        Some(self.cache_dir().join(format!("directory-{account_id}.json")))
    }

    pub fn load_directory_cache(&self, account_id: &str) -> Option<DirectoryCache> {
        let path = self.directory_cache_path(account_id)?;
        let raw = fs::read(&path).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    pub fn save_directory_cache(
        &self,
        account_id: &str,
        cache: &DirectoryCache,
    ) -> Result<(), String> {
        let Some(path) = self.directory_cache_path(account_id) else {
            return Ok(());
        };
        let cache_dir = self.cache_dir();
        fs::create_dir_all(&cache_dir)
            .map_err(|e| format!("cannot create directory cache dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o700));
        }
        let tmp = cache_dir.join(format!(".directory-{}.tmp", uuid::Uuid::new_v4()));
        let bytes = serde_json::to_vec(cache)
            .map_err(|e| format!("cannot encode directory cache: {e}"))?;
        fs::write(&tmp, bytes).map_err(|e| format!("cannot write directory cache: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("cannot replace directory cache: {e}"));
        }
        Ok(())
    }

    pub fn remove_directory_cache(&self, account_id: &str) {
        if let Some(path) = self.directory_cache_path(account_id) {
            let _ = fs::remove_file(path);
        }
    }

    pub fn find_by_user_id(&self, user_id: &str) -> Result<Option<AccountRecord>, String> {
        if user_id.is_empty() {
            return Ok(None);
        }
        Ok(self
            .load_accounts()?
            .into_iter()
            .find(|a| a.session.user_id == user_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nodes::{Endpoint, Node};
    use crate::client::ClientConfig;

    fn sample_record() -> AccountRecord {
        let cfg = ClientConfig::synthetic_android();
        let keys = KeyMaterial::generate().unwrap();
        AccountRecord {
            id: "acc-1".into(),
            name: "Proton guest".into(),
            identity: "guest".into(),
            api_identity: cfg.identity,
            session: SessionSecrets {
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
                    id: "logical".into(),
                    name: "NL-1".into(),
                    country: "NL".into(),
                    city: "Amsterdam".into(),
                    load: 10,
                    tcp_endpoint: None,
                },
                state: Some("".into()),
                domain: "agent.example.invalid".into(),
                endpoint: Endpoint {
                    host: "8.8.8.8".into(),
                    port: 443,
                },
                tcp_endpoint: None,
                tls_endpoint: None,
                public_key: STANDARD.encode([7u8; 32]),
                label: None,
            },
            server_id: None,
            server_catalog: vec![],
            tunnel_seed: None,
            key_recovery_at: 0,
            created_at: now_unix(),
        }
    }

    #[test]
    fn account_store_roundtrip_and_deletes() {
        let dir = std::env::temp_dir().join(format!("proton-store-test-{}", uuid::Uuid::new_v4()));
        let store = Store::new(dir.clone());
        let record = sample_record();
        store.upsert_account(record.clone()).unwrap();
        assert_eq!(store.load_accounts().unwrap().len(), 1);
        assert!(store.get_account("acc-1").unwrap().is_some());
        store.delete_account("acc-1").unwrap();
        assert!(store.load_accounts().unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_cache_roundtrip_and_rejects_unsafe_ids() {
        let dir = std::env::temp_dir().join(format!("proton-store-test-{}", uuid::Uuid::new_v4()));
        let store = Store::new(dir.clone());
        let cache = DirectoryCache {
            last_modified: Some("Sun, 27 Dec 2026 18:00:00 GMT".into()),
            fetched_at: 1234,
            directory: serde_json::json!({"LogicalServers": []}),
        };
        store.save_directory_cache("proton-acc-1", &cache).unwrap();
        let loaded = store.load_directory_cache("proton-acc-1").unwrap();
        assert_eq!(loaded.fetched_at, 1234);
        assert_eq!(loaded.last_modified.as_deref(), Some("Sun, 27 Dec 2026 18:00:00 GMT"));
        assert!(loaded.directory.get("LogicalServers").is_some());
        store.save_directory_cache("../escape", &cache).unwrap();
        assert!(store.load_directory_cache("../escape").is_none());
        store.remove_directory_cache("proton-acc-1");
        assert!(store.load_directory_cache("proton-acc-1").is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
