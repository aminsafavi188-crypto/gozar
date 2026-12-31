//! Saved Aether configurations ("profiles").
//!
//! Aether exposes a very large flag surface (protocol, transport, scan mode,
//! obfuscation, peers, TLS fingerprint, Zero Trust, routing, ...). Each saved
//! profile maps one-to-one onto a set of CLI flags, so users can keep e.g. a
//! `MASQUE over HTTP/2` profile next to a `WireGuard + gfw` one and switch
//! between them.
//!
//! Profiles are persisted as JSON in `$MULTIVPN_DATA_DIR/aether-profiles.json`.
//! Every profile also owns an identity directory under
//! `$MULTIVPN_DATA_DIR/aether/<id>/`, so separate profiles register separate
//! WARP identities instead of sharing a single key file.

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

fn de_string_or_u64<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringOrNum;

    impl<'de> de::Visitor<'de> for StringOrNum {
        type Value = String;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a string or non-negative integer")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
            Ok(v.to_string())
        }

        fn visit_string<E: de::Error>(self, v: String) -> Result<String, E> {
            Ok(v)
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<String, E> {
            Ok(if v == 0 { String::new() } else { v.to_string() })
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<String, E> {
            Ok(if v <= 0 { String::new() } else { v.to_string() })
        }

        fn visit_none<E: de::Error>(self) -> Result<String, E> {
            Ok(String::new())
        }

        fn visit_unit<E: de::Error>(self) -> Result<String, E> {
            Ok(String::new())
        }
    }

    deserializer.deserialize_any(StringOrNum)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AetherProfile {
    pub id: String,
    pub name: String,

    // ---- protocol / transport -------------------------------------------
    /// masque | wg | gool | gool-classic | mim
    pub protocol: String,
    /// h3 | h2 (MASQUE transport)
    pub transport: String,
    /// smart | turbo | balanced | thorough | verified | ironclad
    pub scan: String,
    /// Enable smart pre-probe (SNI + endpoint + fragmentation) and multi-protocol cascade fallback.
    pub smart_fallback: bool,
    /// off | light | firewall | balanced | gfw | aggressive
    pub noize: String,
    /// v4 | v6 | both
    pub ip: String,
    pub quick_reconnect: bool,

    // ---- peers -----------------------------------------------------------
    pub peer: String,
    pub wg_peer: String,
    pub h2_peer: String,
    pub gool_peer: String,
    pub nat64: String,
    pub wiw_outer: String,
    pub wiw_inner: String,
    pub mim_outer: String,
    pub mim_inner: String,

    // ---- local proxy / connection ---------------------------------------
    pub bind: String,
    pub http_proxy: String,
    pub upstream: String,
    /// Android SNI Spoof / Dial Mode value for the bundled Xray sidecar
    /// (e.g. `Decoy222.auto.chatgpt.com`). Aether itself has no such CLI flag;
    /// it is applied as a local `--upstream` SOCKS5 proxy on Android.
    pub dial_mode: String,
    pub mark: String,
    pub exit_loc: String,
    pub exit_loc_secs: u32,
    pub stats: bool,
    pub stats_secs: u32,
    pub keepalive: u32,
    pub no_profile_retry: bool,

    // ---- MASQUE internals ------------------------------------------------
    pub handshake_via: String,
    /// auto | stun | quic-v2 | off
    pub opener: String,
    pub no_quic_v2: bool,
    pub no_data_check: bool,
    pub validate_secs: u32,
    pub startup_secs: u32,
    pub reconnect_secs: u32,
    pub dns: String,
    pub fragment: bool,
    pub fragment_size: String,
    pub fragment_delay: String,
    pub masque_sni: String,

    // ---- TLS fingerprint -------------------------------------------------
    pub tls_verify: bool,
    pub insecure: bool,
    pub ech: String,
    pub ech_dns: String,
    pub ech_domain: String,
    pub tls_ciphers: String,
    pub tls13_ciphers: String,
    pub tls_groups: String,
    pub tls_key_shares: String,
    pub disable_grease: bool,
    pub enable_grease_sigalgs: bool,
    pub tls_sigalgs: String,
    pub tls_cert_compression: String,
    /// "" | new | old
    pub tls_alps: String,
    pub tls_trust_anchors: String,
    #[serde(deserialize_with = "de_string_or_u64")]
    pub tls_server_padding: String,
    pub enable_ech_grease: bool,
    pub disable_ocsp_stapling: bool,
    pub disable_sct: bool,
    pub disable_session_ticket: bool,
    pub disable_extension_permutation: bool,

    // ---- Zero Trust ------------------------------------------------------
    pub team: String,
    pub access_id: String,
    pub access_secret: String,
    pub access_email: String,
    pub access_token: String,
    pub gateway: bool,

    // ---- routing ---------------------------------------------------------
    pub route_block: String,
    pub route_direct: String,

    // ---- carriers --------------------------------------------------------
    /// "" | on | reverse | only
    pub psiphon: String,
    /// "" | on | reverse | only
    pub tor: String,
    pub psiphon_mode: String,
    pub psiphon_region: String,
    pub psiphon_config: String,
    pub psiphon_cdn_ips: String,
    pub psiphon_cdn_sni: String,
    pub psiphon_cdn_sets: String,
    pub psiphon_bind: String,
    pub psiphon_bin: String,
    pub psiphon_server_entries: String,
    pub tor_bridge: String,
    pub tor_pt: String,
    pub tor_pt_dir: String,
    pub tor_bridge_file: String,
    pub tor_relays: String,
    pub tor_relay_ports: String,
    pub tor_dir: String,
    pub native_lib_dir: String,
    pub routes_file: String,

    // ---- advanced --------------------------------------------------------
    pub perf: String,
    pub log_level: String,
    pub api_address: String,
    pub api_sni: String,
    pub api_host: String,
}

impl Default for AetherProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            protocol: "masque".into(),
            transport: "h3".into(),
            scan: "balanced".into(),
            smart_fallback: false,
            noize: String::new(),
            ip: "v4".into(),
            quick_reconnect: true,
            peer: String::new(),
            wg_peer: String::new(),
            h2_peer: String::new(),
            gool_peer: String::new(),
            nat64: String::new(),
            wiw_outer: String::new(),
            wiw_inner: String::new(),
            mim_outer: String::new(),
            mim_inner: String::new(),
            bind: "127.0.0.1:1819".into(),
            http_proxy: String::new(),
            upstream: String::new(),
            dial_mode: String::new(),
            mark: String::new(),
            exit_loc: String::new(),
            exit_loc_secs: 60,
            stats: false,
            stats_secs: 60,
            keepalive: 5,
            no_profile_retry: false,
            handshake_via: String::new(),
            opener: "auto".into(),
            no_quic_v2: false,
            no_data_check: false,
            validate_secs: 10,
            startup_secs: 30,
            reconnect_secs: 2,
            dns: String::new(),
            fragment: false,
            fragment_size: String::new(),
            fragment_delay: String::new(),
            masque_sni: String::new(),
            tls_verify: false,
            insecure: false,
            ech: String::new(),
            ech_dns: String::new(),
            ech_domain: String::new(),
            tls_ciphers: String::new(),
            tls13_ciphers: String::new(),
            tls_groups: String::new(),
            tls_key_shares: String::new(),
            disable_grease: false,
            enable_grease_sigalgs: false,
            tls_sigalgs: String::new(),
            tls_cert_compression: String::new(),
            tls_alps: String::new(),
            tls_trust_anchors: String::new(),
            tls_server_padding: String::new(),
            enable_ech_grease: false,
            disable_ocsp_stapling: false,
            disable_sct: false,
            disable_session_ticket: false,
            disable_extension_permutation: false,
            team: String::new(),
            access_id: String::new(),
            access_secret: String::new(),
            access_email: String::new(),
            access_token: String::new(),
            gateway: false,
            route_block: String::new(),
            route_direct: String::new(),
            psiphon: String::new(),
            tor: String::new(),
            psiphon_mode: String::new(),
            psiphon_region: String::new(),
            psiphon_config: String::new(),
            psiphon_cdn_ips: String::new(),
            psiphon_cdn_sni: String::new(),
            psiphon_cdn_sets: String::new(),
            psiphon_bind: String::new(),
            psiphon_bin: String::new(),
            psiphon_server_entries: String::new(),
            tor_bridge: String::new(),
            tor_pt: String::new(),
            tor_pt_dir: String::new(),
            tor_bridge_file: String::new(),
            tor_relays: String::new(),
            tor_relay_ports: String::new(),
            tor_dir: String::new(),
            native_lib_dir: String::new(),
            routes_file: String::new(),
            perf: String::new(),
            log_level: String::new(),
            api_address: String::new(),
            api_sni: String::new(),
            api_host: String::new(),
        }
    }
}

impl AetherProfile {
    /// Local SOCKS5 port the composer dials. `bind` may be `0.0.0.0:1819`.
    pub fn socks_port(&self) -> u16 {
        self.bind
            .rsplit(':')
            .next()
            .and_then(|p| p.trim().parse::<u16>().ok())
            .unwrap_or(1819)
    }

    /// Directory holding this profile's WARP identity files and logs.
    pub fn identity_dir(&self) -> PathBuf {
        data_dir().join(&self.id)
    }

    /// Full CLI argv for `aether` (without the binary itself).
    pub fn to_args(&self) -> Vec<String> {
        let mut b = Args::new();

        // Protocol
        match self.protocol.as_str() {
            "wg" | "wireguard" => b.p("--wg"),
            "gool" | "wg-over-masque" | "wg_over_masque" | "wiw" => b.p("--gool"),
            "gool-classic" => b.p("--gool-classic"),
            "mim" | "masque-in-masque" => b.p("--mim"),
            _ => b.p("--masque"),
        }
        match self.transport.as_str() {
            "h2" => b.p("--h2"),
            _ => b.p("--h3"),
        }
        // Scan (`smart` maps to `verified` when passed to the binary)
        match self.scan.as_str() {
            "turbo" => b.p("--turbo"),
            "thorough" => b.p("--thorough"),
            "verified" | "smart" => b.p("--verified"),
            "ironclad" => b.p("--ironclad"),
            _ => b.p("--balanced"),
        }
        // IP family
        match self.ip.as_str() {
            "v6" => b.p("-6"),
            "both" => b.p("--dual"),
            _ => b.p("-4"),
        }
        if self.quick_reconnect {
            b.p("--quick-reconnect");
        } else {
            b.p("--no-quick-reconnect");
        }
        b.o("--noize", &self.noize);

        // Peers
        b.o("--peer", &self.peer);
        b.o("--wg-peer", &self.wg_peer);
        b.o("--h2-peer", &self.h2_peer);
        b.o("--gool-peer", &self.gool_peer);
        b.o("--nat64", &self.nat64);
        b.o("--wiw-outer", &self.wiw_outer);
        b.o("--wiw-inner", &self.wiw_inner);
        b.o("--mim-outer", &self.mim_outer);
        b.o("--mim-inner", &self.mim_inner);

        // Local proxy
        b.o("--bind", &self.bind);
        b.o("--http-proxy", &self.http_proxy);
        b.o("--upstream", &self.upstream);
        b.o("--mark", &self.mark);
        b.o("--exit-loc", &self.exit_loc);
        if !self.exit_loc.is_empty() && self.exit_loc_secs > 0 {
            b.o("--exit-loc-secs", &self.exit_loc_secs.to_string());
        }
        if self.stats {
            b.p("--stats");
            if self.stats_secs > 0 {
                b.o("--stats-secs", &self.stats_secs.to_string());
            }
        }
        if matches!(
            self.protocol.as_str(),
            "wg" | "wireguard" | "gool" | "wg-over-masque" | "wg_over_masque" | "wiw" | "gool-classic"
        ) {
            if self.keepalive > 0 {
                b.o("--keepalive", &self.keepalive.to_string());
            }
            if self.no_profile_retry {
                b.p("--no-profile-retry");
            }
        }

        // MASQUE internals
        b.o("--handshake-via", &self.handshake_via);
        if !self.opener.is_empty() && self.opener != "auto" {
            b.o("--opener", &self.opener);
        }
        if self.no_quic_v2 {
            b.p("--no-quic-v2");
        }
        if self.no_data_check {
            b.p("--no-data-check");
        } else {
            if self.validate_secs > 0 {
                b.o("--validate-secs", &self.validate_secs.to_string());
            }
        }
        if self.startup_secs > 0 {
            b.o("--startup-secs", &self.startup_secs.to_string());
        }
        if self.reconnect_secs > 0 {
            b.o("--reconnect-secs", &self.reconnect_secs.to_string());
        }
        b.o("--dns", &self.dns);
        if self.fragment {
            b.p("--fragment");
            b.o("--fragment-size", &self.fragment_size);
            b.o("--fragment-delay", &self.fragment_delay);
        }
        b.o("--masque-sni", &self.masque_sni);

        // TLS
        if self.tls_verify {
            b.p("--tls-verify");
        }
        if self.insecure {
            b.p("--insecure");
        }
        b.o("--ech", &self.ech);
        b.o("--ech-dns", &self.ech_dns);
        b.o("--ech-domain", &self.ech_domain);
        b.o("--tls-ciphers", &self.tls_ciphers);
        b.o("--tls13-ciphers", &self.tls13_ciphers);
        b.o("--tls-groups", &self.tls_groups);
        b.o("--tls-key-shares", &self.tls_key_shares);
        if self.disable_grease {
            b.p("--disable-grease");
        }
        if self.enable_grease_sigalgs {
            b.p("--enable-grease-sigalgs");
        }
        b.o("--tls-sigalgs", &self.tls_sigalgs);
        b.o("--tls-cert-compression", &self.tls_cert_compression);
        b.o("--tls-alps", &self.tls_alps);
        b.o("--tls-trust-anchors", &self.tls_trust_anchors);
        b.o("--tls-server-padding", &self.tls_server_padding);
        if self.enable_ech_grease {
            b.p("--enable-ech-grease");
        }
        if self.disable_ocsp_stapling {
            b.p("--disable-ocsp-stapling");
        }
        if self.disable_sct {
            b.p("--disable-sct");
        }
        if self.disable_session_ticket {
            b.p("--disable-session-ticket");
        }
        if self.disable_extension_permutation {
            b.p("--disable-extension-permutation");
        }

        // Zero Trust
        b.o("--team", &self.team);
        b.o("--access-id", &self.access_id);
        b.o("--access-secret", &self.access_secret);
        b.o("--access-email", &self.access_email);
        b.o("--access-token", &self.access_token);
        if self.gateway {
            b.p("--gateway");
        }

        // Routing
        b.o("--route-block", &self.route_block);
        b.o("--route-direct", &self.route_direct);

        // Carriers
        match self.psiphon.as_str() {
            "on" => b.p("--psiphon"),
            "reverse" => b.p("--psiphon-reverse"),
            "only" => b.p("--psiphon-only"),
            _ => {}
        }
        match self.tor.as_str() {
            "on" => b.p("--tor"),
            "reverse" => b.p("--tor-reverse"),
            "only" => b.p("--tor-only"),
            _ => {}
        }
        b.o("--psiphon-mode", &self.psiphon_mode);
        b.o("--psiphon-region", &self.psiphon_region);
        b.o("--psiphon-config", &self.psiphon_config);
        b.o("--psiphon-cdn-ips", &self.psiphon_cdn_ips);
        b.o("--psiphon-cdn-sni", &self.psiphon_cdn_sni);
        b.o("--psiphon-cdn-sets", &self.psiphon_cdn_sets);
        b.o("--psiphon-bind", &self.psiphon_bind);
        b.o("--psiphon-bin", &self.psiphon_bin);
        b.o("--psiphon-server-entries", &self.psiphon_server_entries);
        // `--tor-bridge` may be repeated: accept `;` or newline separated.
        for bridge in self
            .tor_bridge
            .split([';', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            b.o("--tor-bridge", bridge);
        }
        b.o("--tor-pt", &self.tor_pt);
        b.o("--tor-pt-dir", &self.tor_pt_dir);
        b.o("--tor-bridge-file", &self.tor_bridge_file);
        b.o("--tor-relays", &self.tor_relays);
        b.o("--tor-relay-ports", &self.tor_relay_ports);
        b.o("--tor-dir", &self.tor_dir);
        b.o("--native-lib-dir", &self.native_lib_dir);
        b.o("--routes", &self.routes_file);

        // Advanced
        b.o("--perf", &self.perf);
        b.o("--log-level", &self.log_level);
        b.o("--api-address", &self.api_address);
        b.o("--api-sni", &self.api_sni);
        b.o("--api-host", &self.api_host);

        // Identity files: one set per profile so registrations never collide.
        let dir = self.identity_dir();
        let _ = std::fs::create_dir_all(&dir);
        b.o("--config", &dir.join("identity.toml").to_string_lossy());
        b.o(
            "--masque-config",
            &dir.join("identity-masque.toml").to_string_lossy(),
        );
        b.o("--wg-config", &dir.join("identity-wg.toml").to_string_lossy());

        b.0
    }
}

struct Args(Vec<String>);

impl Args {
    fn new() -> Self {
        Args(Vec::new())
    }
    fn p(&mut self, s: &str) {
        self.0.push(s.to_string());
    }
    fn o(&mut self, flag: &str, v: &str) {
        if !v.trim().is_empty() {
            self.0.push(flag.to_string());
            self.0.push(v.trim().to_string());
        }
    }
}

fn base_dir() -> PathBuf {
    crate::paths::base_dir()
}

fn data_dir() -> PathBuf {
    base_dir().join("aether")
}

pub fn store_path() -> PathBuf {
    base_dir().join("aether-profiles.json")
}

pub fn load_from(path: &Path) -> Vec<AetherProfile> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_else(|_| seeded()),
        Err(_) => seeded(),
    }
}

pub fn save_to(path: &Path, profiles: &[AetherProfile]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("aether dir: {e}"))?;
    }
    let text =
        serde_json::to_string_pretty(profiles).map_err(|e| format!("aether encode: {e}"))?;
    std::fs::write(path, text).map_err(|e| format!("aether write: {e}"))
}

pub fn load_store() -> Vec<AetherProfile> {
    let path = store_path();
    let mut profiles = if path.exists() {
        load_from(&path)
    } else {
        // Older builds kept the store in the temp dir: adopt it once.
        let legacy = crate::paths::legacy_dir().join("aether-profiles.json");
        let mut adopted = None;
        if legacy.exists() && legacy != path {
            let candidate = load_from(&legacy);
            let seeds = seeded();
            // Only adopt a legacy store that actually holds user-made profiles;
            // an untouched copy of the old starter set would hide the new seeds.
            let customized = candidate.len() != seeds.len()
                || candidate.iter().any(|p| !seeds.iter().any(|s| s.id == p.id));
            if customized {
                let _ = save_to(&path, &candidate);
                adopted = Some(candidate);
            }
        }
        adopted.unwrap_or_else(|| {
            let seed = seeded();
            let _ = save_to(&path, &seed);
            seed
        })
    };
    if ensure_builtin_presets(&mut profiles) {
        let _ = save_to(&path, &profiles);
    }
    profiles
}

fn presets_marker_path() -> std::path::PathBuf {
    crate::paths::base_dir().join("aether-presets-v1")
}

/// Merge the prebuilt Aether presets into an existing store once (upgrade
/// path), without touching user profiles or resurrecting presets the user
/// later deletes.
fn ensure_builtin_presets(profiles: &mut Vec<AetherProfile>) -> bool {
    let marker = presets_marker_path();
    if marker.exists() {
        return false;
    }
    let mut changed = false;
    for preset in builtin_presets() {
        if !profiles.iter().any(|p| p.id == preset.id) {
            profiles.push(preset);
            changed = true;
        }
    }
    let _ = std::fs::write(&marker, "1");
    changed
}

pub fn save_store(profiles: &[AetherProfile]) -> Result<(), String> {
    save_to(&store_path(), profiles)
}

/// Starter profiles covering the most common shapes.
pub fn seeded() -> Vec<AetherProfile> {
    let mut out = vec![
        AetherProfile {
            id: "smart-auto".into(),
            name: "Smart · هوشمند (Auto)".into(),
            protocol: "masque".into(),
            transport: "h3".into(),
            scan: "smart".into(),
            smart_fallback: true,
            noize: "firewall".into(),
            masque_sni: "chatgpt.com,openai.com,canva.com,udemy.com,npmjs.com,www.speedtest.net,cdnjs.cloudflare.com,speed.cloudflare.com"
                .into(),
            startup_secs: 20,
            validate_secs: 8,
            ..Default::default()
        },
        AetherProfile {
            id: "masque-h3".into(),
            name: "MASQUE · HTTP/3".into(),
            smart_fallback: true,
            masque_sni: "chatgpt.com,cdnjs.cloudflare.com,www.cloudflare.com".into(),
            ..Default::default()
        },
        AetherProfile {
            id: "masque-h2".into(),
            name: "MASQUE · HTTP/2".into(),
            transport: "h2".into(),
            ip: "both".into(),
            smart_fallback: true,
            fragment: true,
            masque_sni: "chatgpt.com,openai.com,canva.com,udemy.com,npmjs.com,www.speedtest.net,cdnjs.cloudflare.com,speed.cloudflare.com"
                .into(),
            peer: "162.159.198.54:443".into(),
            ..Default::default()
        },
        AetherProfile {
            id: "wg-gfw".into(),
            name: "WireGuard · gfw".into(),
            protocol: "wg".into(),
            noize: "gfw".into(),
            ..Default::default()
        },
    ];
    for preset in builtin_presets() {
        if !out.iter().any(|p| p.id == preset.id) {
            out.push(preset);
        }
    }
    out
}

/// Prebuilt Aether configs equivalent to Hiddify's free Aether profile:
/// MASQUE (H3/H2), WireGuard-over-MASQUE (Gool) with NAT64 exits, MiM, and a
/// MASQUE tunnel with handshake-via Germany.
pub fn builtin_presets() -> Vec<AetherProfile> {
    let defs: [(&str, &str, &str); 9] = [
        (
            "aether-masque-h3",
            "Aether · MASQUE H3",
            "aether://?protocol=masque",
        ),
        (
            "aether-masque-h2",
            "Aether · MASQUE H2",
            "aether://?protocol=masque&transport=h2",
        ),
        (
            "aether-gool-auto",
            "Aether · Gool Auto",
            "aether://?protocol=wg-over-masque",
        ),
        (
            "aether-gool-nl",
            "Aether · Gool NL",
            "aether://?protocol=wg-over-masque&nat64=NL",
        ),
        (
            "aether-gool-gb",
            "Aether · Gool GB",
            "aether://?protocol=wg-over-masque&nat64=GB",
        ),
        (
            "aether-gool-fi",
            "Aether · Gool FI",
            "aether://?protocol=wg-over-masque&nat64=FI",
        ),
        (
            "aether-gool-us",
            "Aether · Gool US",
            "aether://?protocol=wg-over-masque&nat64=US",
        ),
        (
            "aether-mim-gb",
            "Aether · MiM GB",
            "aether://?protocol=mim&nat64=GB",
        ),
        (
            "aether-masque-de",
            "Aether · MASQUE DE",
            "aether://?protocol=masque&handshake_via=DE",
        ),
    ];
    defs.iter()
        .filter_map(|(id, name, uri)| {
            let mut p = from_aether_uri(uri)?;
            p.id = (*id).to_string();
            p.name = (*name).to_string();
            Some(p)
        })
        .collect()
}

fn unique_id(base: &str, existing: &[AetherProfile]) -> String {
    let base = if base.trim().is_empty() {
        "aether"
    } else {
        base.trim()
    };
    if !existing.iter().any(|p| p.id == base) {
        return base.to_string();
    }
    for n in 2..1000 {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|p| p.id == candidate) {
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
    out
}

/// Insert or update a profile. An empty/id-less profile gets a fresh id.
pub fn upsert(mut profile: AetherProfile) -> Result<AetherProfile, String> {
    let mut all = load_store();
    if profile.name.trim().is_empty() {
        profile.name = "Aether".into();
    }
    if profile.bind.trim().is_empty() {
        profile.bind = "127.0.0.1:1819".into();
    }
    if profile.id.trim().is_empty() {
        profile.id = unique_id(&slug(&profile.name), &all);
        all.push(profile.clone());
    } else if let Some(existing) = all.iter_mut().find(|p| p.id == profile.id) {
        *existing = profile.clone();
    } else {
        profile.id = unique_id(&slug(&profile.name), &all);
        all.push(profile.clone());
    }
    save_store(&all)?;
    Ok(profile)
}

pub fn get(id: &str) -> Option<AetherProfile> {
    load_store().into_iter().find(|p| p.id == id)
}

/// Extract the saved-profile id from an `aether://<id>` hop URI.
/// Mode-style links (`aether://masque`, `aether://wg`, ...) return `None`
/// so they keep using the legacy flag builder.
pub fn profile_id_from_uri(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("aether://")?;
    let id = rest
        .trim_start_matches('/')
        .split(['#', '?', '/'])
        .next()
        .unwrap_or("")
        .trim();
    if id.is_empty()
        || matches!(id, "masque" | "wg" | "gool" | "gool-classic" | "mim" | "auto")
    {
        return None;
    }
    Some(id.to_string())
}

/// Parse a Hiddify-style query-only Aether link into a full profile:
///
/// - `aether://?protocol=masque&transport=h2#AetherMASQUE_H2`
/// - `aether://?protocol=masque&handshake_via=DE#AetherHandshakeDE`
/// - `aether://?protocol=wg-over-masque&nat64=NL#AetherGool_NL`
/// - `aether://?protocol=mim&nat64=GB#AetherMiM_GB`
pub fn from_aether_uri(uri: &str) -> Option<AetherProfile> {
    let (scheme, rest) = uri.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("aether") {
        return None;
    }
    let path_part = rest.split('#').next().unwrap_or(rest);
    let (authority, query_str) = path_part.split_once('?')?;
    if !authority.trim_matches('/').trim().is_empty() {
        return None;
    }
    let mut params: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for pair in query_str.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let kd = crate::profile::percent_decode(k).unwrap_or_else(|| k.to_string());
        let vd = crate::profile::percent_decode(&v.replace('+', " ")).unwrap_or_else(|| v.to_string());
        params.insert(kd, vd);
    }
    let get = |k: &str| -> Option<String> {
        params
            .get(k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let proto_raw = get("protocol")
        .or_else(|| get("mode"))
        .unwrap_or_else(|| "masque".into())
        .to_ascii_lowercase();
    let protocol = match proto_raw.as_str() {
        "wg-over-masque" | "wg_over_masque" | "wiw" | "gool" => "gool".to_string(),
        "masque-in-masque" | "mim" => "mim".to_string(),
        "gool-classic" => "gool-classic".to_string(),
        "wg" | "wireguard" => "wg".to_string(),
        _ => "masque".to_string(),
    };
    let transport = match get("transport").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("h2") => "h2".to_string(),
        Some("h3") => "h3".to_string(),
        _ => {
            if get("h2")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
            {
                "h2".to_string()
            } else {
                "h3".to_string()
            }
        }
    };
    let scan = get("scan").unwrap_or_else(|| "turbo".into());
    let smart_fallback = matches!(get("smart_fallback").as_deref(), Some("1") | Some("true"))
        || scan == "smart";
    let handshake_via = get("handshake_via")
        .or_else(|| get("handshake-via"))
        .unwrap_or_default();
    let nat64 = get("nat64").unwrap_or_default();
    let name = uri
        .split_once('#')
        .and_then(|(_, f)| crate::profile::percent_decode(f))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            let mut label = format!(
                "Aether · {}",
                match proto_raw.as_str() {
                    "wg-over-masque" | "wg_over_masque" | "wiw" => "Gool",
                    "masque-in-masque" => "MiM",
                    other => other,
                }
            );
            if !nat64.is_empty() {
                label.push_str(&format!(" {nat64}"));
            }
            if !handshake_via.is_empty() {
                label.push_str(&format!(" via {handshake_via}"));
            }
            if let Some(t) = get("transport") {
                label.push(' ');
                label.push_str(&t.to_uppercase());
            }
            label
        });
    let mut id_base = format!("import-{}-{}", slug(&protocol), transport);
    if !nat64.is_empty() {
        id_base.push_str(&format!("-{}", slug(&nat64)));
    }
    if !handshake_via.is_empty() {
        id_base.push_str(&format!("-via-{}", slug(&handshake_via)));
    }
    let mut h: u32 = 2166136261;
    for b in uri.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    id_base.push_str(&format!("-{h:08x}"));

    let exit_loc = get("exit_loc")
        .or_else(|| get("exit-loc"))
        .unwrap_or_default();
    let exit_loc_secs = get("exit_loc_secs")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(60);
    Some(AetherProfile {
        id: id_base,
        name,
        protocol,
        transport,
        scan,
        smart_fallback,
        noize: get("noize").unwrap_or_default(),
        ip: get("ip").unwrap_or_else(|| "v4".into()),
        quick_reconnect: true,
        peer: get("peer").unwrap_or_default(),
        wg_peer: get("wg_peer").or_else(|| get("wg-peer")).unwrap_or_default(),
        h2_peer: get("h2_peer").or_else(|| get("h2-peer")).unwrap_or_default(),
        gool_peer: get("gool_peer").or_else(|| get("gool-peer")).unwrap_or_default(),
        nat64,
        bind: "127.0.0.1:1819".into(),
        handshake_via,
        exit_loc,
        exit_loc_secs,
        opener: get("opener").unwrap_or_else(|| "auto".into()),
        masque_sni: get("sni")
            .or_else(|| get("masque_sni"))
            .or_else(|| get("masque-sni"))
            .unwrap_or_default(),
        fragment: matches!(get("fragment").as_deref(), Some("1") | Some("true")),
        ..Default::default()
    })
}

pub fn delete(id: &str) -> Result<(), String> {
    let mut all = load_store();
    let before = all.len();
    all.retain(|p| p.id != id);
    if all.len() == before {
        return Err(format!("aether profile not found: {id}"));
    }
    save_store(&all)?;
    let dir = data_dir().join(id);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("multivpn-aether-test-{tag}"));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn defaults_build_a_masque_h3_argv() {
        let p = AetherProfile {
            id: "t".into(),
            ..Default::default()
        };
        let args = p.to_args();
        assert!(args.contains(&"--masque".to_string()));
        assert!(args.contains(&"--h3".to_string()));
        assert!(args.contains(&"--balanced".to_string()));
        assert!(args.contains(&"--bind".to_string()));
    }

    #[test]
    fn h2_and_wg_are_mapped() {
        let p = AetherProfile {
            id: "t2".into(),
            protocol: "wg".into(),
            transport: "h2".into(),
            noize: "gfw".into(),
            ..Default::default()
        };
        let args = p.to_args();
        assert!(args.contains(&"--wg".to_string()));
        assert!(args.contains(&"--h2".to_string()));
        assert!(args.contains(&"gfw".to_string()));
    }

    #[test]
    fn uri_profile_ids_are_parsed() {
        assert_eq!(
            profile_id_from_uri("aether://masque-h2"),
            Some("masque-h2".into())
        );
        assert_eq!(
            profile_id_from_uri("aether:///wg-gfw#x"),
            Some("wg-gfw".into())
        );
        assert_eq!(profile_id_from_uri("aether://masque#Aether"), None);
        assert_eq!(profile_id_from_uri("aether://"), None);
        assert_eq!(profile_id_from_uri("hysteria2://x"), None);
    }

    #[test]
    fn store_roundtrip() {
        let _env_guard = crate::test_env::lock();
        let dir = tmp_dir("store");
        std::env::set_var("MULTIVPN_DATA_DIR", &dir);
        let base = seeded().len();
        assert_eq!(load_store().len(), base);
        let saved = upsert(AetherProfile {
            id: String::new(),
            name: "My H2".into(),
            transport: "h2".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(saved.id, "my-h2");
        assert_eq!(load_store().len(), base + 1);
        delete(&saved.id).unwrap();
        assert_eq!(load_store().len(), base);
        std::env::remove_var("MULTIVPN_DATA_DIR");
    }

    #[test]
    fn dial_mode_roundtrips_without_cli_flag() {
        let p: AetherProfile = serde_json::from_str(
            r#"{"id":"x","name":"Test","dial_mode":"Decoy222.auto.chatgpt.com"}"#,
        )
        .unwrap();
        assert_eq!(p.dial_mode, "Decoy222.auto.chatgpt.com");
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("Decoy222.auto.chatgpt.com"));
        // Aether itself never receives dial_mode as a CLI flag; Android passes
        // it to libxray.so instead.
        let args = AetherProfile {
            id: "dial-args".into(),
            dial_mode: "Decoy222.auto.chatgpt.com".into(),
            ..Default::default()
        }
        .to_args();
        assert!(!args.iter().any(|a| a.contains("dial_mode") || a.contains("Decoy222")));
    }

    #[test]
    fn parses_hiddify_aether_query_links() {
        let p = from_aether_uri(
            "aether://?protocol=masque&handshake_via=DE#Aether🇩🇪HandshakeDE",
        )
        .unwrap();
        assert_eq!(p.protocol, "masque");
        assert_eq!(p.transport, "h3");
        assert_eq!(p.handshake_via, "DE");
        assert_eq!(p.scan, "turbo");
        assert_eq!(p.name, "Aether🇩🇪HandshakeDE");
        let args = p.to_args();
        assert!(args.contains(&"--masque".to_string()));
        assert!(args.contains(&"--h3".to_string()));
        assert!(args
            .windows(2)
            .any(|w| w[0] == "--handshake-via" && w[1] == "DE"));

        let q = from_aether_uri(
            "aether://?protocol=wg-over-masque&nat64=NL|GB|FI|US#AetherGool_NAT64",
        )
        .unwrap();
        assert_eq!(q.protocol, "gool");
        assert_eq!(q.nat64, "NL|GB|FI|US");
        let qargs = q.to_args();
        assert!(qargs.contains(&"--gool".to_string()));
        assert!(qargs
            .windows(2)
            .any(|w| w[0] == "--nat64" && w[1] == "NL|GB|FI|US"));

        let h2 = from_aether_uri("aether://?protocol=masque&transport=h2#H2").unwrap();
        assert_eq!(h2.transport, "h2");
        assert!(h2.to_args().contains(&"--h2".to_string()));

        let m = from_aether_uri("aether://?protocol=mim&nat64=GB#MiM").unwrap();
        assert_eq!(m.protocol, "mim");
        assert!(m.to_args().contains(&"--mim".to_string()));

        assert!(from_aether_uri("aether://my-saved-id").is_none());
    }

    #[test]
    fn builtin_presets_seed_existing_store_once() {
        let _guard = crate::test_env::lock();
        let dir = tmp_dir("presets");
        std::env::set_var("MULTIVPN_DATA_DIR", &dir);
        let custom = AetherProfile {
            id: "smart-h2".into(),
            name: "My Smart H2".into(),
            transport: "h2".into(),
            scan: "smart".into(),
            ..Default::default()
        };
        save_to(&store_path(), &[custom]).unwrap();
        let loaded = load_store();
        assert!(loaded.iter().any(|p| p.id == "smart-h2"));
        for pid in [
            "aether-masque-h3",
            "aether-masque-h2",
            "aether-gool-auto",
            "aether-gool-nl",
            "aether-gool-gb",
            "aether-gool-fi",
            "aether-gool-us",
            "aether-mim-gb",
            "aether-masque-de",
        ] {
            assert!(loaded.iter().any(|p| p.id == pid), "missing preset {pid}");
        }
        // Presets carry the right protocol / transport / nat64 fields.
        let h2 = loaded.iter().find(|p| p.id == "aether-masque-h2").unwrap();
        assert_eq!(h2.protocol, "masque");
        assert_eq!(h2.transport, "h2");
        assert_eq!(h2.scan, "turbo");
        let gool = loaded.iter().find(|p| p.id == "aether-gool-nl").unwrap();
        assert_eq!(gool.protocol, "gool");
        assert_eq!(gool.nat64, "NL");
        let mim = loaded.iter().find(|p| p.id == "aether-mim-gb").unwrap();
        assert_eq!(mim.protocol, "mim");
        assert_eq!(mim.nat64, "GB");
        let de = loaded.iter().find(|p| p.id == "aether-masque-de").unwrap();
        assert_eq!(de.handshake_via, "DE");
        // Deleting a preset sticks (marker prevents re-seeding).
        delete("aether-gool-us").unwrap();
        assert!(!load_store().iter().any(|p| p.id == "aether-gool-us"));
        std::env::remove_var("MULTIVPN_DATA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deserializes_numeric_or_string_tls_server_padding() {
        let with_zero: AetherProfile = serde_json::from_str(
            r#"{"id":"x","name":"Test","tls_server_padding":0}"#,
        )
        .unwrap();
        assert_eq!(with_zero.tls_server_padding, "");

        let with_num: AetherProfile = serde_json::from_str(
            r#"{"id":"x","name":"Test","tls_server_padding":6000}"#,
        )
        .unwrap();
        assert_eq!(with_num.tls_server_padding, "6000");

        let with_str: AetherProfile = serde_json::from_str(
            r#"{"id":"x","name":"Test","tls_server_padding":"6000"}"#,
        )
        .unwrap();
        assert_eq!(with_str.tls_server_padding, "6000");
    }
}
