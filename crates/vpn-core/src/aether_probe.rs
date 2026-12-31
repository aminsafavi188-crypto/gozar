//! Pure-Rust endpoint & SNI prober for Aether (Cloudflare WARP / MASQUE / WG).
//!
//! Provides two practical capabilities before/outside launching `aether`:
//! 1. **SNI DPI Probe**: builds a real Chrome-like TLS 1.3 ClientHello with a
//!    candidate SNI and ALPN (`h2`, `http/1.1`), tests it both unfragmented and
//!    TCP-fragmented against a reachable Cloudflare edge, and detects whether
//!    DPI resets/drops the SNI or whether `--fragment` bypasses it.
//! 2. **Endpoint Scanner**: sweeps curated Cloudflare WARP/MASQUE ranges (plus
//!    user-supplied IPs or `/24` CIDRs) over TCP+TLS (`443`, alt ports) and
//!    UDP (`STUN` / `QUIC Version Negotiation` trigger on `443`, `1701`,
//!    `2408`, `500`, `4500`, `894`, ...), returning ranked working `ip:port`
//!    endpoints with measured RTTs.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Verified Cloudflare WARP MASQUE (`connect-ip`) host octets in `162.159.198.0/24`
/// (extracted from Aether's MASQUE prober pool; other WARP ranges like 188.114.*
/// are WireGuard/CDN and answer HTTP/2 `connect-ip` with 400 Bad Request).
const MASQUE_198_OCTETS: &[u8] = &[
    54, 2, 1, 4, 31, 33, 35, 36, 37, 48, 49, 53, 58, 60, 63, 64, 65, 69, 71, 72, 74, 75, 77, 79,
    80, 82, 86, 89, 109, 114, 116, 120, 123, 124, 125, 127, 131, 135, 137, 141, 145, 147, 169, 172,
    175, 176, 178, 183, 184, 186, 192, 195, 197, 198, 202, 203, 204, 205, 206, 207, 213, 216, 219,
    226, 227, 230, 231, 232, 233, 234, 239, 240, 241, 244, 245, 250,
];

/// Representative verified MASQUE host octets in `162.159.199.0/24`.
const MASQUE_199_OCTETS: &[u8] = &[
    1, 2, 34, 38, 42, 46, 50, 54, 58, 62, 66, 70, 74, 78, 82, 86, 90, 94, 98, 102, 106, 110, 114,
    118, 122, 126, 130, 134, 138, 142, 146, 150, 154, 158, 162, 166, 170, 174, 178, 182, 186, 190,
    194, 198, 202, 206, 210, 214, 218, 222, 226, 230, 234, 238, 242, 246, 250, 254,
];

/// Curated Cloudflare WARP WireGuard `/24` subnets.
const WG_PREFIXES: &[[u8; 3]] = &[
    [162, 159, 192],
    [162, 159, 193],
    [162, 159, 195],
    [162, 159, 196],
    [162, 159, 197],
    [162, 159, 204],
    [162, 159, 36],
    [162, 159, 46],
    [188, 114, 96],
    [188, 114, 97],
    [188, 114, 98],
    [188, 114, 99],
    [172, 65, 251],
];

/// Representative host octets sampled per WireGuard `/24` during sweeps.
const SAMPLE_HOSTS: &[u8] = &[1, 2, 10, 27, 43, 54, 88, 105, 130, 186, 216, 251];

/// Curated SNIs backed by Cloudflare Anycast (verified HTTP/2 + `server: cloudflare`),
/// ordered from general non-blocked AI/SaaS domains to Cloudflare infrastructure edges.
pub const DEFAULT_SNIS: &[&str] = &[
    "chatgpt.com",
    "openai.com",
    "claude.ai",
    "canva.com",
    "udemy.com",
    "notion.so",
    "shopify.com",
    "npmjs.com",
    "www.speedtest.net",
    "cdnjs.cloudflare.com",
    "speed.cloudflare.com",
    "workers.dev",
    "pages.dev",
    "one.one.one.one",
    "radar.cloudflare.com",
    "cloudflare.tv",
    "imagedelivery.net",
    "developers.cloudflare.com",
    "blog.cloudflare.com",
    "dash.cloudflare.com",
    "www.cloudflare.com",
    "discord.com",
];

/// Default MASQUE TCP (HTTP/2) ports.
pub const DEFAULT_MASQUE_H2_PORTS: &[u16] = &[443, 4443, 8443, 8095];

/// Default MASQUE UDP (HTTP/3) ports.
pub const DEFAULT_MASQUE_H3_PORTS: &[u16] = &[443, 1701, 500, 4500];

/// Default WireGuard UDP ports probed on Cloudflare WARP edges.
pub const DEFAULT_WG_PORTS: &[u16] = &[2408, 500, 1701, 4500, 854, 894, 903, 908, 934, 946, 955];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SniProbeResult {
    pub sni: String,
    pub edge: String,
    pub direct_ok: bool,
    pub direct_ms: Option<u64>,
    pub direct_status: String,
    pub fragment_ok: bool,
    pub fragment_ms: Option<u64>,
    pub fragment_status: String,
    pub needs_fragment: bool,
    pub recommended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointProbeResult {
    pub endpoint: String,
    pub transport: String, // "h2" | "udp"
    pub latency_ms: u64,
    pub ok: bool,
    pub fragment_needed: bool,
    pub sni_used: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SniScanReport {
    pub edge: String,
    pub results: Vec<SniProbeResult>,
    pub best_sni: Option<String>,
    pub needs_fragment: bool,
    pub recommended_snis: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointScanReport {
    pub mode: String,
    pub tested_count: usize,
    pub working_count: usize,
    pub results: Vec<EndpointProbeResult>,
    pub recommended_h2: Option<String>,
    pub recommended_udp: Option<String>,
    pub recommended_sni: Option<String>,
    pub fragment_recommended: bool,
}

#[derive(Debug, Clone)]
pub struct SmartPlan {
    pub best_h2_peer: Option<String>,
    pub best_udp_peer: Option<String>,
    pub sni_csv: String,
    pub needs_fragment: bool,
}

/// Build a Chrome-like TLS 1.3 ClientHello carrying `sni` and ALPN `h2`, `http/1.1`.
pub fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x5a5a_c3c3_1234_5678);

    let mut random = [0u8; 32];
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    for chunk in random.chunks_mut(8) {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        let b = x.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&b[..n]);
    }

    let mut exts = Vec::with_capacity(256);

    // 1. server_name (0x0000)
    if !sni.is_empty() {
        let name = sni.as_bytes();
        let entry_len = 1 + 2 + name.len();
        let list_len = entry_len;
        let ext_len = 2 + list_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);
    }

    // 2. extended_master_secret (0x0017)
    exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    // 3. renegotiation_info (0xff01)
    exts.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);

    // 4. supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017), secp384r1 (0x0018)
    exts.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
    ]);

    // 5. ec_point_formats (0x000b)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // 6. alpn (0x0010): "h2", "http/1.1"
    exts.extend_from_slice(&[
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/',
        b'1', b'.', b'1',
    ]);

    // 7. signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05,
    ]);

    // 8. supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    // 9. psk_key_exchange_modes (0x002d): psk_dhe_ke (1)
    exts.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);

    // 10. key_share (0x0033): x25519 (0x001d) with 32 pseudo-random bytes
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&random);

    let ciphers: &[u8] = &[
        0x13, 0x01, // TLS_AES_128_GCM_SHA256
        0x13, 0x02, // TLS_AES_256_GCM_SHA384
        0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
        0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x2c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xc0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xcc, 0xa9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0xcc, 0xa8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    ];

    let mut body = Vec::with_capacity(64 + random.len() + ciphers.len() + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&random); // client_random
    body.push(32); // session_id len
    body.extend_from_slice(&random); // legacy session_id echo
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(ciphers);
    body.push(0x01); // compression methods len
    body.push(0x00); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header: ClientHello (0x01) + 24-bit length
    let blen = body.len();
    let mut hs = Vec::with_capacity(4 + blen);
    hs.push(0x01);
    hs.push(((blen >> 16) & 0xff) as u8);
    hs.push(((blen >> 8) & 0xff) as u8);
    hs.push((blen & 0xff) as u8);
    hs.extend_from_slice(&body);

    // TLS Record header: Handshake (0x16), TLS 1.0 legacy record version (0x0301)
    let rlen = hs.len();
    let mut rec = Vec::with_capacity(5 + rlen);
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(rlen as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Probe a single `addr` with a TLS ClientHello for `sni`.
/// When `fragment` is true, sends the TLS record in small TCP writes (matching `--fragment 8-16`).
pub fn probe_tls_once(
    addr: SocketAddr,
    sni: &str,
    fragment: bool,
    timeout: Duration,
) -> (bool, Option<u64>, String) {
    let start = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => {
            let status = if e.kind() == std::io::ErrorKind::TimedOut {
                "tcp_timeout".to_string()
            } else {
                format!("tcp_err: {}", e.kind())
            };
            return (false, None, status);
        }
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let hello = build_tls_client_hello(sni);
    let write_res = if !fragment {
        stream.write_all(&hello)
    } else {
        // Send TLS record header (5 bytes), then split handshake payload into 12-byte
        // chunks with a 3ms pause so DPI cannot assemble the SNI in one packet.
        let mut r = stream.write_all(&hello[..5]);
        if r.is_ok() {
            let mut off = 5;
            while off < hello.len() {
                let end = (off + 12).min(hello.len());
                r = stream.write_all(&hello[off..end]);
                if r.is_err() {
                    break;
                }
                off = end;
                if off < hello.len() {
                    std::thread::sleep(Duration::from_millis(3));
                }
            }
        }
        r
    };
    if let Err(e) = write_res {
        return (false, None, classify_io_err(&e));
    }

    let mut hdr = [0u8; 5];
    match stream.read_exact(&mut hdr) {
        Ok(()) => {
            let elapsed = start.elapsed().as_millis() as u64;
            match hdr[0] {
                0x16 => (true, Some(elapsed), "server_hello".to_string()),
                0x15 => {
                    let mut alert = [0u8; 2];
                    let _ = stream.read_exact(&mut alert);
                    (
                        false,
                        Some(elapsed),
                        format!("tls_alert_{}_{}", alert[0], alert[1]),
                    )
                }
                other => (false, Some(elapsed), format!("unexpected_record_{other}")),
            }
        }
        Err(e) => (false, None, classify_io_err(&e)),
    }
}

fn classify_io_err(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::ConnectionReset => "dpi_reset".to_string(),
        std::io::ErrorKind::UnexpectedEof => "eof_closed".to_string(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "tls_timeout".to_string(),
        other => format!("io_{other:?}"),
    }
}

/// Probe a UDP endpoint using a RFC 9000 QUIC Version Negotiation trigger
/// (or STUN Binding fallback), confirming two-way UDP reachability and measuring RTT.
pub fn probe_udp_once(addr: SocketAddr, timeout: Duration) -> (bool, Option<u64>, String) {
    let bind_addr: SocketAddr = match addr {
        SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let sock = match UdpSocket::bind(bind_addr) {
        Ok(s) => s,
        Err(e) => return (false, None, format!("udp_bind: {e}")),
    };
    let _ = sock.set_read_timeout(Some(timeout));
    if let Err(e) = sock.connect(addr) {
        return (false, None, format!("udp_connect: {e}"));
    }

    // Minimal 1200-byte QUIC Long Header packet with a reserved grease version (0x0a0a0a0a).
    // Compliant QUIC/MASQUE servers answer immediately with Version Negotiation (v1/v2)
    // without touching plaintext TLS/SNI.
    let mut pkt = vec![0u8; 1200];
    pkt[0] = 0xc0; // Long header, fixed bit
    pkt[1..5].copy_from_slice(&[0x0a, 0x0a, 0x0a, 0x0a]);
    pkt[5] = 8; // DCID len
    pkt[6..14].copy_from_slice(&[0x41, 0x45, 0x54, 0x48, 0x45, 0x52, 0x30, 0x31]);
    pkt[14] = 8; // SCID len
    pkt[15..23].copy_from_slice(&[0x50, 0x52, 0x4f, 0x42, 0x45, 0x30, 0x30, 0x31]);

    let start = Instant::now();
    if let Err(e) = sock.send(&pkt) {
        return (false, None, format!("udp_send: {e}"));
    }
    let mut buf = [0u8; 2048];
    match sock.recv(&mut buf) {
        Ok(n) if n > 0 => {
            let ms = start.elapsed().as_millis() as u64;
            (true, Some(ms), "quic_reply".to_string())
        }
        Ok(_) => (false, None, "udp_empty".to_string()),
        Err(_) => {
            // Also try a 20-byte STUN Binding Request (mirrors Aether `--opener stun`).
            let stun: [u8; 20] = [
                0x00, 0x01, // Binding Request
                0x00, 0x00, // length 0
                0x21, 0x12, 0xa4, 0x42, // magic cookie
                0x41, 0x45, 0x54, 0x48, 0x45, 0x52, 0x53, 0x54, 0x55, 0x4e, 0x30, 0x31,
            ];
            let st_start = Instant::now();
            if sock.send(&stun).is_ok() {
                if let Ok(n) = sock.recv(&mut buf) {
                    if n > 0 {
                        let ms = st_start.elapsed().as_millis() as u64;
                        return (true, Some(ms), "stun_reply".to_string());
                    }
                }
            }
            (false, None, "udp_timeout".to_string())
        }
    }
}

/// Parse user-supplied endpoints/IPs/CIDRs into concrete socket addresses.
/// Supports `ip:port`, `ip` (uses `default_ports`), and `a.b.c.d/24` (samples up to 32 hosts).
pub fn parse_endpoint_targets(raw: &str, default_ports: &[u16], full_cidr: bool) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for token in raw
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(sa) = token.parse::<SocketAddr>() {
            if seen.insert(sa) {
                out.push(sa);
            }
            continue;
        }
        if let Ok(ip) = token.parse::<IpAddr>() {
            for &p in default_ports {
                let sa = SocketAddr::new(ip, p);
                if seen.insert(sa) {
                    out.push(sa);
                }
            }
            continue;
        }
        if let Some((ip_part, mask_part)) = token.split_once('/') {
            if let (Ok(Ipv4Addr { .. }), Ok(mask)) =
                (ip_part.parse::<Ipv4Addr>(), mask_part.parse::<u8>())
            {
                if mask >= 24 && mask <= 32 {
                    let base = ip_part.parse::<Ipv4Addr>().unwrap().to_bits();
                    let host_count = 1u32 << (32 - mask);
                    let net = base & !((1u32.checked_shl(32 - mask as u32).unwrap_or(0)).wrapping_sub(1));
                    let step = if full_cidr || host_count <= 32 {
                        1
                    } else {
                        (host_count / 24).max(1)
                    };
                    let mut offset = 1u32;
                    while offset < host_count.saturating_sub(1).max(1) {
                        let ip = IpAddr::V4(Ipv4Addr::from(net + offset));
                        for &p in default_ports {
                            let sa = SocketAddr::new(ip, p);
                            if seen.insert(sa) {
                                out.push(sa);
                            }
                        }
                        offset += step;
                    }
                }
            }
        }
    }
    out
}

/// Build candidate socket addresses for MASQUE (verified 162.159.198.* / 199.* pool)
/// or WireGuard (`WG_PREFIXES`), honoring any user-supplied IPs/CIDRs first.
pub fn endpoint_targets(
    custom_raw: &str,
    ports: &[u16],
    masque_pool: bool,
    max_targets: usize,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if !custom_raw.trim().is_empty() {
        for sa in parse_endpoint_targets(custom_raw, ports, true) {
            if seen.insert(sa) {
                out.push(sa);
                if out.len() >= max_targets {
                    return out;
                }
            }
        }
    }

    if masque_pool {
        // Interleave .198.* and .199.* verified MASQUE edges across ports.
        let max_len = MASQUE_198_OCTETS.len().max(MASQUE_199_OCTETS.len());
        for &p in ports {
            for i in 0..max_len {
                if let Some(&h) = MASQUE_198_OCTETS.get(i) {
                    let sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 198, h)), p);
                    if seen.insert(sa) {
                        out.push(sa);
                        if out.len() >= max_targets {
                            return out;
                        }
                    }
                }
                if let Some(&h) = MASQUE_199_OCTETS.get(i) {
                    let sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 199, h)), p);
                    if seen.insert(sa) {
                        out.push(sa);
                        if out.len() >= max_targets {
                            return out;
                        }
                    }
                }
            }
        }
    } else {
        for &p in ports {
            for &host in SAMPLE_HOSTS {
                for prefix in WG_PREFIXES {
                    let ip = IpAddr::V4(Ipv4Addr::new(prefix[0], prefix[1], prefix[2], host));
                    let sa = SocketAddr::new(ip, p);
                    if seen.insert(sa) {
                        out.push(sa);
                        if out.len() >= max_targets {
                            return out;
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn parse_sni_list(custom_raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for s in custom_raw
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let low = s.to_ascii_lowercase();
        if seen.insert(low.clone()) {
            out.push(low);
        }
    }
    for &s in DEFAULT_SNIS {
        if seen.insert(s.to_string()) {
            out.push(s.to_string());
        }
    }
    out
}

/// Pick a responsive port-443 **MASQUE** edge quickly (`162.159.198.*` / `162.159.199.*`)
/// so SNI tests measure DPI rather than dead IPs AND the reported edge actually speaks `connect-ip`.
fn find_reference_edge(timeout: Duration) -> SocketAddr {
    let candidates = endpoint_targets("", &[443], true, 16);

    let results = run_parallel(candidates, 12, move |sa| {
        let start = Instant::now();
        match TcpStream::connect_timeout(&sa, timeout) {
            Ok(_) => Some((sa, start.elapsed().as_millis() as u64)),
            Err(_) => None,
        }
    });
    let mut ok: Vec<(SocketAddr, u64)> = results.into_iter().flatten().collect();
    ok.sort_by_key(|x| x.1);
    ok.first()
        .map(|x| x.0)
        .unwrap_or_else(|| "162.159.198.54:443".parse().unwrap())
}

fn run_parallel<T, R, F>(items: Vec<T>, workers: usize, f: F) -> Vec<R>
where
    T: Send,
    R: Send,
    F: Fn(T) -> R + Sync + Send,
{
    if items.is_empty() {
        return Vec::new();
    }
    let workers = workers.max(1).min(items.len());
    let queue = std::sync::Mutex::new(items.into_iter().enumerate());
    let out = std::sync::Mutex::new(Vec::<(usize, R)>::new());

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let next = queue.lock().unwrap().next();
                let Some((idx, item)) = next else { break };
                let res = f(item);
                out.lock().unwrap().push((idx, res));
            });
        }
    });

    let mut finished = out.into_inner().unwrap();
    finished.sort_by_key(|(idx, _)| *idx);
    finished.into_iter().map(|(_, r)| r).collect()
}

/// Benchmark SNIs against `edge` (or an auto-detected Cloudflare edge) both directly and fragmented.
pub fn scan_snis(
    custom_snis: &str,
    edge_override: Option<&str>,
    timeout_ms: u64,
) -> SniScanReport {
    let timeout = Duration::from_millis(timeout_ms.clamp(500, 5000));
    let edge = edge_override
        .and_then(|s| {
            let t = s.trim();
            if t.is_empty() {
                None
            } else if let Ok(sa) = t.parse::<SocketAddr>() {
                Some(sa)
            } else {
                t.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 443))
            }
        })
        .unwrap_or_else(|| find_reference_edge(Duration::from_millis(1200)));

    let snis = parse_sni_list(custom_snis);
    let mut results = run_parallel(snis, 10, |sni| {
        let (d_ok, d_ms, d_st) = probe_tls_once(edge, &sni, false, timeout);
        let (f_ok, f_ms, f_st) = if !d_ok {
            probe_tls_once(edge, &sni, true, timeout)
        } else {
            (true, d_ms, "not_needed".to_string())
        };
        SniProbeResult {
            sni,
            edge: edge.to_string(),
            direct_ok: d_ok,
            direct_ms: d_ms,
            direct_status: d_st,
            fragment_ok: f_ok,
            fragment_ms: f_ms,
            fragment_status: f_st,
            needs_fragment: !d_ok && f_ok,
            recommended: d_ok || f_ok,
        }
    });

    results.sort_by_key(|r| {
        let tier = if r.direct_ok {
            0u64
        } else if r.fragment_ok {
            1
        } else {
            2
        };
        let rtt = r.direct_ms.or(r.fragment_ms).unwrap_or(99_999);
        (tier, rtt)
    });

    let recommended_snis: Vec<String> = results
        .iter()
        .filter(|r| r.direct_ok || r.fragment_ok)
        .take(5)
        .map(|r| r.sni.clone())
        .collect();
    let best = results.iter().find(|r| r.direct_ok || r.fragment_ok);
    let needs_fragment = best.map(|r| r.needs_fragment).unwrap_or(false);

    SniScanReport {
        edge: edge.to_string(),
        best_sni: best.map(|r| r.sni.clone()),
        needs_fragment,
        recommended_snis,
        results,
    }
}

/// Scan verified Cloudflare MASQUE edges (`h2` TCP/TLS, `h3` UDP/QUIC) and/or WireGuard edges (`wg` UDP).
pub fn scan_endpoints(
    mode: &str,
    custom_ips: &str,
    sni: &str,
    max_probes: usize,
    timeout_ms: u64,
) -> EndpointScanReport {
    let mode = match mode.trim().to_ascii_lowercase().as_str() {
        "h2" | "tcp" => "h2",
        "h3" | "quic" | "udp" => "h3",
        "wg" | "wireguard" => "wg",
        _ => "all",
    };
    let timeout = Duration::from_millis(timeout_ms.clamp(500, 4000));
    let cap = max_probes.clamp(8, 160);
    let chosen_sni = if sni.trim().is_empty() {
        "chatgpt.com".to_string()
    } else {
        sni.split(',').next().unwrap_or("chatgpt.com").trim().to_string()
    };

    let mut tasks: Vec<(SocketAddr, &'static str)> = Vec::new();
    if mode == "h2" || mode == "all" {
        let h2_cap = if mode == "all" { cap / 2 } else { cap };
        for sa in endpoint_targets(custom_ips, DEFAULT_MASQUE_H2_PORTS, true, h2_cap) {
            tasks.push((sa, "h2"));
        }
    }
    if mode == "h3" || mode == "all" {
        let h3_cap = if mode == "all" { (cap - tasks.len()) / 2 } else { cap };
        for sa in endpoint_targets(custom_ips, DEFAULT_MASQUE_H3_PORTS, true, h3_cap.max(8)) {
            tasks.push((sa, "h3"));
        }
    }
    if mode == "wg" || mode == "all" {
        let wg_cap = if mode == "all" {
            cap.saturating_sub(tasks.len()).max(8)
        } else {
            cap
        };
        for sa in endpoint_targets(custom_ips, DEFAULT_WG_PORTS, false, wg_cap) {
            tasks.push((sa, "wg"));
        }
    }

    let tested_count = tasks.len();
    let mut results = run_parallel(tasks, 16, |(sa, tr)| {
        if tr == "h2" {
            let (ok, ms, st) = probe_tls_once(sa, &chosen_sni, false, timeout);
            if ok {
                return EndpointProbeResult {
                    endpoint: sa.to_string(),
                    transport: "h2".to_string(),
                    latency_ms: ms.unwrap_or(0),
                    ok: true,
                    fragment_needed: false,
                    sni_used: chosen_sni.clone(),
                    detail: st,
                };
            }
            if st == "dpi_reset" || st == "eof_closed" || st == "tls_timeout" {
                let (f_ok, f_ms, f_st) = probe_tls_once(sa, &chosen_sni, true, timeout);
                if f_ok {
                    return EndpointProbeResult {
                        endpoint: sa.to_string(),
                        transport: "h2".to_string(),
                        latency_ms: f_ms.unwrap_or(0),
                        ok: true,
                        fragment_needed: true,
                        sni_used: chosen_sni.clone(),
                        detail: format!("fragment:{f_st}"),
                    };
                }
            }
            EndpointProbeResult {
                endpoint: sa.to_string(),
                transport: "h2".to_string(),
                latency_ms: ms.unwrap_or(timeout.as_millis() as u64),
                ok: false,
                fragment_needed: false,
                sni_used: chosen_sni.clone(),
                detail: st,
            }
        } else {
            let (ok, ms, st) = probe_udp_once(sa, timeout);
            EndpointProbeResult {
                endpoint: sa.to_string(),
                transport: tr.to_string(),
                latency_ms: ms.unwrap_or(timeout.as_millis() as u64),
                ok,
                fragment_needed: false,
                sni_used: String::new(),
                detail: st,
            }
        }
    });

    results.sort_by_key(|r| (!r.ok, r.latency_ms));
    let working_count = results.iter().filter(|r| r.ok).count();
    let recommended_h2 = results
        .iter()
        .find(|r| r.ok && r.transport == "h2")
        .map(|r| r.endpoint.clone());
    let recommended_udp = results
        .iter()
        .find(|r| r.ok && (r.transport == "h3" || r.transport == "wg" || r.transport == "udp"))
        .map(|r| r.endpoint.clone());
    let fragment_recommended = results
        .iter()
        .find(|r| r.ok && r.transport == "h2")
        .map(|r| r.fragment_needed)
        .unwrap_or(false);

    let mut trimmed: Vec<EndpointProbeResult> = results.iter().filter(|r| r.ok).cloned().collect();
    if trimmed.len() < 12 {
        for r in results.into_iter().filter(|r| !r.ok).take(12 - trimmed.len()) {
            trimmed.push(r);
        }
    }

    EndpointScanReport {
        mode: mode.to_string(),
        tested_count,
        working_count,
        results: trimmed,
        recommended_h2,
        recommended_udp,
        recommended_sni: Some(chosen_sni),
        fragment_recommended,
    }
}

/// Fast ~2.5s pre-probe used by Smart Connect to select clean SNIs, fragmentation,
/// and top H2/UDP candidate peers before spawning `aether`.
pub fn build_smart_plan(user_sni: &str) -> SmartPlan {
    // Cap fast pre-probe to top 10 SNIs so Smart Connect stays snappy (~2s).
    let pre_snis: String = parse_sni_list(user_sni)
        .into_iter()
        .take(10)
        .collect::<Vec<_>>()
        .join(",");
    let sni_report = scan_snis(&pre_snis, None, 1200);
    let best_sni = sni_report
        .best_sni
        .clone()
        .unwrap_or_else(|| "chatgpt.com".to_string());
    let sni_csv = if sni_report.recommended_snis.is_empty() {
        parse_sni_list(user_sni)
            .into_iter()
            .take(4)
            .collect::<Vec<_>>()
            .join(",")
    } else {
        sni_report.recommended_snis.join(",")
    };

    let ep_report = scan_endpoints("all", "", &best_sni, 28, 1100);
    SmartPlan {
        best_h2_peer: ep_report.recommended_h2,
        best_udp_peer: ep_report.recommended_udp,
        sni_csv,
        needs_fragment: sni_report.needs_fragment || ep_report.fragment_recommended,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn client_hello_contains_sni_and_alpn() {
        let pkt = build_tls_client_hello("chatgpt.com");
        assert_eq!(pkt[0], 0x16); // TLS Handshake record
        assert_eq!(pkt[5], 0x01); // ClientHello
        assert!(pkt.windows(11).any(|w| w == b"chatgpt.com"));
        assert!(pkt.windows(2).any(|w| w == b"h2"));
    }

    #[test]
    fn parses_ips_ports_and_cidrs() {
        let list = parse_endpoint_targets(
            "162.159.198.54:443, 188.114.96.1, 162.159.192.0/29",
            &[443],
            true,
        );
        assert!(list.iter().any(|s| s.to_string() == "162.159.198.54:443"));
        assert!(list.iter().any(|s| s.to_string() == "188.114.96.1:443"));
        assert!(list.iter().any(|s| s.to_string() == "162.159.192.2:443"));
    }

    #[test]
    fn loopback_tls_and_udp_probes_succeed() {
        // Mock TLS server answering ClientHello (fragmented or direct) with a TLS ServerHello record.
        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let tcp_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = tcp_listener.accept() {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut buf = [0u8; 1024];
                    let mut got = 0usize;
                    let mut target = 5usize;
                    while got < target && got < buf.len() {
                        match s.read(&mut buf[got..]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                got += n;
                                if got >= 5 {
                                    target = 5 + (((buf[3] as usize) << 8) | (buf[4] as usize));
                                }
                            }
                        }
                    }
                    let _ = s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
                    let _ = s.flush();
                }
            }
        });

        let (ok, ms, st) = probe_tls_once(tcp_addr, "chatgpt.com", false, Duration::from_secs(2));
        assert!(ok, "direct tls probe failed: {st}");
        assert!(ms.is_some());
        assert_eq!(st, "server_hello");

        let (f_ok, _, f_st) =
            probe_tls_once(tcp_addr, "chatgpt.com", true, Duration::from_secs(2));
        assert!(f_ok, "fragment tls probe failed: {f_st}");
        let _ = tcp_thread.join();

        // Mock UDP QUIC/STUN responder.
        let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let udp_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            if let Ok((n, peer)) = udp_srv.recv_from(&mut buf) {
                assert!(n >= 20);
                let _ = udp_srv.send_to(&[0x80, 0x00, 0x00, 0x00, 0x00], peer);
            }
        });

        let (u_ok, u_ms, u_st) = probe_udp_once(udp_addr, Duration::from_secs(2));
        assert!(u_ok, "udp probe failed: {u_st}");
        assert!(u_ms.is_some());
        let _ = udp_thread.join();
    }
}
