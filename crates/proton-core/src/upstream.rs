//! WireGuard UDP carrier. Supports direct UDP and SOCKS5 UDP ASSOCIATE so
//! Proton's inner WireGuard UDP can travel through a TCP underlay (Aether H2
//! MASQUE CONNECT-IP or a sing-box VLESS/Trojan SOCKS helper). This is what
//! lets Proton work on Iranian networks where raw UDP is heavily disrupted:
//! only the local loopback leg is UDP; the outer trip to the underlay egress is
//! TCP/443.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[derive(Clone, Debug)]
struct ProxyConfig {
    host: String,
    port: u16,
    username: String,
    password: String,
}

struct Socks5Conn {
    udp: UdpSocket,
    relay: SocketAddr,
    control: TcpStream,
}

struct TcpConn {
    stream: TcpStream,
    rx_buf: Vec<u8>,
}

pub struct UdpTransport {
    kind: TransportKind,
}

enum TransportKind {
    Direct {
        sock: UdpSocket,
        target: SocketAddr,
    },
    Socks5 {
        proxy: ProxyConfig,
        target: SocketAddr,
        target_header: Vec<u8>,
        conn: Option<Socks5Conn>,
    },
    Socks5Tcp {
        proxy: ProxyConfig,
        target: SocketAddr,
        conn: Option<TcpConn>,
    },
    DirectTcp {
        target: SocketAddr,
        conn: Option<TcpConn>,
    },
}

async fn connect_socks5(
    proxy: &ProxyConfig,
    target: SocketAddr,
    tcp_timeout: Duration,
) -> Result<Socks5Conn, String> {
    let mut stream = tokio::time::timeout(
        tcp_timeout,
        TcpStream::connect((proxy.host.as_str(), proxy.port)),
    )
    .await
    .map_err(|_| format!("SOCKS5 upstream connect timeout: {}:{}", proxy.host, proxy.port))?
    .map_err(|e| format!("SOCKS5 upstream connect failed ({}:{}): {e}", proxy.host, proxy.port))?;
    let _ = stream.set_nodelay(true);
    let proxy_ip = stream
        .peer_addr()
        .map_err(|e| format!("SOCKS5 peer addr: {e}"))?
        .ip();

    socks5_handshake(&mut stream, proxy).await?;
    let relay_raw = socks5_udp_associate(&mut stream).await?;
    let relay = if relay_raw.ip().is_unspecified() {
        SocketAddr::new(proxy_ip, relay_raw.port())
    } else {
        relay_raw
    };
    crate::debug_log(format!("socks5 UDP relay address {relay} for target {target}"));
    let bind = if relay.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let udp = UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("bind local UDP relay socket: {e}"))?;
    Ok(Socks5Conn {
        udp,
        relay,
        control: stream,
    })
}

/// Re-establish a dropped SOCKS5 UDP association. Used when the helper proxy
/// is briefly restarting/reloading (for example when the main sing-box config
/// replaces a helper-only config on Android).
async fn reconnect_socks5(proxy: &ProxyConfig, target: SocketAddr) -> Option<Socks5Conn> {
    const ATTEMPTS: usize = 30;
    for attempt in 0..ATTEMPTS {
        match connect_socks5(proxy, target, Duration::from_secs(4)).await {
            Ok(conn) => {
                crate::debug_log(format!(
                    "socks5 UDP association restored (attempt {})",
                    attempt + 1
                ));
                return Some(conn);
            }
            Err(err) => {
                crate::debug_log(format!(
                    "socks5 UDP reconnect attempt {} failed: {err}",
                    attempt + 1
                ));
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }
    None
}

async fn connect_direct_tcp(target: SocketAddr, tcp_timeout: Duration) -> Result<TcpConn, String> {
    let stream = tokio::time::timeout(tcp_timeout, TcpStream::connect(target))
        .await
        .map_err(|_| format!("direct WireGuardTCP connect timeout: {target}"))?
        .map_err(|e| format!("direct WireGuardTCP connect failed ({target}): {e}"))?;
    let _ = stream.set_nodelay(true);
    crate::debug_log(format!("direct TCP stream connected for WireGuardTCP target {target}"));
    Ok(TcpConn {
        stream,
        rx_buf: Vec::with_capacity(4096),
    })
}

async fn reconnect_direct_tcp(target: SocketAddr) -> Option<TcpConn> {
    for attempt in 1..=4 {
        match connect_direct_tcp(target, Duration::from_secs(6)).await {
            Ok(conn) => {
                crate::debug_log(format!(
                    "direct WireGuardTCP stream restored (attempt {attempt})"
                ));
                return Some(conn);
            }
            Err(err) => {
                crate::debug_log(format!(
                    "direct WireGuardTCP reconnect attempt {attempt} failed: {err}"
                ));
                tokio::time::sleep(Duration::from_millis(250 * attempt as u64)).await;
            }
        }
    }
    None
}

async fn connect_socks5_tcp(
    proxy: &ProxyConfig,
    target: SocketAddr,
    tcp_timeout: Duration,
) -> Result<TcpConn, String> {
    let mut stream = tokio::time::timeout(
        tcp_timeout,
        TcpStream::connect((proxy.host.as_str(), proxy.port)),
    )
    .await
    .map_err(|_| format!("SOCKS5 TCP upstream connect timeout: {}:{}", proxy.host, proxy.port))?
    .map_err(|e| format!("SOCKS5 TCP upstream connect failed ({}:{}): {e}", proxy.host, proxy.port))?;
    let _ = stream.set_nodelay(true);
    socks5_handshake(&mut stream, proxy).await?;
    socks5_connect(&mut stream, target).await?;
    crate::debug_log(format!("socks5 TCP stream connected for WireGuardTCP target {target}"));
    Ok(TcpConn {
        stream,
        rx_buf: Vec::with_capacity(4096),
    })
}

async fn reconnect_socks5_tcp(proxy: &ProxyConfig, target: SocketAddr) -> Option<TcpConn> {
    for attempt in 1..=4 {
        match connect_socks5_tcp(proxy, target, Duration::from_secs(6)).await {
            Ok(conn) => {
                crate::debug_log(format!(
                    "socks5 WireGuardTCP stream restored (attempt {attempt})"
                ));
                return Some(conn);
            }
            Err(err) => {
                crate::debug_log(format!(
                    "socks5 WireGuardTCP reconnect attempt {attempt} failed: {err}"
                ));
                tokio::time::sleep(Duration::from_millis(250 * attempt as u64)).await;
            }
        }
    }
    None
}

impl UdpTransport {
    pub async fn direct(target: SocketAddr) -> Result<Self, String> {
        let bind = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let sock = UdpSocket::bind(bind)
            .await
            .map_err(|e| format!("bind direct UDP socket: {e}"))?;
        Ok(Self {
            kind: TransportKind::Direct { sock, target },
        })
    }

    pub async fn socks5(proxy_url: &str, target: SocketAddr) -> Result<Self, String> {
        let proxy = parse_proxy_url(proxy_url)?;
        crate::debug_log(format!(
            "socks5 upstream connect {}:{} for target {}",
            proxy.host, proxy.port, target
        ));
        let conn = connect_socks5(&proxy, target, Duration::from_secs(12)).await?;
        let target_header = encode_socks5_addr(target);
        Ok(Self {
            kind: TransportKind::Socks5 {
                proxy,
                target,
                target_header,
                conn: Some(conn),
            },
        })
    }

    /// Connect Proton WireGuard over TCP (2-byte big-endian length prefix) via
    /// SOCKS5 `CONNECT` so TCP-only entry hops (Lantern, Psiphon, CF Worker)
    /// can carry WireGuard without UDP ASSOCIATE support.
    pub async fn socks5_tcp(proxy_url: &str, target: SocketAddr) -> Result<Self, String> {
        let proxy = parse_proxy_url(proxy_url)?;
        crate::debug_log(format!(
            "socks5 TCP upstream connect {}:{} for WireGuardTCP target {}",
            proxy.host, proxy.port, target
        ));
        let conn = connect_socks5_tcp(&proxy, target, Duration::from_secs(12)).await?;
        Ok(Self {
            kind: TransportKind::Socks5Tcp {
                proxy,
                target,
                conn: Some(conn),
            },
        })
    }

    /// Connect Proton WireGuard directly over TCP (2-byte big-endian length
    /// prefix framing) without an upstream SOCKS5 proxy.
    pub async fn direct_tcp(target: SocketAddr) -> Result<Self, String> {
        crate::debug_log(format!("direct WireGuardTCP connect to {target}"));
        let conn = connect_direct_tcp(target, Duration::from_secs(12)).await?;
        Ok(Self {
            kind: TransportKind::DirectTcp {
                target,
                conn: Some(conn),
            },
        })
    }

    pub fn is_socks5(&self) -> bool {
        matches!(self.kind, TransportKind::Socks5 { .. } | TransportKind::Socks5Tcp { .. })
    }

    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            TransportKind::Direct { .. } => "udp",
            TransportKind::DirectTcp { .. } => "tcp",
            TransportKind::Socks5 { .. } => "socks5-udp",
            TransportKind::Socks5Tcp { .. } => "socks5-tcp",
        }
    }

    pub async fn send(&mut self, payload: &[u8]) -> Result<(), String> {
        match &mut self.kind {
            TransportKind::Direct { sock, target } => sock
                .send_to(payload, *target)
                .await
                .map(|_| ())
                .map_err(|e| format!("direct UDP send: {e}")),
            TransportKind::Socks5 {
                proxy,
                target,
                target_header,
                conn,
            } => {
                // A helper restart/reload closes the SOCKS5 control stream.
                // Detect that before sending so the first packet after the
                // reload opens a fresh association instead of going to a dead
                // relay socket.
                if conn.is_some() {
                    let alive = {
                        let c = conn.as_mut().expect("socks5 connected");
                        let mut peek = [0u8; 1];
                        match c.control.try_read(&mut peek) {
                            Ok(0) => false,
                            Ok(_) => true,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => true,
                            Err(_) => false,
                        }
                    };
                    if !alive {
                        crate::debug_log(
                            "socks5 UDP control closed before send; reconnecting",
                        );
                        *conn = None;
                    }
                }
                if conn.is_none() {
                    match reconnect_socks5(proxy, *target).await {
                        Some(c) => *conn = Some(c),
                        None => return Err("SOCKS5 upstream unavailable".into()),
                    }
                }
                let mut packet = Vec::with_capacity(3 + target_header.len() + payload.len());
                packet.extend_from_slice(&[0, 0, 0]);
                packet.extend_from_slice(target_header);
                packet.extend_from_slice(payload);
                let result = {
                    let c = conn.as_ref().expect("socks5 connected");
                    c.udp.send_to(&packet, c.relay).await
                };
                match result {
                    Ok(_) => Ok(()),
                    Err(e) => {
                        *conn = None;
                        Err(format!("SOCKS5 UDP send: {e}"))
                    }
                }
            }
            TransportKind::Socks5Tcp {
                proxy,
                target,
                conn,
            } => {
                let len = u16::try_from(payload.len())
                    .map_err(|_| format!("WireGuardTCP frame too large: {}", payload.len()))?;
                if conn.is_none() {
                    match reconnect_socks5_tcp(proxy, *target).await {
                        Some(c) => *conn = Some(c),
                        None => return Err("SOCKS5 TCP upstream unavailable".into()),
                    }
                }
                let mut frame = Vec::with_capacity(2 + payload.len());
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(payload);
                let result = {
                    let c = conn.as_mut().expect("socks5 tcp connected");
                    c.stream.write_all(&frame).await
                };
                match result {
                    Ok(_) => Ok(()),
                    Err(e) => {
                        *conn = None;
                        Err(format!("SOCKS5 TCP send: {e}"))
                    }
                }
            }
            TransportKind::DirectTcp { target, conn } => {
                let len = u16::try_from(payload.len())
                    .map_err(|_| format!("WireGuardTCP frame too large: {}", payload.len()))?;
                if conn.is_none() {
                    match reconnect_direct_tcp(*target).await {
                        Some(c) => *conn = Some(c),
                        None => return Err("direct WireGuardTCP unavailable".into()),
                    }
                }
                let mut frame = Vec::with_capacity(2 + payload.len());
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(payload);
                let result = {
                    let c = conn.as_mut().expect("direct tcp connected");
                    c.stream.write_all(&frame).await
                };
                match result {
                    Ok(_) => Ok(()),
                    Err(e) => {
                        *conn = None;
                        Err(format!("direct TCP send: {e}"))
                    }
                }
            }
        }
    }

    /// Receive one decapsulated UDP datagram (Proton WireGuard wire packet).
    /// Returns `None` when the transport is closed/unavailable.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        match &mut self.kind {
            TransportKind::Direct { sock, target } => {
                let mut buf = vec![0u8; 65535];
                loop {
                    let (n, from) = sock.recv_from(&mut buf).await.ok()?;
                    if from.ip() != target.ip() || from.port() != target.port() {
                        continue;
                    }
                    return Some(buf[..n].to_vec());
                }
            }
            TransportKind::Socks5 {
                proxy,
                target,
                target_header,
                conn,
            } => {
                let mut buf = vec![0u8; 65535];
                loop {
                    if conn.is_none() {
                        match reconnect_socks5(proxy, *target).await {
                            Some(c) => *conn = Some(c),
                            None => {
                                crate::debug_log("socks5 upstream unavailable while waiting for reply");
                                return None;
                            }
                        }
                    }
                    enum Outcome {
                        Datagram(usize),
                        Lost,
                    }
                    // Keep the connection inside `conn` across the select so a
                    // cancelled recv future (e.g. WireGuard timer tick) never
                    // loses an established association.
                    let outcome = {
                        let c = conn.as_mut().expect("socks5 connected");
                        let mut ctrl_buf = [0u8; 64];
                        let mut close_check = std::pin::pin!(c.control.read(&mut ctrl_buf));
                        let mut udp_recv = std::pin::pin!(c.udp.recv_from(&mut buf));
                        tokio::select! {
                            biased;
                            res = &mut close_check => {
                                let _ = res;
                                Outcome::Lost
                            }
                            res = &mut udp_recv => match res {
                                Ok((n, _from)) => Outcome::Datagram(n),
                                Err(_) => Outcome::Lost,
                            }
                        }
                    };
                    match outcome {
                        Outcome::Datagram(n) => {
                            if let Some(payload) =
                                decode_socks5_datagram(&buf[..n], target_header)
                            {
                                return Some(payload);
                            }
                        }
                        Outcome::Lost => {
                            crate::debug_log("socks5 UDP association lost; reconnecting");
                            *conn = None;
                            tokio::time::sleep(Duration::from_millis(150)).await;
                        }
                    }
                }
            }
            TransportKind::Socks5Tcp {
                proxy,
                target,
                conn,
            } => {
                let mut tmp = [0u8; 4096];
                loop {
                    if conn.is_none() {
                        match reconnect_socks5_tcp(proxy, *target).await {
                            Some(c) => *conn = Some(c),
                            None => {
                                crate::debug_log("socks5 TCP upstream unavailable while waiting for reply");
                                return None;
                            }
                        }
                    }
                    let c = conn.as_mut().expect("socks5 tcp connected");
                    // Extract any complete 2-byte big-endian framed packet already buffered.
                    if c.rx_buf.len() >= 2 {
                        let frame_len = u16::from_be_bytes([c.rx_buf[0], c.rx_buf[1]]) as usize;
                        if frame_len == 0 {
                            c.rx_buf.drain(..2);
                            continue;
                        }
                        if c.rx_buf.len() >= 2 + frame_len {
                            let payload = c.rx_buf[2..2 + frame_len].to_vec();
                            c.rx_buf.drain(..2 + frame_len);
                            return Some(payload);
                        }
                    }
                    // Cancel-safe single read into tmp; partial frame bytes stay in rx_buf.
                    match c.stream.read(&mut tmp).await {
                        Ok(0) => {
                            crate::debug_log("socks5 WireGuardTCP EOF; reconnecting");
                            *conn = None;
                            tokio::time::sleep(Duration::from_millis(150)).await;
                        }
                        Ok(n) => {
                            c.rx_buf.extend_from_slice(&tmp[..n]);
                        }
                        Err(e) => {
                            crate::debug_log(format!("socks5 WireGuardTCP read error: {e}; reconnecting"));
                            *conn = None;
                            tokio::time::sleep(Duration::from_millis(150)).await;
                        }
                    }
                }
            }
            TransportKind::DirectTcp { target, conn } => {
                let mut tmp = [0u8; 4096];
                loop {
                    if conn.is_none() {
                        match reconnect_direct_tcp(*target).await {
                            Some(c) => *conn = Some(c),
                            None => {
                                crate::debug_log("direct WireGuardTCP unavailable while waiting for reply");
                                return None;
                            }
                        }
                    }
                    let c = conn.as_mut().expect("direct tcp connected");
                    if c.rx_buf.len() >= 2 {
                        let frame_len = u16::from_be_bytes([c.rx_buf[0], c.rx_buf[1]]) as usize;
                        if frame_len == 0 {
                            c.rx_buf.drain(..2);
                            continue;
                        }
                        if c.rx_buf.len() >= 2 + frame_len {
                            let payload = c.rx_buf[2..2 + frame_len].to_vec();
                            c.rx_buf.drain(..2 + frame_len);
                            return Some(payload);
                        }
                    }
                    match c.stream.read(&mut tmp).await {
                        Ok(0) => {
                            crate::debug_log("direct WireGuardTCP EOF; reconnecting");
                            *conn = None;
                            tokio::time::sleep(Duration::from_millis(150)).await;
                        }
                        Ok(n) => {
                            c.rx_buf.extend_from_slice(&tmp[..n]);
                        }
                        Err(e) => {
                            crate::debug_log(format!("direct WireGuardTCP read error: {e}; reconnecting"));
                            *conn = None;
                            tokio::time::sleep(Duration::from_millis(150)).await;
                        }
                    }
                }
            }
        }
    }
}

fn parse_proxy_url(raw: &str) -> Result<ProxyConfig, String> {
    let url = url::Url::parse(raw.trim()).map_err(|e| format!("invalid upstream URL: {e}"))?;
    match url.scheme() {
        "socks5" | "socks5h" | "socks" => {}
        other => return Err(format!("unsupported upstream scheme: {other}")),
    }
    let host = url
        .host_str()
        .ok_or_else(|| "upstream SOCKS5 host missing".to_string())?
        .to_string();
    let port = url.port().unwrap_or(1080);
    let username = percent_decode(url.username());
    let password = percent_decode(url.password().unwrap_or(""));
    Ok(ProxyConfig {
        host,
        port,
        username,
        password,
    })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn socks5_handshake(stream: &mut TcpStream, proxy: &ProxyConfig) -> Result<(), String> {
    let has_auth = !proxy.username.is_empty() || !proxy.password.is_empty();
    let greeting: &[u8] = if has_auth { &[5, 2, 0, 2] } else { &[5, 1, 0] };
    stream
        .write_all(greeting)
        .await
        .map_err(|e| format!("SOCKS5 greeting write: {e}"))?;
    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .await
        .map_err(|e| format!("SOCKS5 greeting read: {e}"))?;
    if resp[0] != 5 {
        return Err("upstream is not a SOCKS5 proxy".into());
    }
    match resp[1] {
        0 => Ok(()),
        2 => {
            if !has_auth {
                return Err("SOCKS5 proxy requested authentication".into());
            }
            let user = proxy.username.as_bytes();
            let pass = proxy.password.as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err("SOCKS5 credentials too long".into());
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(1);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream
                .write_all(&auth)
                .await
                .map_err(|e| format!("SOCKS5 auth write: {e}"))?;
            let mut ar = [0u8; 2];
            stream
                .read_exact(&mut ar)
                .await
                .map_err(|e| format!("SOCKS5 auth read: {e}"))?;
            if ar[0] != 1 || ar[1] != 0 {
                return Err("SOCKS5 authentication rejected".into());
            }
            Ok(())
        }
        0xff => Err("SOCKS5 proxy rejected all authentication methods".into()),
        other => Err(format!("SOCKS5 chose unsupported auth method: {other}")),
    }
}

async fn socks5_connect(stream: &mut TcpStream, target: SocketAddr) -> Result<(), String> {
    let mut req = Vec::with_capacity(22);
    req.extend_from_slice(&[5, 1, 0]);
    req.extend_from_slice(&encode_socks5_addr(target));
    stream
        .write_all(&req)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT write: {e}"))?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT read: {e}"))?;
    if head[0] != 5 {
        return Err("invalid SOCKS5 reply version".into());
    }
    if head[1] != 0 {
        return Err(format!("SOCKS5 CONNECT rejected (code {})", head[1]));
    }
    let _ = read_socks5_addr(stream, head[3])
        .await
        .map_err(|e| format!("SOCKS5 CONNECT bind address: {e}"))?;
    Ok(())
}

async fn socks5_udp_associate(stream: &mut TcpStream) -> Result<SocketAddr, String> {
    // UDP ASSOCIATE, client expects to send from any local port -> 0.0.0.0:0
    stream
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| format!("SOCKS5 UDP ASSOCIATE write: {e}"))?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| format!("SOCKS5 UDP ASSOCIATE read: {e}"))?;
    if head[0] != 5 {
        return Err("invalid SOCKS5 reply version".into());
    }
    if head[1] != 0 {
        return Err(format!("SOCKS5 UDP ASSOCIATE rejected (code {})", head[1]));
    }
    let addr = read_socks5_addr(stream, head[3])
        .await
        .map_err(|e| format!("SOCKS5 UDP relay address: {e}"))?;
    Ok(addr)
}

async fn read_socks5_addr(stream: &mut TcpStream, atyp: u8) -> Result<SocketAddr, String> {
    match atyp {
        1 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        4 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|e| e.to_string())?;
            let mut host = vec![0u8; len[0] as usize];
            stream.read_exact(&mut host).await.map_err(|e| e.to_string())?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await.map_err(|e| e.to_string())?;
            let host_str = String::from_utf8(host).map_err(|_| "invalid relay hostname".to_string())?;
            let port = u16::from_be_bytes(port);
            // Relay hostname is almost always loopback; resolve locally.
            let ip: IpAddr = host_str
                .parse()
                .map_err(|_| format!("SOCKS5 relay returned non-IP hostname: {host_str}"))?;
            Ok(SocketAddr::new(ip, port))
        }
        other => Err(format!("unsupported SOCKS5 ATYP {other}")),
    }
}

fn encode_socks5_addr(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::new();
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(4);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

fn decode_socks5_datagram(packet: &[u8], expected_target_header: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return None;
    }
    let atyp = packet[3];
    let header_len = match atyp {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => {
            let len = *packet.get(4)? as usize;
            4 + 1 + len + 2
        }
        _ => return None,
    };
    if packet.len() < header_len {
        return None;
    }
    // Prefer packets that came back from the Proton entry (or any valid if a
    // relay rewrites the source). We keep the payload; BoringTun authenticates.
    let _ = expected_target_header;
    Some(packet[header_len..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn direct_udp_roundtrip() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let (n, from) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..n], from).await.unwrap();
        });
        let mut t = UdpTransport::direct(echo_addr).await.unwrap();
        t.send(b"hello-wg").await.unwrap();
        let got = t.recv().await.unwrap();
        assert_eq!(got, b"hello-wg");
    }

    #[tokio::test]
    async fn socks5_udp_associate_roundtrip() {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        // Mock SOCKS5 proxy with UDP relay that echoes datagram payloads.
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            tcp.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [5, 1, 0]);
            tcp.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            tcp.read_exact(&mut req).await.unwrap();
            assert_eq!(req[1], 3);
            let mut reply = vec![5u8, 0, 0, 1];
            if let SocketAddr::V4(v4) = relay_addr {
                reply.extend_from_slice(&v4.ip().octets());
                reply.extend_from_slice(&v4.port().to_be_bytes());
            }
            tcp.write_all(&reply).await.unwrap();
            let mut buf = [0u8; 2048];
            let (n, from) = relay.recv_from(&mut buf).await.unwrap();
            // Echo back with same SOCKS5 UDP header.
            relay.send_to(&buf[..n], from).await.unwrap();
            // Keep TCP open until client drops.
            let mut tmp = [0u8; 1];
            let _ = tcp.read(&mut tmp).await;
        });

        let target: SocketAddr = "1.2.3.4:51820".parse().unwrap();
        let mut t = UdpTransport::socks5(&format!("socks5://{proxy_addr}"), target)
            .await
            .unwrap();
        t.send(b"wg-packet").await.unwrap();
        let got = t.recv().await.unwrap();
        assert_eq!(got, b"wg-packet");
    }

    #[tokio::test]
    async fn rust_socks5_client_works_through_singbox_socks_inbound() {
        let sb = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../cores/sing-box/bin/sing-box");
        if !sb.is_file() {
            eprintln!("sing-box binary not found; skipping sing-box SOCKS5 UDP test");
            return;
        }
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                let Ok((n, from)) = echo.recv_from(&mut buf).await else {
                    break;
                };
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let dir = std::env::temp_dir().join(format!("sb-socks-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = serde_json::json!({
            "log": {"level": "debug"},
            "inbounds": [{
                "type": "socks",
                "tag": "helper-in",
                "listen": "127.0.0.1",
                "listen_port": port
            }],
            "outbounds": [
                {"type": "direct", "tag": "prefix"},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {
                "final": "direct",
                "auto_detect_interface": true,
                "rules": [{"inbound": ["helper-in"], "outbound": "prefix"}]
            }
        });
        let cfg_path = dir.join("config.json");
        std::fs::write(&cfg_path, cfg.to_string()).unwrap();
        let log_path = dir.join("sb.log");
        let log_file = std::fs::File::create(&log_path).unwrap();
        let log_err = log_file.try_clone().unwrap();
        let mut child = std::process::Command::new(&sb)
            .args(["run", "-c"])
            .arg(&cfg_path)
            .arg("-D")
            .arg(&dir)
            .stdout(std::process::Stdio::from(log_file))
            .stderr(std::process::Stdio::from(log_err))
            .spawn()
            .unwrap();
        let mut ready = false;
        for _ in 0..80 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&dir);
            panic!("sing-box did not start: {log}");
        }
        let mut t = UdpTransport::socks5(&format!("socks5://127.0.0.1:{port}"), echo_addr)
            .await
            .unwrap();
        t.send(b"hello-singbox-socks").await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), t.recv())
            .await
            .expect("sing-box SOCKS5 UDP reply timeout")
            .expect("sing-box SOCKS5 UDP closed");
        assert_eq!(got, b"hello-singbox-socks");
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn socks5_transport_reconnects_after_control_stream_closes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, from)) = relay.recv_from(&mut buf).await else {
                    break;
                };
                let _ = relay.send_to(&buf[..n], from).await;
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut session = 0usize;
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                session += 1;
                let session_id = session;
                tokio::spawn(async move {
                    let mut greet = [0u8; 3];
                    if tcp.read_exact(&mut greet).await.is_err() {
                        return;
                    }
                    let _ = tcp.write_all(&[5, 0]).await;
                    let mut req = [0u8; 10];
                    if tcp.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let mut reply = vec![5u8, 0, 0, 1];
                    if let SocketAddr::V4(v4) = relay_addr {
                        reply.extend_from_slice(&v4.ip().octets());
                        reply.extend_from_slice(&v4.port().to_be_bytes());
                    }
                    let _ = tcp.write_all(&reply).await;
                    if session_id == 1 {
                        // Simulate a helper/daemon reload closing the first
                        // UDP association's TCP control connection.
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    } else {
                        let mut hold = [0u8; 1];
                        let _ = tcp.read(&mut hold).await;
                    }
                });
            }
        });

        let target: SocketAddr = "1.2.3.4:51820".parse().unwrap();
        let mut t = UdpTransport::socks5(&format!("socks5://{proxy_addr}"), target)
            .await
            .unwrap();
        t.send(b"first").await.unwrap();
        assert_eq!(t.recv().await.unwrap(), b"first");
        // Wait for the first control connection to be closed by the proxy.
        tokio::time::sleep(Duration::from_millis(250)).await;
        t.send(b"second").await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(4), t.recv())
            .await
            .expect("reconnected UDP reply timeout")
            .expect("transport closed");
        assert_eq!(got, b"second");
    }

    #[tokio::test]
    async fn socks5_tcp_roundtrip_and_fragmented_frames() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            tcp.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [5, 1, 0]);
            tcp.write_all(&[5, 0]).await.unwrap();
            // SOCKS5 CONNECT IPv4
            let mut req = [0u8; 10];
            tcp.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[5, 1, 0, 1]);
            tcp.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();

            // Read first framed packet and echo back split across two writes
            // to exercise cancel-safe partial frame buffering.
            let mut len_buf = [0u8; 2];
            tcp.read_exact(&mut len_buf).await.unwrap();
            let n = u16::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; n];
            tcp.read_exact(&mut body).await.unwrap();
            let mut framed = Vec::with_capacity(2 + n);
            framed.extend_from_slice(&len_buf);
            framed.extend_from_slice(&body);
            tcp.write_all(&framed[..1]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            tcp.write_all(&framed[1..]).await.unwrap();

            // Send two coalesced frames back in one write after receiving second.
            tcp.read_exact(&mut len_buf).await.unwrap();
            let n2 = u16::from_be_bytes(len_buf) as usize;
            let mut body2 = vec![0u8; n2];
            tcp.read_exact(&mut body2).await.unwrap();
            let mut both = Vec::new();
            both.extend_from_slice(&(body2.len() as u16).to_be_bytes());
            both.extend_from_slice(&body2);
            both.extend_from_slice(&(3u16).to_be_bytes());
            both.extend_from_slice(b"end");
            tcp.write_all(&both).await.unwrap();
        });

        let target: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let mut t = UdpTransport::socks5_tcp(&format!("socks5://{proxy_addr}"), target)
            .await
            .unwrap();
        assert_eq!(t.kind_name(), "socks5-tcp");
        t.send(b"hello-wg-tcp").await.unwrap();
        assert_eq!(t.recv().await.unwrap(), b"hello-wg-tcp");
        t.send(b"coalesced").await.unwrap();
        assert_eq!(t.recv().await.unwrap(), b"coalesced");
        assert_eq!(t.recv().await.unwrap(), b"end");
    }
}
