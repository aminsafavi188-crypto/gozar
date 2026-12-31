//! In-memory userspace network stack for the Proton WireGuard tunnel.
//!
//! `ts_netstack_smoltcp` turns raw IP packets from BoringTun into async TCP/UDP
//! sockets and back, so the sidecar needs no root or `/dev/tun`: the Android
//! `libbox` TUN front-end reaches this sidecar via its local SOCKS5 server.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ts_netstack_smoltcp::netcore::{Channel, Config, HasChannel, NetstackControl};
use ts_netstack_smoltcp::netsock::{CreateSocket, TcpStream as StackTcpStream, UdpSocket as StackUdpSocket};
use ts_netstack_smoltcp::{piped, WakingPipeReceiver, WakingPipeSender};

pub const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 2);
pub const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 1);
pub const DNS_SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(SERVER_IP), 53);
pub const AGENT_SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(SERVER_IP), 65432);

pub struct PipeEndpoint {
    /// Packets from inside the tunnel (decapsulated by WireGuard) enter the
    /// netstack here.
    pub inbound: WakingPipeSender,
    /// IP packets emitted by the netstack (to be encapsulated by WireGuard).
    pub outbound: WakingPipeReceiver,
}

struct JoinGuard(tokio::task::JoinHandle<()>);
impl Drop for JoinGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
pub struct StackHandle {
    channel: Channel,
    next_port: Arc<AtomicU16>,
    _join: Arc<JoinGuard>,
}

impl StackHandle {
    pub async fn start(mtu: u16) -> Result<(Self, PipeEndpoint), String> {
        Self::start_with_ip(IpAddr::V4(CLIENT_IP), mtu).await
    }

    pub async fn start_with_ip(ip: IpAddr, mtu: u16) -> Result<(Self, PipeEndpoint), String> {
        let config = Config {
            command_channel_capacity: Some(256),
            mtu: mtu as usize,
            tcp_buffer_size: 64 * 1024,
            tcp_nagle_enabled: false,
            ..Config::default()
        };
        let (stack, pipe) = piped(config);
        let channel = stack.command_channel();
        let join = stack.spawn_tokio();
        let guard = Arc::new(JoinGuard(join));
        tokio::time::timeout(Duration::from_secs(10), channel.set_ips([ip]))
            .await
            .map_err(|_| "netstack set_ips timed out".to_string())?
            .map_err(|e| format!("netstack set_ips failed: {e}"))?;
        let mut seed_bytes = [0u8; 2];
        let _ = getrandom::getrandom(&mut seed_bytes);
        let initial_port = 20000 + (u16::from_ne_bytes(seed_bytes) % 40000);
        let handle = Self {
            channel,
            next_port: Arc::new(AtomicU16::new(initial_port)),
            _join: guard,
        };
        let endpoint = PipeEndpoint {
            inbound: pipe.tx,
            outbound: pipe.rx,
        };
        Ok((handle, endpoint))
    }

    #[cfg(test)]
    pub(crate) async fn listen_tcp(
        &self,
        remote: SocketAddr,
    ) -> Result<ts_netstack_smoltcp::netsock::TcpListener, String> {
        self.channel
            .tcp_listen(remote)
            .await
            .map_err(|e| format!("tcp listen failed: {e}"))
    }

    #[cfg(test)]
    pub(crate) async fn bind_udp_at(&self, local: SocketAddr) -> Result<StackUdpSocket, String> {
        self.channel
            .udp_bind(local)
            .await
            .map_err(|e| format!("udp bind failed: {e}"))
    }

    pub fn next_port(&self) -> u16 {
        let raw = self.next_port.fetch_add(1, Ordering::Relaxed);
        20000 + (raw % 40000)
    }

    pub async fn tcp_connect(
        &self,
        remote: SocketAddr,
        timeout: Duration,
    ) -> Result<StackTcpStream, String> {
        let mut last_err = String::new();
        for _ in 0..8 {
            let local = SocketAddr::new(IpAddr::V4(CLIENT_IP), self.next_port());
            match tokio::time::timeout(timeout, self.channel.tcp_connect(local, remote)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => last_err = format!("tcp connect {remote} failed: {e}"),
                Err(_) => last_err = format!("tcp connect {remote} timed out"),
            }
        }
        Err(last_err)
    }

    pub async fn udp_bind(&self) -> Result<StackUdpSocket, String> {
        let mut last_err = String::new();
        for _ in 0..8 {
            let local = SocketAddr::new(IpAddr::V4(CLIENT_IP), self.next_port());
            match self.channel.udp_bind(local).await {
                Ok(sock) => return Ok(sock),
                Err(e) => last_err = format!("udp bind {local} failed: {e}"),
            }
        }
        Err(last_err)
    }
}

/// In-tunnel DNS resolver talking to Proton's `10.2.0.1:53`.
pub struct DnsResolver {
    stack: StackHandle,
    cache: Mutex<HashMap<String, (Ipv4Addr, Instant)>>,
}

impl DnsResolver {
    pub fn new(stack: StackHandle) -> Self {
        Self {
            stack,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub async fn resolve(&self, host: &str) -> Result<Ipv4Addr, String> {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Err("empty_dns_name".into());
        }
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Ok(ip);
        }
        if host.parse::<std::net::Ipv6Addr>().is_ok() {
            return Err("ipv6_not_supported".into());
        }
        if let Ok(cache) = self.cache.lock() {
            if let Some((ip, at)) = cache.get(&host) {
                if at.elapsed() < Duration::from_secs(120) {
                    return Ok(*ip);
                }
            }
        }
        let id = (self.stack.next_port() as u16) ^ 0x5a3c;
        let query = build_dns_query(id, &host)?;
        let sock = self.stack.udp_bind().await?;
        let mut last_err = "dns_timeout".to_string();
        for _attempt in 0..2 {
            sock.send_to(DNS_SERVER, &query)
                .await
                .map_err(|e| format!("dns send failed: {e}"))?;
            let mut buf = vec![0u8; 1232];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            loop {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                match tokio::time::timeout(deadline - now, sock.recv_from(&mut buf)).await {
                    Ok(Ok((_from, n))) => {
                        match parse_dns_a(&buf[..n], id) {
                            Ok(ips) if !ips.is_empty() => {
                                let ip = ips[0];
                                if let Ok(mut cache) = self.cache.lock() {
                                    cache.insert(host.clone(), (ip, Instant::now()));
                                }
                                return Ok(ip);
                            }
                            Ok(_) => {
                                last_err = "dns_no_a_record".into();
                                break;
                            }
                            Err(DnsError::Mismatch) => continue,
                            Err(DnsError::NxDomain) => {
                                return Err("dns_nxdomain".into());
                            }
                            Err(e) => {
                                last_err = e.to_string();
                                break;
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        last_err = format!("dns recv failed: {e}");
                        break;
                    }
                    Err(_) => {
                        last_err = "dns_timeout".into();
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }
}

fn build_dns_query(id: u16, domain: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid_dns_name".into());
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
enum DnsError {
    TooShort,
    Mismatch,
    NxDomain,
    ServFail,
    Malformed,
}

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Result<usize, DnsError> {
    let mut jumps = 0;
    loop {
        let len = *packet.get(offset).ok_or(DnsError::Malformed)?;
        if len == 0 {
            return Ok(offset + 1);
        }
        if len & 0xC0 == 0xC0 {
            if packet.len() < offset + 2 {
                return Err(DnsError::Malformed);
            }
            return Ok(offset + 2);
        }
        if len & 0xC0 != 0 {
            return Err(DnsError::Malformed);
        }
        offset += 1 + len as usize;
        if offset > packet.len() || jumps > 64 {
            return Err(DnsError::Malformed);
        }
        jumps += 1;
    }
}

fn parse_dns_a(packet: &[u8], expected_id: u16) -> Result<Vec<Ipv4Addr>, DnsError> {
    if packet.len() < 12 {
        return Err(DnsError::TooShort);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expected_id {
        return Err(DnsError::Mismatch);
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(DnsError::Malformed);
    }
    match flags & 0x000F {
        0 => {}
        3 => return Err(DnsError::NxDomain),
        2 => return Err(DnsError::ServFail),
        _ => return Err(DnsError::Malformed),
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        offset = offset.checked_add(4).ok_or(DnsError::Malformed)?;
        if offset > packet.len() {
            return Err(DnsError::Malformed);
        }
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return Err(DnsError::Malformed);
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let class = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > packet.len() {
            return Err(DnsError::Malformed);
        }
        if rtype == 1 && class == 1 && rdlen == 4 {
            ips.push(Ipv4Addr::new(
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            ));
        }
        offset += rdlen;
    }
    Ok(ips)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use ts_netstack_smoltcp::netcore::HasChannel;

    #[test]
    fn dns_parser_reads_a_records_with_compression() {
        // ID 0x1234, response, 1 question, 1 A answer for example.com -> 93.184.216.34
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&0x8180u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&[0xc0, 0x0c]);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[93, 184, 216, 34]);
        let ips = parse_dns_a(&pkt, 0x1234).unwrap();
        assert_eq!(ips, vec![Ipv4Addr::new(93, 184, 216, 34)]);
    }

    #[tokio::test]
    async fn tcp_connect_and_udp_bind_work_through_pipe() {
        let cfg = || Config {
            command_channel_capacity: Some(64),
            mtu: 1280,
            tcp_buffer_size: 32 * 1024,
            tcp_nagle_enabled: false,
            ..Config::default()
        };
        let (a_stack, a_pipe) = piped(cfg());
        let a_ch = a_stack.command_channel();
        let a_join = a_stack.spawn_tokio();
        a_ch.set_ips([IpAddr::V4(CLIENT_IP)]).await.unwrap();
        let client = StackHandle {
            channel: a_ch.clone(),
            next_port: Arc::new(AtomicU16::new(20000)),
            _join: Arc::new(JoinGuard(a_join)),
        };

        let (b_stack, b_pipe) = piped(cfg());
        let b_ch = b_stack.command_channel();
        let b_join = b_stack.spawn_tokio();
        b_ch.set_ips([IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))]).await.unwrap();
        let _server_handle = StackHandle {
            channel: b_ch.clone(),
            next_port: Arc::new(AtomicU16::new(30000)),
            _join: Arc::new(JoinGuard(b_join)),
        };

        let b_in = b_pipe.tx;
        let mut a_out = a_pipe.rx;
        tokio::spawn(async move {
            while let Some(pkt) = a_out.recv_async().await {
                b_in.send_async(&pkt).await;
            }
        });
        let a_in = a_pipe.tx;
        let mut b_out = b_pipe.rx;
        tokio::spawn(async move {
            while let Some(pkt) = b_out.recv_async().await {
                a_in.send_async(&pkt).await;
            }
        });

        // TCP echo server on server stack 10.2.0.1:8080
        let echo_port = 8080u16;
        let listener = b_ch
            .tcp_listen(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), echo_port))
            .await
            .unwrap();
        tokio::spawn(async move {
            while let Ok(mut stream) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 128];
                    if let Ok(n) = stream.read(&mut buf).await {
                        let _ = stream.write_all(&buf[..n]).await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        });

        let mut stream = client
            .tcp_connect(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), echo_port),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        // UDP echo server on server stack 10.2.0.1:9090
        let udp_port = 9090u16;
        let server_udp = b_ch
            .udp_bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), udp_port))
            .await
            .unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((from, bytes)) = server_udp.recv_from_bytes().await else {
                    break;
                };
                let _ = server_udp.send_to(from, &bytes).await;
            }
        });
        let client_udp = client.udp_bind().await.unwrap();
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), udp_port);
        client_udp.send_to(remote, b"udp-ping").await.unwrap();
        let (from, data) = tokio::time::timeout(
            Duration::from_secs(5),
            client_udp.recv_from_bytes(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(from, remote);
        assert_eq!(&data[..], b"udp-ping");
    }
}
