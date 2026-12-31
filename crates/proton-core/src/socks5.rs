//! Local SOCKS5 front-end for the Proton sidecar.
//!
//! The Android `libbox` TUN and desktop sing-box chains connect to this local
//! listener. CONNECT dials through the in-memory WireGuard netstack; UDP
//! ASSOCIATE forwards datagrams through a netstack UDP socket, so VPN/TUN mode
//! can carry UDP media over Proton's inner netstack.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::netstack::{DnsResolver, StackHandle};

#[derive(Default)]
struct AccessState {
    stack: Option<StackHandle>,
    dns: Option<Arc<DnsResolver>>,
    ready: bool,
}

/// Shared view of the currently active tunnel netstack. Replaced atomically on
/// WireGuard key rotation so the local SOCKS5 listener can stay bound.
#[derive(Default)]
pub struct TunnelAccess {
    state: Mutex<AccessState>,
}

impl TunnelAccess {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_net(&self, stack: StackHandle, dns: Arc<DnsResolver>) {
        if let Ok(mut state) = self.state.lock() {
            state.stack = Some(stack);
            state.dns = Some(dns);
        }
    }

    pub fn clear_net(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.stack = None;
            state.dns = None;
            state.ready = false;
        }
    }

    pub fn set_ready(&self, ready: bool) {
        if let Ok(mut state) = self.state.lock() {
            state.ready = ready;
        }
    }

    pub fn is_ready(&self) -> bool {
        self.state.lock().map(|s| s.ready).unwrap_or(false)
    }

    /// Snapshot the current netstack only while the agent gate is open.
    pub fn snapshot(&self) -> Option<(StackHandle, Arc<DnsResolver>)> {
        let state = self.state.lock().ok()?;
        if !state.ready {
            return None;
        }
        Some((state.stack.clone()?, state.dns.clone()?))
    }
}

pub struct Socks5Handle {
    pub addr: SocketAddr,
    cancel: CancellationToken,
    join: JoinHandle<()>,
}

impl Socks5Handle {
    pub fn stop(&self) {
        self.cancel.cancel();
        self.join.abort();
    }
}

impl Drop for Socks5Handle {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.join.abort();
    }
}

pub async fn start_socks5(
    bind: SocketAddr,
    access: Arc<TunnelAccess>,
) -> Result<Socks5Handle, String> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("bind SOCKS5 listener {bind}: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("SOCKS5 local addr: {e}"))?;
    let cancel = CancellationToken::new();
    let thread_cancel = cancel.clone();
    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = thread_cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { break; };
                    let _ = stream.set_nodelay(true);
                    let client_access = access.clone();
                    let client_cancel = thread_cancel.clone();
                    tokio::spawn(async move {
                        let _ = handle_client(stream, client_access, client_cancel).await;
                    });
                }
            }
        }
    });
    Ok(Socks5Handle {
        addr,
        cancel,
        join,
    })
}

enum TargetAddress {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddress {
    async fn resolve(&self, dns: &DnsResolver) -> Result<SocketAddr, String> {
        match self {
            TargetAddress::Ip(addr) => {
                if addr.is_ipv6() {
                    Err("ipv6_not_supported".into())
                } else {
                    Ok(*addr)
                }
            }
            TargetAddress::Domain(host, port) => {
                let ip = dns.resolve(host).await?;
                Ok(SocketAddr::new(IpAddr::V4(ip), *port))
            }
        }
    }
}

async fn read_u8<R: AsyncRead + Unpin>(stream: &mut R) -> Result<u8, String> {
    let mut buf = [0u8; 1];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("socks read: {e}"))?;
    Ok(buf[0])
}

async fn read_target<R: AsyncRead + Unpin>(
    stream: &mut R,
    atyp: u8,
) -> Result<TargetAddress, String> {
    match atyp {
        1 => {
            let mut buf = [0u8; 6];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| format!("socks ipv4 read: {e}"))?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddress::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        4 => {
            let mut buf = [0u8; 18];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| format!("socks ipv6 read: {e}"))?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddress::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        3 => {
            let len = read_u8(stream).await? as usize;
            if len == 0 {
                return Err("empty_domain".into());
            }
            let mut host = vec![0u8; len];
            stream
                .read_exact(&mut host)
                .await
                .map_err(|e| format!("socks domain read: {e}"))?;
            let mut port = [0u8; 2];
            stream
                .read_exact(&mut port)
                .await
                .map_err(|e| format!("socks port read: {e}"))?;
            let host = String::from_utf8(host).map_err(|_| "invalid_domain".to_string())?;
            Ok(TargetAddress::Domain(
                host,
                u16::from_be_bytes(port),
            ))
        }
        other => Err(format!("unsupported_atyp_{other}")),
    }
}

fn encode_addr(addr: SocketAddr) -> Vec<u8> {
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

async fn write_reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u8,
    addr: Option<SocketAddr>,
) -> Result<(), String> {
    let bind = addr.unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let mut reply = vec![5u8, code, 0];
    reply.extend_from_slice(&encode_addr(bind));
    stream
        .write_all(&reply)
        .await
        .map_err(|e| format!("socks reply write: {e}"))
}

fn decode_udp_header(packet: &[u8]) -> Option<(TargetAddress, usize)> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return None;
    }
    let atyp = packet[3];
    match atyp {
        1 => {
            if packet.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            Some((
                TargetAddress::Ip(SocketAddr::new(IpAddr::V4(ip), port)),
                10,
            ))
        }
        4 => {
            if packet.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            Some((
                TargetAddress::Ip(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(octets)),
                    port,
                )),
                22,
            ))
        }
        3 => {
            if packet.len() < 5 {
                return None;
            }
            let len = packet[4] as usize;
            if len == 0 || packet.len() < 7 + len {
                return None;
            }
            let host = std::str::from_utf8(&packet[5..5 + len]).ok()?;
            let port = u16::from_be_bytes([packet[5 + len], packet[6 + len]]);
            Some((TargetAddress::Domain(host.to_string(), port), 7 + len))
        }
        _ => None,
    }
}

fn encode_udp_reply(from: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 16 + 2 + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&encode_addr(from));
    out.extend_from_slice(payload);
    out
}

async fn handle_client(
    mut stream: TcpStream,
    access: Arc<TunnelAccess>,
    cancel: CancellationToken,
) -> Result<(), String> {
    // Greeting.
    let version = read_u8(&mut stream).await?;
    if version != 5 {
        return Err("not_socks5".into());
    }
    let nmethods = read_u8(&mut stream).await? as usize;
    if nmethods == 0 {
        return Err("bad_methods".into());
    }
    let mut methods = vec![0u8; nmethods];
    stream
        .read_exact(&mut methods)
        .await
        .map_err(|e| format!("socks greeting read: {e}"))?;
    if !methods.contains(&0) {
        let _ = stream.write_all(&[5, 0xff]).await;
        return Err("no_acceptable_auth".into());
    }
    stream
        .write_all(&[5, 0])
        .await
        .map_err(|e| format!("socks greeting write: {e}"))?;

    // Request.
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| format!("socks request read: {e}"))?;
    if head[0] != 5 || head[2] != 0 {
        let _ = write_reply(&mut stream, 0x01, None).await;
        return Err("bad_request".into());
    }
    let command = head[1];
    let target = match read_target(&mut stream, head[3]).await {
        Ok(target) => target,
        Err(e) => {
            let code = if e.starts_with("unsupported_atyp") {
                0x08
            } else {
                0x01
            };
            let _ = write_reply(&mut stream, code, None).await;
            return Err(e);
        }
    };

    match command {
        1 => {
            let Some((stack, dns)) = access.snapshot() else {
                let _ = write_reply(&mut stream, 0x01, None).await;
                return Err("tunnel_not_ready".into());
            };
            let remote = match target.resolve(&dns).await {
                Ok(addr) => addr,
                Err(e) => {
                    let _ = write_reply(&mut stream, 0x04, None).await;
                    return Err(e);
                }
            };
            let mut remote_stream = match tokio::time::timeout(
                Duration::from_secs(15),
                stack.tcp_connect(remote, Duration::from_secs(15)),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    let _ = write_reply(&mut stream, 0x05, None).await;
                    return Err(e);
                }
                Err(_) => {
                    let _ = write_reply(&mut stream, 0x04, None).await;
                    return Err("connect_timeout".into());
                }
            };
            write_reply(&mut stream, 0, None).await?;
            let _ = tokio::select! {
                biased;
                _ = cancel.cancelled() => Ok(()),
                res = tokio::io::copy_bidirectional(&mut stream, &mut remote_stream) => res.map(|_| ()),
            };
            Ok(())
        }
        3 => {
            let Some((stack, dns)) = access.snapshot() else {
                let _ = write_reply(&mut stream, 0x01, None).await;
                return Err("tunnel_not_ready".into());
            };
            let udp = UdpSocket::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("bind socks UDP relay: {e}"))?;
            let relay_addr = udp
                .local_addr()
                .map_err(|e| format!("socks UDP relay addr: {e}"))?;
            let stack_udp = stack.udp_bind().await?;
            write_reply(&mut stream, 0, Some(relay_addr)).await?;
            run_udp_associate(stream, udp, stack_udp, dns, cancel).await;
            Ok(())
        }
        _ => {
            let _ = write_reply(&mut stream, 0x07, None).await;
            Err("unsupported_command".into())
        }
    }
}

enum AssocEvent {
    ClientDatagram(usize, SocketAddr),
    TunnelDatagram(usize, SocketAddr),
    Closed,
}

async fn run_udp_associate(
    mut control: TcpStream,
    udp: UdpSocket,
    stack_udp: ts_netstack_smoltcp::netsock::UdpSocket,
    dns: Arc<DnsResolver>,
    cancel: CancellationToken,
) {
    let mut client_addr: Option<SocketAddr> = None;
    let mut udp_buf = vec![0u8; 65535];
    let mut stack_buf = vec![0u8; 65535];
    let mut tcp_buf = [0u8; 64];
    loop {
        let event = tokio::select! {
            biased;
            _ = cancel.cancelled() => AssocEvent::Closed,
            res = udp.recv_from(&mut udp_buf) => match res {
                Ok((n, from)) => AssocEvent::ClientDatagram(n, from),
                Err(_) => AssocEvent::Closed,
            },
            res = stack_udp.recv_from(&mut stack_buf) => match res {
                Ok((from, n)) => AssocEvent::TunnelDatagram(n, from),
                Err(_) => AssocEvent::Closed,
            },
            res = control.read(&mut tcp_buf) => match res {
                Ok(0) | Err(_) => AssocEvent::Closed,
                Ok(_) => continue,
            },
        };
        match event {
            AssocEvent::Closed => break,
            AssocEvent::ClientDatagram(n, from) => {
                let Some((target, offset)) = decode_udp_header(&udp_buf[..n]) else {
                    continue;
                };
                let Ok(dest) = target.resolve(&dns).await else {
                    continue;
                };
                if dest.is_ipv6() {
                    continue;
                }
                client_addr = Some(from);
                let _ = stack_udp.send_to(dest, &udp_buf[offset..n]).await;
            }
            AssocEvent::TunnelDatagram(n, from) => {
                if let Some(client) = client_addr {
                    let packet = encode_udp_reply(from, &stack_buf[..n]);
                    let _ = udp.send_to(&packet, client).await;
                }
            }
        }
    }
    let _ = &client_addr;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstack::SERVER_IP;

    async fn paired_stacks() -> (StackHandle, StackHandle) {
        let (client_stack, client_pipe) = StackHandle::start(1280).await.unwrap();
        let (server_stack, server_pipe) =
            StackHandle::start_with_ip(IpAddr::V4(SERVER_IP), 1280)
                .await
                .unwrap();
        let server_in = server_pipe.inbound;
        let mut client_out = client_pipe.outbound;
        let client_in = client_pipe.inbound;
        let mut server_out = server_pipe.outbound;
        tokio::spawn(async move {
            while let Some(pkt) = client_out.recv_async().await {
                server_in.send_async(&pkt).await;
            }
        });
        tokio::spawn(async move {
            while let Some(pkt) = server_out.recv_async().await {
                client_in.send_async(&pkt).await;
            }
        });
        (client_stack, server_stack)
    }

    async fn socks_open(addr: SocketAddr) -> TcpStream {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [5, 0]);
        stream
    }

    #[tokio::test]
    async fn socks5_connect_and_udp_associate_work_over_netstack() {
        let (client_stack, server_stack) = paired_stacks().await;

        // TCP echo server on 10.2.0.1:8080
        let listener = server_stack
            .listen_tcp("10.2.0.1:8080".parse().unwrap())
            .await
            .unwrap();
        tokio::spawn(async move {
            while let Ok(mut stream) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = stream.read(&mut buf).await {
                        let _ = stream.write_all(&buf[..n]).await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        });
        // UDP echo server on 10.2.0.1:9090
        let server_udp = server_stack
            .bind_udp_at("10.2.0.1:9090".parse().unwrap())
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

        let access = Arc::new(TunnelAccess::new());
        let dns = Arc::new(DnsResolver::new(client_stack.clone()));
        access.set_net(client_stack, dns);
        access.set_ready(true);
        let handle = start_socks5("127.0.0.1:0".parse().unwrap(), access)
            .await
            .unwrap();

        // CONNECT test.
        let mut stream = socks_open(handle.addr).await;
        stream
            .write_all(&[5, 1, 0, 1, 10, 2, 0, 1, 0x1f, 0x90])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0..2], [5, 0]);
        stream.write_all(b"ping-tcp").await.unwrap();
        let mut buf = [0u8; 8];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-tcp");

        // UDP ASSOCIATE test.
        let mut control = socks_open(handle.addr).await;
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0..2], [5, 0]);
        let relay = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7])),
            u16::from_be_bytes([reply[8], reply[9]]),
        );
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram = vec![0u8, 0, 0, 1, 10, 2, 0, 1, 0x23, 0x82];
        datagram.extend_from_slice(b"ping-udp");
        udp.send_to(&datagram, relay).await.unwrap();
        let mut resp = vec![0u8; 256];
        let (n, _from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&resp[10..n], b"ping-udp");
        drop(control);
        handle.stop();
    }
}
