//! Userspace WireGuard tunnel powered by BoringTun.
//!
//! Plaintext IP packets come from the in-memory netstack pipe, are encapsulated
//! by BoringTun, and handed to `UdpTransport` (direct UDP or SOCKS5 UDP
//! ASSOCIATE through the TCP underlay). Incoming WireGuard datagrams take the
//! reverse path.

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey as WgPublicKey, StaticSecret as WgStaticSecret};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::netstack::PipeEndpoint;
use crate::upstream::UdpTransport;

pub struct WireGuardParams {
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub keepalive: Option<u16>,
    pub pipe: PipeEndpoint,
    pub upstream: UdpTransport,
    pub cancel: CancellationToken,
}

pub struct WireGuardHandle {
    pub handshake: watch::Receiver<bool>,
    pub bytes_up: Arc<AtomicU64>,
    pub bytes_down: Arc<AtomicU64>,
    pub handshake_age_ms: Arc<AtomicU64>,
    pub error: watch::Receiver<Option<String>>,
    join: JoinHandle<()>,
}

impl WireGuardHandle {
    pub fn abort(&self) {
        self.join.abort();
    }
}

impl Drop for WireGuardHandle {
    fn drop(&mut self) {
        self.join.abort();
    }
}

pub fn spawn(params: WireGuardParams) -> WireGuardHandle {
    let (handshake_tx, handshake_rx) = watch::channel(false);
    let (error_tx, error_rx) = watch::channel(None);
    let bytes_up = Arc::new(AtomicU64::new(0));
    let bytes_down = Arc::new(AtomicU64::new(0));
    let handshake_age_ms = Arc::new(AtomicU64::new(0));

    let up_counter = bytes_up.clone();
    let down_counter = bytes_down.clone();
    let age_counter = handshake_age_ms.clone();

    let join = tokio::spawn(async move {
        let WireGuardParams {
            private_key,
            peer_public_key,
            preshared_key,
            keepalive,
            mut pipe,
            mut upstream,
            cancel,
        } = params;
        let make_tunnel = || {
            Tunn::new(
                WgStaticSecret::from(private_key),
                WgPublicKey::from(peer_public_key),
                preshared_key,
                keepalive,
                1,
                None,
            )
        };
        let mut tunnel = make_tunnel();
        let mut buf = vec![0u8; 65536 + 512];
        let mut timer = tokio::time::interval(Duration::from_millis(100));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut handshake_ready = false;
        let mut last_initiation = tokio::time::Instant::now();
        let mut dbg_rx = 0usize;

        // Kick off the handshake immediately.
        match tunnel.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(pkt) => {
                crate::debug_log(format!("wg handshake initiation len={}", pkt.len()));
                if let Err(e) = upstream.send(pkt).await {
                    tracing::warn!("wireguard initial handshake send failed: {e}");
                }
            }
            TunnResult::Err(e) => {
                tracing::warn!("wireguard initial handshake error: {e:?}");
            }
            _ => {}
        }

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                pkt = pipe.outbound.recv_async() => {
                    let Some(pkt) = pkt else { break; };
                    let res = tunnel.encapsulate(&pkt, &mut buf);
                    if let TunnResult::WriteToNetwork(out) = res {
                        up_counter.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                        if let Err(e) = upstream.send(out).await {
                            tracing::warn!("wireguard send failed: {e}");
                        }
                    }
                }
                datagram = upstream.recv() => {
                    let Some(datagram) = datagram else {
                        crate::debug_log("wg upstream closed while awaiting datagram");
                        let _ = error_tx.send(Some("upstream_closed".into()));
                        break;
                    };
                    let res = tunnel.decapsulate(None, &datagram, &mut buf);
                    if dbg_rx < 30 {
                        dbg_rx += 1;
                        let kind = match &res {
                            TunnResult::WriteToNetwork(out) => format!("WriteToNetwork({})", out.len()),
                            TunnResult::WriteToTunnelV4(_, _) => "WriteToTunnelV4".into(),
                            TunnResult::WriteToTunnelV6(_, _) => "WriteToTunnelV6".into(),
                            TunnResult::Done => "Done".into(),
                            TunnResult::Err(e) => format!("Err({e:?})"),
                        };
                        crate::debug_log(format!("wg rx len={} -> {kind}", datagram.len()));
                    }
                    match res {
                        TunnResult::WriteToNetwork(out) => {
                            if let Err(e) = upstream.send(out).await {
                                tracing::warn!("wireguard handshake reply send failed: {e}");
                            }
                        }
                        TunnResult::WriteToTunnelV4(out, _) | TunnResult::WriteToTunnelV6(out, _) => {
                            down_counter.fetch_add(out.len() as u64, Ordering::Relaxed);
                            pipe.inbound.send_async(out).await;
                        }
                        TunnResult::Err(e) => {
                            tracing::debug!("wireguard decapsulate ignored error: {e:?}");
                        }
                        TunnResult::Done => {}
                    }
                }
                _ = timer.tick() => {
                    match tunnel.update_timers(&mut buf) {
                        TunnResult::WriteToNetwork(out) => {
                            if out.starts_with(&[1, 0, 0, 0]) {
                                last_initiation = tokio::time::Instant::now();
                            }
                            if let Err(e) = upstream.send(out).await {
                                tracing::warn!("wireguard timer send failed: {e}");
                            }
                        }
                        _ => {}
                    }
                    let age = tunnel.time_since_last_handshake();
                    match age {
                        Some(age) => {
                            age_counter.store(age.as_millis().min(u64::MAX as u128) as u64, Ordering::Relaxed);
                            if !handshake_ready {
                                handshake_ready = true;
                                handshake_tx.send_replace(true);
                                crate::debug_log(format!(
                                    "wg handshake complete age_ms={}",
                                    age.as_millis()
                                ));
                                tracing::info!("wireguard handshake complete (age {}ms)", age.as_millis());
                            }
                        }
                        None => {
                            if handshake_ready {
                                handshake_ready = false;
                                handshake_tx.send_replace(false);
                            }
                            if last_initiation.elapsed() >= Duration::from_secs(5) {
                                last_initiation = tokio::time::Instant::now();
                                if let TunnResult::WriteToNetwork(out) =
                                    tunnel.format_handshake_initiation(&mut buf, true)
                                {
                                    crate::debug_log(format!(
                                        "wg handshake retry send len={}",
                                        out.len()
                                    ));
                                    if let Err(e) = upstream.send(out).await {
                                        tracing::warn!("wireguard handshake retry send failed: {e}");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        handshake_tx.send_replace(false);
    });

    WireGuardHandle {
        handshake: handshake_rx,
        bytes_up,
        bytes_down,
        handshake_age_ms,
        error: error_rx,
        join,
    }
}

/// Helper to wait until WireGuard reports an active handshake.
pub async fn wait_handshake(
    rx: &mut watch::Receiver<bool>,
    timeout: Duration,
) -> Result<(), String> {
    if *rx.borrow() {
        return Ok(());
    }
    let wait = async {
        loop {
            if rx.changed().await.is_err() {
                return Err("wireguard task stopped".to_string());
            }
            if *rx.borrow() {
                return Ok(());
            }
        }
    };
    tokio::time::timeout(timeout, wait)
        .await
        .map_err(|_| "wireguard handshake timed out".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::KeyMaterial;
    use crate::netstack::StackHandle;
    use std::net::SocketAddr;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn wireguard_handshake_and_packet_encapsulation_over_direct_udp() {
        // Two keypairs for a synthetic client/server pair.
        let client_keys = KeyMaterial::generate().unwrap();
        let server_keys = KeyMaterial::generate().unwrap();
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr: SocketAddr = udp_sock.local_addr().unwrap();

        let mut server_tunn = Tunn::new(
            WgStaticSecret::from(*server_keys.wireguard_private()),
            WgPublicKey::from(client_keys.wireguard_public()),
            None,
            None,
            2,
            None,
        );
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
        tokio::spawn(async move {
            let mut peer: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 65535 + 512];
            loop {
                let mut pkt = vec![0u8; 65535];
                let Ok((n, from)) = udp_sock.recv_from(&mut pkt).await else {
                    break;
                };
                peer = Some(from);
                let datagram = &pkt[..n];
                match server_tunn.decapsulate(None, datagram, &mut buf) {
                    TunnResult::WriteToNetwork(out) => {
                        let _ = udp_sock.send_to(out, from).await;
                    }
                    TunnResult::WriteToTunnelV4(out, _) | TunnResult::WriteToTunnelV6(out, _) => {
                        let _ = seen_tx.send(out.to_vec()).await;
                    }
                    _ => {}
                }
            }
            let _ = peer;
        });

        let (stack, pipe) = StackHandle::start(1280).await.unwrap();
        let upstream = UdpTransport::direct(server_addr).await.unwrap();
        let cancel = CancellationToken::new();
        let mut wg = spawn(WireGuardParams {
            private_key: *client_keys.wireguard_private(),
            peer_public_key: server_keys.wireguard_public(),
            preshared_key: None,
            keepalive: Some(5),
            pipe,
            upstream,
            cancel: cancel.clone(),
        });
        wait_handshake(&mut wg.handshake, Duration::from_secs(5))
            .await
            .unwrap();

        // Send a UDP packet from the netstack; the mock peer must decrypt it
        // into a valid IPv4 packet containing the payload.
        let udp = stack.udp_bind().await.unwrap();
        udp.send_to("10.2.0.1:53".parse().unwrap(), b"hello-wg-tunnel")
            .await
            .unwrap();
        let ip_pkt = tokio::time::timeout(Duration::from_secs(5), seen_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ip_pkt[0] >> 4, 4);
        let hay = b"hello-wg-tunnel";
        assert!(ip_pkt.windows(hay.len()).any(|w| w == hay));
        cancel.cancel();
    }

    #[tokio::test]
    async fn wireguard_handshake_over_socks5_udp_associate() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let client_keys = KeyMaterial::generate().unwrap();
        let server_keys = KeyMaterial::generate().unwrap();
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let responder_addr = responder.local_addr().unwrap();

        let mut server_tunn = Tunn::new(
            WgStaticSecret::from(*server_keys.wireguard_private()),
            WgPublicKey::from(client_keys.wireguard_public()),
            None,
            None,
            2,
            None,
        );
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535 + 512];
            loop {
                let mut pkt = vec![0u8; 65535];
                let Ok((n, from)) = responder.recv_from(&mut pkt).await else {
                    break;
                };
                match server_tunn.decapsulate(None, &pkt[..n], &mut buf) {
                    TunnResult::WriteToNetwork(out) => {
                        let _ = responder.send_to(out, from).await;
                    }
                    TunnResult::WriteToTunnelV4(out, _)
                    | TunnResult::WriteToTunnelV6(out, _) => {
                        let _ = seen_tx.send(out.to_vec()).await;
                    }
                    _ => {}
                }
            }
        });

        // Minimal SOCKS5 UDP relay that forwards client datagrams to the
        // WireGuard responder and wraps the replies back. Uses separate
        // client-facing and responder-facing sockets so replies cannot be
        // confused with new client packets.
        let client_sock = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = client_sock.local_addr().unwrap();
        let server_sock = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_task = client_sock.clone();
        let server_task = server_sock.clone();
        let reply_header = {
            let mut h = vec![0u8, 0, 0, 1];
            if let std::net::SocketAddr::V4(v4) = responder_addr {
                h.extend_from_slice(&v4.ip().octets());
                h.extend_from_slice(&v4.port().to_be_bytes());
            }
            h
        };
        tokio::spawn(async move {
            let mut from_client = vec![0u8; 65535];
            let mut from_server = vec![0u8; 65535];
            let mut client_addr: Option<SocketAddr> = None;
            loop {
                tokio::select! {
                    res = client_task.recv_from(&mut from_client) => {
                        let Ok((n, from)) = res else { break; };
                        if n < 10 || from_client[3] != 1 {
                            continue;
                        }
                        client_addr = Some(from);
                        let _ = server_task.send_to(&from_client[10..n], responder_addr).await;
                    }
                    res = server_task.recv_from(&mut from_server) => {
                        let Ok((n, _)) = res else { break; };
                        let Some(client) = client_addr else { continue; };
                        let mut out = Vec::with_capacity(reply_header.len() + n);
                        out.extend_from_slice(&reply_header);
                        out.extend_from_slice(&from_server[..n]);
                        let _ = client_task.send_to(&out, client).await;
                    }
                }
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _): (TcpStream, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            tcp.read_exact(&mut greet).await.unwrap();
            tcp.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            tcp.read_exact(&mut req).await.unwrap();
            let mut reply = vec![5u8, 0, 0, 1];
            if let std::net::SocketAddr::V4(v4) = relay_addr {
                reply.extend_from_slice(&v4.ip().octets());
                reply.extend_from_slice(&v4.port().to_be_bytes());
            }
            tcp.write_all(&reply).await.unwrap();
            // Keep the UDP association control stream alive.
            let mut hold = [0u8; 1];
            let _ = tcp.read(&mut hold).await;
        });

        let (stack, pipe) = StackHandle::start(1280).await.unwrap();
        let upstream = UdpTransport::socks5(&format!("socks5://{proxy_addr}"), responder_addr)
            .await
            .unwrap();
        assert!(upstream.is_socks5());
        let cancel = CancellationToken::new();
        let mut wg = spawn(WireGuardParams {
            private_key: *client_keys.wireguard_private(),
            peer_public_key: server_keys.wireguard_public(),
            preshared_key: None,
            keepalive: Some(5),
            pipe,
            upstream,
            cancel: cancel.clone(),
        });
        wait_handshake(&mut wg.handshake, Duration::from_secs(5))
            .await
            .unwrap();

        let udp = stack.udp_bind().await.unwrap();
        udp.send_to("10.2.0.1:53".parse().unwrap(), b"hello-over-socks5")
            .await
            .unwrap();
        let ip_pkt = tokio::time::timeout(Duration::from_secs(5), seen_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let hay = b"hello-over-socks5";
        assert!(ip_pkt.windows(hay.len()).any(|w| w == hay));
        cancel.cancel();
    }
}
