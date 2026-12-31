//! Loopback end-to-end test: a local sing-box VLESS server + the real
//! `SingBoxEngine` client from vpn-core, traffic verified with curl
//! through the client's SOCKS inbound.
//!
//! Run explicitly (needs the sing-box binary in cores/sing-box/bin/):
//!   cargo test -p vpn-core --test singbox_loopback -- --ignored --nocapture

use std::process::{Command, Stdio};
use std::time::Duration;

use vpn_core::profile::parse_uri;
use vpn_core::singbox::{resolve_binary, Mode, SingBoxEngine};

const SERVER_PORT: u16 = 18443;
const CLIENT_MIXED_PORT: u16 = 18081;
const CLIENT_CLASH_PORT: u16 = 19090;
const UUID: &str = "11111111-2222-3333-4444-555555555555";

fn free_port(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

#[test]
#[ignore = "requires sing-box binary; run with --ignored"]
fn loopback_vless_proxy_carries_traffic() {
    let binary = resolve_binary().expect("sing-box binary not found");
    assert!(free_port(SERVER_PORT), "server port busy");
    assert!(free_port(CLIENT_MIXED_PORT), "client mixed port busy");

    let dir = std::env::temp_dir().join("multivpn-loopback-test");
    let _ = std::fs::create_dir_all(&dir);
    let server_config = dir.join("server.json");
    let server_json = format!(
        r#"{{
          "log": {{"level": "warn"}},
          "inbounds": [{{
            "type": "vless",
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "listen_port": {SERVER_PORT},
            "users": [{{"uuid": "{UUID}"}}]
          }}],
          "outbounds": [{{"type": "direct", "tag": "direct"}}]
        }}"#
    );
    std::fs::write(&server_config, server_json).unwrap();

    // Start the local VLESS server.
    let mut server = Command::new(&binary)
        .args(["run", "-c"])
        .arg(&server_config)
        .arg("-D")
        .arg(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn server sing-box");

    // Give server a moment to listen (also exercises failure path if it died).
    std::thread::sleep(Duration::from_millis(800));
    if let Ok(Some(status)) = server.try_wait() {
        panic!("server sing-box exited early: {status}");
    }

    let result = std::panic::catch_unwind(|| {
        // Start the real client engine pointed at the local server.
        let uri = format!("vless://{UUID}@127.0.0.1:{SERVER_PORT}?security=none#Loopback");
        let profile = parse_uri(&uri).unwrap();
        let engine = SingBoxEngine::with_ports(CLIENT_MIXED_PORT, CLIENT_CLASH_PORT);
        engine
            .start(&profile, Mode::Proxy)
            .expect("client engine should start");

        // Traffic through the client's SOCKS inbound must reach example.com
        // via the local VLESS server.
        let out = Command::new("curl")
            .args([
                "-s",
                "--max-time",
                "15",
                "-x",
                &format!("socks5h://127.0.0.1:{CLIENT_MIXED_PORT}"),
                "http://example.com/",
            ])
            .output()
            .expect("curl failed to run");
        let body = String::from_utf8_lossy(&out.stdout);
        engine.stop();
        assert!(
            body.contains("Example Domain"),
            "unexpected body through tunnel: {body:.200}"
        );
    });

    let _ = server.kill();
    let _ = server.wait();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
