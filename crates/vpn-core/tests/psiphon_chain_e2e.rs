//! End-to-end test: real Psiphon provider + sing-box composer (1-hop chain),
//! traffic verified with curl through the composer's SOCKS inbound.
//!
//! Requires: psiphon-tunnel-core binary in cores/psiphon/bin/, network
//! access to Psiphon servers + the signed remote server list.
//!
//! Run explicitly:
//!   cargo test -p vpn-core --test psiphon_chain_e2e -- --ignored --nocapture

use std::collections::HashMap;
use std::process::Command;

use vpn_core::chain::{build_chain_config, ChainProfile, Hop, Provider};
use vpn_core::engine::EngineKind;
use vpn_core::psiphon::PsiphonProvider;
use vpn_core::singbox::{Mode, SingBoxEngine};

const PSIPHON_PORT: u16 = 18192;
const MIXED_PORT: u16 = 18084;
const CLASH_PORT: u16 = 19094;

#[test]
#[ignore = "requires psiphon binary + network; run with --ignored"]
fn psiphon_chain_carries_traffic() {
    let provider = PsiphonProvider::with_port(PSIPHON_PORT);
    assert!(provider.binary_available(), "psiphon binary not found");

    let hop = Hop {
        engine: EngineKind::Psiphon,
        uri: "psiphon://#Auto".into(),
        label: "Psiphon".into(),
    };
    let endpoint = provider
        .start(&hop)
        .expect("psiphon provider should start and serve SOCKS");

    let chain = ChainProfile {
        id: "test".into(),
        name: "Psiphon only".into(),
        hops: vec![hop],
    };
    let endpoints = HashMap::from([(0, endpoint)]);
    let cfg = build_chain_config(&chain, &endpoints, Mode::Proxy, MIXED_PORT, CLASH_PORT)
        .expect("chain config");

    let engine = SingBoxEngine::with_ports(MIXED_PORT, CLASH_PORT);
    let result = std::panic::catch_unwind(|| {
        engine
            .start_with_config(cfg, Mode::Proxy)
            .expect("composer should start");

        let out = Command::new("curl")
            .args([
                "-s",
                "--max-time",
                "30",
                "-x",
                &format!("socks5h://127.0.0.1:{MIXED_PORT}"),
                "https://www.cloudflare.com/cdn-cgi/trace",
            ])
            .output()
            .expect("curl failed to run");
        let body = String::from_utf8_lossy(&out.stdout);
        engine.stop();
        assert!(
            body.contains("ip=") && body.contains("loc="),
            "expected exit info through Psiphon, got: {body:.300} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });

    provider.stop();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
