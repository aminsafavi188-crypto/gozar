//! End-to-end test: real Aether provider + sing-box composer (1-hop chain),
//! traffic verified with curl through the composer's SOCKS inbound.
//!
//! Requires: aether + sing-box binaries in cores/, network access to
//! Cloudflare WARP. First run registers a WARP device (identity files are
//! kept in the provider data dir, so later runs are faster).
//!
//! Run explicitly:
//!   cargo test -p vpn-core --test aether_chain_e2e -- --ignored --nocapture

use std::collections::HashMap;
use std::process::Command;

use vpn_core::aether::AetherProvider;
use vpn_core::chain::{build_chain_config, ChainProfile, Endpoint, Provider};
use vpn_core::engine::EngineKind;
use vpn_core::singbox::{Mode, SingBoxEngine};

const AETHER_PORT: u16 = 18191;
const MIXED_PORT: u16 = 18083;
const CLASH_PORT: u16 = 19093;

#[test]
#[ignore = "requires aether binary + network; run with --ignored"]
fn aether_chain_carries_traffic() {
    let provider = AetherProvider::with_port(AETHER_PORT);
    assert!(provider.binary_available(), "aether binary not found");

    let hop = vpn_core::chain::Hop {
        engine: EngineKind::Aether,
        uri: "aether://masque?scan=turbo#Aether".into(),
        label: "Aether".into(),
    };
    let endpoint = provider
        .start(&hop)
        .expect("aether provider should start and serve SOCKS");
    assert_eq!(endpoint, Endpoint::Socks { port: AETHER_PORT });

    let chain = ChainProfile {
        id: "test".into(),
        name: "Aether only".into(),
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
            body.contains("warp=on"),
            "expected traffic via WARP (warp=on), got: {body:.300} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });

    provider.stop();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
