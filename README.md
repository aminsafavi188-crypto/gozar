# Gozar — multi-engine VPN client (Android)

Flutter Android client that chains multiple circumvention cores behind a
single `VpnService`: sing-box/libbox (TUN), Xray, Psiphon, Aether
(MASQUE/WARP), Lantern (Radiance) and an in-repo Proton sidecar.

## Engines (pinned Android binaries)

Core binaries are **not** committed to git. Versions + SHA-256 hashes are
pinned in [`cores/manifest.toml`](cores/manifest.toml); run the fetch
script to download exactly those artifacts:

| Core | Version | Source |
|---|---|---|
| sing-box (libbox binding) | via `liblantern.aar` (Lantern, radiance snapshot 2026-12-15) | gomobile `.aar` |
| Xray | v26.12.30 | `patterniha/Xray-core` fork (dialMode/finalmask/xhttp) |
| Psiphon | commit `515c936` (2026-12-16) | built from `Psiphon-Labs/psiphon-tunnel-core` |
| Aether | v2.5.4 | `patterniha/Aether` fork releases (PattNG) |
| Lantern (lanternd) | radiance commit `7c7c116` (2026-12-30) | built from `getlantern/radiance` |
| Proton | 0.1.0 | in-repo Rust crate `crates/proton-core` |

How the source-built artifacts were produced: [`scripts/build-cores.sh`](scripts/build-cores.sh).
How to fetch the pinned ones: [`scripts/fetch-cores.sh`](scripts/fetch-cores.sh).

## Build

```bash
# 1) Fetch pinned Android core binaries into jniLibs/ + libs/ (SHA-256 verified)
./scripts/fetch-cores.sh

# 2) Build the APK
cd apps/client
flutter pub get
flutter build apk --release --target-platform android-arm64
```

Debug signing uses the default Flutter debug key; release signing is read
from `apps/client/android/key.properties` when present (gitignored).

CI (`.github/workflows/build-android.yml`) runs the same steps on every
push and uploads the arm64 release APK as a workflow artifact.

## Layout

- `apps/client/` — Flutter app (Android UI + Kotlin `VpnService` sidecars in
  `apps/client/android/app/src/main/kotlin/com/multivpn/vpn_client/`)
- `crates/proton-core/` — Rust Proton VPN sidecar (built to `libproton.so`)
- `cores/manifest.toml` — pinned core versions + hashes
- `scripts/` — `fetch-cores.sh` (download pinned binaries),
  `build-cores.sh` (rebuild them from upstream source)
- `ARCHITECTURE.md` — full target architecture and design notes

See [ARCHITECTURE.md](ARCHITECTURE.md) for the engine/composer design.
