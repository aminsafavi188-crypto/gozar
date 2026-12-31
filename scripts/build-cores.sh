#!/bin/bash
# How the source-built Android cores in cores/manifest.toml were built.
# Not needed for a normal build (scripts/fetch-cores.sh downloads the
# pinned artifacts) — this is the reproducibility recipe.
#
# Prerequisites: Go (toolchains are auto-fetched via GOTOOLCHAIN),
# Android NDK (for CC=...-linux-android29-clang).
set -euo pipefail
OUT="${1:-/tmp/corebuilds/out}"   # per-ABI .so files land here
mkdir -p "$OUT"/{arm64-v8a,armeabi-v7a,x86_64}
NDK="${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/28.2.13676358}"
export PATH="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
export GOFLAGS=-trimpath

# --- Psiphon ConsoleClient @ 515c9365b86dda204e0759e870f2ba6690e043f4 ---
# Static pure-Go cross-builds (GOOS=linux) run as sidecars on Android,
# same layout as the original binaries. Version info is stamped with
# -ldflags -X (see psiphon/common/buildinfo).
git clone https://github.com/Psiphon-Labs/psiphon-tunnel-core psiphon-src
cd psiphon-src && git checkout 515c9365b86dda204e0759e870f2ba6690e043f4
REV=$(git rev-parse --short=10 HEAD); BD=$(date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS="-X github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/buildinfo.buildDate=$BD -X github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/buildinfo.buildRepo=https://github.com/Psiphon-Labs/psiphon-tunnel-core.git -X github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/buildinfo.buildRev=$REV -X github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/buildinfo.goVersion=go1.26.11"
GOTOOLCHAIN=go1.26.11 CGO_ENABLED=0 GOOS=linux GOARCH=arm64        go build -ldflags "$LDFLAGS" -o "$OUT/arm64-v8a/libpsiphon.so" ./ConsoleClient
GOTOOLCHAIN=go1.26.11 CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7  go build -ldflags "$LDFLAGS" -o "$OUT/armeabi-v7a/libpsiphon.so" ./ConsoleClient
GOTOOLCHAIN=go1.26.11 CGO_ENABLED=0 GOOS=linux GOARCH=amd64        go build -ldflags "$LDFLAGS" -o "$OUT/x86_64/libpsiphon.so" ./ConsoleClient
cd ..

# --- Lantern lanternd @ 7c7c116dcef325025021f3fe98e2c24aad7210a8 ---
# GOOS=android fails to link (sing-box libbox go:linkname to
# os.checkPidfdOnce), so build a static GOOS=linux binary (sidecar
# layout like Psiphon). CLI verified identical to the e80d042 pin.
git clone https://github.com/getlantern/radiance radiance-src
cd radiance-src && git checkout 7c7c116dcef325025021f3fe98e2c24aad7210a8
GOTOOLCHAIN=go1.26.12 CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags "-s -w" -o "$OUT/arm64-v8a/liblanternd.so" ./cmd/lanternd
cd ..

# --- Xray: use the patterniha/Xray-core fork (v26.12.30) release binary.
# It carries PattNG's dialMode/finalmask/xhttp patches used by Patterniha
# links; the official XTLS build ignores/rejects them.
# Aether: download the patterniha/Aether release tarballs (fetch-cores.sh).
# Proton: cargo build -p proton-core --target aarch64-linux-android --release
#         (then copy libproton_core.so to libproton.so; same for x86_64).
echo "Built into $OUT"
