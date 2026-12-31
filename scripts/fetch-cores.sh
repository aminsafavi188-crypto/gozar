#!/bin/bash
# Fetch pinned Android core binaries (see cores/manifest.toml).
# Binaries are gitignored; this script downloads exactly the pinned
# artifacts and verifies their SHA-256. Safe to re-run (skips files
# that already match).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JNI="$ROOT/apps/client/android/app/src/main/jniLibs"
LIBS="$ROOT/apps/client/android/app/libs"
CORES_REL="https://github.com/aminsafavi188-crypto/gozar/releases/download/cores-2026.12.31"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$JNI/arm64-v8a" "$JNI/armeabi-v7a" "$JNI/x86_64" "$LIBS"
chmod +x "$JNI"/*/*.so 2>/dev/null || true

ok() { # ok <file> <expected-sha256>
  [ -f "$1" ] && [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ]
}

fetch() { # fetch <url> <dest> <expected-sha256>
  if ok "$2" "$3"; then echo "ok (cached): $2"; return; fi
  echo "downloading: $2"
  curl -fsSL -o "$2" "$1"
  ok "$2" "$3" || { echo "SHA256 MISMATCH: $2" >&2; exit 1; }
}

# --- Aether (directly from the PattNG fork releases) ---
fetch_tar() { # fetch_tar <url> <dest> <expected-sha256>
  if ok "$2" "$3"; then echo "ok (cached): $2"; return; fi
  echo "downloading: $2"
  local f="$TMP/$(basename "$2").tar.gz"
  curl -fsSL -o "$f" "$1"
  tar xzf "$f" -C "$TMP" aether
  cp "$TMP/aether" "$2"
  ok "$2" "$3" || { echo "SHA256 MISMATCH: $2" >&2; exit 1; }
}
fetch_tar "https://github.com/patterniha/Aether/releases/download/v2.5.4/aether-android-arm64.tar.gz" \
  "$JNI/arm64-v8a/libaether.so" "e3467bfedda9f861c37cc9e3e884669d12fc0c64b0388e186e1165612ab7961c"
fetch_tar "https://github.com/patterniha/Aether/releases/download/v2.5.4/aether-android-armv7.tar.gz" \
  "$JNI/armeabi-v7a/libaether.so" "da4c327edff97920d0f50bb04a4e49293316f88aef876cfa084bbb74ca61ff95"
fetch_tar "https://github.com/patterniha/Aether/releases/download/v2.5.4/aether-android-x86_64.tar.gz" \
  "$JNI/x86_64/libaether.so" "2cc57b350bc4d004861d575b8788e39bd7225b639b9e1f228242a614deb4d2a2"

# --- Xray (patterniha fork v26.12.30 android arm64 binary) ---
if ! ok "$JNI/arm64-v8a/libxray.so" "bbff9c54c7b7f43f912bbe0ccca17b9df7b0f0e7e7de93c209671202e43bb5f6"; then
  echo "downloading: $JNI/arm64-v8a/libxray.so"
  curl -fsSL -o "$TMP/xray.zip" \
    "https://github.com/patterniha/Xray-core/releases/download/v26.12.30/Xray-android-arm64-v8a.zip"
  unzip -o -q "$TMP/xray.zip" xray -d "$TMP"
  cp "$TMP/xray" "$JNI/arm64-v8a/libxray.so"
  ok "$JNI/arm64-v8a/libxray.so" "bbff9c54c7b7f43f912bbe0ccca17b9df7b0f0e7e7de93c209671202e43bb5f6" \
    || { echo "SHA256 MISMATCH: libxray.so" >&2; exit 1; }
else
  echo "ok (cached): $JNI/arm64-v8a/libxray.so"
fi

# --- Source-built artifacts (published as this repo's cores release) ---
fetch "$CORES_REL/libpsiphon-arm64.so" "$JNI/arm64-v8a/libpsiphon.so" \
  "15dc1f7544e51cab4d57f34b7f7e9a16fa3e7e0730bc771f087eda518d2b2437"
fetch "$CORES_REL/libpsiphon-armeabi-v7a.so" "$JNI/armeabi-v7a/libpsiphon.so" \
  "b5caf1a890b0b476e6e13a13a3855dd40078e7bd2fa608329978cb34e499fd59"
fetch "$CORES_REL/libpsiphon-x86_64.so" "$JNI/x86_64/libpsiphon.so" \
  "a0c454e0bddc1b00a465a23ec4159f026a5bd4af5bdfa4265e92625e4ae98661"
fetch "$CORES_REL/liblanternd-arm64.so" "$JNI/arm64-v8a/liblanternd.so" \
  "6ab86e185ba048a4fa3441f2779b3cbd7b755f66fa7fd9808af660603a2b2c1c"
fetch "$CORES_REL/libproton-arm64.so" "$JNI/arm64-v8a/libproton.so" \
  "3eea4f9f57c6a0c34fe68c06effe9dc3c84956ba5e3d5aa1198387696104e4a9"
fetch "$CORES_REL/libproton-x86_64.so" "$JNI/x86_64/libproton.so" \
  "09211fc31ac1a60568d9352b73b2f57e10e011d3f5c9cdf8ee7504f9c71dc525"
fetch "$CORES_REL/liblantern.aar" "$LIBS/liblantern.aar" \
  "76ded614a382ab3e948b50638773e7ada2eabb5da2c14fe63d67520d3118c433"

chmod +x "$JNI"/*/*.so
echo "All Android cores fetched and verified."
