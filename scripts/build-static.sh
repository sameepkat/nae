#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(tr -d '[:space:]' < VERSION)"
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64)  ARCH_NAME="amd64" ;;
    aarch64) ARCH_NAME="arm64" ;;
    *)       ARCH_NAME="$ARCH" ;;
esac

OUT_DIR="$ROOT_DIR/dist"
OUT_BIN="$OUT_DIR/nae-linux-${ARCH_NAME}"
mkdir -p "$OUT_DIR"

LIB_DIR="$(pkg-config --variable=libdir openssl 2>/dev/null || echo "/usr/lib/$(uname -m)-linux-gnu")"
LIBSSL_A="${LIB_DIR}/libssl.a"
LIBCRYPTO_A="${LIB_DIR}/libcrypto.a"
LIBNGHTTP2_A="$(pkg-config --variable=libdir libnghttp2 2>/dev/null || echo "$LIB_DIR")/libnghttp2.a"

for lib in "$LIBSSL_A" "$LIBCRYPTO_A" "$LIBNGHTTP2_A"; do
    if [ ! -f "$lib" ]; then
        echo "Error: missing static archive $lib" >&2
        exit 1
    fi
done

SOURCES="src/server.cpp src/http_utils.cpp src/request_handler.cpp src/route_handler.cpp src/file_server.cpp src/config.cpp src/proxy.cpp src/tls.cpp src/auto_tls.cpp src/http2.cpp src/compress.cpp src/middleware.cpp src/acme.cpp utils/files_util.cpp"

EXTRA_LIBS="$(pkg-config --static --libs openssl libnghttp2 zlib libbrotlienc 2>/dev/null \
    | tr ' ' '\n' \
    | grep -vE '^-l(ssl|crypto|nghttp2)$' \
    | tr '\n' ' ' || true)"

clang++ -Wall -Werror -std=c++20 -O2 -DNAE_VERSION="\"${VERSION}\"" \
    -o "$OUT_BIN" \
    $SOURCES \
    "$LIBSSL_A" "$LIBCRYPTO_A" "$LIBNGHTTP2_A" \
    $EXTRA_LIBS \
    -lz -lbrotlienc -lbrotlicommon \
    -ldl -pthread

strip "$OUT_BIN" 2>/dev/null || true

echo "Built standalone binary: $OUT_BIN"
echo "Dynamic library dependencies:"
ldd "$OUT_BIN"
