#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(tr -d '[:space:]' < VERSION)"
ARCH="$(dpkg --print-architecture)"
OUT_DIR="$ROOT_DIR/dist"
DEB_FILE="$OUT_DIR/nae_${VERSION}_${ARCH}.deb"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

make clean
make
make install DESTDIR="$STAGE" PREFIX=/usr

mkdir -p "$STAGE/DEBIAN" "$OUT_DIR"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: nae
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: sameepkat <sameepkat@users.noreply.github.com>
Depends: libssl3 | libssl3t64, libnghttp2-14
Recommends: certbot
Homepage: https://github.com/sameepkat/nae
Description: Dead-simple web server and reverse proxy
 Serve static sites, connect domains, and proxy local apps with one-line config.
EOF

dpkg-deb --build --root-owner-group "$STAGE" "$DEB_FILE"
echo "Built $DEB_FILE"
