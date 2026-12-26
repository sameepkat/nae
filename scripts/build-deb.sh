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

mkdir -p "$STAGE/DEBIAN" "$STAGE/lib/systemd/system" "$STAGE/etc/nae" "$OUT_DIR"
install -m 644 packaging/systemd/nae.service "$STAGE/lib/systemd/system/nae.service"
install -m 644 packaging/Naefile.example "$STAGE/etc/nae/Naefile"

cat > "$STAGE/DEBIAN/conffiles" <<EOF
/etc/nae/Naefile
EOF

cat > "$STAGE/DEBIAN/control" <<EOF
Package: nae
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: sameepkat <sameepkat@users.noreply.github.com>
Depends: libssl3 | libssl3t64, libnghttp2-14, zlib1g, libbrotli1
Recommends: certbot
Homepage: https://github.com/sameepkat/nae
Description: Dead-simple web server and reverse proxy
 Serve static sites, connect domains, and proxy local apps with one-line config.
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    if ! id -u nae >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin nae || true
    fi
    mkdir -p /var/www/acme /var/www/html
    chown nae:nae /var/www/acme || true
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
        systemctl enable --now nae.service || true
    fi
fi
EOF
chmod 755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now nae.service || true
    fi
fi
EOF
chmod 755 "$STAGE/DEBIAN/prerm"

dpkg-deb --build --root-owner-group "$STAGE" "$DEB_FILE"
echo "Built $DEB_FILE"
