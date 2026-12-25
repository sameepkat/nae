#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(tr -d '[:space:]' < VERSION)"

if [ ! -x ./nae ]; then
    echo "Error: ./nae binary not found. Run 'make' first." >&2
    exit 1
fi

echo "=== Version & help flags ==="
GOT_VERSION="$(./nae -v)"
EXPECTED_VERSION="nae ${VERSION}"
if [ "$GOT_VERSION" != "$EXPECTED_VERSION" ]; then
    echo "Expected '$EXPECTED_VERSION', got '$GOT_VERSION'" >&2
    exit 1
fi
./nae --help > /dev/null

TMPDIR="$(mktemp -d)"
SPID=""
cleanup() {
    if [ -n "$SPID" ]; then
        kill -TERM "$SPID" 2>/dev/null || true
        wait "$SPID" 2>/dev/null || true
    fi
    rm -rf "$TMPDIR"
}
trap cleanup EXIT

mkdir -p "$TMPDIR/site1" "$TMPDIR/site2"
echo "<h1>Site One</h1>" > "$TMPDIR/site1/index.html"
echo "<h1>Site Two</h1>" > "$TMPDIR/site2/index.html"

cat > "$TMPDIR/Naefile" <<EOF
site1.local -> $TMPDIR/site1
site2.local -> $TMPDIR/site2
EOF

./nae -c "$TMPDIR/Naefile" -p 18080 -b 127.0.0.1 --no-auto-tls > "$TMPDIR/nae.log" 2>&1 &
SPID=$!
sleep 0.4

echo "=== Static & Host routing ==="
BODY1="$(curl -sS --max-time 2 -H "Host: site1.local" http://127.0.0.1:18080/)"
BODY2="$(curl -sS --max-time 2 -H "Host: site2.local" http://127.0.0.1:18080/)"
[ "$BODY1" = "<h1>Site One</h1>" ]
[ "$BODY2" = "<h1>Site Two</h1>" ]

echo "=== Query stripping & HEAD ==="
STATUS_QUERY="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 -H "Host: site1.local" 'http://127.0.0.1:18080/index.html?v=1')"
[ "$STATUS_QUERY" = "200" ]
STATUS_HEAD="$(curl -sS -I -o /dev/null -w '%{http_code}' --max-time 2 -H "Host: site1.local" http://127.0.0.1:18080/)"
[ "$STATUS_HEAD" = "200" ]

echo "=== 404 & path traversal (403) ==="
STATUS_404="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 -H "Host: site1.local" http://127.0.0.1:18080/missing)"
[ "$STATUS_404" = "404" ]
STATUS_403="$(curl -sS --path-as-is -o /dev/null -w '%{http_code}' --max-time 2 -H "Host: site1.local" http://127.0.0.1:18080/../etc/passwd)"
[ "$STATUS_403" = "403" ]

echo "=== Graceful SIGTERM ==="
kill -TERM "$SPID"
wait "$SPID"
SPID=""

echo "All smoke tests passed."
