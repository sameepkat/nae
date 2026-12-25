# nae — Simple C++ HTTP/HTTPS Server

A lightweight, Caddy-like HTTP/1.1 & HTTPS server built from scratch in C++20 with OpenSSL.

## The Magical Flow

1. Point your domain's DNS `A` record(s) to your server's IP.
2. Create a `Naefile` (one line per domain):
   ```text
   yourdomain.com     -> ./frontend/dist
   api.yourdomain.com -> http://127.0.0.1:3000
   ```
3. Run:
   ```bash
   sudo ./nae
   ```
   *(Pass `--email you@example.com` if you want to register a contact email with Let's Encrypt; otherwise it works without one.)*

That's it. `nae` automatically:
- Picks up `./Naefile` without needing `-c`.
- Uses ports **`80` and `443`** automatically when running as root (or `8080`/`8443` when non-root).
- Creates `/var/www/acme/.well-known/acme-challenge` automatically.
- Loads existing certs from `/etc/letsencrypt/live/<domain>/` if they exist.
- Runs `certbot` in the background for any public domain missing a certificate while serving the HTTP-01 challenge live.
- Hot-reloads the new certificates, opens HTTPS on port `443`, and turns on `301` HTTP → HTTPS redirects.

*(No `setcap`, no manual `mkdir`, no editing `Naefile` to paste `.pem` paths, and no manual `kill -HUP`.)*

### Running Without Root (`systemd`)

Generate a ready-to-use `systemd` service that uses `AmbientCapabilities=CAP_NET_BIND_SERVICE` (no `setcap` on the binary required):

```bash
./nae -c /etc/nae/Naefile --print-systemd | sudo tee /etc/systemd/system/nae.service
sudo systemctl enable --now nae
```

## Features

*   **One-line `Naefile` config** (`domain -> target`) with zero nested blocks
*   **Automatic HTTPS via `certbot`** for public domains (with `SIGHUP` deploy hook & auto-discovery)
*   **Multi-domain routing** via `Host` header (exact match + `*` wildcard fallback)
*   **Reverse proxy** (`api.mysite.com -> http://127.0.0.1:3000`) with `X-Forwarded-For` / `X-Forwarded-Proto`
*   **OpenSSL TLS / SNI** (TLS 1.2+) and automatic HTTP → HTTPS `301` redirects
*   **Hot reload** on `SIGHUP` (reloads `Naefile` & TLS certs without restarting)
*   **Static file server** with directory listing, `index.html` resolution, URL decoding, path traversal protection, `ETag` / `Cache-Control` / `304`, and MIME types
*   **Non-blocking I/O** via `poll()` with write buffering for large files
*   **Graceful shutdown** on `SIGINT` / `SIGTERM`

## Manual TLS (Optional)

If you already have your own certificates, specify them inline:

```text
blog.mysite.com -> ./blog tls /path/to/fullchain.pem /path/to/privkey.pem
```

## Zero-Config Static Mode

```bash
./nae                  # serves ./public on 0.0.0.0:8080 (or loads ./Naefile if present)
./nae -d ./dist        # serves ./dist on 0.0.0.0:8080
./nae ./dist -p 3000   # positional directory, port 3000
```

## Prerequisites & Build

*   C++20 compiler (`clang++` or `g++`)
*   `make`
*   OpenSSL development headers (`libssl-dev`)
*   `certbot` (only required for automatic Let's Encrypt certificates)

```bash
make
sudo make install   # installs nae to /usr/local/bin and man page to /usr/local/share/man/man1
man nae
```

## CLI Options

```
Usage: ./nae [options] [directory]
Options:
  -c, --config <path>      Path to Naefile (auto-loads ./Naefile if present)
  -d, --dir <path>         Directory to serve static files from (default: public)
  -p, --port <port>        HTTP port (default: 80 as root with Naefile, else 8080)
      --https-port <port>  HTTPS port (default: 443 as root with Naefile, else 8443)
  -b, --bind <addr>        IPv4 address to bind to (default: 0.0.0.0)
      --host <addr>        Alias for --bind
      --email <addr>       Optional contact email for Let's Encrypt certbot registration
      --acme-dir <path>    ACME webroot directory (default: /var/www/acme)
      --cert-dir <path>    Certificate directory (default: /etc/letsencrypt/live)
      --no-auto-tls        Disable automatic certbot certificate provisioning
      --no-redirect        Disable HTTP -> HTTPS 301 redirect when TLS is active
      --print-systemd      Print a systemd unit using CAP_NET_BIND_SERVICE
  -v, --version            Show version information
  -h, --help               Show this help message
```

## Packaging (`.deb`)

Build and install a Debian/Ubuntu package locally:

```bash
make deb
sudo dpkg -i dist/nae_*.deb
```

## Releasing

`VERSION` is the single source of truth for the binary version, `.deb` package, and release artifacts:

1. Update the version in `VERSION` (e.g. `0.2.0`).
2. Commit the change to `master`.
3. Tag and push:
   ```bash
   git tag v0.2.0
   git push origin master --tags
   ```

The Release workflow verifies the tag matches `VERSION` and publishes `nae_<version>_amd64.deb`, `nae-<version>.tar.gz`, and `SHA256SUMS` to GitHub Releases.

