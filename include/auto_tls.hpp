#pragma once
#include <string>
#include <sys/types.h>
#include <vector>
#include "./config.hpp"

struct AutoTlsOptions {
    bool enabled = true;
    std::string email;
    std::string acme_dir = "/var/www/acme";
    std::string cert_dir = "/etc/letsencrypt/live";
};

// Returns true if host looks like a real public domain eligible for Let's Encrypt
// (excludes "*", "localhost", "*.local", "*.test", "*.localhost", and raw IP addresses).
bool is_public_domain(const std::string& host);

// Ensures acme_dir/.well-known/acme-challenge exists.
bool ensure_acme_dir(const std::string& acme_dir, std::string& err);

// For each site without explicit tls_cert/tls_key, checks if
// <cert_dir>/<host>/fullchain.pem and privkey.pem exist and fills them in.
// Returns the list of public domains that still need certificates issued.
std::vector<std::string> discover_existing_certs(Config& cfg, const std::string& cert_dir);

// Launches certbot in a background child process (non-blocking) so the server's
// poll() loop can keep answering /.well-known/acme-challenge/ requests.
// Returns child PID (> 0) on success, or -1 if certbot cannot be spawned.
pid_t spawn_certbot(const std::vector<std::string>& domains,
                    const AutoTlsOptions& opts,
                    std::string& err);

// Prints a ready-to-use systemd unit file using AmbientCapabilities=CAP_NET_BIND_SERVICE
// so users never have to run setcap manually.
void print_systemd_unit(const std::string& binary_path,
                        const std::string& config_path,
                        const std::string& acme_dir,
                        const std::string& email);
