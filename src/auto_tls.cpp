#include "../include/auto_tls.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <unistd.h>

namespace fs = std::filesystem;

static bool ends_with(const std::string& s, const std::string& suffix) {
    if (s.size() < suffix.size()) return false;
    return s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool is_public_domain(const std::string& host) {
    if (host.empty() || host == "*" || host == "localhost") {
        return false;
    }
    if (ends_with(host, ".local") || ends_with(host, ".localhost") ||
        ends_with(host, ".test") || ends_with(host, ".invalid")) {
        return false;
    }
    if (host.find('.') == std::string::npos) {
        return false;
    }
    // Reject raw IPv4 / IPv6 addresses
    in_addr v4{};
    if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        return false;
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        return false;
    }
    return true;
}

bool ensure_acme_dir(const std::string& acme_dir, std::string& err) {
    std::error_code ec;
    fs::path challenge_dir = fs::path(acme_dir) / ".well-known" / "acme-challenge";
    fs::create_directories(challenge_dir, ec);
    if (ec) {
        err = "cannot create ACME directory '" + challenge_dir.string() + "': " + ec.message();
        return false;
    }
    return true;
}

std::vector<std::string> discover_existing_certs(Config& cfg, const std::string& cert_dir) {
    std::vector<std::string> missing;

    for (auto& site : cfg.sites) {
        if (site.has_tls() || !is_public_domain(site.host)) {
            continue;
        }

        std::error_code ec;
        fs::path domain_dir = fs::path(cert_dir) / site.host;
        fs::path cert_path = domain_dir / "fullchain.pem";
        fs::path key_path = domain_dir / "privkey.pem";

        if (fs::exists(cert_path, ec) && !ec &&
            fs::exists(key_path, ec) && !ec) {
            fs::path c_cert = fs::canonical(cert_path, ec);
            if (!ec) {
                fs::path c_key = fs::canonical(key_path, ec);
                if (!ec) {
                    site.tls_cert = c_cert.string();
                    site.tls_key = c_key.string();
                    continue;
                }
            }
        }

        // Deduplicate missing domains
        bool seen = false;
        for (const auto& d : missing) {
            if (d == site.host) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            missing.push_back(site.host);
        }
    }

    return missing;
}

pid_t spawn_certbot(const std::vector<std::string>& domains,
                    const AutoTlsOptions& opts,
                    std::string& err) {
    if (domains.empty()) {
        return -1;
    }

    // Build argv before fork() (no heap allocation needed in child)
    std::vector<std::string> args;
    args.push_back("certbot");
    args.push_back("certonly");
    args.push_back("--webroot");
    args.push_back("-w");
    args.push_back(opts.acme_dir);
    args.push_back("--non-interactive");
    args.push_back("--agree-tos");
    args.push_back("--keep-until-expiring");
    args.push_back("--deploy-hook");
    args.push_back("kill -HUP " + std::to_string(getpid()));

    if (!opts.email.empty()) {
        args.push_back("--email");
        args.push_back(opts.email);
    } else {
        args.push_back("--register-unsafely-without-email");
    }

    for (const auto& d : domains) {
        args.push_back("-d");
        args.push_back(d);
    }

    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (auto& a : args) {
        argv.push_back(a.data());
    }
    argv.push_back(nullptr);

    pid_t pid = fork();
    if (pid < 0) {
        err = std::string("fork() failed: ") + strerror(errno);
        return -1;
    }

    if (pid == 0) {
        execvp("certbot", argv.data());
        std::cerr << "Auto-TLS: failed to run 'certbot' (" << strerror(errno)
                  << "). Install certbot or pass --no-auto-tls." << std::endl;
        _exit(127);
    }

    return pid;
}

void print_systemd_unit(const std::string& binary_path,
                        const std::string& config_path,
                        const std::string& acme_dir,
                        const std::string& email) {
    std::cout << "[Unit]\n"
              << "Description=nae HTTP/HTTPS Server\n"
              << "After=network-online.target\n"
              << "Wants=network-online.target\n\n"
              << "[Service]\n"
              << "Type=simple\n"
              << "User=nae\n"
              << "Group=nae\n"
              << "AmbientCapabilities=CAP_NET_BIND_SERVICE\n"
              << "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
              << "NoNewPrivileges=true\n"
              << "ExecStart=" << binary_path << " -c " << config_path
              << " -p 80 --https-port 443 --acme-dir " << acme_dir;
    if (!email.empty()) {
        std::cout << " --email " << email;
    }
    std::cout << "\n"
              << "ExecReload=/bin/kill -HUP $MAINPID\n"
              << "Restart=on-failure\n"
              << "RestartSec=3\n\n"
              << "[Install]\n"
              << "WantedBy=multi-user.target\n";
}
