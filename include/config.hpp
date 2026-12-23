#pragma once
#include <string>
#include <vector>
#include "./http_types.hpp"

struct SiteRule {
    enum class Type {
        Static,
        Proxy
    };

    std::string host;          // lowercase, no port; "*" for wildcard fallback
    Type type = Type::Static;
    std::string target;        // canonical dir path for Static, host/IP for Proxy
    int proxy_port = 80;       // used when type == Proxy
    std::string tls_cert;      // optional path to PEM certificate / fullchain
    std::string tls_key;       // optional path to PEM private key

    bool has_tls() const {
        return !tls_cert.empty() && !tls_key.empty();
    }
};

struct Config {
    std::vector<SiteRule> sites;

    bool has_any_tls() const {
        for (const auto& site : sites) {
            if (site.has_tls()) {
                return true;
            }
        }
        return false;
    }
};

// Loads a Naefile with one-line arrow syntax:
//   domain -> ./dir [tls <cert.pem> <key.pem>]
//   domain -> http://127.0.0.1:3000 [tls <cert.pem> <key.pem>]
bool load_config(const std::string& path, Config& out_config, std::string& err);

// Trims whitespace, strips optional :port, and lowercases a Host header value.
std::string normalize_host(const std::string& host_header);

// Returns exact host match, or wildcard ("*") fallback, or nullptr.
const SiteRule* match_site(const Config& cfg, const std::string& host_header);

// Case-insensitive lookup for the first value of an HTTP header.
std::string get_request_header(const Request& req, const std::string& target_name);
