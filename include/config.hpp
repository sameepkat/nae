#pragma once
#include <string>
#include <vector>
#include "./http_types.hpp"

struct SiteRule {
    enum class Type {
        Static,
        Proxy,
        Redirect
    };

    std::string host;          // lowercase, no port; "*" for wildcard fallback
    std::string path_prefix;   // optional leading "/" prefix, e.g. "/api" (empty = all paths)
    Type type = Type::Static;
    std::string target;        // canonical dir path (Static), host/IP (Proxy), or URL (Redirect)
    int proxy_port = 80;       // used when type == Proxy
    int redirect_status = 301; // used when type == Redirect
    bool spa = false;          // fallback to index.html on 404 for static sites
    std::string auth_user;     // optional Basic Auth username
    std::string auth_pass;     // optional Basic Auth password
    int rate_limit = 0;        // requests allowed per rate_window_sec (0 = disabled)
    int rate_window_sec = 60;  // 1 or 60
    std::string errors_dir;    // optional directory containing 404.html / 500.html / 502.html
    std::string tls_cert;      // optional path to PEM certificate / fullchain
    std::string tls_key;       // optional path to PEM private key

    bool has_tls() const {
        return !tls_cert.empty() && !tls_key.empty();
    }
    bool has_auth() const {
        return !auth_user.empty();
    }
    bool has_rate_limit() const {
        return rate_limit > 0 && rate_window_sec > 0;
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
//   domain[/prefix] -> ./dir [spa] [auth user:pass] [rate N/min|N/sec] [errors ./dir] [tls cert key]
//   domain[/prefix] -> http://127.0.0.1:3000 [auth ...] [rate ...] [errors ...] [tls cert key]
//   domain[/prefix] -> redirect https://new.com [301|302] [tls cert key]
bool load_config(const std::string& path, Config& out_config, std::string& err);

// Trims whitespace, strips optional :port, and lowercases a Host header value.
std::string normalize_host(const std::string& host_header);

// Returns best match (exact host before wildcard, longest path_prefix first), or nullptr.
const SiteRule* match_site(const Config& cfg, const std::string& host_header, const std::string& path = "/");

// Strips a matching site path_prefix from a request path (preserving query string).
std::string strip_path_prefix(const std::string& req_path, const std::string& prefix);

// Case-insensitive lookup for the first value of an HTTP header.
std::string get_request_header(const Request& req, const std::string& target_name);
