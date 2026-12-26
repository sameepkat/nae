#pragma once
#include <string>
#include "./config.hpp"
#include "./http_types.hpp"

// Returns true if the request is a WebSocket upgrade request.
bool is_websocket_upgrade(const Request& req);

// Opens a non-blocking TCP socket to the upstream server specified by rule.
// Returns socket fd (>= 0) on success (connection may still be in progress via EINPROGRESS),
// or -1 on immediate failure.
int connect_upstream_nonblocking(const SiteRule& rule);

// Rewrites a raw HTTP request for proxying: injects X-Forwarded-For, X-Forwarded-Proto,
// optionally rewrites the request target path (for prefix stripping),
// and preserves Upgrade/Connection headers for WebSocket requests.
std::string build_proxy_request(const std::string& raw_request,
                                const std::string& client_ip,
                                bool is_https,
                                bool is_websocket = false,
                                const std::string& path_override = "");

// Fetches an HTTP/1.1 response from an upstream backend (used for HTTP/2 reverse proxying).
Response proxy_fetch_http1(const SiteRule& rule,
                           const Request& req,
                           const std::string& client_ip,
                           bool is_https,
                           const std::string& path_override = "");
