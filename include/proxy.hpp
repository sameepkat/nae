#pragma once
#include <string>
#include "./config.hpp"

// Opens a non-blocking TCP socket to the upstream server specified by rule.
// Returns socket fd (>= 0) on success (connection may still be in progress via EINPROGRESS),
// or -1 on immediate failure.
int connect_upstream_nonblocking(const SiteRule& rule);

// Rewrites a raw HTTP request for proxying: injects X-Forwarded-For, X-Forwarded-Proto,
// and forces Connection: close so upstream closes cleanly at EOF.
std::string build_proxy_request(const std::string& raw_request,
                                const std::string& client_ip,
                                bool is_https);
