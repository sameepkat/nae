#pragma once
#include <chrono>
#include <string>
#include <unordered_map>
#include "./config.hpp"
#include "./http_types.hpp"

// Adds default security headers (nosniff, X-Frame-Options, and HSTS on HTTPS).
void apply_security_headers(Response& resp, bool is_https);

// Validates HTTP Basic Auth header against rule.auth_user / rule.auth_pass.
bool check_basic_auth(const Request& req, const SiteRule& rule);

// Returns a 401 Unauthorized response with WWW-Authenticate challenge.
Response make_auth_required_response();

// Loads a custom error page (<errors_dir>/<status>.html) if present and replaces resp.body.
void apply_custom_error_page(const SiteRule& rule, Response& resp);

// Simple per-IP+rule token-bucket rate limiter.
class RateLimiter {
public:
    bool allow(const std::string& key, int limit, int window_sec);

private:
    struct Bucket {
        double tokens = 0.0;
        std::chrono::steady_clock::time_point last_refill;
    };
    std::unordered_map<std::string, Bucket> buckets_;
};
