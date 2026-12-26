#include "../include/middleware.hpp"
#include "../include/files_util.hpp"
#include <filesystem>
#include <openssl/evp.h>

namespace fs = std::filesystem;

void apply_security_headers(Response& resp, bool is_https) {
    if (resp.headers.find("X-Content-Type-Options") == resp.headers.end()) {
        resp.headers["X-Content-Type-Options"] = {"nosniff"};
    }
    if (resp.headers.find("X-Frame-Options") == resp.headers.end()) {
        resp.headers["X-Frame-Options"] = {"SAMEORIGIN"};
    }
    if (is_https && resp.headers.find("Strict-Transport-Security") == resp.headers.end()) {
        resp.headers["Strict-Transport-Security"] = {"max-age=31536000; includeSubDomains"};
    }
}

static std::string base64_encode(const std::string& input) {
    if (input.empty()) return "";
    std::string out;
    out.resize(((input.size() + 2) / 3) * 4);
    int len = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(out.data()),
        reinterpret_cast<const unsigned char*>(input.data()),
        static_cast<int>(input.size()));
    if (len < 0) return "";
    out.resize(static_cast<size_t>(len));
    return out;
}

bool check_basic_auth(const Request& req, const SiteRule& rule) {
    if (!rule.has_auth()) return true;
    std::string auth = get_request_header(req, "authorization");
    const std::string prefix = "Basic ";
    if (auth.size() <= prefix.size() || auth.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }
    std::string provided = auth.substr(prefix.size());
    std::string expected = base64_encode(rule.auth_user + ":" + rule.auth_pass);
    if (provided.size() != expected.size()) {
        return false;
    }
    // Constant-time comparison
    unsigned char diff = 0;
    for (size_t i = 0; i < provided.size(); ++i) {
        diff |= static_cast<unsigned char>(provided[i] ^ expected[i]);
    }
    return diff == 0;
}

Response make_auth_required_response() {
    std::string body = "Authentication required";
    return Response{
        "HTTP/1.1",
        401,
        "Unauthorized",
        {
            {"WWW-Authenticate", {"Basic realm=\"nae\""}},
            {"Content-Type", {"text/plain; charset=utf-8"}},
            {"Content-Length", {std::to_string(body.size())}}
        },
        body
    };
}

void apply_custom_error_page(const SiteRule& rule, Response& resp) {
    if (rule.errors_dir.empty()) return;
    if (resp.status_code < 400) return;

    std::error_code ec;
    fs::path err_file = fs::path(rule.errors_dir) / (std::to_string(resp.status_code) + ".html");
    if (fs::exists(err_file, ec) && !ec && fs::is_regular_file(err_file, ec) && !ec) {
        std::string content = read_file(err_file.string());
        resp.body = std::move(content);
        resp.headers["Content-Type"] = {"text/html; charset=utf-8"};
        resp.headers["Content-Length"] = {std::to_string(resp.body.size())};
    }
}

bool RateLimiter::allow(const std::string& key, int limit, int window_sec) {
    if (limit <= 0 || window_sec <= 0) return true;
    auto now = std::chrono::steady_clock::now();
    auto& bucket = buckets_[key];

    if (bucket.last_refill.time_since_epoch().count() == 0) {
        bucket.tokens = static_cast<double>(limit);
        bucket.last_refill = now;
    } else {
        double elapsed = std::chrono::duration<double>(now - bucket.last_refill).count();
        double refill_rate = static_cast<double>(limit) / static_cast<double>(window_sec);
        bucket.tokens = std::min(static_cast<double>(limit), bucket.tokens + elapsed * refill_rate);
        bucket.last_refill = now;
    }

    if (bucket.tokens >= 1.0) {
        bucket.tokens -= 1.0;
        return true;
    }
    return false;
}
