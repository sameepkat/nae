#pragma once
#include <openssl/ssl.h>
#include <string>
#include <unordered_map>
#include "./config.hpp"

class TlsManager {
public:
    TlsManager() = default;
    ~TlsManager();

    TlsManager(const TlsManager&) = delete;
    TlsManager& operator=(const TlsManager&) = delete;

    // Loads/reloads SSL_CTX instances for all sites with TLS configured.
    // On failure, existing contexts remain untouched.
    bool load(const Config& cfg, std::string& err);

    bool enabled() const {
        return default_ctx_ != nullptr;
    }

    // Creates a non-blocking server-side SSL* bound to client_fd.
    SSL* create_ssl(int client_fd) const;

    // SNI callback helper
    SSL_CTX* select_ctx(const std::string& server_name) const;

private:
    void clear_maps(SSL_CTX*& def_ctx, std::unordered_map<std::string, SSL_CTX*>& map);
    SSL_CTX* build_ctx(const std::string& cert_path, const std::string& key_path, std::string& err);

    SSL_CTX* default_ctx_ = nullptr;
    std::unordered_map<std::string, SSL_CTX*> domain_ctxs_;
};

// Returns true if ALPN negotiated HTTP/2 ("h2") on the given SSL connection.
bool is_h2_negotiated(SSL* ssl);
