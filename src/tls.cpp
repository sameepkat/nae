#include "../include/tls.hpp"
#include <openssl/err.h>

static std::string last_ssl_error() {
    unsigned long code = ERR_get_error();
    if (code == 0) {
        return "unknown OpenSSL error";
    }
    char buf[256];
    ERR_error_string_n(code, buf, sizeof(buf));
    return std::string(buf);
}

static int sni_callback(SSL* ssl, int* /*alert*/, void* arg) {
    auto* mgr = static_cast<TlsManager*>(arg);
    const char* server_name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!server_name || !mgr) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    SSL_CTX* selected = mgr->select_ctx(server_name);
    if (selected) {
        SSL_set_SSL_CTX(ssl, selected);
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

TlsManager::~TlsManager() {
    clear_maps(default_ctx_, domain_ctxs_);
}

void TlsManager::clear_maps(SSL_CTX*& def_ctx, std::unordered_map<std::string, SSL_CTX*>& map) {
    for (auto& [host, ctx] : map) {
        if (ctx && ctx != def_ctx) {
            SSL_CTX_free(ctx);
        }
    }
    map.clear();
    if (def_ctx) {
        SSL_CTX_free(def_ctx);
        def_ctx = nullptr;
    }
}

static const unsigned char kAlpnProtos[] = {
    2, 'h', '2',
    8, 'h', 't', 't', 'p', '/', '1', '.', '1'
};

static int alpn_select_callback(SSL* /*ssl*/,
                                const unsigned char** out,
                                unsigned char* outlen,
                                const unsigned char* in,
                                unsigned int inlen,
                                void* /*arg*/) {
    if (SSL_select_next_proto(const_cast<unsigned char**>(out), outlen,
                              kAlpnProtos, sizeof(kAlpnProtos),
                              in, inlen) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    return SSL_TLSEXT_ERR_OK;
}

bool is_h2_negotiated(SSL* ssl) {
    if (!ssl) return false;
    const unsigned char* proto = nullptr;
    unsigned int len = 0;
    SSL_get0_alpn_selected(ssl, &proto, &len);
    return len == 2 && proto && proto[0] == 'h' && proto[1] == '2';
}

SSL_CTX* TlsManager::build_ctx(const std::string& cert_path, const std::string& key_path, std::string& err) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        err = "SSL_CTX_new failed: " + last_ssl_error();
        return nullptr;
    }

    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        err = "SSL_CTX_set_min_proto_version failed: " + last_ssl_error();
        SSL_CTX_free(ctx);
        return nullptr;
    }

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path.c_str()) != 1) {
        err = "failed to load certificate '" + cert_path + "': " + last_ssl_error();
        SSL_CTX_free(ctx);
        return nullptr;
    }

    if (SSL_CTX_use_PrivateKey_file(ctx, key_path.c_str(), SSL_FILETYPE_PEM) != 1) {
        err = "failed to load private key '" + key_path + "': " + last_ssl_error();
        SSL_CTX_free(ctx);
        return nullptr;
    }

    if (SSL_CTX_check_private_key(ctx) != 1) {
        err = "private key does not match certificate '" + cert_path + "': " + last_ssl_error();
        SSL_CTX_free(ctx);
        return nullptr;
    }

    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_callback, nullptr);
    return ctx;
}

bool TlsManager::load(const Config& cfg, std::string& err) {
    SSL_CTX* new_default = nullptr;
    std::unordered_map<std::string, SSL_CTX*> new_map;

    for (const auto& site : cfg.sites) {
        if (!site.has_tls()) {
            continue;
        }
        SSL_CTX* ctx = build_ctx(site.tls_cert, site.tls_key, err);
        if (!ctx) {
            clear_maps(new_default, new_map);
            return false;
        }
        if (!new_default) {
            new_default = ctx;
        }
        new_map[site.host] = ctx;
    }

    if (new_default) {
        SSL_CTX_set_tlsext_servername_callback(new_default, sni_callback);
        SSL_CTX_set_tlsext_servername_arg(new_default, this);
    }

    clear_maps(default_ctx_, domain_ctxs_);
    default_ctx_ = new_default;
    domain_ctxs_ = std::move(new_map);
    return true;
}

SSL* TlsManager::create_ssl(int client_fd) const {
    if (!default_ctx_) {
        return nullptr;
    }
    SSL* ssl = SSL_new(default_ctx_);
    if (!ssl) {
        return nullptr;
    }
    SSL_set_fd(ssl, client_fd);
    SSL_set_accept_state(ssl);
    return ssl;
}

SSL_CTX* TlsManager::select_ctx(const std::string& server_name) const {
    std::string normalized = normalize_host(server_name);
    auto it = domain_ctxs_.find(normalized);
    if (it != domain_ctxs_.end()) {
        return it->second;
    }
    auto wild = domain_ctxs_.find("*");
    if (wild != domain_ctxs_.end()) {
        return wild->second;
    }
    return default_ctx_;
}
