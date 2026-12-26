#include "../include/acme.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <netdb.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

namespace fs = std::filesystem;

// ---------------------------------------------------------------------------
// AcmeChallengeStore
// ---------------------------------------------------------------------------

void AcmeChallengeStore::set(const std::string& token, const std::string& key_auth) {
    std::lock_guard<std::mutex> lock(mu_);
    tokens_[token] = key_auth;
}

void AcmeChallengeStore::remove(const std::string& token) {
    std::lock_guard<std::mutex> lock(mu_);
    tokens_.erase(token);
}

bool AcmeChallengeStore::get(const std::string& token, std::string& out_key_auth) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = tokens_.find(token);
    if (it == tokens_.end()) return false;
    out_key_auth = it->second;
    return true;
}

// ---------------------------------------------------------------------------
// Encoding & minimal JSON helpers
// ---------------------------------------------------------------------------

std::string base64url_encode(const unsigned char* data, size_t len) {
    if (len == 0) return "";
    std::string out;
    out.resize(((len + 2) / 3) * 4);
    int encoded = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                                  data, static_cast<int>(len));
    if (encoded < 0) return "";
    out.resize(static_cast<size_t>(encoded));
    for (char& c : out) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!out.empty() && out.back() == '=') {
        out.pop_back();
    }
    return out;
}

static std::string b64u(const std::string& s) {
    return base64url_encode(reinterpret_cast<const unsigned char*>(s.data()), s.size());
}

static std::string json_get_string(const std::string& json, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return "";
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return "";
    pos = json.find_first_not_of(" \t\r\n", pos + 1);
    if (pos == std::string::npos || json[pos] != '"') return "";
    size_t start = pos + 1;
    std::string out;
    for (size_t i = start; i < json.size(); ++i) {
        if (json[i] == '\\' && i + 1 < json.size()) {
            out.push_back(json[++i]);
        } else if (json[i] == '"') {
            return out;
        } else {
            out.push_back(json[i]);
        }
    }
    return "";
}

static std::vector<std::string> json_get_string_array(const std::string& json, const std::string& key) {
    std::vector<std::string> result;
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return result;
    pos = json.find('[', pos + needle.size());
    if (pos == std::string::npos) return result;
    size_t end = json.find(']', pos + 1);
    if (end == std::string::npos) return result;

    size_t i = pos + 1;
    while (i < end) {
        size_t q1 = json.find('"', i);
        if (q1 == std::string::npos || q1 >= end) break;
        size_t q2 = json.find('"', q1 + 1);
        if (q2 == std::string::npos || q2 >= end) break;
        result.push_back(json.substr(q1 + 1, q2 - q1 - 1));
        i = q2 + 1;
    }
    return result;
}

static bool json_find_http01_challenge(const std::string& authz_json,
                                       std::string& out_url,
                                       std::string& out_token) {
    size_t pos = 0;
    while ((pos = authz_json.find("\"http-01\"", pos)) != std::string::npos) {
        size_t obj_start = authz_json.rfind('{', pos);
        size_t obj_end = authz_json.find('}', pos);
        if (obj_start != std::string::npos && obj_end != std::string::npos) {
            std::string obj = authz_json.substr(obj_start, obj_end - obj_start + 1);
            std::string url = json_get_string(obj, "url");
            std::string token = json_get_string(obj, "token");
            if (!url.empty() && !token.empty()) {
                out_url = url;
                out_token = token;
                return true;
            }
        }
        pos += 9;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Minimal HTTPS/1.1 client (OpenSSL)
// ---------------------------------------------------------------------------

struct HttpReply {
    int status = 0;
    std::string replay_nonce;
    std::string location;
    std::string body;
};

static bool parse_https_url(const std::string& url,
                            std::string& host,
                            std::string& port,
                            std::string& path) {
    const std::string prefix = "https://";
    if (url.rfind(prefix, 0) != 0) return false;
    std::string rest = url.substr(prefix.size());
    size_t slash = rest.find('/');
    std::string hostport = (slash == std::string::npos) ? rest : rest.substr(0, slash);
    path = (slash == std::string::npos) ? "/" : rest.substr(slash);

    size_t colon = hostport.rfind(':');
    if (colon != std::string::npos) {
        host = hostport.substr(0, colon);
        port = hostport.substr(colon + 1);
    } else {
        host = hostport;
        port = "443";
    }
    return !host.empty() && !port.empty();
}

static std::string decode_chunked(const std::string& body) {
    std::string out;
    size_t pos = 0;
    while (pos < body.size()) {
        size_t crlf = body.find("\r\n", pos);
        if (crlf == std::string::npos) break;
        std::string size_hex = body.substr(pos, crlf - pos);
        size_t chunk_len = 0;
        try {
            chunk_len = std::stoul(size_hex, nullptr, 16);
        } catch (...) {
            break;
        }
        if (chunk_len == 0) break;
        pos = crlf + 2;
        if (pos + chunk_len > body.size()) break;
        out.append(body, pos, chunk_len);
        pos += chunk_len + 2;
    }
    return out;
}

static bool https_request(const std::string& method,
                          const std::string& url,
                          const std::string& content_type,
                          const std::string& body,
                          HttpReply& reply,
                          std::string& err) {
    std::string host, port, path;
    if (!parse_https_url(url, host, port, path)) {
        err = "invalid HTTPS URL: " + url;
        return false;
    }

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) {
        err = "DNS lookup failed for " + host;
        return false;
    }

    int fd = -1;
    for (auto* p = res; p != nullptr; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv{};
        tv.tv_sec = 15;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        err = "connect failed to " + host + ":" + port;
        return false;
    }

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        close(fd);
        err = "SSL_CTX_new failed";
        return false;
    }
    SSL_CTX_set_default_verify_paths(ctx);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);

    SSL* ssl = SSL_new(ctx);
    SSL_set_tlsext_host_name(ssl, host.c_str());
    SSL_set_fd(ssl, fd);
    SSL_set1_host(ssl, host.c_str());

    if (SSL_connect(ssl) != 1) {
        err = "TLS handshake failed with " + host;
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return false;
    }

    std::ostringstream req;
    req << method << " " << path << " HTTP/1.1\r\n"
        << "Host: " << host << "\r\n"
        << "User-Agent: nae-acme/0.1\r\n";
    if (!content_type.empty()) {
        req << "Content-Type: " << content_type << "\r\n";
    }
    if (!body.empty() || method == "POST") {
        req << "Content-Length: " << body.size() << "\r\n";
    }
    req << "Connection: close\r\n\r\n" << body;

    std::string req_str = req.str();
    size_t sent = 0;
    while (sent < req_str.size()) {
        int n = SSL_write(ssl, req_str.data() + sent, static_cast<int>(req_str.size() - sent));
        if (n <= 0) {
            err = "SSL_write failed";
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            close(fd);
            return false;
        }
        sent += static_cast<size_t>(n);
    }

    std::string raw;
    char buf[8192];
    while (true) {
        int n = SSL_read(ssl, buf, sizeof(buf));
        if (n > 0) raw.append(buf, static_cast<size_t>(n));
        else break;
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);

    size_t hdr_end = raw.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
        err = "malformed HTTP response from " + host;
        return false;
    }

    std::string hdrs = raw.substr(0, hdr_end);
    reply.body = raw.substr(hdr_end + 4);
    reply.status = 0;
    reply.replay_nonce.clear();
    reply.location.clear();

    bool is_chunked = false;
    std::istringstream iss(hdrs);
    std::string line;
    if (std::getline(iss, line)) {
        std::istringstream sl(line);
        std::string ver;
        sl >> ver >> reply.status;
    }
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string k = line.substr(0, colon);
        std::string v = line.substr(colon + 1);
        for (char& c : k) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        size_t vs = v.find_first_not_of(" \t");
        v = (vs == std::string::npos) ? "" : v.substr(vs);
        if (k == "replay-nonce") reply.replay_nonce = v;
        else if (k == "location") reply.location = v;
        else if (k == "transfer-encoding" && v.find("chunked") != std::string::npos) is_chunked = true;
    }
    if (is_chunked) {
        reply.body = decode_chunked(reply.body);
    }
    return true;
}

// ---------------------------------------------------------------------------
// OpenSSL EC P-256 key, JWK, JWS ES256, and CSR helpers
// ---------------------------------------------------------------------------

static EVP_PKEY* generate_ec_p256_key() {
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
}

static EVP_PKEY* load_or_create_key(const std::string& path) {
    FILE* f = fopen(path.c_str(), "r");
    if (f) {
        EVP_PKEY* key = PEM_read_PrivateKey(f, nullptr, nullptr, nullptr);
        fclose(f);
        if (key) return key;
    }
    EVP_PKEY* key = generate_ec_p256_key();
    if (!key) return nullptr;
    f = fopen(path.c_str(), "w");
    if (f) {
        PEM_write_PrivateKey(f, key, nullptr, nullptr, 0, nullptr, nullptr);
        fclose(f);
        chmod(path.c_str(), 0600);
    }
    return key;
}

static std::string bn_to_b64u_fixed32(const BIGNUM* bn) {
    unsigned char buf[32] = {0};
    BN_bn2binpad(bn, buf, 32);
    return base64url_encode(buf, 32);
}

static std::string compute_jwk_json(EVP_PKEY* key) {
    BIGNUM* x = nullptr;
    BIGNUM* y = nullptr;
    EVP_PKEY_get_bn_param(key, "qx", &x);
    EVP_PKEY_get_bn_param(key, "qy", &y);
    std::string jwk = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + bn_to_b64u_fixed32(x) +
                      "\",\"y\":\"" + bn_to_b64u_fixed32(y) + "\"}";
    BN_free(x);
    BN_free(y);
    return jwk;
}

static std::string compute_jwk_thumbprint(const std::string& jwk_json) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(jwk_json.data()), jwk_json.size(), hash);
    return base64url_encode(hash, SHA256_DIGEST_LENGTH);
}

static std::string sign_es256_jws(EVP_PKEY* key,
                                  const std::string& protected_b64,
                                  const std::string& payload_b64) {
    std::string signing_input = protected_b64 + "." + payload_b64;

    EVP_MD_CTX* md = EVP_MD_CTX_new();
    size_t sig_len = 0;
    EVP_DigestSignInit(md, nullptr, EVP_sha256(), nullptr, key);
    EVP_DigestSignUpdate(md, signing_input.data(), signing_input.size());
    EVP_DigestSignFinal(md, nullptr, &sig_len);
    std::vector<unsigned char> der_sig(sig_len);
    EVP_DigestSignFinal(md, der_sig.data(), &sig_len);
    EVP_MD_CTX_free(md);

    const unsigned char* p = der_sig.data();
    ECDSA_SIG* ec_sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(sig_len));
    if (!ec_sig) return "";

    const BIGNUM* r = nullptr;
    const BIGNUM* s = nullptr;
    ECDSA_SIG_get0(ec_sig, &r, &s);
    unsigned char raw[64] = {0};
    BN_bn2binpad(r, raw, 32);
    BN_bn2binpad(s, raw + 32, 32);
    ECDSA_SIG_free(ec_sig);

    return base64url_encode(raw, 64);
}

static std::string build_jws_body(EVP_PKEY* key,
                                  const std::string& url,
                                  const std::string& nonce,
                                  const std::string& kid,
                                  const std::string& jwk_json,
                                  const std::string& payload_json) {
    std::string prot = "{\"alg\":\"ES256\",\"nonce\":\"" + nonce + "\",\"url\":\"" + url + "\"";
    if (!kid.empty()) {
        prot += ",\"kid\":\"" + kid + "\"";
    } else {
        prot += ",\"jwk\":" + jwk_json;
    }
    prot += "}";

    std::string prot_b64 = b64u(prot);
    std::string pay_b64 = b64u(payload_json);
    std::string sig_b64 = sign_es256_jws(key, prot_b64, pay_b64);

    return "{\"protected\":\"" + prot_b64 + "\",\"payload\":\"" + pay_b64 +
           "\",\"signature\":\"" + sig_b64 + "\"}";
}

static std::string generate_csr_der_b64u(EVP_PKEY* domain_key, const std::string& domain) {
    X509_REQ* req = X509_REQ_new();
    X509_REQ_set_version(req, 0);
    X509_NAME* name = X509_REQ_get_subject_name(req);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(domain.c_str()), -1, -1, 0);

    STACK_OF(X509_EXTENSION)* exts = sk_X509_EXTENSION_new_null();
    std::string san = "DNS:" + domain;
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, san.c_str());
    if (ext) {
        sk_X509_EXTENSION_push(exts, ext);
        X509_REQ_add_extensions(req, exts);
    }
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);

    X509_REQ_set_pubkey(req, domain_key);
    X509_REQ_sign(req, domain_key, EVP_sha256());

    int len = i2d_X509_REQ(req, nullptr);
    std::vector<unsigned char> der(static_cast<size_t>(len));
    unsigned char* p = der.data();
    i2d_X509_REQ(req, &p);
    X509_REQ_free(req);

    return base64url_encode(der.data(), der.size());
}

// ---------------------------------------------------------------------------
// Certificate expiry check
// ---------------------------------------------------------------------------

bool cert_needs_renewal(const std::string& cert_path, int days_before_expiry) {
    FILE* f = fopen(cert_path.c_str(), "r");
    if (!f) return true;
    X509* cert = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);
    if (!cert) return true;

    const ASN1_TIME* not_after = X509_get0_notAfter(cert);
    int day = 0, sec = 0;
    bool ok = (ASN1_TIME_diff(&day, &sec, nullptr, not_after) == 1);
    X509_free(cert);
    if (!ok) return true;
    return day < days_before_expiry;
}

// ---------------------------------------------------------------------------
// Full ACME v2 HTTP-01 issuance flow
// ---------------------------------------------------------------------------

bool acme_issue_certificate(const std::string& domain,
                            const AcmeOptions& opts,
                            AcmeChallengeStore& challenges,
                            std::string& err) {
    std::error_code ec;
    fs::create_directories(opts.cert_dir, ec);
    if (ec) {
        err = "cannot create cert dir '" + opts.cert_dir + "': " + ec.message();
        return false;
    }

    // 1. Fetch ACME directory
    HttpReply dir_reply;
    if (!https_request("GET", opts.directory_url, "", "", dir_reply, err) || dir_reply.status != 200) {
        if (err.empty()) err = "ACME directory returned HTTP " + std::to_string(dir_reply.status);
        return false;
    }
    std::string new_nonce_url = json_get_string(dir_reply.body, "newNonce");
    std::string new_account_url = json_get_string(dir_reply.body, "newAccount");
    std::string new_order_url = json_get_string(dir_reply.body, "newOrder");
    if (new_nonce_url.empty() || new_account_url.empty() || new_order_url.empty()) {
        err = "ACME directory missing required URLs";
        return false;
    }

    // 2. Get initial nonce
    HttpReply nonce_reply;
    if (!https_request("HEAD", new_nonce_url, "", "", nonce_reply, err) || nonce_reply.replay_nonce.empty()) {
        if (err.empty()) err = "failed to obtain Replay-Nonce";
        return false;
    }
    std::string nonce = nonce_reply.replay_nonce;

    // 3. Load or generate account key
    std::string acct_key_path = (fs::path(opts.cert_dir) / "_account.pem").string();
    EVP_PKEY* acct_key = load_or_create_key(acct_key_path);
    if (!acct_key) {
        err = "failed to create/load ACME account key";
        return false;
    }
    std::string jwk = compute_jwk_json(acct_key);
    std::string thumbprint = compute_jwk_thumbprint(jwk);

    // 4. Register/lookup account
    std::string acct_payload = "{\"termsOfServiceAgreed\":true";
    if (!opts.email.empty()) {
        acct_payload += ",\"contact\":[\"mailto:" + opts.email + "\"]";
    }
    acct_payload += "}";

    HttpReply acct_reply;
    std::string acct_jws = build_jws_body(acct_key, new_account_url, nonce, "", jwk, acct_payload);
    if (!https_request("POST", new_account_url, "application/jose+json", acct_jws, acct_reply, err) ||
        (acct_reply.status != 200 && acct_reply.status != 201)) {
        EVP_PKEY_free(acct_key);
        if (err.empty()) err = "ACME newAccount failed (HTTP " + std::to_string(acct_reply.status) + "): " + acct_reply.body;
        return false;
    }
    std::string kid = acct_reply.location;
    nonce = acct_reply.replay_nonce;

    // 5. Create order
    std::string order_payload = "{\"identifiers\":[{\"type\":\"dns\",\"value\":\"" + domain + "\"}]}";
    HttpReply order_reply;
    std::string order_jws = build_jws_body(acct_key, new_order_url, nonce, kid, "", order_payload);
    if (!https_request("POST", new_order_url, "application/jose+json", order_jws, order_reply, err) ||
        (order_reply.status != 200 && order_reply.status != 201)) {
        EVP_PKEY_free(acct_key);
        if (err.empty()) err = "ACME newOrder failed (HTTP " + std::to_string(order_reply.status) + "): " + order_reply.body;
        return false;
    }
    std::string order_url = order_reply.location;
    std::string finalize_url = json_get_string(order_reply.body, "finalize");
    auto authz_urls = json_get_string_array(order_reply.body, "authorizations");
    nonce = order_reply.replay_nonce;

    if (authz_urls.empty() || finalize_url.empty()) {
        EVP_PKEY_free(acct_key);
        err = "ACME order missing authorizations or finalize URL";
        return false;
    }

    // 6. Fetch authorization & find http-01 challenge
    HttpReply authz_reply;
    std::string authz_jws = build_jws_body(acct_key, authz_urls[0], nonce, kid, "", "");
    if (!https_request("POST", authz_urls[0], "application/jose+json", authz_jws, authz_reply, err) ||
        authz_reply.status != 200) {
        EVP_PKEY_free(acct_key);
        if (err.empty()) err = "ACME authz fetch failed";
        return false;
    }
    nonce = authz_reply.replay_nonce;

    std::string chal_url, token;
    if (!json_find_http01_challenge(authz_reply.body, chal_url, token)) {
        EVP_PKEY_free(acct_key);
        err = "no http-01 challenge found for " + domain;
        return false;
    }

    // 7. Register in-memory HTTP-01 challenge & notify ACME server
    std::string key_auth = token + "." + thumbprint;
    challenges.set(token, key_auth);

    HttpReply chal_reply;
    std::string chal_jws = build_jws_body(acct_key, chal_url, nonce, kid, "", "{}");
    if (!https_request("POST", chal_url, "application/jose+json", chal_jws, chal_reply, err) ||
        (chal_reply.status != 200 && chal_reply.status != 202)) {
        challenges.remove(token);
        EVP_PKEY_free(acct_key);
        if (err.empty()) err = "ACME challenge trigger failed";
        return false;
    }
    nonce = chal_reply.replay_nonce;

    // 8. Poll order status until ready/valid
    std::string cert_url;
    bool ready = false;
    for (int attempt = 0; attempt < 30; ++attempt) {
        std::this_thread::sleep_for(std::chrono::seconds(2));
        HttpReply poll_reply;
        std::string poll_jws = build_jws_body(acct_key, order_url, nonce, kid, "", "");
        if (!https_request("POST", order_url, "application/jose+json", poll_jws, poll_reply, err)) {
            continue;
        }
        nonce = poll_reply.replay_nonce;
        std::string status = json_get_string(poll_reply.body, "status");
        if (status == "ready" || status == "valid") {
            ready = true;
            cert_url = json_get_string(poll_reply.body, "certificate");
            break;
        }
        if (status == "invalid") {
            challenges.remove(token);
            EVP_PKEY_free(acct_key);
            err = "ACME challenge validation failed for " + domain;
            return false;
        }
    }
    challenges.remove(token);
    if (!ready) {
        EVP_PKEY_free(acct_key);
        err = "ACME order timed out waiting for validation for " + domain;
        return false;
    }

    // 9. Generate domain key & CSR, finalize order
    EVP_PKEY* domain_key = generate_ec_p256_key();
    if (!domain_key) {
        EVP_PKEY_free(acct_key);
        err = "failed to generate domain key";
        return false;
    }
    std::string csr_b64 = generate_csr_der_b64u(domain_key, domain);

    if (cert_url.empty()) {
        std::string fin_payload = "{\"csr\":\"" + csr_b64 + "\"}";
        HttpReply fin_reply;
        std::string fin_jws = build_jws_body(acct_key, finalize_url, nonce, kid, "", fin_payload);
        if (!https_request("POST", finalize_url, "application/jose+json", fin_jws, fin_reply, err) ||
            fin_reply.status != 200) {
            EVP_PKEY_free(domain_key);
            EVP_PKEY_free(acct_key);
            if (err.empty()) err = "ACME finalize failed";
            return false;
        }
        nonce = fin_reply.replay_nonce;
        cert_url = json_get_string(fin_reply.body, "certificate");

        for (int attempt = 0; attempt < 15 && cert_url.empty(); ++attempt) {
            std::this_thread::sleep_for(std::chrono::seconds(2));
            HttpReply poll_reply;
            std::string poll_jws = build_jws_body(acct_key, order_url, nonce, kid, "", "");
            if (!https_request("POST", order_url, "application/jose+json", poll_jws, poll_reply, err)) {
                continue;
            }
            nonce = poll_reply.replay_nonce;
            cert_url = json_get_string(poll_reply.body, "certificate");
            if (json_get_string(poll_reply.body, "status") == "invalid") break;
        }
    }

    if (cert_url.empty()) {
        EVP_PKEY_free(domain_key);
        EVP_PKEY_free(acct_key);
        err = "ACME order did not provide a certificate URL";
        return false;
    }

    // 10. Download fullchain certificate
    HttpReply cert_reply;
    std::string cert_jws = build_jws_body(acct_key, cert_url, nonce, kid, "", "");
    if (!https_request("POST", cert_url, "application/jose+json", cert_jws, cert_reply, err) ||
        cert_reply.status != 200) {
        EVP_PKEY_free(domain_key);
        EVP_PKEY_free(acct_key);
        if (err.empty()) err = "ACME certificate download failed";
        return false;
    }
    EVP_PKEY_free(acct_key);

    // 11. Save fullchain.pem and privkey.pem
    fs::path domain_dir = fs::path(opts.cert_dir) / domain;
    fs::create_directories(domain_dir, ec);
    fs::path fullchain_path = domain_dir / "fullchain.pem";
    fs::path privkey_path = domain_dir / "privkey.pem";

    {
        std::ofstream cf(fullchain_path);
        cf << cert_reply.body;
    }
    FILE* kf = fopen(privkey_path.c_str(), "w");
    if (!kf) {
        EVP_PKEY_free(domain_key);
        err = "failed to write private key to " + privkey_path.string();
        return false;
    }
    PEM_write_PrivateKey(kf, domain_key, nullptr, nullptr, 0, nullptr, nullptr);
    fclose(kf);
    chmod(privkey_path.c_str(), 0600);
    EVP_PKEY_free(domain_key);

    return true;
}

// ---------------------------------------------------------------------------
// AcmeWorker
// ---------------------------------------------------------------------------

AcmeWorker::~AcmeWorker() {
    stop();
}

void AcmeWorker::start(const std::vector<std::string>& domains,
                       const AcmeOptions& opts,
                       AcmeChallengeStore& challenges) {
    stop();
    if (!opts.enabled || domains.empty()) return;

    stop_flag_.store(false);
    thread_ = std::thread([this, domains, opts, &challenges]() {
        while (!stop_flag_.load()) {
            bool updated = false;
            for (const auto& domain : domains) {
                if (stop_flag_.load()) return;
                std::string cert_path = (fs::path(opts.cert_dir) / domain / "fullchain.pem").string();
                if (!cert_needs_renewal(cert_path, 30)) {
                    continue;
                }
                std::cout << "ACME: obtaining certificate for " << domain << "..." << std::endl;
                std::string err;
                if (acme_issue_certificate(domain, opts, challenges, err)) {
                    std::cout << "ACME: certificate issued for " << domain << std::endl;
                    updated = true;
                } else {
                    std::cerr << "ACME: failed for " << domain << ": " << err << std::endl;
                }
            }
            if (updated) {
                raise(SIGHUP);
            }
            // Sleep 12 hours in 1-second increments for responsive shutdown
            for (int i = 0; i < 12 * 3600 && !stop_flag_.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
        }
    });
}

void AcmeWorker::stop() {
    stop_flag_.store(true);
    if (thread_.joinable()) {
        thread_.join();
    }
}
