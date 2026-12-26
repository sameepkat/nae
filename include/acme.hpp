#pragma once
#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

struct AcmeOptions {
    bool enabled = true;
    std::string email;
    std::string cert_dir = "/etc/nae/certs";
    std::string directory_url = "https://acme-v02.api.letsencrypt.org/directory";
};

// Thread-safe in-memory store for HTTP-01 challenge responses.
class AcmeChallengeStore {
public:
    void set(const std::string& token, const std::string& key_auth);
    void remove(const std::string& token);
    bool get(const std::string& token, std::string& out_key_auth) const;

private:
    mutable std::mutex mu_;
    std::unordered_map<std::string, std::string> tokens_;
};

// Returns true if the PEM certificate at cert_path does not exist or expires
// within `days_before_expiry` days.
bool cert_needs_renewal(const std::string& cert_path, int days_before_expiry = 30);

// Base64url encoding (RFC 4648 §5, no padding).
std::string base64url_encode(const unsigned char* data, size_t len);

// Issues/renews a certificate for a single domain via ACME v2 HTTP-01.
// Writes <cert_dir>/<domain>/fullchain.pem and privkey.pem.
bool acme_issue_certificate(const std::string& domain,
                            const AcmeOptions& opts,
                            AcmeChallengeStore& challenges,
                            std::string& err);

// Background worker that issues missing certs, renews expiring ones, and raises
// SIGHUP whenever new certificates are written to disk.
class AcmeWorker {
public:
    AcmeWorker() = default;
    ~AcmeWorker();

    AcmeWorker(const AcmeWorker&) = delete;
    AcmeWorker& operator=(const AcmeWorker&) = delete;

    void start(const std::vector<std::string>& domains,
               const AcmeOptions& opts,
               AcmeChallengeStore& challenges);
    void stop();

private:
    std::atomic<bool> stop_flag_{false};
    std::thread thread_;
};
