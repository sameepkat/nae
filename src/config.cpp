#include "../include/config.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;

static std::string trim(const std::string& s) {
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

static std::string to_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string normalize_host(const std::string& host_header) {
    std::string h = trim(host_header);
    if (h.empty()) {
        return "";
    }
    // Strip :port (basic IPv4/hostname handling)
    if (h.front() == '[') {
        size_t close_bracket = h.find(']');
        if (close_bracket != std::string::npos) {
            h = h.substr(0, close_bracket + 1);
        }
    } else {
        size_t colon = h.rfind(':');
        if (colon != std::string::npos) {
            h = h.substr(0, colon);
        }
    }
    return to_lower(h);
}

std::string get_request_header(const Request& req, const std::string& target_name) {
    for (const auto& [name, values] : req.headers) {
        if (name.size() != target_name.size()) {
            continue;
        }
        bool match = true;
        for (size_t i = 0; i < name.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(name[i])) !=
                std::tolower(static_cast<unsigned char>(target_name[i]))) {
                match = false;
                break;
            }
        }
        if (match && !values.empty()) {
            return values.front();
        }
    }
    return "";
}

const SiteRule* match_site(const Config& cfg, const std::string& host_header) {
    std::string normalized = normalize_host(host_header);
    const SiteRule* wildcard = nullptr;

    for (const auto& site : cfg.sites) {
        if (site.host == normalized) {
            return &site;
        }
        if (site.host == "*") {
            wildcard = &site;
        }
    }
    return wildcard;
}

static bool parse_proxy_url(const std::string& url, std::string& out_host, int& out_port, std::string& err) {
    const std::string prefix = "http://";
    if (url.rfind(prefix, 0) != 0) {
        err = "only http:// upstream URLs are supported";
        return false;
    }

    std::string rest = url.substr(prefix.size());
    size_t slash = rest.find('/');
    if (slash != std::string::npos) {
        rest = rest.substr(0, slash);
    }
    if (rest.empty()) {
        err = "missing proxy upstream host";
        return false;
    }

    size_t colon = rest.rfind(':');
    if (colon != std::string::npos) {
        out_host = rest.substr(0, colon);
        std::string port_str = rest.substr(colon + 1);
        if (out_host.empty() || port_str.empty()) {
            err = "invalid proxy upstream host:port";
            return false;
        }
        for (char c : port_str) {
            if (c < '0' || c > '9') {
                err = "invalid proxy port '" + port_str + "'";
                return false;
            }
        }
        try {
            int p = std::stoi(port_str);
            if (p < 1 || p > 65535) {
                err = "proxy port out of range (1-65535)";
                return false;
            }
            out_port = p;
        } catch (...) {
            err = "invalid proxy port '" + port_str + "'";
            return false;
        }
    } else {
        out_host = rest;
        out_port = 80;
    }
    return true;
}

static fs::path resolve_relative_to(const fs::path& base_dir, const std::string& p) {
    fs::path path(p);
    if (path.is_absolute()) {
        return path;
    }
    return base_dir / path;
}

bool load_config(const std::string& path, Config& out_config, std::string& err) {
    std::ifstream file(path);
    if (!file.is_open()) {
        err = "cannot open config file '" + path + "'";
        return false;
    }

    fs::path base_dir = fs::path(path).parent_path();
    if (base_dir.empty()) {
        base_dir = ".";
    }

    Config parsed;
    std::string raw_line;
    size_t line_no = 0;

    while (std::getline(file, raw_line)) {
        ++line_no;

        // Strip comments starting with #
        size_t hash_pos = raw_line.find('#');
        if (hash_pos != std::string::npos) {
            raw_line = raw_line.substr(0, hash_pos);
        }

        std::string line = trim(raw_line);
        if (line.empty()) {
            continue;
        }

        size_t arrow = line.find("->");
        if (arrow == std::string::npos) {
            err = path + ":" + std::to_string(line_no) + ": expected 'domain -> target'";
            return false;
        }

        std::string host_part = normalize_host(line.substr(0, arrow));
        std::string rhs = trim(line.substr(arrow + 2));

        if (host_part.empty()) {
            err = path + ":" + std::to_string(line_no) + ": missing domain before '->'";
            return false;
        }
        if (rhs.empty()) {
            err = path + ":" + std::to_string(line_no) + ": missing target after '->'";
            return false;
        }

        std::istringstream iss(rhs);
        std::vector<std::string> tokens;
        std::string tok;
        while (iss >> tok) {
            tokens.push_back(tok);
        }

        if (tokens.empty()) {
            err = path + ":" + std::to_string(line_no) + ": missing target after '->'";
            return false;
        }

        SiteRule rule;
        rule.host = host_part;
        std::string target_tok = tokens[0];

        if (target_tok.rfind("http://", 0) == 0 || target_tok.rfind("https://", 0) == 0) {
            rule.type = SiteRule::Type::Proxy;
            std::string proxy_err;
            if (!parse_proxy_url(target_tok, rule.target, rule.proxy_port, proxy_err)) {
                err = path + ":" + std::to_string(line_no) + ": " + proxy_err;
                return false;
            }
        } else {
            rule.type = SiteRule::Type::Static;
            std::error_code ec;
            fs::path resolved = resolve_relative_to(base_dir, target_tok);
            if (!fs::exists(resolved, ec) || ec) {
                err = path + ":" + std::to_string(line_no) + ": directory '" + target_tok + "' does not exist";
                return false;
            }
            if (!fs::is_directory(resolved, ec) || ec) {
                err = path + ":" + std::to_string(line_no) + ": '" + target_tok + "' is not a directory";
                return false;
            }
            rule.target = fs::canonical(resolved, ec).string();
            if (ec) {
                err = path + ":" + std::to_string(line_no) + ": failed to resolve '" + target_tok + "': " + ec.message();
                return false;
            }
        }

        // Optional: tls <cert.pem> <key.pem>
        if (tokens.size() == 1) {
            // No TLS options
        } else if (tokens.size() == 4 && to_lower(tokens[1]) == "tls") {
            std::error_code ec;
            fs::path cert_path = resolve_relative_to(base_dir, tokens[2]);
            fs::path key_path = resolve_relative_to(base_dir, tokens[3]);

            if (!fs::exists(cert_path, ec) || ec || !fs::is_regular_file(cert_path, ec) || ec) {
                err = path + ":" + std::to_string(line_no) + ": TLS cert '" + tokens[2] + "' not found";
                return false;
            }
            if (!fs::exists(key_path, ec) || ec || !fs::is_regular_file(key_path, ec) || ec) {
                err = path + ":" + std::to_string(line_no) + ": TLS key '" + tokens[3] + "' not found";
                return false;
            }
            rule.tls_cert = fs::canonical(cert_path, ec).string();
            rule.tls_key = fs::canonical(key_path, ec).string();
        } else {
            err = path + ":" + std::to_string(line_no) + ": invalid options after target (expected optional: tls <cert> <key>)";
            return false;
        }

        parsed.sites.push_back(std::move(rule));
    }

    if (parsed.sites.empty()) {
        err = "config file '" + path + "' contains no site rules";
        return false;
    }

    out_config = std::move(parsed);
    return true;
}
