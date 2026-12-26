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

static std::string path_only(const std::string& req_path) {
    size_t pos = req_path.find_first_of("?#");
    if (pos == std::string::npos) return req_path;
    return req_path.substr(0, pos);
}

static bool path_matches_prefix(const std::string& req_path, const std::string& prefix) {
    if (prefix.empty()) return true;
    std::string p = path_only(req_path);
    if (p.size() < prefix.size()) return false;
    if (p.compare(0, prefix.size(), prefix) != 0) return false;
    return p.size() == prefix.size() || p[prefix.size()] == '/';
}

std::string strip_path_prefix(const std::string& req_path, const std::string& prefix) {
    if (prefix.empty()) return req_path;
    size_t qpos = req_path.find_first_of("?#");
    std::string p = (qpos == std::string::npos) ? req_path : req_path.substr(0, qpos);
    std::string suffix = (qpos == std::string::npos) ? "" : req_path.substr(qpos);
    if (!path_matches_prefix(p, prefix)) return req_path;
    std::string rest = p.substr(prefix.size());
    if (rest.empty()) rest = "/";
    return rest + suffix;
}

const SiteRule* match_site(const Config& cfg, const std::string& host_header, const std::string& path) {
    std::string normalized = normalize_host(host_header);
    const SiteRule* best_exact = nullptr;
    const SiteRule* best_wild = nullptr;

    for (const auto& site : cfg.sites) {
        if (!path_matches_prefix(path, site.path_prefix)) {
            continue;
        }
        if (site.host == normalized) {
            if (!best_exact || site.path_prefix.size() > best_exact->path_prefix.size()) {
                best_exact = &site;
            }
        } else if (site.host == "*") {
            if (!best_wild || site.path_prefix.size() > best_wild->path_prefix.size()) {
                best_wild = &site;
            }
        }
    }
    return best_exact ? best_exact : best_wild;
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

static bool parse_rate(const std::string& spec, int& out_limit, int& out_window_sec) {
    size_t slash = spec.find('/');
    if (slash == std::string::npos) return false;
    std::string num_str = spec.substr(0, slash);
    std::string unit = to_lower(spec.substr(slash + 1));
    if (num_str.empty()) return false;
    for (char c : num_str) {
        if (c < '0' || c > '9') return false;
    }
    int n = 0;
    try {
        n = std::stoi(num_str);
    } catch (...) {
        return false;
    }
    if (n <= 0) return false;
    if (unit == "s" || unit == "sec" || unit == "second") {
        out_limit = n;
        out_window_sec = 1;
        return true;
    }
    if (unit == "m" || unit == "min" || unit == "minute") {
        out_limit = n;
        out_window_sec = 60;
        return true;
    }
    return false;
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

        std::string lhs = trim(line.substr(0, arrow));
        std::string rhs = trim(line.substr(arrow + 2));

        if (lhs.empty()) {
            err = path + ":" + std::to_string(line_no) + ": missing domain before '->'";
            return false;
        }
        if (rhs.empty()) {
            err = path + ":" + std::to_string(line_no) + ": missing target after '->'";
            return false;
        }

        SiteRule rule;
        // Split optional path prefix from domain (e.g. mysite.com/api)
        size_t slash_pos = lhs.find('/');
        if (slash_pos != std::string::npos) {
            rule.host = normalize_host(lhs.substr(0, slash_pos));
            rule.path_prefix = lhs.substr(slash_pos);
            while (rule.path_prefix.size() > 1 && rule.path_prefix.back() == '/') {
                rule.path_prefix.pop_back();
            }
            if (rule.path_prefix == "/") {
                rule.path_prefix.clear();
            }
        } else {
            rule.host = normalize_host(lhs);
        }

        if (rule.host.empty()) {
            err = path + ":" + std::to_string(line_no) + ": missing domain before '->'";
            return false;
        }

        std::istringstream iss(rhs);
        std::vector<std::string> tokens;
        std::string tok;
        while (iss >> tok) {
            tokens.push_back(tok);
        }

        std::string target_tok = tokens[0];
        size_t idx = 1;

        if (to_lower(target_tok) == "redirect") {
            if (idx >= tokens.size()) {
                err = path + ":" + std::to_string(line_no) + ": redirect requires a target URL";
                return false;
            }
            rule.type = SiteRule::Type::Redirect;
            rule.target = tokens[idx++];
            if (idx < tokens.size() && (tokens[idx] == "301" || tokens[idx] == "302")) {
                rule.redirect_status = std::stoi(tokens[idx++]);
            }
        } else if (target_tok.rfind("http://", 0) == 0 || target_tok.rfind("https://", 0) == 0) {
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

        // Parse optional trailing keywords in any order
        while (idx < tokens.size()) {
            std::string kw = to_lower(tokens[idx++]);
            if (kw == "spa") {
                rule.spa = true;
            } else if (kw == "auth") {
                if (idx >= tokens.size()) {
                    err = path + ":" + std::to_string(line_no) + ": auth requires user:pass";
                    return false;
                }
                std::string cred = tokens[idx++];
                size_t colon = cred.find(':');
                if (colon == std::string::npos || colon == 0) {
                    err = path + ":" + std::to_string(line_no) + ": auth must be formatted as user:pass";
                    return false;
                }
                rule.auth_user = cred.substr(0, colon);
                rule.auth_pass = cred.substr(colon + 1);
            } else if (kw == "rate") {
                if (idx >= tokens.size() || !parse_rate(tokens[idx++], rule.rate_limit, rule.rate_window_sec)) {
                    err = path + ":" + std::to_string(line_no) + ": rate must be formatted as <N>/min or <N>/sec";
                    return false;
                }
            } else if (kw == "errors") {
                if (idx >= tokens.size()) {
                    err = path + ":" + std::to_string(line_no) + ": errors requires a directory path";
                    return false;
                }
                std::error_code ec;
                fs::path ed = resolve_relative_to(base_dir, tokens[idx++]);
                if (!fs::exists(ed, ec) || ec || !fs::is_directory(ed, ec) || ec) {
                    err = path + ":" + std::to_string(line_no) + ": errors directory does not exist";
                    return false;
                }
                rule.errors_dir = fs::canonical(ed, ec).string();
            } else if (kw == "tls") {
                if (idx + 1 >= tokens.size()) {
                    err = path + ":" + std::to_string(line_no) + ": tls requires <cert> <key>";
                    return false;
                }
                std::error_code ec;
                fs::path cert_path = resolve_relative_to(base_dir, tokens[idx++]);
                fs::path key_path = resolve_relative_to(base_dir, tokens[idx++]);
                if (!fs::exists(cert_path, ec) || ec || !fs::is_regular_file(cert_path, ec) || ec) {
                    err = path + ":" + std::to_string(line_no) + ": TLS cert not found";
                    return false;
                }
                if (!fs::exists(key_path, ec) || ec || !fs::is_regular_file(key_path, ec) || ec) {
                    err = path + ":" + std::to_string(line_no) + ": TLS key not found";
                    return false;
                }
                rule.tls_cert = fs::canonical(cert_path, ec).string();
                rule.tls_key = fs::canonical(key_path, ec).string();
            } else {
                err = path + ":" + std::to_string(line_no) + ": unknown option '" + kw + "'";
                return false;
            }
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
