#include "../include/proxy.hpp"
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static bool starts_with_ci(const std::string& s, const std::string& prefix) {
    if (s.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(s[i])) !=
            std::tolower(static_cast<unsigned char>(prefix[i]))) {
            return false;
        }
    }
    return true;
}

static std::string to_lower_str(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool is_websocket_upgrade(const Request& req) {
    std::string upgrade = to_lower_str(get_request_header(req, "upgrade"));
    std::string connection = to_lower_str(get_request_header(req, "connection"));
    return upgrade.find("websocket") != std::string::npos &&
           connection.find("upgrade") != std::string::npos;
}

int connect_upstream_nonblocking(const SiteRule& rule) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    std::string port_str = std::to_string(rule.proxy_port);
    struct addrinfo* res = nullptr;
    if (getaddrinfo(rule.target.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        return -1;
    }

    int fd = -1;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) {
            continue;
        }

        int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            close(fd);
            fd = -1;
            continue;
        }

        int rc = connect(fd, p->ai_addr, p->ai_addrlen);
        if (rc == 0 || (rc < 0 && errno == EINPROGRESS)) {
            break;
        }

        close(fd);
        fd = -1;
    }

    freeaddrinfo(res);
    return fd;
}

std::string build_proxy_request(const std::string& raw_request,
                                const std::string& client_ip,
                                bool is_https,
                                bool is_websocket,
                                const std::string& path_override) {
    size_t header_end = raw_request.find("\r\n\r\n");
    std::string header_block;
    std::string body;
    if (header_end != std::string::npos) {
        header_block = raw_request.substr(0, header_end);
        body = raw_request.substr(header_end + 4);
    } else {
        header_end = raw_request.find("\n\n");
        if (header_end != std::string::npos) {
            header_block = raw_request.substr(0, header_end);
            body = raw_request.substr(header_end + 2);
        } else {
            header_block = raw_request;
        }
    }

    std::istringstream iss(header_block);
    std::string line;
    std::ostringstream out;

    // Request line (with optional path override)
    if (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!path_override.empty()) {
            std::istringstream rls(line);
            std::string method, orig_path, version;
            rls >> method >> orig_path >> version;
            if (!method.empty() && !version.empty()) {
                out << method << " " << path_override << " " << version << "\r\n";
            } else {
                out << line << "\r\n";
            }
        } else {
            out << line << "\r\n";
        }
    }

    std::string existing_xff;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;

        if (!is_websocket && starts_with_ci(line, "connection:")) {
            continue;
        }
        if (starts_with_ci(line, "x-forwarded-for:")) {
            size_t colon = line.find(':');
            if (colon != std::string::npos) {
                std::string val = line.substr(colon + 1);
                size_t start = val.find_first_not_of(" \t");
                if (start != std::string::npos) {
                    existing_xff = val.substr(start);
                }
            }
            continue;
        }
        if (starts_with_ci(line, "x-forwarded-proto:")) {
            continue;
        }

        out << line << "\r\n";
    }

    if (!client_ip.empty()) {
        if (!existing_xff.empty()) {
            out << "X-Forwarded-For: " << existing_xff << ", " << client_ip << "\r\n";
        } else {
            out << "X-Forwarded-For: " << client_ip << "\r\n";
        }
    }
    out << "X-Forwarded-Proto: " << (is_https ? "https" : "http") << "\r\n";
    if (!is_websocket) {
        out << "Connection: close\r\n";
    }
    out << "\r\n";
    out << body;
    return out.str();
}

static Response make_502() {
    std::string body = "Bad Gateway";
    return Response{
        "HTTP/1.1",
        502,
        "Bad Gateway",
        {
            {"Content-Type", {"text/plain; charset=utf-8"}},
            {"Content-Length", {std::to_string(body.size())}}
        },
        body
    };
}

Response proxy_fetch_http1(const SiteRule& rule,
                           const Request& req,
                           const std::string& client_ip,
                           bool is_https,
                           const std::string& path_override) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    std::string port_str = std::to_string(rule.proxy_port);
    struct addrinfo* res = nullptr;
    if (getaddrinfo(rule.target.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        return make_502();
    }

    int fd = -1;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;

        struct timeval tv{};
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        return make_502();
    }

    std::string target_path = path_override.empty() ? req.path : path_override;
    std::ostringstream raw;
    raw << req.method << " " << target_path << " HTTP/1.1\r\n";
    for (const auto& [k, values] : req.headers) {
        if (to_lower_str(k) == "connection") continue;
        for (const auto& v : values) {
            raw << k << ": " << v << "\r\n";
        }
    }
    if (!client_ip.empty()) {
        raw << "X-Forwarded-For: " << client_ip << "\r\n";
    }
    raw << "X-Forwarded-Proto: " << (is_https ? "https" : "http") << "\r\n";
    raw << "Connection: close\r\n\r\n";
    raw << req.body;

    std::string req_str = raw.str();
    size_t sent_total = 0;
    while (sent_total < req_str.size()) {
        ssize_t s = send(fd, req_str.data() + sent_total, req_str.size() - sent_total, MSG_NOSIGNAL);
        if (s <= 0) {
            close(fd);
            return make_502();
        }
        sent_total += static_cast<size_t>(s);
    }

    std::string raw_resp;
    char buf[8192];
    while (true) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            raw_resp.append(buf, static_cast<size_t>(n));
        } else {
            break;
        }
    }
    close(fd);

    size_t header_end = raw_resp.find("\r\n\r\n");
    if (header_end == std::string::npos) {
        return make_502();
    }

    std::string header_part = raw_resp.substr(0, header_end);
    std::string body_part = raw_resp.substr(header_end + 4);

    Response resp;
    resp.version = "HTTP/1.1";
    resp.status_code = 200;
    resp.reason = "OK";
    resp.body = (req.method == "HEAD") ? "" : std::move(body_part);

    std::istringstream iss(header_part);
    std::string line;
    if (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::istringstream sl(line);
        sl >> resp.version >> resp.status_code;
        std::getline(sl, resp.reason);
        size_t rs = resp.reason.find_first_not_of(" \t");
        resp.reason = (rs == std::string::npos) ? "" : resp.reason.substr(rs);
    }

    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = line.substr(0, colon);
        std::string val = line.substr(colon + 1);
        size_t vs = val.find_first_not_of(" \t");
        val = (vs == std::string::npos) ? "" : val.substr(vs);
        resp.headers[name].push_back(val);
    }

    return resp;
}
