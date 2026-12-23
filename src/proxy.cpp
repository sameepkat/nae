#include "../include/proxy.hpp"
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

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

std::string build_proxy_request(const std::string& raw_request,
                                const std::string& client_ip,
                                bool is_https) {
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

    // Request line
    if (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        out << line << "\r\n";
    }

    // Copy headers except Connection / X-Forwarded-For / X-Forwarded-Proto
    std::string existing_xff;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;

        if (starts_with_ci(line, "connection:")) {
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
    out << "Connection: close\r\n\r\n";
    out << body;
    return out.str();
}
