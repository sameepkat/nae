#include "../include/acme.hpp"
#include "../include/auto_tls.hpp"
#include "../include/compress.hpp"
#include "../include/config.hpp"
#include "../include/file_server.hpp"
#include "../include/http2.hpp"
#include "../include/http_utils.hpp"
#include "../include/middleware.hpp"
#include "../include/proxy.hpp"
#include "../include/request_handler.hpp"
#include "../include/route_handler.hpp"
#include "../include/tls.hpp"
#include <chrono>
#include <fstream>
#include <memory>

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <poll.h>
#include <string>
#include <sys/wait.h>
#include <unordered_map>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_reload = 0;
static volatile sig_atomic_t g_child_exited = 0;

static void handle_shutdown_signal(int /*sig*/) {
    g_running = 0;
}

static void handle_reload_signal(int /*sig*/) {
    g_reload = 1;
}

static void handle_sigchld(int /*sig*/) {
    g_child_exited = 1;
}

#ifndef NAE_VERSION
#define NAE_VERSION "0.1.0"
#endif

static void print_version() {
    std::cout << "nae " << NAE_VERSION << std::endl;
}

static void print_usage(const char* prog_name) {
    std::cout << "Usage: " << prog_name << " [options] [directory]\n"
              << "       " << prog_name << " check [-c <path>]\n"
              << "Options:\n"
              << "  -c, --config <path>      Path to Naefile (auto-loads ./Naefile if present)\n"
              << "  -d, --dir <path>         Directory to serve static files from (default: public)\n"
              << "  -p, --port <port>        HTTP port (default: 80 as root with Naefile, else 8080)\n"
              << "      --https-port <port>  HTTPS port (default: 443 as root with Naefile, else 8443)\n"
              << "  -b, --bind <addr>        IPv4 address to bind to (default: 0.0.0.0)\n"
              << "      --host <addr>        Alias for --bind\n"
              << "      --email <addr>       Optional contact email for Let's Encrypt ACME registration\n"
              << "      --acme-dir <path>    ACME webroot directory (default: /var/www/acme)\n"
              << "      --cert-dir <path>    Certificate directory (default: /etc/letsencrypt/live)\n"
              << "      --log-file <path>    Write access logs to a file instead of stdout\n"
              << "      --log-format <fmt>   Access log format: text or json (default: text)\n"
              << "      --no-auto-tls        Disable built-in ACME automatic certificate provisioning\n"
              << "      --no-redirect        Disable HTTP -> HTTPS 301 redirect when TLS is active\n"
              << "      --print-systemd      Print a systemd unit using CAP_NET_BIND_SERVICE\n"
              << "  -v, --version            Show version information\n"
              << "  -h, --help               Show this help message\n";
}

static bool parse_port(const std::string& value, int& port_out) {
    if (value.empty()) return false;
    for (char c : value) {
        if (c < '0' || c > '9') return false;
    }
    try {
        int p = std::stoi(value);
        if (p < 1 || p > 65535) return false;
        port_out = p;
        return true;
    } catch (...) {
        return false;
    }
}

static int create_listener(const std::string& bind_addr, int port) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<uint16_t>(port));
    if (bind_addr == "0.0.0.0") {
        address.sin_addr.s_addr = INADDR_ANY;
    } else if (inet_pton(AF_INET, bind_addr.c_str(), &address.sin_addr) != 1) {
        std::cerr << "Error: Invalid IPv4 bind address '" << bind_addr << "'.\n";
        return -1;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1) {
        std::cerr << "Failed to create socket: " << strerror(errno) << std::endl;
        return -1;
    }

    int reuse = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == -1) {
        std::cerr << "Error setting SO_REUSEADDR: " << strerror(errno) << std::endl;
        close(fd);
        return -1;
    }

    if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == -1) {
        std::cerr << "Failed to bind to " << bind_addr << ":" << port << ": " << strerror(errno) << std::endl;
        close(fd);
        return -1;
    }

    if (listen(fd, 64) == -1) {
        std::cerr << "Error listening on " << bind_addr << ":" << port << ": " << strerror(errno) << std::endl;
        close(fd);
        return -1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        perror("fcntl failed");
        close(fd);
        return -1;
    }

    return fd;
}

static Response make_simple_response(int status, const std::string& reason, const std::string& body) {
    return Response{
        "HTTP/1.1",
        status,
        reason,
        {
            {"Content-Type", {"text/plain; charset=utf-8"}},
            {"Content-Length", {std::to_string(body.size())}},
            {"Connection", {"close"}}
        },
        body
    };
}

static Response make_redirect_response(const std::string& location) {
    std::string body = "Moved Permanently";
    return Response{
        "HTTP/1.1",
        301,
        "Moved Permanently",
        {
            {"Location", {location}},
            {"Content-Type", {"text/plain; charset=utf-8"}},
            {"Content-Length", {std::to_string(body.size())}},
            {"Connection", {"close"}}
        },
        body
    };
}

struct Connection {
    int fd = -1;
    bool is_https = false;
    bool is_upstream = false;
    int peer_fd = -1;
    std::string client_ip;
    SSL* ssl = nullptr;
    bool tls_handshake_done = true;
    bool close_after_flush = false;
    bool request_dispatched = false;
    bool upstream_responded = false;
    std::string read_buf;
    std::string write_buf;
    std::unique_ptr<Http2Session> h2;
};

static void destroy_connection_ssl(Connection& conn) {
    if (conn.ssl) {
        SSL_shutdown(conn.ssl);
        SSL_free(conn.ssl);
        conn.ssl = nullptr;
    }
}

static short desired_events(const Connection& conn) {
    if (!conn.tls_handshake_done) {
        return POLLIN; // Updated dynamically on WANT_READ / WANT_WRITE
    }
    short ev = POLLIN;
    if (!conn.write_buf.empty()) {
        ev |= POLLOUT;
    }
    return ev;
}

static void queue_response(Connection& conn, const Response& resp) {
    conn.write_buf.append(resp.to_string());
    conn.close_after_flush = true;
}

// Returns: 1 = wrote/progress, 0 = want retry, -1 = fatal error
static int flush_conn_write(Connection& conn, short& events_out) {
    while (!conn.write_buf.empty()) {
        if (conn.ssl) {
            int n = SSL_write(conn.ssl, conn.write_buf.data(), static_cast<int>(conn.write_buf.size()));
            if (n > 0) {
                conn.write_buf.erase(0, static_cast<size_t>(n));
            } else {
                int err = SSL_get_error(conn.ssl, n);
                if (err == SSL_ERROR_WANT_WRITE) {
                    events_out = static_cast<short>(POLLIN | POLLOUT);
                    return 0;
                } else if (err == SSL_ERROR_WANT_READ) {
                    events_out = POLLIN;
                    return 0;
                }
                return -1;
            }
        } else {
            ssize_t sent = send(conn.fd, conn.write_buf.data(), conn.write_buf.size(), MSG_NOSIGNAL);
            if (sent > 0) {
                conn.write_buf.erase(0, static_cast<size_t>(sent));
            } else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                events_out = static_cast<short>(POLLIN | POLLOUT);
                return 0;
            } else if (sent < 0 && errno == EINTR) {
                continue;
            } else {
                return -1;
            }
        }
    }
    events_out = POLLIN;
    return 1;
}

static void close_single_fd(int fd,
                            std::unordered_map<int, Connection>& conns,
                            std::vector<pollfd>& poll_fds) {
    auto it = conns.find(fd);
    if (it != conns.end()) {
        destroy_connection_ssl(it->second);
        conns.erase(it);
    }
    close(fd);
    poll_fds.erase(std::remove_if(poll_fds.begin(), poll_fds.end(),
                                  [fd](const pollfd& p) { return p.fd == fd; }),
                   poll_fds.end());
}

static void close_with_peer(int fd,
                            std::unordered_map<int, Connection>& conns,
                            std::vector<pollfd>& poll_fds,
                            bool also_close_peer) {
    int peer = -1;
    auto it = conns.find(fd);
    if (it != conns.end()) {
        peer = it->second.peer_fd;
        if (peer >= 0) {
            auto pit = conns.find(peer);
            if (pit != conns.end()) {
                pit->second.peer_fd = -1;
            }
        }
    }
    close_single_fd(fd, conns, poll_fds);
    if (also_close_peer && peer >= 0) {
        close_single_fd(peer, conns, poll_fds);
    }
}

static void set_poll_events(std::vector<pollfd>& poll_fds, int fd, short events) {
    for (auto& p : poll_fds) {
        if (p.fd == fd) {
            p.events = events;
            return;
        }
    }
}

static bool build_single_static_config(const std::string& dir, Config& out_cfg, std::string& err) {
    std::error_code ec;
    if (!fs::exists(dir, ec) || ec) {
        err = "Directory '" + dir + "' does not exist.";
        return false;
    }
    if (!fs::is_directory(dir, ec) || ec) {
        err = "'" + dir + "' is not a directory.";
        return false;
    }
    std::string canonical = fs::canonical(dir, ec).string();
    if (ec) {
        err = "Failed to resolve directory '" + dir + "': " + ec.message();
        return false;
    }
    out_cfg.sites.clear();
    SiteRule rule;
    rule.host = "*";
    rule.type = SiteRule::Type::Static;
    rule.target = canonical;
    out_cfg.sites.push_back(std::move(rule));
    return true;
}

static void print_loaded_config(const Config& cfg) {
    for (const auto& site : cfg.sites) {
        std::cout << "  " << site.host << site.path_prefix << " -> ";
        if (site.type == SiteRule::Type::Static) {
            std::cout << site.target;
        } else if (site.type == SiteRule::Type::Redirect) {
            std::cout << "redirect " << site.redirect_status << " " << site.target;
        } else {
            std::cout << "http://" << site.target << ":" << site.proxy_port;
        }
        if (site.spa) std::cout << " [SPA]";
        if (site.has_auth()) std::cout << " [AUTH]";
        if (site.has_rate_limit()) {
            std::cout << " [RATE " << site.rate_limit << "/" << (site.rate_window_sec == 1 ? "s" : "m") << "]";
        }
        if (site.has_tls()) std::cout << " [TLS]";
        std::cout << std::endl;
    }
}

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

static std::string iso_timestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    struct tm utc{};
    gmtime_r(&t, &utc);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return std::string(buf);
}

static void write_access_log(std::ostream& out,
                             bool json_format,
                             const std::string& client_ip,
                             const std::string& proto,
                             const std::string& method,
                             const std::string& host,
                             const std::string& path,
                             int status,
                             long latency_ms) {
    if (json_format) {
        out << "{\"ts\":\"" << iso_timestamp()
            << "\",\"ip\":\"" << json_escape(client_ip)
            << "\",\"proto\":\"" << json_escape(proto)
            << "\",\"method\":\"" << json_escape(method)
            << "\",\"host\":\"" << json_escape(host)
            << "\",\"path\":\"" << json_escape(path)
            << "\",\"status\":" << status
            << ",\"latency_ms\":" << latency_ms << "}\n";
    } else {
        out << "[" << iso_timestamp() << "] " << client_ip << " " << proto << " "
            << method << " " << host << path << " -> " << status
            << " (" << latency_ms << "ms)\n";
    }
    out.flush();
}

int main(int argc, char* argv[]) {
    std::string root_dir = "public";
    std::string config_path;
    std::string bind_addr = "0.0.0.0";
    std::string acme_dir;
    std::string log_file_path;
    bool log_json = false;
    bool check_only = false;
    AutoTlsOptions auto_tls;
    int http_port = 8080;
    int https_port = 8443;
    bool http_port_set = false;
    bool https_port_set = false;
    bool dir_set = false;
    bool config_set = false;
    bool redirect_http_to_https = true;
    bool do_print_systemd = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (i == 1 && arg == "check") {
            check_only = true;
        } else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "-v" || arg == "--version") {
            print_version();
            return 0;
        } else if (arg == "--print-systemd") {
            do_print_systemd = true;
        } else if (arg == "-c" || arg == "--config") {
            if (i + 1 >= argc) {
                std::cerr << "Error: " << arg << " requires a file path.\n";
                return 1;
            }
            config_path = argv[++i];
            config_set = true;
        } else if (arg.rfind("--config=", 0) == 0) {
            config_path = arg.substr(9);
            config_set = true;
        } else if (arg == "-d" || arg == "--dir") {
            if (i + 1 >= argc) {
                std::cerr << "Error: " << arg << " requires a directory path.\n";
                return 1;
            }
            root_dir = argv[++i];
            dir_set = true;
        } else if (arg.rfind("--dir=", 0) == 0) {
            root_dir = arg.substr(6);
            if (root_dir.empty()) {
                std::cerr << "Error: --dir requires a non-empty directory path.\n";
                return 1;
            }
            dir_set = true;
        } else if (arg == "-p" || arg == "--port") {
            if (i + 1 >= argc || !parse_port(argv[++i], http_port)) {
                std::cerr << "Error: " << arg << " requires a valid port number (1-65535).\n";
                return 1;
            }
            http_port_set = true;
        } else if (arg.rfind("--port=", 0) == 0) {
            if (!parse_port(arg.substr(7), http_port)) {
                std::cerr << "Error: --port requires a valid port number (1-65535).\n";
                return 1;
            }
            http_port_set = true;
        } else if (arg == "--https-port") {
            if (i + 1 >= argc || !parse_port(argv[++i], https_port)) {
                std::cerr << "Error: --https-port requires a valid port number (1-65535).\n";
                return 1;
            }
            https_port_set = true;
        } else if (arg.rfind("--https-port=", 0) == 0) {
            if (!parse_port(arg.substr(13), https_port)) {
                std::cerr << "Error: --https-port requires a valid port number (1-65535).\n";
                return 1;
            }
            https_port_set = true;
        } else if (arg == "-b" || arg == "--bind" || arg == "--host") {
            if (i + 1 >= argc) {
                std::cerr << "Error: " << arg << " requires an IPv4 address.\n";
                return 1;
            }
            bind_addr = argv[++i];
        } else if (arg.rfind("--bind=", 0) == 0) {
            bind_addr = arg.substr(7);
        } else if (arg.rfind("--host=", 0) == 0) {
            bind_addr = arg.substr(7);
        } else if (arg == "--email") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --email requires an email address.\n";
                return 1;
            }
            auto_tls.email = argv[++i];
        } else if (arg.rfind("--email=", 0) == 0) {
            auto_tls.email = arg.substr(8);
        } else if (arg == "--acme-dir") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --acme-dir requires a directory path.\n";
                return 1;
            }
            acme_dir = argv[++i];
            auto_tls.acme_dir = acme_dir;
        } else if (arg.rfind("--acme-dir=", 0) == 0) {
            acme_dir = arg.substr(11);
            auto_tls.acme_dir = acme_dir;
        } else if (arg == "--cert-dir") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --cert-dir requires a directory path.\n";
                return 1;
            }
            auto_tls.cert_dir = argv[++i];
        } else if (arg.rfind("--cert-dir=", 0) == 0) {
            auto_tls.cert_dir = arg.substr(11);
        } else if (arg == "--log-file") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --log-file requires a file path.\n";
                return 1;
            }
            log_file_path = argv[++i];
        } else if (arg.rfind("--log-file=", 0) == 0) {
            log_file_path = arg.substr(11);
        } else if (arg == "--log-format") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --log-format requires 'text' or 'json'.\n";
                return 1;
            }
            std::string fmt = argv[++i];
            if (fmt == "json") {
                log_json = true;
            } else if (fmt == "text") {
                log_json = false;
            } else {
                std::cerr << "Error: --log-format must be 'text' or 'json'.\n";
                return 1;
            }
        } else if (arg.rfind("--log-format=", 0) == 0) {
            std::string fmt = arg.substr(13);
            if (fmt == "json") {
                log_json = true;
            } else if (fmt == "text") {
                log_json = false;
            } else {
                std::cerr << "Error: --log-format must be 'text' or 'json'.\n";
                return 1;
            }
        } else if (arg == "--no-auto-tls") {
            auto_tls.enabled = false;
        } else if (arg == "--no-redirect") {
            redirect_http_to_https = false;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Error: Unknown option '" << arg << "'.\n";
            print_usage(argv[0]);
            return 1;
        } else if (!dir_set) {
            root_dir = arg;
            dir_set = true;
        } else {
            std::cerr << "Error: Unexpected argument '" << arg << "'.\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    if (do_print_systemd) {
        std::error_code ec;
        std::string bin = fs::weakly_canonical(argv[0], ec).string();
        std::string cfg = config_set ? fs::weakly_canonical(config_path, ec).string() : "/etc/nae/Naefile";
        print_systemd_unit(bin, cfg, auto_tls.acme_dir, auto_tls.email);
        return 0;
    }

    // Auto-detect ./Naefile if neither -c nor -d was specified
    if (!config_set && !dir_set) {
        std::error_code ec;
        if (fs::exists("Naefile", ec) && !ec && fs::is_regular_file("Naefile", ec) && !ec) {
            config_path = "Naefile";
            config_set = true;
        }
    }

    if (check_only && !config_set) {
        config_path = "Naefile";
        config_set = true;
    }

    // Smart defaults: when running as root with a Naefile, default to standard 80/443
    if (config_set && geteuid() == 0) {
        if (!http_port_set) http_port = 80;
        if (!https_port_set) https_port = 443;
    }

    Config config;
    std::string err;
    if (config_set) {
        if (!load_config(config_path, config, err)) {
            std::cerr << "Config error: " << err << std::endl;
            return 1;
        }
    } else {
        if (!build_single_static_config(root_dir, config, err)) {
            std::cerr << "Error: " << err << std::endl;
            return 1;
        }
    }

    if (check_only) {
        std::cout << "Config OK: " << config_path << std::endl;
        print_loaded_config(config);
        return 0;
    }

    std::ofstream log_file_stream;
    if (!log_file_path.empty()) {
        log_file_stream.open(log_file_path, std::ios::app);
        if (!log_file_stream.is_open()) {
            std::cerr << "Error: Cannot open log file '" << log_file_path << "'.\n";
            return 1;
        }
    }
    std::ostream& access_log = log_file_stream.is_open() ? static_cast<std::ostream&>(log_file_stream) : std::cout;
    RateLimiter rate_limiter;

    // Auto-discover existing certs and detect any public domains needing certbot
    std::vector<std::string> missing_domains;
    if (config_set && auto_tls.enabled) {
        missing_domains = discover_existing_certs(config, auto_tls.cert_dir);
        if (!missing_domains.empty() && acme_dir.empty()) {
            acme_dir = auto_tls.acme_dir;
        }
    }

    if (!acme_dir.empty()) {
        if (!ensure_acme_dir(acme_dir, err)) {
            std::cerr << "Error: " << err << std::endl;
            return 1;
        }
        std::error_code ec;
        acme_dir = fs::canonical(acme_dir, ec).string();
        auto_tls.acme_dir = acme_dir;
    }

    TlsManager tls;
    if (config.has_any_tls()) {
        if (!tls.load(config, err)) {
            std::cerr << "TLS error: " << err << std::endl;
            return 1;
        }
    }

    // Signals
    std::signal(SIGPIPE, SIG_IGN);
    struct sigaction sa{};
    sa.sa_handler = handle_shutdown_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    struct sigaction sa_hup{};
    sa_hup.sa_handler = handle_reload_signal;
    sigemptyset(&sa_hup.sa_mask);
    sa_hup.sa_flags = 0;
    sigaction(SIGHUP, &sa_hup, nullptr);

    struct sigaction sa_chld{};
    sa_chld.sa_handler = handle_sigchld;
    sigemptyset(&sa_chld.sa_mask);
    sa_chld.sa_flags = 0;
    sigaction(SIGCHLD, &sa_chld, nullptr);

    int http_fd = create_listener(bind_addr, http_port);
    if (http_fd < 0) {
        return 1;
    }

    int https_fd = -1;
    if (tls.enabled()) {
        https_fd = create_listener(bind_addr, https_port);
        if (https_fd < 0) {
            close(http_fd);
            return 1;
        }
    }

    std::cout << "Listening on http://" << bind_addr << ":" << http_port;
    if (https_fd >= 0) {
        std::cout << " and https://" << bind_addr << ":" << https_port;
    }
    std::cout << std::endl;
    print_loaded_config(config);

    // Start built-in ACME v2 worker for any public domains without certs yet
    AcmeChallengeStore acme_challenges;
    AcmeWorker acme_worker;
    if (config_set && auto_tls.enabled && !missing_domains.empty()) {
        AcmeOptions acme_opts;
        acme_opts.enabled = true;
        acme_opts.email = auto_tls.email;
        acme_opts.cert_dir = auto_tls.cert_dir;
        std::cout << "Auto-TLS (ACME v2): requesting certificate(s) for:";
        for (const auto& d : missing_domains) {
            std::cout << " " << d;
        }
        std::cout << std::endl;
        acme_worker.start(missing_domains, acme_opts, acme_challenges);
    }

    std::vector<pollfd> poll_fds;
    std::unordered_map<int, Connection> conns;

    poll_fds.push_back(pollfd{http_fd, POLLIN, 0});
    if (https_fd >= 0) {
        poll_fds.push_back(pollfd{https_fd, POLLIN, 0});
    }

    char read_chunk[8192];
    const size_t MAX_HEADER_BYTES = 65536;

    while (g_running) {
        if (g_child_exited) {
            g_child_exited = 0;
        }

        if (g_reload) {
            g_reload = 0;
            if (config_set) {
                Config new_cfg;
                std::string reload_err;
                if (!load_config(config_path, new_cfg, reload_err)) {
                    std::cerr << "Reload failed (keeping existing config): " << reload_err << std::endl;
                } else {
                    if (auto_tls.enabled) {
                        discover_existing_certs(new_cfg, auto_tls.cert_dir);
                    }
                    if (new_cfg.has_any_tls() && !tls.load(new_cfg, reload_err)) {
                        std::cerr << "TLS reload failed (keeping existing config): " << reload_err << std::endl;
                    } else {
                        config = std::move(new_cfg);
                        std::cout << "Reloaded config from '" << config_path << "'" << std::endl;
                        print_loaded_config(config);
                        if (tls.enabled() && https_fd < 0) {
                            https_fd = create_listener(bind_addr, https_port);
                            if (https_fd >= 0) {
                                poll_fds.push_back(pollfd{https_fd, POLLIN, 0});
                                std::cout << "Started HTTPS listener on " << bind_addr << ":" << https_port << std::endl;
                            }
                        }
                    }
                }
            }
        }

        int activity = poll(poll_fds.data(), poll_fds.size(), -1);
        if (activity < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("poll error");
            break;
        }

        // Snapshot active fds so mutations during dispatch don't invalidate iteration
        std::vector<pollfd> snapshot = poll_fds;

        for (const auto& pfd : snapshot) {
            if (pfd.revents == 0) {
                continue;
            }

            int fd = pfd.fd;
            short revents = pfd.revents;

            // Accept on listening sockets
            if (fd == http_fd || fd == https_fd) {
                bool is_https_listener = (fd == https_fd);
                while (true) {
                    sockaddr_in client_addr{};
                    socklen_t client_len = sizeof(client_addr);
                    int client_fd = accept(fd, reinterpret_cast<sockaddr*>(&client_addr), &client_len);
                    if (client_fd < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break;
                        }
                        perror("accept failed");
                        break;
                    }

                    int cflags = fcntl(client_fd, F_GETFL, 0);
                    if (cflags < 0 || fcntl(client_fd, F_SETFL, cflags | O_NONBLOCK) < 0) {
                        close(client_fd);
                        continue;
                    }

                    char ip_buf[INET_ADDRSTRLEN] = {0};
                    inet_ntop(AF_INET, &client_addr.sin_addr, ip_buf, sizeof(ip_buf));

                    Connection conn;
                    conn.fd = client_fd;
                    conn.is_https = is_https_listener;
                    conn.client_ip = ip_buf;

                    if (is_https_listener) {
                        conn.ssl = tls.create_ssl(client_fd);
                        if (!conn.ssl) {
                            close(client_fd);
                            continue;
                        }
                        conn.tls_handshake_done = false;
                    }

                    conns.emplace(client_fd, std::move(conn));
                    poll_fds.push_back(pollfd{client_fd, POLLIN, 0});
                }
                continue;
            }

            auto it = conns.find(fd);
            if (it == conns.end()) {
                continue;
            }
            Connection& conn = it->second;

            // Fatal socket error
            if (revents & (POLLERR | POLLNVAL)) {
                if (conn.is_upstream && conn.peer_fd >= 0) {
                    auto cit = conns.find(conn.peer_fd);
                    if (cit != conns.end()) {
                        cit->second.peer_fd = -1;
                        if (cit->second.write_buf.empty() && !cit->second.upstream_responded) {
                            queue_response(cit->second, make_simple_response(502, "Bad Gateway", "Bad Gateway"));
                            set_poll_events(poll_fds, cit->first, desired_events(cit->second));
                        } else {
                            cit->second.close_after_flush = true;
                        }
                    }
                    close_single_fd(fd, conns, poll_fds);
                } else {
                    close_with_peer(fd, conns, poll_fds, true);
                }
                continue;
            }

            // Drive non-blocking TLS handshake
            if (!conn.tls_handshake_done && conn.ssl) {
                int rc = SSL_accept(conn.ssl);
                if (rc == 1) {
                    conn.tls_handshake_done = true;
                    if (is_h2_negotiated(conn.ssl)) {
                        auto h2_handler = [&config, &rate_limiter, &access_log, log_json](const Request& req, const std::string& client_ip) -> Response {
                            auto t0 = std::chrono::steady_clock::now();
                            std::string host_header = get_request_header(req, "host");
                            Response resp;

                            if (req.path == "/health") {
                                resp = handle_health(req);
                                if (req.method == "HEAD") resp.body.clear();
                            } else if (const SiteRule* site = match_site(config, host_header, req.path)) {
                                if (site->has_rate_limit()) {
                                    std::string key = client_ip + "|" + site->host + site->path_prefix;
                                    if (!rate_limiter.allow(key, site->rate_limit, site->rate_window_sec)) {
                                        resp = make_simple_response(429, "Too Many Requests", "Too Many Requests");
                                    }
                                }
                                if (resp.status_code == 200 && resp.reason == "OK" && resp.headers.empty()) {
                                    if (site->has_auth() && !check_basic_auth(req, *site)) {
                                        resp = make_auth_required_response();
                                    } else if (site->type == SiteRule::Type::Redirect) {
                                        std::string loc = site->target;
                                        std::string sub = strip_path_prefix(req.path, site->path_prefix);
                                        if (sub != "/" && loc.back() != '/') loc += sub;
                                        resp = make_redirect_response(loc);
                                        resp.status_code = site->redirect_status;
                                        resp.reason = (site->redirect_status == 302) ? "Found" : "Moved Permanently";
                                    } else if (site->type == SiteRule::Type::Proxy) {
                                        std::string sub = strip_path_prefix(req.path, site->path_prefix);
                                        resp = proxy_fetch_http1(*site, req, client_ip, true, sub);
                                    } else {
                                        Request sub_req = req;
                                        sub_req.path = strip_path_prefix(req.path, site->path_prefix);
                                        resp = route_handler(sub_req, site->target);
                                        if (site->spa && resp.status_code == 404 && req.method == "GET") {
                                            sub_req.path = "/index.html";
                                            resp = route_handler(sub_req, site->target);
                                        }
                                    }
                                }
                                apply_custom_error_page(*site, resp);
                            } else {
                                resp = make_simple_response(404, "Not Found", "No site configured for host");
                            }

                            apply_compression(req, resp);
                            apply_security_headers(resp, true);
                            long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::steady_clock::now() - t0).count();
                            write_access_log(access_log, log_json, client_ip, "H2",
                                             req.method, host_header, req.path, resp.status_code, ms);
                            return resp;
                        };
                        conn.h2 = std::make_unique<Http2Session>(conn.client_ip, h2_handler);
                        if (!conn.h2->init() || !conn.h2->drain_outgoing(conn.write_buf)) {
                            close_with_peer(fd, conns, poll_fds, true);
                            continue;
                        }
                        short cev = POLLIN;
                        if (flush_conn_write(conn, cev) < 0) {
                            close_with_peer(fd, conns, poll_fds, true);
                            continue;
                        }
                        set_poll_events(poll_fds, fd, cev);
                    } else {
                        set_poll_events(poll_fds, fd, desired_events(conn));
                    }
                } else {
                    int ssl_err = SSL_get_error(conn.ssl, rc);
                    if (ssl_err == SSL_ERROR_WANT_READ) {
                        set_poll_events(poll_fds, fd, POLLIN);
                    } else if (ssl_err == SSL_ERROR_WANT_WRITE) {
                        set_poll_events(poll_fds, fd, POLLOUT);
                    } else {
                        close_with_peer(fd, conns, poll_fds, true);
                    }
                }
                continue;
            }

            // Flush pending writes
            if (revents & POLLOUT) {
                short new_ev = POLLIN;
                int wrc = flush_conn_write(conn, new_ev);
                if (wrc < 0) {
                    if (conn.is_upstream && conn.peer_fd >= 0) {
                        auto cit = conns.find(conn.peer_fd);
                        if (cit != conns.end()) {
                            cit->second.peer_fd = -1;
                            queue_response(cit->second, make_simple_response(502, "Bad Gateway", "Bad Gateway"));
                            set_poll_events(poll_fds, cit->first, desired_events(cit->second));
                        }
                        close_single_fd(fd, conns, poll_fds);
                    } else {
                        close_with_peer(fd, conns, poll_fds, true);
                    }
                    continue;
                }
                set_poll_events(poll_fds, fd, new_ev);
                if (conn.write_buf.empty() && conn.close_after_flush) {
                    close_with_peer(fd, conns, poll_fds, !conn.is_upstream);
                    continue;
                }
            }

            // Handle readable data (or HUP with remaining data to drain)
            if (revents & (POLLIN | POLLHUP)) {
                ssize_t n = 0;
                if (conn.ssl) {
                    int r = SSL_read(conn.ssl, read_chunk, static_cast<int>(sizeof(read_chunk) - 1));
                    if (r > 0) {
                        n = r;
                    } else {
                        int ssl_err = SSL_get_error(conn.ssl, r);
                        if (ssl_err == SSL_ERROR_WANT_READ) {
                            set_poll_events(poll_fds, fd, conn.write_buf.empty() ? POLLIN : static_cast<short>(POLLIN | POLLOUT));
                            continue;
                        } else if (ssl_err == SSL_ERROR_WANT_WRITE) {
                            set_poll_events(poll_fds, fd, static_cast<short>(POLLIN | POLLOUT));
                            continue;
                        }
                        n = 0;
                    }
                } else {
                    n = read(fd, read_chunk, sizeof(read_chunk) - 1);
                    if (n < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            continue;
                        }
                        n = 0;
                    }
                }

                if (n == 0) {
                    if (conn.is_upstream && conn.peer_fd >= 0) {
                        int client_fd = conn.peer_fd;
                        auto cit = conns.find(client_fd);
                        if (cit != conns.end()) {
                            cit->second.peer_fd = -1;
                            if (cit->second.write_buf.empty()) {
                                close_with_peer(fd, conns, poll_fds, true);
                            } else {
                                cit->second.close_after_flush = true;
                                close_single_fd(fd, conns, poll_fds);
                            }
                        } else {
                            close_single_fd(fd, conns, poll_fds);
                        }
                    } else {
                        close_with_peer(fd, conns, poll_fds, true);
                    }
                    continue;
                }

                // HTTP/2 connection -> feed bytes into nghttp2
                if (conn.h2) {
                    if (!conn.h2->recv_data(read_chunk, static_cast<size_t>(n)) ||
                        !conn.h2->drain_outgoing(conn.write_buf)) {
                        close_with_peer(fd, conns, poll_fds, true);
                        continue;
                    }
                    short cev = POLLIN;
                    if (flush_conn_write(conn, cev) < 0) {
                        close_with_peer(fd, conns, poll_fds, true);
                        continue;
                    }
                    if (!conn.h2->want_read() && !conn.h2->want_write() && conn.write_buf.empty()) {
                        close_with_peer(fd, conns, poll_fds, true);
                        continue;
                    }
                    set_poll_events(poll_fds, fd, cev);
                    continue;
                }

                // Upstream -> forward directly to client
                if (conn.is_upstream) {
                    if (conn.peer_fd >= 0) {
                        auto cit = conns.find(conn.peer_fd);
                        if (cit != conns.end()) {
                            cit->second.upstream_responded = true;
                            cit->second.write_buf.append(read_chunk, static_cast<size_t>(n));
                            short cev = POLLIN;
                            int wrc = flush_conn_write(cit->second, cev);
                            if (wrc < 0) {
                                close_with_peer(fd, conns, poll_fds, true);
                            } else {
                                set_poll_events(poll_fds, cit->first, cev);
                            }
                        }
                    }
                    continue;
                }

                // Client -> accumulate request headers until \r\n\r\n
                conn.read_buf.append(read_chunk, static_cast<size_t>(n));
                if (conn.read_buf.size() > MAX_HEADER_BYTES && !conn.request_dispatched) {
                    queue_response(conn, make_simple_response(431, "Request Header Fields Too Large", "Request Header Fields Too Large"));
                    short cev = POLLIN;
                    if (flush_conn_write(conn, cev) < 0 || conn.write_buf.empty()) {
                        close_with_peer(fd, conns, poll_fds, true);
                    } else {
                        set_poll_events(poll_fds, fd, cev);
                    }
                    continue;
                }

                // If already proxying, forward extra request body bytes to upstream
                if (conn.request_dispatched && conn.peer_fd >= 0) {
                    auto uit = conns.find(conn.peer_fd);
                    if (uit != conns.end()) {
                        uit->second.write_buf.append(conn.read_buf);
                        conn.read_buf.clear();
                        short uev = POLLIN;
                        if (flush_conn_write(uit->second, uev) < 0) {
                            close_with_peer(fd, conns, poll_fds, true);
                        } else {
                            set_poll_events(poll_fds, uit->first, uev);
                        }
                    }
                    continue;
                }

                if (conn.read_buf.find("\r\n\r\n") == std::string::npos &&
                    conn.read_buf.find("\n\n") == std::string::npos) {
                    continue; // Wait for more header bytes
                }

                auto t0 = std::chrono::steady_clock::now();
                conn.request_dispatched = true;
                Request req = headerParser(conn.read_buf);
                std::string host_header = get_request_header(req, "host");
                std::string proto_label = conn.is_https ? "HTTPS" : "HTTP";

                // Determine keep-alive preference for non-proxy responses
                std::string conn_hdr = get_request_header(req, "connection");
                std::string conn_lower;
                for (char c : conn_hdr) {
                    conn_lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
                }
                bool wants_keep_alive = (req.version == "HTTP/1.1" && conn_lower.find("close") == std::string::npos);

                auto send_http1_response = [&](Response& resp, bool allow_keep_alive) {
                    apply_compression(req, resp);
                    apply_security_headers(resp, conn.is_https);
                    bool keep = allow_keep_alive && wants_keep_alive;
                    resp.headers["Connection"] = {keep ? "keep-alive" : "close"};
                    conn.write_buf.append(resp.to_string());
                    conn.close_after_flush = !keep;
                    long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::steady_clock::now() - t0).count();
                    write_access_log(access_log, log_json, conn.client_ip, proto_label,
                                     req.method, host_header, req.path, resp.status_code, ms);
                    if (keep) {
                        conn.read_buf.clear();
                        conn.request_dispatched = false;
                    }
                    short cev = POLLIN;
                    if (flush_conn_write(conn, cev) < 0 || (conn.write_buf.empty() && conn.close_after_flush)) {
                        close_with_peer(fd, conns, poll_fds, false);
                    } else {
                        set_poll_events(poll_fds, fd, cev);
                    }
                };

                // 1. ACME HTTP-01 challenge (in-memory first, never redirect)
                const std::string acme_prefix = "/.well-known/acme-challenge/";
                if (req.path.rfind(acme_prefix, 0) == 0) {
                    std::string token = req.path.substr(acme_prefix.size());
                    size_t qpos = token.find_first_of("?#");
                    if (qpos != std::string::npos) token = token.substr(0, qpos);
                    std::string key_auth;
                    if (acme_challenges.get(token, key_auth)) {
                        Response resp{
                            "HTTP/1.1", 200, "OK",
                            {{"Content-Type", {"application/octet-stream"}},
                             {"Content-Length", {std::to_string(key_auth.size())}}},
                            key_auth
                        };
                        send_http1_response(resp, false);
                        continue;
                    }
                    if (!acme_dir.empty()) {
                        Response resp = serve_file(req, acme_dir);
                        send_http1_response(resp, false);
                        continue;
                    }
                }

                // 2. HTTP -> HTTPS redirect when TLS is active
                if (!conn.is_https && tls.enabled() && redirect_http_to_https) {
                    std::string host_only = normalize_host(host_header);
                    if (host_only.empty()) host_only = bind_addr;
                    std::string port_suffix = (https_port == 443) ? "" : (":" + std::to_string(https_port));
                    std::string location = "https://" + host_only + port_suffix + req.path;
                    Response resp = make_redirect_response(location);
                    send_http1_response(resp, false);
                    continue;
                }

                // 3. Health endpoint
                if (req.path == "/health") {
                    Response resp = handle_health(req);
                    if (req.method == "HEAD") resp.body.clear();
                    send_http1_response(resp, true);
                    continue;
                }

                // 4. Match site rule by Host header + longest path prefix
                const SiteRule* site = match_site(config, host_header, req.path);
                if (!site) {
                    Response resp = make_simple_response(404, "Not Found", "No site configured for host");
                    send_http1_response(resp, true);
                    continue;
                }

                // 5. Rate limiting
                if (site->has_rate_limit()) {
                    std::string key = conn.client_ip + "|" + site->host + site->path_prefix;
                    if (!rate_limiter.allow(key, site->rate_limit, site->rate_window_sec)) {
                        Response resp = make_simple_response(429, "Too Many Requests", "Too Many Requests");
                        apply_custom_error_page(*site, resp);
                        send_http1_response(resp, true);
                        continue;
                    }
                }

                // 6. Basic Auth
                if (site->has_auth() && !check_basic_auth(req, *site)) {
                    Response resp = make_auth_required_response();
                    apply_custom_error_page(*site, resp);
                    send_http1_response(resp, true);
                    continue;
                }

                // 7. Redirect rule
                if (site->type == SiteRule::Type::Redirect) {
                    std::string loc = site->target;
                    std::string sub = strip_path_prefix(req.path, site->path_prefix);
                    if (sub != "/" && loc.back() != '/') loc += sub;
                    Response resp = make_redirect_response(loc);
                    resp.status_code = site->redirect_status;
                    resp.reason = (site->redirect_status == 302) ? "Found" : "Moved Permanently";
                    send_http1_response(resp, true);
                    continue;
                }

                // 8. Reverse proxy rule (including WebSocket Upgrade tunneling)
                if (site->type == SiteRule::Type::Proxy) {
                    int upstream_fd = connect_upstream_nonblocking(*site);
                    if (upstream_fd < 0) {
                        Response resp = make_simple_response(502, "Bad Gateway", "Bad Gateway");
                        apply_custom_error_page(*site, resp);
                        send_http1_response(resp, false);
                        continue;
                    }

                    bool is_ws = is_websocket_upgrade(req);
                    std::string sub_path = site->path_prefix.empty()
                                               ? ""
                                               : strip_path_prefix(req.path, site->path_prefix);

                    write_access_log(access_log, log_json, conn.client_ip,
                                     is_ws ? (proto_label + "/WS") : proto_label,
                                     req.method, host_header, req.path, 101, 0);

                    Connection upstream;
                    upstream.fd = upstream_fd;
                    upstream.is_upstream = true;
                    upstream.peer_fd = fd;
                    upstream.write_buf = build_proxy_request(conn.read_buf, conn.client_ip, conn.is_https, is_ws, sub_path);
                    conn.read_buf.clear();
                    conn.peer_fd = upstream_fd;

                    conns.emplace(upstream_fd, std::move(upstream));
                    poll_fds.push_back(pollfd{upstream_fd, static_cast<short>(POLLIN | POLLOUT), 0});
                    continue;
                }

                // 9. Static file rule (with optional SPA fallback & custom error pages)
                Request sub_req = req;
                sub_req.path = strip_path_prefix(req.path, site->path_prefix);
                Response resp = route_handler(sub_req, site->target);
                if (site->spa && resp.status_code == 404 && req.method == "GET") {
                    sub_req.path = "/index.html";
                    resp = route_handler(sub_req, site->target);
                }
                apply_custom_error_page(*site, resp);
                send_http1_response(resp, true);
            }
        }
    }

    std::cout << "\nShutting down server..." << std::endl;
    for (auto& [fd, conn] : conns) {
        destroy_connection_ssl(conn);
        close(fd);
    }
    conns.clear();
    close(http_fd);
    if (https_fd >= 0) {
        close(https_fd);
    }
    return 0;
}
