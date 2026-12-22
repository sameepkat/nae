#include "../include/http_utils.hpp"
#include "../include/route_handler.hpp"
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
#include <unordered_map>
#include <vector>
#include <unistd.h>

namespace fs = std::filesystem;

static volatile sig_atomic_t g_running = 1;

static void handle_shutdown_signal(int /*sig*/) {
    g_running = 0;
}

static void print_usage(const char* prog_name) {
    std::cout << "Usage: " << prog_name << " [options] [directory]\n"
              << "Options:\n"
              << "  -d, --dir <path>    Directory to serve static files from (default: public)\n"
              << "  -p, --port <port>   Port to listen on (default: 8080)\n"
              << "  -b, --bind <addr>   IPv4 address to bind to (default: 0.0.0.0)\n"
              << "      --host <addr>   Alias for --bind\n"
              << "  -h, --help          Show this help message\n";
}

static bool parse_port(const std::string& value, int& port_out) {
    if (value.empty()) {
        return false;
    }
    for (char c : value) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    try {
        int port = std::stoi(value);
        if (port < 1 || port > 65535) {
            return false;
        }
        port_out = port;
        return true;
    } catch (...) {
        return false;
    }
}

static void close_client(int sd,
                         std::vector<pollfd>& poll_fds,
                         std::vector<int>& client_sockets,
                         std::unordered_map<int, std::string>& send_buffers,
                         size_t& poll_index) {
    close(sd);
    send_buffers.erase(sd);
    poll_fds.erase(poll_fds.begin() + static_cast<long>(poll_index));
    client_sockets.erase(std::remove(client_sockets.begin(), client_sockets.end(), sd), client_sockets.end());
    --poll_index;
}

static bool flush_send_buffer(int sd, std::string& out_buf) {
    while (!out_buf.empty()) {
        ssize_t sent = send(sd, out_buf.data(), out_buf.size(), MSG_NOSIGNAL);
        if (sent > 0) {
            out_buf.erase(0, static_cast<size_t>(sent));
        } else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return true; // Retry when POLLOUT fires
        } else if (sent < 0 && errno == EINTR) {
            continue;
        } else {
            return false; // Fatal send error
        }
    }
    return true;
}

int main(int argc, char* argv[]) {
    std::string root_dir = "public";
    std::string bind_addr = "0.0.0.0";
    int port = 8080;
    bool dir_set = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "-d" || arg == "--dir") {
            if (i + 1 >= argc) {
                std::cerr << "Error: " << arg << " requires a directory path.\n";
                print_usage(argv[0]);
                return 1;
            }
            root_dir = argv[++i];
            dir_set = true;
        } else if (arg.rfind("--dir=", 0) == 0) {
            root_dir = arg.substr(6);
            if (root_dir.empty()) {
                std::cerr << "Error: --dir requires a non-empty directory path.\n";
                print_usage(argv[0]);
                return 1;
            }
            dir_set = true;
        } else if (arg == "-p" || arg == "--port") {
            if (i + 1 >= argc || !parse_port(argv[++i], port)) {
                std::cerr << "Error: " << arg << " requires a valid port number (1-65535).\n";
                print_usage(argv[0]);
                return 1;
            }
        } else if (arg.rfind("--port=", 0) == 0) {
            if (!parse_port(arg.substr(7), port)) {
                std::cerr << "Error: --port requires a valid port number (1-65535).\n";
                print_usage(argv[0]);
                return 1;
            }
        } else if (arg == "-b" || arg == "--bind" || arg == "--host") {
            if (i + 1 >= argc) {
                std::cerr << "Error: " << arg << " requires an IPv4 address.\n";
                print_usage(argv[0]);
                return 1;
            }
            bind_addr = argv[++i];
        } else if (arg.rfind("--bind=", 0) == 0) {
            bind_addr = arg.substr(7);
        } else if (arg.rfind("--host=", 0) == 0) {
            bind_addr = arg.substr(7);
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

    std::error_code ec;
    if (!fs::exists(root_dir, ec) || ec) {
        std::cerr << "Error: Directory '" << root_dir << "' does not exist.\n";
        return 1;
    }
    if (!fs::is_directory(root_dir, ec) || ec) {
        std::cerr << "Error: '" << root_dir << "' is not a directory.\n";
        return 1;
    }
    root_dir = fs::canonical(root_dir, ec).string();
    if (ec) {
        std::cerr << "Error: Failed to resolve directory '" << root_dir << "': " << ec.message() << "\n";
        return 1;
    }

    // Validate bind address early
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<uint16_t>(port));
    if (bind_addr == "0.0.0.0") {
        address.sin_addr.s_addr = INADDR_ANY;
    } else if (inet_pton(AF_INET, bind_addr.c_str(), &address.sin_addr) != 1) {
        std::cerr << "Error: Invalid IPv4 bind address '" << bind_addr << "'.\n";
        return 1;
    }

    // Ignore SIGPIPE and install graceful shutdown handlers (no SA_RESTART so poll wakes up)
    std::signal(SIGPIPE, SIG_IGN);
    struct sigaction sa{};
    sa.sa_handler = handle_shutdown_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    std::vector<pollfd> poll_fds;
    std::vector<int> client_sockets;
    std::unordered_map<int, std::string> send_buffers;

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == -1) {
        std::cerr << "Failed to create socket: " << strerror(errno) << std::endl;
        return 1;
    }

    int reuse = 1;
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == -1) {
        std::cerr << "Error setting SO_REUSEADDR: " << strerror(errno) << std::endl;
        close(server_fd);
        return 1;
    }

    if (bind(server_fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == -1) {
        std::cerr << "Failed to bind to " << bind_addr << ":" << port << ": " << strerror(errno) << std::endl;
        close(server_fd);
        return 1;
    }

    if (listen(server_fd, 10) == -1) {
        std::cerr << "Error listening for connections: " << strerror(errno) << std::endl;
        close(server_fd);
        return 1;
    }

    int flags = fcntl(server_fd, F_GETFL, 0);
    if (flags < 0 || fcntl(server_fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        perror("fcntl failed");
        close(server_fd);
        return 1;
    }

    std::cout << "Serving '" << root_dir << "' on http://" << bind_addr << ":" << port << std::endl;

    pollfd server_poll_fd{};
    server_poll_fd.fd = server_fd;
    server_poll_fd.events = POLLIN;
    poll_fds.push_back(server_poll_fd);

    char buffer[4096];

    while (g_running) {
        int activity = poll(poll_fds.data(), poll_fds.size(), -1);
        if (activity < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("poll error");
            break;
        }

        // Incoming connection on the server socket
        if (poll_fds[0].revents & POLLIN) {
            while (true) {
                sockaddr_in client_addr{};
                socklen_t client_addrlen = sizeof(client_addr);
                int new_socket = accept(server_fd, reinterpret_cast<sockaddr*>(&client_addr), &client_addrlen);
                if (new_socket < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    perror("accept failed");
                    break;
                }

                int client_flags = fcntl(new_socket, F_GETFL, 0);
                if (client_flags < 0 || fcntl(new_socket, F_SETFL, client_flags | O_NONBLOCK) < 0) {
                    perror("fcntl failed");
                    close(new_socket);
                    continue;
                }

                pollfd new_poll_fd{};
                new_poll_fd.fd = new_socket;
                new_poll_fd.events = POLLIN;
                poll_fds.push_back(new_poll_fd);
                client_sockets.push_back(new_socket);
            }
        }

        // Check for activity on client sockets
        for (size_t i = 1; i < poll_fds.size(); ++i) {
            int sd = poll_fds[i].fd;
            short revents = poll_fds[i].revents;

            if (revents & (POLLERR | POLLHUP | POLLNVAL)) {
                close_client(sd, poll_fds, client_sockets, send_buffers, i);
                continue;
            }

            if (revents & POLLOUT) {
                auto it = send_buffers.find(sd);
                if (it != send_buffers.end()) {
                    if (!flush_send_buffer(sd, it->second)) {
                        close_client(sd, poll_fds, client_sockets, send_buffers, i);
                        continue;
                    }
                    if (it->second.empty()) {
                        send_buffers.erase(it);
                        poll_fds[i].events &= static_cast<short>(~POLLOUT);
                    }
                } else {
                    poll_fds[i].events &= static_cast<short>(~POLLOUT);
                }
            }

            if (revents & POLLIN) {
                ssize_t bytes_received = read(sd, buffer, sizeof(buffer) - 1);
                if (bytes_received < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        continue;
                    }
                    perror("read failed");
                    close_client(sd, poll_fds, client_sockets, send_buffers, i);
                    continue;
                } else if (bytes_received == 0) {
                    close_client(sd, poll_fds, client_sockets, send_buffers, i);
                    continue;
                }

                buffer[bytes_received] = '\0';
                Request parsedHeader = headerParser(buffer);
                Response response = route_handler(parsedHeader, root_dir);
                std::cout << parsedHeader.method << " " << parsedHeader.path
                          << " -> " << response.status_code << " " << response.reason << std::endl;

                std::string response_str = response.to_string();
                std::string& out_buf = send_buffers[sd];
                out_buf.append(response_str);

                if (!flush_send_buffer(sd, out_buf)) {
                    close_client(sd, poll_fds, client_sockets, send_buffers, i);
                    continue;
                }

                if (out_buf.empty()) {
                    send_buffers.erase(sd);
                    poll_fds[i].events &= static_cast<short>(~POLLOUT);
                } else {
                    poll_fds[i].events |= POLLOUT;
                }
            }
        }
    }

    std::cout << "\nShutting down server..." << std::endl;
    for (int client_sd : client_sockets) {
        close(client_sd);
    }
    close(server_fd);
    return 0;
}
