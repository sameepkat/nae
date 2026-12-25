#pragma once
#include <functional>
#include <nghttp2/nghttp2.h>
#include <string>
#include <unordered_map>
#include "./http_types.hpp"

struct Http2Stream {
    Request req;
    std::string response_body;
    size_t response_offset = 0;
};

class Http2Session {
public:
    using HandlerFn = std::function<Response(const Request& req, const std::string& client_ip)>;

    Http2Session(const std::string& client_ip, HandlerFn handler);
    ~Http2Session();

    Http2Session(const Http2Session&) = delete;
    Http2Session& operator=(const Http2Session&) = delete;

    // Sends initial server SETTINGS frame.
    bool init();

    // Feeds incoming TLS-decrypted bytes into nghttp2.
    // Returns false on fatal protocol error.
    bool recv_data(const char* data, size_t len);

    // Appends all pending outgoing HTTP/2 frame bytes to out_buf.
    // Returns false on fatal error.
    bool drain_outgoing(std::string& out_buf);

    bool want_read() const;
    bool want_write() const;

    // Public for nghttp2 C callbacks
    Http2Stream* get_or_create_stream(int32_t stream_id);
    Http2Stream* find_stream(int32_t stream_id);
    void erase_stream(int32_t stream_id);
    void dispatch_stream(int32_t stream_id);

private:
    bool submit_response(int32_t stream_id, const Response& resp);

    nghttp2_session* session_ = nullptr;
    std::string client_ip_;
    HandlerFn handler_;
    std::unordered_map<int32_t, Http2Stream> streams_;
};
