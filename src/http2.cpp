#include "../include/http2.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <vector>

static std::string to_lower_copy(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

static bool is_forbidden_h2_header(const std::string& lower_name) {
    return lower_name == "connection" ||
           lower_name == "keep-alive" ||
           lower_name == "proxy-connection" ||
           lower_name == "transfer-encoding" ||
           lower_name == "upgrade";
}

static int on_header_callback(nghttp2_session* /*session*/,
                              const nghttp2_frame* frame,
                              const uint8_t* name,
                              size_t namelen,
                              const uint8_t* value,
                              size_t valuelen,
                              uint8_t /*flags*/,
                              void* user_data) {
    if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST) {
        return 0;
    }

    auto* h2 = static_cast<Http2Session*>(user_data);
    Http2Stream* stream = h2->get_or_create_stream(frame->hd.stream_id);
    if (!stream) {
        return 0;
    }

    std::string key(reinterpret_cast<const char*>(name), namelen);
    std::string val(reinterpret_cast<const char*>(value), valuelen);

    if (key == ":method") {
        stream->req.method = std::move(val);
    } else if (key == ":path") {
        stream->req.path = std::move(val);
    } else if (key == ":authority") {
        stream->req.headers["Host"].push_back(std::move(val));
    } else if (key == ":scheme") {
        // Not stored separately
    } else if (!key.empty() && key[0] != ':') {
        stream->req.headers[key].push_back(std::move(val));
    }

    stream->req.version = "HTTP/2";
    return 0;
}

static int on_data_chunk_recv_callback(nghttp2_session* /*session*/,
                                       uint8_t /*flags*/,
                                       int32_t stream_id,
                                       const uint8_t* data,
                                       size_t len,
                                       void* user_data) {
    auto* h2 = static_cast<Http2Session*>(user_data);
    Http2Stream* stream = h2->find_stream(stream_id);
    if (stream && data && len > 0) {
        stream->req.body.append(reinterpret_cast<const char*>(data), len);
    }
    return 0;
}

static int on_frame_recv_callback(nghttp2_session* /*session*/,
                                  const nghttp2_frame* frame,
                                  void* user_data) {
    auto* h2 = static_cast<Http2Session*>(user_data);
    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
        h2->dispatch_stream(frame->hd.stream_id);
    }
    return 0;
}

static int on_stream_close_callback(nghttp2_session* /*session*/,
                                    int32_t stream_id,
                                    uint32_t /*error_code*/,
                                    void* user_data) {
    auto* h2 = static_cast<Http2Session*>(user_data);
    h2->erase_stream(stream_id);
    return 0;
}

static ssize_t data_source_read_callback(nghttp2_session* /*session*/,
                                         int32_t stream_id,
                                         uint8_t* buf,
                                         size_t length,
                                         uint32_t* data_flags,
                                         nghttp2_data_source* /*source*/,
                                         void* user_data) {
    auto* h2 = static_cast<Http2Session*>(user_data);
    Http2Stream* stream = h2->find_stream(stream_id);
    if (!stream) {
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }

    size_t remaining = stream->response_body.size() - stream->response_offset;
    size_t to_copy = std::min(length, remaining);
    if (to_copy > 0) {
        std::memcpy(buf, stream->response_body.data() + stream->response_offset, to_copy);
        stream->response_offset += to_copy;
    }
    if (stream->response_offset >= stream->response_body.size()) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    }
    return static_cast<ssize_t>(to_copy);
}

Http2Session::Http2Session(const std::string& client_ip, HandlerFn handler)
    : client_ip_(client_ip), handler_(std::move(handler)) {}

Http2Session::~Http2Session() {
    if (session_) {
        nghttp2_session_del(session_);
        session_ = nullptr;
    }
}

bool Http2Session::init() {
    nghttp2_session_callbacks* callbacks = nullptr;
    if (nghttp2_session_callbacks_new(&callbacks) != 0) {
        return false;
    }

    nghttp2_session_callbacks_set_on_header_callback(callbacks, on_header_callback);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, on_data_chunk_recv_callback);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, on_frame_recv_callback);
    nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, on_stream_close_callback);

    int rc = nghttp2_session_server_new(&session_, callbacks, this);
    nghttp2_session_callbacks_del(callbacks);
    if (rc != 0) {
        session_ = nullptr;
        return false;
    }

    nghttp2_settings_entry iv[1] = {
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 100}
    };
    return nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, iv, 1) == 0;
}

bool Http2Session::recv_data(const char* data, size_t len) {
    if (!session_) return false;
    ssize_t rv = nghttp2_session_mem_recv(session_, reinterpret_cast<const uint8_t*>(data), len);
    return rv >= 0;
}

bool Http2Session::drain_outgoing(std::string& out_buf) {
    if (!session_) return false;
    while (true) {
        const uint8_t* ptr = nullptr;
        ssize_t n = nghttp2_session_mem_send(session_, &ptr);
        if (n < 0) {
            return false;
        }
        if (n == 0) {
            break;
        }
        out_buf.append(reinterpret_cast<const char*>(ptr), static_cast<size_t>(n));
    }
    return true;
}

bool Http2Session::want_read() const {
    return session_ && nghttp2_session_want_read(session_) != 0;
}

bool Http2Session::want_write() const {
    return session_ && nghttp2_session_want_write(session_) != 0;
}

Http2Stream* Http2Session::get_or_create_stream(int32_t stream_id) {
    return &streams_[stream_id];
}

Http2Stream* Http2Session::find_stream(int32_t stream_id) {
    auto it = streams_.find(stream_id);
    if (it == streams_.end()) return nullptr;
    return &it->second;
}

void Http2Session::erase_stream(int32_t stream_id) {
    streams_.erase(stream_id);
}

void Http2Session::dispatch_stream(int32_t stream_id) {
    Http2Stream* stream = find_stream(stream_id);
    if (!stream || !handler_) {
        return;
    }

    Response resp = handler_(stream->req, client_ip_);
    submit_response(stream_id, resp);
}

bool Http2Session::submit_response(int32_t stream_id, const Response& resp) {
    Http2Stream* stream = find_stream(stream_id);
    if (!stream || !session_) {
        return false;
    }

    stream->response_body = resp.body;
    stream->response_offset = 0;

    std::string status_str = std::to_string(resp.status_code);
    std::vector<std::pair<std::string, std::string>> header_storage;
    header_storage.emplace_back(":status", status_str);

    for (const auto& [k, values] : resp.headers) {
        std::string lower_k = to_lower_copy(k);
        if (is_forbidden_h2_header(lower_k)) {
            continue;
        }
        for (const auto& v : values) {
            header_storage.emplace_back(lower_k, v);
        }
    }

    std::vector<nghttp2_nv> nva;
    nva.reserve(header_storage.size());
    for (const auto& [k, v] : header_storage) {
        nghttp2_nv nv{};
        nv.name = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(k.data()));
        nv.namelen = k.size();
        nv.value = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(v.data()));
        nv.valuelen = v.size();
        nv.flags = NGHTTP2_NV_FLAG_NONE;
        nva.push_back(nv);
    }

    nghttp2_data_provider data_prd{};
    data_prd.read_callback = data_source_read_callback;

    if (stream->response_body.empty()) {
        return nghttp2_submit_response(session_, stream_id, nva.data(), nva.size(), nullptr) == 0;
    }
    return nghttp2_submit_response(session_, stream_id, nva.data(), nva.size(), &data_prd) == 0;
}
