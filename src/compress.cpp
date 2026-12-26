#include "../include/compress.hpp"
#include "../include/config.hpp"
#include <brotli/encode.h>
#include <cctype>
#include <vector>
#include <zlib.h>

static bool is_compressible_type(const std::string& content_type) {
    if (content_type.rfind("text/", 0) == 0) return true;
    if (content_type.find("application/javascript") != std::string::npos) return true;
    if (content_type.find("application/json") != std::string::npos) return true;
    if (content_type.find("application/xml") != std::string::npos) return true;
    if (content_type.find("image/svg+xml") != std::string::npos) return true;
    return false;
}

static bool accepts_encoding(const std::string& accept_enc, const std::string& token) {
    std::string lower;
    lower.reserve(accept_enc.size());
    for (char c : accept_enc) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    size_t pos = 0;
    while ((pos = lower.find(token, pos)) != std::string::npos) {
        bool left_ok = (pos == 0 || lower[pos - 1] == ' ' || lower[pos - 1] == ',' || lower[pos - 1] == '\t');
        size_t end = pos + token.size();
        bool right_ok = (end == lower.size() || lower[end] == ' ' || lower[end] == ',' ||
                         lower[end] == ';' || lower[end] == '\t');
        if (left_ok && right_ok) {
            return true;
        }
        pos = end;
    }
    return false;
}

static bool compress_gzip(const std::string& input, std::string& output) {
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        return false;
    }

    zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(input.data()));
    zs.avail_in = static_cast<uInt>(input.size());

    int ret = Z_OK;
    char out_buf[16384];
    output.clear();

    do {
        zs.next_out = reinterpret_cast<Bytef*>(out_buf);
        zs.avail_out = sizeof(out_buf);
        ret = deflate(&zs, Z_FINISH);
        if (output.size() < zs.total_out) {
            output.append(out_buf, zs.total_out - output.size());
        }
    } while (ret == Z_OK);

    deflateEnd(&zs);
    return ret == Z_STREAM_END;
}

static bool compress_brotli(const std::string& input, std::string& output) {
    size_t max_out = BrotliEncoderMaxCompressedSize(input.size());
    if (max_out == 0) {
        return false;
    }
    output.resize(max_out);
    size_t encoded_size = max_out;
    BROTLI_BOOL ok = BrotliEncoderCompress(
        5, // Balanced quality for dynamic HTTP responses
        BROTLI_DEFAULT_WINDOW,
        BROTLI_MODE_TEXT,
        input.size(),
        reinterpret_cast<const uint8_t*>(input.data()),
        &encoded_size,
        reinterpret_cast<uint8_t*>(output.data()));
    if (!ok) {
        output.clear();
        return false;
    }
    output.resize(encoded_size);
    return true;
}

void apply_compression(const Request& req, Response& resp) {
    if (req.method == "HEAD") return;
    if (resp.status_code != 200 || resp.body.size() < 256) return;
    if (resp.headers.find("Content-Encoding") != resp.headers.end()) return;

    auto ct_it = resp.headers.find("Content-Type");
    if (ct_it == resp.headers.end() || ct_it->second.empty()) return;
    if (!is_compressible_type(ct_it->second.front())) return;

    std::string accept_enc = get_request_header(req, "accept-encoding");
    if (accept_enc.empty()) return;

    std::string compressed;
    if (accepts_encoding(accept_enc, "br") && compress_brotli(resp.body, compressed) &&
        compressed.size() < resp.body.size()) {
        resp.body = std::move(compressed);
        resp.headers["Content-Encoding"] = {"br"};
        resp.headers["Vary"] = {"Accept-Encoding"};
        resp.headers["Content-Length"] = {std::to_string(resp.body.size())};
        return;
    }

    if (accepts_encoding(accept_enc, "gzip") && compress_gzip(resp.body, compressed) &&
        compressed.size() < resp.body.size()) {
        resp.body = std::move(compressed);
        resp.headers["Content-Encoding"] = {"gzip"};
        resp.headers["Vary"] = {"Accept-Encoding"};
        resp.headers["Content-Length"] = {std::to_string(resp.body.size())};
    }
}
