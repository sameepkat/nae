// Check if the file exists, return the function that returns the files content
#include "../include/file_server.hpp"
#include "../include/files_util.hpp"
#include <algorithm>
#include <filesystem>
#include <sstream>
#include <sys/stat.h>
#include <vector>

namespace fs = std::filesystem;

static bool is_within_root(const fs::path& root, const fs::path& candidate) {
    if (candidate == root) {
        return true;
    }
    auto rel = candidate.lexically_relative(root);
    if (rel.empty()) {
        return false;
    }
    auto first = *rel.begin();
    return first != ".." && !first.empty();
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool url_decode(const std::string& input, std::string& output) {
    output.clear();
    output.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%') {
            if (i + 2 >= input.size()) {
                return false;
            }
            int hi = hex_value(input[i + 1]);
            int lo = hex_value(input[i + 2]);
            if (hi < 0 || lo < 0) {
                return false;
            }
            char decoded = static_cast<char>((hi << 4) | lo);
            if (decoded == '\0') {
                return false;
            }
            output.push_back(decoded);
            i += 2;
        } else {
            output.push_back(input[i]);
        }
    }
    return true;
}

static std::string strip_query_and_fragment(const std::string& path) {
    size_t pos = path.find_first_of("?#");
    if (pos == std::string::npos) {
        return path;
    }
    return path.substr(0, pos);
}

static std::string html_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

static std::string url_encode_path_segment(const std::string& s) {
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(hex[(c >> 4) & 0xF]);
            out.push_back(hex[c & 0xF]);
        }
    }
    return out;
}

static Response make_text_response(int status, const std::string& reason, const std::string& body) {
    return Response{
        "HTTP/1.1",
        status,
        reason,
        {
            {"Content-Type", {"text/plain; charset=utf-8"}},
            {"Content-Length", {std::to_string(body.size())}}
        },
        body
    };
}

static std::string get_header_case_insensitive(
    const std::unordered_map<std::string, std::vector<std::string>>& headers,
    const std::string& target_name) {
    for (const auto& [name, values] : headers) {
        if (name.size() != target_name.size()) {
            continue;
        }
        bool match = true;
        for (size_t i = 0; i < name.size(); ++i) {
            char a = name[i];
            char b = target_name[i];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
            if (a != b) {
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

static std::string compute_etag(const std::string& file_path) {
    struct stat st{};
    if (stat(file_path.c_str(), &st) != 0) {
        return "";
    }
    std::ostringstream oss;
    oss << "W/\"" << st.st_size << "-" << st.st_mtime << "\"";
    return oss.str();
}

static Response serve_regular_file(const Request& req, const fs::path& candidate) {
    std::string file_path = candidate.string();
    std::string etag = compute_etag(file_path);
    std::string mimeType = get_mime_type(file_path);

    if (!etag.empty()) {
        std::string if_none_match = get_header_case_insensitive(req.headers, "if-none-match");
        if (if_none_match == etag) {
            return Response{
                "HTTP/1.1",
                304,
                "Not Modified",
                {
                    {"ETag", {etag}},
                    {"Cache-Control", {"public, max-age=3600"}}
                },
                ""
            };
        }
    }

    std::string buffer = read_file(file_path);
    std::unordered_map<std::string, std::vector<std::string>> headers = {
        {"Content-Type", {mimeType}},
        {"Content-Length", {std::to_string(buffer.size())}},
        {"Cache-Control", {"public, max-age=3600"}}
    };
    if (!etag.empty()) {
        headers["ETag"] = {etag};
    }

    return Response{
        "HTTP/1.1",
        200,
        "OK",
        std::move(headers),
        std::move(buffer)
    };
}

static Response serve_directory_listing(const fs::path& canonical_root,
                                        const fs::path& dir_path,
                                        const std::string& decoded_url_path) {
    std::string base_url = decoded_url_path;
    if (base_url.empty()) {
        base_url = "/";
    }
    if (base_url.back() != '/') {
        base_url.push_back('/');
    }

    std::vector<std::pair<std::string, bool>> entries;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(dir_path, ec)) {
        if (ec) {
            break;
        }
        std::string name = entry.path().filename().string();
        bool is_dir = entry.is_directory(ec);
        entries.emplace_back(std::move(name), is_dir);
    }

    if (ec) {
        return make_text_response(500, "Internal Server Error", "Failed to read directory");
    }

    std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) {
        if (a.second != b.second) return a.second > b.second;
        return a.first < b.first;
    });

    std::ostringstream html;
    html << "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
         << "<title>Index of " << html_escape(base_url) << "</title>"
         << "<style>body{font-family:sans-serif;max-width:800px;margin:2rem auto;padding:0 1rem;}"
         << "ul{list-style:none;padding:0;}li{padding:0.25rem 0;}"
         << "a{text-decoration:none;color:#0366d6;}a:hover{text-decoration:underline;}</style>"
         << "</head><body><h1>Index of " << html_escape(base_url) << "</h1><ul>";

    if (dir_path != canonical_root) {
        html << "<li><a href=\"../\">../</a></li>";
    }

    for (const auto& [name, is_dir] : entries) {
        std::string href = url_encode_path_segment(name) + (is_dir ? "/" : "");
        std::string label = html_escape(name) + (is_dir ? "/" : "");
        html << "<li><a href=\"" << href << "\">" << label << "</a></li>";
    }

    html << "</ul></body></html>";
    std::string body = html.str();

    return Response{
        "HTTP/1.1",
        200,
        "OK",
        {
            {"Content-Type", {"text/html; charset=utf-8"}},
            {"Content-Length", {std::to_string(body.size())}},
            {"Cache-Control", {"no-cache"}}
        },
        std::move(body)
    };
}

Response serve_file(const Request& req, const std::string& root_dir){
    std::string clean_path = strip_query_and_fragment(req.path);
    std::string decoded_path;
    if (!url_decode(clean_path, decoded_path)) {
        return make_text_response(400, "Bad Request", "Bad Request");
    }

    std::string rel_path = decoded_path;
    if (rel_path.empty() || rel_path == "/") {
        rel_path.clear();
    } else if (rel_path.front() == '/') {
        rel_path.erase(0, 1);
    }

    std::error_code ec;
    fs::path canonical_root = fs::weakly_canonical(root_dir, ec);
    if (ec) {
        return make_text_response(500, "Internal Server Error", "Internal Server Error");
    }

    fs::path target = rel_path.empty() ? canonical_root : (canonical_root / rel_path);
    fs::path candidate = fs::weakly_canonical(target, ec);
    if (ec || !is_within_root(canonical_root, candidate)) {
        return make_text_response(403, "Forbidden", "Forbidden");
    }

    if (!fs::exists(candidate, ec) || ec) {
        return make_text_response(404, "Not Found", "File not found");
    }

    if (fs::is_directory(candidate, ec) && !ec) {
        fs::path index_file = candidate / "index.html";
        if (fs::exists(index_file, ec) && !ec && fs::is_regular_file(index_file, ec) && !ec) {
            return serve_regular_file(req, index_file);
        }
        return serve_directory_listing(canonical_root, candidate, decoded_path);
    }

    if (!fs::is_regular_file(candidate, ec) || ec) {
        return make_text_response(404, "Not Found", "File not found");
    }

    return serve_regular_file(req, candidate);
}
