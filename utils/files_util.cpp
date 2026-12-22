#include "../include/files_util.hpp"
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <unordered_map>


bool file_exists(const std::string& file_path) {
    struct stat file;
    return (stat(file_path.c_str(), &file) == 0);
}

std::string read_file(const std::string& file_path){
    std::ifstream file(file_path,std::ios::binary);
    std::ostringstream oss;
    oss << file.rdbuf();
    return oss.str();
}


std::string get_mime_type(const std::string& file_path){
    static const std::unordered_map<std::string, std::string> mimeTypes = {
        {".html", "text/html; charset=utf-8"},
        {".htm", "text/html; charset=utf-8"},
        {".css", "text/css; charset=utf-8"},
        {".js", "application/javascript; charset=utf-8"},
        {".mjs", "application/javascript; charset=utf-8"},
        {".json", "application/json; charset=utf-8"},
        {".txt", "text/plain; charset=utf-8"},
        {".xml", "application/xml; charset=utf-8"},
        {".png", "image/png"},
        {".jpg", "image/jpeg"},
        {".jpeg", "image/jpeg"},
        {".gif", "image/gif"},
        {".webp", "image/webp"},
        {".svg", "image/svg+xml"},
        {".ico", "image/x-icon"},
        {".wasm", "application/wasm"},
        {".pdf", "application/pdf"},
        {".woff", "font/woff"},
        {".woff2", "font/woff2"},
    };

    size_t dot_pos = file_path.rfind('.');
    if(dot_pos == std::string::npos){
        return "application/octet-stream";
    }

    std::string file_ext = file_path.substr(dot_pos);
    for (char& c : file_ext) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }

    auto it = mimeTypes.find(file_ext);
    if(it != mimeTypes.end()){
        return it->second;
    }
    return "application/octet-stream";
}
