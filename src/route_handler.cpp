#include "../include/route_handler.hpp"
#include "../include/request_handler.hpp"
#include "../include/file_server.hpp"
#include <functional>
#include <unordered_map>

using RouteHandler = std::function<Response(const Request& )>;

std::unordered_map<std::string, RouteHandler> get_routes = {
    {"/health", handle_health}
};

Response route_handler(const Request& req, const std::string& root_dir){
    bool is_head = (req.method == "HEAD");
    if (req.method != "GET" && !is_head) {
        std::string body = "Method Not Allowed";
        return Response{
            "HTTP/1.1",
            405,
            "Method Not Allowed",
            {
                {"Allow", {"GET, HEAD"}},
                {"Content-Type", {"text/plain; charset=utf-8"}},
                {"Content-Length", {std::to_string(body.size())}}
            },
            body
        };
    }

    Response response;
    auto it = get_routes.find(req.path);
    if (it != get_routes.end()) {
        response = it->second(req);
    } else {
        response = serve_file(req, root_dir);
    }

    if (is_head) {
        response.body.clear();
    }
    return response;
}
