#pragma once
#include <string>
#include "./http_types.hpp"

Response serve_file(const Request& req, const std::string& root_dir = "public");
