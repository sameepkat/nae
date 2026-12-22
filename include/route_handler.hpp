#pragma once
#include <string>
#include "../include/http_types.hpp"

Response route_handler(const Request& req, const std::string& root_dir = "public");
