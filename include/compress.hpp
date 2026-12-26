#pragma once
#include <string>
#include "./http_types.hpp"

// Compresses resp.body using Brotli (if accepted) or Gzip (if accepted)
// when Content-Type is compressible and body size >= 256 bytes.
// Updates Content-Encoding, Vary, and Content-Length in place.
void apply_compression(const Request& req, Response& resp);
