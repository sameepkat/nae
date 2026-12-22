# C++ HTTP Server

A simple, lightweight HTTP/1.1 static file server built from scratch in C++20.

## Description

This project is a lightweight HTTP/1.1 server implementation in C++ designed for learning network programming and the HTTP protocol. It serves static files from any configured directory with non-blocking I/O using `poll()`.

## Features

*   Handles `GET` and `HEAD` requests (returns `405 Method Not Allowed` for other methods)
*   Configurable root directory, port, and bind address via CLI flags
*   Automatic `index.html` resolution and HTML directory listing for subdirectories
*   Path traversal protection (including after URL percent-decoding)
*   Query string stripping and URL decoding (e.g., `/app.js?v=1`, `/my%20file.html`)
*   `Cache-Control` and `ETag` headers with `304 Not Modified` support
*   Non-blocking I/O with `poll()` and per-client `POLLOUT` write buffering for large files
*   Graceful shutdown on `SIGINT` and `SIGTERM`
*   Built-in `/health` JSON endpoint

## Getting Started

### Prerequisites

*   A C++ compiler that supports C++20 (e.g., `clang++` or `g++`)
*   `make`

### Building and Running

1.  **Build the server:**
    ```bash
    make
    ```
    This creates the `server` executable in the repository root.

2.  **Run the server:**
    ```bash
    ./server                       # serves ./public on 0.0.0.0:8080
    ./server -d ./dist -p 3000     # serves ./dist on 0.0.0.0:3000
    ./server ./dist -b 127.0.0.1   # positional dir, bound to localhost
    ```

### CLI Options

```
Usage: ./server [options] [directory]
Options:
  -d, --dir <path>    Directory to serve static files from (default: public)
  -p, --port <port>   Port to listen on (default: 8080)
  -b, --bind <addr>   IPv4 address to bind to (default: 0.0.0.0)
      --host <addr>   Alias for --bind
  -h, --help          Show this help message
```

## Usage

Once the server is running:

*   **Root:** `http://localhost:8080/` - Serves `index.html` if present, otherwise a directory listing.
*   **Health Check:** `http://localhost:8080/health` - Returns `{"health": "ok"}`.
*   **Static Files:** `http://localhost:8080/styles.css` - Serves files from the configured directory with proper MIME types and caching headers.
*   **Not Found:** `http://localhost:8080/foo` - Returns `404 Not Found`.

## Project Structure

```
.
├── Makefile
├── include
│   ├── file_server.hpp
│   ├── files_util.hpp
│   ├── http_types.hpp
│   ├── http_utils.hpp
│   ├── request_handler.hpp
│   └── route_handler.hpp
├── public
│   ├── index.html
│   └── styles.css
├── src
│   ├── file_server.cpp
│   ├── http_utils.cpp
│   ├── request_handler.cpp
│   ├── route_handler.cpp
│   └── server.cpp
└── utils
    └── files_util.cpp
```

### Key Files

*   `src/server.cpp`: CLI parsing, socket setup, `poll()` event loop, write buffering, and signal handling.
*   `src/route_handler.cpp`: Method handling (`GET`/`HEAD`/`405`) and dispatch to `/health` or the static file server.
*   `src/file_server.cpp`: Query stripping, URL decoding, path traversal guard, directory listing, `ETag`/`Cache-Control`, and file serving.
*   `src/request_handler.cpp`: Built-in handlers (`/`, `/health`, `404`).
*   `utils/files_util.cpp`: File existence, binary read, and MIME type detection.
*   `include/http_types.hpp`: `Request` and `Response` structs.
*   `public/`: Default static files directory.
*   `Makefile`: Incremental C++20 build configuration.
