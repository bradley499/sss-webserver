# SSS Webserver

A simple, easy-to-use embedded HTTP and HTTPS webserver that determines file MIME types and serves a directory. The server runs on a background thread and lives for as long as it remains in scope.

## Prerequisites
This project requires certain packages to be installed onto the system during the build process. But most are not required during runtime. To see the full list of packages required for building the executable/library, please see the contents of the file [DEPENDENCIES](DEPENDENCIES).

## Usage

### CLI

```bash
# HTTP
sss-webserver /path/to/directory

# HTTPS
sss-webserver -c cert.pem -k key.pem /path/to/directory
```

### C++

```cpp
#include <sss/webserver/webserver.hpp>

// HTTP (default port 8080 on 127.0.0.1)
sss::webserver::Webserver server("/path/to/directory");

// HTTP with custom port and host
sss::webserver::Webserver server("/path/to/directory", 8080, "127.0.0.1");

// HTTPS
sss::webserver::Webserver secure_server("/path/to/directory", 8443, "127.0.0.1", "cert.pem", "key.pem");

// Custom fallback endpoints (files on disk always take priority over callbacks)
std::vector<sss::webserver::Endpoint> endpoints = {
    {"/example/1", "application/json", json_callback},
    {"/example/2", "text/plain", text_callback},
};
sss::webserver::Webserver server("/path/to/directory", endpoints, 8080, "127.0.0.1");
```

### Notice
This library is a lightweight, embedded static file server for: local, internal, or controlled network environments. It is not a general-purpose, public-facing internet web server; if you need external access, use external systems to protect against resource and attack vectors.
