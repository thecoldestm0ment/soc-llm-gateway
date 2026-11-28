#pragma once
// A local HTTP server for tests (127.0.0.1, a free port), run on its own thread.

#include <chrono>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

#include <cpp-httplib/httplib.h>

namespace fx {

class HttpFake {
public:
    explicit HttpFake(const std::function<void(httplib::Server&)>& setup) {
        setup(server_);
        port_ = server_.bind_to_any_port("127.0.0.1");
        thread_ = std::thread([this] { server_.listen_after_bind(); });
        server_.wait_until_ready();
    }
    ~HttpFake() {
        server_.stop();
        if (thread_.joinable()) thread_.join();
    }
    HttpFake(const HttpFake&) = delete;
    HttpFake& operator=(const HttpFake&) = delete;

    int port() const { return port_; }
    std::string url() const { return "http://127.0.0.1:" + std::to_string(port_); }

private:
    httplib::Server server_;
    int port_ = 0;
    std::thread thread_;
};

// A port nothing listens on (tcpmux, privileged and unused on these machines).
inline int closed_port() { return 1; }

}  // namespace fx
