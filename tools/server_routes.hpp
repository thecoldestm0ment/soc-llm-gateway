#pragma once
// socgw-server: the HTTP API over one indexed log.
//   GET  /health        {"ok": true, "events": N, "llm": bool}
//   POST /ask           {"question": str, "mode": "retrieve" | "stuff"} -> to_json(AskResult)
//   GET  /events/<id>   {"id", "line_no", "raw", "fields": [[name, value], ...]}
// Errors are {"error": str}: 400 bad request, 404 unknown event, 502 llama-server failed,
// 504 llama-server timed out, 500 anything else.

#include <optional>
#include <string>

#include <cpp-httplib/httplib.h>

#include "socgw/gateway.hpp"

namespace socgw {

struct ServerArgs {
    std::string log;                              // one log line per line (Sysmon "Name=value ..." lines)
    std::string llm = "http://127.0.0.1:8090";    // llama-server
    std::string host = "127.0.0.1";               // localhost only unless asked: no auth on this API
    int port = 8100;
};

// --log PATH (required) [--llm URL] [--host H] [--port N]; nullopt and `error` on bad input.
std::optional<ServerArgs> parse_server_args(int argc, const char* const* argv, std::string& error);

// `llm` and `idx` must outlive the server; `opt` is copied.
void add_routes(httplib::Server& server, Llm& llm, const Index& idx, const AskOptions& opt);

}  // namespace socgw
