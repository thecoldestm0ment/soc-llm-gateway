#pragma once
// socgw-server: the HTTP API over one indexed log.
//   GET  /health        {"ok": true, "events": N, "llm": bool, "first", "last"} (the log's time span)
//   POST /ask           {"question": str, "mode": "retrieve" | "stuff"} -> to_json(AskResult)
//   POST /report        {"from", "to", "host"?, "user"?, "summary"?} -> {"report", "summary" | null}
//                       (400 for a time it cannot read; an LLM failure is in summary.error)
//   POST /investigate   {"goal", "from"?, "to"?, "max_steps"?, "playbook"?} -> to_json(Investigation)
//                       (the LLM picks each tool call; "playbook": "auth" runs the fixed calls)
//   GET  /events/<id>   {"id", "line_no", "raw", "fields": [[name, value], ...]}
//   GET  /, GET /report the question page and the report page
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

// The events of a log file, one per line. *.jsonl: {"raw": line, "fields": [[name, value], ...] |
// null} per line (tools/render_sysmon.py, tools/make_demo_log.py), Sysmon field boundaries kept;
// any other file: plain lines, fields inferred from the text. `from_fields` counts the events
// built from given fields. Throws std::runtime_error if the file cannot be read or a JSON line is bad.
std::vector<Event> read_log(const std::string& path, size_t& from_fields);

// `llm` and `idx` must outlive the server; `opt` is copied.
void add_routes(httplib::Server& server, Llm& llm, const Index& idx, const AskOptions& opt);

}  // namespace socgw
