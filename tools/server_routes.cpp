#include "server_routes.hpp"

#include <charconv>
#include <memory>

#include "metrics.hpp"

namespace socgw {

extern const char* const kUiHtml;  // tools/ui/index.html, embedded at build time

namespace {

void error(httplib::Response& res, int status, const std::string& message) {
    res.status = status;
    res.set_content(nlohmann::json{{"error", message}}.dump(), "application/json");
}

bool parse_int(const std::string& s, int& out) {
    const auto* end = s.data() + s.size();
    auto [p, ec] = std::from_chars(s.data(), end, out);
    return ec == std::errc() && p == end;
}

}  // namespace

std::optional<ServerArgs> parse_server_args(int argc, const char* const* argv, std::string& err) {
    ServerArgs a;
    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];
        if (i + 1 >= argc) {
            err = "missing value for " + flag;
            return std::nullopt;
        }
        const std::string value = argv[++i];
        if (flag == "--log") a.log = value;
        else if (flag == "--llm") a.llm = value;
        else if (flag == "--host") a.host = value;
        else if (flag == "--port") {
            if (!parse_int(value, a.port) || a.port < 1 || a.port > 65535) {
                err = "bad --port " + value;
                return std::nullopt;
            }
        } else {
            err = "unknown option " + flag;
            return std::nullopt;
        }
    }
    if (a.log.empty()) {
        err = "--log is required";
        return std::nullopt;
    }
    return a;
}

void add_routes(httplib::Server& server, Llm& llm, const Index& idx, const AskOptions& opt) {
    auto metrics = std::make_shared<Metrics>();  // shared by the routes, lives as long as they do

    server.Get("/", [](const httplib::Request&, httplib::Response& res) {
        res.set_content(kUiHtml, "text/html; charset=utf-8");
    });

    server.Get("/metrics", [&idx, metrics](const httplib::Request&, httplib::Response& res) {
        res.set_content(metrics->render(idx.size()), "text/plain; version=0.0.4");
    });

    server.Get("/health", [&](const httplib::Request&, httplib::Response& res) {
        res.set_content(nlohmann::json{{"ok", true}, {"events", idx.size()}, {"llm", llm.healthy()}}.dump(),
                        "application/json");
    });

    // opt is copied: callers may pass a temporary, and the route outlives this call
    server.Post("/ask", [&llm, &idx, opt, metrics](const httplib::Request& req, httplib::Response& res) {
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (const nlohmann::json::exception&) {
            return error(res, 400, "the body must be JSON");
        }
        if (!body.is_object() || !body.contains("question") || !body["question"].is_string() ||
            body["question"].get<std::string>().empty())
            return error(res, 400, "\"question\" must be a non-empty string");
        const std::string mode_text = body.value("mode", std::string("retrieve"));
        const auto mode = parse_mode(mode_text);
        if (!mode) return error(res, 400, "\"mode\" must be retrieve or stuff");
        try {
            const auto result = ask(llm, idx, body["question"].get<std::string>(), *mode, opt);
            if (result.error) {
                // llama-server failed: 504 on a timeout, else 502, with the stages that did finish
                metrics->record_error(result.error->kind);
                res.status = result.error->kind == LlmError::Kind::timeout ? 504 : 502;
                res.set_content(nlohmann::json{{"error", result.error->message},
                                               {"stage", result.error->stage},
                                               {"partial", to_json(result, idx)}}.dump(),
                                "application/json");
                return;
            }
            metrics->record(result);
            res.set_content(to_json(result, idx).dump(), "application/json");
        } catch (const std::exception& e) {
            error(res, 500, e.what());
        }
    });

    server.Get(R"(/events/(\d+))", [&](const httplib::Request& req, httplib::Response& res) {
        int id = -1;
        if (!parse_int(req.matches[1].str(), id) || id < 0 || static_cast<size_t>(id) >= idx.size())
            return error(res, 404, "no event " + req.matches[1].str());
        const Event& e = idx.event(static_cast<uint32_t>(id));
        nlohmann::json fields = nlohmann::json::array();
        for (const auto& [k, v] : e.fields) fields.push_back({k, v});
        res.set_content(
            nlohmann::json{{"id", e.id}, {"line_no", e.line_no}, {"raw", e.raw}, {"fields", fields}}.dump(),
            "application/json");
    });
}

}  // namespace socgw
