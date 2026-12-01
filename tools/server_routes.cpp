#include "server_routes.hpp"

#include <charconv>
#include <fstream>
#include <memory>
#include <stdexcept>

#include "metrics.hpp"
#include "socgw/investigate.hpp"
#include "socgw/report.hpp"
#include "socgw/sysmon_line.hpp"

namespace socgw {

extern const char* const kUiHtml;      // tools/ui/index.html, embedded at build time
extern const char* const kReportHtml;  // tools/ui/report.html

namespace {

// A time as the report form sends it back (parse_time reads both forms).
std::string input_time(const LogTime& t) {
    static constexpr const char* months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                             "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    if (t.year != 0) return short_time(t);
    return std::string(months[t.month - 1]) + " " + std::to_string(t.day) + short_time(t).substr(5);
}

// The first and last event time of the log ("" if no event has one).
std::pair<std::string, std::string> time_span(const Index& idx) {
    std::optional<LogTime> first, last;
    for (uint32_t id = 0; id < idx.size(); ++id) {
        const auto& t = idx.time(id);
        if (!t) continue;
        if (!first || compare(*t, *first) < 0) first = t;
        if (!last || compare(*t, *last) > 0) last = t;
    }
    if (!first) return {"", ""};
    return {input_time(*first), input_time(*last)};
}

std::string dump(const nlohmann::json& j) {  // log text may hold bytes that are not UTF-8
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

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

std::vector<Event> read_log(const std::string& path, size_t& from_fields) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("cannot read " + path);
    const bool structured = path.ends_with(".jsonl");
    std::vector<Event> events;
    from_fields = 0;
    std::string line;
    for (uint32_t i = 0; std::getline(in, line); ++i) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!structured) {
            events.push_back(make_event(i, i, line));
            continue;
        }
        try {
            const auto j = nlohmann::json::parse(line);
            std::string raw = j.at("raw").get<std::string>();
            const auto f = j.find("fields");
            if (f != j.end() && f->is_array()) {
                Fields fs;
                for (const auto& p : *f) fs.emplace_back(p.at(0).get<std::string>(), p.at(1).get<std::string>());
                events.push_back(make_event_from_sysmon(i, i, std::move(raw), fs));
                ++from_fields;
            } else {
                events.push_back(make_event(i, i, std::move(raw)));
            }
        } catch (const nlohmann::json::exception& e) {
            throw std::runtime_error(path + " line " + std::to_string(i + 1) + ": " + e.what());
        }
    }
    return events;
}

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

    const auto span = std::make_shared<std::pair<std::string, std::string>>(time_span(idx));  // indexed once
    server.Get("/health", [&llm, &idx, span](const httplib::Request&, httplib::Response& res) {
        res.set_content(nlohmann::json{{"ok", true}, {"events", idx.size()}, {"llm", llm.healthy()},
                                       {"first", span->first}, {"last", span->second}}
                            .dump(),
                        "application/json");
    });

    server.Get("/report", [](const httplib::Request&, httplib::Response& res) {
        res.set_content(kReportHtml, "text/html; charset=utf-8");
    });

    // {"from", "to", "host"?, "user"?, "summary"? (default true)} -> {"report", "summary" | null}
    server.Post("/report", [&llm, &idx, opt](const httplib::Request& req, httplib::Response& res) {
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (const nlohmann::json::exception&) {
            return error(res, 400, "the body must be JSON");
        }
        if (!body.is_object()) return error(res, 400, "the body must be a JSON object");
        auto text = [&](const char* key, bool required, std::string& out) {
            const auto it = body.find(key);
            if (it == body.end() || it->is_null()) return !required;
            if (!it->is_string() || (required && it->get<std::string>().empty())) return false;
            out = it->get<std::string>();
            return true;
        };
        ReportScope scope;
        if (!text("from", true, scope.from) || !text("to", true, scope.to))
            return error(res, 400, "\"from\" and \"to\" must be non-empty strings");
        if (!text("host", false, scope.host) || !text("user", false, scope.user))
            return error(res, 400, "\"host\" and \"user\" must be strings");
        const auto s = body.find("summary");
        if (s != body.end() && !s->is_boolean()) return error(res, 400, "\"summary\" must be true or false");
        try {
            const Report report = build_report(idx, scope);
            nlohmann::json out = {{"report", to_json(report)}, {"summary", nullptr}};
            if (s == body.end() || s->get<bool>()) {
                SummaryOptions so;
                so.max_context_chars = opt.max_context_chars;
                so.timeout = opt.reason_timeout;
                out["summary"] = to_json(summarize_report(llm, idx, report, so));
            }
            res.set_content(dump(out), "application/json");
        } catch (const QueryError& e) {
            error(res, 400, e.what());
        } catch (const std::exception& e) {
            error(res, 500, e.what());
        }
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

    // {"goal", "from"?, "to"?, "max_steps"? (1-8), "playbook"? ("auth")} -> to_json(Investigation)
    server.Post("/investigate", [&llm, &idx, opt](const httplib::Request& req, httplib::Response& res) {
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (const nlohmann::json::exception&) {
            return error(res, 400, "the body must be JSON");
        }
        if (!body.is_object() || !body.contains("goal") || !body["goal"].is_string() ||
            body["goal"].get<std::string>().empty())
            return error(res, 400, "\"goal\" must be a non-empty string");
        InvestigateOptions io;
        io.summary.max_context_chars = opt.max_context_chars;
        io.summary.timeout = opt.reason_timeout;
        io.timeout = opt.plan_timeout;
        const auto from = body.find("from"), to = body.find("to");
        const bool has_from = from != body.end() && !from->is_null(), has_to = to != body.end() && !to->is_null();
        if (has_from || has_to) {
            if (!has_from || !has_to || !from->is_string() || !to->is_string())
                return error(res, 400, "\"from\" and \"to\" go together, as strings");
            io.window = TimeRange{from->get<std::string>(), to->get<std::string>()};
            try {
                read_time_range(*io.window);
            } catch (const QueryError& e) {
                return error(res, 400, e.what());
            }
        }
        if (const auto m = body.find("max_steps"); m != body.end()) {
            if (!m->is_number_integer() || m->get<int>() < 1 || m->get<int>() > 8)
                return error(res, 400, "\"max_steps\" must be 1-8");
            io.max_steps = m->get<int>();
        }
        std::string playbook;
        if (const auto p = body.find("playbook"); p != body.end() && !p->is_null()) {
            if (!p->is_string() || p->get<std::string>() != "auth") return error(res, 400, "\"playbook\" must be \"auth\"");
            playbook = "auth";
        }
        try {
            const auto goal = body["goal"].get<std::string>();
            const auto inv = playbook.empty() ? investigate(llm, idx, goal, io)
                                              : run_playbook(llm, idx, goal, playbook, auth_playbook(), io);
            res.set_content(dump(to_json(inv)), "application/json");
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
