#include "socgw/llm.hpp"

#include <cpp-httplib/httplib.h>

namespace socgw {

namespace {

using Clock = std::chrono::steady_clock;

void set_timeouts(httplib::Client& cli, std::chrono::milliseconds timeout) {
    const auto sec = static_cast<time_t>(timeout.count() / 1000);
    const auto usec = static_cast<time_t>((timeout.count() % 1000) * 1000);
    cli.set_connection_timeout(2, 0);
    cli.set_read_timeout(sec, usec);
    cli.set_write_timeout(sec, usec);
}

LlmError::Kind kind_of(httplib::Error e) {
    switch (e) {
        case httplib::Error::Read:
        case httplib::Error::Timeout:
            return LlmError::Kind::timeout;
        default:
            return LlmError::Kind::connect;
    }
}

}  // namespace

std::string_view to_string(LlmError::Kind kind) {
    switch (kind) {
        case LlmError::Kind::connect: return "connect";
        case LlmError::Kind::timeout: return "timeout";
        case LlmError::Kind::http_status: return "http_status";
        case LlmError::Kind::bad_response: return "bad_response";
    }
    return "?";
}

HttpLlm::HttpLlm(std::string base_url) : base_url_(std::move(base_url)) {}

ChatResult HttpLlm::chat(const ChatRequest& request) {
    nlohmann::json body = {{"messages", nlohmann::json::array()},
                           {"temperature", 0},
                           {"cache_prompt", false},
                           {"max_tokens", request.max_tokens}};
    for (const auto& m : request.messages) body["messages"].push_back({{"role", m.role}, {"content", m.content}});
    if (request.json_schema) body["response_format"] = {{"type", "json_schema"}, {"schema", *request.json_schema}};

    httplib::Client cli(base_url_);
    set_timeouts(cli, request.timeout);
    const auto t0 = Clock::now();
    auto res = cli.Post("/v1/chat/completions", body.dump(), "application/json");
    const double wall_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
    if (!res) {
        throw LlmError(kind_of(res.error()), "llama-server " + base_url_ + ": " + httplib::to_string(res.error()));
    }
    if (res->status != 200) {
        throw LlmError(LlmError::Kind::http_status,
                       "llama-server answered HTTP " + std::to_string(res->status) + ": " + res->body.substr(0, 300),
                       res->status);
    }

    ChatResult out;
    out.wall_ms = wall_ms;
    try {
        const auto j = nlohmann::json::parse(res->body);
        const auto& choice = j.at("choices").at(0);
        out.content = choice.at("message").at("content").get<std::string>();
        if (const auto f = choice.find("finish_reason"); f != choice.end() && f->is_string())
            out.finish_reason = f->get<std::string>();
        if (const auto u = j.find("usage"); u != j.end() && u->is_object()) {
            out.prompt_tokens = u->value("prompt_tokens", 0);
            out.completion_tokens = u->value("completion_tokens", 0);
        }
        if (const auto t = j.find("timings"); t != j.end() && t->is_object()) {
            out.prompt_ms = t->value("prompt_ms", 0.0);
            out.predicted_ms = t->value("predicted_ms", 0.0);
        }
    } catch (const nlohmann::json::exception& e) {
        throw LlmError(LlmError::Kind::bad_response, std::string("unexpected llama-server response: ") + e.what());
    }
    return out;
}

bool HttpLlm::healthy() {
    httplib::Client cli(base_url_);
    set_timeouts(cli, std::chrono::milliseconds(2000));
    auto res = cli.Get("/health");
    return res && res->status == 200;
}

}  // namespace socgw
