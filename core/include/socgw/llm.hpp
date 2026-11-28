#pragma once
// The LLM behind the gateway: llama.cpp's llama-server (OpenAI-compatible chat endpoint).
// Everything that calls a model goes through `Llm`, so tests can swap in a fake.

#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace socgw {

struct ChatMessage {
    std::string role;  // "system" | "user" | "assistant"
    std::string content;
};

struct ChatRequest {
    std::vector<ChatMessage> messages;
    std::optional<nlohmann::json> json_schema;  // constrains the output (response_format)
    int max_tokens = 256;
    std::chrono::milliseconds timeout{120000};  // read/write timeout of this call
};

struct ChatResult {
    std::string content;
    std::string finish_reason;                     // "stop", "length" (hit max_tokens), ...; "" if absent
    int prompt_tokens = 0, completion_tokens = 0;  // usage, 0 if the server omits it
    double prompt_ms = 0, predicted_ms = 0;        // llama-server timings, 0 if absent
    double wall_ms = 0;                            // measured by the client
};

class LlmError : public std::runtime_error {
public:
    enum class Kind {
        connect,       // refused, unreachable, or the connection dropped
        timeout,       // no answer within the request's timeout
        http_status,   // the server answered with a non-200 status
        bad_response,  // 200 but not the expected JSON
    };
    LlmError(Kind kind, const std::string& what, int status = 0)
        : std::runtime_error(what), kind(kind), status(status) {}
    Kind kind;
    int status;  // the HTTP status for http_status
};

std::string_view to_string(LlmError::Kind kind);  // "connect", "timeout", "http_status", "bad_response"

class Llm {
public:
    virtual ~Llm() = default;
    // Throws LlmError.
    virtual ChatResult chat(const ChatRequest& request) = 0;
    virtual bool healthy() = 0;
};

// POST <base_url>/v1/chat/completions with temperature 0 and cache_prompt false (llama-server
// documents that prompt caching can make results nondeterministic), the schema as
// response_format {"type": "json_schema", "schema": ...}. GET <base_url>/health.
class HttpLlm final : public Llm {
public:
    explicit HttpLlm(std::string base_url);  // e.g. "http://127.0.0.1:8090"
    ChatResult chat(const ChatRequest& request) override;
    bool healthy() override;

private:
    std::string base_url_;
};

}  // namespace socgw
