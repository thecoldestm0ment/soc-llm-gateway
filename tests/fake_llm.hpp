#pragma once
// A scripted Llm: returns the queued replies in order and records every request.

#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "socgw/llm.hpp"

namespace fx {

class FakeLlm final : public socgw::Llm {
public:
    explicit FakeLlm(std::vector<std::string> replies = {}) : replies_(replies.begin(), replies.end()) {}

    socgw::ChatResult chat(const socgw::ChatRequest& request) override {
        std::lock_guard lock(m_);
        requests.push_back(request);
        if (fail) throw socgw::LlmError(*fail, "fake llm failure");
        if (replies_.empty()) throw socgw::LlmError(socgw::LlmError::Kind::bad_response, "fake llm: no reply queued");
        socgw::ChatResult r;
        r.content = replies_.front();
        replies_.pop_front();
        r.finish_reason = finish_reason;
        r.prompt_tokens = 100;
        r.completion_tokens = 10;
        r.wall_ms = 1.0;
        return r;
    }
    bool healthy() override { return !fail; }

    std::vector<socgw::ChatRequest> requests;
    std::optional<socgw::LlmError::Kind> fail;
    std::string finish_reason = "stop";

private:
    std::mutex m_;
    std::deque<std::string> replies_;
};

}  // namespace fx
