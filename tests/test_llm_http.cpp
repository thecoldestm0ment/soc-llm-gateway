#include <doctest/doctest.h>

#include <chrono>
#include <mutex>
#include <thread>

#include "http_fake.hpp"
#include "socgw/llm.hpp"

using namespace socgw;
using namespace std::chrono_literals;

namespace {
const char* kReply =
    R"({"choices":[{"message":{"content":"{\"a\":1}"}}],)"
    R"("usage":{"prompt_tokens":10,"completion_tokens":3},"timings":{"prompt_ms":5.5,"predicted_ms":7.0}})";

ChatRequest request(std::chrono::milliseconds timeout = 2000ms) {
    ChatRequest r;
    r.messages = {{"system", "s"}, {"user", "q"}};
    r.json_schema = nlohmann::json{{"type", "object"}};
    r.max_tokens = 64;
    r.timeout = timeout;
    return r;
}
}  // namespace

TEST_CASE("sends_schema_and_parses_content") {
    std::mutex m;
    nlohmann::json last;
    fx::HttpFake fake([&](httplib::Server& s) {
        s.Post("/v1/chat/completions", [&](const httplib::Request& req, httplib::Response& res) {
            std::lock_guard lock(m);
            last = nlohmann::json::parse(req.body);
            res.set_content(kReply, "application/json");
        });
    });
    HttpLlm llm(fake.url());
    auto r = llm.chat(request());
    CHECK(r.content == R"({"a":1})");
    CHECK(r.prompt_tokens == 10);
    CHECK(r.completion_tokens == 3);
    CHECK(r.prompt_ms == 5.5);
    CHECK(r.predicted_ms == 7.0);
    CHECK(r.wall_ms > 0);
    std::lock_guard lock(m);
    CHECK(last["response_format"]["type"] == "json_schema");
    CHECK(last["response_format"]["schema"] == nlohmann::json{{"type", "object"}});
    CHECK(last["cache_prompt"] == false);
    CHECK(last["temperature"] == 0);
    CHECK(last["max_tokens"] == 64);
    CHECK(last["messages"].size() == 2);
    CHECK(last["messages"][1]["content"] == "q");
}

TEST_CASE("no_schema_means_no_response_format") {
    std::mutex m;
    nlohmann::json last;
    fx::HttpFake fake([&](httplib::Server& s) {
        s.Post("/v1/chat/completions", [&](const httplib::Request& req, httplib::Response& res) {
            std::lock_guard lock(m);
            last = nlohmann::json::parse(req.body);
            res.set_content(kReply, "application/json");
        });
    });
    auto req = request();
    req.json_schema.reset();
    HttpLlm(fake.url()).chat(req);
    std::lock_guard lock(m);
    CHECK_FALSE(last.contains("response_format"));
}

TEST_CASE("finish_reason_is_read") {
    fx::HttpFake fake([](httplib::Server& s) {
        s.Post("/v1/chat/completions", [](const httplib::Request&, httplib::Response& res) {
            res.set_content(R"({"choices":[{"message":{"content":"{\"answer\":"},"finish_reason":"length"}]})",
                            "application/json");
        });
    });
    auto r = HttpLlm(fake.url()).chat(request());
    CHECK(r.finish_reason == "length");
    CHECK(r.prompt_tokens == 0);  // no usage block
}

TEST_CASE("http_500_is_http_status") {
    fx::HttpFake fake([](httplib::Server& s) {
        s.Post("/v1/chat/completions", [](const httplib::Request&, httplib::Response& res) {
            res.status = 500;
            res.set_content("boom", "text/plain");
        });
    });
    try {
        HttpLlm(fake.url()).chat(request());
        FAIL("no exception");
    } catch (const LlmError& e) {
        CHECK(e.kind == LlmError::Kind::http_status);
        CHECK(e.status == 500);
    }
}

TEST_CASE("timeout_is_reported") {
    fx::HttpFake fake([](httplib::Server& s) {
        s.Post("/v1/chat/completions", [](const httplib::Request&, httplib::Response& res) {
            std::this_thread::sleep_for(1500ms);
            res.set_content(kReply, "application/json");
        });
    });
    const auto t0 = std::chrono::steady_clock::now();
    try {
        HttpLlm(fake.url()).chat(request(200ms));
        FAIL("no exception");
    } catch (const LlmError& e) {
        CHECK(e.kind == LlmError::Kind::timeout);
    }
    CHECK(std::chrono::steady_clock::now() - t0 < 1400ms);
}

TEST_CASE("connection_refused_is_connect") {
    HttpLlm llm("http://127.0.0.1:" + std::to_string(fx::closed_port()));
    try {
        llm.chat(request());
        FAIL("no exception");
    } catch (const LlmError& e) {
        CHECK(e.kind == LlmError::Kind::connect);
    }
    CHECK_FALSE(llm.healthy());
}

TEST_CASE("missing_choices_is_bad_response") {
    fx::HttpFake fake([](httplib::Server& s) {
        s.Post("/v1/chat/completions",
               [](const httplib::Request&, httplib::Response& res) { res.set_content("{}", "application/json"); });
        s.Get("/health", [](const httplib::Request&, httplib::Response& res) { res.set_content("{}", "application/json"); });
    });
    HttpLlm llm(fake.url());
    CHECK(llm.healthy());
    try {
        llm.chat(request());
        FAIL("no exception");
    } catch (const LlmError& e) {
        CHECK(e.kind == LlmError::Kind::bad_response);
    }
}
