#include <doctest/doctest.h>

#include "fake_llm.hpp"
#include "fixtures.hpp"
#include "http_fake.hpp"
#include "server_routes.hpp"
#include "socgw/sysmon_line.hpp"

using namespace socgw;
using nlohmann::json;

namespace {
Index index_of(const std::vector<std::string>& lines) {
    std::vector<Event> events;
    for (uint32_t i = 0; i < lines.size(); ++i) events.push_back(make_event(i, i, lines[i]));
    return Index::build(std::move(events));
}

std::string query_a() {
    return json{{"filters",
                 {{{"field", "process.executable"}, {"op", "eq"}, {"values", {fx::CMD}}},
                  {{"field", "process.pid"}, {"op", "eq"}, {"values", {"4242"}}},
                  {{"field", "event.code"}, {"op", "eq"}, {"values", {"1"}}}}},
                {"answer_field", "process.hash.sha256"},
                {"limit", 5}}
        .dump();
}

std::string answer_a() { return json{{"answer", fx::SHA256_A}, {"evidence", {1}}, {"not_found", false}}.dump(); }

httplib::Result post_ask(const fx::HttpFake& srv, const std::string& body) {
    httplib::Client c(srv.url());
    return c.Post("/ask", body, "application/json");
}
}  // namespace

TEST_CASE("ask_returns_json") {
    auto idx = index_of(fx::doc_lines());
    fx::FakeLlm llm({query_a(), answer_a()});
    fx::HttpFake srv([&](httplib::Server& s) { add_routes(s, llm, idx, AskOptions{}); });
    auto res = post_ask(srv, R"({"question":"SHA256 of cmd.exe pid 4242?"})");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = json::parse(res->body);
    CHECK(j["verdict"] == "verified");
    CHECK(j["mode"] == "retrieve");
}

TEST_CASE("bad_requests_give_400") {
    auto idx = index_of(fx::doc_lines());
    fx::FakeLlm llm;
    fx::HttpFake srv([&](httplib::Server& s) { add_routes(s, llm, idx, AskOptions{}); });
    for (const char* body : {"{not json", R"({"question":""})", R"({"question":"q","mode":"x"})", R"(["q"])"}) {
        auto res = post_ask(srv, body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(json::parse(res->body).contains("error"));
    }
    CHECK(llm.requests.empty());
}

TEST_CASE("llm_down_gives_502") {
    auto idx = index_of(fx::doc_lines());
    fx::FakeLlm llm;
    llm.fail = LlmError::Kind::connect;
    fx::HttpFake srv([&](httplib::Server& s) { add_routes(s, llm, idx, AskOptions{}); });
    auto res = post_ask(srv, R"({"question":"q"})");
    REQUIRE(res);
    CHECK(res->status == 502);
}

TEST_CASE("llm_timeout_gives_504") {
    auto idx = index_of(fx::doc_lines());
    fx::FakeLlm llm;
    llm.fail = LlmError::Kind::timeout;
    fx::HttpFake srv([&](httplib::Server& s) { add_routes(s, llm, idx, AskOptions{}); });
    auto res = post_ask(srv, R"({"question":"q","mode":"stuff"})");
    REQUIRE(res);
    CHECK(res->status == 504);
}

TEST_CASE("events_and_health") {
    auto idx = index_of(fx::doc_lines());
    fx::FakeLlm llm;
    fx::HttpFake srv([&](httplib::Server& s) { add_routes(s, llm, idx, AskOptions{}); });
    httplib::Client c(srv.url());
    auto e = c.Get("/events/3");
    REQUIRE(e);
    CHECK(e->status == 200);
    CHECK(json::parse(e->body)["raw"] == fx::line_net());
    auto missing = c.Get("/events/999");
    REQUIRE(missing);
    CHECK(missing->status == 404);
    auto h = c.Get("/health");
    REQUIRE(h);
    CHECK(json::parse(h->body)["events"] == 4);
    CHECK(json::parse(h->body)["llm"] == true);
}

TEST_CASE("server_binds_localhost_by_default") {
    std::string err;
    const char* argv[] = {"socgw-server", "--log", "x.txt"};
    auto a = parse_server_args(3, argv, err);
    REQUIRE(a);
    CHECK(a->host == "127.0.0.1");
    CHECK(a->port == 8100);
    CHECK(a->llm == "http://127.0.0.1:8090");

    const char* no_log[] = {"socgw-server", "--port", "9000"};
    CHECK_FALSE(parse_server_args(3, no_log, err));
    CHECK(err.find("--log") != std::string::npos);
    const char* bad_port[] = {"socgw-server", "--log", "x", "--port", "99999"};
    CHECK_FALSE(parse_server_args(5, bad_port, err));
    const char* unknown[] = {"socgw-server", "--log", "x", "--auth", "none"};
    CHECK_FALSE(parse_server_args(5, unknown, err));
}
