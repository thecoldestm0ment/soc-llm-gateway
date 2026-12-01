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
    // the log's time span, written so that the report form can send it back
    CHECK(json::parse(h->body)["first"] == "2019-03-12 11:00:00");
    CHECK(json::parse(h->body)["last"] == "2019-03-12 11:00:06");
}

namespace {
httplib::Result post_report(const fx::HttpFake& srv, const json& body) {
    httplib::Client c(srv.url());
    return c.Post("/report", body.dump(), "application/json");
}
}  // namespace

TEST_CASE("report_route_returns_tables_and_summary") {
    auto idx = index_of(fx::doc_lines());  // two process creations, a DLL load, a connection
    fx::FakeLlm llm({json{{"facts", {{{"text", "powershell.exe connected to 192.168.1.1."}, {"rows", {3}}, {"count", 1}}}},
                          {"hypotheses", json::array()},
                          {"unknowns", json::array()}}
                         .dump()});
    fx::HttpFake srv([&](httplib::Server& s) { add_routes(s, llm, idx, AskOptions{}); });
    auto res = post_report(srv, {{"from", "2019-03-12"}, {"to", "2019-03-12"}});
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto j = json::parse(res->body);
    CHECK(j["report"]["events_in_scope"] == 4);
    REQUIRE(j["report"]["timeline"].size() == 3);
    CHECK(j["report"]["timeline"][2]["kind"] == "network");
    CHECK(j["summary"]["parsed"] == true);
    CHECK(j["summary"]["facts"][0]["ok"] == true);

    auto tables_only = post_report(srv, {{"from", "2019-03-12"}, {"to", "2019-03-12"}, {"summary", false}});
    REQUIRE(tables_only);
    CHECK(json::parse(tables_only->body)["summary"].is_null());
    CHECK(llm.requests.size() == 1);
}

TEST_CASE("report_route_rejects_bad_input") {
    auto idx = index_of(fx::doc_lines());
    fx::FakeLlm llm;
    fx::HttpFake srv([&](httplib::Server& s) { add_routes(s, llm, idx, AskOptions{}); });
    for (const json& body : {json{{"from", "yesterday"}, {"to", "2019-03-12"}}, json{{"to", "2019-03-12"}},
                             json{{"from", "2019-03-12"}, {"to", "2019-03-12"}, {"host", 7}}, json::array()}) {
        auto res = post_report(srv, body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(json::parse(res->body).contains("error"));
    }
    CHECK(llm.requests.empty());
    // an LLM failure keeps the tables: the summary carries the error
    llm.fail = LlmError::Kind::connect;
    auto down = post_report(srv, {{"from", "2019-03-12"}, {"to", "2019-03-12"}});
    REQUIRE(down);
    CHECK(down->status == 200);
    const auto j = json::parse(down->body);
    CHECK(j["report"]["timeline"].size() == 3);
    CHECK_FALSE(j["summary"]["error"].get<std::string>().empty());
}

TEST_CASE("investigate_route") {
    auto idx = index_of(fx::doc_lines());
    const std::string by_pid = json{{"tool", "group_by"},
                                    {"filters", {{{"field", "event.code"}, {"op", "eq"}, {"values", {"1"}}}}},
                                    {"time", nullptr},
                                    {"field", "process.executable"},
                                    {"why", "x"}}
                                   .dump();
    const std::string finish = json{{"tool", "finish"}, {"filters", json::array()}, {"time", nullptr}, {"field", nullptr}, {"why", "x"}}.dump();
    fx::FakeLlm llm({by_pid, finish, json{{"facts", {{{"text", "Two programs started."}, {"rows", {1, 2}}, {"count", 2}}}},
                                          {"hypotheses", json::array()},
                                          {"unknowns", json::array()}}
                                         .dump()});
    fx::HttpFake srv([&](httplib::Server& s) { add_routes(s, llm, idx, AskOptions{}); });
    httplib::Client c(srv.url());
    auto res = c.Post("/investigate", json{{"goal", "What ran?"}, {"from", "2019-03-12"}, {"to", "2019-03-12"}}.dump(),
                      "application/json");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto j = json::parse(res->body);
    CHECK(j["stop"] == "finish");
    CHECK(j["steps"].size() == 2);
    CHECK(j["evidence"].size() == 2);  // cmd.exe and powershell.exe
    CHECK(j["summary"]["facts"][0]["ok"] == true);
    for (const json& bad : {json{{"goal", ""}}, json{{"goal", "g"}, {"from", "2019-03-12"}},
                            json{{"goal", "g"}, {"max_steps", 99}}, json{{"goal", "g"}, {"playbook", "x"}},
                            json{{"goal", "g"}, {"from", "yesterday"}, {"to", "today"}}}) {
        auto r = c.Post("/investigate", bad.dump(), "application/json");
        REQUIRE(r);
        CHECK(r->status == 400);
    }
    fx::FakeLlm none;
    fx::HttpFake srv2([&](httplib::Server& s) { add_routes(s, none, idx, AskOptions{}); });
    httplib::Client c2(srv2.url());
    auto pb = c2.Post("/investigate", json{{"goal", "auth"}, {"playbook", "auth"}}.dump(), "application/json");
    REQUIRE(pb);
    CHECK(pb->status == 200);
    CHECK(json::parse(pb->body)["mode"] == "playbook:auth");
}

TEST_CASE("report_page_is_served") {
    auto idx = index_of(fx::doc_lines());
    fx::FakeLlm llm;
    fx::HttpFake srv([&](httplib::Server& s) { add_routes(s, llm, idx, AskOptions{}); });
    httplib::Client c(srv.url());
    auto page = c.Get("/report");
    REQUIRE(page);
    CHECK(page->status == 200);
    CHECK(page->body.find("<title>soc-llm-gateway report</title>") != std::string::npos);
    auto main = c.Get("/");
    REQUIRE(main);
    CHECK(main->body.find("href=\"/report\"") != std::string::npos);  // the two pages link each other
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
