#include <doctest/doctest.h>

#include <thread>
#include <vector>

#include "fake_llm.hpp"
#include "fixtures.hpp"
#include "http_fake.hpp"
#include "metrics.hpp"
#include "server_routes.hpp"
#include "socgw/sysmon_line.hpp"

using namespace socgw;
using nlohmann::json;

namespace {
AskResult verified_retrieve(double total_ms) {
    AskResult r;
    r.mode = Mode::retrieve;
    r.reasoner_called = true;
    r.verification.verdict = AnswerVerdict::verified;
    r.timings.plan_ms = 300;
    r.timings.reason_ms = 700;
    r.timings.total_ms = total_ms;
    return r;
}

Index index_of(const std::vector<std::string>& lines) {
    std::vector<Event> events;
    for (uint32_t i = 0; i < lines.size(); ++i) events.push_back(make_event(i, i, lines[i]));
    return Index::build(std::move(events));
}

bool has_line(const std::string& text, const std::string& line) {
    return text.find("\n" + line + "\n") != std::string::npos;
}
}  // namespace

TEST_CASE("metrics_text_format") {
    Metrics m;
    m.record(verified_retrieve(1000));
    m.record(verified_retrieve(3000));
    m.record_error(LlmError::Kind::timeout);
    const std::string t = m.render(4633);
    CHECK(has_line(t, R"(socgw_asks_total{mode="retrieve",verdict="verified"} 2)"));
    CHECK(has_line(t, R"(socgw_asks_total{mode="stuff",verdict="verified"} 0)"));
    CHECK(has_line(t, R"(socgw_llm_errors_total{kind="timeout"} 1)"));
    CHECK(has_line(t, R"(socgw_stage_seconds_bucket{stage="total",le="1"} 1)"));   // 1.0 s falls in le=1
    CHECK(has_line(t, R"(socgw_stage_seconds_bucket{stage="total",le="2"} 1)"));
    CHECK(has_line(t, R"(socgw_stage_seconds_bucket{stage="total",le="5"} 2)"));
    CHECK(has_line(t, R"(socgw_stage_seconds_bucket{stage="total",le="+Inf"} 2)"));
    CHECK(has_line(t, R"(socgw_stage_seconds_count{stage="total"} 2)"));
    CHECK(has_line(t, R"(socgw_stage_seconds_sum{stage="total"} 4)"));
    CHECK(t.find("socgw_index_events 4633") != std::string::npos);
    CHECK(t.find("# TYPE socgw_stage_seconds histogram") != std::string::npos);
}

TEST_CASE("metrics_count_concurrent_asks") {
    Metrics m;
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t)
        threads.emplace_back([&] {
            for (int i = 0; i < 50; ++i) m.record(verified_retrieve(10));
        });
    for (auto& th : threads) th.join();
    CHECK(has_line(m.render(0), R"(socgw_asks_total{mode="retrieve",verdict="verified"} 400)"));
    CHECK(has_line(m.render(0), R"(socgw_stage_seconds_count{stage="plan"} 400)"));
}

TEST_CASE("ui_and_metrics_are_served") {
    auto idx = index_of(fx::doc_lines());
    const std::string q = json{{"filters", {{{"field", "event.code"}, {"op", "eq"}, {"values", {"3"}}}}},
                               {"answer_field", "destination.ip"}, {"limit", 5}}.dump();
    const std::string a = json{{"answer", "192.168.1.1"}, {"evidence", {3}}, {"not_found", false}}.dump();
    fx::FakeLlm llm({q, a});
    fx::HttpFake srv([&](httplib::Server& s) { add_routes(s, llm, idx, AskOptions{}); });
    httplib::Client c(srv.url());

    auto ui = c.Get("/");
    REQUIRE(ui);
    CHECK(ui->status == 200);
    CHECK(ui->get_header_value("Content-Type").find("text/html") != std::string::npos);
    CHECK(ui->body.find("<form") != std::string::npos);
    CHECK(ui->body.find("/ask") != std::string::npos);

    auto ask = c.Post("/ask", R"({"question":"Which IP?"})", "application/json");
    REQUIRE(ask);
    CHECK(json::parse(ask->body)["verdict"] == "verified");
    auto met = c.Get("/metrics");
    REQUIRE(met);
    CHECK(has_line(met->body, R"(socgw_asks_total{mode="retrieve",verdict="verified"} 1)"));
    CHECK(met->body.find("socgw_index_events 4") != std::string::npos);
}
