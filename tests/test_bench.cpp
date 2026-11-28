#include <doctest/doctest.h>

#include <cstdio>
#include <fstream>

#include "bench.hpp"
#include "fake_llm.hpp"
#include "fixtures.hpp"

using namespace socgw;
using nlohmann::json;

namespace {
BenchTask task_a() {
    BenchTask t;
    t.key = "m|S8|2048|0|0";
    t.model_id = "m";
    t.scenario = "S8";
    t.length = 2048;
    t.lines = fx::doc_lines();
    t.question = "What is the SHA256 hash of the process cmd.exe started at 2019-03-12 11:00:00.123 with process ID 4242?";
    t.gold = fx::lower(fx::SHA256_A);
    t.gold_line = 0;
    return t;
}

std::string query_pid(const std::string& pid) {
    return json{{"filters", {{{"field", "process.pid"}, {"op", "eq"}, {"values", {pid}}}}}, {"limit", 5}}.dump();
}

std::string answer(const std::string& text, std::vector<uint32_t> ev) {
    return json{{"answer", text}, {"evidence", ev}, {"not_found", false}}.dump();
}
}  // namespace

TEST_CASE("bench_task_records_gold_recall") {
    fx::FakeLlm llm({query_pid("4242"), answer(fx::SHA256_A, {0})});
    auto r = run_bench_task(llm, task_a(), Mode::retrieve, "f16", AskOptions{});
    CHECK(r["error"].is_null());
    CHECK(r["mode"] == "retrieve");
    CHECK(r["kv"] == "f16");
    CHECK(r["gold_retrieved"] == true);
    CHECK(r["gold_shown"] == true);
    CHECK(r["retrieved_total"] == 2);
    CHECK(r["verdict"] == "verified");
    CHECK(r["answer"] == fx::SHA256_A);
    CHECK(r["unparsed_lines"] == 0);

    fx::FakeLlm miss({query_pid("5000"), answer(fx::SHA256_B, {2})});
    auto m = run_bench_task(miss, task_a(), Mode::retrieve, "f16", AskOptions{});
    CHECK(m["gold_retrieved"] == false);
    CHECK(m["gold_shown"] == false);
}

TEST_CASE("bench_records_llm_errors_and_continues") {
    fx::FakeLlm llm;
    llm.fail = LlmError::Kind::http_status;
    auto r = run_bench_task(llm, task_a(), Mode::stuff, "q4_0", AskOptions{});
    REQUIRE(r["error"].is_object());
    CHECK(r["error"]["kind"] == "http_status");
    CHECK(r["verdict"].is_null());
}

TEST_CASE("bench_stuff_uses_all_lines") {
    fx::FakeLlm llm({answer(fx::SHA256_A, {0})});
    auto r = run_bench_task(llm, task_a(), Mode::stuff, "f16", AskOptions{});
    CHECK(r["context_included"] == 4);
    CHECK(r["gold_shown"] == true);
}

TEST_CASE("bench_resumes") {
    const std::string path = "bench_resume_test.jsonl";
    {
        std::ofstream f(path);
        f << json{{"key", "a"}, {"mode", "retrieve"}, {"kv", "f16"}}.dump() << "\n";
        f << json{{"key", "b"}, {"mode", "stuff"}, {"kv", "f16"}}.dump() << "\n";
        f << R"({"key":"c","mode":"retr)";  // cut by a crash
    }
    auto done = done_keys(path);
    CHECK(done.size() == 2);
    CHECK(done.count(done_key("a", Mode::retrieve, "f16")) == 1);
    CHECK(done.count(done_key("b", Mode::stuff, "f16")) == 1);
    CHECK(done_keys("no_such_file.jsonl").empty());
    std::remove(path.c_str());
}

TEST_CASE("parse_bench_task_reads_export") {
    auto j = json{{"key", "k"}, {"model_id", "m"}, {"scenario", "S6"}, {"length", 4096}, {"depth_idx", 1}, {"rep", 2},
                  {"lines", {"a", "b"}}, {"question", "q?"}, {"gold", "1.2.3.4"}, {"gold_line", 1}};
    auto t = parse_bench_task(j);
    CHECK(t.scenario == "S6");
    CHECK(t.lines.size() == 2);
    CHECK(t.gold_line == 1);
}
