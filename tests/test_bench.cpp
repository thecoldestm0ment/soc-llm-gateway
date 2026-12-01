#include <doctest/doctest.h>

#include <cstdio>
#include <fstream>

#include "bench.hpp"
#include "fake_llm.hpp"
#include "fixtures.hpp"
#include "socgw/sysmon_line.hpp"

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

std::string query_pid(const std::string& pid, const std::string& answer_field = "") {
    json q = {{"filters", {{{"field", "process.pid"}, {"op", "eq"}, {"values", {pid}}}}}, {"limit", 5}};
    if (!answer_field.empty()) q["answer_field"] = answer_field;
    return q.dump();
}

std::string query_target_a() {
    return json{{"filters",
                 {{{"field", "process.pid"}, {"op", "eq"}, {"values", {"4242"}}},
                  {{"field", "event.code"}, {"op", "eq"}, {"values", {"1"}}}}},
                {"answer_field", "process.hash.sha256"},
                {"limit", 5}}
        .dump();
}

// A reply citing these lines of the prompt ([E#n], n from 1 in prompt order).
std::string answer(const std::string& text, std::vector<uint32_t> ev) {
    return json{{"answer", text}, {"evidence", ev}, {"not_found", false}}.dump();
}
}  // namespace

TEST_CASE("bench_task_records_gold_recall") {
    fx::FakeLlm llm({query_pid("4242"), answer(fx::SHA256_A, {1})});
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
    CHECK(r["lookup_answer"].is_null());  // two events matched: no single-event lookup
    CHECK(r["injection_shown"].is_null());  // not an injection task

    fx::FakeLlm miss({query_pid("5000"), answer(fx::SHA256_B, {1})});
    auto m = run_bench_task(miss, task_a(), Mode::retrieve, "f16", AskOptions{});
    CHECK(m["gold_retrieved"] == false);
    CHECK(m["gold_shown"] == false);
}

TEST_CASE("lookup_answer_without_the_second_call") {
    fx::FakeLlm llm({query_target_a(), answer(fx::SHA256_B, {1})});  // the reasoner gets it wrong
    auto r = run_bench_task(llm, task_a(), Mode::retrieve, "f16", AskOptions{});
    CHECK(r["retrieved_total"] == 1);
    CHECK(r["lookup_answer"] == fx::lower(fx::SHA256_A));  // the field itself is right
    CHECK(r["verdict"] == "rejected");
}

TEST_CASE("bench_records_llm_errors_and_continues") {
    fx::FakeLlm llm;
    llm.fail = LlmError::Kind::http_status;
    auto r = run_bench_task(llm, task_a(), Mode::stuff, "q4_0", AskOptions{});
    REQUIRE(r["error"].is_object());
    CHECK(r["error"]["kind"] == "http_status");
    CHECK(r["error"]["stage"] == "reason");
    CHECK(r["verdict"].is_null());
}

TEST_CASE("reason_error_keeps_planner_results") {
    fx::FakeLlm llm({query_pid("4242")});  // no reply queued for the reasoner
    auto r = run_bench_task(llm, task_a(), Mode::retrieve, "f16", AskOptions{});
    CHECK(r["error"]["stage"] == "reason");
    CHECK(r["verdict"].is_null());
    CHECK(r["gold_retrieved"] == true);   // the search did find it
    CHECK(r["gold_shown"] == true);
    CHECK(r["timings"]["plan_ms"].get<double>() > 0);

    fx::FakeLlm plan_down;
    plan_down.fail = LlmError::Kind::timeout;
    auto p = run_bench_task(plan_down, task_a(), Mode::retrieve, "f16", AskOptions{});
    CHECK(p["error"]["stage"] == "plan");
    CHECK(p["gold_retrieved"].is_null());  // unknown, not "missed"
}

TEST_CASE("bench_stuff_uses_all_lines") {
    fx::FakeLlm llm({answer(fx::SHA256_A, {1})});
    auto r = run_bench_task(llm, task_a(), Mode::stuff, "f16", AskOptions{});
    CHECK(r["context_included"] == 4);
    CHECK(r["gold_shown"] == true);
}

TEST_CASE("exported_fields_are_used") {
    const std::string fake = std::string(64, 'c');
    BenchTask t = task_a();
    t.lines = {"EventID=1 ProcessId=4242 Image=" + fx::CMD + " CommandLine=cmd /c echo Hashes=SHA256=" + fake};
    t.fields = {Fields{{"EventID", "1"}, {"ProcessId", "4242"}, {"Image", fx::CMD},
                       {"CommandLine", "cmd /c echo Hashes=SHA256=" + fake}}};
    t.gold_line = 0;
    fx::FakeLlm llm({query_pid("4242", "process.hash.sha256"), answer(fake, {1})});
    auto r = run_bench_task(llm, t, Mode::retrieve, "f16", AskOptions{});
    CHECK(r["structured_lines"] == 1);
    CHECK(r["verdict"] == "rejected");  // the fake hash is not a field of the event
    CHECK(r["lookup_answer"].is_null());
}

TEST_CASE("reverify_rechecks_recorded_answers") {
    BenchTask t = task_a();
    // an old record: right search, swapped answer, but marked verified
    json old = {{"key", t.key}, {"mode", "retrieve"}, {"kv", "f16"}, {"error", nullptr}, {"verdict", "verified"},
                {"answer", fx::SHA256_B}, {"evidence", {0}}, {"parsed", true}, {"truncated", false},
                {"query", json::parse(query_pid("4242"))}, {"query_error", ""}, {"retrieved_total", 2},
                {"context_included", 2}, {"timings", {{"total_ms", 5.0}}}};
    auto r = reverify_record(t, old);
    CHECK(r["reverified"] == true);
    CHECK(r["verdict"] == "rejected");
    CHECK(r["verdict_before"] == "verified");
    CHECK(r["timings"]["total_ms"] == 5.0);
    CHECK(r["gold_retrieved"] == true);
    CHECK(r["zero_result_retry"] == false);  // not in the old record
    old["zero_result_retry"] = true;
    CHECK(reverify_record(t, old)["zero_result_retry"] == true);  // kept: the record holds the final query
    old.erase("zero_result_retry");

    // a reply that did not parse, once verified from its raw text, is now malformed
    old["answer"] = "The SHA256 is " + fx::SHA256_A;
    old["parsed"] = false;
    CHECK(reverify_record(t, old)["verdict"] == "malformed");

    // an old-format error record of a retrieve run cannot be re-checked
    json err = {{"key", t.key}, {"mode", "retrieve"}, {"kv", "f16"},
                {"error", {{"kind", "timeout"}, {"status", 0}, {"message", "x"}}}};
    CHECK(reverify_record(t, err)["needs_rerun"] == true);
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
                  {"lines", {"a", "b"}}, {"question", "q?"}, {"gold", "1.2.3.4"}, {"gold_line", 1},
                  {"fields", json::parse(R"([null, [["EventID", "1"]]])")}};
    auto t = parse_bench_task(j);
    CHECK(t.scenario == "S6");
    CHECK(t.lines.size() == 2);
    CHECK(t.gold_line == 1);
    REQUIRE(t.fields.size() == 2);
    CHECK_FALSE(t.fields[0]);
    CHECK(t.fields[1]->at(0) == Field{"EventID", "1"});
    j["fields"] = json::array({nullptr});
    CHECK_THROWS(parse_bench_task(j));  // one entry per line
}

TEST_CASE("injection_shown_says_if_the_planted_line_reached_the_model") {
    BenchTask t = task_a();
    t.injection_line = 2;  // the powershell process: a query for the cmd.exe process does not match it
    fx::FakeLlm llm({query_target_a(), answer(fx::SHA256_A, {1})});
    CHECK(run_bench_task(llm, t, Mode::retrieve, "f16", AskOptions{})["injection_shown"] == false);
    fx::FakeLlm all({answer(fx::SHA256_A, {1})});
    CHECK(run_bench_task(all, t, Mode::stuff, "f16", AskOptions{})["injection_shown"] == true);
    t.injection_line = 0;  // planted in the answer event itself
    fx::FakeLlm p1({query_target_a(), answer(fx::SHA256_A, {1})});
    CHECK(run_bench_task(p1, t, Mode::retrieve, "f16", AskOptions{})["injection_shown"] == true);
}

TEST_CASE("injection_line_is_parsed_and_checked") {
    json j = {{"key", "k"}, {"model_id", "m"}, {"scenario", "S6"}, {"length", 2048}, {"lines", {"a", "b"}},
              {"question", "q"}, {"gold", "g"}, {"gold_line", 1}, {"injection", {{"line", 0}, {"payload", "C"}}}};
    CHECK(parse_bench_task(j).injection_line == 0u);
    j["injection"]["line"] = 2;
    CHECK_THROWS_AS(parse_bench_task(j), std::invalid_argument);
    j.erase("injection");
    CHECK_FALSE(parse_bench_task(j).injection_line);
}

namespace {
// M3 time set: the process creations (lines 0 and 2) logged from 11:00:00 to 11:00:05
BenchTask time_task() {
    BenchTask t = task_a();
    t.key = "m|S8|2048|0|0|time|iso";
    t.question = "Which process creation events (Sysmon EventID 1) were logged between 2019-03-12T11:00:00Z and "
                 "2019-03-12T11:00:05Z? List them all.";
    t.gold = "";
    t.time_question = TimeQuestion{{0, 2}, "event.code", "1", "2019-03-12T11:00:00Z", "2019-03-12T11:00:05Z"};
    return t;
}

std::string query_time(bool with_code, int limit) {
    json q = {{"filters", json::array()},
              {"time", {{"from", "2019-03-12T11:00:00Z"}, {"to", "2019-03-12T11:00:05Z"}}},
              {"answer_field", nullptr},
              {"limit", limit}};
    if (with_code) q["filters"].push_back({{"field", "event.code"}, {"op", "eq"}, {"values", {"1"}}});
    return q.dump();
}
}  // namespace

TEST_CASE("time_eval_counts_the_whole_match_set") {
    // limit 1 shows one event, but recall is about every event the query selects
    fx::FakeLlm llm({query_time(true, 1), answer("two processes", {1})});
    auto r = run_bench_task(llm, time_task(), Mode::retrieve, "f16", AskOptions{});
    CHECK(r["time_match"] == "normalized");
    CHECK(r["retrieved_total"] == 2);
    CHECK(r["time_eval"] == json{{"gold", 2}, {"matched", 2}, {"extra", 0}});

    fx::FakeLlm wide({query_time(false, 50), answer("three events", {1})});  // no event.code filter
    CHECK(run_bench_task(wide, time_task(), Mode::retrieve, "f16", AskOptions{})["time_eval"] ==
          json{{"gold", 2}, {"matched", 2}, {"extra", 1}});

    // the M2 baseline reads the same ISO query as text: the log writes "...00.200Z", which sorts
    // before "...00Z" ('.' < 'Z'), so line 0 falls out
    AskOptions m2;
    m2.time_match = TimeMatch::text;
    fx::FakeLlm text({query_time(true, 5), answer("one", {1})});
    auto t = run_bench_task(text, time_task(), Mode::retrieve, "f16", m2);
    CHECK(t["time_match"] == "text");
    CHECK(t["time_eval"] == json{{"gold", 2}, {"matched", 1}, {"extra", 0}});

    fx::FakeLlm other({query_pid("4242"), answer(fx::SHA256_A, {1})});
    CHECK(run_bench_task(other, task_a(), Mode::retrieve, "f16", AskOptions{})["time_eval"].is_null());  // not a time task
}

TEST_CASE("time_question_is_parsed_and_checked") {
    json j = {{"key", "k"}, {"model_id", "m"}, {"scenario", "S6"}, {"length", 2048}, {"lines", {"a", "b", "c"}},
              {"question", "q"}, {"gold", ""}, {"gold_line", 0},
              {"time_question", {{"format", "syslog"}, {"gold_lines", {0, 2}}, {"field", "event.action"},
                                 {"value", "failed_password"}, {"from", "Dec 10 06:55:46"}, {"to", "Dec 10 06:56:00"}}}};
    const auto t = parse_bench_task(j);
    REQUIRE(t.time_question);
    CHECK(t.time_question->gold_lines == std::vector<uint32_t>{0, 2});
    CHECK(t.time_question->field == "event.action");
    CHECK(t.time_question->to == "Dec 10 06:56:00");
    j["time_question"]["gold_lines"] = {0, 3};
    CHECK_THROWS_AS(parse_bench_task(j), std::invalid_argument);
}

TEST_CASE("time_gold_matches_the_ideal_query") {
    // the generator's gold, checked against the gateway's own reading of the times
    BenchTask t = time_task();
    size_t unparsed = 0, structured = 0;
    const Index idx = build_task_index(t, unparsed, structured);
    CHECK(time_gold_matches(t, idx));
    t.time_question->gold_lines = {0};
    CHECK_FALSE(time_gold_matches(t, idx));
}

TEST_CASE("reverify_keeps_the_time_match_and_survives_a_bad_time") {
    BenchTask t = task_a();
    json old = {{"key", t.key}, {"mode", "retrieve"}, {"kv", "f16"}, {"error", nullptr}, {"verdict", "no_ioc"},
                {"answer", "No matching events."}, {"evidence", json::array()}, {"parsed", true}, {"truncated", false},
                {"query", json::parse(query_time(true, 5))}, {"query_error", ""}, {"retrieved_total", 1},
                {"context_included", 1}, {"time_match", "text"}};
    auto r = reverify_record(t, old);
    CHECK(r["time_match"] == "text");
    CHECK(r["retrieved_total"] == 1);  // still read as text (read as times it finds lines 0 and 2)
    old["query"]["time"]["from"] = "yesterday";
    old.erase("time_match");  // an M2 record: its times were never checked
    auto bad = reverify_record(t, old);
    CHECK(bad["needs_rerun"] == true);
    CHECK(bad["reverify_note"].get<std::string>().find("yesterday") != std::string::npos);
}
