// M3 Task 6c: the time range a question writes, read by the gateway and applied to the query.
#include <doctest/doctest.h>

#include "fake_llm.hpp"
#include "socgw/gateway.hpp"
#include "socgw/question_time.hpp"
#include "socgw/sysmon_line.hpp"

using namespace socgw;
using nlohmann::json;

namespace {
std::optional<std::pair<std::string, std::string>> read(std::string_view q) {
    const auto t = time_from_question(q);
    if (!t) return std::nullopt;
    return std::pair{t->range.from, t->range.to};
}
using P = std::pair<std::string, std::string>;
}  // namespace

TEST_CASE("question_ranges_in_every_format_of_the_time_set") {
    // the M3 time set's wordings (tools/export_timeq.py)
    CHECK(read("Which failed password attempts were logged between Dec 10 12:43:35 and Dec 10 12:43:49? List them all.") ==
          P{"Dec 10 12:43:35", "Dec 10 12:43:49"});
    CHECK(read("Which failed password attempts were logged between Dec  1 06:55 and Dec  1 07:02? List them all.") ==
          P{"Dec  1 06:55", "Dec  1 07:02"});
    CHECK(read("Which failed password attempts were logged on Dec 10? List them all.") == P{"Dec 10", "Dec 10"});
    CHECK(read("Which process creation events (Sysmon EventID 1) were logged between 2019-04-27 18:47:00.046848 and "
               "2019-04-27 18:49:01.000000? List them all.") ==
          P{"2019-04-27 18:47:00.046848", "2019-04-27 18:49:01.000000"});
    CHECK(read("Which process creation events (Sysmon EventID 1) were logged between 2019-04-27T18:47:00.046Z and "
               "2019-04-27T18:49:01.000Z? List them all.") == P{"2019-04-27T18:47:00.046Z", "2019-04-27T18:49:01.000Z"});
    CHECK(read("Which process creation events (Sysmon EventID 1) were logged on 2019-04-27? List them all.") ==
          P{"2019-04-27", "2019-04-27"});
}

TEST_CASE("other_wordings_and_non_ranges") {
    CHECK(read("Which logins happened from 2019-03-12 11:00 to 2019-03-12 11:05 on jump01?") ==
          P{"2019-03-12 11:00", "2019-03-12 11:05"});
    // the second end as a time of day takes the first's date
    CHECK(read("What ran between Dec 10 12:43:35 and 12:43:49?") == P{"Dec 10 12:43:35", "Dec 10 12:43:49"});
    CHECK(read("What ran between 2019-03-12T11:00:00Z and 11:05:00Z.") == P{"2019-03-12T11:00:00Z", "2019-03-12T11:05:00Z"});
    // not ranges: one instant, "from" an IP, "on" a host, a backwards range
    CHECK_FALSE(read("What is the SHA256 hash of the process cmd.exe started at 2019-03-12 11:00:00.123 with PID 4242?"));
    CHECK_FALSE(read("From which IP address did alice log in with a public key?"));
    CHECK_FALSE(read("Which processes ran on WS-07 from noon to night?"));
    CHECK_FALSE(read("What happened between Dec 10 12:00 and Dec 10 11:00?"));
    const auto t = time_from_question("What ran between Dec 10 12:43:35 and 12:43:49?");
    REQUIRE(t);
    CHECK(t->phrase == "between Dec 10 12:43:35 and 12:43:49");
}

TEST_CASE("question_range_takes_precedence_over_the_planner") {
    const auto qt = *time_from_question("Which failed password attempts were logged between Dec 10 12:43:35 and Dec 10 12:43:49?");
    // M3.1 Llama: the range's two ends in a process.start "in" filter, a made-up year, no time
    Query q = parse_query(json{{"filters", {{{"field", "event.action"}, {"op", "eq"}, {"values", {"failed_password"}}},
                                            {{"field", "process.start"}, {"op", "in"},
                                             {"values", {"2019-12-10T12:43:35Z", "2019-12-10T12:43:49Z"}}}}},
                               {"limit", 50}});
    const auto c = apply_question_time(q, qt);
    CHECK(c.action == "added");
    REQUIRE(c.dropped.size() == 1);
    CHECK(c.dropped[0].field == "process.start");
    REQUIRE(q.filters.size() == 1);
    CHECK(q.filters[0].field == "event.action");
    REQUIRE(q.time);
    CHECK(q.time->from == "Dec 10 12:43:35");
    CHECK(c.changed());
    CHECK(to_json(c)["dropped"][0]["op"] == "in");
    // the planner's own range: kept when it is the same instant range, replaced when not
    Query same = parse_query(json{{"filters", {{{"field", "event.action"}, {"op", "eq"}, {"values", {"failed_password"}}}}},
                                  {"time", {{"from", "0000-12-10T12:43:35Z"}, {"to", "0000-12-10T12:43:49Z"}}},
                                  {"limit", 50}});
    CHECK(apply_question_time(same, qt).action == "kept");
    CHECK_FALSE(apply_question_time(same, qt).changed());
    Query other = same;
    other.time = TimeRange{"0000-12-10T12:00:00Z", "0000-12-10T13:00:00Z"};
    const auto r = apply_question_time(other, qt);
    CHECK(r.action == "replaced");
    CHECK(r.planner_time->from == "0000-12-10T12:00:00Z");
    // a process.start value outside the range is a real condition: kept
    Query outside = parse_query(json{{"filters", {{{"field", "process.start"}, {"op", "eq"}, {"values", {"0000-12-10T09:00:00Z"}}}}},
                                     {"limit", 5}});
    CHECK(apply_question_time(outside, qt).dropped.empty());
    CHECK(outside.filters.size() == 1);
}

TEST_CASE("ask_applies_the_question_range") {
    std::vector<Event> e;
    e.push_back(make_event(0, 0, "Dec 10 12:43:35 h sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2"));
    e.push_back(make_event(1, 1, "Dec 10 12:43:40 h sshd[2]: Failed password for root from 10.0.0.2 port 2 ssh2"));
    e.push_back(make_event(2, 2, "Dec 10 12:50:00 h sshd[3]: Failed password for root from 10.0.0.3 port 3 ssh2"));
    const auto idx = Index::build(std::move(e));
    const std::string question = "Which failed password attempts were logged between Dec 10 12:43:35 and Dec 10 12:43:49?";
    const std::string planned =
        json{{"filters", {{{"field", "event.action"}, {"op", "eq"}, {"values", {"failed_password"}}},
                          {{"field", "process.start"}, {"op", "in"}, {"values", {"2019-12-10T12:43:35Z", "2019-12-10T12:43:49Z"}}}}},
             {"answer_field", nullptr},
             {"limit", 50}}
            .dump();
    const std::string answer = R"({"answer": "Two attempts.", "evidence": [1, 2], "not_found": false})";
    fx::FakeLlm on_llm({planned, answer});
    const auto on = ask(on_llm, idx, question, Mode::retrieve);
    CHECK(on.question_time_on);
    REQUIRE(on.question_time);
    CHECK(on.retrieved.ids == std::vector<uint32_t>{0, 1});
    CHECK(to_json(on, idx)["question_time"]["action"] == "added");
    // both off (M3.1): the planner's query as written (process.start: no such field in sshd lines)
    fx::FakeLlm off_llm({planned, planned});
    AskOptions opt;
    opt.question_time = false;
    opt.drop_absent_fields = false;
    const auto off = ask(off_llm, idx, question, Mode::retrieve, opt);
    CHECK_FALSE(off.question_time_on);
    CHECK_FALSE(off.question_time);
    CHECK(off.retrieved.ids.empty());
    // the question's range off, absent fields dropped: process.start goes, no range is left, so
    // every failed password of the log comes (the third, 12:50:00, too)
    fx::FakeLlm drop_llm({planned, answer});
    AskOptions only_drop;
    only_drop.question_time = false;
    const auto dropped = ask(drop_llm, idx, question, Mode::retrieve, only_drop);
    REQUIRE(dropped.absent_dropped.size() == 1);
    CHECK(dropped.absent_dropped[0].field == "process.start");
    CHECK(dropped.retrieved.ids == std::vector<uint32_t>{0, 1, 2});
}

TEST_CASE("ask_drops_filters_on_fields_the_log_lacks") {
    // sshd lines only: no event.code; the planner wrote a Sysmon event code (M3.2)
    std::vector<Event> e;
    e.push_back(make_event(0, 0, "Dec 10 12:43:35 h sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2"));
    e.push_back(make_event(1, 1, "Dec 10 12:43:40 h sshd[2]: Failed password for root from 10.0.0.2 port 2 ssh2"));
    const auto idx = Index::build(std::move(e));
    const std::string question = "Which failed password attempts were logged between Dec 10 12:43:35 and Dec 10 12:43:49?";
    const std::string planned =
        json{{"filters", {{{"field", "event.action"}, {"op", "eq"}, {"values", {"failed_password"}}},
                          {{"field", "event.code"}, {"op", "eq"}, {"values", {"5380"}}}}},
             {"answer_field", nullptr},
             {"limit", 50}}
            .dump();
    const std::string answer = R"({"answer": "Two.", "evidence": [1, 2], "not_found": false})";
    fx::FakeLlm on_llm({planned, answer});
    const auto on = ask(on_llm, idx, question, Mode::retrieve);
    CHECK(on.absent_fields_on);
    REQUIRE(on.absent_dropped.size() == 1);
    CHECK(on.absent_dropped[0].field == "event.code");
    CHECK(on.retrieved.ids == std::vector<uint32_t>{0, 1});
    CHECK(to_json(on, idx)["absent_fields_dropped"][0]["values"][0] == "5380");
    fx::FakeLlm off_llm({planned, planned});
    AskOptions opt;
    opt.drop_absent_fields = false;
    const auto off = ask(off_llm, idx, question, Mode::retrieve, opt);
    CHECK(off.absent_dropped.empty());
    CHECK(off.retrieved.ids.empty());
}
