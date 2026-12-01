// M3 Task 3: time ranges read as times, not compared as text.
#include <doctest/doctest.h>

#include "fixtures.hpp"
#include "socgw/log_time.hpp"
#include "socgw/query_exec.hpp"
#include "socgw/sysmon_line.hpp"

using namespace socgw;
using nlohmann::json;
using Ids = std::vector<uint32_t>;

namespace {
// One process creation per time, from Sysmon fields with boundaries (as the real S8 documents),
// SystemTime written as given.
Index times_index(const std::vector<std::string>& times) {
    std::vector<Event> events;
    for (uint32_t i = 0; i < times.size(); ++i) {
        const Fields f = {{"SystemTime", times[i]}, {"EventID", "1"}, {"ProcessId", std::to_string(100 + i)}};
        events.push_back(make_event_from_sysmon(i, i, "SystemTime=" + times[i], f));
    }
    return Index::build(std::move(events));
}

Index lines_index(const std::vector<std::string>& lines) {
    std::vector<Event> events;
    for (uint32_t i = 0; i < lines.size(); ++i) events.push_back(make_event(i, i, lines[i]));
    return Index::build(std::move(events));
}

Query in_time(std::string from, std::string to) {
    Query q;
    q.time = TimeRange{std::move(from), std::move(to)};
    q.limit = kMaxLimit;
    return q;
}

std::string read(std::string_view s, Bound b) {
    const auto t = parse_time(s, b);
    return t ? format_time(*t) : "(none)";
}

json with_time(const std::string& from, const std::string& to) {
    return {{"filters", json::array()}, {"time", {{"from", from}, {"to", to}}}, {"answer_field", nullptr}, {"limit", 5}};
}
}  // namespace

TEST_CASE("parse_time_fills_what_is_not_written") {
    CHECK(read("2019-03-12", Bound::from) == "2019-03-12 00:00:00.000000");
    CHECK(read("2019-03-12", Bound::to) == "2019-03-12 23:59:59.999999");
    CHECK(read("2019-03-12T11:05Z", Bound::to) == "2019-03-12 11:05:59.999999");
    CHECK(read("2019-03-12 11:05:07", Bound::to) == "2019-03-12 11:05:07.999999");
    CHECK(read("2019-03-12 11:05:07.25", Bound::to) == "2019-03-12 11:05:07.250000");  // written digits are exact
    CHECK(read(" 2019-03-12t11:00:00,1234567z ", Bound::from) == "2019-03-12 11:00:00.123456");
    CHECK(read("2019-03-12T11:00:00+00:00", Bound::from) == "2019-03-12 11:00:00.000000");
    CHECK(read("2019-03-12T11:00:00+0000", Bound::from) == "2019-03-12 11:00:00.000000");
    // syslog: no year
    CHECK(read("Dec 10 06:55:46", Bound::from) == "0000-12-10 06:55:46.000000");
    CHECK(read("Dec  1 06:55", Bound::to) == "0000-12-01 06:55:59.999999");
    CHECK(read("dec 1", Bound::to) == "0000-12-01 23:59:59.999999");
    CHECK(read("0000-12-10 06:55:46", Bound::from) == "0000-12-10 06:55:46.000000");  // what ssh_line stores
    CHECK(read("2020-02-29", Bound::from) == "2020-02-29 00:00:00.000000");
    CHECK(read("Feb 29 00:00:00", Bound::from) == "0000-02-29 00:00:00.000000");  // no year: any year
}

TEST_CASE("parse_time_says_why_it_refuses") {
    auto why = [](std::string_view s) {
        std::string w;
        CHECK_FALSE(parse_time(s, Bound::from, &w));
        return w;
    };
    for (auto s : {"yesterday", "2019-03-12T11", "12/03/2019", "2019-03-12 11:00:00 later", "", "2019-3-12"})
        CHECK(why(s).find("ISO 8601") != std::string::npos);
    CHECK(why("2019-13-01").find("month") != std::string::npos);
    CHECK(why("2019-02-29").find("day") != std::string::npos);  // 2019 is not a leap year
    CHECK(why("2019-04-31").find("day") != std::string::npos);
    CHECK(why("2019-03-12 24:00:00").find("time of day") != std::string::npos);
    CHECK(why("2019-03-12T11:00:00+09:00").find("offset") != std::string::npos);
}

TEST_CASE("iso_and_log_format_select_the_same_events") {
    // the fixture log writes ISO with Z (2019-03-12T11:00:00.200Z, ...)
    auto idx = lines_index(fx::doc_lines());
    CHECK(run_query(idx, in_time("2019-03-12T11:00:00.300Z", "2019-03-12T11:00:05.100Z")).ids == Ids{1, 2});
    CHECK(run_query(idx, in_time("2019-03-12 11:00:00.300000", "2019-03-12 11:00:05.1")).ids == Ids{1, 2});
    // the real S8 documents write "2019-04-27 18:47:00.046848": an ISO query selects the same
    auto real = times_index({"2019-04-27 18:46:59.999000", "2019-04-27 18:47:00.046848", "2019-04-27 18:47:30.000001",
                             "2019-04-27 18:48:00.000000"});
    CHECK(run_query(real, in_time("2019-04-27T18:47:00Z", "2019-04-27T18:47:59Z")).ids == Ids{1, 2});
    CHECK(run_query(real, in_time("2019-04-27 18:47:00.000000", "2019-04-27 18:47:59.999999")).ids == Ids{1, 2});
}

TEST_CASE("date_only_range_covers_the_day") {
    auto idx = times_index({"2019-04-26 23:59:59.999999", "2019-04-27 00:00:00.000000", "2019-04-27 18:47:00.046848",
                            "2019-04-27 23:59:59.999999", "2019-04-28 00:00:00.000001"});
    CHECK(run_query(idx, in_time("2019-04-27", "2019-04-27")).ids == Ids{1, 2, 3});
    CHECK(run_query(idx, in_time("2019-04-27T18:47", "2019-04-27T18:47")).ids == Ids{2});  // a minute covers the minute
}

TEST_CASE("fraction_digits_do_not_matter") {
    // a real log mixes "09:45:30" and six digits (16 SystemTime values in the S8 documents have none)
    auto idx = times_index({"2019-09-23 09:45:30", "2019-09-23 09:45:30.5", "2019-09-23 09:45:31.046848"});
    CHECK(run_query(idx, in_time("2019-09-23 09:45:30.000", "2019-09-23T09:45:30.5Z")).ids == Ids{0, 1});
    CHECK(run_query(idx, in_time("2019-09-23T09:45:30.500000000Z", "2019-09-23 09:45:31.046848")).ids == Ids{1, 2});
    CHECK(run_query(idx, in_time("2019-09-23 09:45:30", "2019-09-23 09:45:30")).ids == Ids{0, 1});  // the whole second
}

TEST_CASE("syslog_times_have_no_year") {
    auto idx = lines_index({"Dec 10 06:55:40 LabSZ sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
                            "Dec 10 06:55:46 LabSZ sshd[2]: Failed password for root from 192.0.2.1 port 2 ssh2",
                            "Dec 10 06:56:01 LabSZ sshd[3]: Failed password for root from 192.0.2.1 port 3 ssh2"});
    CHECK(run_query(idx, in_time("Dec 10 06:55:41", "Dec 10 06:56")).ids == Ids{1, 2});
    CHECK(run_query(idx, in_time("2015-12-10T06:55:41Z", "2015-12-10T06:56:00Z")).ids == Ids{1});  // any year
    CHECK(run_query(idx, in_time("0000-12-10 06:55:41", "0000-12-10 06:56:01")).ids == Ids{1, 2});
    CHECK(run_query(idx, in_time("Dec 11", "Dec 11")).ids.empty());
}

TEST_CASE("yearless_range_across_new_year") {
    auto idx = lines_index({"Dec 31 23:59:59 LabSZ sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
                            "Jan  1 00:00:01 LabSZ sshd[2]: Failed password for root from 192.0.2.1 port 2 ssh2",
                            "Jun  1 12:00:00 LabSZ sshd[3]: Failed password for root from 192.0.2.1 port 3 ssh2"});
    CHECK(run_query(idx, in_time("2015-12-31T23:00:00Z", "2016-01-01T01:00:00Z")).ids == Ids{0, 1});
    CHECK(run_query(idx, in_time("Dec 31 23:00:00", "Jan 1 01:00:00")).ids == Ids{0, 1});
    CHECK(run_query(idx, in_time("2015-01-01", "2017-01-01")).ids == Ids{0, 1, 2});  // more than a year: all
}

TEST_CASE("unparseable_time_is_rejected_with_reason") {
    // the reason goes back to the planner through the existing retry on a rejected query
    CHECK_THROWS_WITH_AS(parse_query(with_time("yesterday", "2019-03-12")), doctest::Contains("time.from \"yesterday\""),
                         QueryError);
    CHECK_THROWS_WITH_AS(parse_query(with_time("yesterday", "2019-03-12")), doctest::Contains("ISO 8601"), QueryError);
    CHECK_THROWS_WITH_AS(parse_query(with_time("2019-03-12", "2019-13-01")), doctest::Contains("time.to"), QueryError);
    CHECK_THROWS_WITH_AS(parse_query(with_time("2019-03-12T12:00:00Z", "2019-03-12T11:00:00Z")),
                         doctest::Contains("after time.to"), QueryError);
    CHECK_NOTHROW(parse_query(with_time("Dec 31 23:00:00", "Jan 1 01:00:00")));  // no years: wraps
    // a long value is cut in the message
    try {
        parse_query(with_time(std::string(400, 'x'), "2019-03-12"));
        FAIL("no error");
    } catch (const QueryError& e) {
        CHECK(std::string(e.what()).size() < 250);
    }
    // the M2 baseline compares as text: anything goes, as before
    const auto q = parse_query(with_time("yesterday", "today"), TimeMatch::text);
    CHECK(q.time_match == TimeMatch::text);
}

TEST_CASE("text_time_match_is_the_m2_behaviour") {
    auto idx = times_index({"2019-09-23 09:45:30", "2019-09-23 09:45:30.5"});
    auto q = in_time("2019-09-23 09:45:30.000", "2019-09-23 09:45:30.5");
    q.time_match = TimeMatch::text;
    CHECK(run_query(idx, q).ids == Ids{1});  // "...30" sorts before "...30.000" as text
    q.time_match = TimeMatch::normalized;
    CHECK(run_query(idx, q).ids == Ids{0, 1});
    // check_filters counts the time range the way the query reads it
    q.time_match = TimeMatch::text;
    CHECK(check_filters(idx, q).time_matches == 1u);
}

TEST_CASE("index_reads_each_event_time") {
    auto idx = lines_index({fx::line_proc_a(), "not a log line", fx::line_proc_a("not-a-time")});
    REQUIRE(idx.time(0));
    CHECK(format_time(*idx.time(0)) == "2019-03-12 11:00:00.200000");
    CHECK_FALSE(idx.time(1));  // no @timestamp
    CHECK_FALSE(idx.time(2));  // an @timestamp that is not a time: in no range
    CHECK(run_query(idx, in_time("2000-01-01", "2100-01-01")).ids == Ids{0});
}
