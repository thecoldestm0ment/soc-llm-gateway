#include <doctest/doctest.h>

#include "fixtures.hpp"
#include "socgw/query_exec.hpp"
#include "socgw/sysmon_line.hpp"

using namespace socgw;
using Ids = std::vector<uint32_t>;

namespace {
Index fixture_index() {
    std::vector<Event> events;
    auto lines = fx::doc_lines();
    for (uint32_t i = 0; i < lines.size(); ++i) events.push_back(make_event(i, i, lines[i]));
    return Index::build(std::move(events));
}

Query q(std::vector<Filter> filters, int limit = 20) {
    Query out;
    out.filters = std::move(filters);
    out.limit = limit;
    return out;
}
}  // namespace

TEST_CASE("eq_and_in") {
    auto idx = fixture_index();
    CHECK(run_query(idx, q({{"process.pid", Op::eq, {"4242"}}})).ids == Ids{0, 1});
    CHECK(run_query(idx, q({{"process.pid", Op::in, {"4242", "5000"}}})).ids == Ids{0, 1, 2, 3});
    CHECK(run_query(idx, q({{"process.pid", Op::eq, {"9999"}}})).ids.empty());
}

TEST_CASE("contains_and_prefix_ignore_case") {
    auto idx = fixture_index();
    CHECK(run_query(idx, q({{"process.command_line", Op::contains, {"POWERSHELL -ENC"}}})).ids == Ids{2});
    CHECK(run_query(idx, q({{"process.executable", Op::prefix, {"c:\\windows\\system32\\"}}})).ids == Ids{0, 1, 2, 3});
    CHECK(run_query(idx, q({{"process.executable", Op::prefix, {"powershell"}}})).ids.empty());
}

TEST_CASE("time_range_inclusive") {
    auto idx = fixture_index();
    Query t;
    t.time = TimeRange{"2019-03-12T11:00:00.300Z", "2019-03-12T11:00:05.100Z"};
    CHECK(run_query(idx, t).ids == Ids{1, 2});
}

TEST_CASE("filters_are_anded") {
    auto idx = fixture_index();
    CHECK(run_query(idx, q({{"process.pid", Op::eq, {"4242"}}, {"event.code", Op::eq, {"7"}}})).ids == Ids{1});
    CHECK(run_query(idx, q({{"process.pid", Op::eq, {"5000"}}, {"process.command_line", Op::contains, {"-enc"}}})).ids ==
          Ids{2});
}

TEST_CASE("limit_truncates_and_reports_total") {
    auto idx = fixture_index();
    auto r = run_query(idx, q({{"process.pid", Op::eq, {"4242"}}}, 1));
    CHECK(r.ids == Ids{0});
    CHECK(r.total == 2);
}

TEST_CASE("hash_eq_ignores_case") {
    auto idx = fixture_index();
    CHECK(run_query(idx, q({{"process.hash.sha256", Op::eq, {fx::SHA256_A}}})).ids == Ids{0});
    CHECK(run_query(idx, q({{"process.hash.sha256", Op::eq, {fx::lower(fx::SHA256_A)}}})).ids == Ids{0});
}
