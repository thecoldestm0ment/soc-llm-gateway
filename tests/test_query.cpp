#include <doctest/doctest.h>

#include "socgw/query.hpp"

using namespace socgw;
using nlohmann::json;

namespace {
json filter(std::string field, std::string op, std::vector<std::string> values) {
    return {{"field", std::move(field)}, {"op", std::move(op)}, {"values", std::move(values)}};
}
json query_with(json filters) { return {{"filters", std::move(filters)}, {"limit", 20}}; }
}  // namespace

TEST_CASE("parses_eq_in_time_and_answer_field") {
    json j = {{"filters", {filter("process.pid", "eq", {"4242"}), filter("event.code", "in", {"1", "7"})}},
              {"time", {{"from", "2019-03-12T11:00:00.000Z"}, {"to", "2019-03-12T11:01:00.000Z"}}},
              {"answer_field", "process.hash.sha256"},
              {"limit", 5}};
    Query q = parse_query(j);
    REQUIRE(q.filters.size() == 2);
    CHECK(q.filters[0].field == "process.pid");
    CHECK(q.filters[0].op == Op::eq);
    CHECK(q.filters[1].op == Op::in);
    CHECK(q.filters[1].values == std::vector<std::string>{"1", "7"});
    REQUIRE(q.time);
    CHECK(q.time->from == "2019-03-12T11:00:00.000Z");
    CHECK(q.answer_field == "process.hash.sha256");
    CHECK(q.limit == 5);
    CHECK(to_json(q) == j);  // round trip
}

TEST_CASE("unknown_field_is_rejected") {
    CHECK_THROWS_WITH_AS(parse_query(query_with({filter("process.foo", "eq", {"1"})})),
                         doctest::Contains("process.foo"), QueryError);
}

TEST_CASE("unknown_op_and_extra_keys_are_rejected") {
    CHECK_THROWS_AS(parse_query(query_with({filter("process.pid", "regex", {"1"})})), QueryError);
    json extra = query_with({filter("process.pid", "eq", {"1"})});
    extra["drop"] = true;
    CHECK_THROWS_WITH_AS(parse_query(extra), doctest::Contains("drop"), QueryError);
    json f = filter("process.pid", "eq", {"1"});
    f["write"] = "x";
    CHECK_THROWS_AS(parse_query(query_with({f})), QueryError);
    CHECK_THROWS_AS(parse_query(json::array()), QueryError);
}

TEST_CASE("empty_query_is_rejected") {
    CHECK_THROWS_WITH_AS(parse_query(query_with(json::array())), doctest::Contains("every event"), QueryError);
    json only_time = {{"filters", json::array()},
                      {"time", {{"from", "2019-03-12"}, {"to", "2019-03-13"}}},
                      {"limit", 3}};
    CHECK_NOTHROW(parse_query(only_time));
}

TEST_CASE("limit_bounds") {
    json j = query_with({filter("process.pid", "eq", {"1"})});
    j["limit"] = 0;
    CHECK_THROWS_AS(parse_query(j), QueryError);
    j["limit"] = 51;
    CHECK_THROWS_AS(parse_query(j), QueryError);
    j.erase("limit");
    CHECK(parse_query(j).limit == 20);
    j["limit"] = "10";
    CHECK_THROWS_AS(parse_query(j), QueryError);
}

TEST_CASE("in_needs_values_and_eq_takes_one") {
    CHECK_THROWS_AS(parse_query(query_with({filter("process.pid", "in", {})})), QueryError);
    CHECK_THROWS_AS(parse_query(query_with({filter("process.pid", "eq", {"1", "2"})})), QueryError);
    CHECK_NOTHROW(parse_query(query_with({filter("process.pid", "in", {"1", "2"})})));
}

TEST_CASE("answer_field_must_be_allowed") {
    json j = query_with({filter("process.pid", "eq", {"1"})});
    j["answer_field"] = "process.command_line";
    CHECK_THROWS_AS(parse_query(j), QueryError);
    j["answer_field"] = nullptr;
    CHECK_FALSE(parse_query(j).answer_field);
}

TEST_CASE("schema_matches_allowlist") {
    const json& s = query_json_schema();
    CHECK(s["additionalProperties"] == false);
    const json& fields = s["properties"]["filters"]["items"]["properties"]["field"]["enum"];
    REQUIRE(fields.size() == query_fields().size());
    for (size_t i = 0; i < fields.size(); ++i) CHECK(fields[i] == std::string(query_fields()[i]));
    // answer_field: required, one of answer_fields() or null
    const json& any = s["properties"]["answer_field"]["anyOf"];
    REQUIRE(any.size() == 2);
    CHECK(any[0]["enum"].size() == answer_fields().size());
    CHECK(any[1]["type"] == "null");
    CHECK(std::find(s["required"].begin(), s["required"].end(), "answer_field") != s["required"].end());
    CHECK(s["properties"]["limit"]["maximum"] == kMaxLimit);
    CHECK(s["properties"]["filters"]["items"]["additionalProperties"] == false);
}
