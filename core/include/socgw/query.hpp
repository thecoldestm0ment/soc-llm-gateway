#pragma once
// The restricted, read-only query the planner LLM writes (JSON), and its validation.
//
//   {"filters": [{"field": "process.pid", "op": "eq", "values": ["4242"]}, ...],
//    "time": {"from": "2019-03-12T11:00:00.000Z", "to": "2019-03-12T11:05:00.000Z"},
//    "answer_field": "process.hash.sha256",
//    "limit": 20}
//
// Every filter carries "values" (one value for eq, ne, prefix and contains; one or more for in,
// not_in, cidr and not_cidr), so the grammar the schema compiles to stays simple. Filters are
// ANDed. There are no writes.
//
// Operators:
//   eq, in        the field holds the value (any of them); hash and IP fields ignore case
//   ne, not_in    the field is present and holds none of them (the complement of eq / in)
//   prefix        the field's value starts with it, ignoring case
//   contains      the field's value contains it, ignoring case
//   cidr          IP fields only: a value is a valid IP inside any of the ranges
//   not_cidr      IP fields only: the field is present, every value is a valid IP, and none is
//                 inside any of the ranges
// A missing field never matches, negated or not: "not_cidr 10.0.0.0/8" does not select events
// without an IP, and an IP field holding a non-IP value matches neither cidr nor not_cidr.

#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "socgw/log_time.hpp"

namespace socgw {

enum class Op { eq, ne, in, not_in, prefix, contains, cidr, not_cidr };

// eq, ne, prefix and contains take exactly one value.
bool single_value(Op op);

// source.ip, destination.ip: the fields cidr and not_cidr may use.
bool is_ip_field(std::string_view field);

struct Filter {
    std::string field;
    Op op;
    std::vector<std::string> values;
};

struct TimeRange {
    std::string from, to;  // on @timestamp, both ends included, as the planner wrote them
};

// How a time range selects events.
// normalized (M3): from/to and each event's @timestamp are read as times (parse_time), so any
//   format it reads works and the log's own format does not matter.
// text (M2): compared as strings, so from/to must copy the log's format. Kept only as the
//   baseline of the M3 time comparison.
enum class TimeMatch { normalized, text };

struct Query {
    std::vector<Filter> filters;
    std::optional<TimeRange> time;
    std::optional<std::string> answer_field;  // the field whose value answers the question
    int limit = 20;
    TimeMatch time_match = TimeMatch::normalized;  // not part of the JSON: set by the caller
};

class QueryError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

std::string_view to_string(TimeMatch m);
std::optional<TimeMatch> parse_time_match(std::string_view s);

// from (Bound::from) and to (Bound::to) read as times. Throws QueryError naming the end and
// why, e.g. `time.from "yesterday": not a time: write ISO 8601, ...`, or for a backwards range.
std::pair<LogTime, LogTime> read_time_range(const TimeRange& t);

// Fields whose eq/in values are times (process.start; @timestamp, which is not a filter field).
// With TimeMatch::normalized a value covers what it writes ("21:11:19" the whole second,
// "21:11:19.01" the instant .010000), so the log's own digits do not matter: M3 run, Llama
// copied "21:11:19.010" as "21:11:19.01". prefix and contains stay text operations.
bool is_time_field(std::string_view field);

// A time-field value read as [from, to]. Throws QueryError naming the field and why.
std::pair<LogTime, LogTime> read_time_value(std::string_view field, const std::string& value);

inline constexpr int kMaxLimit = 50;
inline constexpr size_t kMaxFilters = 8;
inline constexpr size_t kMaxValues = 16;

// Throws QueryError naming what is wrong: an unknown key, field or op; values missing, or more
// than one for a non-"in" op; limit outside 1..kMaxLimit; a query with neither filters nor
// time (it would select every event); with TimeMatch::normalized, a time that read_time_range
// or read_time_value refuses. A filter on @timestamp is refused with a pointer to "time". The
// query's time_match is `tm`.
Query parse_query(const nlohmann::json& j, TimeMatch tm = TimeMatch::normalized);

nlohmann::json to_json(const Query& q);
std::string_view to_string(Op op);

const std::vector<std::string_view>& query_fields();   // fields a filter may use (ECS)
const std::vector<std::string_view>& answer_fields();  // fields answer_field may name
// The schema handed to llama-server (built from the two lists above; only features its
// json-schema-to-grammar supports: type, enum, properties, required, items, minItems,
// maxItems, minimum, maximum, additionalProperties false).
const nlohmann::json& query_json_schema();

}  // namespace socgw
