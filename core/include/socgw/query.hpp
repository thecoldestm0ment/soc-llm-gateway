#pragma once
// The restricted, read-only query the planner LLM writes (JSON), and its validation.
//
//   {"filters": [{"field": "process.pid", "op": "eq", "values": ["4242"]}, ...],
//    "time": {"from": "2019-03-12T11:00:00.000Z", "to": "2019-03-12T11:05:00.000Z"},
//    "answer_field": "process.hash.sha256",
//    "limit": 20}
//
// Every filter carries "values" (one value for eq/prefix/contains, one or more for in), so
// the grammar the schema compiles to stays simple. Filters are ANDed. There are no writes.

#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace socgw {

enum class Op { eq, prefix, contains, in };

struct Filter {
    std::string field;
    Op op;
    std::vector<std::string> values;
};

struct TimeRange {
    std::string from, to;  // on @timestamp, both ends included
};

struct Query {
    std::vector<Filter> filters;
    std::optional<TimeRange> time;
    std::optional<std::string> answer_field;  // the field whose value answers the question
    int limit = 20;
};

class QueryError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

inline constexpr int kMaxLimit = 50;
inline constexpr size_t kMaxFilters = 8;
inline constexpr size_t kMaxValues = 16;

// Throws QueryError naming what is wrong: an unknown key, field or op; values missing, or more
// than one for a non-"in" op; limit outside 1..kMaxLimit; a query with neither filters nor
// time (it would select every event).
Query parse_query(const nlohmann::json& j);

nlohmann::json to_json(const Query& q);
std::string_view to_string(Op op);

const std::vector<std::string_view>& query_fields();   // fields a filter may use (ECS)
const std::vector<std::string_view>& answer_fields();  // fields answer_field may name
// The schema handed to llama-server (built from the two lists above; only features its
// json-schema-to-grammar supports: type, enum, properties, required, items, minItems,
// maxItems, minimum, maximum, additionalProperties false).
const nlohmann::json& query_json_schema();

}  // namespace socgw
