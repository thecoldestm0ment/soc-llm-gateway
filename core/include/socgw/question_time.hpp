#pragma once
// A time range the question itself writes, read by the gateway (M3 Task 6c).
//
// M3.1: Llama 3.1 8B seldom put the question's range into "time" (24 of 50 queries), and in 41 of
// 50 it filtered process.start with the range's two ends instead, which selects those two
// instants only. The gateway now reads "between T1 and T2", "from T1 to T2" and "on DATE" in
// the question itself (any form parse_time reads), and that range takes precedence over the
// planner's: it goes into "time", and eq/in filters on a time field whose values lie inside it
// are dropped. What changed is recorded. A question with one instant ("started at 21:11:19.010")
// states no range and is left to the planner.

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "socgw/query.hpp"

namespace socgw {

struct QuestionTime {
    TimeRange range;     // the two ends as the question writes them ("on DATE": the date twice)
    std::string phrase;  // the words read, e.g. "between Dec 10 12:43:35 and Dec 10 12:43:49"
};

// The first range the question states that parse_time reads and that is not backwards.
// "between T1 and T2" / "from T1 to T2": T2 may be a time of day alone ("and 12:43:49"), and
// then takes T1's date. nullopt when there is none.
std::optional<QuestionTime> time_from_question(std::string_view question);

struct TimeCorrection {
    QuestionTime question;
    std::optional<TimeRange> planner_time;  // the planner's own "time", if it wrote one
    std::string action;                     // "kept" (the same range) | "added" | "replaced"
    std::vector<Filter> dropped;            // time-field eq/in filters inside the range
    bool changed() const { return action != "kept" || !dropped.empty(); }
};

// Sets q.time to the question's range and drops eq/in filters on time fields (process.start)
// whose every value lies inside it. Throws QueryError if the planner's time cannot be read
// (parse_query has already refused such a query).
TimeCorrection apply_question_time(Query& q, const QuestionTime& qt);

nlohmann::json to_json(const TimeCorrection& c);

}  // namespace socgw
