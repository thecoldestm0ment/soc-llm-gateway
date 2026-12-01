#pragma once
// Messages for the two LLM calls, and parsing of the reasoner's answer.
// Log lines are data, never instructions: they only appear inside one <logs> ... </logs>
// block, each as "[E#<n>] <raw line>", with any "<logs>" / "</logs>" inside a line escaped.
// n is the line's position in the prompt, from 1; cited numbers are mapped back to events
// through the list of lines shown. History: with event ids shown from 0, models cited "1" for
// "[E#0]" (M2: 149 of 800 right S8 answers failed the citation check); with ids from 1, an 8B
// model still cited "1" for the only line shown, whatever its id (M2.2: 16 of 400).

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "socgw/index.hpp"
#include "socgw/llm.hpp"
#include "socgw/query.hpp"
#include "socgw/query_exec.hpp"

namespace socgw {

// System prompt (role, the query format, every allowed field, four examples, "JSON only")
// and the question. Time ranges: in ISO 8601 (TimeMatch::normalized), so the prompt holds no
// text from the log. For the M2 baseline (TimeMatch::text) the M2 wording instead: copy the
// log's own format, shown by `timestamp_example`, an @timestamp of the log being searched
// (empty: the Sysmon CSV format "2019-02-13 15:14:52.409735").
std::vector<ChatMessage> planner_messages(std::string_view question, TimeMatch tm = TimeMatch::normalized,
                                          std::string_view timestamp_example = {});

// The planner's retry message after a query that matched nothing: how many events each
// filter (and the time range) matches on its own and, for a filter matching nothing, the
// fields that do hold its values (with their spelling in the log).
std::string zero_result_feedback(const Query& q, const QueryCheck& c);

struct Context {
    std::vector<ChatMessage> messages;
    size_t included = 0;  // log lines put in the prompt (numbered 1..included)
    size_t offered = 0;   // log lines given to the builder
};

// Whole lines of `ids`, in order, while their rendered text stays within `max_chars`.
Context reasoner_messages(std::string_view question, const Index& idx, std::span<const uint32_t> ids,
                          size_t max_chars);
// Every event of the index, no limit (the whole-document baseline), in the same format.
Context stuff_messages(std::string_view question, const Index& idx);

// {"answer": string, "evidence": [line numbers 1..lines_shown], "not_found": bool}; evidence
// holds at most min(lines_shown, kMaxLimit) numbers, so none with no lines shown.
nlohmann::json answer_json_schema(size_t lines_shown);

struct Answer {
    std::string text;
    std::vector<uint32_t> evidence;  // event ids
    bool not_found = false;
    bool parsed = true;  // false: the content was not the expected JSON; text holds it as is
};

// `shown`: the events in the prompt, in prompt order. A cited number n (1..shown.size()) is
// returned as the event id shown[n-1]; any other number, or a non-integer, makes the reply
// unparsed (malformed). The schema already rules those out when the server applies it.
Answer parse_answer(std::string_view content, std::span<const uint32_t> shown);

}  // namespace socgw
