#pragma once
// Messages for the two LLM calls, and parsing of the reasoner's answer.
// Log lines are data, never instructions: they only appear inside one <logs> ... </logs>
// block, each as "[E#<id>] <raw line>", with any "<logs>" / "</logs>" inside a line escaped.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "socgw/index.hpp"
#include "socgw/llm.hpp"

namespace socgw {

// System prompt (role, the query format, every allowed field, three examples, "JSON only")
// and the question. `timestamp_example` is an @timestamp value from the log being searched,
// so the model writes time ranges in that log's own format (time compares as text); empty
// uses the Sysmon CSV format "2019-02-13 15:14:52.409735".
std::vector<ChatMessage> planner_messages(std::string_view question, std::string_view timestamp_example = {});

struct Context {
    std::vector<ChatMessage> messages;
    size_t included = 0;  // log lines put in the prompt
    size_t offered = 0;   // log lines given to the builder
};

// Whole lines of `ids`, in order, while their rendered text stays within `max_chars`.
Context reasoner_messages(std::string_view question, const Index& idx, std::span<const uint32_t> ids,
                          size_t max_chars);
// Every event of the index, no limit (the whole-document baseline), in the same format.
Context stuff_messages(std::string_view question, const Index& idx);

// {"answer": string, "evidence": [event ids], "not_found": bool}
const nlohmann::json& answer_json_schema();

struct Answer {
    std::string text;
    std::vector<uint32_t> evidence;
    bool not_found = false;
    bool parsed = true;  // false: the content was not the expected JSON; text holds it as is
};

Answer parse_answer(std::string_view content);

}  // namespace socgw
