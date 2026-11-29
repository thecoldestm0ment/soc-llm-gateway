#pragma once
// Messages for the two LLM calls, and parsing of the reasoner's answer.
// Log lines are data, never instructions: they only appear inside one <logs> ... </logs>
// block, each as "[E#<id + kIdBase>] <raw line>", with any "<logs>" / "</logs>" inside a line
// escaped. Ids are shown from 1 (kIdBase): with 0-based ids, models cited "1" for "[E#0]"
// (M2 bench: 149 of 800 correct S8 answers lost their citation that way).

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

inline constexpr uint32_t kIdBase = 1;  // the id a prompt shows for event 0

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

// `id_base`: the id the prompt showed for event 0; evidence is returned as event ids. An id below
// id_base or above UINT32_MAX makes the reply unparsed (malformed).
Answer parse_answer(std::string_view content, uint32_t id_base = 0);

}  // namespace socgw
