#pragma once
// M3 Task 6: a small multi-step investigation (proof of concept).
//
// The LLM picks each next tool call from what the earlier calls returned; the gateway runs every
// call itself and decides what counts as evidence:
//  - tools: group_by (events per value of a field), search (the matching events as timeline
//    rows), count, finish. Filters and time are the query DSL's, checked by parse_query.
//  - the model never sees raw log lines: each result is a table the gateway builds from fields
//    (rows cut, inside <results> as data). Values in it (IPs, user names) are log text, so the
//    planner now sees log values: they are data, and the model can only answer with a tool call.
//  - the same call is not run twice; at most max_steps calls; a result budget in characters.
//  - every row a call returned is evidence; the findings are written from it by summarize_rows,
//    which checks each fact against the rows it cites.
// A playbook runs a fixed list of calls instead of asking the model (the rule-based baseline).

#include <chrono>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "socgw/index.hpp"
#include "socgw/llm.hpp"
#include "socgw/query.hpp"
#include "socgw/report.hpp"

namespace socgw {

struct ToolCall {
    std::string tool;   // group_by | search | count | finish
    Query query;        // filters and time (no query for finish)
    std::string field;  // group_by: the field to group by
    std::string why;    // the model's one-line reason (shown, not used)
};

// Parses and checks one call. A call without a time gets `window` (if any). Throws QueryError
// with the reason (an unknown tool, group_by without a field, a query parse_query refuses).
ToolCall parse_tool_call(const nlohmann::json& j, const std::optional<TimeRange>& window = std::nullopt);

// What llama-server constrains the planner's reply to.
const nlohmann::json& tool_call_schema();

struct Step {
    ToolCall call;        // as parsed (tool empty when the reply was refused)
    std::string reply;    // the model's reply (playbook: the call as JSON)
    std::string error;    // why the call was refused (told to the model)
    int repeats = 0;      // > 0: the same call as step `repeats` (1-based): not run again
    size_t total = 0;     // events the call's query selects (group_by: events grouped)
    size_t first_row = 0; // evidence rows this step added: first_row .. first_row + rows - 1 (1-based)
    size_t rows = 0;
    bool outside_window = false;  // the call wrote its own time, reaching outside the investigation window
    std::vector<Filter> dropped;  // filters on fields the log lacks, not written in the goal (drop_absent_fields)
    std::string feedback;         // the call selected nothing: each condition's own count (zero_result_feedback)
    double llm_ms = 0, tool_ms = 0;
    double prompt_ms = 0, predicted_ms = 0;  // llama-server's prefill and decode times (0 if absent)
    int prompt_tokens = 0, completion_tokens = 0;
};

struct InvestigateOptions {
    int max_steps = 4;               // tool calls (finish included)
    size_t rows_per_result = 10;     // rows a result shows the model, and adds to the evidence
    size_t max_result_chars = 16000; // all results shown to the planner; past it the loop stops
    int max_tokens = 300;
    std::chrono::milliseconds timeout{60000};
    std::optional<TimeRange> window;  // calls without a time get it
    bool summarize = true;            // write the checked findings at the end
    SummaryOptions summary;
};

struct Investigation {
    std::string goal;
    std::string mode;  // "llm" | "playbook:<name>"
    std::vector<Step> steps;
    std::vector<EvidenceRow> evidence;  // every row the calls returned, numbered from 1 in order
    ReportSummary summary;
    // Why the loop ended. It says nothing about whether the incident was found: "finish" is the
    // model's own judgment, and max_steps, budget and llm_error leave a partial investigation.
    std::string stop;   // finish | max_steps | budget | llm_error | playbook_done
    std::string error;  // the LLM failure, if any
    int llm_calls = 0, prompt_tokens = 0, completion_tokens = 0;  // planner steps and the findings
    int peak_prompt_tokens = 0;                                    // the largest single prompt
    double total_ms = 0;
};

// The loop stopped before the model chose to finish (step limit, result budget, LLM failure).
bool partial(const Investigation& inv);

Investigation investigate(Llm& llm, const Index& idx, std::string_view goal, const InvestigateOptions& opt = {});

// A fixed list of calls (tool-call JSON). A value "{top}" is replaced by the first value of the
// latest group_by result; a step whose "{top}" has no value is skipped. The planner is not asked;
// `llm` writes only the findings.
Investigation run_playbook(Llm& llm, const Index& idx, std::string_view goal, std::string_view name,
                           std::span<const nlohmann::json> calls, const InvestigateOptions& opt = {});

// "auth": who fails to log in (by source IP); did that address log in; which machine has that
// address (by host of its connections); what processes started there.
const std::vector<nlohmann::json>& auth_playbook();

nlohmann::json to_json(const Investigation& inv);

// A recorded run (a to_json(Investigation) line) checked again without the LLM: its calls run
// again on the same log (the tools are deterministic) to rebuild the evidence, and its facts go
// through today's checks. The model's words are the recorded ones.
struct Recheck {
    std::vector<EvidenceRow> evidence;
    bool evidence_matches = true;  // the rebuilt rows have the recorded count and text
    std::string mismatch;          // the first difference, if any
    ReportSummary summary;         // the recorded summary, checked again (unparsed: copied as it was)
};
Recheck recheck(const Index& idx, const nlohmann::json& record, const InvestigateOptions& opt = {});

}  // namespace socgw
