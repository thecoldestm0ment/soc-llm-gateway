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

// What the loop adds to keep the planner from wasting steps (M4; the failures are the M3 runs').
// Each part can be switched off, to measure it.
struct PlannerHelp {
    bool overview = true;     // the goal message lists the window's hosts, event codes and sshd actions
    bool drop_values = true;  // a condition on a value the log and the goal lack is dropped (drop_absent_values)
    bool count_tops = true;   // count also names the most frequent hosts, addresses, users and programs
    bool hints = true;        // says why a group_by has no rows and which values of an "in" match nothing;
                              // eq / ne with several values is read as in / not_in
    bool file_names = true;   // a program's file name without a folder selects its paths (read_file_names)
    bool skip_known = true;   // a group_by that asks only for each host's events, which the overview lists, is
                              // not run; the first one does not count as a step
    bool rare_rows = true;    // a result too long to show whole gives up part of its rows to its rarest programs, users,
                              // addresses or values; a count also shows its rarest events as rows
    bool clashes = true;      // conditions that no event meets together: says which, and what would select events; a
                              // negation that only excludes events without its field is dropped (drop_idle_negations);
                              // conditions that selected nothing are not tried again
};
// "all", "none", or names separated by commas, e.g. "overview,hints". nullopt for anything else.
std::optional<PlannerHelp> parse_planner_help(std::string_view s);

struct Step {
    ToolCall call;        // as parsed (tool empty when the reply was refused)
    std::string reply;    // the model's reply (playbook: the call as JSON)
    std::string error;    // why the call was refused (told to the model)
    int repeats = 0;      // > 0: step `repeats` (1-based) answers it, so it was not run: the same call, or one with at
                          // least the conditions with which that step selected nothing (PlannerHelp::clashes)
    bool already_shown = false;  // the overview answers the call (PlannerHelp::skip_known): not run
    size_t total = 0;     // events the call's query selects (group_by: events grouped)
    size_t first_row = 0; // evidence rows this step added: first_row .. first_row + rows - 1 (1-based)
    size_t rows = 0;
    size_t rows_all = 0;  // rows the result had before the cut (count: the rows of its events, with PlannerHelp::rare_rows)
    bool outside_window = false;  // the call wrote its own time, reaching outside the investigation window
    std::vector<Filter> dropped;  // filters on fields the log lacks, not written in the goal (drop_absent_fields)
    std::vector<Filter> dropped_values;  // filters on values found nowhere in the log or the goal (drop_absent_values)
    std::vector<Filter> dropped_idle;    // negated filters on a field the other filters' events lack (drop_idle_negations)
    std::vector<Filter> file_names;      // filters read as file names, as the planner wrote them (read_file_names)
    std::string feedback;         // the call selected nothing: each condition's own count (zero_result_feedback);
                                  // or why a group_by has no rows, or which values of an "in" match nothing
    double llm_ms = 0, tool_ms = 0;
    double prompt_ms = 0, predicted_ms = 0;  // llama-server's prefill and decode times (0 if absent)
    int prompt_tokens = 0, completion_tokens = 0;
};

// Something a step looked for and the log did not give: written by the gateway from the step's query,
// not by the LLM. A search that matches nothing is an answer, and the evidence rows cannot show it.
struct NotFound {
    size_t step = 0;    // 1-based
    std::string text;
    bool sure = false;  // false: the value is in the log after all, or the log has no such field, so
                        // the search does not show that the thing is absent
    std::vector<std::string> values;  // what is nowhere in the log: a fact that names one is flagged
};

struct InvestigateOptions {
    int max_steps = 4;               // tool calls (finish included)
    size_t rows_per_result = 10;     // rows a result shows the model, and adds to the evidence
    size_t max_result_chars = 16000; // all results shown to the planner; past it the loop stops
    int max_tokens = 300;
    std::chrono::milliseconds timeout{60000};
    std::optional<TimeRange> window;  // calls without a time get it
    bool summarize = true;            // write the checked findings at the end
    PlannerHelp help;
    SummaryOptions summary;
};

struct Investigation {
    std::string goal;
    std::string mode;  // "llm" | "playbook:<name>"
    PlannerHelp help;  // as the run had it (recheck rebuilds the rows the same way)
    std::vector<Step> steps;
    std::vector<EvidenceRow> evidence;  // every row the calls returned, numbered from 1 in order
    std::vector<NotFound> not_found;    // what the steps looked for in vain, each once
    ReportSummary summary;              // not asked for when there are no evidence rows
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
