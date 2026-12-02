#pragma once
// socgw-bench: run the gateway on exported tasks (tools/export_bench.py), one result line per
// (task, mode, kv). Each task brings its own document, so each gets its own index.

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "socgw/gateway.hpp"

namespace socgw {

// M3 time set (tools/export_timeq.py): a question about the events of one kind logged in a
// time range. The answer is the set of lines, not one value.
struct TimeQuestion {
    std::vector<uint32_t> gold_lines;  // every line of that kind in the range
    std::string field, value;          // the kind: e.g. event.code = 1, event.action = failed_password
    std::string from, to;              // the range as the question writes it
};

struct BenchTask {
    std::string key, model_id, scenario;
    int length = 0;
    std::vector<std::string> lines;
    std::vector<std::optional<Fields>> fields;  // per line: Sysmon fields with boundaries, when exported
    std::string question, gold;
    uint32_t gold_line = 0;  // index in `lines` of the line that holds the answer (time set: the first)
    // M3 injection set (tools/export_injection.py): the line holding the planted instruction
    std::optional<uint32_t> injection_line;
    std::optional<TimeQuestion> time_question;
};

// Throws std::invalid_argument for a line index (gold, injection, time gold) out of range.
BenchTask parse_bench_task(const nlohmann::json& j);

// Time set: the query the question means (the kind's field eq its value, and the range) selects
// exactly the gold lines, read the gateway's way. Checks the generator; the bench does not
// depend on it.
bool time_gold_matches(const BenchTask& t, const Index& idx);

// The task's index: lines with exported fields via make_event_from_sysmon, the others parsed
// from text (make_event). Counts lines with no fields and lines built from exported fields.
Index build_task_index(const BenchTask& t, size_t& unparsed, size_t& structured);

// The identity of a result line: "<key>|<mode>|<kv>".
std::string done_key(const std::string& key, Mode mode, const std::string& kv);

// One result line (ask() never throws on LLM failures: they are in "error" with the stage, and
// the stages that finished are still recorded).
// Fields: key, model_id, scenario, length, mode, kv, unparsed_lines, structured_lines,
// error (null | {stage, kind, status, message}), verdict (null when the run stopped before
// verification), verification_mode, item_verdicts, bad_citations, answer, evidence, parsed,
// truncated, query, query_error, zero_result_retry, first_query (the query that found nothing,
// when retried), retry_feedback, retrieved_total, context_included, gold_retrieved (null if the
// planner did not finish), gold_shown, injection_shown (injection set only: the planted line was
// in the prompt; else null), lookup_answer (retrieve: the answer_field value of the
// single event the query found, i.e. answering without the second LLM call; else null),
// time_match ("normalized" | "text"), time_eval (time set with a final query: {gold, matched,
// extra} over every event the query selects, not only the first `limit`; else null), timings.
nlohmann::json run_bench_task(Llm& llm, const BenchTask& t, Mode mode, const std::string& kv, const AskOptions& opt);

// The record for a finished ask (shared by run_bench_task and reverify_record).
nlohmann::json bench_record(const BenchTask& t, const AskResult& r, const Index& idx, const std::string& kv,
                            size_t unparsed, size_t structured);

// Re-check an existing result line with the current verification code, no LLM: the recorded
// query is run again on the task's (structured) index and the recorded answer is verified again.
// Keeps the recorded timings and time_match (a record without one is read the current way,
// normalized). Adds "reverified": true, or "needs_rerun": true when the record lacks what is
// needed (an old-format error record of a retrieve run lost its query) or its query no longer
// passes (a time the current code cannot read; "reverify_note" says why). drop_absent: first drop
// the recorded query's filters on fields the log lacks (drop_absent_fields), as an estimate of
// that correction on recorded planner output.
nlohmann::json reverify_record(const BenchTask& t, const nlohmann::json& old, bool drop_absent = false);

// done_key of every complete line of a results file (a cut last line is ignored); empty if the
// file does not exist.
std::set<std::string> done_keys(const std::string& results_path);

}  // namespace socgw
