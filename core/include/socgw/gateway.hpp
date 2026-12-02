#pragma once
// One question in, a checked answer out.
//
// retrieve (the gateway's design): the planner LLM writes a restricted query (JSON schema),
// the index runs it, the reasoner LLM answers from those few lines citing their ids, and the
// answer is checked against the events.
// stuff (the baseline): the reasoner gets the whole log, no query; same prompt format.
//
// What "verified" means: every IOC (hash, IP) in the answer is bound to an event the answer may
// rely on - the single event the query found (target mode) or the events it cites, which must
// be among those shown to the model (cited mode). It is a provenance check of the values, not a
// check that the answer's prose is true, nor that the query picked the event the analyst meant.

#include <chrono>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "socgw/index.hpp"
#include "socgw/llm.hpp"
#include "socgw/prompt.hpp"
#include "socgw/query.hpp"
#include "socgw/query_exec.hpp"
#include "socgw/question_time.hpp"
#include "socgw/verify.hpp"

namespace socgw {

enum class Mode { retrieve, stuff };

struct AskOptions {
    size_t max_context_chars = 24000;  // retrieve: log text given to the reasoner
    int plan_max_tokens = 256;
    int answer_max_tokens = 512;
    std::chrono::milliseconds plan_timeout{60000}, reason_timeout{120000}, stuff_timeout{900000};
    // text: the M2 baseline of the M3 time comparison (M2 planner wording, time compared as text)
    TimeMatch time_match = TimeMatch::normalized;
    // read the time range the question writes and let it take precedence over the planner's
    // (question_time.hpp); normalized only. Off: the M3.1 behaviour, for the comparison.
    bool question_time = true;
    // drop filters on fields no event of the log has, unless the question writes their value
    // (drop_absent_fields). Off: the M3.2 behaviour, for the comparison.
    bool drop_absent_fields = true;
};

struct Timings {
    double plan_ms = 0, query_ms = 0, reason_ms = 0, verify_ms = 0, total_ms = 0;
    int plan_calls = 0;
    int plan_prompt_tokens = 0, reason_prompt_tokens = 0;
};

// An LLM call that failed: the stage ("plan" or "reason") and the error.
struct StageError {
    std::string stage;
    LlmError::Kind kind;
    int status = 0;
    std::string message;
};

struct AskResult {
    Mode mode = Mode::retrieve;
    TimeMatch time_match = TimeMatch::normalized;  // AskOptions::time_match of the run
    std::optional<Query> query;
    std::string query_error;       // the planner failed twice: why the last query was rejected
    bool zero_result_retry = false; // the first query found nothing and the planner was asked once more
    std::optional<Query> first_query;  // that first query (set with zero_result_retry)
    std::string retry_feedback;        // what the retry told the planner (zero_result_feedback)
    bool question_time_on = false;     // AskOptions::question_time took effect (normalized)
    std::optional<TimeCorrection> question_time;  // the question's range, applied to the final query
    bool absent_fields_on = false;                // AskOptions::drop_absent_fields
    std::vector<Filter> absent_dropped;           // filters dropped from the final query
    QueryResult retrieved;        // retrieve: the query's events; stuff: every event
    std::vector<uint32_t> shown;   // events put in the reasoner prompt, in prompt order
    size_t context_included = 0;   // shown.size()
    bool reasoner_called = false;  // the reasoner was asked (even if the call then failed)
    bool answer_truncated = false; // the reasoner stopped at answer_max_tokens (finish_reason "length")
    Answer answer;
    Result verification{AnswerVerdict::no_ioc, std::nullopt, {}, {}};
    std::string verification_mode = "none";  // "target" | "cited" | "malformed" | "none"
    std::optional<StageError> error;  // set when an LLM call failed; earlier stages are kept
    Timings timings;
};

// retrieve:
//  1. planner (schema-constrained). If parse_query rejects the reply, ask once more with the
//     reason; a second rejection ends with query_error (no reasoner call). With
//     AskOptions::question_time, a range the question writes replaces the query's time (and
//     time-field eq/in filters inside it) before it runs, here and after the retry.
//  2. run_query. No events -> one more planner call with feedback from the index
//     (check_filters: each condition's own count, and the fields that do hold a value that
//     matched nothing); its query, if valid, replaces the first. Still no events -> not_found,
//     no reasoner call.
//  3. reasoner on the first events that fit max_context_chars.
//  4. apply_verification.
// stuff: reasoner on every event, then apply_verification.
// LLM failures do not throw: they end the run with `error` set and the finished stages kept.
AskResult ask(Llm& llm, const Index& idx, std::string_view question, Mode mode, const AskOptions& opt = {});

// Step 4, shared with offline re-verification (it reads r.mode, query, retrieved, shown,
// answer, answer_truncated):
//  - reply not the expected JSON, or cut at max_tokens -> malformed (nothing verified)
//  - retrieve, answer_field is a hash/IP field and the query found exactly one event ->
//    verify_target on it; any cited id not among `shown` also rejects the answer
//  - otherwise verify_cited against `shown`
void apply_verification(AskResult& r, const Index& idx);

// The result as the API returns it: verdicts, the query, the cited lines that were shown (raw
// text), the error if any, and stage timings. "verdict" at the top level is verification.verdict.
nlohmann::json to_json(const AskResult& r, const Index& idx);

std::string_view to_string(Mode m);
std::optional<Mode> parse_mode(std::string_view s);

}  // namespace socgw
