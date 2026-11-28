#pragma once
// One question in, a verified answer out.
//
// retrieve (the gateway's design): the planner LLM writes a restricted query (JSON schema),
// the index runs it, the reasoner LLM answers from those few lines citing their ids, and the
// verifier checks every IOC of the answer.
// stuff (the baseline): the reasoner gets the whole log, no query; same prompt format.

#include <chrono>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "socgw/index.hpp"
#include "socgw/llm.hpp"
#include "socgw/prompt.hpp"
#include "socgw/query.hpp"
#include "socgw/query_exec.hpp"
#include "socgw/verify.hpp"

namespace socgw {

enum class Mode { retrieve, stuff };

struct AskOptions {
    size_t max_context_chars = 24000;  // retrieve: log text given to the reasoner
    int plan_max_tokens = 256;
    int answer_max_tokens = 512;
    std::chrono::milliseconds plan_timeout{60000}, reason_timeout{120000}, stuff_timeout{900000};
};

struct Timings {
    double plan_ms = 0, query_ms = 0, reason_ms = 0, verify_ms = 0, total_ms = 0;
    int plan_calls = 0;
    int plan_prompt_tokens = 0, reason_prompt_tokens = 0;
};

struct AskResult {
    Mode mode = Mode::retrieve;
    std::optional<Query> query;
    std::string query_error;       // the planner failed twice: why the last query was rejected
    QueryResult retrieved;         // retrieve: the query's events; stuff: every event
    size_t context_included = 0;   // events actually put in the reasoner prompt
    bool reasoner_called = false;
    bool answer_truncated = false;  // the reasoner stopped at answer_max_tokens (finish_reason "length")
    Answer answer;
    Result verification{AnswerVerdict::no_ioc, std::nullopt, {}, {}};
    std::string verification_mode = "none";  // "target" | "cited" | "none"
    Timings timings;
};

// retrieve:
//  1. planner (schema-constrained). If parse_query rejects the reply, ask once more with the
//     reason; a second rejection ends with query_error (no reasoner call).
//  2. run_query. No events -> not_found, no reasoner call.
//  3. reasoner on the first events that fit max_context_chars.
//  4. verify: answer_field is a hash/IP field and exactly one event matched -> verify_target;
//     otherwise verify_cited against the events shown to the reasoner.
// stuff: reasoner on every event, then verify_cited against all of them.
// LlmError propagates to the caller.
AskResult ask(Llm& llm, const Index& idx, std::string_view question, Mode mode, const AskOptions& opt = {});

// The result as the API returns it: verdicts, the query, the cited lines (raw text) and
// stage timings. "verdict" at the top level is verification.verdict.
nlohmann::json to_json(const AskResult& r, const Index& idx);

std::string_view to_string(Mode m);
std::optional<Mode> parse_mode(std::string_view s);

}  // namespace socgw
