#pragma once
// socgw-bench: run the gateway on exported tasks (tools/export_bench.py), one result line per
// (task, mode, kv). Each task brings its own document, so each gets its own index.

#include <cstdint>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "socgw/gateway.hpp"

namespace socgw {

struct BenchTask {
    std::string key, model_id, scenario;
    int length = 0;
    std::vector<std::string> lines;
    std::string question, gold;
    uint32_t gold_line = 0;  // index in `lines` of the line that holds the answer
};

BenchTask parse_bench_task(const nlohmann::json& j);

// The identity of a result line: "<key>|<mode>|<kv>".
std::string done_key(const std::string& key, Mode mode, const std::string& kv);

// One result line. LlmError is caught and recorded as {"error": {"kind", "status", "message"}}
// (verdict null), so a long run goes on past e.g. a prompt that exceeds the context.
// Fields: key, model_id, scenario, length, mode, kv, unparsed_lines, answer, evidence, parsed,
// truncated, verdict, verification_mode, item_verdicts, query, query_error, retrieved_total,
// context_included, gold_retrieved (gold line among the query's events), gold_shown (and put in
// the reasoner prompt), timings, error.
nlohmann::json run_bench_task(Llm& llm, const BenchTask& t, Mode mode, const std::string& kv, const AskOptions& opt);

// done_key of every complete line of a results file (a cut last line is ignored); empty if the
// file does not exist.
std::set<std::string> done_keys(const std::string& results_path);

}  // namespace socgw
