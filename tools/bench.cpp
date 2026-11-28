#include "bench.hpp"

#include <algorithm>
#include <fstream>

#include "socgw/sysmon_line.hpp"

namespace socgw {

namespace {

std::string_view kind_name(LlmError::Kind k) {
    switch (k) {
        case LlmError::Kind::connect: return "connect";
        case LlmError::Kind::timeout: return "timeout";
        case LlmError::Kind::http_status: return "http_status";
        case LlmError::Kind::bad_response: return "bad_response";
    }
    return "?";
}

}  // namespace

BenchTask parse_bench_task(const nlohmann::json& j) {
    BenchTask t;
    t.key = j.at("key").get<std::string>();
    t.model_id = j.at("model_id").get<std::string>();
    t.scenario = j.at("scenario").get<std::string>();
    t.length = j.at("length").get<int>();
    t.lines = j.at("lines").get<std::vector<std::string>>();
    t.question = j.at("question").get<std::string>();
    t.gold = j.at("gold").get<std::string>();
    t.gold_line = j.at("gold_line").get<uint32_t>();
    return t;
}

std::string done_key(const std::string& key, Mode mode, const std::string& kv) {
    return key + "|" + std::string(to_string(mode)) + "|" + kv;
}

nlohmann::json run_bench_task(Llm& llm, const BenchTask& t, Mode mode, const std::string& kv, const AskOptions& opt) {
    std::vector<Event> events;
    events.reserve(t.lines.size());
    size_t unparsed = 0;
    for (uint32_t i = 0; i < t.lines.size(); ++i) {
        events.push_back(make_event(i, i, t.lines[i]));
        unparsed += events.back().fields.empty();
    }
    const Index idx = Index::build(std::move(events));

    nlohmann::json out = {{"key", t.key},          {"model_id", t.model_id}, {"scenario", t.scenario},
                          {"length", t.length},    {"mode", std::string(to_string(mode))},
                          {"kv", kv},              {"unparsed_lines", unparsed},
                          {"error", nullptr},      {"verdict", nullptr}};
    try {
        const AskResult r = ask(llm, idx, t.question, mode, opt);
        const auto j = to_json(r, idx);
        const auto& ids = r.retrieved.ids;
        const auto shown_end = ids.begin() + static_cast<std::ptrdiff_t>(std::min(r.context_included, ids.size()));
        nlohmann::json item_verdicts = nlohmann::json::array();
        for (const auto& i : j["verification"]["items"]) item_verdicts.push_back(i["verdict"]);
        out["answer"] = r.answer.text;
        out["evidence"] = r.answer.evidence;
        out["parsed"] = r.answer.parsed;
        out["truncated"] = r.answer_truncated;
        out["verdict"] = j["verdict"];
        out["verification_mode"] = r.verification_mode;
        out["item_verdicts"] = item_verdicts;
        out["query"] = j["query"];
        out["query_error"] = r.query_error;
        out["retrieved_total"] = r.retrieved.total;
        out["context_included"] = r.context_included;
        out["gold_retrieved"] = std::find(ids.begin(), ids.end(), t.gold_line) != ids.end();
        out["gold_shown"] = r.reasoner_called && std::find(ids.begin(), shown_end, t.gold_line) != shown_end;
        out["timings"] = j["timings"];
    } catch (const LlmError& e) {
        out["error"] = {{"kind", std::string(kind_name(e.kind))}, {"status", e.status}, {"message", std::string(e.what()).substr(0, 300)}};
    }
    return out;
}

std::set<std::string> done_keys(const std::string& results_path) {
    std::set<std::string> done;
    std::ifstream in(results_path);
    std::string line;
    while (std::getline(in, line)) {
        try {
            const auto j = nlohmann::json::parse(line);
            const auto mode = parse_mode(j.at("mode").get<std::string>());
            if (mode) done.insert(done_key(j.at("key").get<std::string>(), *mode, j.at("kv").get<std::string>()));
        } catch (const std::exception&) {
            // a line cut by a crash: that task runs again
        }
    }
    return done;
}

}  // namespace socgw
