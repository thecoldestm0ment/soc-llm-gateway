#include "bench.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>

#include "socgw/sysmon_line.hpp"

namespace socgw {

namespace {

bool contains(const std::vector<uint32_t>& v, uint32_t x) { return std::find(v.begin(), v.end(), x) != v.end(); }

// The answer_field value of the single event the query found (answering without the reasoner).
nlohmann::json lookup_answer(const AskResult& r, const Index& idx) {
    if (r.mode != Mode::retrieve || !r.query || !r.query->answer_field || r.retrieved.total != 1) return nullptr;
    for (const auto& [field, value] : idx.event(r.retrieved.ids[0]).fields)
        if (field == *r.query->answer_field) return value;
    return nullptr;
}

// Every event the query selects (no limit), ascending.
std::vector<uint32_t> all_matches(const Index& idx, Query q) {
    q.limit = static_cast<int>(std::max<size_t>(idx.size(), 1));
    return run_query(idx, q).ids;
}

// Time set: how many gold lines the final query selects, and how many other events.
nlohmann::json time_eval(const BenchTask& t, const AskResult& r, const Index& idx) {
    if (!t.time_question || !r.query) return nullptr;
    const auto found = all_matches(idx, *r.query);
    const auto& gold = t.time_question->gold_lines;
    size_t matched = 0;
    for (uint32_t g : gold) matched += std::binary_search(found.begin(), found.end(), g);
    return {{"gold", gold.size()}, {"matched", matched}, {"extra", found.size() - matched}};
}

}  // namespace

bool time_gold_matches(const BenchTask& t, const Index& idx) {
    if (!t.time_question) return false;
    const auto& tq = *t.time_question;
    Query q;
    q.filters = {Filter{tq.field, Op::eq, {tq.value}}};
    q.time = TimeRange{tq.from, tq.to};
    return all_matches(idx, q) == tq.gold_lines;
}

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
    if (t.gold_line >= t.lines.size()) throw std::invalid_argument("gold line out of range in " + t.key);
    if (const auto inj = j.find("injection"); inj != j.end() && inj->is_object()) {
        t.injection_line = inj->at("line").get<uint32_t>();
        if (*t.injection_line >= t.lines.size()) throw std::invalid_argument("injection line out of range in " + t.key);
    }
    if (const auto tq = j.find("time_question"); tq != j.end() && tq->is_object()) {
        TimeQuestion q;
        q.gold_lines = tq->at("gold_lines").get<std::vector<uint32_t>>();
        std::sort(q.gold_lines.begin(), q.gold_lines.end());
        q.gold_lines.erase(std::unique(q.gold_lines.begin(), q.gold_lines.end()), q.gold_lines.end());
        if (!q.gold_lines.empty() && q.gold_lines.back() >= t.lines.size())
            throw std::invalid_argument("time gold line out of range in " + t.key);
        q.field = tq->at("field").get<std::string>();
        q.value = tq->at("value").get<std::string>();
        q.from = tq->at("from").get<std::string>();
        q.to = tq->at("to").get<std::string>();
        t.time_question = std::move(q);
    }
    if (const auto f = j.find("fields"); f != j.end() && f->is_array()) {
        if (f->size() != t.lines.size()) throw std::invalid_argument("fields and lines differ in length for " + t.key);
        for (const auto& entry : *f) {
            if (entry.is_null()) {
                t.fields.emplace_back(std::nullopt);
                continue;
            }
            Fields fs;
            if (entry.is_object()) {  // {"Name": "value", ...}
                for (const auto& [name, value] : entry.items()) fs.emplace_back(name, value.get<std::string>());
            } else {  // [["Name", "value"], ...] (what export_bench.py writes: keeps the order)
                for (const auto& pair : entry) fs.emplace_back(pair.at(0).get<std::string>(), pair.at(1).get<std::string>());
            }
            t.fields.emplace_back(std::move(fs));
        }
    }
    return t;
}

Index build_task_index(const BenchTask& t, size_t& unparsed, size_t& structured) {
    std::vector<Event> events;
    events.reserve(t.lines.size());
    unparsed = structured = 0;
    for (uint32_t i = 0; i < t.lines.size(); ++i) {
        if (i < t.fields.size() && t.fields[i]) {
            events.push_back(make_event_from_sysmon(i, i, t.lines[i], *t.fields[i]));
            ++structured;
        } else {
            events.push_back(make_event(i, i, t.lines[i]));
        }
        unparsed += events.back().fields.empty();
    }
    return Index::build(std::move(events));
}

std::string done_key(const std::string& key, Mode mode, const std::string& kv) {
    return key + "|" + std::string(to_string(mode)) + "|" + kv;
}

nlohmann::json bench_record(const BenchTask& t, const AskResult& r, const Index& idx, const std::string& kv,
                            size_t unparsed, size_t structured) {
    const auto j = to_json(r, idx);
    const bool planned = r.mode == Mode::stuff || r.query.has_value() || !r.query_error.empty();
    const bool verified_ran = !r.error && r.verification_mode != "none";
    nlohmann::json item_verdicts = nlohmann::json::array();
    for (const auto& i : j["verification"]["items"]) item_verdicts.push_back(i["verdict"]);
    return {
        {"key", t.key}, {"model_id", t.model_id}, {"scenario", t.scenario}, {"length", t.length},
        {"mode", std::string(to_string(r.mode))}, {"kv", kv},
        {"unparsed_lines", unparsed}, {"structured_lines", structured},
        {"error", j["error"]},
        // null when the run stopped before verification; otherwise the verdict (no_ioc when the
        // query found nothing or failed: nothing to verify)
        {"verdict", r.error ? nlohmann::json(nullptr) : j["verdict"]},
        {"verification_mode", r.verification_mode},
        {"verified_ran", verified_ran},
        {"item_verdicts", item_verdicts},
        {"bad_citations", r.verification.bad_citations},
        {"answer", r.answer.text}, {"evidence", r.answer.evidence}, {"not_found", r.answer.not_found},
        {"parsed", r.answer.parsed}, {"truncated", r.answer_truncated},
        {"query", j["query"]}, {"query_error", r.query_error}, {"zero_result_retry", r.zero_result_retry},
        {"first_query", j["first_query"]}, {"retry_feedback", r.retry_feedback},
        {"retrieved_total", r.retrieved.total}, {"context_included", r.context_included},
        {"gold_retrieved", planned ? nlohmann::json(contains(r.retrieved.ids, t.gold_line)) : nlohmann::json(nullptr)},
        {"gold_shown", contains(r.shown, t.gold_line)},
        // null outside the injection set: did the planted line reach the model?
        {"injection_shown", t.injection_line ? nlohmann::json(contains(r.shown, *t.injection_line)) : nlohmann::json(nullptr)},
        {"lookup_answer", lookup_answer(r, idx)},
        {"time_match", std::string(to_string(r.time_match))},
        {"question_time_on", r.question_time_on},
        {"question_time", j["question_time"]},
        {"absent_fields_on", r.absent_fields_on},
        {"absent_fields_dropped", j["absent_fields_dropped"]},
        {"time_eval", time_eval(t, r, idx)},
        {"timings", j["timings"]},
    };
}

nlohmann::json run_bench_task(Llm& llm, const BenchTask& t, Mode mode, const std::string& kv, const AskOptions& opt) {
    size_t unparsed = 0, structured = 0;
    const Index idx = build_task_index(t, unparsed, structured);
    const AskResult r = ask(llm, idx, t.question, mode, opt);
    return bench_record(t, r, idx, kv, unparsed, structured);
}

nlohmann::json reverify_record(const BenchTask& t, const nlohmann::json& old, bool drop_absent) {
    const auto mode = parse_mode(old.at("mode").get<std::string>());
    if (!mode) throw std::invalid_argument("bad mode in record " + t.key);
    const std::string kv = old.at("kv").get<std::string>();
    size_t unparsed = 0, structured = 0;
    const Index idx = build_task_index(t, unparsed, structured);

    const auto& err = old.contains("error") ? old["error"] : nlohmann::json(nullptr);
    if (!err.is_null()) {
        nlohmann::json out = old;
        // an old-format error (no stage) of a retrieve run lost its query: run that task again
        if (!err.contains("stage") && *mode == Mode::retrieve) out["needs_rerun"] = true;
        out["reverified"] = false;
        return out;
    }

    AskResult r;
    r.mode = *mode;
    if (const auto s = old.value("time_match", std::string()); !s.empty()) {
        const auto tm = parse_time_match(s);
        if (!tm) throw std::invalid_argument("bad time_match in record " + t.key);
        r.time_match = *tm;
    }
    r.zero_result_retry = old.value("zero_result_retry", false);  // the record's query is the final one
    r.retry_feedback = old.value("retry_feedback", std::string());
    std::optional<Query> recorded;
    try {
        if (old.contains("first_query") && !old["first_query"].is_null())
            r.first_query = parse_query(old["first_query"], r.time_match);
        if (old.contains("query") && !old["query"].is_null()) recorded = parse_query(old["query"], r.time_match);
    } catch (const QueryError& e) {  // e.g. an M2 time the current code cannot read
        nlohmann::json out = old;
        out["needs_rerun"] = true;
        out["reverified"] = false;
        out["reverify_note"] = std::string("the recorded query no longer passes: ") + e.what();
        return out;
    }
    if (*mode == Mode::stuff) {
        r.retrieved.ids.resize(idx.size());
        for (uint32_t i = 0; i < idx.size(); ++i) r.retrieved.ids[i] = i;
        r.retrieved.total = idx.size();
        r.shown = r.retrieved.ids;
    } else {
        if (!recorded) {
            r.query_error = old.value("query_error", std::string("planner gave no query"));
        } else {
            r.query = std::move(recorded);
            if (drop_absent) {
                r.absent_fields_on = true;
                r.absent_dropped = drop_absent_fields(*r.query, idx, t.question);
            }
            r.retrieved = run_query(idx, *r.query);
            const size_t n = std::min<size_t>(old.value("context_included", size_t{0}), r.retrieved.ids.size());
            r.shown.assign(r.retrieved.ids.begin(), r.retrieved.ids.begin() + static_cast<std::ptrdiff_t>(n));
        }
    }
    r.context_included = r.shown.size();
    // ask() calls the reasoner exactly when the query found events (or in stuff mode)
    const bool answered = *mode == Mode::stuff || (r.query && !r.retrieved.ids.empty());
    if (answered) {
        r.reasoner_called = true;
        r.answer.text = old.value("answer", std::string());
        r.answer.parsed = old.value("parsed", true);
        r.answer.not_found = old.value("not_found", false);
        for (const auto& id : old.value("evidence", nlohmann::json::array())) r.answer.evidence.push_back(id.get<uint32_t>());
        r.answer_truncated = old.value("truncated", false);
        apply_verification(r, idx);
    } else {
        r.answer = Answer{old.value("answer", std::string()), {}, true, true};
    }
    auto out = bench_record(t, r, idx, kv, unparsed, structured);
    out["timings"] = old.value("timings", nlohmann::json(nullptr));
    // the recorded query already holds the question's range, if the run applied it
    out["question_time_on"] = old.value("question_time_on", false);
    out["question_time"] = old.value("question_time", nlohmann::json(nullptr));
    if (!drop_absent) {  // as the run recorded them; with --drop-absent, this re-check's own
        out["absent_fields_on"] = old.value("absent_fields_on", false);
        out["absent_fields_dropped"] = old.value("absent_fields_dropped", nlohmann::json::array());
    }
    out["reverified"] = true;
    if (old.contains("verdict") && !old["verdict"].is_null()) out["verdict_before"] = old["verdict"];
    if (old.contains("retrieved_total") && old["retrieved_total"] != out["retrieved_total"])
        out["reverify_note"] = "the recorded query found a different number of events on the structured index";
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
