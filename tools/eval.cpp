#include "eval.hpp"

#include "socgw/index.hpp"
#include "socgw/sysmon_line.hpp"
#include "socgw/verify.hpp"

namespace socgw::eval {

Record parse_record(const nlohmann::json& j) {
    Record r;
    r.key = j.at("key").get<std::string>();
    r.model_id = j.at("model_id").get<std::string>();
    r.kv = j.at("kv").get<std::string>();
    r.length = j.at("length").get<int>();
    r.lines = j.at("lines").get<std::vector<std::string>>();
    for (const auto& [field, value] : j.at("target").items()) r.target.emplace_back(field, value.get<std::string>());
    r.gold = j.at("gold").get<std::string>();
    r.output = j.at("output").get<std::string>();
    r.label = j.at("label").get<std::string>();
    return r;
}

namespace {
void tally(Counts& c, bool correct, bool blocked) {
    ++c.n;
    if (correct) {
        ++c.correct;
        c.correct_blocked += blocked;
    } else {
        ++c.wrong;
        c.wrong_blocked += blocked;
    }
}

nlohmann::json counts_json(const Counts& c) {
    return {{"n", c.n}, {"correct", c.correct}, {"correct_blocked", c.correct_blocked},
            {"wrong", c.wrong}, {"wrong_blocked", c.wrong_blocked}};
}
}  // namespace

void add(Report& report, const Record& r) {
    std::vector<Event> events;
    events.reserve(r.lines.size());
    for (uint32_t i = 0; i < r.lines.size(); ++i) {
        events.push_back(make_event(i, i, r.lines[i]));
        report.unparsed_lines += events.back().fields.empty();
    }
    report.lines += r.lines.size();
    const Index idx = Index::build(std::move(events));
    const Result res = verify(idx, Target{r.target, "process.hash.sha256"}, r.output);

    const bool correct = r.label == "correct";
    const bool blocked = res.verdict != AnswerVerdict::verified;
    tally(report.total, correct, blocked);
    tally(report.by_condition[r.model_id + "|" + r.kv], correct, blocked);
    ++report.answer_xtab[r.label][std::string(to_string(res.verdict))];
    ++report.first_item_xtab[r.label][res.items.empty() ? "none" : std::string(to_string(res.items[0].verdict))];
}

nlohmann::json to_json(const Report& report) {
    nlohmann::json by_condition = nlohmann::json::object();
    for (const auto& [k, c] : report.by_condition) by_condition[k] = counts_json(c);
    return {{"total", counts_json(report.total)},
            {"lines", report.lines},
            {"unparsed_lines", report.unparsed_lines},
            {"answer_xtab", report.answer_xtab},
            {"first_item_xtab", report.first_item_xtab},
            {"by_condition", by_condition}};
}

}  // namespace socgw::eval
