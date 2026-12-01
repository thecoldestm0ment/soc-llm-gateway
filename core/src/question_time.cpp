#include "socgw/question_time.hpp"

#include <algorithm>
#include <cctype>

namespace socgw {

namespace {

std::string lower(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return s;
}

bool is_digit(char c) { return c >= '0' && c <= '9'; }

// Where the time expression after a keyword can end: sentence punctuation, or a "." that is not
// between digits (11:00:00.123 keeps its fraction).
size_t clause_end(std::string_view s) {
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '?' || c == '!' || c == ';' || c == ',' || c == '(' || c == ')' || c == '\n') return i;
        if (c == '.' && !(i > 0 && is_digit(s[i - 1]) && i + 1 < s.size() && is_digit(s[i + 1]))) return i;
    }
    return s.size();
}

// The longest run of leading words of `s` that parse_time reads as `b`.
std::optional<std::string> leading_time(std::string_view s, Bound b) {
    s = trim(s);
    while (!s.empty()) {
        if (parse_time(s, b)) return std::string(s);
        const auto sp = s.find_last_of(' ');
        if (sp == std::string_view::npos) break;
        s = trim(s.substr(0, sp));
    }
    return std::nullopt;
}

// Where the time of day starts in a time ("Dec 10 12:43:35" -> 7, "2019-03-12T11:00" -> 11).
std::optional<size_t> time_of_day_at(std::string_view t) {
    for (size_t i = 0; i + 4 < t.size(); ++i)
        if (is_digit(t[i]) && is_digit(t[i + 1]) && t[i + 2] == ':' && is_digit(t[i + 3]) && is_digit(t[i + 4]) &&
            (i == 0 || !is_digit(t[i - 1])))
            return i;
    return std::nullopt;
}

bool ordered(const TimeRange& r) {
    try {
        read_time_range(r);
        return true;
    } catch (const QueryError&) {
        return false;
    }
}

// "<kw1> T1 <kw2> T2" starting at `at` (the index of kw1 in the question).
std::optional<QuestionTime> read_pair(std::string_view q, size_t at, std::string_view kw1, std::string_view kw2) {
    const std::string low = lower(q);
    const size_t start = at + kw1.size();
    const size_t mid = low.find(kw2, start);
    if (mid == std::string::npos) return std::nullopt;
    const std::string_view t1 = trim(q.substr(start, mid - start));
    if (t1.empty() || !parse_time(t1, Bound::from)) return std::nullopt;
    std::string_view rest = q.substr(mid + kw2.size());
    rest = rest.substr(0, clause_end(rest));
    std::optional<std::string> t2 = leading_time(rest, Bound::to);
    std::string written = t2.value_or("");  // T2 as the question writes it
    if (!t2) {  // "and 12:43:49": the time of day alone takes T1's date
        const auto day_at = time_of_day_at(t1);
        const std::string_view r = trim(rest);
        if (day_at && *day_at > 0 && time_of_day_at(r) == size_t{0})
            for (std::string_view tail = r; !tail.empty();) {
                const std::string joined = std::string(t1.substr(0, *day_at)) + std::string(tail);
                if (parse_time(joined, Bound::to)) {
                    t2 = joined;
                    written = std::string(tail);
                    break;
                }
                const auto sp = tail.find_last_of(' ');
                if (sp == std::string_view::npos) break;
                tail = trim(tail.substr(0, sp));
            }
        if (!t2) return std::nullopt;
    }
    QuestionTime qt{{std::string(t1), *t2},
                    std::string(q.substr(at, kw1.size())) + std::string(t1) + std::string(q.substr(mid, kw2.size())) + written};
    if (!ordered(qt.range)) return std::nullopt;
    return qt;
}

bool word_start(std::string_view low, size_t at) { return at == 0 || !std::isalnum(static_cast<unsigned char>(low[at - 1])); }

}  // namespace

std::optional<QuestionTime> time_from_question(std::string_view q) {
    const std::string low = lower(q);
    // in the order they occur in the question
    for (size_t at = 0; at < low.size(); ++at) {
        if (!word_start(low, at)) continue;
        const std::string_view here = std::string_view(low).substr(at);
        if (here.starts_with("between ")) {
            if (auto r = read_pair(q, at, "between ", " and ")) return r;
        } else if (here.starts_with("from ")) {
            if (auto r = read_pair(q, at, "from ", " to ")) return r;
        } else if (here.starts_with("on ")) {
            std::string_view rest = q.substr(at + 3);
            rest = rest.substr(0, clause_end(rest));
            if (auto d = leading_time(rest, Bound::from)) {
                QuestionTime qt{{*d, *d}, "on " + *d};
                if (ordered(qt.range)) return qt;
            }
        }
    }
    return std::nullopt;
}

TimeCorrection apply_question_time(Query& q, const QuestionTime& qt) {
    TimeCorrection c;
    c.question = qt;
    c.planner_time = q.time;
    const auto [from, to] = read_time_range(qt.range);
    if (!q.time) {
        c.action = "added";
    } else {
        const auto [pf, pt] = read_time_range(*q.time);
        c.action = compare(pf, from) == 0 && compare(pt, to) == 0 ? "kept" : "replaced";
    }
    q.time = qt.range;
    std::vector<Filter> keep;
    for (auto& f : q.filters) {
        bool inside = is_time_field(f.field) && (f.op == Op::eq || f.op == Op::in);
        for (size_t i = 0; inside && i < f.values.size(); ++i) {
            const auto [vf, vt] = read_time_value(f.field, f.values[i]);
            inside = in_range(vf, from, to) && in_range(vt, from, to);
        }
        (inside ? c.dropped : keep).push_back(std::move(f));
    }
    q.filters = std::move(keep);
    return c;
}

nlohmann::json to_json(const TimeCorrection& c) {
    nlohmann::json dropped = nlohmann::json::array();
    for (const auto& f : c.dropped) dropped.push_back({{"field", f.field}, {"op", std::string(to_string(f.op))}, {"values", f.values}});
    return {{"phrase", c.question.phrase},
            {"range", {{"from", c.question.range.from}, {"to", c.question.range.to}}},
            {"planner_time", c.planner_time ? nlohmann::json{{"from", c.planner_time->from}, {"to", c.planner_time->to}}
                                            : nlohmann::json(nullptr)},
            {"action", c.action},
            {"dropped", dropped},
            {"changed", c.changed()}};
}

}  // namespace socgw
