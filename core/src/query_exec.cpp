#include "socgw/query_exec.hpp"

#include <algorithm>
#include <cctype>
#include <iterator>
#include <optional>
#include <string>

namespace socgw {

namespace {

std::string lowercase(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

// Ids matching an eq/in filter through the index (ascending, unique).
std::vector<uint32_t> indexed(const Index& idx, const Filter& f) {
    std::vector<uint32_t> out;
    for (const auto& v : f.values) {
        auto ids = idx.find(f.field, v);
        std::vector<uint32_t> merged;
        std::set_union(out.begin(), out.end(), ids.begin(), ids.end(), std::back_inserter(merged));
        out = std::move(merged);
    }
    return out;
}

bool scan_match(const Event& e, const Filter& f, const std::string& needle) {
    for (const auto& [field, value] : e.fields) {
        if (field != f.field) continue;
        const std::string v = lowercase(value);
        if (f.op == Op::prefix ? v.starts_with(needle) : v.find(needle) != std::string::npos) return true;
    }
    return false;
}

bool in_time(const Event& e, const TimeRange& t) {
    for (const auto& [field, value] : e.fields)
        if (field == "@timestamp" && value >= t.from && value <= t.to) return true;
    return false;
}

}  // namespace

QueryResult run_query(const Index& idx, const Query& q) {
    // 1. seed with the indexed filters (eq, in), intersected
    std::optional<std::vector<uint32_t>> seed;
    for (const auto& f : q.filters) {
        if (f.op != Op::eq && f.op != Op::in) continue;
        auto ids = indexed(idx, f);
        if (!seed) {
            seed = std::move(ids);
        } else {
            std::vector<uint32_t> both;
            std::set_intersection(seed->begin(), seed->end(), ids.begin(), ids.end(), std::back_inserter(both));
            seed = std::move(both);
        }
        if (seed->empty()) break;
    }
    // 2. scan the seed (or every event) for prefix, contains and time
    std::vector<std::pair<const Filter*, std::string>> scans;
    for (const auto& f : q.filters)
        if (f.op == Op::prefix || f.op == Op::contains) scans.emplace_back(&f, lowercase(f.values.at(0)));

    QueryResult out;
    auto consider = [&](uint32_t id) {
        const Event& e = idx.event(id);
        for (const auto& [f, needle] : scans)
            if (!scan_match(e, *f, needle)) return;
        if (q.time && !in_time(e, *q.time)) return;
        ++out.total;
        if (out.ids.size() < static_cast<size_t>(q.limit)) out.ids.push_back(id);
    };
    if (seed) {
        for (uint32_t id : *seed) consider(id);
    } else {
        for (uint32_t id = 0; id < idx.size(); ++id) consider(id);
    }
    return out;
}

}  // namespace socgw
