#include "socgw/query_exec.hpp"

#include <algorithm>
#include <cctype>
#include <iterator>
#include <optional>
#include <string>

#include "socgw/ip_range.hpp"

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

// M2: @timestamp compared as text (TimeMatch::text, the baseline of the M3 comparison)
bool in_time_as_text(const Event& e, const TimeRange& t) {
    for (const auto& [field, value] : e.fields)
        if (field == "@timestamp" && value >= t.from && value <= t.to) return true;
    return false;
}

bool has_field(const Event& e, std::string_view field) {
    return std::any_of(e.fields.begin(), e.fields.end(), [&](const auto& p) { return p.first == field; });
}

bool negated(Op op) { return op == Op::ne || op == Op::not_in || op == Op::not_cidr; }

// cidr: a value is a valid IP inside a range. not_cidr: the field is present, every value is a
// valid IP, and none is inside a range. A non-IP value matches neither.
bool cidr_match(const Event& e, const Filter& f, const std::vector<IpRange>& ranges) {
    bool any_value = false, inside = false;
    for (const auto& [field, value] : e.fields) {
        if (field != f.field) continue;
        any_value = true;
        const auto ip = parse_ip(value);
        if (!ip) return false;
        inside = inside || std::any_of(ranges.begin(), ranges.end(), [&](const IpRange& r) { return ip_in_range(*ip, r); });
    }
    if (!any_value) return false;
    return f.op == Op::cidr ? inside : !inside;
}

}  // namespace

QueryResult run_query(const Index& idx, const Query& q) {
    const bool normalized = q.time_match == TimeMatch::normalized;
    std::optional<std::pair<LogTime, LogTime>> range;  // normalized: read once, not per event
    if (q.time && normalized) range = read_time_range(*q.time);
    auto in_time = [&](uint32_t id) {
        if (!range) return in_time_as_text(idx.event(id), *q.time);
        const auto& t = idx.time(id);
        return t && in_range(*t, range->first, range->second);
    };
    // eq/in/ne/not_in on a time field (normalized): each value is a range of the unit it writes
    struct TimeFilter {
        const Filter* f;
        std::vector<std::pair<LogTime, LogTime>> ranges;
    };
    std::vector<TimeFilter> time_filters;
    auto as_time = [&](const Filter& f) {
        return normalized && is_time_field(f.field) &&
               (f.op == Op::eq || f.op == Op::in || f.op == Op::ne || f.op == Op::not_in);
    };
    for (const auto& f : q.filters) {
        if (!as_time(f)) continue;
        TimeFilter tf{&f, {}};
        for (const auto& v : f.values) tf.ranges.push_back(read_time_value(f.field, v));
        time_filters.push_back(std::move(tf));
    }
    auto time_filter_match = [](const Event& e, const TimeFilter& tf) {
        bool present = false;
        for (const auto& [field, value] : e.fields) {
            if (field != tf.f->field) continue;
            present = true;
            const auto t = parse_time(value, Bound::from);
            if (t && std::any_of(tf.ranges.begin(), tf.ranges.end(),
                                 [&](const auto& r) { return in_range(*t, r.first, r.second); }))
                return !negated(tf.f->op);
        }
        return present && negated(tf.f->op);
    };
    // ne / not_in (not on a time field): present, and not among the events eq / in would select
    std::vector<std::pair<const Filter*, std::vector<uint32_t>>> excluded;
    for (const auto& f : q.filters)
        if ((f.op == Op::ne || f.op == Op::not_in) && !as_time(f)) excluded.emplace_back(&f, indexed(idx, f));
    std::vector<std::pair<const Filter*, std::vector<IpRange>>> cidrs;
    for (const auto& f : q.filters) {
        if (f.op != Op::cidr && f.op != Op::not_cidr) continue;
        std::vector<IpRange> ranges;
        for (const auto& v : f.values)
            if (const auto r = parse_ip_range(v)) ranges.push_back(*r);  // parse_query refused bad ones
        cidrs.emplace_back(&f, std::move(ranges));
    }
    // 1. seed with the indexed filters (eq, in), intersected
    std::optional<std::vector<uint32_t>> seed;
    for (const auto& f : q.filters) {
        if ((f.op != Op::eq && f.op != Op::in) || as_time(f)) continue;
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
        for (const auto& tf : time_filters)
            if (!time_filter_match(e, tf)) return;
        for (const auto& [f, eq_ids] : excluded)
            if (!has_field(e, f->field) || std::binary_search(eq_ids.begin(), eq_ids.end(), id)) return;
        for (const auto& [f, ranges] : cidrs)
            if (!cidr_match(e, *f, ranges)) return;
        if (q.time && !in_time(id)) return;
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

std::vector<Filter> drop_absent_fields(Query& q, const Index& idx, std::string_view text) {
    const std::string low = lowercase(text);
    auto word = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; };
    auto written = [&](const std::string& value) {
        const std::string v = lowercase(value);
        if (v.empty()) return false;
        for (size_t at = low.find(v); at != std::string::npos; at = low.find(v, at + 1)) {
            const bool before = at == 0 || !word(low[at - 1]);
            const bool after = at + v.size() == low.size() || !word(low[at + v.size()]);
            if (before && after) return true;
        }
        return false;
    };
    std::vector<bool> drop(q.filters.size(), false);
    size_t dropping = 0;
    for (size_t i = 0; i < q.filters.size(); ++i) {
        const Filter& f = q.filters[i];
        drop[i] = idx.events_with(f.field) == 0 && std::none_of(f.values.begin(), f.values.end(), written);
        dropping += drop[i];
    }
    std::vector<Filter> keep, dropped;
    if (dropping == 0 || (dropping == q.filters.size() && !q.time)) return dropped;
    for (size_t i = 0; i < q.filters.size(); ++i) (drop[i] ? dropped : keep).push_back(std::move(q.filters[i]));
    q.filters = std::move(keep);
    return dropped;
}

namespace {

bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    return true;
}

bool is_query_field(std::string_view field) {
    const auto& f = query_fields();
    return std::find(f.begin(), f.end(), field) != f.end();
}

size_t count_alone(const Index& idx, Query q) {
    q.limit = 1;  // only the total is needed
    return run_query(idx, q).total;
}

}  // namespace

std::vector<ValueSite> find_value_sites(const Index& idx, std::string_view value, size_t max_sites) {
    std::vector<ValueSite> sites;
    if (value.empty()) return sites;
    std::vector<size_t> in_this_event;  // indexes into `sites` already counted for the event
    for (const Event& e : idx.events()) {
        in_this_event.clear();
        for (const auto& [field, v] : e.fields) {
            if (!iequals(v, value) || !is_query_field(field)) continue;
            auto it = std::find_if(sites.begin(), sites.end(), [&](const ValueSite& s) { return s.field == field; });
            if (it == sites.end()) {
                sites.push_back({field, v, 0});
                it = sites.end() - 1;
            }
            const auto at = static_cast<size_t>(it - sites.begin());
            if (std::find(in_this_event.begin(), in_this_event.end(), at) != in_this_event.end()) continue;
            in_this_event.push_back(at);
            ++it->events;
        }
    }
    std::stable_sort(sites.begin(), sites.end(),
                     [](const ValueSite& a, const ValueSite& b) { return a.events > b.events; });
    if (sites.size() > max_sites) sites.resize(max_sites);
    return sites;
}

QueryCheck check_filters(const Index& idx, const Query& q) {
    QueryCheck c;
    for (const auto& f : q.filters) {
        Query alone;
        alone.filters = {f};
        FilterCheck fc;
        fc.matches = count_alone(idx, alone);
        // a filter that matches something is not why the result is empty; for a negated or
        // cidr filter, where else its values occur is no help
        const bool looks_up_values = f.op == Op::eq || f.op == Op::in || f.op == Op::prefix || f.op == Op::contains;
        if (fc.matches == 0 && looks_up_values)
            for (const auto& v : f.values) fc.missing.emplace_back(v, find_value_sites(idx, v));
        c.filters.push_back(std::move(fc));
    }
    if (q.time) {
        Query alone;
        alone.time = q.time;
        alone.time_match = q.time_match;
        c.time_matches = count_alone(idx, alone);
    }
    return c;
}

}  // namespace socgw
