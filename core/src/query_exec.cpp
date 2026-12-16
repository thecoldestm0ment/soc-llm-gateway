#include "socgw/query_exec.hpp"

#include <algorithm>
#include <cctype>
#include <iterator>
#include <optional>
#include <string>
#include <utility>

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

namespace {

// One of the filter's values is in `low_text` (lowercase) as a whole word.
bool any_written(std::string_view low_text, const Filter& f) {
    return std::any_of(f.values.begin(), f.values.end(),
                       [&](const std::string& v) { return occurs_as_word(low_text, lowercase(v)); });
}

// Moves the marked filters out of the query.
std::vector<Filter> take_filters(Query& q, const std::vector<bool>& marked) {
    std::vector<Filter> keep, taken;
    for (size_t i = 0; i < q.filters.size(); ++i) (marked[i] ? taken : keep).push_back(std::move(q.filters[i]));
    q.filters = std::move(keep);
    return taken;
}

}  // namespace

std::vector<Filter> drop_absent_fields(Query& q, const Index& idx, std::string_view text) {
    const std::string low = lowercase(text);
    std::vector<bool> drop;
    for (const Filter& f : q.filters)
        drop.push_back(idx.events_with(f.field) == 0 && !any_written(low, f));
    if (std::find(drop.begin(), drop.end(), false) == drop.end() && !q.time) return {};
    return take_filters(q, drop);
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

bool looks_up_values(const Filter& f) {
    return (f.op == Op::eq || f.op == Op::in || f.op == Op::prefix || f.op == Op::contains) && !is_time_field(f.field);
}

bool value_in_log(const Index& idx, const Filter& f, std::string_view value) {
    // The fields, then the raw lines (some have no fields). A raw line alone is not enough: the
    // gateway names an action "accepted_password" where the line says "Accepted password", and JSON
    // escapes a path's backslashes.
    const std::string v = lowercase(value);
    const bool word = f.op == Op::eq || f.op == Op::in;
    for (const Event& e : idx.events())
        for (const auto& field : e.fields) {
            const std::string held = lowercase(field.second);
            if (word ? occurs_as_word(held, v) : held.find(v) != std::string::npos) return true;
        }
    return word ? idx.occurs_as_word(v) : idx.occurs_in_text(v);
}

std::vector<Filter> drop_absent_values(Query& q, const Index& idx, std::string_view text) {
    const std::string low = lowercase(text);
    std::vector<bool> drop;
    for (const Filter& f : q.filters)
        drop.push_back(looks_up_values(f) && !any_written(low, f) &&
                       std::none_of(f.values.begin(), f.values.end(), [&](const auto& v) { return value_in_log(idx, f, v); }));
    if (std::find(drop.begin(), drop.end(), false) == drop.end()) return {};
    return take_filters(q, drop);
}

std::vector<Filter> read_file_names(Query& q, const Index& idx) {
    // the distinct values of `field` whose last part is `name`
    auto paths = [&](std::string_view field, std::string_view name) {
        std::vector<std::string> out;
        if (name.empty() || name.find_first_of("\\/") != std::string_view::npos) return out;
        for (const Event& e : idx.events())
            for (const auto& [f, path] : e.fields) {
                if (f != field) continue;
                const auto at = path.find_last_of("\\/");
                const auto last = std::string_view(path).substr(at == std::string::npos ? 0 : at + 1);
                if (iequals(last, name) && std::find(out.begin(), out.end(), path) == out.end()) out.push_back(path);
            }
        return out;
    };
    std::vector<Filter> as_written;
    for (Filter& f : q.filters) {
        const bool positive = f.op == Op::eq || f.op == Op::in;
        if (!positive && f.op != Op::ne && f.op != Op::not_in) continue;
        Filter read = f;
        if (f.field == "process.name") {
            if (!positive || !indexed(idx, f).empty()) continue;
            read.field = "process.executable";
        } else if (f.field != "process.executable" && f.field != "process.parent.executable" && f.field != "file.path" &&
                   f.field != "dll.path") {
            continue;
        }
        bool found = false;
        read.values.clear();
        auto add = [&](const std::string& v) {
            if (std::find(read.values.begin(), read.values.end(), v) == read.values.end()) read.values.push_back(v);
        };
        for (const auto& v : f.values) {
            const auto ps = paths(read.field, v);
            found = found || std::any_of(ps.begin(), ps.end(), [&](const auto& p) { return p != v; });
            if (ps.empty()) add(v);
            for (const auto& p : ps) add(p);
        }
        if (!found || read.values.size() > kMaxValues) continue;
        if (read.values.size() > 1) read.op = positive ? Op::in : Op::not_in;
        as_written.push_back(std::exchange(f, std::move(read)));
    }
    return as_written;
}

std::vector<Filter> drop_idle_negations(Query& q, const Index& idx) {
    auto negated = [](const Filter& f) { return f.op == Op::ne || f.op == Op::not_in || f.op == Op::not_cidr; };
    Query rest = q;
    std::erase_if(rest.filters, negated);
    if (rest.filters.empty() || rest.filters.size() == q.filters.size()) return {};
    rest.limit = static_cast<int>(std::max<size_t>(idx.size(), 1));
    const auto ids = run_query(idx, rest).ids;
    if (ids.empty()) return {};
    std::vector<bool> drop;
    for (const Filter& f : q.filters)
        drop.push_back(negated(f) && std::none_of(ids.begin(), ids.end(), [&](uint32_t id) {
            const auto& fields = idx.event(id).fields;
            return std::any_of(fields.begin(), fields.end(), [&](const auto& kv) { return kv.first == f.field; });
        }));
    if (std::find(drop.begin(), drop.end(), true) == drop.end()) return {};
    return take_filters(q, drop);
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
