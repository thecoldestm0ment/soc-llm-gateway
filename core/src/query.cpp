#include "socgw/query.hpp"

#include <algorithm>

#include "socgw/ip_range.hpp"

namespace socgw {

namespace {

bool contains(const std::vector<std::string_view>& list, std::string_view s) {
    return std::find(list.begin(), list.end(), s) != list.end();
}

nlohmann::json enum_of(const std::vector<std::string_view>& list) {
    auto a = nlohmann::json::array();
    for (auto s : list) a.push_back(std::string(s));
    return a;
}

void only_keys(const nlohmann::json& obj, std::initializer_list<std::string_view> allowed, std::string_view where) {
    for (const auto& [key, value] : obj.items()) {
        (void)value;
        if (std::find(allowed.begin(), allowed.end(), key) == allowed.end())
            throw QueryError(std::string("unknown key \"") + key + "\" in " + std::string(where));
    }
}

std::string as_string(const nlohmann::json& v, std::string_view what) {
    if (!v.is_string()) throw QueryError(std::string(what) + " must be a string");
    return v.get<std::string>();
}

constexpr Op kOps[] = {Op::eq, Op::ne, Op::in, Op::not_in, Op::prefix, Op::contains, Op::cidr, Op::not_cidr};

std::string op_list() {
    std::string s;
    for (Op o : kOps) s += (s.empty() ? "" : ", ") + std::string(to_string(o));
    return s;
}

Op parse_op(const std::string& s) {
    for (Op o : kOps)
        if (s == to_string(o)) return o;
    throw QueryError("unknown op \"" + s + "\" (" + op_list() + ")");
}

}  // namespace

bool single_value(Op op) { return op == Op::eq || op == Op::ne || op == Op::prefix || op == Op::contains; }

bool is_ip_field(std::string_view field) { return field == "source.ip" || field == "destination.ip"; }

const std::vector<std::string_view>& query_fields() {
    // no @timestamp: times go in "time" (M3 run: Llama put both ends of a range in an
    // @timestamp "in" filter, with a made-up year, instead of writing a range)
    static const std::vector<std::string_view> f = {
        "event.code", "host.name", "user.name",
        "process.executable", "process.pid", "process.start", "process.command_line",
        "process.parent.executable", "process.parent.pid",
        "process.hash.md5", "process.hash.sha1", "process.hash.sha256",
        "dll.path", "dll.hash.sha256",
        "source.ip", "source.port", "destination.ip", "destination.port",
        "file.path",
        "event.action", "process.name", "message",  // sshd lines (event.action: accepted_publickey, ...)
    };
    return f;
}

const std::vector<std::string_view>& answer_fields() {
    static const std::vector<std::string_view> f = {
        "process.hash.md5", "process.hash.sha1", "process.hash.sha256", "dll.hash.sha256",
        "source.ip", "destination.ip", "process.pid", "process.executable", "user.name",
    };
    return f;
}

std::string_view to_string(Op op) {
    switch (op) {
        case Op::eq: return "eq";
        case Op::ne: return "ne";
        case Op::in: return "in";
        case Op::not_in: return "not_in";
        case Op::prefix: return "prefix";
        case Op::contains: return "contains";
        case Op::cidr: return "cidr";
        case Op::not_cidr: return "not_cidr";
    }
    return "?";
}

const nlohmann::json& query_json_schema() {
    static const nlohmann::json schema = [] {
        nlohmann::json filter = {
            {"type", "object"},
            {"properties",
             {{"field", {{"type", "string"}, {"enum", enum_of(query_fields())}}},
              {"op", {{"type", "string"}, {"enum", [] {
                          auto a = nlohmann::json::array();
                          for (Op o : kOps) a.push_back(std::string(to_string(o)));
                          return a;
                      }()}}},
              {"values",
               {{"type", "array"}, {"items", {{"type", "string"}}}, {"minItems", 1}, {"maxItems", kMaxValues}}}}},
            {"required", {"field", "op", "values"}},
            {"additionalProperties", false}};
        nlohmann::json time = {{"type", "object"},
                               {"properties", {{"from", {{"type", "string"}}}, {"to", {{"type", "string"}}}}},
                               {"required", {"from", "to"}},
                               {"additionalProperties", false}};
        return nlohmann::json{
            {"type", "object"},
            {"properties",
             {{"filters", {{"type", "array"}, {"items", filter}, {"maxItems", kMaxFilters}}},
              {"time", time},
              // required but nullable: the model has to decide it every time (M2: Llama left it
              // out of every S6 query when it was optional)
              {"answer_field",
               {{"anyOf", {{{"type", "string"}, {"enum", enum_of(answer_fields())}}, {{"type", "null"}}}}}},
              {"limit", {{"type", "integer"}, {"minimum", 1}, {"maximum", kMaxLimit}}}}},
            {"required", {"filters", "answer_field", "limit"}},
            {"additionalProperties", false}};
    }();
    return schema;
}

std::string_view to_string(TimeMatch m) { return m == TimeMatch::text ? "text" : "normalized"; }

std::optional<TimeMatch> parse_time_match(std::string_view s) {
    if (s == "normalized") return TimeMatch::normalized;
    if (s == "text") return TimeMatch::text;
    return std::nullopt;
}

std::pair<LogTime, LogTime> read_time_range(const TimeRange& t) {
    auto read = [](const std::string& v, Bound b, const char* name) {
        std::string why;
        if (auto lt = parse_time(v, b, &why)) return *lt;
        // the value is the planner's text: cut it so a long one does not flood the retry prompt
        const std::string shown = v.size() > 60 ? v.substr(0, 60) + "..." : v;
        throw QueryError(std::string(name) + " \"" + shown + "\": " + why);
    };
    const LogTime from = read(t.from, Bound::from, "time.from");
    const LogTime to = read(t.to, Bound::to, "time.to");
    if (!range_ordered(from, to))
        throw QueryError("time.from is after time.to (read as " + format_time(from) + " and " + format_time(to) + ")");
    return {from, to};
}

bool is_time_field(std::string_view field) { return field == "process.start" || field == "@timestamp"; }

std::pair<LogTime, LogTime> read_time_value(std::string_view field, const std::string& value) {
    std::string why;
    const auto from = parse_time(value, Bound::from, &why);
    const auto to = from ? parse_time(value, Bound::to, &why) : std::nullopt;
    if (!from || !to) {
        const std::string shown = value.size() > 60 ? value.substr(0, 60) + "..." : value;
        throw QueryError(std::string(field) + " \"" + shown + "\": " + why);
    }
    return {*from, *to};
}

Query parse_query(const nlohmann::json& j, TimeMatch tm) {
    if (!j.is_object()) throw QueryError("the query must be a JSON object");
    only_keys(j, {"filters", "time", "answer_field", "limit"}, "the query");
    Query q;
    q.time_match = tm;

    if (const auto f = j.find("filters"); f != j.end()) {
        if (!f->is_array()) throw QueryError("filters must be an array");
        if (f->size() > kMaxFilters) throw QueryError("at most " + std::to_string(kMaxFilters) + " filters");
        for (const auto& item : *f) {
            if (!item.is_object()) throw QueryError("a filter must be an object");
            only_keys(item, {"field", "op", "values"}, "a filter");
            if (!item.contains("field") || !item.contains("op") || !item.contains("values"))
                throw QueryError("a filter needs field, op and values");
            Filter flt;
            flt.field = as_string(item["field"], "field");
            if (flt.field == "@timestamp")
                throw QueryError("@timestamp is not a filter field: put times in \"time\": {\"from\": ..., \"to\": ...}");
            if (!contains(query_fields(), flt.field)) throw QueryError("field \"" + flt.field + "\" is not allowed");
            flt.op = parse_op(as_string(item["op"], "op"));
            const auto& vals = item["values"];
            if (!vals.is_array() || vals.empty()) throw QueryError("values must be a non-empty array");
            if (vals.size() > kMaxValues) throw QueryError("at most " + std::to_string(kMaxValues) + " values");
            if (single_value(flt.op) && vals.size() != 1)
                throw QueryError(std::string("op ") + std::string(to_string(flt.op)) + " takes exactly one value");
            for (const auto& v : vals) flt.values.push_back(as_string(v, "a value"));
            if (flt.op == Op::cidr || flt.op == Op::not_cidr) {
                if (!is_ip_field(flt.field))
                    throw QueryError(std::string("op ") + std::string(to_string(flt.op)) +
                                     " works on IP fields only (source.ip, destination.ip), not " + flt.field);
                for (const auto& v : flt.values) {
                    std::string why;
                    if (!parse_ip_range(v, &why)) {
                        const std::string shown = v.size() > 60 ? v.substr(0, 60) + "..." : v;
                        throw QueryError(flt.field + " \"" + shown + "\": " + why);
                    }
                }
            }
            if (tm == TimeMatch::normalized && is_time_field(flt.field) &&
                (flt.op == Op::eq || flt.op == Op::in || flt.op == Op::ne || flt.op == Op::not_in))
                for (const auto& v : flt.values) read_time_value(flt.field, v);  // throws with the reason
            q.filters.push_back(std::move(flt));
        }
    }
    if (const auto t = j.find("time"); t != j.end() && !t->is_null()) {
        if (!t->is_object()) throw QueryError("time must be an object");
        only_keys(*t, {"from", "to"}, "time");
        if (!t->contains("from") || !t->contains("to")) throw QueryError("time needs from and to");
        q.time = TimeRange{as_string((*t)["from"], "time.from"), as_string((*t)["to"], "time.to")};
        if (tm == TimeMatch::normalized) read_time_range(*q.time);  // throws with the reason
    }
    if (const auto a = j.find("answer_field"); a != j.end() && !a->is_null()) {
        auto field = as_string(*a, "answer_field");
        if (!contains(answer_fields(), field)) throw QueryError("answer_field \"" + field + "\" is not allowed");
        q.answer_field = std::move(field);
    }
    if (const auto l = j.find("limit"); l != j.end()) {
        if (!l->is_number_integer()) throw QueryError("limit must be an integer");
        q.limit = l->get<int>();
    }
    if (q.limit < 1 || q.limit > kMaxLimit) throw QueryError("limit must be 1.." + std::to_string(kMaxLimit));
    if (q.filters.empty() && !q.time) throw QueryError("the query has no filters and no time range (it would select every event)");
    return q;
}

nlohmann::json to_json(const Query& q) {
    nlohmann::json j = {{"filters", nlohmann::json::array()}, {"limit", q.limit}};
    for (const auto& f : q.filters)
        j["filters"].push_back({{"field", f.field}, {"op", std::string(to_string(f.op))}, {"values", f.values}});
    if (q.time) j["time"] = {{"from", q.time->from}, {"to", q.time->to}};
    if (q.answer_field) j["answer_field"] = *q.answer_field;
    return j;
}

}  // namespace socgw
