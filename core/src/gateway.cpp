#include "socgw/gateway.hpp"

#include <algorithm>

namespace socgw {

namespace {

using Clock = std::chrono::steady_clock;

double ms_since(Clock::time_point t0) {
    return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

// The planner's query, or the reason it was rejected.
std::optional<Query> try_parse(const std::string& content, std::string& error, TimeMatch tm) {
    try {
        return parse_query(nlohmann::json::parse(content), tm);
    } catch (const QueryError& e) {
        error = e.what();
    } catch (const nlohmann::json::exception& e) {
        error = std::string("not valid JSON: ") + e.what();
    }
    return std::nullopt;
}

ChatResult call(Llm& llm, std::vector<ChatMessage> messages, const nlohmann::json& schema, int max_tokens,
                std::chrono::milliseconds timeout) {
    ChatRequest req;
    req.messages = std::move(messages);
    req.json_schema = schema;
    req.max_tokens = max_tokens;
    req.timeout = timeout;
    return llm.chat(req);
}

// Throws LlmError (the caller records it).
void reason(Llm& llm, AskResult& r, const Context& ctx, std::chrono::milliseconds timeout, int max_tokens) {
    r.reasoner_called = true;
    auto c = call(llm, ctx.messages, answer_json_schema(ctx.included), max_tokens, timeout);
    r.timings.reason_ms += c.wall_ms;
    r.timings.reason_prompt_tokens += c.prompt_tokens;
    r.answer_truncated = c.finish_reason == "length";
    r.answer = parse_answer(c.content, r.shown);
}

// M2 baseline only (TimeMatch::text): an @timestamp of the log, so the planner writes time
// ranges in the log's own format. It is the only log text in that planner prompt, so it passes
// only if it looks like a time: digits and separators, at most 40 characters (else the default
// example is used).
std::string_view timestamp_example(const Index& idx) {
    auto looks_like_time = [](std::string_view v) {
        if (v.empty() || v.size() > 40) return false;
        bool digit = false;
        for (char ch : v) {
            if (ch >= '0' && ch <= '9') digit = true;
            else if (std::string_view("-:.TZ +/").find(ch) == std::string_view::npos) return false;
        }
        return digit;
    };
    for (const Event& e : idx.events())
        for (const auto& [field, value] : e.fields)
            if (field == "@timestamp") return looks_like_time(value) ? std::string_view(value) : std::string_view();
    return {};
}

bool contains(const std::vector<uint32_t>& v, uint32_t x) { return std::find(v.begin(), v.end(), x) != v.end(); }

}  // namespace

std::string_view to_string(Mode m) { return m == Mode::retrieve ? "retrieve" : "stuff"; }

std::optional<Mode> parse_mode(std::string_view s) {
    if (s == "retrieve") return Mode::retrieve;
    if (s == "stuff") return Mode::stuff;
    return std::nullopt;
}

void apply_verification(AskResult& r, const Index& idx) {
    if (!r.answer.parsed || r.answer_truncated) {
        r.verification = Result{AnswerVerdict::malformed, std::nullopt, {}, {}};
        r.verification_mode = "malformed";
        return;
    }
    const bool single = r.mode == Mode::retrieve && r.query && r.query->answer_field &&
                        is_ioc_field(*r.query->answer_field) && r.retrieved.total == 1 && !r.shown.empty();
    if (single) {
        r.verification = verify_target(idx, r.retrieved.ids[0], *r.query->answer_field, r.answer.text);
        r.verification_mode = "target";
        for (uint32_t id : r.answer.evidence)
            if (!contains(r.shown, id)) r.verification.bad_citations.push_back(id);
        if (!r.verification.bad_citations.empty()) r.verification.verdict = AnswerVerdict::rejected;
    } else {
        r.verification = verify_cited(idx, r.answer.evidence, r.shown, r.answer.text);
        r.verification_mode = "cited";
    }
}

AskResult ask(Llm& llm, const Index& idx, std::string_view question, Mode mode, const AskOptions& opt) {
    const auto t_start = Clock::now();
    AskResult r;
    r.mode = mode;
    r.time_match = opt.time_match;
    auto fail = [&](const char* stage, const LlmError& e) {
        r.error = StageError{stage, e.kind, e.status, e.what()};
        r.timings.total_ms = ms_since(t_start);
    };
    auto verify_now = [&] {
        const auto t_v = Clock::now();
        apply_verification(r, idx);
        r.timings.verify_ms = ms_since(t_v);
        r.timings.total_ms = ms_since(t_start);
    };

    if (mode == Mode::stuff) {
        r.retrieved.ids.resize(idx.size());
        for (uint32_t i = 0; i < idx.size(); ++i) r.retrieved.ids[i] = i;
        r.retrieved.total = idx.size();
        const Context ctx = stuff_messages(question, idx);
        r.shown = r.retrieved.ids;
        r.context_included = ctx.included;
        try {
            reason(llm, r, ctx, opt.stuff_timeout, opt.answer_max_tokens);
        } catch (const LlmError& e) {
            fail("reason", e);
            return r;
        }
        verify_now();
        return r;
    }

    // 1. plan, with one retry on a rejected query
    const TimeMatch tm = opt.time_match;
    auto messages = planner_messages(question, tm, tm == TimeMatch::text ? timestamp_example(idx) : std::string_view());
    std::string error, last_reply;
    auto plan_call = [&] {
        auto c = call(llm, messages, query_json_schema(), opt.plan_max_tokens, opt.plan_timeout);
        ++r.timings.plan_calls;
        r.timings.plan_ms += c.wall_ms;
        r.timings.plan_prompt_tokens += c.prompt_tokens;
        last_reply = c.content;
        return c;
    };
    try {
        for (int attempt = 0; attempt < 2 && !r.query; ++attempt) {
            auto c = plan_call();
            r.query = try_parse(c.content, error, tm);
            if (!r.query) {
                messages.push_back({"assistant", c.content});
                messages.push_back({"user", "That query was rejected: " + error + "\nReply with a corrected query (JSON only)."});
            }
        }
    } catch (const LlmError& e) {
        fail("plan", e);
        return r;
    }
    if (!r.query) {
        r.query_error = error;
        r.answer = Answer{"The question could not be turned into a valid query.", {}, true, true};
        r.timings.total_ms = ms_since(t_start);
        return r;
    }
    // the range the question writes takes precedence over the planner's (normalized only)
    r.question_time_on = opt.question_time && tm == TimeMatch::normalized;
    const auto stated = r.question_time_on ? time_from_question(question) : std::nullopt;
    r.absent_fields_on = opt.drop_absent_fields;
    auto correct = [&](Query& q) {
        if (stated) r.question_time = apply_question_time(q, *stated);
        if (opt.drop_absent_fields) r.absent_dropped = drop_absent_fields(q, idx, question);
    };
    correct(*r.query);

    // 2. search; a query that finds nothing gets one more planner call with feedback
    auto t_q = Clock::now();
    r.retrieved = run_query(idx, *r.query);
    r.timings.query_ms = ms_since(t_q);
    if (r.retrieved.ids.empty()) {
        r.zero_result_retry = true;
        r.first_query = r.query;
        t_q = Clock::now();
        r.retry_feedback = zero_result_feedback(*r.query, check_filters(idx, *r.query));
        r.timings.query_ms += ms_since(t_q);
        messages.push_back({"assistant", last_reply});
        messages.push_back({"user", r.retry_feedback});
        try {
            auto c = plan_call();
            std::string second_error;
            if (auto second = try_parse(c.content, second_error, tm)) {  // else keep the first query
                correct(*second);
                t_q = Clock::now();
                r.retrieved = run_query(idx, *second);
                r.timings.query_ms += ms_since(t_q);
                r.query = std::move(second);
            }
        } catch (const LlmError& e) {
            fail("plan", e);
            return r;
        }
    }
    if (r.retrieved.ids.empty()) {
        r.answer = Answer{"No matching events.", {}, true, true};
        r.timings.total_ms = ms_since(t_start);
        return r;
    }

    // 3. reason over the lines that fit
    const Context ctx = reasoner_messages(question, idx, r.retrieved.ids, opt.max_context_chars);
    r.shown.assign(r.retrieved.ids.begin(), r.retrieved.ids.begin() + static_cast<std::ptrdiff_t>(ctx.included));
    r.context_included = ctx.included;
    try {
        reason(llm, r, ctx, opt.reason_timeout, opt.answer_max_tokens);
    } catch (const LlmError& e) {
        fail("reason", e);
        return r;
    }

    // 4. verify
    verify_now();
    return r;
}

nlohmann::json to_json(const AskResult& r, const Index& idx) {
    nlohmann::json items = nlohmann::json::array();
    for (const auto& i : r.verification.items) {
        items.push_back({{"type", std::string(to_string(i.ioc.type))},
                         {"value", i.ioc.value},
                         {"verdict", std::string(to_string(i.verdict))},
                         {"source_events", i.source_events},
                         {"line_distance", i.line_distance}});
    }
    // only cited events the model was shown (the others, possible in re-verified old records,
    // are in verification.bad_citations); "ref" is the [E#n] number the prompt showed
    nlohmann::json citations = nlohmann::json::array();
    for (uint32_t id : r.answer.evidence) {
        const auto at = std::find(r.shown.begin(), r.shown.end(), id);
        if (id >= idx.size() || at == r.shown.end()) continue;
        const Event& e = idx.event(id);
        citations.push_back({{"id", e.id}, {"ref", (at - r.shown.begin()) + 1}, {"line_no", e.line_no}, {"raw", e.raw}});
    }
    nlohmann::json error = nullptr;
    if (r.error)
        error = {{"stage", r.error->stage}, {"kind", std::string(to_string(r.error->kind))},
                 {"status", r.error->status}, {"message", r.error->message}};
    const auto& t = r.timings;
    return {
        {"mode", std::string(to_string(r.mode))},
        {"time_match", std::string(to_string(r.time_match))},
        {"verdict", std::string(to_string(r.verification.verdict))},
        {"error", error},
        {"answer",
         {{"text", r.answer.text}, {"evidence", r.answer.evidence}, {"not_found", r.answer.not_found},
          {"parsed", r.answer.parsed}, {"truncated", r.answer_truncated}}},
        {"query", r.query ? to_json(*r.query) : nlohmann::json(nullptr)},
        {"query_error", r.query_error},
        {"zero_result_retry", r.zero_result_retry},
        {"first_query", r.first_query ? to_json(*r.first_query) : nlohmann::json(nullptr)},
        {"retry_feedback", r.retry_feedback},
        {"question_time_on", r.question_time_on},
        {"question_time", r.question_time ? to_json(*r.question_time) : nlohmann::json(nullptr)},
        {"absent_fields_on", r.absent_fields_on},
        {"absent_fields_dropped", [&] {
             auto a = nlohmann::json::array();
             for (const auto& f : r.absent_dropped)
                 a.push_back({{"field", f.field}, {"op", std::string(to_string(f.op))}, {"values", f.values}});
             return a;
         }()},
        {"retrieved",{{"ids", r.retrieved.ids}, {"total", r.retrieved.total}}},
        {"context_included", r.context_included},
        {"reasoner_called", r.reasoner_called},
        {"verification",
         {{"mode", r.verification_mode},
          {"verdict", std::string(to_string(r.verification.verdict))},
          {"target_event", r.verification.target_event ? nlohmann::json(*r.verification.target_event)
                                                        : nlohmann::json(nullptr)},
          {"bad_citations", r.verification.bad_citations},
          {"items", items}}},
        {"citations", citations},
        {"timings",
         {{"plan_ms", t.plan_ms}, {"query_ms", t.query_ms}, {"reason_ms", t.reason_ms}, {"verify_ms", t.verify_ms},
          {"total_ms", t.total_ms}, {"plan_calls", t.plan_calls}, {"plan_prompt_tokens", t.plan_prompt_tokens},
          {"reason_prompt_tokens", t.reason_prompt_tokens}}},
    };
}

}  // namespace socgw
