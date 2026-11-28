#include "metrics.hpp"

#include <cstdio>

namespace socgw {

namespace {
constexpr std::array<const char*, 5> kStages{"plan", "query", "reason", "verify", "total"};
constexpr std::array<const char*, 2> kModes{"retrieve", "stuff"};
constexpr std::array<const char*, 6> kVerdicts{"verified", "rejected", "no_ioc", "no_target", "ambiguous_target",
                                               "malformed"};
constexpr std::array<const char*, 4> kKinds{"connect", "timeout", "http_status", "bad_response"};

std::string num(double v) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%g", v);
    return buf;
}
}  // namespace

void Metrics::observe(size_t stage, double ms) {
    const double s = ms / 1000.0;
    size_t b = 0;
    while (b < kBuckets.size() && s > kBuckets[b]) ++b;
    buckets_[stage][b].fetch_add(1, std::memory_order_relaxed);
    count_[stage].fetch_add(1, std::memory_order_relaxed);
    sum_us_[stage].fetch_add(static_cast<uint64_t>(ms * 1000.0), std::memory_order_relaxed);
}

void Metrics::record(const AskResult& r) {
    asks_[r.mode == Mode::retrieve ? 0 : 1][static_cast<size_t>(r.verification.verdict)].fetch_add(
        1, std::memory_order_relaxed);
    const auto& t = r.timings;
    if (r.mode == Mode::retrieve) {
        observe(0, t.plan_ms);
        observe(1, t.query_ms);
    }
    if (r.reasoner_called) observe(2, t.reason_ms);
    observe(3, t.verify_ms);
    observe(4, t.total_ms);
}

void Metrics::record_error(LlmError::Kind kind) {
    errors_[static_cast<size_t>(kind)].fetch_add(1, std::memory_order_relaxed);
}

std::string Metrics::render(size_t index_events) const {
    std::string o;
    o += "# HELP socgw_asks_total Questions answered, by mode and verdict.\n# TYPE socgw_asks_total counter\n";
    for (size_t m = 0; m < kModes.size(); ++m)
        for (size_t v = 0; v < kVerdicts.size(); ++v)
            o += std::string("socgw_asks_total{mode=\"") + kModes[m] + "\",verdict=\"" + kVerdicts[v] + "\"} " +
                 std::to_string(asks_[m][v].load(std::memory_order_relaxed)) + "\n";
    o += "# HELP socgw_llm_errors_total Failed llama-server calls, by kind.\n# TYPE socgw_llm_errors_total counter\n";
    for (size_t k = 0; k < kKinds.size(); ++k)
        o += std::string("socgw_llm_errors_total{kind=\"") + kKinds[k] + "\"} " +
             std::to_string(errors_[k].load(std::memory_order_relaxed)) + "\n";
    o += "# HELP socgw_stage_seconds Time per pipeline stage.\n# TYPE socgw_stage_seconds histogram\n";
    for (size_t s = 0; s < kStages.size(); ++s) {
        uint64_t cumulative = 0;
        for (size_t b = 0; b <= kBuckets.size(); ++b) {
            cumulative += buckets_[s][b].load(std::memory_order_relaxed);
            const std::string le = b < kBuckets.size() ? num(kBuckets[b]) : "+Inf";
            o += std::string("socgw_stage_seconds_bucket{stage=\"") + kStages[s] + "\",le=\"" + le + "\"} " +
                 std::to_string(cumulative) + "\n";
        }
        o += std::string("socgw_stage_seconds_sum{stage=\"") + kStages[s] + "\"} " +
             num(static_cast<double>(sum_us_[s].load(std::memory_order_relaxed)) / 1e6) + "\n";
        o += std::string("socgw_stage_seconds_count{stage=\"") + kStages[s] + "\"} " +
             std::to_string(count_[s].load(std::memory_order_relaxed)) + "\n";
    }
    o += "# HELP socgw_index_events Events in the index.\n# TYPE socgw_index_events gauge\n";
    o += "socgw_index_events " + std::to_string(index_events) + "\n";
    return o;
}

}  // namespace socgw
