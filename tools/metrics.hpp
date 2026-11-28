#pragma once
// Prometheus text-format metrics for socgw-server. Lock-free counters: safe from the
// server's worker threads.
//   socgw_asks_total{mode,verdict}          counter
//   socgw_llm_errors_total{kind}            counter
//   socgw_stage_seconds{stage}              histogram (plan, query, reason, verify, total)
//   socgw_index_events                      gauge

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

#include "socgw/gateway.hpp"

namespace socgw {

class Metrics {
public:
    static constexpr std::array<double, 11> kBuckets{0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10, 30, 60, 120};

    void record(const AskResult& r);
    void record_error(LlmError::Kind kind);
    std::string render(size_t index_events) const;

private:
    void observe(size_t stage, double ms);

    std::array<std::array<std::atomic<uint64_t>, 6>, 2> asks_{};    // mode x verdict (AnswerVerdict order)
    std::array<std::atomic<uint64_t>, 4> errors_{};                 // LlmError::Kind
    std::array<std::array<std::atomic<uint64_t>, 12>, 5> buckets_{};  // stage x (kBuckets, +Inf), not cumulative
    std::array<std::atomic<uint64_t>, 5> count_{}, sum_us_{};
};

}  // namespace socgw
