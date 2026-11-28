#pragma once
// Offline evaluation of the verifier on exported S8 trials (tools/export_s8_eval.py).
// The records are GPL-3.0-derived: read them from data/private/ only.

#include <cstddef>
#include <map>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "iocgw/event.hpp"

namespace iocgw::eval {

struct Record {
    std::string key, model_id, kv;
    int length = 0;
    std::vector<std::string> lines;  // the document, one log line each
    Fields target;                   // ECS where-pairs of the asked event
    std::string gold, output, label; // label: memory-cliff s8_error_kind
};

Record parse_record(const nlohmann::json& j);

struct Counts {
    size_t n = 0, correct = 0, correct_blocked = 0, wrong = 0, wrong_blocked = 0;
};

struct Report {
    Counts total;
    size_t lines = 0, unparsed_lines = 0;
    std::map<std::string, std::map<std::string, size_t>> answer_xtab;      // label -> answer verdict -> n
    std::map<std::string, std::map<std::string, size_t>> first_item_xtab;  // label -> first item verdict ("none") -> n
    std::map<std::string, Counts> by_condition;                            // "model_id|kv" -> counts
};

// Builds the record's index, verifies its output against Target{target, "process.hash.sha256"}
// and adds the outcome to `report`. "Blocked" means any answer verdict but verified.
void add(Report& report, const Record& r);

nlohmann::json to_json(const Report& report);

}  // namespace iocgw::eval
