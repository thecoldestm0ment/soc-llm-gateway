// socgw-reverify --tasks <tasks.jsonl> --in <results.jsonl> --out <results.reverified.jsonl>
// Re-checks recorded bench answers with the current verification code, without any LLM call:
// the recorded query runs again on the task's index (built from exported Sysmon fields when the
// task file has them) and the recorded answer is verified again. Records that cannot be
// re-checked (old-format errors of retrieve runs) are copied with "needs_rerun": true.
// --drop-absent: before the recorded query runs, drop its filters on fields the log lacks
// (drop_absent_fields, with the task's question): what that correction would have done to the
// recorded planner output (an estimate: a live run could have skipped or changed the retry).

#include <fstream>
#include <iostream>
#include <map>
#include <unordered_map>

#include "bench.hpp"

int main(int argc, char** argv) {
    std::string tasks, in_path, out_path;
    bool drop_absent = false;
    for (int i = 1; i < argc; ++i) {
        const std::string f = argv[i];
        if (f == "--drop-absent") { drop_absent = true; continue; }
        if (i + 1 >= argc) { std::cerr << "socgw-reverify: missing value for " << f << "\n"; return 2; }
        const std::string v = argv[++i];
        if (f == "--tasks") tasks = v;
        else if (f == "--in") in_path = v;
        else if (f == "--out") out_path = v;
        else { std::cerr << "socgw-reverify: unknown option " << f << "\n"; return 2; }
    }
    if (tasks.empty() || in_path.empty() || out_path.empty() || in_path == out_path) {
        std::cerr << "usage: socgw-reverify --tasks <tasks.jsonl> --in <results.jsonl> --out <other.jsonl>\n";
        return 2;
    }

    // the tasks the records refer to
    std::unordered_map<std::string, nlohmann::json> needed;
    {
        std::ifstream in(in_path);
        std::string line;
        while (std::getline(in, line)) {
            try {
                needed[nlohmann::json::parse(line).at("key").get<std::string>()] = nullptr;
            } catch (const std::exception&) {
            }
        }
    }
    std::unordered_map<std::string, socgw::BenchTask> by_key;
    {
        std::ifstream in(tasks);
        std::string line;
        while (std::getline(in, line)) {
            auto j = nlohmann::json::parse(line);
            const auto key = j.at("key").get<std::string>();
            if (needed.count(key)) by_key.emplace(key, socgw::parse_bench_task(j));
        }
    }

    std::ifstream in(in_path);
    std::ofstream out(out_path);
    std::map<std::string, long> changes;
    long n = 0, rerun = 0, cut = 0;
    std::string line;
    while (std::getline(in, line)) {
        nlohmann::json old;
        try {
            old = nlohmann::json::parse(line);
        } catch (const std::exception&) {
            ++cut;  // a line cut by a crash
            continue;
        }
        const auto it = by_key.find(old.at("key").get<std::string>());
        if (it == by_key.end()) {
            std::cerr << "socgw-reverify: no task " << old["key"] << " in " << tasks << "\n";
            return 1;
        }
        const auto rec = socgw::reverify_record(it->second, old, drop_absent);
        out << rec.dump() << "\n";
        if (!out) {
            std::cerr << "socgw-reverify: writing " << out_path << " failed\n";
            return 1;
        }
        ++n;
        if (rec.value("needs_rerun", false)) ++rerun;
        const auto before = old.value("verdict", nlohmann::json(nullptr));
        const auto after = rec.value("verdict", nlohmann::json(nullptr));
        ++changes[(before.is_null() ? std::string("-") : before.get<std::string>()) + " -> " +
                  (after.is_null() ? std::string("-") : after.get<std::string>())];
    }
    std::cout << "re-verified " << n << " records (" << rerun << " need a rerun, " << cut << " cut lines skipped)\n";
    for (const auto& [k, v] : changes) std::cout << "  " << k << ": " << v << "\n";
    return 0;
}
