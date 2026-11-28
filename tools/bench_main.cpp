// socgw-bench --tasks <tasks.jsonl> --model-id <id> --mode retrieve|stuff --kv <label>
//             --out <results.jsonl> [--llm http://127.0.0.1:8090] [--scenario S8|S6] [--max N]
// Runs every task of the model (and scenario) not yet in --out, appending one line each
// (flushed and fsynced). Run the same command again to resume after a stop.

#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <map>

#include "bench.hpp"
#include "socgw/sysmon_line.hpp"

namespace {
struct Args {
    std::string tasks, model_id, kv, out, llm = "http://127.0.0.1:8090", scenario;
    std::string mode = "retrieve";
    long max = -1;
    bool parse_only = false;  // no LLM: report how many document lines the parsers read
};

// --parse-only: lines, unparsed lines and unparsed answer lines per scenario, over every task.
int parse_only(const Args& a) {
    std::ifstream in(a.tasks);
    std::map<std::string, std::array<long, 4>> by;  // scenario -> tasks, lines, unparsed, gold unparsed
    std::string line;
    while (std::getline(in, line)) {
        const auto j = nlohmann::json::parse(line);
        if (!a.model_id.empty() && j.at("model_id") != a.model_id) continue;
        const auto t = socgw::parse_bench_task(j);
        auto& c = by[t.scenario];
        ++c[0];
        for (uint32_t i = 0; i < t.lines.size(); ++i) {
            const bool empty = socgw::make_event(i, i, t.lines[i]).fields.empty();
            ++c[1];
            c[2] += empty;
            c[3] += empty && i == t.gold_line;
        }
    }
    for (const auto& [sc, c] : by)
        std::cout << sc << ": " << c[0] << " tasks, " << c[1] << " lines, " << c[2] << " unparsed, " << c[3]
                  << " answer lines unparsed\n";
    return 0;
}

bool parse(int argc, char** argv, Args& a, std::string& err) {
    for (int i = 1; i < argc; ++i) {
        const std::string f = argv[i];
        if (f == "--parse-only") { a.parse_only = true; continue; }
        if (i + 1 >= argc) { err = "missing value for " + f; return false; }
        const std::string v = argv[++i];
        if (f == "--tasks") a.tasks = v;
        else if (f == "--model-id") a.model_id = v;
        else if (f == "--mode") a.mode = v;
        else if (f == "--kv") a.kv = v;
        else if (f == "--out") a.out = v;
        else if (f == "--llm") a.llm = v;
        else if (f == "--scenario") a.scenario = v;
        else if (f == "--max") a.max = std::stol(v);
        else { err = "unknown option " + f; return false; }
    }
    if (a.parse_only) return !a.tasks.empty() || (err = "--tasks is required", false);
    if (a.tasks.empty() || a.model_id.empty() || a.kv.empty() || a.out.empty()) {
        err = "--tasks, --model-id, --kv and --out are required";
        return false;
    }
    return true;
}
}  // namespace

int main(int argc, char** argv) {
    Args a;
    std::string err;
    if (!parse(argc, argv, a, err)) {
        std::cerr << "socgw-bench: " << err << "\n";
        return 2;
    }
    if (a.parse_only) return parse_only(a);
    const auto mode = socgw::parse_mode(a.mode);
    if (!mode) {
        std::cerr << "socgw-bench: --mode must be retrieve or stuff\n";
        return 2;
    }
    const auto done = socgw::done_keys(a.out);

    // a cut last line (crash mid-write) must not glue onto the next record
    {
        std::ifstream check(a.out, std::ios::binary | std::ios::ate);
        if (check && check.tellg() > 0) {
            check.seekg(-1, std::ios::end);
            if (check.get() != '\n') {
                std::ofstream fix(a.out, std::ios::app);
                fix << '\n';
            }
        }
    }
    std::FILE* out = std::fopen(a.out.c_str(), "a");
    if (!out) {
        std::cerr << "socgw-bench: cannot append to " << a.out << "\n";
        return 1;
    }

    socgw::HttpLlm llm(a.llm);
    if (!llm.healthy()) std::cerr << "warning: " << a.llm << "/health does not answer 200 yet\n";
    std::ifstream in(a.tasks);
    if (!in) {
        std::cerr << "socgw-bench: cannot read " << a.tasks << "\n";
        return 1;
    }

    const auto t0 = std::chrono::steady_clock::now();
    long ran = 0, skipped = 0;
    std::map<std::string, long> verdicts;
    std::string line;
    while (std::getline(in, line)) {
        const auto j = nlohmann::json::parse(line);
        if (j.at("model_id") != a.model_id) continue;
        if (!a.scenario.empty() && j.at("scenario") != a.scenario) continue;
        const auto task = socgw::parse_bench_task(j);
        if (done.count(socgw::done_key(task.key, *mode, a.kv))) { ++skipped; continue; }
        if (a.max >= 0 && ran >= a.max) break;

        const auto rec = socgw::run_bench_task(llm, task, *mode, a.kv, socgw::AskOptions{});
        const std::string text = rec.dump() + "\n";
        std::fwrite(text.data(), 1, text.size(), out);
        std::fflush(out);
        fsync(fileno(out));
        ++ran;
        ++verdicts[rec["error"].is_null() ? rec["verdict"].get<std::string>() : "error:" + rec["error"]["kind"].get<std::string>()];
        if (ran % 10 == 0) {
            const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            std::cout << "[" << a.model_id << " " << a.mode << " " << a.kv << "] " << ran << " done, " << skipped
                      << " skipped, " << s << " s\n" << std::flush;
        }
    }
    std::fclose(out);
    const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::cout << "finished: " << ran << " run, " << skipped << " already done, " << s << " s\n";
    for (const auto& [v, n] : verdicts) std::cout << "  " << v << ": " << n << "\n";
    return 0;
}
