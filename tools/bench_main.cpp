// socgw-bench --tasks <tasks.jsonl> --model-id <id> --mode retrieve|stuff --kv <label>
//             --out <results.jsonl> [--meta <json>] [--llm http://127.0.0.1:8090] [--scenario S8|S6] [--max N]
//             [--time-match normalized|text] [--question-time on|off] [--absent-fields drop|keep]
// socgw-bench --parse-only --tasks <tasks.jsonl> [--model-id <id>]
//
// --time-match text: the M2 baseline of the M3 time comparison (M2 planner wording, time ranges
// compared as text). --question-time off: the planner's time is used as written (M3.1); on (the
// default) the range the question writes takes precedence. --absent-fields keep: filters on fields
// the log lacks stay (M3.2); drop (the default) drops those whose value the question does not
// write. All three are part of the run's conditions.
// --parse-only also counts @timestamp values the gateway cannot read as times and the questions
// it reads a time range from, and, for the M3 time set, checks each task's gold lines against
// the query the question means and the range it reads against the question's own.
//
// Runs every task of the model (and scenario) not yet in --out, appending one line each; a line
// counts only once it is written, flushed and fsynced (any failure stops the run, exit 1).
// Run the same command again to resume after a stop.
// --meta: the run's conditions (tools/run_bench_pair.sh passes the task file's sha256, the
// gateway commit, the model and llama-server sha256, ctx, the KV type read back from the
// server log, the GPUs). The first run writes them to <out>.meta.json; a later run with
// different conditions, or one that finds results but no meta file, is refused (exit 3), so
// answers from different setups never end up in one file.

#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>

#include "bench.hpp"
#include "socgw/sysmon_line.hpp"

namespace {
struct Args {
    std::string tasks, model_id, kv, out, llm = "http://127.0.0.1:8090", scenario, meta;
    std::string mode = "retrieve";
    std::string time_match = "normalized";
    std::string question_time = "on";
    std::string absent_fields = "drop";
    long max = -1;
    bool parse_only = false;  // no LLM: report how many document lines the parsers read
};

// --parse-only: lines, lines with no fields, unparsed answer lines, structured lines and
// unreadable @timestamp values per scenario; time set tasks whose gold differs from the query
// the question means.
int parse_only(const Args& a) {
    std::ifstream in(a.tasks);
    // scenario -> tasks, lines, unparsed, gold unparsed, structured, unreadable times, time tasks,
    // time gold mismatches, questions with a range read, time tasks whose read range is the question's
    std::map<std::string, std::array<long, 10>> by;
    std::string line;
    while (std::getline(in, line)) {
        const auto j = nlohmann::json::parse(line);
        if (!a.model_id.empty() && j.at("model_id") != a.model_id) continue;
        const auto t = socgw::parse_bench_task(j);
        size_t unparsed = 0, structured = 0;
        const auto idx = socgw::build_task_index(t, unparsed, structured);
        auto& c = by[t.scenario];
        ++c[0];
        c[1] += static_cast<long>(t.lines.size());
        c[2] += static_cast<long>(unparsed);
        c[3] += idx.event(t.gold_line).fields.empty();
        c[4] += static_cast<long>(structured);
        for (const auto& e : idx.events())
            for (const auto& [field, value] : e.fields)
                if (field == "@timestamp") {
                    c[5] += !idx.time(e.id);
                    break;
                }
        const auto read = socgw::time_from_question(t.question);
        c[8] += read.has_value();
        if (t.time_question) {
            ++c[6];
            if (!socgw::time_gold_matches(t, idx)) {
                ++c[7];
                std::cerr << "time gold differs from the meant query: " << t.key << "\n";
            }
            bool same = false;
            if (read) {
                const auto [a1, a2] = socgw::read_time_range(read->range);
                const auto [b1, b2] = socgw::read_time_range({t.time_question->from, t.time_question->to});
                same = socgw::compare(a1, b1) == 0 && socgw::compare(a2, b2) == 0;
            }
            c[9] += same;
            if (!same) std::cerr << "question range not read as written: " << t.key << "\n";
        }
    }
    for (const auto& [sc, c] : by) {
        std::cout << sc << ": " << c[0] << " tasks, " << c[1] << " lines, " << c[4] << " from exported fields, " << c[2]
                  << " unparsed, " << c[3] << " answer lines unparsed, " << c[5] << " @timestamp values not read as times, "
                  << c[8] << " questions with a time range read";
        if (c[6] > 0)
            std::cout << ", time set: " << c[7] << " of " << c[6] << " gold sets differ from the meant query, " << c[9]
                      << " of " << c[6] << " question ranges read as written";
        std::cout << "\n";
    }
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
        else if (f == "--meta") a.meta = v;
        else if (f == "--max") a.max = std::stol(v);
        else if (f == "--time-match") a.time_match = v;
        else if (f == "--question-time") a.question_time = v;
        else if (f == "--absent-fields") a.absent_fields = v;
        else { err = "unknown option " + f; return false; }
    }
    if (a.parse_only) {
        if (a.tasks.empty()) { err = "--tasks is required"; return false; }
        return true;
    }
    if (a.tasks.empty() || a.model_id.empty() || a.kv.empty() || a.out.empty()) {
        err = "--tasks, --model-id, --kv and --out are required";
        return false;
    }
    return true;
}

bool file_has_data(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    return f && f.tellg() > 0;
}

// 0 if the run may (re)start under these conditions; 3 with a message otherwise.
int check_meta(const Args& a) {
    const std::string path = a.out + ".meta.json";
    if (a.meta.empty()) {
        std::cerr << "warning: no --meta: conditions are not recorded and resuming is not checked\n";
        return 0;
    }
    nlohmann::json now;
    try {
        now = nlohmann::json::parse(a.meta);
    } catch (const std::exception& e) {
        std::cerr << "socgw-bench: --meta is not JSON: " << e.what() << "\n";
        return 3;
    }
    now["mode"] = a.mode;
    now["kv_label"] = a.kv;
    now["model_id"] = a.model_id;
    now["time_match"] = a.time_match;
    now["question_time"] = a.question_time;
    now["absent_fields"] = a.absent_fields;
    std::ifstream in(path);
    if (!in) {
        if (file_has_data(a.out)) {
            std::cerr << "socgw-bench: " << a.out << " has results but no " << path
                      << ": its conditions are unknown; write to a new --out\n";
            return 3;
        }
        std::ofstream o(path);
        o << now.dump(2) << "\n";
        if (!o) {
            std::cerr << "socgw-bench: cannot write " << path << "\n";
            return 3;
        }
        return 0;
    }
    std::stringstream ss;
    ss << in.rdbuf();
    const auto before = nlohmann::json::parse(ss.str());
    if (before != now) {
        std::cerr << "socgw-bench: the conditions differ from those of the results in " << a.out << "\nrecorded: "
                  << before.dump() << "\nnow:      " << now.dump() << "\nwrite to a new --out\n";
        return 3;
    }
    return 0;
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
    socgw::AskOptions opt;
    if (const auto tm = socgw::parse_time_match(a.time_match)) {
        opt.time_match = *tm;
    } else {
        std::cerr << "socgw-bench: --time-match must be normalized or text\n";
        return 2;
    }
    if (a.question_time != "on" && a.question_time != "off") {
        std::cerr << "socgw-bench: --question-time must be on or off\n";
        return 2;
    }
    opt.question_time = a.question_time == "on";
    if (a.absent_fields != "drop" && a.absent_fields != "keep") {
        std::cerr << "socgw-bench: --absent-fields must be drop or keep\n";
        return 2;
    }
    opt.drop_absent_fields = a.absent_fields == "drop";
    if (const int rc = check_meta(a); rc != 0) return rc;
    const auto done = socgw::done_keys(a.out);

    // a cut last line (crash mid-write) must not glue onto the next record
    {
        std::ifstream check(a.out, std::ios::binary | std::ios::ate);
        if (check && check.tellg() > 0) {
            check.seekg(-1, std::ios::end);
            if (check.get() != '\n') {
                std::ofstream fix(a.out, std::ios::app);
                fix << '\n';
                if (!fix) {
                    std::cerr << "socgw-bench: cannot write " << a.out << "\n";
                    return 1;
                }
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

        const auto rec = socgw::run_bench_task(llm, task, *mode, a.kv, opt);
        const std::string text = rec.dump() + "\n";
        if (std::fwrite(text.data(), 1, text.size(), out) != text.size() || std::fflush(out) != 0 ||
            fsync(fileno(out)) != 0) {
            std::perror("socgw-bench: writing the result failed");
            std::cerr << "stopped before counting " << task.key << "; run the same command again once the disk is fixed\n";
            std::fclose(out);
            return 1;
        }
        ++ran;
        ++verdicts[rec["error"].is_null() ? rec["verdict"].get<std::string>()
                                          : "error:" + rec["error"]["stage"].get<std::string>() + ":" +
                                                rec["error"]["kind"].get<std::string>()];
        if (ran % 10 == 0) {
            const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            std::cout << "[" << a.model_id << " " << a.mode << " " << a.kv << "] " << ran << " done, " << skipped
                      << " skipped, " << s << " s\n" << std::flush;
        }
    }
    if (std::fclose(out) != 0) {
        std::perror("socgw-bench: closing the results file failed");
        return 1;
    }
    const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::cout << "finished: " << ran << " run, " << skipped << " already done, " << s << " s\n";
    for (const auto& [v, n] : verdicts) std::cout << "  " << v << ": " << n << "\n";
    return 0;
}
