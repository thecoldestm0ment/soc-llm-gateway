// socgw-investigate --log <log> --goals <goals.json> --out <results.jsonl>
//                   [--llm http://127.0.0.1:8090] [--model-id <id>] [--max-steps N] [--meta <json>]
//                   [--planner-help all|none|overview,drop_values,count_tops,hints,file_names,skip_known,
//                    rare_rows,clashes]
//
// --planner-help: which parts of PlannerHelp (investigate.hpp) the planner gets; default all.
// "none" is the M3 loop.
//
// M3 Task 6: runs every goal of the goals file on the log, once with the LLM picking each step
// and, when the goal names a playbook, once with the playbook. One JSON line per run:
// to_json(Investigation) plus goal_id, model_id, window, meta and evidence_ids (every event of
// every evidence row, for scoring against data/demo/truth.json with tools/investigate_report.py).
// goals.json: [{"id", "goal", "window": [from, to] (optional), "playbook": "auth" (optional)}]
//
// socgw-investigate --log <log> --recheck <results.jsonl> --out <rechecked.jsonl>
//   No LLM: each recorded run's calls run again on the log to rebuild its evidence, and its
//   recorded facts go through today's checks. The line keeps everything, with "summary" checked
//   again, "summary_recorded" as it was, and "recheck" {evidence_matches, mismatch,
//   facts_ok_recorded, facts_ok}.

#include <algorithm>
#include <fstream>
#include <iostream>

#include "server_routes.hpp"
#include "socgw/investigate.hpp"

namespace {

int run_recheck(const socgw::Index& idx, const std::string& in_path, std::ofstream& out) {
    std::ifstream in(in_path);
    if (!in) {
        std::cerr << "socgw-investigate: cannot read " << in_path << "\n";
        return 1;
    }
    std::string line;
    int bad = 0;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        auto rec = nlohmann::json::parse(line);
        const auto r = socgw::recheck(idx, rec);
        auto ok_count = [](const nlohmann::json& facts) {
            size_t n = 0;
            for (const auto& f : facts) n += f.value("ok", false);
            return n;
        };
        const auto now = socgw::to_json(r.summary);
        const size_t before = ok_count(rec["summary"].value("facts", nlohmann::json::array()));
        rec["summary_recorded"] = rec["summary"];
        rec["summary"] = now;
        rec["recheck"] = {{"evidence_matches", r.evidence_matches},
                          {"mismatch", r.mismatch},
                          {"facts_ok_recorded", before},
                          {"facts_ok", ok_count(now["facts"])},
                          {"facts", now["facts"].size()}};
        bad += !r.evidence_matches;
        out << rec.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
        std::cout << rec.value("model_id", std::string("?")) << " " << rec.value("goal_id", std::string("?")) << " "
                  << rec.value("mode", std::string("?")) << ": evidence " << (r.evidence_matches ? "rebuilt" : "DIFFERS: " + r.mismatch)
                  << ", facts checked " << before << " -> " << ok_count(now["facts"]) << " of " << now["facts"].size() << "\n";
    }
    return out && bad == 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    std::string log, goals_path, out_path, recheck_path, llm_url = "http://127.0.0.1:8090", model_id = "unknown",
                                                         meta = "{}";
    int max_steps = 4;
    socgw::PlannerHelp help;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string f = argv[i], v = argv[i + 1];
        if (f == "--log") log = v;
        else if (f == "--goals") goals_path = v;
        else if (f == "--recheck") recheck_path = v;
        else if (f == "--out") out_path = v;
        else if (f == "--llm") llm_url = v;
        else if (f == "--model-id") model_id = v;
        else if (f == "--max-steps") max_steps = std::stoi(v);
        else if (f == "--meta") meta = v;
        else if (f == "--planner-help") {
            const auto h = socgw::parse_planner_help(v);
            if (!h) {
                std::cerr << "socgw-investigate: --planner-help takes all, none, or a list of overview, drop_values, "
                             "count_tops, hints, file_names, skip_known, rare_rows, clashes, not \"" << v << "\"\n";
                return 2;
            }
            help = *h;
        }
        else {
            std::cerr << "socgw-investigate: unknown option " << f << "\n";
            return 2;
        }
    }
    if (log.empty() || out_path.empty() || (goals_path.empty() == recheck_path.empty())) {
        std::cerr << "usage: socgw-investigate --log <log> --goals <goals.json> --out <results.jsonl> [--llm URL] "
                     "[--model-id ID] [--max-steps N] [--meta JSON] [--planner-help PARTS]\n"
                     "       socgw-investigate --log <log> --recheck <results.jsonl> --out <rechecked.jsonl>\n";
        return 2;
    }
    size_t from_fields = 0;
    std::vector<socgw::Event> events;
    try {
        events = socgw::read_log(log, from_fields);
    } catch (const std::exception& e) {
        std::cerr << "socgw-investigate: " << e.what() << "\n";
        return 1;
    }
    const auto idx = socgw::Index::build(std::move(events));
    std::ofstream out(out_path);
    if (!out) {
        std::cerr << "socgw-investigate: cannot write " << out_path << "\n";
        return 1;
    }
    if (!recheck_path.empty()) {
        try {
            return run_recheck(idx, recheck_path, out);
        } catch (const std::exception& e) {
            std::cerr << "socgw-investigate: " << e.what() << "\n";
            return 1;
        }
    }
    nlohmann::json goals, meta_json;
    try {
        std::ifstream g(goals_path);
        goals = nlohmann::json::parse(g);
        meta_json = nlohmann::json::parse(meta);
    } catch (const std::exception& e) {
        std::cerr << "socgw-investigate: " << e.what() << "\n";
        return 2;
    }
    socgw::HttpLlm llm(llm_url);
    if (!llm.healthy()) std::cerr << "warning: " << llm_url << "/health does not answer 200\n";

    for (const auto& g : goals) {
        socgw::InvestigateOptions opt;
        opt.max_steps = max_steps;
        opt.help = help;
        if (const auto w = g.find("window"); w != g.end() && w->is_array() && w->size() == 2)
            opt.window = socgw::TimeRange{(*w)[0].get<std::string>(), (*w)[1].get<std::string>()};
        std::vector<std::string> modes = {"llm"};
        if (g.value("playbook", std::string()) == "auth") modes.push_back("auth");
        for (const auto& mode : modes) {
            const auto goal = g.at("goal").get<std::string>();
            const auto inv = mode == "llm" ? socgw::investigate(llm, idx, goal, opt)
                                           : socgw::run_playbook(llm, idx, goal, mode, socgw::auth_playbook(), opt);
            auto rec = socgw::to_json(inv);
            std::vector<uint32_t> ids;
            for (const auto& row : inv.evidence) ids.insert(ids.end(), row.events.begin(), row.events.end());
            std::sort(ids.begin(), ids.end());
            ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
            rec["evidence_ids"] = ids;
            rec["goal_id"] = g.at("id");
            rec["model_id"] = model_id;
            rec["window"] = g.value("window", nlohmann::json(nullptr));
            rec["meta"] = meta_json;
            out << rec.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << "\n" << std::flush;
            size_t ok = 0;
            for (const auto& f : inv.summary.facts) ok += f.ok;
            std::cout << model_id << " " << g.at("id").get<std::string>() << " " << inv.mode << ": " << inv.steps.size()
                      << " steps, stop " << inv.stop << ", " << inv.llm_calls << " LLM calls, " << inv.prompt_tokens
                      << " prompt tokens, " << static_cast<long>(inv.total_ms) << " ms, facts " << ok << "/"
                      << inv.summary.facts.size() << " checked, " << inv.not_found.size() << " not found" << (inv.error.empty() ? "" : ", error: " + inv.error)
                      << "\n";
        }
    }
    return out ? 0 : 1;
}
