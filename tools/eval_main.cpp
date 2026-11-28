// socgw-eval <records.jsonl> [--report <out.json>]
// Verifies every exported S8 trial and prints the summary; writes the full report as JSON
// (default: data/private/s8_eval_report.json, which must stay private).

#include <fstream>
#include <iostream>
#include <string>

#include "eval.hpp"

int main(int argc, char** argv) {
    std::string in, out = "data/private/s8_eval_report.json";
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--report" && i + 1 < argc) out = argv[++i];
        else if (in.empty()) in = a;
        else { std::cerr << "usage: socgw-eval <records.jsonl> [--report <out.json>]\n"; return 2; }
    }
    if (in.empty()) { std::cerr << "usage: socgw-eval <records.jsonl> [--report <out.json>]\n"; return 2; }

    std::ifstream f(in);
    if (!f) { std::cerr << "cannot read " << in << "\n"; return 1; }
    socgw::eval::Report report;
    std::string line;
    size_t n = 0;
    while (std::getline(f, line)) {
        if (line.empty()) continue;
        ++n;
        try {
            socgw::eval::add(report, socgw::eval::parse_record(nlohmann::json::parse(line)));
        } catch (const std::exception& e) {
            std::cerr << "record " << n << ": " << e.what() << "\n";
            return 1;
        }
    }

    const auto& t = report.total;
    std::cout << "records " << t.n << ", lines " << report.lines << " (unparsed " << report.unparsed_lines << ")\n"
              << "wrong answers blocked: " << t.wrong_blocked << " of " << t.wrong << "\n"
              << "correct answers blocked (false blocks): " << t.correct_blocked << " of " << t.correct << "\n";
    for (const auto& [label, row] : report.answer_xtab) {
        std::cout << "  " << label << ":";
        for (const auto& [verdict, k] : row) std::cout << " " << verdict << "=" << k;
        std::cout << "\n";
    }
    std::ofstream o(out);
    if (!o) { std::cerr << "cannot write " << out << "\n"; return 1; }
    o << socgw::eval::to_json(report).dump(2) << "\n";
    std::cout << "report: " << out << "\n";
    return 0;
}
