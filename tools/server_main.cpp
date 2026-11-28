// socgw-server --log <lines file> [--llm http://127.0.0.1:8090] [--host 127.0.0.1] [--port 8100]
// Indexes the log once, then serves /health, /ask and /events/<id>. Binds to localhost
// unless --host says otherwise: the API has no authentication.

#include <chrono>
#include <fstream>
#include <iostream>

#include "server_routes.hpp"
#include "socgw/sysmon_line.hpp"

int main(int argc, char** argv) {
    std::string err;
    const auto args = socgw::parse_server_args(argc, argv, err);
    if (!args) {
        std::cerr << "socgw-server: " << err
                  << "\nusage: socgw-server --log <lines file> [--llm URL] [--host H] [--port N]\n";
        return 2;
    }

    const auto t0 = std::chrono::steady_clock::now();
    std::ifstream in(args->log);
    if (!in) {
        std::cerr << "socgw-server: cannot read " << args->log << "\n";
        return 1;
    }
    // *.jsonl: {"raw": line, "fields": [[name, value], ...] | null} per event (tools/render_sysmon.py),
    // field boundaries kept; anything else: plain lines, fields inferred from the text
    const bool structured = args->log.size() > 6 && args->log.ends_with(".jsonl");
    std::vector<socgw::Event> events;
    size_t unparsed = 0, from_fields = 0;
    std::string line;
    for (uint32_t i = 0; std::getline(in, line); ++i) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (structured) {
            const auto j = nlohmann::json::parse(line);
            std::string raw = j.at("raw").get<std::string>();
            const auto f = j.find("fields");
            if (f != j.end() && f->is_array()) {
                socgw::Fields fs;
                for (const auto& p : *f) fs.emplace_back(p.at(0).get<std::string>(), p.at(1).get<std::string>());
                events.push_back(socgw::make_event_from_sysmon(i, i, std::move(raw), fs));
                ++from_fields;
            } else {
                events.push_back(socgw::make_event(i, i, std::move(raw)));
            }
        } else {
            events.push_back(socgw::make_event(i, i, line));
        }
        unparsed += events.back().fields.empty();
    }
    const auto idx = socgw::Index::build(std::move(events));
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    std::cout << "indexed " << idx.size() << " lines (" << from_fields << " with field boundaries, " << unparsed
              << " unparsed) in " << ms << " ms\n";
    if (!structured)
        std::cout << "note: plain text log: fields are inferred from the text, which a value containing\n"
                     "      \"Name=\" can fool; prefer the .jsonl from tools/render_sysmon.py\n";

    socgw::HttpLlm llm(args->llm);
    std::cout << "llama-server " << args->llm << (llm.healthy() ? " is up" : " is NOT answering /health yet") << "\n";

    httplib::Server server;
    socgw::add_routes(server, llm, idx, socgw::AskOptions{});
    std::cout << "listening on http://" << args->host << ":" << args->port << "\n" << std::flush;
    if (!server.listen(args->host, args->port)) {
        std::cerr << "socgw-server: cannot listen on " << args->host << ":" << args->port << "\n";
        return 1;
    }
    return 0;
}
