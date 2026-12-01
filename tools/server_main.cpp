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
    const bool structured = args->log.ends_with(".jsonl");
    std::vector<socgw::Event> events;
    size_t from_fields = 0;
    try {
        events = socgw::read_log(args->log, from_fields);
    } catch (const std::exception& e) {
        std::cerr << "socgw-server: " << e.what() << "\n";
        return 1;
    }
    size_t unparsed = 0;
    for (const auto& e : events) unparsed += e.fields.empty();
    const auto idx = socgw::Index::build(std::move(events));
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    std::cout << "indexed " << idx.size() << " lines (" << from_fields << " with field boundaries, " << unparsed
              << " unparsed) in " << ms << " ms\n";
    if (!structured)
        std::cout << "note: plain text log: fields are inferred from the text, which a value containing\n"
                     "      \"Name=\" can fool; prefer a .jsonl (tools/render_sysmon.py, tools/make_demo_log.py)\n";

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
