#include <doctest/doctest.h>

#include "fixtures.hpp"
#include "socgw/index.hpp"
#include "socgw/sysmon_line.hpp"

using namespace socgw;

namespace {
Index fixture_index() {
    std::vector<Event> events;
    auto lines = fx::doc_lines();
    for (uint32_t i = 0; i < lines.size(); ++i) events.push_back(make_event(i, i, lines[i]));
    return Index::build(std::move(events));
}
}  // namespace

TEST_CASE("find_and_lookup") {
    auto idx = fixture_index();
    CHECK(idx.size() == 4);
    CHECK(idx.find("process.pid", "4242").size() == 2);  // the EventID 1 and 7 lines
    CHECK(idx.find("process.start", "2019-03-12 11:00:00.123").size() == 1);
    CHECK(idx.find("process.pid", "9999").empty());

    auto a = idx.lookup_ioc(fx::lower(fx::SHA256_A));
    REQUIRE(a.size() == 1);
    CHECK(a[0].event_id == 0);
    CHECK(a[0].field == "process.hash.sha256");
    CHECK(idx.lookup_ioc(std::string(64, '0')).empty());
}

TEST_CASE("find_normalizes_hash_case") {
    auto idx = fixture_index();
    CHECK(idx.find("process.hash.sha256", fx::SHA256_A).size() == 1);
    CHECK(idx.find("process.hash.sha256", fx::lower(fx::SHA256_A)).size() == 1);
}

TEST_CASE("same_hash_on_many_lines") {
    auto idx = fixture_index();
    auto b = idx.lookup_ioc(fx::lower(fx::SHA256_B));
    REQUIRE(b.size() == 2);
    // the DLL load (line 1) and the powershell process (line 2), each under its own field
    bool dll = false, proc = false;
    for (const auto& r : b) {
        dll = dll || (r.event_id == 1 && r.field == "dll.hash.sha256");
        proc = proc || (r.event_id == 2 && r.field == "process.hash.sha256");
    }
    CHECK(dll);
    CHECK(proc);
}

TEST_CASE("other_algorithms_and_ips_are_bound") {
    auto idx = fixture_index();
    // std::span has no at() before C++26: check the size, then index
    auto only_field = [&](std::string_view value) {
        auto refs = idx.lookup_ioc(value);
        REQUIRE(refs.size() == 1);
        return refs[0].field;
    };
    CHECK(only_field(fx::lower(fx::SHA1_A)) == "process.hash.sha1");
    CHECK(only_field(fx::lower(fx::IMPHASH_A)) == "process.pe.imphash");
    CHECK(only_field("10.0.0.5") == "source.ip");
    CHECK(only_field("192.168.1.1") == "destination.ip");
}

TEST_CASE("text_occurrence_without_binding") {
    auto idx = fixture_index();
    CHECK(idx.lookup_ioc(fx::HEX16_IN_CMDLINE).empty());
    CHECK(idx.occurs_in_text(fx::HEX16_IN_CMDLINE));
    CHECK(idx.occurs_in_text("DEADBEEFCAFEBABE"));
    CHECK_FALSE(idx.occurs_in_text(std::string(64, 'f')));
}

TEST_CASE("unparsed_lines_are_searchable_as_text") {
    std::vector<Event> events{make_event(0, 0, "ss=1 cut " + fx::SHA256_B), make_event(1, 1, fx::line_proc_a())};
    auto idx = Index::build(std::move(events));
    CHECK(idx.lookup_ioc(fx::lower(fx::SHA256_B)).empty());
    CHECK(idx.occurs_in_text(fx::lower(fx::SHA256_B)));
    CHECK(idx.event(0).raw == "ss=1 cut " + fx::SHA256_B);
}

TEST_CASE("occurs_as_word_needs_word_ends") {
    std::vector<Event> e;
    e.push_back(make_event(0, 0, "Nov 20 09:20:01 jump01 sshd[1]: Failed password for root from 10.0.0.1 port 46881 ssh2"));
    const auto idx = Index::build(std::move(e));
    CHECK(idx.occurs_in_text("4688"));  // inside the port
    CHECK_FALSE(idx.occurs_as_word("4688"));
    CHECK(idx.occurs_as_word("46881"));
    CHECK(idx.occurs_as_word("JUMP01"));
    CHECK_FALSE(idx.occurs_as_word(""));
    // an end of the value that is not a letter or digit is its own word end
    CHECK(occurs_as_word(R"(c:\temp\a.exe)", R"(c:\temp\)"));
    CHECK(occurs_as_word("10.10.20.57", "10.10.20."));
    CHECK_FALSE(occurs_as_word("10.10.20.57", "10.10.20.5"));
}
