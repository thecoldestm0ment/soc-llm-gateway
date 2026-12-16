#include <doctest/doctest.h>

#include "fixtures.hpp"
#include "socgw/ip_range.hpp"
#include "socgw/query_exec.hpp"
#include "socgw/sysmon_line.hpp"

using namespace socgw;
using Ids = std::vector<uint32_t>;

namespace {
Index fixture_index() {
    std::vector<Event> events;
    auto lines = fx::doc_lines();
    for (uint32_t i = 0; i < lines.size(); ++i) events.push_back(make_event(i, i, lines[i]));
    return Index::build(std::move(events));
}

Query q(std::vector<Filter> filters, int limit = 20) {
    Query out;
    out.filters = std::move(filters);
    out.limit = limit;
    return out;
}
}  // namespace

TEST_CASE("eq_and_in") {
    auto idx = fixture_index();
    CHECK(run_query(idx, q({{"process.pid", Op::eq, {"4242"}}})).ids == Ids{0, 1});
    CHECK(run_query(idx, q({{"process.pid", Op::in, {"4242", "5000"}}})).ids == Ids{0, 1, 2, 3});
    CHECK(run_query(idx, q({{"process.pid", Op::eq, {"9999"}}})).ids.empty());
}

TEST_CASE("contains_and_prefix_ignore_case") {
    auto idx = fixture_index();
    CHECK(run_query(idx, q({{"process.command_line", Op::contains, {"POWERSHELL -ENC"}}})).ids == Ids{2});
    CHECK(run_query(idx, q({{"process.executable", Op::prefix, {"c:\\windows\\system32\\"}}})).ids == Ids{0, 1, 2, 3});
    CHECK(run_query(idx, q({{"process.executable", Op::prefix, {"powershell"}}})).ids.empty());
}

TEST_CASE("time_range_inclusive") {
    auto idx = fixture_index();
    Query t;
    t.time = TimeRange{"2019-03-12T11:00:00.300Z", "2019-03-12T11:00:05.100Z"};
    CHECK(run_query(idx, t).ids == Ids{1, 2});
}

TEST_CASE("filters_are_anded") {
    auto idx = fixture_index();
    CHECK(run_query(idx, q({{"process.pid", Op::eq, {"4242"}}, {"event.code", Op::eq, {"7"}}})).ids == Ids{1});
    CHECK(run_query(idx, q({{"process.pid", Op::eq, {"5000"}}, {"process.command_line", Op::contains, {"-enc"}}})).ids ==
          Ids{2});
}

TEST_CASE("limit_truncates_and_reports_total") {
    auto idx = fixture_index();
    auto r = run_query(idx, q({{"process.pid", Op::eq, {"4242"}}}, 1));
    CHECK(r.ids == Ids{0});
    CHECK(r.total == 2);
}

TEST_CASE("hash_eq_ignores_case") {
    auto idx = fixture_index();
    CHECK(run_query(idx, q({{"process.hash.sha256", Op::eq, {fx::SHA256_A}}})).ids == Ids{0});
    CHECK(run_query(idx, q({{"process.hash.sha256", Op::eq, {fx::lower(fx::SHA256_A)}}})).ids == Ids{0});
}

namespace {
Event net(uint32_t id, std::string dst) {
    Fields f = {{"SystemTime", "2019-03-12 11:00:0" + std::to_string(id) + ".000"}, {"EventID", "3"},
                {"Computer", "WS-01"}, {"Image", R"(C:\Windows\System32\svchost.exe)"}, {"SourceIp", "10.0.0.5"}};
    if (!dst.empty()) f.push_back({"DestinationIp", dst});
    return make_event_from_sysmon(id, id, "net " + std::to_string(id), f);
}

Index net_index() {
    std::vector<Event> e;
    e.push_back(net(0, "10.1.2.3"));        // inside 10/8
    e.push_back(net(1, "198.51.100.23"));   // outside
    e.push_back(net(2, ""));                // no destination.ip
    e.push_back(net(3, "999.1.1.1"));       // not an IP
    e.push_back(net(4, "2001:db8::1"));     // IPv6
    e.push_back(net(5, "192.168.1.1"));     // outside 10/8, inside 192.168/16
    return Index::build(std::move(e));
}
}  // namespace

TEST_CASE("cidr_and_not_cidr") {
    const auto idx = net_index();
    CHECK(run_query(idx, q({{"destination.ip", Op::cidr, {"10.0.0.0/8"}}})).ids == Ids{0});
    // a missing field and a non-IP value match neither
    CHECK(run_query(idx, q({{"destination.ip", Op::not_cidr, {"10.0.0.0/8"}}})).ids == Ids{1, 4, 5});
    CHECK(run_query(idx, q({{"destination.ip", Op::not_cidr, {"10.0.0.0/8", "192.168.0.0/16"}}})).ids == Ids{1, 4});
    CHECK(run_query(idx, q({{"destination.ip", Op::cidr, {"2001:db8::/32"}}})).ids == Ids{4});
    CHECK(run_query(idx, q({{"destination.ip", Op::cidr, {"198.51.100.23"}}})).ids == Ids{1});  // one address
    CHECK(run_query(idx, q({{"destination.ip", Op::cidr, {"0.0.0.0/0"}}})).ids == Ids{0, 1, 5});  // IPv4 only
    // with other filters
    CHECK(run_query(idx, q({{"event.code", Op::eq, {"3"}}, {"destination.ip", Op::not_cidr, {"10.0.0.0/8"}}})).ids == Ids{1, 4, 5});
}

TEST_CASE("ne_and_not_in_need_the_field") {
    const auto idx = net_index();
    // the complement of eq among events that have the field
    CHECK(run_query(idx, q({{"destination.ip", Op::ne, {"10.1.2.3"}}})).ids == Ids{1, 3, 4, 5});
    CHECK(run_query(idx, q({{"destination.ip", Op::not_in, {"10.1.2.3", "192.168.1.1"}}})).ids == Ids{1, 3, 4});
    // IP fields compare ignoring case, as eq does
    CHECK(run_query(idx, q({{"destination.ip", Op::ne, {"2001:DB8::1"}}})).ids == Ids{0, 1, 3, 5});
    auto fixture = fixture_index();
    CHECK(run_query(fixture, q({{"process.pid", Op::ne, {"4242"}}})).ids == Ids{2, 3});
    CHECK(run_query(fixture, q({{"process.pid", Op::not_in, {"4242", "5000"}}})).ids.empty());
}

TEST_CASE("ip_ranges_parse_and_match") {
    std::string why;
    const auto r = parse_ip_range("10.1.0.0/8", &why);
    REQUIRE(r);
    CHECK(r->bits == 8);
    CHECK(r->net.bytes[1] == 0);  // host bits cleared
    CHECK(ip_in_range(*parse_ip("10.255.0.1"), *r));
    CHECK_FALSE(ip_in_range(*parse_ip("11.0.0.1"), *r));
    CHECK(ip_in_range(*parse_ip("172.16.5.4"), *parse_ip_range("172.16.0.0/12")));
    CHECK_FALSE(ip_in_range(*parse_ip("172.32.0.1"), *parse_ip_range("172.16.0.0/12")));
    CHECK(ip_in_range(*parse_ip("fd12::5"), *parse_ip_range("fd00::/8")));
    CHECK_FALSE(ip_in_range(*parse_ip("10.0.0.1"), *parse_ip_range("::/0")));  // families differ
    CHECK_FALSE(parse_ip_range("10.0.0.0/", &why));
    CHECK_FALSE(parse_ip_range("10.0.0.0/8x", &why));
    CHECK_FALSE(parse_ip_range("fd00::/129", &why));
    CHECK(why.find("0-128") != std::string::npos);
    CHECK_FALSE(parse_ip(" 10.0.0.1"));
    CHECK_FALSE(parse_ip("10.0.0.1.5"));
    CHECK_FALSE(parse_ip("fe80::1%eth0"));
}

TEST_CASE("filters_on_fields_the_log_lacks") {
    // fixture: Sysmon lines only (no event.action); M3.2 Llama filtered event.action eq "Process created"
    auto idx = fixture_index();
    CHECK(idx.events_with("event.code") == 4);
    CHECK(idx.events_with("event.action") == 0);
    Query made_up = q({{"event.code", Op::eq, {"1"}}, {"event.action", Op::eq, {"Process created"}}});
    CHECK(run_query(idx, made_up).ids.empty());
    const auto dropped = drop_absent_fields(made_up, idx, "Which process creation events were logged?");
    REQUIRE(dropped.size() == 1);
    CHECK(dropped[0].field == "event.action");
    CHECK(made_up.filters.size() == 1);
    CHECK_FALSE(run_query(idx, made_up).ids.empty());
    // the question writes the value: it stays, and nothing matches is the answer
    Query asked = q({{"event.code", Op::eq, {"1"}}, {"event.action", Op::eq, {"failed_password"}}});
    CHECK(drop_absent_fields(asked, idx, "Which failed_password attempts did WS-01 log?").empty());
    CHECK(asked.filters.size() == 2);
    // a whole word only: "3" inside "13:17:12" is not the value 3
    Query code = q({{"process.pid", Op::eq, {"4242"}}, {"event.action", Op::eq, {"3"}}});
    CHECK(drop_absent_fields(code, idx, "between Dec 10 13:17:12 and 13:17:19").size() == 1);
    // never down to a query that selects every event
    Query only = q({{"event.action", Op::eq, {"x"}}});
    CHECK(drop_absent_fields(only, idx, "q").empty());
    CHECK(only.filters.size() == 1);
    Query with_time = q({{"event.action", Op::eq, {"x"}}});
    with_time.time = TimeRange{"2019-03-12T11:00:00Z", "2019-03-12T11:01:00Z"};
    CHECK(drop_absent_fields(with_time, idx, "q").size() == 1);
    CHECK(with_time.filters.empty());
}

TEST_CASE("absent_value_is_looked_up_in_fields_too") {
    // a JSON raw line doubles the path's backslashes; the field holds the path itself
    Event e = make_event(0, 0, "Nov 20 09:20:01 jump01 sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2");
    e.raw = R"({"Image": "C:\\Temp\\a.exe"})";
    e.fields.emplace_back("process.parent.executable", R"(C:\Temp\a.exe)");
    const auto idx = Index::build({e});
    auto dropped = [&](const char* value) {
        Query q;
        q.filters = {{"host.name", Op::eq, {"jump01"}}, {"process.executable", Op::eq, {value}}};
        return drop_absent_values(q, idx, "goal").size();
    };
    CHECK(dropped(R"(C:\Temp\a.exe)") == 0);
    CHECK(dropped(R"(C:\Temp\b.exe)") == 1);
    // the line says "Failed password": only the field the gateway made from it has "failed_"
    Query q;
    q.filters = {{"host.name", Op::eq, {"jump01"}}, {"event.action", Op::prefix, {"failed_"}}};
    CHECK(drop_absent_values(q, idx, "goal").empty());
    q.filters[1].values = {"accepted_"};
    CHECK(drop_absent_values(q, idx, "goal").size() == 1);
}

TEST_CASE("a_bare_file_name_selects_its_paths") {
    auto program = [](uint32_t id, const char* path, const char* parent) {
        Event e = make_event(id, id, "x");
        e.fields = {{"event.code", "1"}, {"process.executable", path}, {"process.parent.executable", parent}};
        return e;
    };
    const auto idx = Index::build({program(0, R"(C:\Users\a\Teams.exe)", R"(C:\Windows\explorer.exe)"),
                                   program(1, R"(C:\Users\b\teams.EXE)", "System"),
                                   program(2, R"(C:\Users\a\MyTeams.exe)", R"(C:\Windows\explorer.exe)"),
                                   program(3, "/usr/sbin/sshd", "System"),
                                   make_event(4, 4, "Nov 20 09:20:01 h sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2")});
    auto ids = [&](Filter f, size_t read) {
        Query one = q({std::move(f)});
        CHECK(read_file_names(one, idx).size() == read);
        return run_query(idx, one).ids;
    };
    CHECK(ids({"process.executable", Op::eq, {"Teams.exe"}}, 1) == Ids{0, 1});  // any folder, any case, whole name
    CHECK(ids({"process.executable", Op::in, {"teams.exe", "sshd", "gone.exe"}}, 1) == Ids{0, 1, 3});
    CHECK(ids({"process.parent.executable", Op::eq, {"explorer.exe"}}, 1) == Ids{0, 2});
    CHECK(ids({"process.executable", Op::ne, {"teams.exe"}}, 1) == Ids{2, 3});  // ne excluded nothing before
    CHECK(ids({"process.executable", Op::not_in, {"teams.exe", "sshd"}}, 1) == Ids{2});
    // untouched: a path, a value the field holds as it is, a name the log lacks, contains, another field
    CHECK(ids({"process.executable", Op::eq, {R"(C:\Users\a\Teams.exe)"}}, 0) == Ids{0});
    CHECK(ids({"process.parent.executable", Op::eq, {"System"}}, 0) == Ids{1, 3});
    CHECK(ids({"process.executable", Op::eq, {"gone.exe"}}, 0).empty());
    CHECK(ids({"process.executable", Op::eq, {""}}, 0).empty());
    CHECK(ids({"process.executable", Op::contains, {"teams.exe"}}, 0) == Ids{0, 1, 2});
    CHECK(ids({"process.command_line", Op::eq, {"teams.exe"}}, 0).empty());
    // process.name is an sshd field: a program asked for there is looked up by its path
    CHECK(ids({"process.name", Op::eq, {"teams.exe"}}, 1) == Ids{0, 1});
    CHECK(ids({"process.name", Op::in, {"sshd", "teams.exe"}}, 0) == Ids{4});  // it selects something as it is
    CHECK(ids({"process.name", Op::not_in, {"teams.exe"}}, 0) == Ids{4});
    // what was written is returned, what runs is in the query
    Query one = q({{"event.code", Op::eq, {"1"}}, {"process.name", Op::eq, {"mYteams.exe"}}});
    const auto as_written = read_file_names(one, idx);
    REQUIRE(as_written.size() == 1);
    CHECK(as_written[0].field == "process.name");
    CHECK(as_written[0].values == std::vector<std::string>{"mYteams.exe"});
    CHECK(one.filters.at(1).field == "process.executable");
    CHECK(one.filters.at(1).op == Op::eq);
    CHECK(one.filters.at(1).values == std::vector<std::string>{R"(C:\Users\a\MyTeams.exe)"});
}

TEST_CASE("a_file_name_in_too_many_folders_stays_as_written") {
    // a query takes at most kMaxValues values; a recorded one must still parse when it is checked again
    std::vector<Event> events;
    for (uint32_t i = 0; i <= kMaxValues; ++i) {
        Event e = make_event(i, i, "x");
        e.fields = {{"process.executable", "C:\\t" + std::to_string(i) + "\\setup.exe"}};
        events.push_back(std::move(e));
    }
    const auto idx = Index::build(std::move(events));
    Query one = q({{"process.executable", Op::eq, {"setup.exe"}}});
    CHECK(read_file_names(one, idx).empty());
    CHECK(one.filters.at(0).values == std::vector<std::string>{"setup.exe"});
}
