#include <doctest/doctest.h>

#include "fixtures.hpp"
#include "iocgw/sysmon_line.hpp"

using namespace iocgw;

TEST_CASE("parses_values_with_spaces_and_equals") {
    auto f = parse_sysmon_line(R"(EventID=1 ProcessId=4242 Image=C:\a b.exe CommandLine=a.exe /x=1 --y z User=LAB\u)");
    REQUIRE(f);
    REQUIRE(f->size() == 5);
    CHECK(f->at(0) == Field{"EventID", "1"});
    CHECK(f->at(2) == Field{"Image", R"(C:\a b.exe)"});
    CHECK(f->at(3) == Field{"CommandLine", "a.exe /x=1 --y z"});
    CHECK(f->at(4) == Field{"User", R"(LAB\u)"});
}

TEST_CASE("parses_a_full_line_in_field_order") {
    auto f = parse_sysmon_line(fx::line_proc_a());
    REQUIRE(f);
    CHECK(f->front() == Field{"SystemTime", "2019-03-12T11:00:00.200Z"});
    CHECK(fx::has(*f, "UtcTime", "2019-03-12 11:00:00.123"));
    CHECK(fx::has(*f, "CommandLine", "cmd.exe /c echo a=b"));
    CHECK(f->back() == Field{"ParentImage", R"(C:\Windows\explorer.exe)"});
}

TEST_CASE("unknown_line_is_nullopt") {
    CHECK_FALSE(parse_sysmon_line("hello world"));
    CHECK_FALSE(parse_sysmon_line(""));
    CHECK_FALSE(parse_sysmon_line("Nope=1 EventID=1"));
}

TEST_CASE("hash_field_depends_on_event_code") {
    auto e1 = to_ecs(*parse_sysmon_line(fx::line_proc_a()));
    CHECK(fx::has(e1, "process.hash.sha256", fx::lower(fx::SHA256_A)));
    CHECK(fx::has(e1, "process.hash.sha1", fx::lower(fx::SHA1_A)));
    CHECK(fx::has(e1, "process.hash.md5", fx::lower(fx::MD5_A)));
    CHECK(fx::has(e1, "process.pe.imphash", fx::lower(fx::IMPHASH_A)));
    CHECK_FALSE(fx::has_key(e1, "sysmon.Hashes"));

    auto e7 = to_ecs(*parse_sysmon_line(fx::line_dll_b()));
    CHECK(fx::has(e7, "dll.hash.sha256", fx::lower(fx::SHA256_B)));
    CHECK(fx::has(e7, "dll.path", R"(C:\Windows\System32\evil.dll)"));
    CHECK_FALSE(fx::has_key_prefix(e7, "process.hash."));
}

TEST_CASE("maps_core_fields_to_ecs") {
    auto e1 = to_ecs(*parse_sysmon_line(fx::line_proc_a()));
    CHECK(fx::has(e1, "@timestamp", "2019-03-12T11:00:00.200Z"));
    CHECK(fx::has(e1, "host.name", "IEWIN7"));
    CHECK(fx::has(e1, "event.provider", fx::CHAN));
    CHECK(fx::has(e1, "event.code", "1"));
    CHECK(fx::has(e1, "process.start", "2019-03-12 11:00:00.123"));
    CHECK(fx::has(e1, "process.pid", "4242"));
    CHECK(fx::has(e1, "process.executable", fx::CMD));
    CHECK(fx::has(e1, "process.command_line", "cmd.exe /c echo a=b"));
    CHECK(fx::has(e1, "user.name", R"(IEWIN7\IEUser)"));
    CHECK(fx::has(e1, "process.parent.pid", "1000"));
    CHECK(fx::has(e1, "process.parent.executable", R"(C:\Windows\explorer.exe)"));
    CHECK(fx::has(e1, "sysmon.ProcessGuid", "{11111111-0000-0000-0000-000000000001}"));

    // UtcTime is the process start only for EventID 1
    auto e7 = to_ecs(*parse_sysmon_line(fx::line_dll_b()));
    CHECK(fx::has(e7, "event.created", "2019-03-12 11:00:00.250"));
    CHECK_FALSE(fx::has_key(e7, "process.start"));

    auto e3 = to_ecs(*parse_sysmon_line(fx::line_net()));
    CHECK(fx::has(e3, "source.ip", "10.0.0.5"));
    CHECK(fx::has(e3, "source.port", "49712"));
    CHECK(fx::has(e3, "destination.ip", "192.168.1.1"));
    CHECK(fx::has(e3, "destination.port", "443"));
}

TEST_CASE("make_event_keeps_raw_and_line_no") {
    auto e = make_event(3, 17, fx::line_net());
    CHECK(e.id == 3);
    CHECK(e.line_no == 17);
    CHECK(e.raw == fx::line_net());
    CHECK(fx::has(e.fields, "event.code", "3"));

    auto bad = make_event(0, 0, "ss=1 truncated line");
    CHECK(bad.raw == "ss=1 truncated line");
    CHECK(bad.fields.empty());
}
