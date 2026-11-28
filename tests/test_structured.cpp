#include <doctest/doctest.h>

#include "fixtures.hpp"
#include "socgw/index.hpp"
#include "socgw/sysmon_line.hpp"
#include "socgw/verify.hpp"

using namespace socgw;

namespace {
const std::string kFake = std::string(64, 'c');
// a process event with no Hashes field; its command line prints a fake one
const Fields kSysmon = {{"EventID", "1"}, {"ProcessId", "4242"}, {"Image", fx::CMD},
                        {"CommandLine", "cmd /c echo Hashes=SHA256=" + kFake}};
const std::string kRaw = "EventID=1 ProcessId=4242 Image=" + fx::CMD + " CommandLine=cmd /c echo Hashes=SHA256=" + kFake;
}  // namespace

TEST_CASE("text_parsing_cannot_see_field_boundaries") {
    // the documented limitation of rendered "Name=value" lines
    auto e = make_event(0, 0, kRaw);
    CHECK(e.fields_from_text);
    CHECK(fx::has(e.fields, "process.hash.sha256", kFake));
}

TEST_CASE("structured_fields_cannot_be_spoofed_by_values") {
    auto e = make_event_from_sysmon(0, 0, kRaw, kSysmon);
    CHECK_FALSE(e.fields_from_text);
    CHECK_FALSE(fx::has_key_prefix(e.fields, "process.hash."));
    CHECK(fx::has(e.fields, "process.command_line", "cmd /c echo Hashes=SHA256=" + kFake));
    CHECK(e.raw == kRaw);

    std::vector<Event> events{e};
    auto idx = Index::build(std::move(events));
    CHECK(idx.lookup_ioc(kFake).empty());
    auto r = verify(idx, Target{{{"process.pid", "4242"}}, "process.hash.sha256"}, kFake);
    CHECK(r.verdict == AnswerVerdict::rejected);
    CHECK(r.items.at(0).verdict == ItemVerdict::unbound);  // only in the text, bound to nothing
}

TEST_CASE("structured_and_text_agree_on_ordinary_lines") {
    auto text = make_event(0, 0, fx::line_proc_a());
    auto structured = make_event_from_sysmon(0, 0, fx::line_proc_a(), *parse_sysmon_line(fx::line_proc_a()));
    CHECK(text.fields == structured.fields);
}
