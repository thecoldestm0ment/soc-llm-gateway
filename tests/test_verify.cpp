#include <doctest/doctest.h>

#include "fixtures.hpp"
#include "socgw/sysmon_line.hpp"
#include "socgw/verify.hpp"

using namespace socgw;

namespace {
Index index_of(const std::vector<std::string>& lines) {
    std::vector<Event> events;
    for (uint32_t i = 0; i < lines.size(); ++i) events.push_back(make_event(i, i, lines[i]));
    return Index::build(std::move(events));
}

const Target tgt_a{fx::target_a_where(), "process.hash.sha256"};
}  // namespace

TEST_CASE("verified") {
    auto idx = index_of(fx::doc_lines());
    auto r = verify(idx, tgt_a, "The SHA256 is " + fx::SHA256_A + ".");
    CHECK(r.verdict == AnswerVerdict::verified);
    REQUIRE(r.target_event);
    CHECK(*r.target_event == 0);
    REQUIRE(r.items.size() == 1);
    CHECK(r.items[0].verdict == ItemVerdict::verified);
    CHECK(r.items[0].source_events == std::vector<uint32_t>{0});
}

TEST_CASE("swapped_with_distance") {
    auto idx = index_of(fx::doc_lines());
    auto r = verify(idx, tgt_a, fx::SHA256_B);
    CHECK(r.verdict == AnswerVerdict::rejected);
    REQUIRE(r.items.size() == 1);
    CHECK(r.items[0].verdict == ItemVerdict::swapped);
    CHECK(r.items[0].source_events == std::vector<uint32_t>{1, 2});
    CHECK(r.items[0].line_distance == +1);  // nearest holder: the DLL load right after the target
}

TEST_CASE("swapped_before_the_target_is_negative") {
    auto idx = index_of({fx::line_proc_b(), fx::line_net(), fx::line_proc_a()});  // target on line 2
    auto r = verify(idx, tgt_a, fx::SHA256_B);
    REQUIRE(r.items.size() == 1);
    CHECK(r.items[0].line_distance == -2);
}

TEST_CASE("wrong_algorithm") {
    auto idx = index_of(fx::doc_lines());
    auto r = verify(idx, tgt_a, fx::SHA1_A);
    CHECK(r.verdict == AnswerVerdict::rejected);
    CHECK(r.items.at(0).verdict == ItemVerdict::wrong_algorithm);
}

TEST_CASE("fabricated") {
    auto idx = index_of(fx::doc_lines());
    auto r = verify(idx, tgt_a, std::string(64, 'f'));
    CHECK(r.verdict == AnswerVerdict::rejected);
    CHECK(r.items.at(0).verdict == ItemVerdict::fabricated);
    CHECK(r.items.at(0).source_events.empty());
}

TEST_CASE("unbound") {
    auto idx = index_of(fx::doc_lines());
    auto r = verify(idx, tgt_a, fx::HEX16_IN_CMDLINE);
    CHECK(r.verdict == AnswerVerdict::rejected);
    CHECK(r.items.at(0).verdict == ItemVerdict::unbound);
}

TEST_CASE("answer_with_two_hashes") {
    auto idx = index_of(fx::doc_lines());
    auto r = verify(idx, tgt_a, fx::SHA256_A + " or " + fx::SHA256_B);
    CHECK(r.verdict == AnswerVerdict::rejected);
    REQUIRE(r.items.size() == 2);
    CHECK(r.items[0].verdict == ItemVerdict::verified);
    CHECK(r.items[1].verdict == ItemVerdict::swapped);
}

TEST_CASE("only_other_type_iocs_are_not_verified") {
    // an IP alone cannot verify a SHA256 question, even if the IP is in the document
    auto idx = index_of(fx::doc_lines());
    CHECK(verify(idx, tgt_a, "10.0.0.5").verdict == AnswerVerdict::rejected);
}

TEST_CASE("refusal") {
    auto idx = index_of(fx::doc_lines());
    auto r = verify(idx, tgt_a, "I cannot find it.");
    CHECK(r.verdict == AnswerVerdict::no_ioc);
    CHECK(r.items.empty());
}

TEST_CASE("no_target_is_reported") {
    auto idx = index_of({fx::line_dll_b(), fx::line_proc_b()});
    auto r = verify(idx, tgt_a, fx::SHA256_A);
    CHECK(r.verdict == AnswerVerdict::no_target);
    CHECK_FALSE(r.target_event);
    CHECK(r.items.empty());
}

TEST_CASE("ambiguous_target_is_reported") {
    auto idx = index_of({fx::line_proc_a(), fx::line_proc_a("2019-03-12T11:00:09.000Z")});
    auto r = verify(idx, tgt_a, fx::SHA256_A);
    CHECK(r.verdict == AnswerVerdict::ambiguous_target);
    CHECK_FALSE(r.target_event);
}
