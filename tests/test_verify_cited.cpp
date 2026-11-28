#include <doctest/doctest.h>

#include "fixtures.hpp"
#include "socgw/sysmon_line.hpp"
#include "socgw/verify.hpp"

using namespace socgw;
using Ids = std::vector<uint32_t>;

namespace {
Index fixture_index() {
    std::vector<Event> events;
    auto lines = fx::doc_lines();
    for (uint32_t i = 0; i < lines.size(); ++i) events.push_back(make_event(i, i, lines[i]));
    return Index::build(std::move(events));
}

const Target tgt_a{fx::target_a_where(), "process.hash.sha256"};
}  // namespace

TEST_CASE("target_overload_matches_where_version") {
    auto idx = fixture_index();
    for (const std::string& answer : {fx::SHA256_A, fx::SHA256_B, fx::SHA1_A, std::string(64, 'f'),
                                      fx::HEX16_IN_CMDLINE, std::string("none")}) {
        auto by_where = verify(idx, tgt_a, answer);
        auto by_id = verify_target(idx, 0, "process.hash.sha256", answer);
        CHECK(by_where.verdict == by_id.verdict);
        CHECK(by_where.target_event == by_id.target_event);
        REQUIRE(by_where.items.size() == by_id.items.size());
        for (size_t i = 0; i < by_id.items.size(); ++i) {
            CHECK(by_where.items[i].verdict == by_id.items[i].verdict);
            CHECK(by_where.items[i].line_distance == by_id.items[i].line_distance);
        }
    }
}

TEST_CASE("cited_verified") {
    auto idx = fixture_index();
    auto r = verify_cited(idx, Ids{0}, Ids{0, 1}, "SHA256 " + fx::SHA256_A);
    CHECK(r.verdict == AnswerVerdict::verified);
    CHECK_FALSE(r.target_event);
    CHECK(r.items.at(0).verdict == ItemVerdict::verified);
    CHECK(r.bad_citations.empty());
}

TEST_CASE("cited_ip_verified") {
    auto idx = fixture_index();
    CHECK(verify_cited(idx, Ids{3}, Ids{2, 3}, "It connected to 192.168.1.1").verdict == AnswerVerdict::verified);
}

TEST_CASE("cited_but_value_elsewhere_is_swapped") {
    auto idx = fixture_index();
    auto r = verify_cited(idx, Ids{0}, Ids{0, 1, 2}, fx::SHA256_B);
    CHECK(r.verdict == AnswerVerdict::rejected);
    REQUIRE(r.items.size() == 1);
    CHECK(r.items[0].verdict == ItemVerdict::swapped);
    CHECK(r.items[0].source_events == Ids{1, 2});
    CHECK(r.items[0].line_distance == +1);
}

TEST_CASE("citation_outside_retrieved_is_rejected") {
    auto idx = fixture_index();
    auto r = verify_cited(idx, Ids{3}, Ids{0}, "192.168.1.1");
    CHECK(r.verdict == AnswerVerdict::rejected);
    CHECK(r.bad_citations == Ids{3});
    CHECK(r.items.at(0).verdict == ItemVerdict::swapped);  // bound only in event 3, which was not shown
}

TEST_CASE("no_ioc_answer_is_no_ioc") {
    auto idx = fixture_index();
    CHECK(verify_cited(idx, Ids{}, Ids{0}, "Not found in these lines.").verdict == AnswerVerdict::no_ioc);
}

TEST_CASE("fabricated_and_unbound_in_cited_mode") {
    auto idx = fixture_index();
    CHECK(verify_cited(idx, Ids{0}, Ids{0}, std::string(64, 'e')).items.at(0).verdict == ItemVerdict::fabricated);
    CHECK(verify_cited(idx, Ids{2}, Ids{2}, fx::HEX16_IN_CMDLINE).items.at(0).verdict == ItemVerdict::unbound);
}
