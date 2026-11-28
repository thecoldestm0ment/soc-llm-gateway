#include <doctest/doctest.h>

#include "eval.hpp"
#include "fixtures.hpp"

using namespace socgw;

namespace {
eval::Record record(std::string output, std::string label) {
    eval::Record r;
    r.key = "synthetic|" + label;
    r.model_id = "m";
    r.kv = "f16-f16";
    r.length = 0;
    r.lines = fx::doc_lines();
    r.target = fx::target_a_where();
    r.gold = fx::lower(fx::SHA256_A);
    r.output = std::move(output);
    r.label = std::move(label);
    return r;
}
}  // namespace

TEST_CASE("eval_cross_tabulates_labels_and_verdicts") {
    eval::Report rep;
    eval::add(rep, record(fx::SHA256_A + "\n", "correct"));
    eval::add(rep, record(fx::SHA256_B, "matched_distractor"));
    eval::add(rep, record(std::string(64, 'f'), "fabricated"));
    eval::add(rep, record("I don't know.", "refusal"));

    CHECK(rep.total.n == 4);
    CHECK(rep.total.correct == 1);
    CHECK(rep.total.correct_blocked == 0);
    CHECK(rep.total.wrong == 3);
    CHECK(rep.total.wrong_blocked == 3);
    CHECK(rep.lines == 16);
    CHECK(rep.unparsed_lines == 0);
    CHECK(rep.answer_xtab["correct"]["verified"] == 1);
    CHECK(rep.answer_xtab["matched_distractor"]["rejected"] == 1);
    CHECK(rep.first_item_xtab["matched_distractor"]["swapped"] == 1);
    CHECK(rep.first_item_xtab["fabricated"]["fabricated"] == 1);
    CHECK(rep.answer_xtab["refusal"]["no_ioc"] == 1);
    CHECK(rep.first_item_xtab["refusal"]["none"] == 1);
    CHECK(rep.by_condition["m|f16-f16"].n == 4);
}

TEST_CASE("eval_parses_an_exported_record") {
    auto j = nlohmann::json::parse(R"({"key":"k","model_id":"m","kv":"q4_0-q4_0","length":2048,
        "lines":["a","b"],"target":{"process.pid":"4242"},"gold":"g","output":"o","label":"correct"})");
    auto r = eval::parse_record(j);
    CHECK(r.kv == "q4_0-q4_0");
    CHECK(r.length == 2048);
    CHECK(r.lines.size() == 2);
    CHECK(r.target == Fields{{"process.pid", "4242"}});
}
