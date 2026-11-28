#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "socgw/event.hpp"
#include "socgw/index.hpp"
#include "socgw/ioc.hpp"

namespace socgw {

// What the question asks about: the event whose fields equal every `where` pair (ECS
// names, exact values), and the field whose value is the answer.
struct Target {
    Fields where;              // e.g. {process.executable, ...}, {process.start, ...}, {process.pid, ...}
    std::string expect_field;  // e.g. "process.hash.sha256"
};

enum class ItemVerdict {
    verified,         // the target event's expect_field value
    wrong_algorithm,  // another hash field of the target event (its SHA1, MD5, IMPHASH)
    swapped,          // bound to a hash/IP field of another event (Index::lookup_ioc)
    unbound,          // only in raw text (Index::occurs_in_text), not bound to any field
    fabricated,       // nowhere in the document
};

struct Item {
    Ioc ioc;
    ItemVerdict verdict;
    std::vector<uint32_t> source_events;  // events holding the value in a hash/IP field, ascending
                                          // ids (verified, wrong_algorithm, swapped); empty otherwise
    int line_distance = 0;  // swapped: line_no of the nearest source event minus the target's
                            // (negative = before the target; a tie goes to the earlier line); 0 otherwise
};

enum class AnswerVerdict {
    verified,          // every IOC is verified, and at least one has expect_field's type
    rejected,          // any other mix of item verdicts
    no_ioc,            // the answer has no IOC (a refusal)
    no_target,         // no event matches Target::where
    ambiguous_target,  // two or more events match Target::where
    malformed,         // the model's reply was not the expected JSON, or was cut at max_tokens:
                       // nothing is verified (set by the gateway, not by verify())
};

struct Result {
    AnswerVerdict verdict;
    std::optional<uint32_t> target_event;  // set when exactly one event matches
    std::vector<Item> items;               // one per IOC of the answer, in answer order
    std::vector<uint32_t> bad_citations;   // verify_cited: cited ids the model was not shown
};

// Rules, in order:
//  1. Events matching every Target::where pair: 0 -> no_target, >= 2 -> ambiguous_target
//     (items stay empty in both cases).
//  2. Each IOC of extract_iocs(answer): verified / wrong_algorithm / swapped / unbound /
//     fabricated, first that applies, as documented on ItemVerdict.
//  3. Answer: no IOC -> no_ioc; all items verified and one of them has the type of
//     expect_field (sha256 for *.sha256, ...) -> verified; otherwise rejected.
Result verify(const Index& idx, const Target& target, std::string_view answer);

// Rules 2 and 3 for a target given by id (verify() finds the target, then calls this).
Result verify_target(const Index& idx, uint32_t target_event, std::string_view expect_field, std::string_view answer);

// For questions without one target event: is each IOC of the answer bound to an event the
// answer cites as evidence?
//  - verified: bound in a cited event that is also in `retrieved` (what the model was shown)
//  - swapped: bound only in other events (line_distance: to the nearest valid cited event, 0 if none)
//  - unbound / fabricated: as in verify()
// Cited ids outside `retrieved` go to Result::bad_citations and make the answer rejected.
// Answer: bad citations -> rejected; no IOC -> no_ioc; all items verified -> verified;
// otherwise rejected. target_event stays empty; wrong_algorithm is not used.
Result verify_cited(const Index& idx, std::span<const uint32_t> cited, std::span<const uint32_t> retrieved,
                    std::string_view answer);

std::string_view to_string(ItemVerdict v);
std::string_view to_string(AnswerVerdict v);

}  // namespace socgw
