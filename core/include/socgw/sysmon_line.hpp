#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "socgw/event.hpp"

namespace socgw {

// The Sysmon field names a line may have, in the order they appear in a line
// (memory-cliff memcliff/sysmon.py SYSMON_FIELDS).
const std::vector<std::string_view>& sysmon_fields();

// A line is `Name=value` pairs of sysmon_fields() in that order, joined by single spaces;
// fields with an empty value are left out. Values may contain spaces and '=' (CommandLine),
// so the line is cut only where " <next known field>=" starts, searching the remaining
// fields in order. Returns the pairs with Sysmon names, or nullopt if the line does not
// start with a known field name followed by '='.
std::optional<Fields> parse_sysmon_line(std::string_view line);

// Sysmon names -> ECS names (docs: 구현 계획 M0, Task 2 mapping table).
//  - Hashes "SHA1=..,MD5=..,SHA256=..,IMPHASH=.." becomes one field per algorithm, value in
//    lowercase. Its prefix depends on EventID: 1 process.hash.<alg> (IMPHASH:
//    process.pe.imphash), 7 dll.hash.<alg>, 6 driver.hash.<alg>, else file.hash.<alg>
//    (IMPHASH: <prefix>.pe.imphash, e.g. dll.pe.imphash).
//  - UtcTime is process.start for EventID 1, event.created otherwise.
//  - Fields without a mapping are kept as sysmon.<Name>.
Fields to_ecs(const Fields& sysmon);

// parse_sysmon_line + to_ecs (else parse_ssh_line). A line that does not parse gives an Event
// with empty fields (its raw text is kept, so Index::occurs_in_text still sees it).
// Limitation: in the rendered "Name=value" text a value may itself contain " Hashes=..." or
// another field name, and nothing in the text says which is real. Prefer
// make_event_from_sysmon when the source has field boundaries (CSV, JSON).
Event make_event(uint32_t id, uint32_t line_no, std::string raw);

// An event from Sysmon fields with explicit boundaries (Sysmon names, e.g. from the CSV), so a
// value cannot open a fake field. `raw` is kept for display and text search.
Event make_event_from_sysmon(uint32_t id, uint32_t line_no, std::string raw, const Fields& sysmon);

}  // namespace socgw
