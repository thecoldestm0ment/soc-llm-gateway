#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace socgw {

// One (name, value) pair. Event::fields uses ECS names (process.pid, process.hash.sha256, ...);
// parse_sysmon_line returns Sysmon names (ProcessId, Hashes, ...).
using Field = std::pair<std::string, std::string>;
using Fields = std::vector<Field>;

// One normalized log event: one line of the input.
struct Event {
    uint32_t id = 0;       // position in the Index (0, 1, 2, ...)
    uint32_t line_no = 0;  // line number in the source document (0-based)
    std::string raw;       // the original line, unchanged
    Fields fields;         // ECS names; a name may repeat; empty if the line did not parse
    // true when `fields` were inferred from the raw text (Sysmon "Name=value" lines, sshd syslog
    // lines); false when they came with explicit boundaries (make_event_from_sysmon). Text
    // inference cannot tell a real field from "Name=" inside another value.
    bool fields_from_text = false;
};

}  // namespace socgw
