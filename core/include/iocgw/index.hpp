#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "iocgw/event.hpp"

namespace iocgw {

// An IOC value bound to one field of one event.
struct IocRef {
    uint32_t event_id;
    std::string field;  // e.g. "process.hash.sha256", "dll.hash.sha256", "source.ip"
};

// In-memory index over the events of one document (v0: simple hash maps are fine;
// mmap / sorted arrays / SIMD scanning come after M2).
class Index {
public:
    // Takes the events in id order (events[i].id == i).
    static Index build(std::vector<Event> events);

    const Event& event(uint32_t id) const;
    size_t size() const;

    // Ids of the events whose ECS `field` equals `value` exactly. Hash and IP fields compare
    // in normalized form (lowercase), other fields as written.
    std::span<const uint32_t> find(std::string_view field, std::string_view value) const;

    // Every hash or IP field (*.hash.*, *.pe.imphash, *.ip) that holds `normalized_value`
    // (as extract_iocs normalizes it). Empty if none.
    std::span<const IocRef> lookup_ioc(std::string_view normalized_value) const;

    // True if `normalized_value` occurs anywhere in a raw line, case-insensitively, including
    // lines that did not parse. For values not bound to a field (a hex inside a CommandLine).
    bool occurs_in_text(std::string_view normalized_value) const;

private:
    // TODO(you): choose the storage. A v0 suggestion:
    //   std::vector<Event> events_;
    //   field+value -> ids, value -> IocRefs (std::unordered_map with a transparent hash
    //   so string_view lookups do not allocate).
};

}  // namespace iocgw
