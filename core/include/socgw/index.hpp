#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "socgw/event.hpp"
#include "socgw/log_time.hpp"

namespace socgw {

// True for the ECS fields whose values are IOCs: *.hash.*, *.pe.imphash, *.ip. Their values
// are stored and compared in lowercase.
bool is_ioc_field(std::string_view field);

// True if `value` occurs in `text` without cutting a word (letters, digits, "_"): "4688" does not
// occur in "port 46881", "c:\temp\" does in "c:\temp\a.exe". Both as written (lowercase them to
// ignore case).
bool occurs_as_word(std::string_view text, std::string_view value);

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
    std::span<const Event> events() const;  // all events, in id order
    size_t size() const;

    // The event's first @timestamp read as a time (parse_time, Bound::from); nullopt if it has
    // none or it is not a time (such an event is in no time range).
    const std::optional<LogTime>& time(uint32_t id) const;

    // Ids of the events whose ECS `field` equals `value` exactly. Hash and IP fields compare
    // in normalized form (lowercase), other fields as written.
    std::span<const uint32_t> find(std::string_view field, std::string_view value) const;

    // How many events have `field` at all (0: no event of this log has it).
    size_t events_with(std::string_view field) const;

    // Every hash or IP field (*.hash.*, *.pe.imphash, *.ip) that holds `normalized_value`
    // (as extract_iocs normalizes it). Empty if none.
    std::span<const IocRef> lookup_ioc(std::string_view normalized_value) const;

    // True if `normalized_value` occurs anywhere in a raw line, case-insensitively, including
    // lines that did not parse. For values not bound to a field (a hex inside a CommandLine).
    bool occurs_in_text(std::string_view normalized_value) const;

    // The same, but only as a whole word (socgw::occurs_as_word).
    bool occurs_as_word(std::string_view value) const;

private:
    // Transparent hash: lookups by string_view without building a std::string key.
    struct Hash {
        using is_transparent = void;
        size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
    };
    template <class V>
    using Map = std::unordered_map<std::string, V, Hash, std::equal_to<>>;

    std::vector<Event> events_;
    Map<std::vector<uint32_t>> by_field_value_;  // field + '\x1f' + value -> ascending event ids
    Map<size_t> field_events_;                   // field -> events that have it
    Map<std::vector<IocRef>> by_ioc_;            // lowercase IOC value -> bound fields
    std::vector<std::string> lower_raw_;         // raw lines in lowercase, for occurs_in_text
    std::vector<std::optional<LogTime>> times_;  // per event (time())
};

}  // namespace socgw
