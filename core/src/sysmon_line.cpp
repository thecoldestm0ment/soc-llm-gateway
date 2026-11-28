#include "socgw/sysmon_line.hpp"

#include "socgw/ssh_line.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <string>

namespace socgw {

namespace {

std::string lowercase(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

// Index in sysmon_fields() of the field the line starts with ("Name=" at offset 0), or npos.
size_t leading_field(std::string_view line, const std::vector<std::string_view>& names) {
    for (size_t k = 0; k < names.size(); ++k) {
        const auto& n = names[k];
        if (line.size() > n.size() && line.starts_with(n) && line[n.size()] == '=') return k;
    }
    return std::string_view::npos;
}

struct Next {
    size_t field = std::string_view::npos;  // index in sysmon_fields()
    size_t at = std::string_view::npos;     // offset of the space before "Name="
};

// The nearest " Name=" after `from` among the fields after `k` (a line's fields come in
// sysmon_fields() order, so only later fields can follow).
Next next_field(std::string_view line, size_t from, size_t k, const std::vector<std::string_view>& names) {
    Next best;
    std::string token;
    for (size_t j = k + 1; j < names.size(); ++j) {
        token.assign(" ");
        token.append(names[j]);
        token.push_back('=');
        const size_t at = line.find(token, from);
        if (at != std::string_view::npos && at < best.at) best = {j, at};
    }
    return best;
}

constexpr std::array<std::pair<std::string_view, std::string_view>, 17> kEcs{{
    {"SystemTime", "@timestamp"},
    {"Computer", "host.name"},
    {"Channel", "event.provider"},
    {"EventID", "event.code"},
    {"Image", "process.executable"},
    {"ProcessId", "process.pid"},
    {"CommandLine", "process.command_line"},
    {"User", "user.name"},
    {"ParentImage", "process.parent.executable"},
    {"ParentProcessId", "process.parent.pid"},
    {"ParentCommandLine", "process.parent.command_line"},
    {"ImageLoaded", "dll.path"},
    {"SourceIp", "source.ip"},
    {"SourcePort", "source.port"},
    {"DestinationIp", "destination.ip"},
    {"DestinationPort", "destination.port"},
    {"TargetFilename", "file.path"},
}};

// Prefix of the hash fields of an event: what its Hashes describe depends on the event type.
std::string_view hash_owner(std::string_view event_code) {
    if (event_code == "1") return "process";  // process creation: the image
    if (event_code == "7") return "dll";      // image loaded
    if (event_code == "6") return "driver";   // driver loaded
    return "file";                            // file create stream hash etc.
}

// "SHA1=..,MD5=..,SHA256=..,IMPHASH=.." -> one ECS field per algorithm, lowercase values.
void add_hashes(Fields& out, std::string_view hashes, std::string_view owner) {
    size_t start = 0;
    while (start <= hashes.size()) {
        size_t comma = hashes.find(',', start);
        if (comma == std::string_view::npos) comma = hashes.size();
        const std::string_view part = hashes.substr(start, comma - start);
        const size_t eq = part.find('=');
        if (eq != std::string_view::npos && eq > 0 && eq + 1 < part.size()) {
            const std::string alg = lowercase(part.substr(0, eq));
            std::string field(owner);
            field += alg == "imphash" ? ".pe.imphash" : ".hash." + alg;
            out.emplace_back(std::move(field), lowercase(part.substr(eq + 1)));
        }
        start = comma + 1;
    }
}

}  // namespace

std::optional<Fields> parse_sysmon_line(std::string_view line) {
    const auto& names = sysmon_fields();
    size_t k = leading_field(line, names);
    if (k == std::string_view::npos) return std::nullopt;

    Fields out;
    size_t value_at = names[k].size() + 1;
    while (true) {
        const Next n = next_field(line, value_at, k, names);
        const size_t end = n.field == std::string_view::npos ? line.size() : n.at;
        out.emplace_back(std::string(names[k]), std::string(line.substr(value_at, end - value_at)));
        if (n.field == std::string_view::npos) break;
        k = n.field;
        value_at = n.at + 1 + names[k].size() + 1;
    }
    return out;
}

Fields to_ecs(const Fields& sysmon) {
    std::string_view code;
    for (const auto& [name, value] : sysmon)
        if (name == "EventID") code = value;

    Fields out;
    out.reserve(sysmon.size() + 4);
    for (const auto& [name, value] : sysmon) {
        if (name == "Hashes") {
            add_hashes(out, value, hash_owner(code));
            continue;
        }
        if (name == "UtcTime") {
            out.emplace_back(code == "1" ? "process.start" : "event.created", value);
            continue;
        }
        const auto it = std::find_if(kEcs.begin(), kEcs.end(), [&](const auto& m) { return m.first == name; });
        if (it == kEcs.end()) {
            out.emplace_back("sysmon." + name, value);
        } else if (it->second.ends_with(".ip")) {
            out.emplace_back(std::string(it->second), lowercase(value));  // IPv6 compares in lowercase
        } else {
            out.emplace_back(std::string(it->second), value);
        }
    }
    return out;
}

Event make_event(uint32_t id, uint32_t line_no, std::string raw) {
    // a Sysmon "Name=value" line, else an sshd syslog line, else no fields
    Fields fields;
    if (auto sysmon = parse_sysmon_line(raw)) fields = to_ecs(*sysmon);
    else if (auto ssh = parse_ssh_line(raw)) fields = std::move(*ssh);
    const bool from_text = !fields.empty();
    return Event{id, line_no, std::move(raw), std::move(fields), from_text};
}

Event make_event_from_sysmon(uint32_t id, uint32_t line_no, std::string raw, const Fields& sysmon) {
    return Event{id, line_no, std::move(raw), to_ecs(sysmon), false};
}

}  // namespace socgw
