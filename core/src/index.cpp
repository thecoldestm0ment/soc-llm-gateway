#include "socgw/index.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace socgw {

namespace {

std::string lowercase(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

constexpr char kSep = '\x1f';  // never inside a field name or a log value

std::string field_key(std::string_view field, std::string_view value) {
    std::string key;
    key.reserve(field.size() + 1 + value.size());
    key.append(field);
    key.push_back(kSep);
    if (is_ioc_field(field)) key += lowercase(value);
    else key.append(value);
    return key;
}

}  // namespace

bool is_ioc_field(std::string_view field) {
    return field.find(".hash.") != std::string_view::npos || field.ends_with(".pe.imphash") ||
           field.ends_with(".ip");
}

Index Index::build(std::vector<Event> events) {
    Index idx;
    idx.events_ = std::move(events);
    idx.lower_raw_.reserve(idx.events_.size());
    idx.times_.resize(idx.events_.size());
    for (uint32_t i = 0; i < idx.events_.size(); ++i) {
        const Event& e = idx.events_[i];
        if (e.id != i) throw std::invalid_argument("Index::build: events[i].id must be i");
        idx.lower_raw_.push_back(lowercase(e.raw));
        for (const auto& [field, value] : e.fields)
            if (field == "@timestamp") {
                idx.times_[i] = parse_time(value, Bound::from);
                break;
            }
        for (size_t k = 0; k < e.fields.size(); ++k) {
            const auto& [field, value] = e.fields[k];
            auto& ids = idx.by_field_value_[field_key(field, value)];
            if (ids.empty() || ids.back() != e.id) ids.push_back(e.id);
            if (is_ioc_field(field) && !value.empty()) idx.by_ioc_[lowercase(value)].push_back({e.id, field});
            const bool first = std::none_of(e.fields.begin(), e.fields.begin() + static_cast<std::ptrdiff_t>(k),
                                            [&](const auto& p) { return p.first == field; });
            if (first) ++idx.field_events_[field];
        }
    }
    return idx;
}

size_t Index::events_with(std::string_view field) const {
    const auto it = field_events_.find(field);
    return it == field_events_.end() ? 0 : it->second;
}

const Event& Index::event(uint32_t id) const {
    if (id >= events_.size()) throw std::out_of_range("Index::event: no event " + std::to_string(id));
    return events_[id];
}

std::span<const Event> Index::events() const { return events_; }

const std::optional<LogTime>& Index::time(uint32_t id) const {
    if (id >= times_.size()) throw std::out_of_range("Index::time: no event " + std::to_string(id));
    return times_[id];
}

size_t Index::size() const { return events_.size(); }

std::span<const uint32_t> Index::find(std::string_view field, std::string_view value) const {
    const auto it = by_field_value_.find(field_key(field, value));
    if (it == by_field_value_.end()) return {};
    return it->second;
}

std::span<const IocRef> Index::lookup_ioc(std::string_view normalized_value) const {
    const auto it = by_ioc_.find(normalized_value);
    if (it == by_ioc_.end()) return {};
    return it->second;
}

bool Index::occurs_in_text(std::string_view normalized_value) const {
    if (normalized_value.empty()) return false;
    const std::string needle = lowercase(normalized_value);
    return std::any_of(lower_raw_.begin(), lower_raw_.end(),
                       [&](const std::string& line) { return line.find(needle) != std::string::npos; });
}

bool occurs_as_word(std::string_view text, std::string_view value) {
    if (value.empty()) return false;
    auto word = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; };
    for (size_t at = text.find(value); at != std::string_view::npos; at = text.find(value, at + 1)) {
        const size_t end = at + value.size();
        const bool before = at == 0 || !word(text[at - 1]) || !word(value.front());
        const bool after = end == text.size() || !word(text[end]) || !word(value.back());
        if (before && after) return true;
    }
    return false;
}

bool Index::occurs_as_word(std::string_view value) const {
    const std::string needle = lowercase(value);
    return std::any_of(lower_raw_.begin(), lower_raw_.end(),
                       [&](const std::string& line) { return socgw::occurs_as_word(line, needle); });
}

}  // namespace socgw
