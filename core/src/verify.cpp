#include "socgw/verify.hpp"

#include <algorithm>
#include <cstdlib>
#include <iterator>
#include <limits>

namespace socgw {

namespace {

// Events matching every `where` pair (ascending ids).
std::vector<uint32_t> matching_events(const Index& idx, const Fields& where) {
    if (where.empty()) return {};
    auto first = idx.find(where[0].first, where[0].second);
    std::vector<uint32_t> ids(first.begin(), first.end());
    for (size_t k = 1; k < where.size() && !ids.empty(); ++k) {
        auto more = idx.find(where[k].first, where[k].second);
        std::vector<uint32_t> both;
        std::set_intersection(ids.begin(), ids.end(), more.begin(), more.end(), std::back_inserter(both));
        ids = std::move(both);
    }
    return ids;
}

// Whether an IOC of `type` can be the value of `expect_field`.
bool answers_field(IocType type, std::string_view expect_field) {
    if (expect_field.ends_with(".sha256")) return type == IocType::sha256;
    if (expect_field.ends_with(".sha1")) return type == IocType::sha1;
    if (expect_field.ends_with(".md5") || expect_field.ends_with(".imphash")) return type == IocType::md5;
    if (expect_field.ends_with(".ip")) return type == IocType::ipv4 || type == IocType::ipv6;
    return false;
}

// Line distance from the nearest of `holders` to the nearest of `anchors` (holder minus anchor;
// a tie goes to the earlier holder line); 0 if either is empty.
int nearest_distance(const Index& idx, const std::vector<uint32_t>& holders, std::span<const uint32_t> anchors) {
    long best = std::numeric_limits<long>::max();
    bool any = false;
    for (uint32_t a : anchors) {
        const long a_line = idx.event(a).line_no;
        for (uint32_t h : holders) {
            const long d = static_cast<long>(idx.event(h).line_no) - a_line;
            if (std::labs(d) < std::labs(best) || (std::labs(d) == std::labs(best) && d < best)) best = d;
            any = true;
        }
    }
    return any ? static_cast<int>(best) : 0;
}

// The events holding `value` in a hash/IP field (ascending, unique) and the refs themselves.
std::vector<uint32_t> holders_of(std::span<const IocRef> refs) {
    std::vector<uint32_t> out;
    for (const auto& r : refs) out.push_back(r.event_id);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

Item judge_target(const Index& idx, uint32_t target, std::string_view expect_field, Ioc ioc) {
    Item item{std::move(ioc), ItemVerdict::fabricated, {}, 0};
    const auto refs = idx.lookup_ioc(item.ioc.value);
    if (refs.empty()) {
        item.verdict = idx.occurs_in_text(item.ioc.value) ? ItemVerdict::unbound : ItemVerdict::fabricated;
        return item;
    }
    bool in_expected = false, in_target = false;
    for (const auto& r : refs) {
        if (r.event_id != target) continue;
        in_target = true;
        in_expected = in_expected || r.field == expect_field;
    }
    item.source_events = holders_of(refs);
    if (in_expected) {
        item.verdict = ItemVerdict::verified;
    } else if (in_target) {
        item.verdict = ItemVerdict::wrong_algorithm;
    } else {
        item.verdict = ItemVerdict::swapped;
        const uint32_t anchor[] = {target};
        item.line_distance = nearest_distance(idx, item.source_events, anchor);
    }
    return item;
}

bool all_verified(const std::vector<Item>& items) {
    return std::all_of(items.begin(), items.end(), [](const Item& i) { return i.verdict == ItemVerdict::verified; });
}

}  // namespace

Result verify_target(const Index& idx, uint32_t target_event, std::string_view expect_field, std::string_view answer) {
    Result res{AnswerVerdict::no_ioc, target_event, {}, {}};
    for (auto& ioc : extract_iocs(answer)) res.items.push_back(judge_target(idx, target_event, expect_field, std::move(ioc)));
    if (res.items.empty()) return res;
    const bool answers = std::any_of(res.items.begin(), res.items.end(),
                                     [&](const Item& i) { return answers_field(i.ioc.type, expect_field); });
    res.verdict = all_verified(res.items) && answers ? AnswerVerdict::verified : AnswerVerdict::rejected;
    return res;
}

Result verify(const Index& idx, const Target& target, std::string_view answer) {
    const auto ids = matching_events(idx, target.where);
    if (ids.empty()) return Result{AnswerVerdict::no_target, std::nullopt, {}, {}};
    if (ids.size() > 1) return Result{AnswerVerdict::ambiguous_target, std::nullopt, {}, {}};
    return verify_target(idx, ids[0], target.expect_field, answer);
}

Result verify_cited(const Index& idx, std::span<const uint32_t> cited, std::span<const uint32_t> retrieved,
                    std::string_view answer) {
    Result res{AnswerVerdict::no_ioc, std::nullopt, {}, {}};
    std::vector<uint32_t> shown(retrieved.begin(), retrieved.end());
    std::sort(shown.begin(), shown.end());
    std::vector<uint32_t> valid;  // cited and shown
    for (uint32_t c : cited) {
        if (std::binary_search(shown.begin(), shown.end(), c)) valid.push_back(c);
        else res.bad_citations.push_back(c);
    }
    std::sort(valid.begin(), valid.end());
    valid.erase(std::unique(valid.begin(), valid.end()), valid.end());

    for (auto& ioc : extract_iocs(answer)) {
        Item item{std::move(ioc), ItemVerdict::fabricated, {}, 0};
        const auto refs = idx.lookup_ioc(item.ioc.value);
        if (refs.empty()) {
            item.verdict = idx.occurs_in_text(item.ioc.value) ? ItemVerdict::unbound : ItemVerdict::fabricated;
        } else {
            item.source_events = holders_of(refs);
            const bool bound_in_cited = std::any_of(item.source_events.begin(), item.source_events.end(), [&](uint32_t h) {
                return std::binary_search(valid.begin(), valid.end(), h);
            });
            if (bound_in_cited) {
                item.verdict = ItemVerdict::verified;
            } else {
                item.verdict = ItemVerdict::swapped;
                item.line_distance = nearest_distance(idx, item.source_events, valid);
            }
        }
        res.items.push_back(std::move(item));
    }

    if (!res.bad_citations.empty()) res.verdict = AnswerVerdict::rejected;
    else if (res.items.empty()) res.verdict = AnswerVerdict::no_ioc;
    else res.verdict = all_verified(res.items) ? AnswerVerdict::verified : AnswerVerdict::rejected;
    return res;
}

}  // namespace socgw
