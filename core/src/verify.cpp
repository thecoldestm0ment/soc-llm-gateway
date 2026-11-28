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

Item judge(const Index& idx, uint32_t target, std::string_view expect_field, Ioc ioc) {
    Item item{std::move(ioc), ItemVerdict::fabricated, {}, 0};
    const auto refs = idx.lookup_ioc(item.ioc.value);
    if (refs.empty()) {
        item.verdict = idx.occurs_in_text(item.ioc.value) ? ItemVerdict::unbound : ItemVerdict::fabricated;
        return item;
    }
    bool in_expected = false, in_target = false;
    for (const auto& r : refs) {
        item.source_events.push_back(r.event_id);
        if (r.event_id == target) {
            in_target = true;
            in_expected = in_expected || r.field == expect_field;
        }
    }
    std::sort(item.source_events.begin(), item.source_events.end());
    item.source_events.erase(std::unique(item.source_events.begin(), item.source_events.end()),
                             item.source_events.end());
    if (in_expected) {
        item.verdict = ItemVerdict::verified;
    } else if (in_target) {
        item.verdict = ItemVerdict::wrong_algorithm;
    } else {
        item.verdict = ItemVerdict::swapped;
        // nearest holder by line; a tie goes to the earlier line
        const long t_line = idx.event(target).line_no;
        long best = std::numeric_limits<long>::max();
        for (uint32_t id : item.source_events) {
            const long d = static_cast<long>(idx.event(id).line_no) - t_line;
            if (std::labs(d) < std::labs(best) || (std::labs(d) == std::labs(best) && d < best)) best = d;
        }
        item.line_distance = static_cast<int>(best);
    }
    return item;
}

}  // namespace

Result verify(const Index& idx, const Target& target, std::string_view answer) {
    Result res{AnswerVerdict::no_target, std::nullopt, {}};
    const auto ids = matching_events(idx, target.where);
    if (ids.empty()) return res;
    if (ids.size() > 1) {
        res.verdict = AnswerVerdict::ambiguous_target;
        return res;
    }
    res.target_event = ids[0];

    for (auto& ioc : extract_iocs(answer)) res.items.push_back(judge(idx, ids[0], target.expect_field, std::move(ioc)));
    if (res.items.empty()) {
        res.verdict = AnswerVerdict::no_ioc;
        return res;
    }
    const bool all_verified = std::all_of(res.items.begin(), res.items.end(),
                                          [](const Item& i) { return i.verdict == ItemVerdict::verified; });
    const bool answers = std::any_of(res.items.begin(), res.items.end(),
                                     [&](const Item& i) { return answers_field(i.ioc.type, target.expect_field); });
    res.verdict = all_verified && answers ? AnswerVerdict::verified : AnswerVerdict::rejected;
    return res;
}

}  // namespace socgw
