#include "socgw/ip_range.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <charconv>

namespace socgw {

std::optional<IpAddress> parse_ip(std::string_view s) {
    if (s.empty() || s.size() > 45) return std::nullopt;  // INET6_ADDRSTRLEN - 1
    const std::string z(s);                                 // inet_pton needs a terminated string
    IpAddress a;
    if (z.find(':') == std::string::npos) {
        if (inet_pton(AF_INET, z.c_str(), a.bytes.data()) != 1) return std::nullopt;
    } else {
        if (inet_pton(AF_INET6, z.c_str(), a.bytes.data()) != 1) return std::nullopt;
        a.v6 = true;
    }
    return a;
}

std::optional<IpRange> parse_ip_range(std::string_view s, std::string* why) {
    auto fail = [&](std::string reason) -> std::optional<IpRange> {
        if (why) *why = std::move(reason);
        return std::nullopt;
    };
    const auto slash = s.find('/');
    const auto addr = parse_ip(s.substr(0, slash));
    if (!addr) return fail("not an IP address or range: write 10.0.0.0/8, 192.0.2.7 or fd00::/8");
    IpRange r{*addr, addr->v6 ? 128 : 32};
    if (slash != std::string_view::npos) {
        const auto len = s.substr(slash + 1);
        int bits = -1;
        const auto [end, ec] = std::from_chars(len.data(), len.data() + len.size(), bits);
        if (ec != std::errc() || end != len.data() + len.size() || len.empty())
            return fail("the prefix length after / is not a number");
        if (bits < 0 || bits > (addr->v6 ? 128 : 32))
            return fail(std::string("the prefix length must be 0-") + (addr->v6 ? "128" : "32"));
        r.bits = bits;
    }
    // clear the host bits
    for (int i = 0; i < 16; ++i) {
        const int keep = std::clamp(r.bits - 8 * i, 0, 8);
        r.net.bytes[static_cast<size_t>(i)] &= static_cast<uint8_t>(0xFF00 >> keep);
    }
    return r;
}

bool ip_in_range(const IpAddress& a, const IpRange& r) {
    if (a.v6 != r.net.v6) return false;
    for (int i = 0; i < 16; ++i) {
        const int keep = std::clamp(r.bits - 8 * i, 0, 8);
        if (keep == 0) break;
        const auto mask = static_cast<uint8_t>(0xFF00 >> keep);
        if ((a.bytes[static_cast<size_t>(i)] & mask) != r.net.bytes[static_cast<size_t>(i)]) return false;
    }
    return true;
}

}  // namespace socgw
