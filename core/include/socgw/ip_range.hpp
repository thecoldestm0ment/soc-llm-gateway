#pragma once
// IP addresses and CIDR ranges, for the query operators cidr and not_cidr (IPv4 and IPv6).

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace socgw {

struct IpAddress {
    bool v6 = false;
    std::array<uint8_t, 16> bytes{};  // IPv4 uses the first 4
};

struct IpRange {
    IpAddress net;  // host bits cleared
    int bits = 0;   // prefix length: 0..32 (IPv4), 0..128 (IPv6)
};

// "10.1.2.3" or "fd00::1", nothing around it. nullopt when it is not an address.
std::optional<IpAddress> parse_ip(std::string_view s);

// "10.0.0.0/8", "fd00::/8", or one address (all its bits). Host bits ("10.1.0.0/8") are cleared.
// nullopt when it is not a range; `why` says what is wrong.
std::optional<IpRange> parse_ip_range(std::string_view s, std::string* why = nullptr);

// Same family and the first `bits` bits equal: an IPv4 address is never inside an IPv6 range.
bool ip_in_range(const IpAddress& a, const IpRange& r);

}  // namespace socgw
