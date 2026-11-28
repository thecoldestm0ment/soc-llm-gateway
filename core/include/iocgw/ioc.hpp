#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace iocgw {

enum class IocType { md5, sha1, sha256, hex_other, ipv4, ipv6 };

struct Ioc {
    IocType type;
    std::string value;  // hashes and hex: lowercase; IPs: refanged canonical text
    size_t pos;         // byte offset of the match in the input text
};

// IOCs of `text`, in order of position.
//  - Hex: only a maximal run counts (the characters before and after are not hex digits).
//    Length 32 -> md5, 40 -> sha1, 64 -> sha256; any other length >= 8 -> hex_other;
//    shorter runs are ignored. A 64-digit run is never also reported as an md5 or sha1.
//  - IPv4: four dot-separated decimal parts 0..255, not part of a longer dotted number
//    (1.2.3.4.5 is not an IP). Defanged dots "[.]", "(.)", "{.}" count as '.'.
//  - IPv6: basic forms (full or with one "::"), lowercase.
std::vector<Ioc> extract_iocs(std::string_view text);

std::string_view to_string(IocType type);

}  // namespace iocgw
