#include "socgw/ioc.hpp"

#include <array>
#include <cctype>

namespace socgw {

namespace {

bool is_hex(char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; }
bool is_digit(char c) { return c >= '0' && c <= '9'; }
bool is_alnum(char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0; }
char lower(char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); }

std::string lowercase(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = lower(c);
    return out;
}

// Length of a dot at `i`: "." -> 1, defanged "[.]", "(.)", "{.}" -> 3, anything else -> 0.
size_t dot_at(std::string_view t, size_t i) {
    if (i < t.size() && t[i] == '.') return 1;
    if (i + 2 < t.size() && t[i + 1] == '.') {
        const char open = t[i], close = t[i + 2];
        if ((open == '[' && close == ']') || (open == '(' && close == ')') || (open == '{' && close == '}')) return 3;
    }
    return 0;
}

// An IPv4 address starting at `i` (refanged into `out`); returns the characters it spans,
// or 0. It must not be part of a word or of a longer dotted number (1.2.3.4.5).
size_t ipv4_at(std::string_view t, size_t i, std::string& out) {
    if (i > 0) {
        const char p = t[i - 1];
        if (is_alnum(p) || p == '.') return 0;
        if ((p == ']' || p == ')' || p == '}') && i >= 3 && dot_at(t, i - 3) == 3) return 0;
    }
    std::array<int, 4> parts{};
    size_t j = i;
    for (size_t n = 0; n < parts.size(); ++n) {
        const size_t start = j;
        int v = 0;
        while (j < t.size() && is_digit(t[j]) && j - start < 3) v = v * 10 + (t[j++] - '0');
        if (j == start || (j < t.size() && is_digit(t[j])) || v > 255) return 0;
        parts[n] = v;
        if (n + 1 < parts.size()) {
            const size_t d = dot_at(t, j);
            if (d == 0) return 0;
            j += d;
        }
    }
    if (j < t.size() && is_alnum(t[j])) return 0;
    if (const size_t d = dot_at(t, j); d != 0 && j + d < t.size() && is_digit(t[j + d])) return 0;
    out = std::to_string(parts[0]) + '.' + std::to_string(parts[1]) + '.' + std::to_string(parts[2]) + '.' +
          std::to_string(parts[3]);
    return j - i;
}

// Number of 1..4-digit hex groups in `s` split by ':' (empty `s` -> 0), or -1 if a group is
// empty or longer than 4.
int ipv6_groups(std::string_view s) {
    if (s.empty()) return 0;
    int n = 0;
    size_t start = 0;
    while (true) {
        size_t colon = s.find(':', start);
        if (colon == std::string_view::npos) colon = s.size();
        const size_t len = colon - start;
        if (len == 0 || len > 4) return -1;
        ++n;
        if (colon == s.size()) return n;
        start = colon + 1;
    }
}

// A basic IPv6 address (full, or with one "::") starting at `i`, lowercased into `out`;
// returns the characters it spans, or 0. Embedded IPv4 forms are not recognized.
size_t ipv6_at(std::string_view t, size_t i, std::string& out) {
    if (i > 0) {
        const char p = t[i - 1];
        if (is_alnum(p) || p == ':' || p == '.') return 0;
    }
    size_t j = i;
    while (j < t.size() && (is_hex(t[j]) || t[j] == ':')) ++j;
    if (j < t.size() && is_alnum(t[j])) return 0;
    if (j + 1 < t.size() && t[j] == '.' && is_digit(t[j + 1])) return 0;  // 11:00:00.123, an IPv4 tail
    const std::string_view run = t.substr(i, j - i);
    if (run.find(':') == std::string_view::npos || run.find(":::") != std::string_view::npos) return 0;

    const size_t dbl = run.find("::");
    int groups;
    if (dbl == std::string_view::npos) {
        groups = ipv6_groups(run);
        if (groups != 8) return 0;
    } else {
        if (run.find("::", dbl + 1) != std::string_view::npos) return 0;
        const int left = ipv6_groups(run.substr(0, dbl));
        const int right = ipv6_groups(run.substr(dbl + 2));
        if (left < 0 || right < 0) return 0;
        groups = left + right;
        if (groups < 1 || groups > 7) return 0;
    }
    out = lowercase(run);
    return run.size();
}

IocType hex_type(size_t len) {
    switch (len) {
        case 32: return IocType::md5;
        case 40: return IocType::sha1;
        case 64: return IocType::sha256;
        default: return IocType::hex_other;
    }
}

}  // namespace

std::vector<Ioc> extract_iocs(std::string_view text) {
    std::vector<Ioc> out;
    std::string value;
    size_t i = 0;
    while (i < text.size()) {
        const char c = text[i];
        if (is_digit(c)) {
            if (const size_t n = ipv4_at(text, i, value)) {
                out.push_back({IocType::ipv4, value, i});
                i += n;
                continue;
            }
        }
        if (is_hex(c) || c == ':') {
            if (const size_t n = ipv6_at(text, i, value)) {
                out.push_back({IocType::ipv6, value, i});
                i += n;
                continue;
            }
        }
        if (is_hex(c) && (i == 0 || !is_hex(text[i - 1]))) {
            size_t j = i;
            while (j < text.size() && is_hex(text[j])) ++j;  // a maximal run only
            if (j - i >= 8) out.push_back({hex_type(j - i), lowercase(text.substr(i, j - i)), i});
            i = j;
            continue;
        }
        ++i;
    }
    return out;
}

}  // namespace socgw
