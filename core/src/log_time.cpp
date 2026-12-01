#include "socgw/log_time.hpp"

#include <cctype>
#include <cstdio>

namespace socgw {

namespace {

constexpr int64_t kSecond = 1'000'000;
constexpr int64_t kDay = 86'400 * kSecond;

constexpr const char* kNotATime =
    "not a time: write ISO 8601, for example 2019-03-12T11:00:00Z, or a date such as 2019-03-12";

bool is_digit(char c) { return c >= '0' && c <= '9'; }

bool leap(int y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }  // year 0 is leap: Feb 29 passes

int days_in(int year, int month) {
    static constexpr int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    return month == 2 && leap(year) ? 29 : days[month - 1];
}

int month_of(std::string_view m) {
    static constexpr std::string_view names[] = {"jan", "feb", "mar", "apr", "may", "jun",
                                                 "jul", "aug", "sep", "oct", "nov", "dec"};
    if (m.size() != 3) return 0;
    std::string lower;
    for (char c : m) lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    for (int i = 0; i < 12; ++i)
        if (lower == names[i]) return i + 1;
    return 0;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return s;
}

struct Cursor {
    std::string_view s;
    size_t i = 0;
    bool at_end() const { return i == s.size(); }
    bool eat(char c) {
        if (i < s.size() && s[i] == c) {
            ++i;
            return true;
        }
        return false;
    }
    std::optional<int> digits(size_t n) {  // exactly n digits
        if (i + n > s.size()) return std::nullopt;
        int v = 0;
        for (size_t k = 0; k < n; ++k) {
            if (!is_digit(s[i + k])) return std::nullopt;
            v = v * 10 + (s[i + k] - '0');
        }
        i += n;
        return v;
    }
};

enum class Unit { day, minute, second, exact };  // the smallest part written

struct Parts {
    int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    int64_t micros = 0;  // the written fraction
    Unit unit = Unit::day;
};

// "HH:MM[:SS[.f]]", f of 1-9 digits after "." or "," (digits past the sixth are dropped)
bool clock(Cursor& c, Parts& p) {
    const auto h = c.digits(2);
    if (!h || !c.eat(':')) return false;
    const auto m = c.digits(2);
    if (!m) return false;
    p.hour = *h;
    p.minute = *m;
    p.unit = Unit::minute;
    if (!c.eat(':')) return true;
    const auto s = c.digits(2);
    if (!s) return false;
    p.second = *s;
    p.unit = Unit::second;
    if (!c.eat('.') && !c.eat(',')) return true;
    size_t n = 0;
    int64_t f = 0;
    for (; !c.at_end() && is_digit(c.s[c.i]); ++c.i, ++n)
        if (n < 6) f = f * 10 + (c.s[c.i] - '0');
    if (n == 0 || n > 9) return false;
    for (size_t k = n; k < 6; ++k) f *= 10;
    p.micros = f;
    p.unit = Unit::exact;
    return true;
}

enum class Zone { none, offset, bad };

// the rest after an ISO clock: nothing, Z, or a zero offset (+00:00, +0000, +00)
Zone zone(Cursor& c) {
    if (c.at_end()) return Zone::none;
    if (c.eat('Z') || c.eat('z')) return c.at_end() ? Zone::none : Zone::bad;
    if (!c.eat('+') && !c.eat('-')) return Zone::bad;
    const auto h = c.digits(2);
    if (!h) return Zone::bad;
    int m = 0;
    if (!c.at_end()) {
        c.eat(':');
        const auto mm = c.digits(2);
        if (!mm || !c.at_end()) return Zone::bad;
        m = *mm;
    }
    return *h == 0 && m == 0 ? Zone::none : Zone::offset;
}

int64_t key(const LogTime& t) { return (t.month * 32LL + t.day) * kDay + t.micros; }  // sorts within a year

}  // namespace

std::optional<LogTime> parse_time(std::string_view text, Bound b, std::string* why) {
    auto fail = [&](const std::string& reason) -> std::optional<LogTime> {
        if (why) *why = reason;
        return std::nullopt;
    };
    Cursor c{trim(text)};
    Parts p;
    if (!c.at_end() && is_digit(c.s[0])) {  // ISO 8601: YYYY-MM-DD[(T| )HH:MM[:SS[.f]][zone]]
        const auto y = c.digits(4);
        if (!y || !c.eat('-')) return fail(kNotATime);
        const auto mo = c.digits(2);
        if (!mo || !c.eat('-')) return fail(kNotATime);
        const auto d = c.digits(2);
        if (!d) return fail(kNotATime);
        p.year = *y;
        p.month = *mo;
        p.day = *d;
        if (!c.at_end()) {
            if (!(c.eat('T') || c.eat('t') || c.eat(' ')) || !clock(c, p)) return fail(kNotATime);
            const Zone z = zone(c);
            if (z == Zone::offset) return fail("time zone offsets are not supported: write the time in UTC, with Z");
            if (z == Zone::bad) return fail(kNotATime);
        }
    } else {  // syslog: Mon D[D][ HH:MM[:SS[.f]]], no year
        p.month = month_of(c.s.substr(0, 3));
        c.i = 3;
        if (p.month == 0 || !c.eat(' ')) return fail(kNotATime);
        c.eat(' ');  // "Dec  1"
        const size_t at = c.i;
        while (!c.at_end() && is_digit(c.s[c.i]) && c.i - at < 2) p.day = p.day * 10 + (c.s[c.i++] - '0');
        if (c.i == at) return fail(kNotATime);
        if (!c.at_end() && (!c.eat(' ') || !clock(c, p))) return fail(kNotATime);
    }
    if (!c.at_end()) return fail(kNotATime);

    char buf[96];
    if (p.month < 1 || p.month > 12) {
        std::snprintf(buf, sizeof buf, "month %02d is not 01-12", p.month);
        return fail(buf);
    }
    if (p.day < 1 || p.day > days_in(p.year, p.month)) {
        if (p.year != 0) std::snprintf(buf, sizeof buf, "day %02d does not exist in %04d-%02d", p.day, p.year, p.month);
        else std::snprintf(buf, sizeof buf, "day %02d does not exist in month %02d", p.day, p.month);
        return fail(buf);
    }
    if (p.hour > 23 || p.minute > 59 || p.second > 59) {
        std::snprintf(buf, sizeof buf, "%02d:%02d:%02d is not a time of day", p.hour, p.minute, p.second);
        return fail(buf);
    }

    LogTime t{p.year, p.month, p.day, (p.hour * 3600LL + p.minute * 60LL + p.second) * kSecond + p.micros};
    if (b == Bound::to) {
        switch (p.unit) {
            case Unit::day: t.micros = kDay - 1; break;
            case Unit::minute: t.micros += 60 * kSecond - 1; break;
            case Unit::second: t.micros += kSecond - 1; break;
            case Unit::exact: break;
        }
    }
    return t;
}

std::string format_time(const LogTime& t) {
    const long long s = t.micros / kSecond;
    char buf[64];
    std::snprintf(buf, sizeof buf, "%04d-%02d-%02d %02lld:%02lld:%02lld.%06lld", t.year, t.month, t.day, s / 3600,
                  s / 60 % 60, s % 60, static_cast<long long>(t.micros % kSecond));
    return buf;
}

int compare(const LogTime& a, const LogTime& b) {
    if (a.year != 0 && b.year != 0 && a.year != b.year) return a.year < b.year ? -1 : 1;
    const int64_t d = key(a) - key(b);
    return (d > 0) - (d < 0);
}

bool in_range(const LogTime& t, const LogTime& from, const LogTime& to) {
    if (t.year != 0 && from.year != 0 && to.year != 0) return compare(from, t) <= 0 && compare(t, to) <= 0;
    const bool years = from.year != 0 && to.year != 0;
    if (years && to.year - from.year >= 2) return true;
    const bool wraps = years ? to.year - from.year == 1 : from.month > to.month;
    const int64_t k = key(t);
    return wraps ? (k >= key(from) || k <= key(to)) : (key(from) <= k && k <= key(to));
}

bool range_ordered(const LogTime& from, const LogTime& to) {
    if (from.year != 0 && to.year != 0) return compare(from, to) <= 0;
    return from.month != to.month || key(from) <= key(to);
}

}  // namespace socgw
