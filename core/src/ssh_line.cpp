#include "socgw/ssh_line.hpp"

#include <cctype>
#include <cstdio>
#include <string>
#include <vector>

#include "socgw/ioc.hpp"

namespace socgw {

namespace {

bool is_digit(char c) { return c >= '0' && c <= '9'; }

std::vector<std::string_view> words(std::string_view s) {
    std::vector<std::string_view> out;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && s[i] == ' ') ++i;
        const size_t start = i;
        while (i < s.size() && s[i] != ' ') ++i;
        if (i > start) out.push_back(s.substr(start, i - start));
    }
    return out;
}

// The canonical IP if `token` (stripped of brackets, trailing ':' or ',') is exactly one IP.
std::optional<std::string> ip_of(std::string_view token) {
    while (!token.empty() && (token.front() == '[' || token.front() == '(')) token.remove_prefix(1);
    while (!token.empty() && (token.back() == ']' || token.back() == ')' || token.back() == ':' || token.back() == ','))
        token.remove_suffix(1);
    const auto iocs = extract_iocs(token);
    if (iocs.size() == 1 && iocs[0].pos == 0 && (iocs[0].type == IocType::ipv4 || iocs[0].type == IocType::ipv6))
        return iocs[0].value;
    return std::nullopt;
}

bool all_digits(std::string_view s) {
    if (s.empty()) return false;
    for (char c : s)
        if (!is_digit(c)) return false;
    return true;
}

// "prog[pid]: " at the start of `s`: sets prog, pid and the offset of the message.
bool program_at(std::string_view s, std::string_view& prog, std::string_view& pid, size_t& msg_at) {
    const size_t open = s.find('[');
    if (open == std::string_view::npos || open == 0) return false;
    for (size_t i = 0; i < open; ++i)
        if (!(std::isalnum(static_cast<unsigned char>(s[i])) || s[i] == '-' || s[i] == '_')) return false;
    const size_t close = s.find("]: ", open);
    if (close == std::string_view::npos || !all_digits(s.substr(open + 1, close - open - 1))) return false;
    prog = s.substr(0, open);
    pid = s.substr(open + 1, close - open - 1);
    msg_at = close + 3;
    return true;
}

int month_of(std::string_view m) {
    static constexpr std::string_view names[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                                 "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    for (int i = 0; i < 12; ++i)
        if (m == names[i]) return i + 1;
    return 0;
}

// "Dec  1 06:55:46" -> "0000-12-01 06:55:46": sortable across months; syslog has no year, and
// "0000" says so instead of guessing one.
std::string sortable_time(std::string_view ts) {
    const int month = month_of(ts.substr(0, 3));
    size_t i = 4;
    if (ts[i] == ' ') ++i;
    int day = 0;
    while (i < ts.size() && is_digit(ts[i])) day = day * 10 + (ts[i++] - '0');
    char buf[32];
    std::snprintf(buf, sizeof buf, "0000-%02d-%02d %.*s", month, day, 8, ts.data() + ts.size() - 8);
    return buf;
}

// "Mon DD HH:MM:SS host " at the start: sets the timestamp and host, returns the offset after it.
std::optional<size_t> syslog_head(std::string_view s, std::string_view& ts, std::string_view& host) {
    if (s.size() < 16 || month_of(s.substr(0, 3)) == 0 || s[3] != ' ') return std::nullopt;
    size_t i = 4;
    if (s[i] == ' ') ++i;  // "Dec  1"
    const size_t day = i;
    while (i < s.size() && is_digit(s[i])) ++i;
    if (i == day || i - day > 2 || i >= s.size() || s[i] != ' ') return std::nullopt;
    ++i;
    const size_t time_at = i;
    if (i + 8 > s.size() || !is_digit(s[i]) || !is_digit(s[i + 1]) || s[i + 2] != ':' || !is_digit(s[i + 3]) ||
        !is_digit(s[i + 4]) || s[i + 5] != ':' || !is_digit(s[i + 6]) || !is_digit(s[i + 7]))
        return std::nullopt;
    i += 8;
    ts = s.substr(0, i);
    (void)time_at;
    if (i >= s.size() || s[i] != ' ') return std::nullopt;
    ++i;
    const size_t host_at = i;
    while (i < s.size() && s[i] != ' ') ++i;
    if (i == host_at || i >= s.size()) return std::nullopt;
    host = s.substr(host_at, i - host_at);
    return i + 1;
}

void add(Fields& f, std::string_view k, std::string_view v) { f.emplace_back(std::string(k), std::string(v)); }

// The value after `key` in "... key=value ..." (pam_unix style), up to the next space.
std::string_view kv(std::string_view msg, std::string_view key) {
    std::string token = " " + std::string(key) + "=";
    size_t at = msg.find(token);
    if (at == std::string_view::npos) return {};
    at += token.size();
    const size_t end = msg.find(' ', at);
    return msg.substr(at, end == std::string_view::npos ? std::string_view::npos : end - at);
}

// "... from IP port P ..." or "... IP port P": the IP right before "port", or after "from".
void from_ip_port(Fields& f, const std::vector<std::string_view>& w, size_t start) {
    for (size_t i = start; i < w.size(); ++i) {
        if (auto ip = ip_of(w[i])) {
            add(f, "source.ip", *ip);
            if (i + 2 < w.size() && w[i + 1] == "port") {
                std::string_view p = w[i + 2];  // "22", or "22:11:" in disconnect messages
                size_t n = 0;
                while (n < p.size() && is_digit(p[n])) ++n;
                if (n > 0) add(f, "source.port", p.substr(0, n));
            }
            return;
        }
    }
}

std::string action_word(std::string_view method) {
    std::string out;
    for (char c : method) out.push_back(std::isalnum(static_cast<unsigned char>(c)) ? static_cast<char>(std::tolower(c)) : '_');
    return out;
}

void parse_message(Fields& f, std::string_view msg) {
    const auto w = words(msg);
    auto starts = [&](std::string_view p) { return msg.starts_with(p); };

    if (w.size() >= 4 && (w[0] == "Accepted" || w[0] == "Failed") && w[2] == "for") {
        add(f, "event.action", std::string(w[0] == "Accepted" ? "accepted_" : "failed_") + action_word(w[1]));
        size_t u = 3;
        if (u + 1 < w.size() && w[u] == "invalid" && w[u + 1] == "user") u += 2;
        if (u < w.size()) add(f, "user.name", w[u]);
        from_ip_port(f, w, u + 1);
        return;
    }
    if (w.size() >= 3 && w[0] == "Invalid" && w[1] == "user") {
        add(f, "event.action", "invalid_user");
        // "Invalid user U from IP" (U may be missing: "Invalid user  from IP")
        size_t from = 2;
        while (from < w.size() && w[from] != "from") ++from;
        if (from > 2) add(f, "user.name", w[2]);
        from_ip_port(f, w, from);
        return;
    }
    if (starts("Received disconnect from ")) {
        add(f, "event.action", "disconnect");
        from_ip_port(f, w, 3);
        return;
    }
    if (starts("Connection closed by ")) {
        add(f, "event.action", "connection_closed");
        for (size_t i = 3; i + 1 < w.size(); ++i)
            if (w[i] == "user" && !ip_of(w[i + 1])) add(f, "user.name", w[i + 1]);
        from_ip_port(f, w, 3);
        return;
    }
    if (starts("pam_unix(") && msg.find("authentication failure") != std::string_view::npos) {
        add(f, "event.action", "auth_failure");
        if (auto ip = ip_of(kv(msg, "rhost"))) add(f, "source.ip", *ip);
        if (auto user = kv(msg, "user"); !user.empty()) add(f, "user.name", user);
        return;
    }
    if (starts("reverse mapping checking")) {
        add(f, "event.action", "reverse_mapping_failed");
        for (const auto& token : w)
            if (token.front() == '[')
                if (auto ip = ip_of(token)) {
                    add(f, "source.ip", *ip);
                    break;
                }
        return;
    }
    add(f, "event.action", "other");
    for (const auto& i : extract_iocs(msg))
        if (i.type == IocType::ipv4) {
            add(f, "source.ip", i.value);
            break;
        }
}

}  // namespace

std::optional<Fields> parse_ssh_line(std::string_view line) {
    std::string_view ts, host, prog, pid;
    size_t at = 0, msg_at = 0;
    if (auto head = syslog_head(line, ts, host)) at = *head;
    if (!program_at(line.substr(at), prog, pid, msg_at)) return std::nullopt;
    const std::string_view msg = line.substr(at + msg_at);

    Fields f;
    if (!ts.empty()) {
        add(f, "@timestamp", sortable_time(ts));
        add(f, "syslog.timestamp", ts);
        add(f, "host.name", host);
    }
    add(f, "process.name", prog);
    add(f, "process.pid", pid);
    parse_message(f, msg);
    add(f, "message", msg);
    return f;
}

}  // namespace socgw
