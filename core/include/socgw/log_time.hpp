#pragma once
// Times in log events and in query time ranges (M3 Task 3). Until then a time range compared
// @timestamp as text, so the planner had to copy the log's exact format (separators, fraction
// digits), and a log that writes "09:45:30" next to "09:45:30.046848" (16 real Sysmon
// SystemTime values do) did not even sort right.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace socgw {

// A time as a log line or a query writes it, to the microsecond, in no time zone (Sysmon
// times are UTC; an sshd log's zone is not written).
struct LogTime {
    int year = 0;  // 0: no year (syslog lines); then only month, day and time are compared
    int month = 1, day = 1;
    int64_t micros = 0;  // since midnight
};

// Which end of a range a time is. What is not written is filled with the start (from) or the
// end (to) of what is: "2019-03-12" is 00:00:00.000000 as from and 23:59:59.999999 as to, so a
// date covers the day, a minute the minute, a second the second. Written fraction digits are
// exact (".5" is .500000).
enum class Bound { from, to };

// Reads, ignoring spaces around:
//   2019-03-12 | 2019-03-12T11:05 | 2019-03-12 11:05:07 | 2019-03-12T11:05:07.25Z
//     (T or space; 1-9 fraction digits after "." or ","; Z, +00:00, +0000 or nothing;
//      a year of 0000 means no year, as ssh_line stores syslog times)
//   Dec 10 06:55:46 | Dec  1 06:55 | Dec 10  (syslog, no year; month names in any case)
// Offsets other than zero are refused. nullopt, with `why` set, if `s` is not such a time.
std::optional<LogTime> parse_time(std::string_view s, Bound b, std::string* why = nullptr);

// "YYYY-MM-DD HH:MM:SS.ffffff" (year 0000 when there is none).
std::string format_time(const LogTime& t);

// <0, 0 or >0. The years count only when both times have one.
int compare(const LogTime& a, const LogTime& b);

// from <= t <= to. When a year is missing on any side, by month, day and time only: a range
// whose years differ by one, or that runs from a later month to an earlier one without years,
// wraps the new year (Dec 31 to Jan 1 holds both days); one whose years differ by more holds
// every time.
bool in_range(const LogTime& t, const LogTime& from, const LogTime& to);

// False for a backwards range: from after to (both with years), or later in the same month
// (a year missing). A yearless range into an earlier month is not backwards: it wraps.
bool range_ordered(const LogTime& from, const LogTime& to);

}  // namespace socgw
