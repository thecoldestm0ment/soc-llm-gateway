#pragma once
// M3 Task 5: the incident report over a time range.
//
// The tables come from the index alone (no LLM): a timeline of key events with repeats grouped
// into one row, and an IOC table. An LLM summary on top states facts that cite table rows, and
// the gateway checks each fact's values (IOCs, a count, times of day) against the rows it
// cites. Hypotheses and open questions are kept apart and not checked.

#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "socgw/index.hpp"
#include "socgw/llm.hpp"
#include "socgw/log_time.hpp"
#include "socgw/query.hpp"
#include "socgw/verify.hpp"

namespace socgw {

// One row of evidence: a timeline line, a group_by value, or (Task 6) a search result.
struct EvidenceRow {
    std::string kind;  // process_start | network | login_success | login_failure | group
    std::string text;  // one line written by the gateway from the events' fields (log values inside, cut)
    size_t count = 0;  // events the row stands for
    std::optional<LogTime> first, last;
    std::vector<uint32_t> events;  // every event of the row, ascending
};

struct ReportScope {
    std::string from, to;  // read as times (read_time_range): a date covers the day
    std::string host;      // optional: host.name equal, ignoring case
    std::string user;      // optional: user.name equal, or ending in "\user", ignoring case
};

struct ReportLimits {
    size_t rows_per_kind = 25;  // timeline rows kept per kind (the earliest)
    size_t ioc_rows = 100;
    size_t users_per_row = 5;   // user names named in a login_failure row
    size_t text_chars = 240;    // a row's text is cut here: log values are attacker-controlled
    bool other_events = false;  // also rows (kind "other") for events of no timeline kind, grouped by
                                // host, event.code and event.action (Task 6 search results)
};

// The timeline rows of these events (see Report::timeline), sorted by first time and capped per
// kind; `cut` (if given) gets the rows over the cap per kind.
std::vector<EvidenceRow> timeline_rows(const Index& idx, std::span<const uint32_t> ids, const ReportLimits& lim,
                                       std::vector<std::pair<std::string, size_t>>* cut = nullptr);

// How common a timeline row is in the whole log: by its program (a process start also by its parent),
// the user of a login, the address of a failed one, or the event code (or action) of any other event.
class Rarity {
public:
    explicit Rarity(const Index& idx);
    // Events of the log with the rarest of the row's names (the row comes from the same index).
    size_t events_like(const EvidenceRow& row) const;

private:
    const Index* idx_;
    std::unordered_map<std::string, size_t> events_;
};

// At most `first + rarest` of `rows`, in their order: the first ones, then of the others those with the
// fewest events like them (then of fewer events, then earlier).
std::vector<EvidenceRow> first_and_rarest(std::vector<EvidenceRow> rows, size_t first, size_t rarest,
                                          const Rarity& rarity);

struct IocRow {
    std::string value;                // lowercase
    std::string type;                 // the field's last part (sha256, md5, sha1, imphash) or "ip"
    std::vector<std::string> fields;  // ECS fields that hold it, in order of first appearance
    size_t events = 0;
    std::optional<LogTime> first, last;
    std::vector<uint32_t> sample;  // the first events that hold it (at most 5)
};

struct Report {
    LogTime from, to;
    size_t events_in_scope = 0;
    // Timeline: process creations (event.code 1) grouped by host, executable, command line and
    // parent; network connections (event.code 3) by host, executable, destination IP and port;
    // logins that succeeded (accepted_*) by source IP, user and host; failed ones (failed_*,
    // invalid_user) by source IP and host. Sorted by first time.
    std::vector<EvidenceRow> timeline;
    std::vector<std::pair<std::string, size_t>> rows_cut;  // kind -> rows over the cap, not shown
    std::vector<IocRow> iocs;                              // by first time
    size_t iocs_cut = 0;
};

// Events in scope: a time read by Index::time within [from, to], and the host and user filters.
// Throws QueryError for a from/to it cannot read.
Report build_report(const Index& idx, const ReportScope& scope, const ReportLimits& lim = {});

// The group_by tool: the events `q` selects (filters and time; its limit is ignored), one row per
// value of `field` (kind "group", text "<field> = <value>"), most events first, at most `top`.
struct GroupResult {
    std::string field;
    std::vector<EvidenceRow> rows;
    std::vector<std::string> values;  // each row's value as the log first spells it
    size_t groups_total = 0;        // values before the cut to `top`
    size_t events_total = 0;        // events the query selects
    size_t events_without_field = 0;
};
GroupResult group_by(const Index& idx, const Query& q, std::string_view field, size_t top, size_t text_chars = 240);

// --- the LLM summary --------------------------------------------------------------------------

// One check of a fact: "rows" (it cites at least one), "ioc" (each hash/IP is bound to an
// event of a cited row: verify_cited), "names" (each user, host or program file name of the log
// that the text names as a word is held by an event of a cited row, and so is each word that looks
// like a file name, whether the log has it or not; the text names none of `absent`, the values the
// investigation's searches found nowhere. Another user or host the log lacks is not noticed), "count" (equals one cited row's count, or the number of distinct events of all the
// cited rows: rows that share events are not added up), "numbers" (each number the text states,
// in digits or as a word up to ninety-nine, is a cited row's count, that number of distinct
// events, a value of a field of a cited event (a port, an event code), a date part of a cited
// row, or a part of how long a cited row ran (hours, minutes, seconds; minutes also rounded);
// numbers inside IPs, times, dates, paths and hashes and CIDR ranges are not counted), "time" (each
// HH:MM[:SS] in the text falls within a cited row's first..last time of day). Other words are not
// checked: a sentence can still call connections "process starts".
struct FactCheck {
    std::string what;
    bool ok = true;
    std::string reason;  // why it failed (empty when ok)
};

struct Fact {
    std::string text;
    std::vector<size_t> rows;      // cited row numbers, 1-based in the rows given to the model
    std::optional<int64_t> count;  // the number of events the fact states, if any
    std::vector<FactCheck> checks;
    bool ok = true;
};

struct Hypothesis {
    std::string text;
    std::vector<size_t> rows;
};

struct ReportSummary {
    std::vector<Fact> facts;
    std::vector<Hypothesis> hypotheses;
    std::vector<std::string> unknowns;
    size_t rows_given = 0, rows_total = 0;  // rows in the prompt (the context budget may cut)
    bool parsed = false;                    // the reply was the expected JSON
    bool truncated = false;                 // cut at max_tokens
    std::string raw;                        // the reply, when it did not parse
    std::string error;                      // an LLM failure (the tables stand without a summary)
    double llm_ms = 0;
    int prompt_tokens = 0, completion_tokens = 0;
};

struct SummaryOptions {
    size_t max_context_chars = 24000;
    int max_tokens = 2048;  // 1024 cut a 12B summary of 19 rows (M3.1)
    std::chrono::milliseconds timeout{120000};
};

// Checks one fact against the rows given to the model (row numbers 1..rows.size()). `absent`: values
// known to be nowhere in the log (NotFound::values).
Fact check_fact(const Index& idx, std::span<const EvidenceRow> rows, std::string text, std::vector<size_t> cited,
                std::optional<int64_t> count, std::span<const std::string> absent = {});

// `text` with the tags of the prompts' data blocks (<rows>, <results>, <not_found>) escaped, so that
// log text inside a block cannot close or open one.
std::string escape_block_tags(std::string text);

// The rows as the prompt shows them: "[R#n] first~last xcount kind: text", the block's own tags
// escaped (n from `first_number`). As many as fit in max_chars; `given` is how many.
std::string render_rows(std::span<const EvidenceRow> rows, size_t max_chars, size_t& given, size_t first_number = 1);

// The prompt: `header` (e.g. "Report window: ... to ...."), then the rows inside <rows> as data.
std::vector<ChatMessage> report_messages(std::string_view header, std::span<const EvidenceRow> rows, size_t max_chars,
                                         size_t& given);
nlohmann::json report_summary_schema(size_t rows_given);

// Parses the reply and checks every fact; a reply that is not the expected JSON, or cites a row
// outside 1..rows.size(), is not parsed (raw kept, nothing checked).
ReportSummary parse_summary(std::string_view content, const Index& idx, std::span<const EvidenceRow> rows,
                            std::span<const std::string> absent = {});

// One LLM call that writes facts, hypotheses and open questions over `rows`, then checks the facts.
// No rows: no call. LLM failures do not throw: they are in `error`.
ReportSummary summarize_rows(Llm& llm, const Index& idx, std::span<const EvidenceRow> rows, std::string_view header,
                             const SummaryOptions& opt = {}, std::span<const std::string> absent = {});

// summarize_rows over the report's timeline, with the report window as the header.
ReportSummary summarize_report(Llm& llm, const Index& idx, const Report& report, const SummaryOptions& opt = {});

nlohmann::json to_json(const Report& r);
nlohmann::json to_json(const ReportSummary& s);
nlohmann::json to_json(const EvidenceRow& row, size_t n);  // n: the row number shown (1-based)

// "2026-11-20 09:20:01", or "11-20 09:20:01" without a year (to the second).
std::string short_time(const LogTime& t);

}  // namespace socgw
