#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "socgw/index.hpp"
#include "socgw/query.hpp"

namespace socgw {

struct QueryResult {
    std::vector<uint32_t> ids;  // matching events, ascending, at most Query::limit
    size_t total = 0;           // matches before the limit
};

// Filters are ANDed. eq: Index::find semantics (hash/IP fields lowercase, others exact), except
// on time fields under TimeMatch::normalized, read as times (is_time_field, read_time_value);
// in: any of the values as eq; ne / not_in: the field is present and eq / in would not select
// the event; prefix / contains: case-insensitive on the field's value; cidr / not_cidr: see
// query.hpp (a missing field or a non-IP value matches neither). Otherwise an event matches a
// filter if any of its fields with that name matches. time, both ends
// included: by Query::time_match, read as times (Index::time, read_time_range; throws
// QueryError for a time it cannot read, which parse_query has already refused) or, for the M2
// baseline, @timestamp compared as text.
QueryResult run_query(const Index& idx, const Query& q);

// A filter on a field that no event of the log has selects nothing (M3.2: Llama filtered Sysmon
// logs with event.action eq "Process created", and sshd lines with Sysmon event codes, then kept
// them after the retry feedback). Such a filter is dropped when none of its values is written in
// `text` (the question, the investigation goal) as a whole word: the planner made it up. One whose
// value the text writes stays, so "nothing matches" stays the answer to a question about it.
// Nothing is dropped if that would leave no filter and no time. Returns the dropped filters.
std::vector<Filter> drop_absent_fields(Query& q, const Index& idx, std::string_view text);

// The same for values (M3.3: Llama asked an sshd server for Windows event code 4688 three times and
// spent its calls on empty results). An eq, in, prefix or contains filter is dropped when none of
// its values is anywhere in the log, in any field or inside a longer text, nor written in `text`.
// A value the log holds elsewhere stays: the zero-result feedback says where it is. Time fields
// stay. Nothing is dropped if that would leave no filter: a time range alone is another question.
std::vector<Filter> drop_absent_values(Query& q, const Index& idx, std::string_view text);

// eq, in, prefix or contains on a field that is no time: a filter whose values can be looked up in the log.
bool looks_up_values(const Filter& f);
// `value` is somewhere in the log, in any field or raw line, ignoring case: as a whole word for an
// eq / in filter, as a part of a text for prefix / contains.
bool value_in_log(const Index& idx, const Filter& f, std::string_view value);

// A program or file asked for by its name alone (M4: "process.executable eq clipshelf.exe" found
// nothing, although the gateway's own rows name programs that way). In an eq, in, ne or not_in
// filter on a path field, such a value becomes every path of the log that ends in that name, in any
// folder, ignoring case. An eq or in on process.name, which only sshd lines have, is moved to
// process.executable when it would select nothing as it is and a program has one of the names.
// Values that are paths, or that no path ends in, stay; so does a filter that would get more than
// kMaxValues values. Returns the changed filters as they were written.
std::vector<Filter> read_file_names(Query& q, const Index& idx);

// A negated filter never selects an event that lacks its field, so "process starts whose event.action is
// not disconnect" selects nothing: process starts have no event.action. Takes out the negated filters on
// a field that no event the other filters select has (with one, the query selects nothing); those
// events meet the negation as it was meant. Returns the filters taken out. A query of negated filters
// only is left as it is.
std::vector<Filter> drop_idle_negations(Query& q, const Index& idx);

// Why a query found nothing, for the planner's retry (M2.2: an 8B planner put user names in
// process.name, and a retry that only restated the prompt's rules fixed none of 192 such queries).

// A query field that holds a value as its whole value, ignoring case.
struct ValueSite {
    std::string field;    // one of query_fields()
    std::string spelled;  // the value as the log writes it (first event found)
    size_t events = 0;    // events whose field equals the value
};

// The query fields holding `value` as a whole field value (ignoring case), most events first,
// at most `max_sites`. Scans every event: meant for the retry path, not for every query.
std::vector<ValueSite> find_value_sites(const Index& idx, std::string_view value, size_t max_sites = 3);

struct FilterCheck {
    size_t matches = 0;  // events this filter matches on its own
    // When the filter matches nothing: each of its values with the fields that do hold it.
    std::vector<std::pair<std::string, std::vector<ValueSite>>> missing;
};

struct QueryCheck {
    std::vector<FilterCheck> filters;    // one per Query::filters, same order
    std::optional<size_t> time_matches;  // events in the time range alone, if the query has one
};

// Each filter, and the time range, run on its own.
QueryCheck check_filters(const Index& idx, const Query& q);

}  // namespace socgw
