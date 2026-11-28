#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "socgw/index.hpp"
#include "socgw/query.hpp"

namespace socgw {

struct QueryResult {
    std::vector<uint32_t> ids;  // matching events, ascending, at most Query::limit
    size_t total = 0;           // matches before the limit
};

// Filters are ANDed. eq: Index::find semantics (hash/IP fields lowercase, others exact);
// in: any of the values as eq; prefix / contains: case-insensitive on the field's value; an
// event matches a filter if any of its fields with that name matches. time: @timestamp
// compared as strings, both ends included, so from/to must use the log's own format
// (ISO 8601 with "Z" for Sysmon SystemTime).
QueryResult run_query(const Index& idx, const Query& q);

}  // namespace socgw
