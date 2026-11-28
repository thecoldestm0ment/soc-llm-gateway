#include "iocgw/sysmon_line.hpp"

#include <stdexcept>

namespace iocgw {

std::optional<Fields> parse_sysmon_line(std::string_view line) {
    (void)line;
    throw std::logic_error("TODO: parse_sysmon_line (Task 2)");
}

Fields to_ecs(const Fields& sysmon) {
    (void)sysmon;
    throw std::logic_error("TODO: to_ecs (Task 2)");
}

Event make_event(uint32_t id, uint32_t line_no, std::string raw) {
    (void)id;
    (void)line_no;
    (void)raw;
    throw std::logic_error("TODO: make_event (Task 2)");
}

}  // namespace iocgw
