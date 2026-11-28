#include "iocgw/ioc.hpp"

#include <stdexcept>

namespace iocgw {

std::vector<Ioc> extract_iocs(std::string_view text) {
    (void)text;
    throw std::logic_error("TODO: extract_iocs (Task 3) - one hand-written pass, no std::regex");
}

}  // namespace iocgw
