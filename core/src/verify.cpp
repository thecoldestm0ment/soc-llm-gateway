#include "iocgw/verify.hpp"

#include <stdexcept>

namespace iocgw {

Result verify(const Index& idx, const Target& target, std::string_view answer) {
    (void)idx;
    (void)target;
    (void)answer;
    throw std::logic_error("TODO: verify (Task 5)");
}

}  // namespace iocgw
