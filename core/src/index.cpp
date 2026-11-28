#include "iocgw/index.hpp"

#include <stdexcept>

namespace iocgw {

Index Index::build(std::vector<Event> events) {
    (void)events;
    throw std::logic_error("TODO: Index::build (Task 4)");
}

const Event& Index::event(uint32_t id) const {
    (void)id;
    throw std::logic_error("TODO: Index::event (Task 4)");
}

size_t Index::size() const {
    throw std::logic_error("TODO: Index::size (Task 4)");
}

std::span<const uint32_t> Index::find(std::string_view field, std::string_view value) const {
    (void)field;
    (void)value;
    throw std::logic_error("TODO: Index::find (Task 4)");
}

std::span<const IocRef> Index::lookup_ioc(std::string_view normalized_value) const {
    (void)normalized_value;
    throw std::logic_error("TODO: Index::lookup_ioc (Task 4)");
}

bool Index::occurs_in_text(std::string_view normalized_value) const {
    (void)normalized_value;
    throw std::logic_error("TODO: Index::occurs_in_text (Task 4)");
}

}  // namespace iocgw
