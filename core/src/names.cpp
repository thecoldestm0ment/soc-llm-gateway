#include "socgw/ioc.hpp"
#include "socgw/verify.hpp"

namespace socgw {

std::string_view to_string(IocType type) {
    switch (type) {
        case IocType::md5: return "md5";
        case IocType::sha1: return "sha1";
        case IocType::sha256: return "sha256";
        case IocType::hex_other: return "hex_other";
        case IocType::ipv4: return "ipv4";
        case IocType::ipv6: return "ipv6";
    }
    return "?";
}

std::string_view to_string(ItemVerdict v) {
    switch (v) {
        case ItemVerdict::verified: return "verified";
        case ItemVerdict::wrong_algorithm: return "wrong_algorithm";
        case ItemVerdict::swapped: return "swapped";
        case ItemVerdict::unbound: return "unbound";
        case ItemVerdict::fabricated: return "fabricated";
    }
    return "?";
}

std::string_view to_string(AnswerVerdict v) {
    switch (v) {
        case AnswerVerdict::verified: return "verified";
        case AnswerVerdict::rejected: return "rejected";
        case AnswerVerdict::no_ioc: return "no_ioc";
        case AnswerVerdict::no_target: return "no_target";
        case AnswerVerdict::ambiguous_target: return "ambiguous_target";
        case AnswerVerdict::malformed: return "malformed";
    }
    return "?";
}

}  // namespace socgw
