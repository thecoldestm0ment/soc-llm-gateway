#include <doctest/doctest.h>

#include "fixtures.hpp"
#include "socgw/ioc.hpp"

using namespace socgw;

TEST_CASE("no_md5_inside_sha256") {
    auto v = extract_iocs("hash: " + std::string(64, 'A') + ".");
    REQUIRE(v.size() == 1);
    CHECK(v[0].type == IocType::sha256);
    CHECK(v[0].value == std::string(64, 'a'));
    CHECK(v[0].pos == 6);
}

TEST_CASE("hash_type_by_length") {
    CHECK(extract_iocs(fx::MD5_A).at(0).type == IocType::md5);
    CHECK(extract_iocs(fx::SHA1_A).at(0).type == IocType::sha1);
    CHECK(extract_iocs(fx::SHA256_A).at(0).type == IocType::sha256);
    CHECK(extract_iocs("id deadbeef01").at(0).type == IocType::hex_other);  // 10 digits
    CHECK(extract_iocs("abcdef1").empty());                                  // 7 digits: too short
    CHECK(extract_iocs(std::string(65, 'b')).at(0).type == IocType::hex_other);  // not a hash length
}

TEST_CASE("hex_run_must_be_maximal") {
    // 64 hex digits glued to more hex digits is one 70-digit run, not a SHA256
    auto v = extract_iocs(fx::SHA256_A + "ABCDEF");
    REQUIRE(v.size() == 1);
    CHECK(v[0].type == IocType::hex_other);
}

TEST_CASE("several_iocs_in_order_lowercased") {
    auto v = extract_iocs("SHA256=" + fx::SHA256_A + ",MD5=" + fx::MD5_A + " from 10.0.0.5");
    REQUIRE(v.size() == 3);
    CHECK(v[0].type == IocType::sha256);
    CHECK(v[0].value == fx::lower(fx::SHA256_A));
    CHECK(v[1].type == IocType::md5);
    CHECK(v[2].type == IocType::ipv4);
    CHECK(v[2].value == "10.0.0.5");
}

TEST_CASE("defanged_ipv4") {
    auto v = extract_iocs("from 10.0.0[.]5 and 192(.)168.1.1 and 8{.}8{.}8{.}8");
    CHECK(fx::values(v) == std::vector<std::string>{"10.0.0.5", "192.168.1.1", "8.8.8.8"});
}

TEST_CASE("not_an_ip") {
    CHECK(extract_iocs("version 1.2.3.4.5").empty());
    CHECK(extract_iocs("999.1.1.1").empty());
    CHECK(extract_iocs("1.2.3").empty());
}

TEST_CASE("ipv6_basic") {
    auto v = extract_iocs("dst 2001:DB8::1 ok");
    REQUIRE(v.size() == 1);
    CHECK(v[0].type == IocType::ipv6);
    CHECK(v[0].value == "2001:db8::1");
}

TEST_CASE("no_iocs_in_plain_text") {
    CHECK(extract_iocs("I could not find that process in the log.").empty());
}
