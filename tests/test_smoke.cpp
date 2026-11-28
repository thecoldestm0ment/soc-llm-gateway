#include <doctest/doctest.h>

#include "fixtures.hpp"
#include "iocgw/sysmon_line.hpp"

TEST_CASE("smoke: fixtures have the lengths their names say") {
    CHECK(fx::SHA256_A.size() == 64);
    CHECK(fx::SHA256_B.size() == 64);
    CHECK(fx::SHA1_A.size() == 40);
    CHECK(fx::MD5_A.size() == 32);
    CHECK(fx::IMPHASH_A.size() == 32);
}

TEST_CASE("smoke: the Sysmon field list matches memory-cliff") {
    const auto& f = iocgw::sysmon_fields();
    CHECK(f.size() == 80);
    CHECK(f.front() == "SystemTime");
    CHECK(f.back() == "QueryResults");
}
