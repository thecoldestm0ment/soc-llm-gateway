cmake_minimum_required(VERSION 3.20)
project(socgw VERSION 0.0.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(SOCGW_BUILD_TESTS "Build the doctest unit tests" ON)

# Vendored single-header libraries (third_party/): doctest (tests), nlohmann/json.
# cpp-httplib is vendored for M1 (llama-server client, /ask server) and not built yet.
add_library(socgw_third_party INTERFACE)
target_include_directories(socgw_third_party SYSTEM INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)

add_subdirectory(core)
add_subdirectory(tools)

if(SOCGW_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
