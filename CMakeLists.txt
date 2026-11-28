cmake_minimum_required(VERSION 3.20)
project(socgw VERSION 0.0.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(SOCGW_BUILD_TESTS "Build the doctest unit tests" ON)

# Vendored libraries (third_party/): doctest (tests), nlohmann/json (header only), and
# cpp-httplib (llama-server client, socgw-server), built here as a static library without
# TLS, with the same settings llama.cpp uses for it.
add_library(socgw_third_party INTERFACE)
target_include_directories(socgw_third_party SYSTEM INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)

find_package(Threads REQUIRED)
add_library(socgw_httplib STATIC third_party/cpp-httplib/httplib.cpp)
target_compile_options(socgw_httplib PRIVATE -w)
target_include_directories(socgw_httplib SYSTEM PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
target_link_libraries(socgw_httplib PUBLIC Threads::Threads)
target_compile_definitions(socgw_httplib PUBLIC
  CPPHTTPLIB_FORM_URL_ENCODED_PAYLOAD_MAX_LENGTH=1048576
  CPPHTTPLIB_LISTEN_BACKLOG=512
  CPPHTTPLIB_REQUEST_URI_MAX_LENGTH=32768
  CPPHTTPLIB_TCP_NODELAY=1
)

add_subdirectory(core)
add_subdirectory(tools)

if(SOCGW_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
