add_library(socgw_core
  src/sysmon_fields.cpp
  src/sysmon_line.cpp
  src/ioc.cpp
  src/index.cpp
  src/verify.cpp
  src/names.cpp
  src/llm_http.cpp
  src/query.cpp
  src/query_exec.cpp
  src/prompt.cpp
  src/gateway.cpp
  src/ssh_line.cpp
  src/log_time.cpp
  src/ip_range.cpp
  src/question_time.cpp
  src/report.cpp
  src/investigate.cpp
)
target_include_directories(socgw_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(socgw_core PUBLIC socgw_third_party PRIVATE socgw_httplib)
target_compile_options(socgw_core PRIVATE -Wall -Wextra -Wpedantic)
