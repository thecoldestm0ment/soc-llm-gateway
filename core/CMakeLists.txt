add_library(socgw_core
  src/sysmon_fields.cpp
  src/sysmon_line.cpp
  src/ioc.cpp
  src/index.cpp
  src/verify.cpp
  src/names.cpp
)
target_include_directories(socgw_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(socgw_core PRIVATE -Wall -Wextra -Wpedantic)
