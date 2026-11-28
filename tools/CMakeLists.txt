add_library(socgw_eval eval.cpp)
target_include_directories(socgw_eval PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(socgw_eval PUBLIC socgw_core socgw_third_party)
target_compile_options(socgw_eval PRIVATE -Wall -Wextra -Wpedantic)

add_executable(socgw-eval eval_main.cpp)
target_link_libraries(socgw-eval PRIVATE socgw_eval)
