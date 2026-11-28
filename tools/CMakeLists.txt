add_library(iocgw_eval eval.cpp)
target_include_directories(iocgw_eval PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(iocgw_eval PUBLIC iocgw_core iocgw_third_party)
target_compile_options(iocgw_eval PRIVATE -Wall -Wextra -Wpedantic)

add_executable(iocgw-eval eval_main.cpp)
target_link_libraries(iocgw-eval PRIVATE iocgw_eval)
