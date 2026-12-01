add_library(socgw_eval eval.cpp)
target_include_directories(socgw_eval PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(socgw_eval PUBLIC socgw_core socgw_third_party)
target_compile_options(socgw_eval PRIVATE -Wall -Wextra -Wpedantic)

add_executable(socgw-eval eval_main.cpp)
target_link_libraries(socgw-eval PRIVATE socgw_eval)

# tools/ui/index.html and report.html are compiled in (self-contained pages; no files to deploy
# next to the binary)
file(READ ${CMAKE_CURRENT_SOURCE_DIR}/ui/index.html SOCGW_UI_HTML)
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/ui/ui_html.cpp.in ${CMAKE_CURRENT_BINARY_DIR}/ui_html.cpp @ONLY)
file(READ ${CMAKE_CURRENT_SOURCE_DIR}/ui/report.html SOCGW_REPORT_HTML)
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/ui/report_html.cpp.in ${CMAKE_CURRENT_BINARY_DIR}/report_html.cpp @ONLY)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/ui/index.html
             ${CMAKE_CURRENT_SOURCE_DIR}/ui/report.html)

add_library(socgw_server_lib server_routes.cpp metrics.cpp ${CMAKE_CURRENT_BINARY_DIR}/ui_html.cpp
            ${CMAKE_CURRENT_BINARY_DIR}/report_html.cpp)
target_include_directories(socgw_server_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(socgw_server_lib PUBLIC socgw_core socgw_httplib)
target_compile_options(socgw_server_lib PRIVATE -Wall -Wextra -Wpedantic)

add_library(socgw_bench_lib bench.cpp)
target_include_directories(socgw_bench_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(socgw_bench_lib PUBLIC socgw_core)
target_compile_options(socgw_bench_lib PRIVATE -Wall -Wextra -Wpedantic)

add_executable(socgw-bench bench_main.cpp)
target_link_libraries(socgw-bench PRIVATE socgw_bench_lib)
target_compile_options(socgw-bench PRIVATE -Wall -Wextra -Wpedantic)

add_executable(socgw-reverify reverify_main.cpp)
target_link_libraries(socgw-reverify PRIVATE socgw_bench_lib)
target_compile_options(socgw-reverify PRIVATE -Wall -Wextra -Wpedantic)

add_executable(socgw-investigate investigate_main.cpp)
target_link_libraries(socgw-investigate PRIVATE socgw_server_lib)
target_compile_options(socgw-investigate PRIVATE -Wall -Wextra -Wpedantic)

add_executable(socgw-server server_main.cpp)
target_link_libraries(socgw-server PRIVATE socgw_server_lib)
target_compile_options(socgw-server PRIVATE -Wall -Wextra -Wpedantic)
