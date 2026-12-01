add_executable(socgw_tests
  main.cpp
  test_smoke.cpp
  test_sysmon_line.cpp
  test_ioc.cpp
  test_index.cpp
  test_verify.cpp
  test_eval_mapping.cpp
  test_llm_http.cpp
  test_query.cpp
  test_query_exec.cpp
  test_prompt.cpp
  test_verify_cited.cpp
  test_gateway.cpp
  test_server.cpp
  test_ssh_line.cpp
  test_bench.cpp
  test_metrics.cpp
  test_structured.cpp
  test_log_time.cpp
  test_report.cpp
  test_investigate.cpp
  test_question_time.cpp
)
target_link_libraries(socgw_tests PRIVATE socgw_core socgw_eval socgw_server_lib socgw_bench_lib socgw_httplib socgw_third_party)
target_compile_definitions(socgw_tests PRIVATE SOCGW_SOURCE_DIR="${CMAKE_SOURCE_DIR}")  # data/demo

# One ctest entry per file (ctest -R ioc runs test_ioc.cpp only), through doctest's
# source-file filter.
foreach(name smoke sysmon_line ioc index verify eval_mapping llm_http query query_exec prompt verify_cited
             gateway server ssh_line bench metrics structured log_time report investigate question_time)
  add_test(NAME ${name} COMMAND socgw_tests --source-file=*test_${name}.cpp)
endforeach()
