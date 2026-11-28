add_executable(socgw_tests
  main.cpp
  test_smoke.cpp
  test_sysmon_line.cpp
  test_ioc.cpp
  test_index.cpp
  test_verify.cpp
  test_eval_mapping.cpp
)
target_link_libraries(socgw_tests PRIVATE socgw_core socgw_eval socgw_third_party)

# One ctest entry per file (ctest -R ioc runs test_ioc.cpp only), through doctest's
# source-file filter.
foreach(name smoke sysmon_line ioc index verify eval_mapping)
  add_test(NAME ${name} COMMAND socgw_tests --source-file=*test_${name}.cpp)
endforeach()
