add_executable(iocgw_tests
  main.cpp
  test_smoke.cpp
  test_sysmon_line.cpp
  test_ioc.cpp
  test_index.cpp
  test_verify.cpp
  test_eval_mapping.cpp
)
target_link_libraries(iocgw_tests PRIVATE iocgw_core iocgw_eval iocgw_third_party)

# One ctest entry per file (ctest -R ioc runs test_ioc.cpp only), through doctest's
# source-file filter.
foreach(name smoke sysmon_line ioc index verify eval_mapping)
  add_test(NAME ${name} COMMAND iocgw_tests --source-file=*test_${name}.cpp)
endforeach()
