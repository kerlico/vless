add_library(kerlico-outbound STATIC
  outbound.cpp
)
target_link_libraries(kerlico-outbound PUBLIC kerlico-core kerlico-dns)

foreach(test stats landing_failover default_exit)
  add_executable(outbound_${test} tests/${test}.cpp)
  target_link_libraries(outbound_${test} PRIVATE kerlico-outbound)
  add_test(NAME outbound_${test} COMMAND outbound_${test})
endforeach()
