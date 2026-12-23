add_library(kerlico-dns STATIC
  dns.cpp
)
target_link_libraries(kerlico-dns PUBLIC kerlico-core)
target_include_directories(kerlico-dns PUBLIC ${CMAKE_SOURCE_DIR}/third_party)

add_executable(dns_tests tests/dns.cpp)
target_link_libraries(dns_tests PRIVATE kerlico-dns)
add_test(NAME dns COMMAND dns_tests)
