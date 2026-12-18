add_library(kerlico-vless STATIC
  vless.cpp
  vision.cpp
  reality.cpp
  tls13.cpp
  reality_engine.cpp
  inbound.cpp
)
target_include_directories(kerlico-vless PUBLIC ${CMAKE_SOURCE_DIR}/third_party/boringssl/include)
target_link_libraries(kerlico-vless PRIVATE kerlico-crypto PUBLIC kerlico-core kerlico-outbound)
target_include_directories(kerlico-vless PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(vless_tests tests/vless.cpp)
target_link_libraries(vless_tests PRIVATE kerlico-vless)
add_test(NAME vless COMMAND vless_tests)

add_executable(vision_tests tests/vision.cpp)
target_link_libraries(vision_tests PRIVATE kerlico-vless)
add_test(NAME vision COMMAND vision_tests)

add_executable(reality_tests tests/reality.cpp)
target_link_libraries(reality_tests PRIVATE kerlico-vless kerlico-crypto)
target_include_directories(reality_tests PRIVATE ${CMAKE_SOURCE_DIR}/third_party/boringssl/include)
add_test(NAME reality COMMAND reality_tests)

add_executable(tls13_tests tests/tls13.cpp)
target_link_libraries(tls13_tests PRIVATE kerlico-vless kerlico-crypto)
target_include_directories(tls13_tests PRIVATE ${CMAKE_SOURCE_DIR}/third_party/boringssl/include)
add_test(NAME tls13 COMMAND tls13_tests)
