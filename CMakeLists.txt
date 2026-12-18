add_library(kerlico-vless STATIC
  vless.cpp
  vision.cpp
)
target_include_directories(kerlico-vless PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(vless_tests tests/vless.cpp)
target_link_libraries(vless_tests PRIVATE kerlico-vless)
add_test(NAME vless COMMAND vless_tests)

add_executable(vision_tests tests/vision.cpp)
target_link_libraries(vision_tests PRIVATE kerlico-vless)
add_test(NAME vision COMMAND vision_tests)
