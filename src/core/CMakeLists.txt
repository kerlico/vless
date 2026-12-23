add_library(kerlico-core STATIC
  domain.cpp
)
target_include_directories(kerlico-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(core_tests tests/domain.cpp)
target_link_libraries(core_tests PRIVATE kerlico-core)
add_test(NAME core COMMAND core_tests)
