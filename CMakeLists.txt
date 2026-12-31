# kerlico/vless — builds standalone (top level) or as a submodule of kerlico/kerlico.
cmake_minimum_required(VERSION 3.22)
project(kerlico-vless LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL)
  include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/KerlicoSdk.cmake)
endif()
option(KERLICO_BUILD_TESTS "Build protocol tests" ON)

add_library(kerlico-vless STATIC
  src/vless.cpp
  src/vless_enc.cpp
  src/vision.cpp
  src/reality.cpp
  src/tls13.cpp
  src/reality_engine.cpp
  src/xhttp_h2.cpp
  src/inbound.cpp
  src/landing.cpp
  src/mux.cpp
  src/tcp_stream.cpp
  src/tcp_pump.cpp
  src/tcp_proactor.cpp
  src/transport.cpp
  src/xhttp_inbound.cpp
  src/xhttp_relay.cpp
  src/module.cpp)
target_include_directories(kerlico-vless PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(kerlico-vless PUBLIC kerlico-module kerlico-blake3 kerlico-lshpack kerlico-ssl kerlico-crypto)
kerlico_add_protocol(NAME vless TARGET kerlico-vless)

if(PROJECT_IS_TOP_LEVEL)
  # Single-protocol server: same config format as kerlico-server.
  kerlico_add_module_registry()
  kerlico_add_server_executable(kerlico-vless-server)
endif()

if(KERLICO_BUILD_TESTS)
  foreach(t vless vless_enc vision reality tls13 xhttp_duplex)
    kerlico_add_test(${t} SOURCES tests/${t}.cpp LIBS kerlico-vless)
  endforeach()
  kerlico_add_test(vless_relay_wake SOURCES tests/vless_relay_wake.cpp LIBS kerlico-core)
  set_tests_properties(vless_relay_wake PROPERTIES TIMEOUT 30)
  target_include_directories(vless_relay_wake PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  kerlico_add_test(vless_e2e SOURCES tests/e2e.cpp LIBS kerlico-vless)
endif()
