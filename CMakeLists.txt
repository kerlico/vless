cmake_minimum_required(VERSION 3.20)
project(kerlico-vless LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra -Wno-unused-parameter)

enable_testing()

string(REPLACE "-DNDEBUG" "" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
string(REPLACE "-DNDEBUG" "" CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE}")

include(cmake/BuildBoringSSL.cmake)
kerlico_build_boringssl()

# Minimal vendored ls-hpack C static library for XHTTP HTTP/2 HPACK.
include(CheckIncludeFiles)
check_include_files("sys/queue.h" KERLICO_HAVE_SYS_QUEUE_H)
add_library(kerlico-lshpack STATIC
  third_party/lshpack/lshpack.c
  third_party/lshpack/deps/xxhash/xxhash.c
)
target_include_directories(kerlico-lshpack
  PUBLIC ${CMAKE_SOURCE_DIR}/third_party/lshpack
  PRIVATE ${CMAKE_SOURCE_DIR}/third_party/lshpack/deps/xxhash
)
if(NOT KERLICO_HAVE_SYS_QUEUE_H)
  target_include_directories(kerlico-lshpack PUBLIC ${CMAKE_SOURCE_DIR}/third_party/lshpack/compat/queue)
endif()
target_compile_definitions(kerlico-lshpack PRIVATE XXH_HEADER_NAME="xxhash.h")
target_compile_options(kerlico-lshpack PRIVATE -Wno-unused-function -Wno-sign-compare)

add_subdirectory(src/core)
add_subdirectory(src/dns)
add_subdirectory(src/outbound)
add_subdirectory(src/protocols/vless)

add_executable(kerlico-vless-server src/main.cpp)
target_include_directories(kerlico-vless-server PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party
  ${CMAKE_SOURCE_DIR}/third_party/boringssl/include
)
target_link_libraries(kerlico-vless-server PRIVATE
  kerlico-vless
  kerlico-outbound
  kerlico-dns
  kerlico-core
  kerlico-lshpack
  kerlico-ssl
  kerlico-crypto
  pthread
)
