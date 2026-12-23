# Builds vendored BoringSSL once into the build tree and exposes the static
# libraries as imported targets kerlico-crypto and kerlico-ssl.
function(kerlico_build_boringssl)
    set(BORINGSSL_SRC "${CMAKE_SOURCE_DIR}/third_party/boringssl")
    set(BORINGSSL_OUT "${CMAKE_BINARY_DIR}/third_party/boringssl")
    if(NOT EXISTS "${BORINGSSL_OUT}/libcrypto.a")
        execute_process(
            COMMAND ${CMAKE_COMMAND} -E make_directory "${BORINGSSL_OUT}")
        set(KERLICO_BSSL_ARGS
            -DCMAKE_BUILD_TYPE=Release
            -DBUILD_SHARED_LIBS=OFF
            -DBUILD_TESTING=OFF
            -DBORINGSSL_ALLOW_CXX_RUNTIME=ON)
        if(CMAKE_TOOLCHAIN_FILE)
            list(APPEND KERLICO_BSSL_ARGS "-DCMAKE_TOOLCHAIN_FILE=${CMAKE_TOOLCHAIN_FILE}")
        endif()
        execute_process(
            COMMAND ${CMAKE_COMMAND} ${BORINGSSL_SRC} ${KERLICO_BSSL_ARGS}
            WORKING_DIRECTORY "${BORINGSSL_OUT}"
            RESULT_VARIABLE configured)
        if(NOT configured EQUAL 0)
            message(FATAL_ERROR "BoringSSL configure failed")
        endif()
        execute_process(
            COMMAND ${CMAKE_COMMAND} --build "${BORINGSSL_OUT}" -j8
            RESULT_VARIABLE built)
        if(NOT built EQUAL 0)
            message(FATAL_ERROR "BoringSSL build failed")
        endif()
    endif()
    add_library(kerlico-crypto STATIC IMPORTED)
    set_target_properties(kerlico-crypto PROPERTIES
        IMPORTED_LOCATION "${BORINGSSL_OUT}/libcrypto.a")
    add_library(kerlico-ssl STATIC IMPORTED)
    set_target_properties(kerlico-ssl PROPERTIES
        IMPORTED_LOCATION "${BORINGSSL_OUT}/libssl.a"
        INTERFACE_LINK_LIBRARIES "kerlico-crypto")
endfunction()
