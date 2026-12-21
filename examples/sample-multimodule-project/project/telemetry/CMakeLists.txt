cmake_minimum_required(VERSION 3.20)
project(telemetry VERSION 1.2.0 LANGUAGES C CXX)
include(../cmake/module.cmake)
include_directories(../frame/include ../squeeze/include)

# One shared library from all static ones. Functions from the archives are not exported.
add_library(telemetry SHARED src/telemetry.cpp)
set_target_properties(telemetry PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR})
target_link_libraries(telemetry PRIVATE
    ${LIB_DIR}/libframe.a ${LIB_DIR}/libbytes.a ${LIB_DIR}/libsqueeze.a ${ZLIB_DIR}/lib/libz.a)
target_link_options(telemetry PRIVATE -Wl,--exclude-libs,ALL -Wl,--no-undefined)

add_unity_test(test/test_telemetry.c
    MOCKS ../squeeze/include/squeeze.h
    SOURCES src/telemetry.cpp
    LIBS ${LIB_DIR}/libframe.a ${LIB_DIR}/libbytes.a)
add_unity_test(test/test_telemetry_api.c LIBS telemetry)
