cmake_minimum_required(VERSION 3.20)
project(squeeze LANGUAGES C)
include(../cmake/module.cmake)
include_directories(SYSTEM ${ZLIB_DIR}/include)

add_library(squeeze STATIC src/squeeze.c)

add_unity_test(test/test_squeeze.c LIBS squeeze ${ZLIB_DIR}/lib/libz.a)
