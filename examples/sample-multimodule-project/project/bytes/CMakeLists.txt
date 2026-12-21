cmake_minimum_required(VERSION 3.20)
project(bytes LANGUAGES C)
include(../cmake/module.cmake)

add_library(bytes STATIC src/bytes.c)

add_unity_test(test/test_bytes.c LIBS bytes)
