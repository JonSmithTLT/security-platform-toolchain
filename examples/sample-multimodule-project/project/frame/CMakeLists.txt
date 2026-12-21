cmake_minimum_required(VERSION 3.20)
project(frame LANGUAGES C CXX)
include(../cmake/module.cmake)
include_directories(../bytes/include)

add_library(frame STATIC src/frame.cpp)

add_unity_test(test/test_frame.cpp MOCKS ../bytes/include/bytes.h LIBS frame)
add_unity_test(test/test_frame_bytes.cpp LIBS frame ${LIB_DIR}/libbytes.a)
