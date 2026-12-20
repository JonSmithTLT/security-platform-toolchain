cmake_minimum_required(VERSION 3.20)
project(tool LANGUAGES C)
include(../cmake/module.cmake)
include_directories(src ../telemetry/include)

add_executable(telemetry-tool src/main.c src/report.c)
target_link_libraries(telemetry-tool PRIVATE ${LIB_DIR}/libtelemetry.so)

add_unity_test(test/test_report.c MOCKS ../telemetry/include/telemetry.h SOURCES src/report.c)
