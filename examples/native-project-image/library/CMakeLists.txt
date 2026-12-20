cmake_minimum_required(VERSION 3.21)
project(measure LANGUAGES CXX)
add_library(measure STATIC measure.cpp)
target_compile_features(measure PUBLIC cxx_std_14)
target_include_directories(measure PUBLIC $<INSTALL_INTERFACE:include>)
# Without this the library cannot become part of a shared library.
set_target_properties(measure PROPERTIES POSITION_INDEPENDENT_CODE ON PUBLIC_HEADER measure.h)
install(TARGETS measure EXPORT measure ARCHIVE DESTINATION lib PUBLIC_HEADER DESTINATION include)
# Lets a project call find_package(measure).
install(EXPORT measure FILE measure-config.cmake DESTINATION lib/cmake/measure)
