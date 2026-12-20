cmake_minimum_required(VERSION 3.21)
project(demo LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)

# CMAKE_PREFIX_PATH in each preset decides which build of a library is found.
find_package(measure REQUIRED)
find_library(VENDORSUM_LIBRARY vendorsum REQUIRED)
find_path(VENDORSUM_INCLUDE vendorsum.h REQUIRED)
add_library(vendorsum STATIC IMPORTED)
set_target_properties(vendorsum PROPERTIES
    IMPORTED_LOCATION "${VENDORSUM_LIBRARY}" INTERFACE_INCLUDE_DIRECTORIES "${VENDORSUM_INCLUDE}")

# A shared library accepts only static libraries that were built with -fPIC.
add_library(totals SHARED totals.cpp)
target_link_libraries(totals PRIVATE measure vendorsum)
add_executable(demo main.cpp)
target_link_libraries(demo PRIVATE totals measure vendorsum)

enable_testing()
add_test(NAME totals COMMAND demo)
if(CMAKE_CXX_FLAGS MATCHES "-fsanitize=address")
    # Reads one byte too many inside the library. Only a library built with AddressSanitizer reports it.
    add_test(NAME library-overread COMMAND demo overread)
    set_tests_properties(library-overread PROPERTIES
        PASS_REGULAR_EXPRESSION "heap-buffer-overflow.*#0 [^\n]* in measure::total")
endif()
