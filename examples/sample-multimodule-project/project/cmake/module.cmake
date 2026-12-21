# Settings shared by the modules, and Unity tests with CMock mocks. tasks.py passes the folders.
set(LIB_DIR "" CACHE PATH "Folder for the libraries of all modules")
set(MOCK_DIR "" CACHE PATH "Folder for the generated mocks of all modules")
set(TEST_DEBUG_DIR "" CACHE PATH "Folder for the files that tests write")
set(ZLIB_DIR "" CACHE PATH "Folder of the prebuilt static zlib")
set(CMOCK_DIR /opt/thirdparty/cmock CACHE PATH "CMock with its Unity, stored in the build container")
set(CMOCK_CONFIG ${CMAKE_CURRENT_LIST_DIR}/cmock.yml)
set(RUNNER_DIR ${CMAKE_BINARY_DIR}/runners)
find_program(RUBY ruby REQUIRED)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${LIB_DIR})
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${LIB_DIR})
add_compile_options(-Wall -Wextra)
include_directories(include)
enable_testing()
file(MAKE_DIRECTORY ${RUNNER_DIR} ${TEST_DEBUG_DIR})

add_library(unity OBJECT ${CMOCK_DIR}/vendor/unity/src/unity.c ${CMOCK_DIR}/src/cmock.c)
target_include_directories(unity SYSTEM PUBLIC ${CMOCK_DIR}/vendor/unity/src ${CMOCK_DIR}/src)

# add_unity_test(test/test_x.c [MOCKS header...] [SOURCES file...] [LIBS library...])
function(add_unity_test source)
    cmake_parse_arguments(TEST "" "" "MOCKS;SOURCES;LIBS" ${ARGN})
    get_filename_component(name ${source} NAME_WE)
    get_filename_component(extension ${source} EXT)
    get_filename_component(source ${source} ABSOLUTE)

    # cmock.h has no extern "C" of its own.
    if(extension STREQUAL .cpp)
        set(language -externcincludes)
    endif()
    set(runner ${RUNNER_DIR}/${name}_runner${extension})
    add_custom_command(OUTPUT ${runner}
        COMMAND ${RUBY} ${CMOCK_DIR}/vendor/unity/auto/generate_test_runner.rb
            ${CMOCK_CONFIG} ${language} ${source} ${runner}
        DEPENDS ${source} ${CMOCK_CONFIG})

    add_executable(${name} ${source} ${runner} ${TEST_SOURCES})
    foreach(header ${TEST_MOCKS})
        get_filename_component(header ${header} ABSOLUTE)
        get_filename_component(directory ${header} DIRECTORY)
        get_filename_component(mock ${header} NAME_WE)
        set(mock ${MOCK_DIR}/mock_${mock})
        add_custom_command(OUTPUT ${mock}.c ${mock}.h
            COMMAND ${RUBY} ${CMOCK_DIR}/lib/cmock.rb -o${CMOCK_CONFIG} --mock_path=${MOCK_DIR} ${header}
            DEPENDS ${header} ${CMOCK_CONFIG})
        target_sources(${name} PRIVATE ${mock}.c)
        target_include_directories(${name} PRIVATE ${MOCK_DIR} ${directory})
    endforeach()

    target_link_libraries(${name} PRIVATE ${TEST_LIBS} unity)
    target_compile_definitions(${name} PRIVATE TEST_DEBUG_DIR="${TEST_DEBUG_DIR}")
    set_target_properties(${name} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME ${name} COMMAND ${name})
endfunction()
