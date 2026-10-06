cmake_minimum_required(VERSION 3.25)
project(sentinel VERSION 10.0.26100.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Compiler Warnings
if(MSVC)
    add_compile_options(/W4 /EHsc /utf-8 /wd4201 /wd4100)
else()
    add_compile_options(-Wall -Wextra -Wpedantic -Wno-unused-parameter)
endif()

# Include Directory
include_directories(include)

# 1. Header-only Library Target
add_library(sentinel_lib INTERFACE)
target_include_directories(sentinel_lib INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

# 2. Standalone CLI Executable
add_executable(sentinel src/main.cpp)
target_link_libraries(sentinel PRIVATE sentinel_lib)

# 3. Unit Test Runner
enable_testing()
add_executable(sentinel_tests tests/test_sentinel.cpp)
target_link_libraries(sentinel_tests PRIVATE sentinel_lib)
add_test(NAME SentinelSecurityTest COMMAND sentinel_tests)

# Installation Rules
install(TARGETS sentinel DESTINATION bin)
install(DIRECTORY include/ DESTINATION include)
