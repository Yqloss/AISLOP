cmake_minimum_required(VERSION 3.16)
project(velvetlock VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBSODIUM REQUIRED IMPORTED_TARGET libsodium)

set(VELVETLOCK_CXX_FLAGS -Wall -Wextra -Werror -O2)

# Core object library compiled once with PIC for both shared and static archives
add_library(velvetlock_obj OBJECT
    src/crypto.cpp
    src/ffi.cpp
    src/client.cpp
)
set_target_properties(velvetlock_obj PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(velvetlock_obj PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_options(velvetlock_obj PRIVATE ${VELVETLOCK_CXX_FLAGS})
target_link_libraries(velvetlock_obj PUBLIC PkgConfig::LIBSODIUM)

# Shared library: libvelvetlock.so
add_library(velvetlock_shared SHARED $<TARGET_OBJECTS:velvetlock_obj>)
set_target_properties(velvetlock_shared PROPERTIES
    OUTPUT_NAME velvetlock
    VERSION ${PROJECT_VERSION}
    SOVERSION 1
)
target_include_directories(velvetlock_shared PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(velvetlock_shared PUBLIC PkgConfig::LIBSODIUM)

# Static library: libvelvetlock.a
add_library(velvetlock_static STATIC $<TARGET_OBJECTS:velvetlock_obj>)
set_target_properties(velvetlock_static PROPERTIES
    OUTPUT_NAME velvetlock
)
target_include_directories(velvetlock_static PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(velvetlock_static PUBLIC PkgConfig::LIBSODIUM)

# Desktop CLI binary: velvetlock-cpp (links static lib for standalone portability)
add_executable(velvetlock-cpp src/main.cpp)
target_compile_options(velvetlock-cpp PRIVATE ${VELVETLOCK_CXX_FLAGS})
target_link_libraries(velvetlock-cpp PRIVATE velvetlock_static)

# Standalone unit test binary: velvetlock-cpp-test (links shared lib to verify DSO exports too)
add_executable(velvetlock-cpp-test tests/test_vectors.cpp)
target_compile_options(velvetlock-cpp-test PRIVATE ${VELVETLOCK_CXX_FLAGS})
target_link_libraries(velvetlock-cpp-test PRIVATE velvetlock_shared)

enable_testing()
add_test(NAME velvetlock_vectors COMMAND velvetlock-cpp-test)
add_test(NAME velvetlock_cli_selftest COMMAND velvetlock-cpp selftest)
