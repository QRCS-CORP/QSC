cmake_minimum_required(VERSION 3.21)
project(QSAFoundation LANGUAGES C)
set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
get_filename_component(QSA_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../.." ABSOLUTE)
set(QSC_ENABLE_HARDWARE ON CACHE BOOL "Synthetic provider tests" FORCE)
add_subdirectory("${QSA_ROOT}" qsc)
add_executable(qsa_foundation foundation_test.c
    "${QSA_ROOT}/Source/QSCTest/hwprovider_test.c"
    "${QSA_ROOT}/Source/QSCTest/hwmock_test.c"
    "${QSA_ROOT}/Source/QSCTest/hwmock.c"
    "${QSA_ROOT}/Source/QSCTest/testutils.c")
target_include_directories(qsa_foundation PRIVATE "${QSA_ROOT}/Source/QSCTest")
target_link_libraries(qsa_foundation PRIVATE qsc::qsc)
enable_testing()
add_test(NAME QSA-14C-initial COMMAND qsa_foundation)
set_tests_properties(QSA-14C-initial PROPERTIES TIMEOUT 120)
