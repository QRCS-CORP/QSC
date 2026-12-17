cmake_minimum_required(VERSION 3.21)
project(QSA11Qualification LANGUAGES C)

option(QSA11_OPENSSL "Enable existing OpenSSL codec correspondence tests" OFF)
set(QSA11_PQ_PROFILE "1" CACHE STRING "QSC compiled PQ profile: 1, 3 or 5")
get_filename_component(QSC_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)
set(QSCTEST_DIR "${QSC_ROOT}/Source/QSCTest")

# Isolate these runners from the interactive QSCTest application.
set(QSC_PROFILE FULL CACHE STRING "Native library profile" FORCE)
set(QSC_ENABLE_QSCTEST OFF CACHE BOOL "Disable interactive console" FORCE)
set(QSC_INSTALL_SDK OFF CACHE BOOL "Disable install targets" FORCE)
set(QSC_BUILD_SHARED OFF CACHE BOOL "Build static library" FORCE)
add_subdirectory("${QSC_ROOT}" "${CMAKE_BINARY_DIR}/qsc-native")

# Select a consistent compiled parameter set for the library and its consumers.
if(QSA11_PQ_PROFILE STREQUAL "1")
    target_compile_definitions(qsc PUBLIC QSC_DILITHIUM_S1P44 QSC_KYBER_S1K2P512)
elseif(QSA11_PQ_PROFILE STREQUAL "3")
    target_compile_definitions(qsc PUBLIC QSC_DILITHIUM_S3P65 QSC_KYBER_S3K3P768)
elseif(QSA11_PQ_PROFILE STREQUAL "5")
    target_compile_definitions(qsc PUBLIC QSC_DILITHIUM_S5P87 QSC_KYBER_S5K4P1024)
else()
    message(FATAL_ERROR "Unsupported QSA11 PQ profile")
endif()

add_executable(qsa11_encoding
    qsa11_encoding.c
    "${QSCTEST_DIR}/encoding_test.c"
    "${QSCTEST_DIR}/encoding_reference_test.c"
    "${QSCTEST_DIR}/testutils.c"
)
target_include_directories(qsa11_encoding PRIVATE "${QSCTEST_DIR}")
target_link_libraries(qsa11_encoding PRIVATE QSC::QSC)

if(QSA11_OPENSSL)
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
    target_sources(qsa11_encoding PRIVATE "${QSCTEST_DIR}/encoding_openssl_test.c")
    target_compile_definitions(qsa11_encoding PRIVATE QSCTEST_OPENSSL_ENABLED)
    target_link_libraries(qsa11_encoding PRIVATE OpenSSL::Crypto)
endif()

add_executable(qsa11_x509
    "${QSC_ROOT}/Assurance/Components/X509/Runners/qsa11_x509.c"
    "${QSCTEST_DIR}/x509_test.c"
    "${QSCTEST_DIR}/testutils.c"
    "${QSCTEST_DIR}/X509/x509_test_helper.c"
    "${QSCTEST_DIR}/X509/x509_stage1_tests.c"
    "${QSCTEST_DIR}/X509/x509_stage2a_csr_tests.c"
    "${QSCTEST_DIR}/X509/x509_stage2b_pem_tests.c"
    "${QSCTEST_DIR}/X509/x509_stage2c_crl_tests.c"
    "${QSCTEST_DIR}/X509/x509_stage2d_negative_validation_tests.c"
    "${QSCTEST_DIR}/X509/x509_stage3_positive_interop_tests.c"
    "${QSCTEST_DIR}/X509/x509_stage4a_encoding_tests.c"
    "${QSCTEST_DIR}/X509/x509_stage4b_pqc_tests.c"
    "${QSCTEST_DIR}/X509/x509_stage5_ecdsa_digest_tests.c"
    "${QSCTEST_DIR}/X509/x509_stage6_slhdsa_tests.c"
)
target_include_directories(qsa11_x509 PRIVATE "${QSCTEST_DIR}")
target_link_libraries(qsa11_x509 PRIVATE QSC::QSC)

foreach(target qsa11_encoding qsa11_x509)
    set_target_properties(${target} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    foreach(config DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
        set_target_properties(${target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY_${config} "${CMAKE_BINARY_DIR}/bin")
    endforeach()
endforeach()
