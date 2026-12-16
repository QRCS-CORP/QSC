#[=[
/* 2020-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */
]=]

# Interactive console; not registered as an unattended CTest because it prompts
# and not all legacy cases propagate their result to the process exit status.
add_executable(qsctest
    hwmock.c
    hwmock_test.c
    hwprovider_test.c
    p11_test.c
    hwpkcs11tls_test.c
    hwncrypt_test.c
    hwncrypttls_test.c
    hwatecc_test.c
    hwse050_test.c
    hwpsanative_test.c
    hwpsa_test.c
    hwplatform_test.c
    hwtpm_test.c
    hwtpmquote_test.c
    aesavs_test.c
    aes_test.c
    async_test.c
    chacha_test.c
    benchmark.c
    benchmark_asymmetric.c
    csx_test.c
    dilithium_test.c
    ecdh_test.c
    ecdsa_test.c
    eddh_test.c
    eddsa_test.c
    encoding_test.c
    encoding_reference_test.c
    falcon_test.c
    frodo_test.c
    hqc_test.c
    katparser.c
    kyber_test.c
    mceliece_test.c
    netutils_test.c
    nistrng.c
    pbmac1_test.c
    poly1305_test.c
    qmac_test.c
    hcg_test.c
    csg_test.c
    rcs_test.c
    qsc_test.c
    scb_test.c
    secrand_test.c
    sha2_test.c
    sha3_test.c
    sphincsplus_test.c
    testutils.c
    timer.c
    TLS/tls_stage10_0rtt_tests.c
    TLS/tls_stage11_ecdsa_der_tests.c
    TLS/tls_stage12_ecdsa_signer_tests.c
    TLS/tls_stage13_secp256r1_tests.c
    TLS/tls_stage14_e2e_tests.c
    TLS/tls_stage15_truststore_tests.c
    TLS/tls_stage16_psk_codec_tests.c
    TLS/tls_stage17_multi_suite_tests.c
    TLS/tls_stage18_0rtt_resumption_tests.c
    TLS/tls_stage19_socket_wrapper_tests.c
    TLS/tls_stage20_alpn_tests.c
    TLS/tls_stage21_sni_tests.c
    TLS/tls_stage22_mtls_authorization_tests.c
    TLS/tls_stage23_peer_info_tests.c
    TLS/tls_stage24_ticket_policy_tests.c
    TLS/tls_stage25_framed_message_tests.c
    TLS/tls_stage26_record_fragmentation_tests.c
    TLS/tls_stage27_socket_options_tests.c
    TLS/tls_stage28_concurrent_shutdown_tests.c
    TLS/tls_stage29_negative_x509_tests.c
    TLS/tls_stage30_post_handshake_dispatch_tests.c
    TLS/tls_stage31_mtls_handshake_tests.c
    TLS/tls_stage32_resumption_profile_tests.c
    TLS/tls_stage33_rfc9846_compliance_tests.c
    TLS/tls_stage34_rfc10024_hybrid_tests.c
    TLS/tls_stage35_handshake_deadline_tests.c
    TLS/tls_stage36_pq_standards_tests.c
    TLS/tls_stage37_parameter_variants_tests.c
    TLS/tls_stage1_codec_extension_tests.c
    TLS/tls_stage2_certificate_tests.c
    TLS/tls_stage3_keyupdate_tests.c
    TLS/tls_stage4_enum_equivalence_tests.c
    TLS/tls_stage5_subsystem_tests.c
    TLS/tls_stage6_session_resumption_tests.c
    TLS/tls_stage7_hrr_tests.c
    TLS/tls_stage8_vector_tests.c
    TLS/tls_stage9_tlscert_x509_tests.c
    tls_test.c
    X509/x509_stage1_tests.c
    X509/x509_stage2a_csr_tests.c
    X509/x509_stage2b_pem_tests.c
    X509/x509_stage2c_crl_tests.c
    X509/x509_stage2d_negative_validation_tests.c
    X509/x509_stage3_positive_interop_tests.c
    X509/x509_stage4a_encoding_tests.c
    X509/x509_stage4b_pqc_tests.c
    X509/x509_stage5_ecdsa_digest_tests.c
    X509/x509_stage6_slhdsa_tests.c
    X509/x509_test_helper.c
    x509_test.c
)
target_link_libraries(qsctest PRIVATE QSC::QSC)
target_include_directories(qsctest PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
if(MSVC)
    set_target_properties(qsctest PROPERTIES MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
if(WIN32 AND QSC_BUILD_SHARED)
    add_custom_command(TARGET qsctest POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:qsc>" "$<TARGET_FILE_DIR:qsctest>")
endif()
