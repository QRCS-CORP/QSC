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

#include "sphincsplus.h"
#include "sha2.h"

/* \cond DOXYGEN_NO_DOCUMENT */

/* FIPS 205 independent SLH-DSA-SHAKE-256s compilation unit.
 * Only object-like parameter and symbol selectors; no function macros.
 */

/** \def SPX_N
 * \brief Hash output/security parameter for SHAKE-256s.
 */
#define SPX_N 32U

/** \def SPX_FULL_HEIGHT
 * \brief Hypertree height for SHAKE-256s.
 */
#define SPX_FULL_HEIGHT 64U

/** \def SPX_D
 * \brief Hypertree layers for SHAKE-256s.
 */
#define SPX_D 8U

/** \def SPX_FORS_HEIGHT
 * \brief FORS tree height for SHAKE-256s.
 */
#define SPX_FORS_HEIGHT 14U

/** \def SPX_FORS_TREES
 * \brief Number of FORS trees for SHAKE-256s.
 */
#define SPX_FORS_TREES 22U

/** \def sphincsplus_ref_sign_secretkeybytes
 * \brief Private name mapping for this parameter-specific compilation.
 */
#define sphincsplus_ref_sign_secretkeybytes qsc_sphincsplus_shake256s_internal_sign_secretkeybytes

/** \def sphincsplus_ref_sign_publickeybytes
 * \brief Private name mapping for this parameter-specific compilation.
 */
#define sphincsplus_ref_sign_publickeybytes qsc_sphincsplus_shake256s_internal_sign_publickeybytes

/** \def sphincsplus_ref_sign_bytes
 * \brief Private name mapping for this parameter-specific compilation.
 */
#define sphincsplus_ref_sign_bytes qsc_sphincsplus_shake256s_internal_sign_bytes

/** \def sphincsplus_ref_sign_seedbytes
 * \brief Private name mapping for this parameter-specific compilation.
 */
#define sphincsplus_ref_sign_seedbytes qsc_sphincsplus_shake256s_internal_sign_seedbytes

/** \def sphincsplus_ref_generate_seeded_keypair
 * \brief Private name mapping for this parameter-specific compilation.
 */
#define sphincsplus_ref_generate_seeded_keypair qsc_sphincsplus_shake256s_internal_generate_seeded_keypair

/** \def sphincsplus_ref_generate_keypair
 * \brief Private name mapping for this parameter-specific compilation.
 */
#define sphincsplus_ref_generate_keypair qsc_sphincsplus_shake256s_internal_generate_keypair

/** \def sphincsplus_ref_sign_signature
 * \brief Private name mapping for this parameter-specific compilation.
 */
#define sphincsplus_ref_sign_signature qsc_sphincsplus_shake256s_internal_sign_signature

/** \def sphincsplus_ref_sign
 * \brief Private name mapping for this parameter-specific compilation.
 */
#define sphincsplus_ref_sign qsc_sphincsplus_shake256s_internal_sign

/** \def sphincsplus_ref_verify
 * \brief Private name mapping for this parameter-specific compilation.
 */
#define sphincsplus_ref_verify qsc_sphincsplus_shake256s_internal_verify

/** \def sphincsplus_ref_open
 * \brief Private name mapping for this parameter-specific compilation.
 */
#define sphincsplus_ref_open qsc_sphincsplus_shake256s_internal_open

/** \def SPHINCSPLUS_PARAM_KEYGEN
 * \brief Exported SHAKE-256s symbol binding for common API implementation.
 */
#define SPHINCSPLUS_PARAM_KEYGEN qsc_sphincsplus_shake256s_generate_keypair

/** \def SPHINCSPLUS_PARAM_SEEDED_KEYGEN
 * \brief Exported SHAKE-256s symbol binding for common API implementation.
 */
#define SPHINCSPLUS_PARAM_SEEDED_KEYGEN qsc_sphincsplus_shake256s_generate_seeded_keypair

/** \def SPHINCSPLUS_PARAM_SIGN
 * \brief Exported SHAKE-256s symbol binding for common API implementation.
 */
#define SPHINCSPLUS_PARAM_SIGN qsc_sphincsplus_shake256s_sign_detached

/** \def SPHINCSPLUS_PARAM_SIGN_DETERMINISTIC
 * \brief Exported SHAKE-256s symbol binding for common API implementation.
 */
#define SPHINCSPLUS_PARAM_SIGN_DETERMINISTIC qsc_sphincsplus_shake256s_sign_detached_deterministic

/** \def SPHINCSPLUS_PARAM_VERIFY
 * \brief Exported SHAKE-256s symbol binding for common API implementation.
 */
#define SPHINCSPLUS_PARAM_VERIFY qsc_sphincsplus_shake256s_verify_detached

/** \def SPHINCSPLUS_PARAM_SIGN_PREHASH
 * \brief Bind SHAKE-256s HashSLH-DSA sign_prehash to its independent public symbol.
 */
#define SPHINCSPLUS_PARAM_SIGN_PREHASH qsc_sphincsplus_shake256s_sign_prehash

/** \def SPHINCSPLUS_PARAM_SIGN_PREHASH_DETERMINISTIC
 * \brief Bind SHAKE-256s HashSLH-DSA sign_prehash_deterministic to its independent public symbol.
 */
#define SPHINCSPLUS_PARAM_SIGN_PREHASH_DETERMINISTIC qsc_sphincsplus_shake256s_sign_prehash_deterministic

/** \def SPHINCSPLUS_PARAM_VERIFY_PREHASH
 * \brief Bind SHAKE-256s HashSLH-DSA verify_prehash to its independent public symbol.
 */
#define SPHINCSPLUS_PARAM_VERIFY_PREHASH qsc_sphincsplus_shake256s_verify_prehash

/*! \def SPHINCSPLUS_PARAM_SEEDED_SIGN_EX
 * \brief Bind the 256s seeded_sign_ex entry point.
 */
#define SPHINCSPLUS_PARAM_SEEDED_SIGN_EX qsc_sphincsplus_shake256s_seeded_sign_ex

/*! \def SPHINCSPLUS_PARAM_SIGN_EX
 * \brief Bind the 256s sign_ex entry point.
 */
#define SPHINCSPLUS_PARAM_SIGN_EX qsc_sphincsplus_shake256s_sign_ex

/*! \def SPHINCSPLUS_PARAM_SIGN_ATTACHED
 * \brief Bind the 256s sign entry point.
 */
#define SPHINCSPLUS_PARAM_SIGN_ATTACHED qsc_sphincsplus_shake256s_sign

/*! \def SPHINCSPLUS_PARAM_VERIFY_EX
 * \brief Bind the 256s verify_ex entry point.
 */
#define SPHINCSPLUS_PARAM_VERIFY_EX qsc_sphincsplus_shake256s_verify_ex

/*! \def SPHINCSPLUS_PARAM_VERIFY_ATTACHED
 * \brief Bind the 256s verify entry point.
 */
#define SPHINCSPLUS_PARAM_VERIFY_ATTACHED qsc_sphincsplus_shake256s_verify

#include "sphincsplus_shake_core.inc"

#if SPX_BYTES != QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE || \
	SPX_PK_BYTES != QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE || \
	SPX_SK_BYTES != QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE || \
	SPHINCSPLUS_CRYPTO_SEEDBYTES != QSC_SPHINCSPLUS_SHAKE256S_KEYGEN_SEED_SIZE || \
	SPX_N != QSC_SPHINCSPLUS_SHAKE256S_SIGN_RANDOM_SIZE
#	error "SLH-DSA FIPS 205 signature size mismatch for SHAKE-256s"
#endif

#include "sphincsplus_shake_api.inc"
#undef SPHINCSPLUS_PARAM_SEEDED_SIGN_EX
#undef SPHINCSPLUS_PARAM_SIGN_EX
#undef SPHINCSPLUS_PARAM_SIGN_ATTACHED
#undef SPHINCSPLUS_PARAM_VERIFY_EX
#undef SPHINCSPLUS_PARAM_VERIFY_ATTACHED
#undef SPHINCSPLUS_PARAM_KEYGEN
#undef SPHINCSPLUS_PARAM_SEEDED_KEYGEN
#undef SPHINCSPLUS_PARAM_SIGN
#undef SPHINCSPLUS_PARAM_SIGN_DETERMINISTIC
#undef SPHINCSPLUS_PARAM_VERIFY
#undef SPHINCSPLUS_PARAM_VERIFY_PREHASH
#undef SPHINCSPLUS_PARAM_SIGN_PREHASH_DETERMINISTIC
#undef SPHINCSPLUS_PARAM_SIGN_PREHASH
#undef sphincsplus_ref_sign_secretkeybytes
#undef sphincsplus_ref_sign_publickeybytes
#undef sphincsplus_ref_sign_bytes
#undef sphincsplus_ref_sign_seedbytes
#undef sphincsplus_ref_generate_seeded_keypair
#undef sphincsplus_ref_generate_keypair
#undef sphincsplus_ref_sign_signature
#undef sphincsplus_ref_sign
#undef sphincsplus_ref_verify
#undef sphincsplus_ref_open
#undef SPX_N
#undef SPX_FULL_HEIGHT
#undef SPX_D
#undef SPX_FORS_HEIGHT
#undef SPX_FORS_TREES

 /* \endcond DOXYGEN_NO_DOCUMENT */
