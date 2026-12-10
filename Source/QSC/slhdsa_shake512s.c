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

#include "slhdsa.h"
#include "sha2.h"

/* \cond DOXYGEN_NO_DOCUMENT */

/* QRCS extended independent SLH-DSA-SHAKE-512s compilation unit.
 * Only object-like parameter and symbol selectors; no function macros.
 */

/** \def SLHDSA_CORE_N
 * \brief Hash output/security parameter for SHAKE-512s.
 */
#define SLHDSA_CORE_N 64U

/** \def SLHDSA_CORE_FULL_HEIGHT
 * \brief Hypertree height for SHAKE-512s.
 */
#define SLHDSA_CORE_FULL_HEIGHT 70U

/** \def SLHDSA_CORE_D
 * \brief Hypertree layers for SHAKE-512s.
 */
#define SLHDSA_CORE_D 10U

/** \def SLHDSA_CORE_FORS_HEIGHT
 * \brief FORS tree height for SHAKE-512s.
 */
#define SLHDSA_CORE_FORS_HEIGHT 14U

/** \def SLHDSA_CORE_FORS_TREES
 * \brief Number of FORS trees for SHAKE-512s.
 */
#define SLHDSA_CORE_FORS_TREES 26U

/** \def SLH_DSA_KEYGEN
 * \brief Exported SHAKE-512s symbol binding for common API implementation.
 */
#define SLH_DSA_KEYGEN qsc_slhdsa_shake512s_generate_keypair

/** \def SLH_DSA_SEEDED_KEYGEN
 * \brief Exported SHAKE-512s symbol binding for common API implementation.
 */
#define SLH_DSA_SEEDED_KEYGEN qsc_slhdsa_shake512s_generate_seeded_keypair

/** \def SLH_DSA_SIGN
 * \brief Exported SHAKE-512s symbol binding for common API implementation.
 */
#define SLH_DSA_SIGN qsc_slhdsa_shake512s_sign

/** \def SLH_DSA_SIGN_DETERMINISTIC
 * \brief Exported SHAKE-512s symbol binding for common API implementation.
 */
#define SLH_DSA_SIGN_DETERMINISTIC qsc_slhdsa_shake512s_sign_deterministic

/** \def SLH_DSA_VERIFY
 * \brief Exported SHAKE-512s symbol binding for common API implementation.
 */
#define SLH_DSA_VERIFY qsc_slhdsa_shake512s_verify

/*! \brief Bind SLH-DSA-SHAKE-512s sign_attached to its independent public symbol. */
#define SLH_DSA_SIGN_ATTACHED qsc_slhdsa_shake512s_sign_attached

/*! \brief Bind SLH-DSA-SHAKE-512s sign_attached_ex to its independent public symbol. */
#define SLH_DSA_SIGN_ATTACHED_EX qsc_slhdsa_shake512s_sign_attached_ex

/*! \brief Bind SLH-DSA-SHAKE-512s verify_attached to its independent public symbol. */
#define SLH_DSA_VERIFY_ATTACHED qsc_slhdsa_shake512s_verify_attached

/*! \brief Bind SLH-DSA-SHAKE-512s verify_attached_ex to its independent public symbol. */
#define SLH_DSA_VERIFY_ATTACHED_EX qsc_slhdsa_shake512s_verify_attached_ex

/*! \brief Bind explicit-randomizer attached signing to the shake512s public API. */
#define SLH_DSA_SIGN_ATTACHED_SEEDED_EX qsc_slhdsa_shake512s_sign_attached_seeded_ex

/*! \brief Enable the historical QRCS extension message-hash rate; not FIPS 205. */
#define SLH_DSA_SHAKE_EXTENDED

#include "slhdsa_shake_core.inc"

#if SLHDSA_CORE_BYTES != QSC_SLHDSA_SHAKE512S_SIGNATURE_SIZE || \
	SLHDSA_CORE_PK_BYTES != QSC_SLHDSA_SHAKE512S_PUBLICKEY_SIZE || \
	SLHDSA_CORE_SK_BYTES != QSC_SLHDSA_SHAKE512S_PRIVATEKEY_SIZE || \
	SLHDSA_CORE_SEED_BYTES != QSC_SLHDSA_SHAKE512S_KEYGEN_SEED_SIZE || \
	SLHDSA_CORE_N != QSC_SLHDSA_SHAKE512S_SIGN_RANDOM_SIZE
#error "SLH-DSA parameter size mismatch."
#endif

#include "slhdsa_shake_api.inc"

#undef SLH_DSA_SIGN_ATTACHED_SEEDED_EX
#undef SLH_DSA_SIGN_ATTACHED
#undef SLH_DSA_SIGN_ATTACHED_EX
#undef SLH_DSA_VERIFY_ATTACHED
#undef SLH_DSA_VERIFY_ATTACHED_EX
#undef SLH_DSA_KEYGEN
#undef SLH_DSA_SEEDED_KEYGEN
#undef SLH_DSA_SIGN
#undef SLH_DSA_SIGN_DETERMINISTIC
#undef SLH_DSA_VERIFY
#undef SLHDSA_CORE_N
#undef SLHDSA_CORE_FULL_HEIGHT
#undef SLHDSA_CORE_D
#undef SLHDSA_CORE_FORS_HEIGHT
#undef SLHDSA_CORE_FORS_TREES

 /* \endcond DOXYGEN_NO_DOCUMENT */
