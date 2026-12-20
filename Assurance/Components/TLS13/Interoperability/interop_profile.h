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

/*! \file interop_profile.h
 * \brief Selects a fixed standardized TLS 1.3 positive interoperability profile.
 */

/*! \brief Include guard for the interoperability profile definitions. */
#ifndef QSA12_INTEROP_PROFILE_H
#define QSA12_INTEROP_PROFILE_H

#include "tlstypes.h"

#ifndef QSA12_INTEROP_PROFILE
/*! \brief Default fixed profile identifier, AES-128/P-256/ECDSA-P256. */
#	define QSA12_INTEROP_PROFILE 1
#endif

#if QSA12_INTEROP_PROFILE == 1
/*! \brief TLS_AES_128_GCM_SHA256. */
#	define QSA12_INTEROP_SUITE qsc_tls_cipher_suite_tls_aes_128_gcm_sha256
/*! \brief P-256 key establishment. */
#	define QSA12_INTEROP_GROUP qsc_tls_group_secp256r1
/*! \brief ECDSA-P256/SHA-256 authentication. */
#	define QSA12_INTEROP_SIGNATURE qsc_tls_sig_ecdsa_secp256r1_sha256
#elif QSA12_INTEROP_PROFILE == 2
/*! \brief TLS_AES_256_GCM_SHA384. */
#	define QSA12_INTEROP_SUITE qsc_tls_cipher_suite_tls_aes_256_gcm_sha384
/*! \brief P-384 key establishment. */
#	define QSA12_INTEROP_GROUP qsc_tls_group_secp384r1
/*! \brief ECDSA-P384/SHA-384 authentication. */
#	define QSA12_INTEROP_SIGNATURE qsc_tls_sig_ecdsa_secp384r1_sha384
#elif QSA12_INTEROP_PROFILE == 3
/*! \brief TLS_CHACHA20_POLY1305_SHA256. */
#	define QSA12_INTEROP_SUITE qsc_tls_cipher_suite_tls_chacha20_poly1305_sha256
/*! \brief X25519 key establishment. */
#	define QSA12_INTEROP_GROUP qsc_tls_group_x25519
/*! \brief ECDSA-P256/SHA-256 authentication. */
#	define QSA12_INTEROP_SIGNATURE qsc_tls_sig_ecdsa_secp256r1_sha256
#else
#	error Unsupported QSA-12 positive interoperability profile.
#endif

#endif
