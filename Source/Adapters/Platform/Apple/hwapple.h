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

#ifndef QSC_HWAPPLE_H
#define QSC_HWAPPLE_H

#include "hwplatform.h"

QSC_CPLUSPLUS_ENABLED_START

#if defined(__APPLE__) && defined(QSC_HARDWARE_ENABLED) && defined(QSC_HARDWARE_PLATFORM_ENABLED) && defined(QSC_HARDWARE_APPLE_ENABLED)

/** \file hwapple.h
 * \brief Apple Secure Enclave native Security.framework bridge.
 * \details Compiled in an Apple-target Objective-C build. No Swift runtime required.
 * Private keys never enter QSC memory. This session does not own the persistent key.
 */

/** \struct qsc_hw_apple_session
 * \brief Caller-owned bridge context and exact alias for one Secure Enclave identity.
 */
typedef struct qsc_hw_apple_session
{
	qsc_hw_platform_context platform; /**< Generic provider key-state scope. */
	bool created; /**< True only after this session creates a new key for rollback. */
	bool require_user_presence; /**< Enforce user authentication when creating the key. */
} qsc_hw_apple_session;

/** \brief Initialize Apple Secure Enclave signing callbacks without creating a key.
 * \param session Zero-initialized caller-owned session, retained through provider close.
 * \param alias Nonempty ASCII alias, persistent Keychain application tag.
 * \param hardware_verified Independent real-device custody qualification verdict.
 * \return Typed status, no persistent key state changed.
 */
QSC_EXPORT_API qsc_hw_status qsc_hw_apple_initialize(qsc_hw_apple_session* session,
	const char* alias, bool hardware_verified, bool require_user_presence);

/** \brief Dispose native Apple session after closing the generic provider and keys.
 * \param session Caller-owned session; persistent Keychain private key is not deleted.
 */
QSC_EXPORT_API void qsc_hw_apple_dispose(qsc_hw_apple_session* session);

#endif /* __APPLE__ and enabled hardware backend */

QSC_CPLUSPLUS_ENABLED_END

#endif /* QSC_HWAPPLE_H */
