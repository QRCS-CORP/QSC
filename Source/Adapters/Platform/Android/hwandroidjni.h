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

#ifndef QSC_HWANDROID_JNI_H
#define QSC_HWANDROID_JNI_H

#include "hwplatform.h"

#if defined(__ANDROID__) && defined(QSC_HARDWARE_ENABLED) && defined(QSC_HARDWARE_PLATFORM_ENABLED) && defined(QSC_HARDWARE_ANDROID_ENABLED)

#include <jni.h>

QSC_CPLUSPLUS_ENABLED_START

/** \file hwandroidjni.h
 * \brief Android NDK bridge to the app-owned QscHardwareKeystore Java object.
 * \details Private keys remain inside AndroidKeystore. Caller owns JNI global reference
 * through this session, which must outlive the generic provider. JNI service handles
 * worker thread attachment and detachment; operations may block on platform consent.
 */

/** \struct qsc_hw_android_session
 * \brief Caller-owned JNI references and fixed app-scoped platform key identity.
 */
typedef struct qsc_hw_android_session
{
	qsc_hw_platform_context platform; /**< Embedded platform QSC provider context. */
	JavaVM* vm; /**< Java VM borrowed from app process. */
	jobject bridge; /**< JNI global ref to QscHardwareKeystore, owned by session. */
	jmethodID security_level; /**< Method returning key security level. */
	jmethodID public_point; /**< Method returning SEC1 P-256 point. */
	jmethodID requires_auth; /**< Method describing interactive authorization policy. */
	jmethodID generate; /**< Method creating new persistent protected key. */
	jmethodID rollback; /**< Method deleting newly created key only. */
	jmethodID sign_digest; /**< Method returning DER prehashed P-256 ECDSA signature. */
	bool created; /**< A key was generated in this session; never deletes existing keys. */
} qsc_hw_android_session;

/** \brief Bind AndroidKeystore Java bridge to an additive QSC hardware provider.
 * \param session Zero-initialized caller-owned JNI session.
 * \param env Current valid JNI environment from app-owned Java thread.
 * \param bridge Non-NULL QscHardwareKeystore object in same Java VM.
 * \param alias Restricted persistent alias, unique in caller app namespace.
 * \param require_strongbox Reject TEE-only and unavailable StrongBox devices.
 * \param hardware_verified Set only after actual device-specific key-custody qualification.
 * \return Typed status; no key is created or deleted during initialization.
 */
QSC_EXPORT_API qsc_hw_status qsc_hw_android_initialize(qsc_hw_android_session* session,
	JNIEnv* env, jobject bridge, const char* alias, bool require_strongbox, bool hardware_verified);

/** \brief Release JNI global reference and platform metadata after provider close.
 * \param session Caller-owned bridge with no outstanding provider/key references.
 * \note Must be called before Java VM shutdown; never deletes persistent key.
 */
QSC_EXPORT_API void qsc_hw_android_dispose(qsc_hw_android_session* session);

QSC_CPLUSPLUS_ENABLED_END

#endif /* Android NDK hardware adapter */

#endif /* QSC_HWANDROID_JNI_H */
