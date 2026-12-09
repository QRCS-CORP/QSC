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

#include "hwandroidjni.h"

#if defined(__ANDROID__) && defined(QSC_HARDWARE_ENABLED) && defined(QSC_HARDWARE_PLATFORM_ENABLED) && defined(QSC_HARDWARE_ANDROID_ENABLED)

#include "memutils.h"
#include "tlsecdsader.h"

/** \brief Attach native worker thread to Java VM when not already attached.
 * \param session Active Android bridge.
 * \param env Receives per-thread JNIEnv.
 * \param attached True if this call attached thread and must detach on exit.
 * \return Success or internal VM error.
 */
static qsc_hw_status hwandroid_env(qsc_hw_android_session* session, JNIEnv** env, bool* attached)
{
	jint result;
	qsc_hw_status status;

	*env = NULL;
	*attached = false;
	status = qsc_hw_status_internal;
	result = (*session->vm)->GetEnv(session->vm, (void**)env, JNI_VERSION_1_6);

	if (result == JNI_OK)
	{
		status = qsc_hw_status_success;
	}
	else if (result == JNI_EDETACHED)
	{
		if ((*session->vm)->AttachCurrentThread(session->vm, (void**)env, NULL) == JNI_OK)
		{
			*attached = true;
			status = qsc_hw_status_success;
		}
	}

	return status;
}

/** \brief Restore previous VM thread attachment state after a synchronous call.
 * \param session Active bridge.
 * \param attached True if caller attached a native thread.
 */
static void hwandroid_env_release(qsc_hw_android_session* session, bool attached)
{
	if (attached == true)
	{
		(void)(*session->vm)->DetachCurrentThread(session->vm);
	}
}

/** \brief Map Java exception classes to conservative QSC typed status and clear exception.
 * \param env Current JNI environment.
 * \return No-error if none, or typed error with Java exception consumed.
 */
static qsc_hw_status hwandroid_exception(JNIEnv* env)
{
	jthrowable exception;
	jclass authentication;
	jclass strongbox;
	jclass security;
	jclass unsupported;
	jclass invalidated;
	qsc_hw_status status;

	status = qsc_hw_status_success;
	exception = (*env)->ExceptionOccurred(env);

	if (exception != NULL)
	{
		(*env)->ExceptionClear(env);
		status = qsc_hw_status_internal;
		authentication = (*env)->FindClass(env, "android/security/keystore/UserNotAuthenticatedException");

		if (authentication != NULL)
		{
			if ((*env)->IsInstanceOf(env, exception, authentication) == JNI_TRUE)
			{
				status = qsc_hw_status_auth_required;
			}

			(*env)->DeleteLocalRef(env, authentication);
		}
		else
		{
			(*env)->ExceptionClear(env);
		}

		strongbox = (*env)->FindClass(env, "android/security/keystore/StrongBoxUnavailableException");

		if (strongbox != NULL)
		{
			if ((*env)->IsInstanceOf(env, exception, strongbox) == JNI_TRUE)
			{
				status = qsc_hw_status_unsupported;
			}

			(*env)->DeleteLocalRef(env, strongbox);
		}
		else
		{
			(*env)->ExceptionClear(env);
		}

		security = (*env)->FindClass(env, "java/lang/SecurityException");

		if (security != NULL)
		{
			if ((*env)->IsInstanceOf(env, exception, security) == JNI_TRUE)
			{
				status = qsc_hw_status_policy;
			}

			(*env)->DeleteLocalRef(env, security);
		}
		else
		{
			(*env)->ExceptionClear(env);
		}

		unsupported = (*env)->FindClass(env, "java/lang/UnsupportedOperationException");

		if (unsupported != NULL)
		{
			if ((*env)->IsInstanceOf(env, exception, unsupported) == JNI_TRUE)
			{
				status = qsc_hw_status_unsupported;
			}

			(*env)->DeleteLocalRef(env, unsupported);
		}
		else
		{
			(*env)->ExceptionClear(env);
		}

		invalidated = (*env)->FindClass(env,
			"android/security/keystore/KeyPermanentlyInvalidatedException");

		if (invalidated != NULL)
		{
			if ((*env)->IsInstanceOf(env, exception, invalidated) == JNI_TRUE)
			{
				status = qsc_hw_status_stale_key;
			}

			(*env)->DeleteLocalRef(env, invalidated);
		}
		else
		{
			(*env)->ExceptionClear(env);
		}

		(*env)->DeleteLocalRef(env, exception);
	}

	return status;
}

/** \brief Create one scoped Java alias string without passing a private key.
 * \param env Current Java environment.
 * \param alias Persistent ASCII alias.
 * \return JNI local string ref or NULL on allocation failure.
 */
static jstring hwandroid_alias(JNIEnv* env, const char* alias)
{
	jstring result;

	result = (*env)->NewStringUTF(env, alias);

	return result;
}

/** \brief Discover JNI method while avoiding calls with a pending Java exception.
 * \param env Current JNI environment.
 * \param type Java bridge class reference.
 * \param name Exact method name.
 * \param signature Exact JNI method descriptor.
 * \return Method ID or NULL; caller maps/clears any pending exception.
 */
static jmethodID hwandroid_method(JNIEnv* env, jclass type, const char* name, const char* signature)
{
	jmethodID method;

	method = NULL;

	if ((*env)->ExceptionCheck(env) == JNI_FALSE)
	{
		method = (*env)->GetMethodID(env, type, name, signature);
	}

	return method;
}

/** \brief Query live Android hardware tier and SEC1 public point from Java Keystore.
 * \param service JNI bridge context.
 * \param alias Exact key alias.
 * \param attributes Nonsecret output attributes with key identity.
 * \return Typed result, never hardware attest assertion.
 */
static qsc_hw_status hwandroid_query(void* service, const char* alias,
	qsc_hw_platform_key_attributes* attributes)
{
	qsc_hw_android_session* session;
	JNIEnv* env;
	jstring name;
	jbyteArray point;
	jint security;
	jboolean requires_auth;
	bool attached;
	qsc_hw_status status;

	session = (qsc_hw_android_session*)service;
	name = NULL;
	point = NULL;
	status = hwandroid_env(session, &env, &attached);

	if (status == qsc_hw_status_success)
	{
		name = hwandroid_alias(env, alias);
		status = hwandroid_exception(env);

		if (status == qsc_hw_status_success && name != NULL)
		{
			security = (*env)->CallIntMethod(env, session->bridge, session->security_level, name);
			status = hwandroid_exception(env);

			if (status == qsc_hw_status_success)
			{
				status = qsc_hw_status_policy;

				if (security == -1)
				{
					status = qsc_hw_status_stale_key;
				}
				else if (security == 1 || security == 2)
				{
					point = (jbyteArray)(*env)->CallObjectMethod(env,
						session->bridge, session->public_point, name);
					status = hwandroid_exception(env);

					if (status == qsc_hw_status_success)
					{
						status = qsc_hw_status_policy;

						if (point != NULL && (*env)->GetArrayLength(env, point) == QSC_HW_PLATFORM_PUBLIC_SIZE)
						{
							qsc_memutils_clear(attributes, sizeof(qsc_hw_platform_key_attributes));
							attributes->size = sizeof(qsc_hw_platform_key_attributes);
							attributes->version = QSC_HW_ABI_VERSION;
							attributes->persistent = true;
							attributes->private_exportable = false;
							attributes->security = security == 2 ?
								qsc_hw_platform_security_strongbox : qsc_hw_platform_security_tee;
							requires_auth = (*env)->CallBooleanMethod(env, session->bridge,
								session->requires_auth, name);
							status = hwandroid_exception(env);
							attributes->authentication_required = requires_auth == JNI_TRUE;
							if (status == qsc_hw_status_success)
							{
								(*env)->GetByteArrayRegion(env, point, 0,
									QSC_HW_PLATFORM_PUBLIC_SIZE, (jbyte*)attributes->public_key);
								status = hwandroid_exception(env);
							}
						}
					}
				}
			}
		}

		if (point != NULL)
		{
			(*env)->DeleteLocalRef(env, point);
		}

		if (name != NULL)
		{
			(*env)->DeleteLocalRef(env, name);
		}

		hwandroid_env_release(session, attached);
	}

	return status;
}

/** \brief Delete only the new Android Keystore alias after failed verification.
 * \param service Session with a fresh created marker.
 * \param alias Newly created identity alias.
 * \return Typed status.
 */
static qsc_hw_status hwandroid_rollback(void* service, const char* alias);

/** \brief Generate protected P-256 key in AndroidKeystore with exact StrongBox requirement.
 * \param service Native JNI bridge.
 * \param alias New persistent alias.
 * \param require_strongbox True if StrongBox mandatory.
 * \param attributes On success live device key metadata.
 * \return Typed result; Java refuses existing alias, never downgrades.
 */
static qsc_hw_status hwandroid_create(void* service, const char* alias,
	bool require_strongbox, qsc_hw_platform_key_attributes* attributes)
{
	qsc_hw_android_session* session;
	JNIEnv* env;
	jstring name;
	jboolean generated;
	bool attached;
	qsc_hw_status status;

	session = (qsc_hw_android_session*)service;
	name = NULL;
	status = hwandroid_env(session, &env, &attached);

	if (status == qsc_hw_status_success)
	{
		status = qsc_hw_status_policy;

		if (session->created == false)
		{
			name = hwandroid_alias(env, alias);
			status = hwandroid_exception(env);

			if (status == qsc_hw_status_success && name != NULL)
			{
				generated = (*env)->CallBooleanMethod(env, session->bridge, session->generate,
					name, require_strongbox ? JNI_TRUE : JNI_FALSE);
				status = hwandroid_exception(env);

				if (status == qsc_hw_status_success)
				{
					status = qsc_hw_status_policy;

					if (generated == JNI_TRUE)
					{
						session->created = true;
						status = hwandroid_query(service, alias, attributes);

						if (status != qsc_hw_status_success &&
							hwandroid_rollback(service, alias) != qsc_hw_status_success)
						{
							status = qsc_hw_status_internal;
						}
					}
				}
			}
		}

		if (name != NULL)
		{
			(*env)->DeleteLocalRef(env, name);
		}

		hwandroid_env_release(session, attached);
	}

	return status;
}

/** \brief Delete a newly created key only, never an older persistent identity.
 * \param service JNI bridge with created marker.
 * \param alias Exact just-generated key alias.
 * \return Typed result; no deletion if key pre-existed this session.
 */
static qsc_hw_status hwandroid_rollback(void* service, const char* alias)
{
	qsc_hw_android_session* session;
	JNIEnv* env;
	jstring name;
	jboolean removed;
	bool attached;
	qsc_hw_status status;

	session = (qsc_hw_android_session*)service;
	name = NULL;
	status = qsc_hw_status_policy;

	if (session->created == true)
	{
		status = hwandroid_env(session, &env, &attached);

		if (status == qsc_hw_status_success)
		{
			name = hwandroid_alias(env, alias);
			status = hwandroid_exception(env);

			if (status == qsc_hw_status_success && name != NULL)
			{
				removed = (*env)->CallBooleanMethod(env, session->bridge, session->rollback, name);
				status = hwandroid_exception(env);

				if (status == qsc_hw_status_success)
				{
					status = removed == JNI_TRUE ? qsc_hw_status_success : qsc_hw_status_policy;
					session->created = removed != JNI_TRUE;
				}
			}

			if (name != NULL)
			{
				(*env)->DeleteLocalRef(env, name);
			}

			hwandroid_env_release(session, attached);
		}
	}

	return status;
}

/** \brief Sign an already computed digest through NONEwithECDSA and decode DER.
 * \param service JNI bridge.
 * \param alias Exact app-scoped identity.
 * \param digest SHA-256 digest bytes.
 * \param digestlen Exactly 32 bytes.
 * \param signature Caller raw ECDSA r||s destination.
 * \param signaturelen In/out length.
 * \return Typed result; no digest rehashing or silent provider fallback.
 */
static qsc_hw_status hwandroid_sign(void* service, const char* alias, const uint8_t* digest,
	size_t digestlen, uint8_t* signature, size_t* signaturelen)
{
	qsc_hw_android_session* session;
	JNIEnv* env;
	jstring name;
	jbyteArray hash;
	jbyteArray der;
	uint8_t encoded[80U] = { 0U };
	bool attached;
	qsc_hw_status status;
	jsize encoded_size;

	session = (qsc_hw_android_session*)service;
	name = NULL;
	hash = NULL;
	der = NULL;
	status = qsc_hw_status_invalid_parameter;

	if (digestlen == 32U && *signaturelen >= QSC_HW_PLATFORM_SIGNATURE_SIZE)
	{
		status = hwandroid_env(session, &env, &attached);

		if (status == qsc_hw_status_success)
		{
			name = hwandroid_alias(env, alias);
			hash = (*env)->NewByteArray(env, 32);
			status = hwandroid_exception(env);

			if (status == qsc_hw_status_success && name != NULL && hash != NULL)
			{
				(*env)->SetByteArrayRegion(env, hash, 0, 32, (const jbyte*)digest);
				status = hwandroid_exception(env);

				if (status == qsc_hw_status_success)
				{
					der = (jbyteArray)(*env)->CallObjectMethod(env, session->bridge,
						session->sign_digest, name, hash);
					status = hwandroid_exception(env);

					if (status == qsc_hw_status_success)
					{
						status = qsc_hw_status_policy;

						if (der != NULL)
						{
							encoded_size = (*env)->GetArrayLength(env, der);

							if (encoded_size > 0 && encoded_size <= (jsize)sizeof(encoded))
							{
								(*env)->GetByteArrayRegion(env, der, 0, encoded_size, (jbyte*)encoded);
								status = hwandroid_exception(env);

								if (status == qsc_hw_status_success)
								{
									status = qsc_hw_status_policy;

									if (qsc_tls_ecdsa_der_decode(encoded, (size_t)encoded_size, 32U,
										signature, QSC_HW_PLATFORM_SIGNATURE_SIZE) == qsc_tls_status_success)
									{
										*signaturelen = QSC_HW_PLATFORM_SIGNATURE_SIZE;
										status = qsc_hw_status_success;
									}
								}
							}
						}
					}
				}
			}

			if (der != NULL)
			{
				(*env)->DeleteLocalRef(env, der);
			}

			if (hash != NULL)
			{
				(*env)->DeleteLocalRef(env, hash);
			}

			if (name != NULL)
			{
				(*env)->DeleteLocalRef(env, name);
			}

			hwandroid_env_release(session, attached);
		}
	}

	qsc_memutils_secure_erase(encoded, sizeof(encoded));

	if (status != qsc_hw_status_success && signature != NULL)
	{
		qsc_memutils_secure_erase(signature, *signaturelen);
	}

	return status;
}

qsc_hw_status qsc_hw_android_initialize(qsc_hw_android_session* session,
	JNIEnv* env, jobject bridge, const char* alias, bool require_strongbox, bool hardware_verified)
{
	qsc_hw_platform_callbacks callbacks = { 0U };
	jclass type;
	qsc_hw_status status;

	status = qsc_hw_status_invalid_parameter;

	if (session != NULL && env != NULL && bridge != NULL && session->platform.initialized == false)
	{
		type = (*env)->GetObjectClass(env, bridge);
		status = hwandroid_exception(env);

		if (type != NULL && status == qsc_hw_status_success)
		{
			session->bridge = (*env)->NewGlobalRef(env, bridge);
			status = hwandroid_exception(env);
			session->security_level = hwandroid_method(env, type, "securityLevel", "(Ljava/lang/String;)I");
			session->public_point = hwandroid_method(env, type, "publicPoint", "(Ljava/lang/String;)[B");
			session->requires_auth = hwandroid_method(env, type, "userAuthRequired", "(Ljava/lang/String;)Z");
			session->generate = hwandroid_method(env, type, "createP256", "(Ljava/lang/String;Z)Z");
			session->rollback = hwandroid_method(env, type, "rollbackCreated", "(Ljava/lang/String;)Z");
			session->sign_digest = hwandroid_method(env, type, "signSha256Digest", "(Ljava/lang/String;[B)[B");

			if (hwandroid_exception(env) != qsc_hw_status_success || session->bridge == NULL ||
				session->security_level == NULL || session->public_point == NULL ||
				session->requires_auth == NULL ||
				session->generate == NULL || session->rollback == NULL || session->sign_digest == NULL)
			{
				status = qsc_hw_status_unsupported;
			}
			else if ((*env)->GetJavaVM(env, &session->vm) != JNI_OK)
			{
				status = qsc_hw_status_internal;
			}
			else
			{
				callbacks.size = sizeof(callbacks);
				callbacks.version = QSC_HW_ABI_VERSION;
				callbacks.query = hwandroid_query;
				callbacks.create = hwandroid_create;
				callbacks.rollback = hwandroid_rollback;
				callbacks.sign_digest = hwandroid_sign;
				status = qsc_hw_platform_initialize(&session->platform, &callbacks, session,
					qsc_hw_platform_family_android, alias, require_strongbox, hardware_verified);
			}

			if (status != qsc_hw_status_success && session->bridge != NULL)
			{
				(*env)->DeleteGlobalRef(env, session->bridge);
				session->bridge = NULL;
			}

			(*env)->DeleteLocalRef(env, type);
		}
	}

	return status;
}

void qsc_hw_android_dispose(qsc_hw_android_session* session)
{
	JNIEnv* env;
	bool attached;

	if (session != NULL)
	{
		if (session->vm != NULL && session->bridge != NULL &&
			hwandroid_env(session, &env, &attached) == qsc_hw_status_success)
		{
			(*env)->DeleteGlobalRef(env, session->bridge);
			hwandroid_env_release(session, attached);
		}

		qsc_hw_platform_dispose(&session->platform);
		session->bridge = NULL;
		session->created = false;
		session->vm = NULL;
	}
}

#endif /* Android NDK bridge */
