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

#include "stringutils.h"
#include "hwapple.h"

#if defined(__APPLE__) && defined(QSC_HARDWARE_ENABLED) && defined(QSC_HARDWARE_PLATFORM_ENABLED) && defined(QSC_HARDWARE_APPLE_ENABLED)

#include "memutils.h"
#include "tlsecdsader.h"
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

/** \brief Convert Keychain API status to typed QSC provider error.
 * \param result Keychain OSStatus code.
 * \return Portable status preserving absent and authentication distinctions.
 */
static qsc_hw_status hwapple_status(OSStatus result)
{
	qsc_hw_status status;

	status = qsc_hw_status_internal;

	if (result == errSecSuccess)
	{
		status = qsc_hw_status_success;
	}
	else if (result == errSecItemNotFound)
	{
		status = qsc_hw_status_stale_key;
	}
	else if (result == errSecInteractionNotAllowed)
	{
		status = qsc_hw_status_auth_required;
	}
	else if (result == errSecAuthFailed)
	{
		status = qsc_hw_status_auth_failed;
	}
	else if (result == errSecDuplicateItem)
	{
		status = qsc_hw_status_policy;
	}

	return status;
}

/** \brief Lookup an exact Secure Enclave persistent private key by application tag.
 * \param alias ASCII NUL-terminated Keychain tag, no private bytes.
 * \param key Receives retained SecKeyRef, caller releases on success.
 * \return Typed Keychain lookup status.
 */
static qsc_hw_status hwapple_find(const char* alias, SecKeyRef* key)
{
	CFMutableDictionaryRef query;
	CFDataRef tag;
	CFTypeRef result;
	qsc_hw_status status;
	OSStatus rc;

	query = NULL;
	tag = NULL;
	result = NULL;
	*key = NULL;
	status = qsc_hw_status_memory;
	tag = CFDataCreate(kCFAllocatorDefault, (const UInt8*)alias, (CFIndex)qsc_stringutils_string_size(alias));

	if (tag != NULL)
	{
		query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
			&kCFTypeDictionaryValueCallBacks);

		if (query != NULL)
		{
			CFDictionarySetValue(query, kSecClass, kSecClassKey);
			CFDictionarySetValue(query, kSecAttrKeyClass, kSecAttrKeyClassPrivate);
			CFDictionarySetValue(query, kSecAttrApplicationTag, tag);
			CFDictionarySetValue(query, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave);
			CFDictionarySetValue(query, kSecReturnRef, kCFBooleanTrue);
			rc = SecItemCopyMatching(query, &result);
			status = hwapple_status(rc);

			if (status == qsc_hw_status_success && result != NULL)
			{
				*key = (SecKeyRef)result;
				result = NULL;
			}
			else if (status == qsc_hw_status_success)
			{
				status = qsc_hw_status_internal;
			}
		}
	}

	if (result != NULL)
	{
		CFRelease(result);
	}

	if (query != NULL)
	{
		CFRelease(query);
	}

	if (tag != NULL)
	{
		CFRelease(tag);
	}

	return status;
}

/** \brief Read actual public point and Secure Enclave key attributes.
 * \param service Caller-owned qsc_hw_apple_session.
 * \param alias Pinned persistent Keychain application tag.
 * \param attributes Versioned caller output with P-256 SEC1 key.
 * \return Typed result; no private material exposed.
 */
static qsc_hw_status hwapple_query(void* service, const char* alias,
	qsc_hw_platform_key_attributes* attributes)
{
	SecKeyRef key;
	SecKeyRef public_key;
	CFDictionaryRef details;
	CFDataRef point;
	CFTypeRef token;
	qsc_hw_status status;

	(void)service;
	key = NULL;
	public_key = NULL;
	details = NULL;
	point = NULL;
	status = hwapple_find(alias, &key);

	if (status == qsc_hw_status_success)
	{
		status = qsc_hw_status_policy;
		details = SecKeyCopyAttributes(key);

		if (details != NULL)
		{
			token = CFDictionaryGetValue(details, kSecAttrTokenID);

			if (token != NULL && CFEqual(token, kSecAttrTokenIDSecureEnclave) == true)
			{
				public_key = SecKeyCopyPublicKey(key);

				if (public_key != NULL)
				{
					point = SecKeyCopyExternalRepresentation(public_key, NULL);

					if (point != NULL && CFDataGetLength(point) == QSC_HW_PLATFORM_PUBLIC_SIZE &&
						CFDataGetBytePtr(point)[0] == 0x04U)
					{
						qsc_memutils_clear(attributes, sizeof(qsc_hw_platform_key_attributes));
						attributes->size = sizeof(qsc_hw_platform_key_attributes);
						attributes->version = QSC_HW_ABI_VERSION;
						attributes->security = qsc_hw_platform_security_enclave;
						attributes->persistent = true;
						attributes->private_exportable = false;
						attributes->authentication_required = true;
						qsc_memutils_copy(attributes->public_key, CFDataGetBytePtr(point),
							QSC_HW_PLATFORM_PUBLIC_SIZE);
						status = qsc_hw_status_success;
					}
				}
			}
		}
	}

	if (point != NULL)
	{
		CFRelease(point);
	}

	if (public_key != NULL)
	{
		CFRelease(public_key);
	}

	if (details != NULL)
	{
		CFRelease(details);
	}

	if (key != NULL)
	{
		CFRelease(key);
	}

	return status;
}

/** \brief Delete the exact new Keychain alias after unsuccessful post-creation verification.
 * \param service Caller-owned Secure Enclave session.
 * \param alias Newly created key alias, never a pre-existing key.
 * \return Success when freshly created alias has been removed.
 */
static qsc_hw_status hwapple_rollback(void* service, const char* alias);

/** \brief Create one new Secure Enclave identity with Keychain permanent tag.
 * \param service Caller-owned Apple session.
 * \param alias Exact persistent alias.
 * \param require_strongbox Must be false for Apple.
 * \param attributes Verified actual key metadata after creation.
 * \return Typed status; prevents pre-existing alias overwrite.
 */
static qsc_hw_status hwapple_create(void* service, const char* alias,
	bool require_strongbox, qsc_hw_platform_key_attributes* attributes)
{
	qsc_hw_apple_session* session;
	CFMutableDictionaryRef options;
	CFMutableDictionaryRef private_options;
	CFDataRef tag;
	CFNumberRef bits;
	SecAccessControlRef access;
	SecKeyRef key;
	CFErrorRef error;
	qsc_hw_status status;
	int value;

	session = (qsc_hw_apple_session*)service;
	options = NULL;
	private_options = NULL;
	tag = NULL;
	bits = NULL;
	access = NULL;
	key = NULL;
	error = NULL;
	status = qsc_hw_status_policy;
	value = 256;

	if (require_strongbox == false && session->created == false)
	{
		status = hwapple_query(service, alias, attributes);

		if (status == qsc_hw_status_stale_key)
		{
			status = qsc_hw_status_memory;
			options = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
				&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
			private_options = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
				&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
			tag = CFDataCreate(kCFAllocatorDefault, (const UInt8*)alias,
				(CFIndex)qsc_stringutils_string_size(alias));
			bits = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &value);
			access = SecAccessControlCreateWithFlags(kCFAllocatorDefault,
				kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
				session->require_user_presence == true ?
					(kSecAccessControlPrivateKeyUsage | kSecAccessControlUserPresence) :
					kSecAccessControlPrivateKeyUsage, &error);

			if (options != NULL && private_options != NULL && tag != NULL && bits != NULL && access != NULL)
			{
				CFDictionarySetValue(options, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
				CFDictionarySetValue(options, kSecAttrKeySizeInBits, bits);
				CFDictionarySetValue(options, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave);
				CFDictionarySetValue(private_options, kSecAttrIsPermanent, kCFBooleanTrue);
				CFDictionarySetValue(private_options, kSecAttrApplicationTag, tag);
				CFDictionarySetValue(private_options, kSecAttrAccessControl, access);
				CFDictionarySetValue(options, kSecPrivateKeyAttrs, private_options);
				key = SecKeyCreateRandomKey(options, &error);
				status = qsc_hw_status_internal;

				if (key != NULL)
				{
					session->created = true;
					status = hwapple_query(service, alias, attributes);

					if (status != qsc_hw_status_success &&
						hwapple_rollback(service, alias) != qsc_hw_status_success)
					{
						status = qsc_hw_status_internal;
					}
				}
			}
		}
		else if (status == qsc_hw_status_success)
		{
			status = qsc_hw_status_policy;
		}
	}

	if (error != NULL)
	{
		CFRelease(error);
	}

	if (key != NULL)
	{
		CFRelease(key);
	}

	if (access != NULL)
	{
		CFRelease(access);
	}

	if (bits != NULL)
	{
		CFRelease(bits);
	}

	if (tag != NULL)
	{
		CFRelease(tag);
	}

	if (private_options != NULL)
	{
		CFRelease(private_options);
	}

	if (options != NULL)
	{
		CFRelease(options);
	}

	return status;
}

/** \brief Delete only a Keychain key newly created in this session.
 * \param service Caller-owned Apple session.
 * \param alias Fresh key alias known to this session.
 * \return Typed result; existing production keys are never touched.
 */
static qsc_hw_status hwapple_rollback(void* service, const char* alias)
{
	qsc_hw_apple_session* session;
	CFMutableDictionaryRef query;
	CFDataRef tag;
	qsc_hw_status status;
	OSStatus rc;

	session = (qsc_hw_apple_session*)service;
	query = NULL;
	tag = NULL;
	status = qsc_hw_status_policy;

	if (session->created == true)
	{
		tag = CFDataCreate(kCFAllocatorDefault, (const UInt8*)alias,
			(CFIndex)qsc_stringutils_string_size(alias));
		query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
			&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		status = qsc_hw_status_memory;

		if (tag != NULL && query != NULL)
		{
			CFDictionarySetValue(query, kSecClass, kSecClassKey);
			CFDictionarySetValue(query, kSecAttrKeyClass, kSecAttrKeyClassPrivate);
			CFDictionarySetValue(query, kSecAttrApplicationTag, tag);
			CFDictionarySetValue(query, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave);
			rc = SecItemDelete(query);
			status = hwapple_status(rc);

			if (status == qsc_hw_status_success)
			{
				session->created = false;
			}
		}
	}

	if (query != NULL)
	{
		CFRelease(query);
	}

	if (tag != NULL)
	{
		CFRelease(tag);
	}

	return status;
}

/** \brief Sign a SHA-256 digest in Secure Enclave and convert DER into raw P-256 r||s.
 * \param service Caller-owned Apple session.
 * \param alias Persistent key alias.
 * \param digest Exactly 32 SHA-256 bytes.
 * \param digestlen Digest byte count.
 * \param signature Raw 64-byte output.
 * \param signaturelen In/out byte size.
 * \return Typed result; no private key material is exported.
 */
static qsc_hw_status hwapple_sign(void* service, const char* alias, const uint8_t* digest,
	size_t digestlen, uint8_t* signature, size_t* signaturelen)
{
	SecKeyRef key;
	CFDataRef hash;
	CFDataRef der;
	CFErrorRef error;
	qsc_hw_status status;

	(void)service;
	key = NULL;
	hash = NULL;
	der = NULL;
	error = NULL;
	status = qsc_hw_status_invalid_parameter;

	if (digestlen == 32U && *signaturelen >= QSC_HW_PLATFORM_SIGNATURE_SIZE)
	{
		status = hwapple_find(alias, &key);

		if (status == qsc_hw_status_success)
		{
			hash = CFDataCreate(kCFAllocatorDefault, digest, (CFIndex)digestlen);
			status = qsc_hw_status_memory;

			if (hash != NULL)
			{
				status = qsc_hw_status_unsupported;

				if (SecKeyIsAlgorithmSupported(key, kSecKeyOperationTypeSign,
					kSecKeyAlgorithmECDSASignatureDigestX962SHA256) == true)
				{
					der = SecKeyCreateSignature(key,
						kSecKeyAlgorithmECDSASignatureDigestX962SHA256, hash, &error);
					status = qsc_hw_status_internal;

					if (der != NULL && qsc_tls_ecdsa_der_decode(CFDataGetBytePtr(der),
						(size_t)CFDataGetLength(der), 32U, signature,
						QSC_HW_PLATFORM_SIGNATURE_SIZE) == qsc_tls_status_success)
					{
						*signaturelen = QSC_HW_PLATFORM_SIGNATURE_SIZE;
						status = qsc_hw_status_success;
					}
				}
			}
		}
	}

	if (status != qsc_hw_status_success && signature != NULL)
	{
		qsc_memutils_secure_erase(signature, *signaturelen);
	}

	if (error != NULL)
	{
		CFRelease(error);
	}

	if (der != NULL)
	{
		CFRelease(der);
	}

	if (hash != NULL)
	{
		CFRelease(hash);
	}

	if (key != NULL)
	{
		CFRelease(key);
	}

	return status;
}

qsc_hw_status qsc_hw_apple_initialize(qsc_hw_apple_session* session,
	const char* alias, bool hardware_verified, bool require_user_presence)
{
	qsc_hw_platform_callbacks callbacks = { 0U };
	qsc_hw_status status;

	status = qsc_hw_status_invalid_parameter;

	if (session != NULL)
	{
		callbacks.size = sizeof(callbacks);
		callbacks.version = QSC_HW_ABI_VERSION;
		callbacks.query = hwapple_query;
		callbacks.create = hwapple_create;
		callbacks.rollback = hwapple_rollback;
		callbacks.sign_digest = hwapple_sign;
		session->require_user_presence = require_user_presence;
		status = qsc_hw_platform_initialize(&session->platform, &callbacks, session,
			qsc_hw_platform_family_apple, alias, false, hardware_verified);
	}

	return status;
}

void qsc_hw_apple_dispose(qsc_hw_apple_session* session)
{
	if (session != NULL)
	{
		qsc_hw_platform_dispose(&session->platform);
		session->created = false;
		session->require_user_presence = false;
	}
}

#endif /* Apple secure enclave enabled */
