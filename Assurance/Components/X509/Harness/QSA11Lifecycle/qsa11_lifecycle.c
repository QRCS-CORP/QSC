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

#include "asn1.h"
#include "encoding.h"
#include "memutils.h"
#include "x509key.h"
#include "x509keywrite.h"
#include "x509pkcs12.h"
#include "x509_test_helper.h"
#include <stdio.h>
#include <stdlib.h>

/*!
 * \brief Clear and release a locally owned initialized bundle.
 *
 * \param bundle: [struct] The bundle. NULL is allowed.
 * \return [bool] True if the explicit cleanup postconditions hold.
 * No freed certificate backing storage is accessed.
 */
static bool qsa11_dispose_bundle(qsc_x509_pkcs12_bundle* bundle)
{
	bool res;

	res = false;

	if (bundle != NULL)
	{
		qsc_x509_pkcs12_clear(bundle);
		res = qsc_memutils_zeroed(&bundle->privatekey, sizeof(bundle->privatekey)) &&
			bundle->hasprivatekey == false && bundle->certificatecount == 0U;
		qsc_x509_pkcs12_clear(bundle);
		res = res && qsc_memutils_zeroed(&bundle->privatekey, sizeof(bundle->privatekey));
		qsc_memutils_secure_erase(bundle, sizeof(qsc_x509_pkcs12_bundle));
		qsc_memutils_alloc_free(bundle);
	}

	return res;
}

/*!
 * \brief Load the repository's fixed public Stage 3 PKCS #12 test fixture.
 *
 * \return [struct] An owned initialized bundle on success, or NULL.
 * The caller must dispose of the returned bundle. The encoded fixture is
 * erased and released before return, including on import failure.
 */
static qsc_x509_pkcs12_bundle* qsa11_load_fixture(void)
{
	qsc_x509_pkcs12_bundle* bundle;
	uint8_t* data;
	size_t datalen;
	bool res;

	datalen = 0U;
	res = false;
	bundle = (qsc_x509_pkcs12_bundle*)qsc_memutils_malloc(sizeof(qsc_x509_pkcs12_bundle));
	data = qsctest_x509_read_binary_file("X509/Vectors/Stage3/pkcs12_openssl_ed25519.p12", &datalen);

	if (bundle != NULL)
	{
		qsc_x509_pkcs12_initialize(bundle);

		if (data != NULL && datalen != 0U)
		{
			res = qsc_x509_pkcs12_parse(data, datalen, "testpass", bundle) &&
				bundle->certificatecount == 1U && bundle->hasprivatekey == true &&
				bundle->certificates[0U].derowned == true &&
				qsc_x509_certificate_key_match(&bundle->certificates[0U], &bundle->privatekey);
		}

		if (res == false)
		{
			(void)qsa11_dispose_bundle(bundle);
			bundle = NULL;
		}
	}

	if (data != NULL)
	{
		qsc_memutils_secure_erase(data, datalen);
		qsc_memutils_alloc_free(data);
	}

	return bundle;
}

/*!
 * \brief Qualify explicit cleanup of a successfully imported owned fixture.
 *
 * \return [bool] True after successful import and repeated cleanup.
 */
static bool qsa11_owned_bundle_test(void)
{
	qsc_x509_pkcs12_bundle* bundle;

	bundle = qsa11_load_fixture();

	return qsa11_dispose_bundle(bundle);
}

/*!
 * \brief Check private-key DER export, reimport, match and local disposal.
 *
 * \return [bool] True if the fixed public test key round-trips and local
 * staging storage is erased. No production key is used.
 */
static bool qsa11_der_lifecycle_test(void)
{
	qsc_x509_pkcs12_bundle* bundle;
	qsc_x509_private_key* key;
	uint8_t der[4096U];
	size_t derlen;
	bool res;
	bool disposed;

	bundle = qsa11_load_fixture();
	key = (qsc_x509_private_key*)qsc_memutils_malloc(sizeof(qsc_x509_private_key));
	derlen = sizeof(der);
	res = false;

	if (key != NULL)
	{
		qsc_x509_private_key_initialize(key);

		if (bundle != NULL)
		{
			res = qsc_x509_private_key_encode_pkcs8_der(&bundle->privatekey, false, der, &derlen) == QSC_ASN1_STATUS_SUCCESS &&
				qsc_x509_private_key_decode_pkcs8_der(der, derlen, key) == QSC_ASN1_STATUS_SUCCESS &&
				qsc_x509_certificate_key_match(&bundle->certificates[0U], key);
		}

		qsc_memutils_secure_erase(key, sizeof(qsc_x509_private_key));
		res = res && qsc_memutils_zeroed(key, sizeof(qsc_x509_private_key));
		qsc_memutils_alloc_free(key);
	}

	qsc_memutils_secure_erase(der, sizeof(der));
	res = res && qsc_memutils_zeroed(der, sizeof(der));
	disposed = qsa11_dispose_bundle(bundle);

	return res && disposed;
}

/*!
 * \brief Check private-key PEM export, reimport, match and local disposal.
 *
 * \return [bool] True if the fixed public test key round-trips and local
 * staging storage is erased. No production key is used.
 */
static bool qsa11_pem_lifecycle_test(void)
{
	qsc_x509_pkcs12_bundle* bundle;
	qsc_x509_private_key* key;
	char pem[4096U];
	size_t pemlen;
	bool res;
	bool disposed;

	bundle = qsa11_load_fixture();
	key = (qsc_x509_private_key*)qsc_memutils_malloc(sizeof(qsc_x509_private_key));
	pemlen = sizeof(pem);
	res = false;

	if (key != NULL)
	{
		qsc_x509_private_key_initialize(key);

		if (bundle != NULL)
		{
			res = qsc_x509_private_key_encode_pkcs8_pem(&bundle->privatekey, false, pem, &pemlen) == QSC_ASN1_STATUS_SUCCESS &&
				qsc_x509_private_key_decode_pkcs8_pem(pem, pemlen, key) == QSC_ASN1_STATUS_SUCCESS &&
				qsc_x509_certificate_key_match(&bundle->certificates[0U], key);
		}

		qsc_memutils_secure_erase(key, sizeof(qsc_x509_private_key));
		res = res && qsc_memutils_zeroed(key, sizeof(qsc_x509_private_key));
		qsc_memutils_alloc_free(key);
	}

	qsc_memutils_secure_erase(pem, sizeof(pem));
	res = res && qsc_memutils_zeroed(pem, sizeof(pem));
	disposed = qsa11_dispose_bundle(bundle);

	return res && disposed;
}

/*!
 * \brief Check a locally allocated secure storage block with synthetic bytes.
 *
 * \return [bool] True after explicit erase and paired secure release.
 * The released region is never read.
 */
static bool qsa11_secure_storage_test(void)
{
	uint8_t* storage;
	bool res;

	res = false;
	storage = (uint8_t*)qsc_memutils_secure_malloc(64U);

	if (storage != NULL)
	{
		qsc_memutils_set_value(storage, 64U, 0xA5U);
		res = qsc_memutils_zeroed(storage, 64U) == false;
		qsc_memutils_secure_erase(storage, 64U);
		res = res && qsc_memutils_zeroed(storage, 64U);
		qsc_memutils_secure_free(storage, 64U);
	}

	return res;
}

/*!
 * \brief Decode fixed valid public DER integer and octet-string fixtures.
 *
 * \return [bool] True when both decoded values match their fixed reference.
 * Every successfully allocated element is released.
 */
static bool qsa11_valid_der_test(void)
{
	const uint8_t integer[3U] = { 0x02U, 0x01U, 0x2AU };
	const uint8_t octets[5U] = { 0x04U, 0x03U, 0x61U, 0x62U, 0x63U };
	const uint8_t expected[3U] = { 0x61U, 0x62U, 0x63U };
	qsc_encoding_ber_element* element;
	uint8_t output[3U];
	uint64_t value;
	size_t written;
	bool res;
	bool second;

	element = NULL;
	value = 0U;
	res = qsc_asn1_der_decode_exact(integer, sizeof(integer), &element) == QSC_ASN1_STATUS_SUCCESS &&
		element != NULL && qsc_asn1_decode_uint64(element, &value) == QSC_ASN1_STATUS_SUCCESS && value == 42U;

	if (element != NULL)
	{
		qsc_encoding_ber_free_element(element);
	}

	element = NULL;
	written = 0U;
	second = qsc_asn1_der_decode_exact(octets, sizeof(octets), &element) == QSC_ASN1_STATUS_SUCCESS &&
		element != NULL && qsc_asn1_decode_octet_string(element, output, sizeof(output), &written) == QSC_ASN1_STATUS_SUCCESS &&
		written == sizeof(expected) && qsc_memutils_are_equal(output, expected, sizeof(expected));

	if (element != NULL)
	{
		qsc_encoding_ber_free_element(element);
	}

	return res && second;
}

/*!
 * \brief Execute named fixed fixture and lifecycle groups sequentially.
 *
 * \return [int] EXIT_SUCCESS only when all five groups pass.
 */
int main(void)
{
	int status;
	size_t passed;

	status = EXIT_SUCCESS;
	passed = 0U;
	printf("QSA11 public fixture and storage lifecycle qualification\n");

	if (qsa11_valid_der_test() == true)
	{
		printf("QSA11 PASS QSA-11A-DER-FIXTURE-001\n");
		++passed;
	}
	else
	{
		printf("QSA11 FAIL QSA-11A-DER-FIXTURE-001\n");
		status = EXIT_FAILURE;
	}

	if (qsa11_owned_bundle_test() == true)
	{
		printf("QSA11 PASS QSA-11B-OWNERSHIP-001\n");
		++passed;
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-OWNERSHIP-001\n");
		status = EXIT_FAILURE;
	}

	if (qsa11_der_lifecycle_test() == true)
	{
		printf("QSA11 PASS QSA-11B-DER-LIFECYCLE-001\n");
		++passed;
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-DER-LIFECYCLE-001\n");
		status = EXIT_FAILURE;
	}

	if (qsa11_pem_lifecycle_test() == true)
	{
		printf("QSA11 PASS QSA-11B-PEM-LIFECYCLE-001\n");
		++passed;
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-PEM-LIFECYCLE-001\n");
		status = EXIT_FAILURE;
	}

	if (qsa11_secure_storage_test() == true)
	{
		printf("QSA11 PASS QSA-11B-SECURE-STORAGE-001\n");
		++passed;
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-SECURE-STORAGE-001\n");
		status = EXIT_FAILURE;
	}

	printf("QSA11 summary: %zu/5 passed\n", passed);

	return status;
}
