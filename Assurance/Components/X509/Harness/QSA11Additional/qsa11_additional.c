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

#include "encoding.h"
#include "memutils.h"
#include "x509key.h"
#include <stdio.h>
#include <stdlib.h>

/*!
 * \brief Round-trip fixed public Base64 fixtures of lengths 1 through 64.
 *
 * \return [bool] True when sizes, encoding, decoding and byte equality agree.
 */
static bool qsa11_base64_public_test(void)
{
	uint8_t input[64U];
	uint8_t output[64U];
	char encoded[89U];
	size_t i;
	size_t length;
	size_t encodedlen;
	bool res;

	res = true;

	for (i = 0U; i < sizeof(input); ++i)
	{
		input[i] = (uint8_t)i;
	}

	for (length = 1U; length <= sizeof(input); ++length)
	{
		encodedlen = qsc_encoding_base64_encoded_size(length);
		res = res && (encodedlen == (4U * ((length + 2U) / 3U)));

		if (res == false || qsc_encoding_base64_encode(encoded, sizeof(encoded), input, length) == false ||
			qsc_encoding_base64_decode(output, sizeof(output), encoded, encodedlen) == false ||
			qsc_memutils_are_equal(input, output, length) == false)
		{
			printf("Base64 fixed public fixture failed at length %zu\n", length);
			res = false;
			break;
		}
	}

	return res;
}

/*!
 * \brief Round-trip fixed public hexadecimal fixtures of lengths 1 through 64.
 *
 * \return [bool] True when encoding, decoding and byte equality agree.
 */
static bool qsa11_hex_public_test(void)
{
	uint8_t input[64U];
	uint8_t output[64U];
	char encoded[129U];
	size_t i;
	size_t length;
	size_t written;
	bool res;

	res = true;

	for (i = 0U; i < sizeof(input); ++i)
	{
		input[i] = (uint8_t)(255U - i);
	}

	for (length = 1U; length <= sizeof(input); ++length)
	{
		written = 0U;

		if (qsc_encoding_hex_encode(input, length, encoded, sizeof(encoded)) == false ||
			qsc_encoding_hex_decode(encoded, length * 2U, output, sizeof(output), &written) == false ||
			written != length || qsc_memutils_are_equal(input, output, length) == false)
		{
			printf("Hex fixed public fixture failed at length %zu\n", length);
			res = false;
			break;
		}
	}

	return res;
}

/*!
 * \brief Check the documented private-key container initialization postcondition.
 *
 * \return [bool] True when initialized synthetic storage and lengths are cleared.
 * The allocated container belongs to this test and contains no actual key.
 */
static bool qsa11_private_key_initialize_test(void)
{
	qsc_x509_private_key* key;
	bool res;

	res = false;
	key = (qsc_x509_private_key*)qsc_memutils_malloc(sizeof(qsc_x509_private_key));

	if (key != NULL)
	{
		qsc_x509_private_key_initialize(key);
		qsc_memutils_set_value(key->privatekey, sizeof(key->privatekey), 0xA5U);
		key->privatekeylen = sizeof(key->privatekey);
		qsc_x509_private_key_initialize(key);
		res = qsc_memutils_zeroed(key->privatekey, sizeof(key->privatekey)) && key->privatekeylen == 0U;
		qsc_memutils_secure_erase(key, sizeof(qsc_x509_private_key));
		qsc_memutils_alloc_free(key);
	}
	else
	{
		printf("Private-key container allocation failed\n");
	}

	return res;
}

/*!
 * \brief Execute fixed public-data and container postcondition tests.
 *
 * \return [int] EXIT_SUCCESS only when all named groups pass.
 */
int main(void)
{
	int status;
	size_t passed;

	status = EXIT_SUCCESS;
	passed = 0U;
	printf("QSA11 Additional fixed regression qualification\n");

	if (qsa11_base64_public_test() == true)
	{
		printf("QSA11 PASS QSA-11A-PUBLIC-BASE64-001 (64 fixtures)\n");
		++passed;
	}
	else
	{
		printf("QSA11 FAIL QSA-11A-PUBLIC-BASE64-001\n");
		status = EXIT_FAILURE;
	}

	if (qsa11_hex_public_test() == true)
	{
		printf("QSA11 PASS QSA-11A-PUBLIC-HEX-001 (64 fixtures)\n");
		++passed;
	}
	else
	{
		printf("QSA11 FAIL QSA-11A-PUBLIC-HEX-001\n");
		status = EXIT_FAILURE;
	}

	if (qsa11_private_key_initialize_test() == true)
	{
		printf("QSA11 PASS QSA-11B-INITIALIZE-001\n");
		++passed;
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-INITIALIZE-001\n");
		status = EXIT_FAILURE;
	}

	printf("QSA11 summary: %zu/3 passed\n", passed);

	return status;
}
