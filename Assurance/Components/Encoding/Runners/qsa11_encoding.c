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

#include "encoding_test.h"
#include "encoding_reference_test.h"
#include "memutils.h"
#include "oid.h"
#include <stdio.h>
#include <stdlib.h>

#if defined(QSCTEST_OPENSSL_ENABLED)
#	include "encoding_openssl_test.h"
#endif

/*!
 * \brief Check round-trip consistency of every published OID registry entry.
 *
 * \return [bool] true if all public entries agree with their decoded registry identity.
 */
static bool qsa11_oid_registry_test(void)
{
	const qsc_oid_entry* entry;
	const qsc_oid_entry* lookup;
	const uint8_t* encoded;
	qsc_asn1_oid oid;
	size_t count;
	size_t i;
	size_t length;
	bool status;

	count = qsc_oid_registry_count();
	status = (count != 0U);

	for (i = 0U; i < count && status == true; ++i)
	{
		entry = qsc_oid_registry_at(i);
		status = (entry != NULL);

		if (status == true)
		{
			lookup = qsc_oid_get_entry(entry->id);
			status = (lookup != NULL && lookup->id == entry->id);
		}

		if (status == true)
		{
			status = qsc_oid_to_asn1(entry->id, &oid);
		}

		if (status == true)
		{
			status = (qsc_oid_identify(&oid) == entry->id && qsc_oid_equals_id(&oid, entry->id) == true);
		}

		if (status == true)
		{
			encoded = NULL;
			length = 0U;
			status = qsc_oid_get_encoded(entry->id, &encoded, &length);

			if (status == true)
			{
				status = (encoded != NULL && length == entry->length && length != 0U);
			}

			if (status == true)
			{
				status = qsc_memutils_are_equal(encoded, entry->data, length);
			}
		}

		if (status == true)
		{
			status = (qsc_oid_get_dotted(entry->id) != NULL && qsc_oid_get_name(entry->id) != NULL && qsc_oid_get_name_from_oid(&oid) != NULL);
		}
	}

	if (status == true)
	{
		printf("QSA11 OID COUNT %zu\n", count);
	}

	return status;
}

/*!
 * \brief Execute the named Encoding, ASN.1 and OID regression groups sequentially.
 *
 * \return [int] EXIT_SUCCESS when every group passes, otherwise EXIT_FAILURE.
 */
int main(void)
{
	int status;

	status = EXIT_SUCCESS;
	printf("QSA11 Encoding, ASN.1 and OID\n");

	if (qsctest_encoding_base64() == true)
	{
		printf("QSA11 PASS QSA-11A-BASE64-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11A-BASE64-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_encoding_ber() == true)
	{
		printf("QSA11 PASS QSA-11A-BER-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11A-BER-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_encoding_der() == true)
	{
		printf("QSA11 PASS QSA-11A-DER-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11A-DER-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_encoding_hex() == true)
	{
		printf("QSA11 PASS QSA-11A-HEX-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11A-HEX-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_encoding_pem() == true)
	{
		printf("QSA11 PASS QSA-11A-PEM-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11A-PEM-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_encoding_reference_run() == true)
	{
		printf("QSA11 PASS QSA-11A-REFERENCE-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11A-REFERENCE-001\n");
		status = EXIT_FAILURE;
	}

	if (qsa11_oid_registry_test() == true)
	{
		printf("QSA11 PASS QSA-11A-OID-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11A-OID-001\n");
		status = EXIT_FAILURE;
	}

#if defined(QSCTEST_OPENSSL_ENABLED)
	if (qsctest_encoding_openssl_run() == true)
	{
		printf("QSA11 PASS QSA-11A-OPENSSL-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11A-OPENSSL-001\n");
		status = EXIT_FAILURE;
	}

#endif

	if (status == EXIT_SUCCESS)
	{
		printf("QSA11 SUMMARY PASS\n");
	}
	else
	{
		printf("QSA11 SUMMARY FAIL\n");
	}

	return status;
}
