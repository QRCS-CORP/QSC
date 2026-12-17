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

#include "memutils.h"
#include "x509pkcs12.h"
#include <stdio.h>
#include <stdlib.h>

/*!
 * \brief Check explicit erasure of a fixed synthetic buffer.
 *
 * \return [bool] True if the initialized buffer is nonzero before erasure
 * and zero afterward. No private key material is used.
 */
static bool qsa11_secure_erase_test(void)
{
	uint8_t buffer[64U];
	bool res;

	qsc_memutils_set_value(buffer, sizeof(buffer), 0xA5U);
	res = (qsc_memutils_zeroed(buffer, sizeof(buffer)) == false);
	qsc_memutils_secure_erase(buffer, sizeof(buffer));
	res = res && qsc_memutils_zeroed(buffer, sizeof(buffer));

	return res;
}

/*!
 * \brief Check explicit cleanup of a synthetic, initialized PKCS #12 bundle.
 *
 * \return [bool] True when key storage and lifecycle metadata are cleared.
 * False indicates an allocation or postcondition failure. The bundle is
 * allocated and released locally; no real private key is used.
 */
static bool qsa11_pkcs12_clear_test(void)
{
	qsc_x509_pkcs12_bundle* bundle;
	bool res;

	res = false;
	bundle = (qsc_x509_pkcs12_bundle*)qsc_memutils_malloc(sizeof(qsc_x509_pkcs12_bundle));

	if (bundle != NULL)
	{
		qsc_x509_pkcs12_initialize(bundle);
		qsc_memutils_set_value(bundle->privatekey.privatekey, sizeof(bundle->privatekey.privatekey), 0xA5U);
		bundle->privatekey.privatekeylen = sizeof(bundle->privatekey.privatekey);
		bundle->hasprivatekey = true;
		res = (qsc_memutils_zeroed(&bundle->privatekey, sizeof(bundle->privatekey)) == false);
		qsc_x509_pkcs12_clear(bundle);
		res = res && qsc_memutils_zeroed(&bundle->privatekey, sizeof(bundle->privatekey));
		res = res && (bundle->hasprivatekey == false) && (bundle->certificatecount == 0U);
		qsc_memutils_secure_erase(bundle, sizeof(qsc_x509_pkcs12_bundle));
		qsc_memutils_alloc_free(bundle);
	}
	else
	{
		printf("QSA11 PKCS #12 bundle allocation failed\n");
	}

	return res;
}

/*!
 * \brief Execute fixed synthetic secret-storage cleanup checks sequentially.
 *
 * \return [int] EXIT_SUCCESS if both postcondition checks pass;
 * otherwise EXIT_FAILURE. No interactive input is required.
 */
int main(void)
{
	int status;
	size_t passed;

	status = EXIT_SUCCESS;
	passed = 0U;
	printf("QSA11 X.509 synthetic storage cleanup qualification\n");

	if (qsa11_secure_erase_test() == true)
	{
		printf("QSA11 PASS QSA-11B-ERASE-001\n");
		++passed;
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-ERASE-001: explicit buffer erasure postcondition\n");
		status = EXIT_FAILURE;
	}

	if (qsa11_pkcs12_clear_test() == true)
	{
		printf("QSA11 PASS QSA-11B-CLEANUP-001\n");
		++passed;
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-CLEANUP-001: bundle cleanup postcondition\n");
		status = EXIT_FAILURE;
	}

	printf("QSA11 summary: %zu/2 passed\n", passed);

	return status;
}
