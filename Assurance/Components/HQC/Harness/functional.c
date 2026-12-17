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

#include "hqc_test.h"
#include "hqc.h"
#include <stdio.h>

/*! \file functional.c
 * \brief Unattended QSA-17B driver of the existing HQC regression suite.
 */

#if defined(QSA_EXPECT_AVX2) && (!defined(QSC_SYSTEM_HAS_AVX2) || !defined(QSC_SYSTEM_HAS_PCLMUL))
#	error "AVX2 and PCLMUL profile must activate the optimized HQC implementation."
#endif
#if defined(QSA_EXPECT_AVX512) && (!defined(QSC_SYSTEM_HAS_AVX512) || !defined(QSC_SYSTEM_HAS_AVX2) || !defined(QSC_SYSTEM_HAS_PCLMUL))
#	error "AVX512 host profile must activate the optimized HQC implementation."
#endif
#if defined(QSA_EXPECT_SCALAR) && defined(QSC_SYSTEM_HAS_AVX2) && defined(QSC_SYSTEM_HAS_PCLMUL)
#	error "Scalar profile must activate the reference HQC implementation."
#endif
#if defined(QSA_EXPECT_ARM64) && !defined(QSC_SYSTEM_HAS_ARM_NEON)
#	error "ARM64 host profile requires ARM NEON support in QSC configuration."
#endif

/*! \brief Run each existing HQC test explicitly without interactive input.
 * \return Zero if every named test succeeds; otherwise one.
 * \note Single-threaded driver; test functions own their test buffers.
 */
int main(void)
{
	unsigned int failures;

	failures = 0U;
	printf("QSA-17B HQC native conformance | %s | %u operations per generic test\n", QSC_HQC_ALGNAME, (unsigned int)QSCTEST_HQC_TEST_COUNT);

	if (qsctest_hqc_kat_test() == true)
	{
		printf("PASS QSA-HQC-GENERIC-KAT-001 QSC-local seeded regression\n");
	}
	else
	{
		printf("FAIL QSA-HQC-GENERIC-KAT-001 QSC-local seeded regression\n");
		++failures;
	}

	if (qsctest_hqc_operations_test() == true)
	{
		printf("PASS QSA-HQC-GENERIC-FUNC-001 key generation, encapsulation and decapsulation\n");
	}
	else
	{
		printf("FAIL QSA-HQC-GENERIC-FUNC-001 key generation, encapsulation and decapsulation\n");
		++failures;
	}

	if (qsctest_hqc1_parameter_test() == true)
	{
		printf("PASS QSA-HQC-1-FUNC-001 explicit HQC-1 API regression\n");
	}
	else
	{
		printf("FAIL QSA-HQC-1-FUNC-001 explicit HQC-1 API regression\n");
		++failures;
	}

	if (qsctest_hqc3_parameter_test() == true)
	{
		printf("PASS QSA-HQC-3-FUNC-001 explicit HQC-3 API regression\n");
	}
	else
	{
		printf("FAIL QSA-HQC-3-FUNC-001 explicit HQC-3 API regression\n");
		++failures;
	}

	if (qsctest_hqc5_parameter_test() == true)
	{
		printf("PASS QSA-HQC-5-FUNC-001 explicit HQC-5 API regression\n");
	}
	else
	{
		printf("FAIL QSA-HQC-5-FUNC-001 explicit HQC-5 API regression\n");
		++failures;
	}

	if (qsctest_hqc_privatekey_integrity() == true)
	{
		printf("PASS QSA-HQC-GENERIC-FUNC-002 private-key integrity regression\n");
	}
	else
	{
		printf("FAIL QSA-HQC-GENERIC-FUNC-002 private-key integrity regression\n");
		++failures;
	}

	if (qsctest_hqc_publickey_integrity() == true)
	{
		printf("PASS QSA-HQC-GENERIC-FUNC-003 public-key integrity regression\n");
	}
	else
	{
		printf("FAIL QSA-HQC-GENERIC-FUNC-003 public-key integrity regression\n");
		++failures;
	}

	if (qsctest_hqc_ciphertext_integrity() == true)
	{
		printf("PASS QSA-HQC-GENERIC-FUNC-004 ciphertext rejection regression\n");
	}
	else
	{
		printf("FAIL QSA-HQC-GENERIC-FUNC-004 ciphertext rejection regression\n");
		++failures;
	}

	printf("SUMMARY %u failed\n", failures);

	return (failures == 0U) ? 0 : 1;
}
