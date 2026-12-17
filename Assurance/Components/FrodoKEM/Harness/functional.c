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

/*! \file functional.c
 * \brief QSA-07B functional conformance using the existing FrodoKEM KAT corpus.
 * \details Public deterministic fixture seeds only. Sequential, process-local tests.
 */
#include "frodo_kat.inc"
#include <time.h>

#if defined(QSA_EXPECT_AVX512) && !defined(QSC_FRODO_AVX512_ENABLED)
#	error Expected native FrodoKEM AVX-512 implementation
#endif
#if defined(QSA_EXPECT_AVX2) && (!defined(QSC_FRODO_AVX2_ENABLED) || defined(QSC_FRODO_AVX512_ENABLED))
#	error Expected native FrodoKEM AVX2 implementation
#endif
#if defined(QSA_EXPECT_NEON) && !defined(QSC_FRODO_NEON_ENABLED)
#	error Expected native FrodoKEM NEON implementation
#endif
#if defined(QSA_EXPECT_SCALAR) && (defined(QSC_FRODO_AVX2_ENABLED) || defined(QSC_FRODO_AVX512_ENABLED) || defined(QSC_FRODO_NEON_ENABLED))
#	error Expected native FrodoKEM scalar implementation
#endif

/* Exact published serialized sizes for salted SHAKE profiles. */
_Static_assert(QSC_FRODO640_PUBLICKEY_SIZE == 9616U && QSC_FRODO640_PRIVATEKEY_SIZE == 19888U && QSC_FRODO640_CIPHERTEXT_SIZE == 9752U && QSC_FRODO640_SHAREDSECRET_SIZE == 16U, "FrodoKEM-640 serialized sizes");
_Static_assert(QSC_FRODO976_PUBLICKEY_SIZE == 15632U && QSC_FRODO976_PRIVATEKEY_SIZE == 31296U && QSC_FRODO976_CIPHERTEXT_SIZE == 15792U && QSC_FRODO976_SHAREDSECRET_SIZE == 24U, "FrodoKEM-976 serialized sizes");
_Static_assert(QSC_FRODO1344_PUBLICKEY_SIZE == 21520U && QSC_FRODO1344_PRIVATEKEY_SIZE == 43088U && QSC_FRODO1344_CIPHERTEXT_SIZE == 21696U && QSC_FRODO1344_SHAREDSECRET_SIZE == 32U, "FrodoKEM-1344 serialized sizes");

/*! \brief Report one named test with elapsed process CPU time.
 * \param label: Borrowed stable test identifier.
 * \param status: Test result.
 * \param start: Starting process clock.
 * \return True only on success.
 */
static bool qsa_report(const char* label, bool status, clock_t start)
{
	printf("%s %s cpu_seconds=%.3f\n", status ? "PASS" : "FAIL", label, (double)(clock() - start) / CLOCKS_PER_SEC);
	return status;
}

/*! \brief Execute the native known-answer suite sequentially.
 * \return Zero if every applicable test passes.
 */
int main(void)
{
	bool status = true;
	clock_t start;

	printf("QRCS QSA-07B FrodoKEM-SHAKE functional conformance\n");
#if !defined(QSA_GENERIC_ONLY)
	start = clock();
	if (!qsa_report("QSA-FRODO-640-KAT-001", frodo_test_kat(&frodo640_profile, QSA_KAT_COUNT), start))
	{
		status = false;
	}
	start = clock();
	if (!qsa_report("QSA-FRODO-976-KAT-001", frodo_test_kat(&frodo976_profile, QSA_KAT_COUNT), start))
	{
		status = false;
	}
	start = clock();
	if (!qsa_report("QSA-FRODO-1344-KAT-001", frodo_test_kat(&frodo1344_profile, QSA_KAT_COUNT), start))
	{
		status = false;
	}
#endif
	printf("Configured generic profile: %s\n", QSC_FRODO_ALGNAME);
	start = clock();
	if (!qsa_report("QSA-FRODO-GENERIC-KAT-001", frodo_test_kat(&frodo_generic_profile, 1U), start))
	{
		status = false;
	}

	printf("SUMMARY %u failed\n", status ? 0U : 1U);
	return status ? 0 : 1;
}
