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

/*! \file performance.c
 * \brief CPU-clock measurements of public deterministic ML-DSA operations.
 */
#include "dilithium.h"
#include "intutils.h"
#include "memutils.h"
#include <stdio.h>
#include <time.h>

/*! \brief Report one completed fixed-count measurement.
 * \param parameter Parameter identifier.
 * \param operation Operation name.
 * \param start CPU-clock start.
 * \param end CPU-clock end.
 * \return True for a valid elapsed clock.
 */
static bool measurement(unsigned int parameter, const char* operation, clock_t start, clock_t end)
{
	bool res;

	res = start != (clock_t)-1 && end != (clock_t)-1 && end > start;

	if (res == true)
	{
		printf("PERF %u %s 128 %.6f\n", parameter, operation, (double)(end - start) * 1000000.0 / (128.0 * (double)CLOCKS_PER_SEC));
	}

	return res;
}

/*! \brief Measure ML-DSA-44 key generation, signing and verification.
 * \return True on successful operations, recovery and valid clock samples.
 */
static bool mldsa44_performance(void)
{
	uint8_t seed[32U] = { 0U };
	uint8_t msg[64U] = { 0U };
	uint8_t pk[QSC_DILITHIUM44_PUBLICKEY_SIZE];
	uint8_t sk[QSC_DILITHIUM44_PRIVATEKEY_SIZE];
	uint8_t sm[QSC_DILITHIUM44_SIGNATURE_SIZE + sizeof(msg)];
	uint8_t output[sizeof(msg)];
	size_t smlen;
	size_t outlen;
	clock_t start;
	clock_t end;
	bool res;

	qsc_dilithium44_seeded_generate_keypair(pk, sk, seed);
	res = qsc_dilithium44_sign(sm, &smlen, msg, sizeof(msg), sk, NULL);
	start = clock();

	for (size_t i = 0U; i < 128U; ++i)
	{
		seed[0U] = (uint8_t)i;
		qsc_dilithium44_seeded_generate_keypair(pk, sk, seed);
	}

	end = clock();
	res = measurement(44U, "keygen", start, end) && res;
	start = clock();

	for (size_t i = 0U; i < 128U && res; ++i)
	{
		msg[0U] = (uint8_t)i;
		res = qsc_dilithium44_sign(sm, &smlen, msg, sizeof(msg), sk, NULL);
	}

	end = clock();
	res = measurement(44U, "sign", start, end) && res;
	start = clock();

	for (size_t i = 0U; i < 128U && res; ++i)
	{
		res = qsc_dilithium44_verify(output, &outlen, sm, smlen, pk);
	}

	end = clock();
	res = measurement(44U, "verify", start, end) && res;
	res = res && outlen == sizeof(msg) && qsc_intutils_are_equal8(output, msg, sizeof(msg));
	qsc_memutils_secure_erase(sk, sizeof(sk));

	printf("%s QSA-MLDSA-44-PERF-001 384\n", res ? "PASS" : "FAIL");

	return res;
}

/*! \brief Measure ML-DSA-65 key generation, signing and verification.
 * \return True on successful operations, recovery and valid clock samples.
 */
static bool mldsa65_performance(void)
{
	uint8_t seed[32U] = { 0U };
	uint8_t msg[64U] = { 0U };
	uint8_t pk[QSC_DILITHIUM65_PUBLICKEY_SIZE];
	uint8_t sk[QSC_DILITHIUM65_PRIVATEKEY_SIZE];
	uint8_t sm[QSC_DILITHIUM65_SIGNATURE_SIZE + sizeof(msg)];
	uint8_t output[sizeof(msg)];
	size_t smlen;
	size_t outlen;
	clock_t start;
	clock_t end;
	bool res;

	qsc_dilithium65_seeded_generate_keypair(pk, sk, seed);
	res = qsc_dilithium65_sign(sm, &smlen, msg, sizeof(msg), sk, NULL);
	start = clock();

	for (size_t i = 0U; i < 128U; ++i)
	{
		seed[0U] = (uint8_t)i;
		qsc_dilithium65_seeded_generate_keypair(pk, sk, seed);
	}

	end = clock();
	res = measurement(65U, "keygen", start, end) && res;
	start = clock();

	for (size_t i = 0U; i < 128U && res; ++i)
	{
		msg[0U] = (uint8_t)i;
		res = qsc_dilithium65_sign(sm, &smlen, msg, sizeof(msg), sk, NULL);
	}

	end = clock();
	res = measurement(65U, "sign", start, end) && res;
	start = clock();

	for (size_t i = 0U; i < 128U && res; ++i)
	{
		res = qsc_dilithium65_verify(output, &outlen, sm, smlen, pk);
	}

	end = clock();
	res = measurement(65U, "verify", start, end) && res;
	res = res && outlen == sizeof(msg) && qsc_intutils_are_equal8(output, msg, sizeof(msg));
	qsc_memutils_secure_erase(sk, sizeof(sk));

	printf("%s QSA-MLDSA-65-PERF-001 384\n", res ? "PASS" : "FAIL");

	return res;
}

/*! \brief Measure ML-DSA-87 key generation, signing and verification.
 * \return True on successful operations, recovery and valid clock samples.
 */
static bool mldsa87_performance(void)
{
	uint8_t seed[32U] = { 0U };
	uint8_t msg[64U] = { 0U };
	uint8_t pk[QSC_DILITHIUM87_PUBLICKEY_SIZE];
	uint8_t sk[QSC_DILITHIUM87_PRIVATEKEY_SIZE];
	uint8_t sm[QSC_DILITHIUM87_SIGNATURE_SIZE + sizeof(msg)];
	uint8_t output[sizeof(msg)];
	size_t smlen;
	size_t outlen;
	clock_t start;
	clock_t end;
	bool res;

	qsc_dilithium87_seeded_generate_keypair(pk, sk, seed);
	res = qsc_dilithium87_sign(sm, &smlen, msg, sizeof(msg), sk, NULL);
	start = clock();

	for (size_t i = 0U; i < 128U; ++i)
	{
		seed[0U] = (uint8_t)i;
		qsc_dilithium87_seeded_generate_keypair(pk, sk, seed);
	}

	end = clock();
	res = measurement(87U, "keygen", start, end) && res;
	start = clock();

	for (size_t i = 0U; i < 128U && res; ++i)
	{
		msg[0U] = (uint8_t)i;
		res = qsc_dilithium87_sign(sm, &smlen, msg, sizeof(msg), sk, NULL);
	}

	end = clock();
	res = measurement(87U, "sign", start, end) && res;
	start = clock();

	for (size_t i = 0U; i < 128U && res; ++i)
	{
		res = qsc_dilithium87_verify(output, &outlen, sm, smlen, pk);
	}

	end = clock();
	res = measurement(87U, "verify", start, end) && res;
	res = res && outlen == sizeof(msg) && qsc_intutils_are_equal8(output, msg, sizeof(msg));
	qsc_memutils_secure_erase(sk, sizeof(sk));

	printf("%s QSA-MLDSA-87-PERF-001 384\n", res ? "PASS" : "FAIL");

	return res;
}

/*! \brief Execute independent performance groups sequentially.
 * \return Zero on successful qualification.
 */
int main(void)
{
	bool res;

	puts("QRCS QSA-08A ML-DSA Performance Qualification");
	res = mldsa44_performance();
	res = mldsa65_performance() && res;
	res = mldsa87_performance() && res;

	return res ? 0 : 1;
}
