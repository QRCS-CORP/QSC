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
 * \brief Native Linux fixed-fixture throughput measurements for QSA-16.
 * \details Synthetic repeatable data only; no cross-host speedup inference.
 */
#include "chacha.h"
#include "poly1305.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/*! \brief Observable result byte used outside the measured interval. */
static volatile uint8_t result_sink;

/*! \brief Read monotonic wall time.
 * \return Time in seconds; abort on unavailable clock.
 */
static double now(void)
{
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t) != 0)
	{
		abort();
	}
	return (double)t.tv_sec + (double)t.tv_nsec * 1.0e-9;
}

/*! \brief Measure an operation using synthetic fixed public lengths.
 * \param mode: Public operation, 0 stream, 1 MAC, 2 AEAD.
 * \param length: Public input length between 1 and 8320 bytes.
 * \param iterations: Positive operation count.
 * \return Measured elapsed seconds; abort on unexpected transform failure.
 */
static double measure(unsigned int mode, size_t length, size_t iterations)
{
	uint8_t key[32U] = { 0U };
	uint8_t nonce[12U] = { 0U };
	static const uint8_t input[8320U] = { 0U };
	uint8_t output[8336U];
	qsc_chacha_keyparams kp = { key, sizeof(key), nonce };
	qsc_chacha_state stream;
	qsc_chacha_poly1305_state aead;
	const double start = now();

	for (size_t i = 0U; i < iterations; ++i)
	{
		if (mode == 0U)
		{
			qsc_chacha_initialize(&stream, &kp);
			if (!qsc_chacha_transform_checked(&stream, output, input, length))
			{
				abort();
			}
			qsc_chacha_dispose(&stream);
		}
		else if (mode == 1U)
		{
			qsc_poly1305_compute(output, input, length, key);
		}
		else
		{
			qsc_chacha_poly1305_initialize(&aead, &kp);
			if (!qsc_chacha_poly1305_encrypt_checked(&aead, output, input, length))
			{
				abort();
			}
		}
		result_sink ^= output[0U];
	}
	return now() - start;
}

/*! \brief Emit nine measured samples after one warm-up run.
 * \param name: Stable test ID.
 * \param mode: Public operation selector.
 * \param length: Public message byte count.
 */
static void report(const char* name, unsigned int mode, size_t length)
{
	const size_t iterations = 2048U;
	(void)measure(mode, length, 64U);
	for (size_t i = 0U; i < 9U; ++i)
	{
		const double elapsed = measure(mode, length, iterations);
		if (elapsed <= 0.0)
		{
			abort();
		}
		printf("QSA_PERF %s %zu %zu %zu %.9f\n", name, length, iterations, i, elapsed);
	}
}

/*! \brief Run the six named workload profiles, each directly invoked.
 * \return Zero after completion.
 */
int main(void)
{
	report("QSA-CHACHA-PERF-001", 0U, 64U);
	report("QSA-CHACHA-PERF-001", 0U, 8320U);
	report("QSA-POLY1305-PERF-001", 1U, 64U);
	report("QSA-POLY1305-PERF-001", 1U, 8320U);
	report("QSA-AEAD-PERF-001", 2U, 64U);
	report("QSA-AEAD-PERF-001", 2U, 8320U);
	return EXIT_SUCCESS;
}
