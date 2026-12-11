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

/** \file rcs_performance.c
 * \brief Public-fixture initialization and authenticated encryption benchmark.
 * \details Linux monotonic clock, five repetitions; no secret production data.
 */
#include "rcs.h"
#include <stdio.h>
#include <time.h>
#include <string.h>

/** \def QSA_BENCH_BYTES
 * \brief Public record size.
 */
#define QSA_BENCH_BYTES 65536U

/** \def QSA_BENCH_COUNT
 * \brief Number of fixed-size authenticated records in a sample.
 */
#define QSA_BENCH_COUNT 64U

/** \brief Convert monotonic clock readings to elapsed seconds.
 * \param a: Borrowed start time.
 * \param b: Borrowed end time.
 * \return Elapsed seconds.
 */
static double elapsed(const struct timespec* a, const struct timespec* b)
{
	return (double)(b->tv_sec - a->tv_sec) + (double)(b->tv_nsec - a->tv_nsec) / 1.0e9;
}

/** \brief Benchmark the selected profile using synthetic keys and disjoint counters.
 * \param keylen: Public key size in bytes.
 * \return True if every operation and measurement completes.
 */
static bool benchmark(size_t keylen)
{
	uint8_t key[64U] = { 0U };
	uint8_t nonce[32U] = { 0U };
	static uint8_t input[QSA_BENCH_BYTES] = { 0U };
	static uint8_t output[QSA_BENCH_BYTES + 64U];
	qsc_rcs_state ctx = { 0U };
	qsc_rcs_keyparams kp = { .key = key, .keylen = keylen, .nonce = nonce };
	struct timespec start;
	struct timespec finish;
	double seconds;
	bool res = true;

	for (size_t i = 0U; i < 5U && res; ++i)
	{
		if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
		{
			return false;
		}

		for (size_t j = 0U; j < 1000U; ++j)
		{
			qsc_rcs_initialize(&ctx, &kp, true);
			qsc_rcs_dispose(&ctx);
		}

		if (clock_gettime(CLOCK_MONOTONIC, &finish) != 0)
		{
			return false;
		}

		seconds = elapsed(&start, &finish);
		if (seconds <= 0.0)
		{
			return false;
		}

		printf("QSA_PERF %zu initialize %zu 1000 %.9f\n", keylen, i, seconds);
		/* Unique public sample key; within the sample, the context advances
		 * its counter and authentication chain for every record. */
		key[0U] = (uint8_t)(i + 1U);
		qsc_rcs_initialize(&ctx, &kp, true);

		if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
		{
			qsc_rcs_dispose(&ctx);
			return false;
		}

		for (size_t j = 0U; j < QSA_BENCH_COUNT; ++j)
		{
			if (!qsc_rcs_transform(&ctx, output, input, sizeof(input)))
			{
				res = false;
				break;
			}
		}

		if (clock_gettime(CLOCK_MONOTONIC, &finish) != 0)
		{
			res = false;
		}

		qsc_rcs_dispose(&ctx);
		if (!res)
		{
			return false;
		}

		seconds = elapsed(&start, &finish);
		if (seconds <= 0.0)
		{
			return false;
		}

		printf("QSA_PERF %zu encrypt %zu %zu %.9f\n", keylen, i, (size_t)QSA_BENCH_BYTES * QSA_BENCH_COUNT, seconds);
	}

	return res;
}

/** \brief Run RCS-256 and RCS-512 performance targets directly.
 * \return Zero only when both complete.
 */
int main(void)
{
	bool a;
	bool b;

	a = benchmark(32U);
	printf("[%s] QSA-RCS-PERF-001 RCS256 public benchmark\n", a ? "PASS" : "FAIL");
	b = benchmark(64U);
	printf("[%s] QSA-RCS-PERF-002 RCS512 public benchmark\n", b ? "PASS" : "FAIL");
	return a && b ? 0 : 1;
}
