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
 * \brief Linux monotonic wall-time measurement of bounded SCB generation profiles.
 */
#include "scb.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/*! \brief Measure a public fixed-cost SCB workload; one warmup and nine samples.
 * \param seedlen: Public 32- or 64-byte seed profile.
 * \param cpu: Public CPU iterations, 1 or 2.
 * \param mem: Public memory MiB, 1 or 2.
 * \return True if all samples complete with positive wall time.
 */
static bool scb_performance(size_t seedlen, size_t cpu, size_t mem)
{
	const uint8_t seed[64U] = { 1U };
	uint8_t output[32U];
	qsc_scb_state ctx = { 0U };
	struct timespec before;
	struct timespec after;
	double elapsed;
	bool res;

	for (size_t i = 0U; i < 10U; ++i)
	{
		qsc_scb_initialize(&ctx, seed, seedlen, NULL, 0U, cpu, mem);
		if (clock_gettime(CLOCK_MONOTONIC, &before) != 0)
		{
			qsc_scb_dispose(&ctx);
			return false;
		}
		res = qsc_scb_generate(&ctx, output, sizeof(output));
		if (clock_gettime(CLOCK_MONOTONIC, &after) != 0)
		{
			qsc_scb_dispose(&ctx);
			return false;
		}
		qsc_scb_dispose(&ctx);
		elapsed = (double)(after.tv_sec-before.tv_sec) + (double)(after.tv_nsec-before.tv_nsec)/1.0e9;
		if (!res || elapsed <= 0.0)
		{
			return false;
		}
		if (i != 0U)
		{
			printf("QSA_PERF %zu %zu %zu %zu %.17g\n", seedlen, cpu, mem, i-1U, elapsed);
		}
	}
	return true;
}

/*! \brief Benchmark named public cost profiles, no test-dispatch loop.
 * \return Zero after all sample sets, nonzero otherwise.
 */
int main(void)
{
	if (!scb_performance(32U, 1U, 1U))
	{
		puts("[FAIL] QSA-SCB-PERF-001 256 1/1");
		return EXIT_FAILURE;
	}
	if (!scb_performance(32U, 2U, 1U))
	{
		puts("[FAIL] QSA-SCB-PERF-001 256 2/1");
		return EXIT_FAILURE;
	}
	if (!scb_performance(32U, 1U, 2U))
	{
		puts("[FAIL] QSA-SCB-PERF-001 256 1/2");
		return EXIT_FAILURE;
	}
	if (!scb_performance(64U, 1U, 1U))
	{
		puts("[FAIL] QSA-SCB-PERF-002 512 1/1");
		return EXIT_FAILURE;
	}
	if (!scb_performance(64U, 2U, 1U))
	{
		puts("[FAIL] QSA-SCB-PERF-002 512 2/1");
		return EXIT_FAILURE;
	}
	if (!scb_performance(64U, 1U, 2U))
	{
		puts("[FAIL] QSA-SCB-PERF-002 512 1/2");
		return EXIT_FAILURE;
	}
	puts("[PASS] QSA-SCB-PERF-001 SCB-256 bounded cost samples complete");
	puts("[PASS] QSA-SCB-PERF-002 SCB-512 bounded cost samples complete");
	return EXIT_SUCCESS;
}
