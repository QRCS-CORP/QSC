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
 * \brief Bounded monotonic wall-clock QMAC measurements on Linux.
 */
#include "qmac.h"
#include "intutils.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/*! \brief Public synthetic message storage, not modified by the MAC. */
static const uint8_t message[65536U] = { 3U };
/*! \brief Observable result sink. */
static volatile uint8_t sink;

/*! \brief Time 128 complete MAC transactions, nine retained samples.
 * \param length: Public message length, at most 65536 bytes.
 * \param profile: Public fixture identifier encoded in nonce.
 * \return True on successful positive-duration samples.
 */
static bool performance(size_t length, uint64_t profile)
{
	uint8_t key[32U] = { 1U };
	uint8_t nonce[32U] = { 0U };
	uint8_t tag[32U];
	qsc_qmac_keyparams kp = { 0U };
	struct timespec before;
	struct timespec after;
	double elapsed;
	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
	kp.noncelen = sizeof(nonce);
	qsc_intutils_le64to8(nonce, profile);
	for (size_t i = 0U; i < 10U; ++i)
	{
		if (clock_gettime(CLOCK_MONOTONIC, &before) != 0)
		{
			return false;
		}
		for (size_t j = 0U; j < 128U; ++j)
		{
			qsc_intutils_le64to8(nonce + 8U, i * 128U + j);
			qsc_qmac_compute(tag, &kp, message, length);
			sink ^= tag[0U];
		}
		if (clock_gettime(CLOCK_MONOTONIC, &after) != 0)
		{
			return false;
		}
		elapsed = (double)(after.tv_sec - before.tv_sec) + (double)(after.tv_nsec - before.tv_nsec) / 1.0e9;
		if (elapsed <= 0.0)
		{
			return false;
		}
		if (i != 0U)
		{
			printf("QSA_PERF %zu %zu %.17g\n", length, i - 1U, elapsed);
		}
	}
	return true;
}

/*! \brief Invoke the public benchmark workloads directly.
 * \return Zero after all samples complete, otherwise nonzero.
 */
int main(void)
{
	if (!performance(32U, 1U))
	{
		puts("[FAIL] QSA-QMAC-PERF-001 32-byte workload");
		return EXIT_FAILURE;
	}
	if (!performance(1024U, 2U))
	{
		puts("[FAIL] QSA-QMAC-PERF-002 1024-byte workload");
		return EXIT_FAILURE;
	}
	if (!performance(65536U, 3U))
	{
		puts("[FAIL] QSA-QMAC-PERF-003 65536-byte workload");
		return EXIT_FAILURE;
	}
	puts("[PASS] QSA-QMAC-PERF-001 32-byte samples");
	puts("[PASS] QSA-QMAC-PERF-002 1024-byte samples");
	puts("[PASS] QSA-QMAC-PERF-003 65536-byte samples");
	return EXIT_SUCCESS;
}
