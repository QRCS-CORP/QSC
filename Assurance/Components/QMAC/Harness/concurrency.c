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

/*! \file concurrency.c
 * \brief Linux independent-context QMAC ThreadSanitizer workload.
 */
#include "qmac.h"
#include "memutils.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

/*! \struct qmac_worker
 * \brief One thread's isolated public fixture and output record.
 */
typedef struct
{
	uint8_t seed[64U]; /*!< Public seed bytes. */
	uint8_t output[32U]; /*!< Worker-owned output. */
	bool success; /*!< Worker result; read only after join. */
} qmac_worker; /*!< Worker record type for independent contexts. */

/*! \brief Execute one independent bounded MAC transaction.
 * \param arg: Borrowed pointer to exclusive worker storage.
 * \return NULL after storing the result.
 */
static void* qmac_thread_work(void* arg)
{
	qmac_worker* worker = (qmac_worker*)arg;
	uint8_t nonce[32U] = { 1U };
	uint8_t message[65U] = { 3U };
	qsc_qmac_state ctx = { 0U };
	qsc_qmac_keyparams kp = { 0U };
	kp.key = worker->seed;
	kp.keylen = 32U;
	kp.nonce = nonce;
	kp.noncelen = sizeof(nonce);
	qsc_qmac_initialize(&ctx, &kp);
	worker->success = ctx.initialized;
	qsc_qmac_update(&ctx, message, sizeof(message));
	qsc_qmac_finalize(&ctx, worker->output);
	worker->success = worker->success && !ctx.initialized;
	return NULL;
}

/*! \brief Compare independent concurrent contexts against serial transactions.
 * \return True if every joined transaction agrees with its serial counterpart.
 */
static bool qmac_concurrency(void)
{
	qmac_worker workers[4U] = { 0U };
	pthread_t threads[4U];
	size_t count;
	bool res = true;
	for (size_t n = 0U; n < 4U && res; ++n)
	{
		count = 0U;
		for (size_t i = 0U; i < 4U; ++i)
		{
			workers[i].seed[0U] = (uint8_t)(4U*n+i);
			if (pthread_create(&threads[i], NULL, qmac_thread_work, &workers[i]) != 0)
			{
				res = false;
				break;
			}
			++count;
		}
		for (size_t i = 0U; i < count; ++i)
		{
			if (pthread_join(threads[i], NULL) != 0)
			{
				abort();
			}
		}
		for (size_t i = 0U; i < count; ++i)
		{
			qmac_worker serial = { 0U };
			qsc_memutils_copy(serial.seed, workers[i].seed, sizeof(serial.seed));
			qmac_thread_work(&serial);
			res = res && serial.success && workers[i].success && qsc_memutils_are_equal(serial.output, workers[i].output, sizeof(serial.output));
		}
	}
	return res;
}

/*! \brief Named independent-context concurrency test driver.
 * \return Zero on success, nonzero on failure.
 */
int main(void)
{
	if (qmac_concurrency())
	{
		puts("[PASS] QSA-QMAC-THREAD-001 16 independent concurrent transactions");
		return EXIT_SUCCESS;
	}
	else
	{
		puts("[FAIL] QSA-QMAC-THREAD-001 Thread launch or serial/concurrent agreement failed");
		return EXIT_FAILURE;
	}
}
