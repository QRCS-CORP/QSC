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

/** \file rcs_thread.c
 * \brief POSIX independent-context concurrency and serial equivalence qualification.
 * \details Only synthetic public fixtures are used. Each worker owns its context
 * and output; the main thread reads results only after joining the worker.
 */
#include "rcs.h"
#include "memutils.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** \def QSA_WORKERS
 * \brief Number of independent worker threads.
 */
#define QSA_WORKERS 4U

/** \def QSA_ITERATIONS
 * \brief Number of transactions per worker.
 */
#define QSA_ITERATIONS 128U

/** \struct qsa_worker
 * \brief Per-worker storage, owned by the caller until all joins complete.
 */
typedef struct
{
	size_t id;                  /*!< Public worker identifier. */
	size_t keylen;              /*!< Public key length in bytes. */
	uint8_t expected[321U];     /*!< Serial expected ciphertext and tag. */
	bool passed;                /*!< Worker result; read after join. */
} qsa_worker;

/** \brief Perform one deterministic synthetic transaction.
 * \param id: Public worker identifier.
 * \param keylen: Public key length in bytes.
 * \param output: Writable 257 + keylen bytes.
 * \return True on successful authenticated encryption.
 */
static bool transaction(size_t id, size_t keylen, uint8_t* output)
{
	uint8_t key[64U] = { 0U };
	uint8_t nonce[32U] = { 0U };
	uint8_t msg[257U];
	qsc_rcs_state ctx = { 0U };
	qsc_rcs_keyparams kp = { .key = key, .keylen = keylen, .nonce = nonce };
	bool res;

	key[0U] = (uint8_t)id;
	nonce[0U] = (uint8_t)id;

	for (size_t i = 0U; i < sizeof(msg); ++i)
	{
		msg[i] = (uint8_t)(i + id);
	}

	qsc_rcs_initialize(&ctx, &kp, true);
	res = qsc_rcs_transform(&ctx, output, msg, sizeof(msg));
	qsc_rcs_dispose(&ctx);
	return res;
}

/** \brief Execute independent worker transactions against a serial fixture.
 * \param arg: Borrowed qsa_worker storage; exclusive to this worker during execution.
 * \return NULL after recording the result.
 */
static void* worker(void* arg)
{
	qsa_worker* w = (qsa_worker*)arg;
	uint8_t output[321U];

	w->passed = true;

	for (size_t i = 0U; i < QSA_ITERATIONS; ++i)
	{
		if (!transaction(w->id, w->keylen, output) ||
			memcmp(output, w->expected, 257U + w->keylen) != 0)
		{
			w->passed = false;
			break;
		}
	}

	return NULL;
}

/** \brief Compare concurrent independent contexts with serial references.
 * \param keylen: Public key length in bytes.
 * \return True when every worker completes and matches.
 */
static bool concurrent_test(size_t keylen)
{
	qsa_worker jobs[QSA_WORKERS] = { 0U };
	pthread_t threads[QSA_WORKERS];
	size_t count = 0U;
	bool res = true;

	for (size_t i = 0U; i < QSA_WORKERS; ++i)
	{
		jobs[i].id = i + 1U;
		jobs[i].keylen = keylen;

		if (!transaction(jobs[i].id, keylen, jobs[i].expected))
		{
			return false;
		}
	}

	for (size_t i = 0U; i < QSA_WORKERS; ++i)
	{
		if (pthread_create(&threads[i], NULL, worker, &jobs[i]) != 0)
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
			/* Do not return stack storage while a worker could still access it. */
			abort();
		}

		if (!jobs[i].passed)
		{
			printf("Worker %zu mismatch\n", i);
			res = false;
		}
	}

	return res && count == QSA_WORKERS;
}

/** \brief Qualify concurrent RCS-256 contexts. \return True on success. */
static bool concurrency256_test(void)
{
	return concurrent_test(32U);
}

/** \brief Qualify concurrent RCS-512 contexts. \return True on success. */
static bool concurrency512_test(void)
{
	return concurrent_test(64U);
}

/** \brief Run both named tests directly. \return Zero only if both pass. */
int main(void)
{
	bool a;
	bool b;

	a = concurrency256_test();
	printf("[%s] QSA-RCS-THREAD-001 RCS256 independent contexts\n", a ? "PASS" : "FAIL");
	b = concurrency512_test();
	printf("[%s] QSA-RCS-THREAD-002 RCS512 independent contexts\n", b ? "PASS" : "FAIL");
	printf("Summary: %s\n", a && b ? "PASS" : "FAIL");
	return a && b ? 0 : 1;
}
