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
 * \brief Independent-context concurrency qualification on POSIX hosts.
 */
#include "chacha.h"
#include "memutils.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

/*! \brief Independent worker fixture and result; parent reads only after join. */
typedef struct
{
	uint8_t key[32U]; /*!< Public fixture key. */
	uint8_t nonce[12U]; /*!< Public fixture nonce. */
	uint8_t expected[273U]; /*!< Serial expected AEAD record. */
	bool passed; /*!< Worker-owned result until successful join. */
} qsa16_worker; /*!< Worker data type. */

/*! \brief Compute a record using a fresh context.
 * \param w: Borrowed fixture; not modified.
 * \param output: Writable 273-byte output buffer.
 * \return True on successful local synthetic record computation.
 */
static bool make_record(qsa16_worker* w, uint8_t* output)
{
	static const uint8_t msg[257U] = { 0U };
	qsc_chacha_poly1305_state ctx;
	qsc_chacha_keyparams kp = { w->key, sizeof(w->key), w->nonce };
	bool res;

	qsc_chacha_poly1305_initialize(&ctx, &kp);
	res = qsc_chacha_poly1305_encrypt_checked(&ctx, output, msg, sizeof(msg));
	qsc_chacha_poly1305_dispose(&ctx);
	return res;
}

/*! \brief Execute repeated operations on thread-private storage.
 * \param arg: Borrowed exclusive worker object until join.
 * \return NULL; result stored in worker object.
 */
static void* worker_run(void* arg)
{
	qsa16_worker* w = (qsa16_worker*)arg;
	uint8_t out[273U];
	w->passed = true;
	for (size_t i = 0U; i < 256U && w->passed; ++i)
	{
		w->passed = make_record(w, out) && qsc_memutils_are_equal(out, w->expected, sizeof(out));
	}
	return NULL;
}

/*! \brief Compare four independent workers against their serial reference.
 * \return True after all four threads finish 256 matching records each.
 */
static bool concurrency_test(void)
{
	qsa16_worker workers[4U] = { 0U };
	pthread_t threads[4U];
	size_t created = 0U;
	bool res = true;

	for (size_t i = 0U; i < 4U && res; ++i)
	{
		workers[i].key[0U] = (uint8_t)i;
		workers[i].nonce[0U] = (uint8_t)i;
		res = make_record(&workers[i], workers[i].expected);
	}
	for (size_t i = 0U; i < 4U && res; ++i)
	{
		res = pthread_create(&threads[i], NULL, worker_run, &workers[i]) == 0;
		if (res)
		{
			++created;
		}
	}
	for (size_t i = 0U; i < created; ++i)
	{
		if (pthread_join(threads[i], NULL) != 0)
		{
			/* Cannot safely release worker storage when join fails. */
			abort();
		}
		res = res && workers[i].passed;
	}
	return res && created == 4U;
}

/*! \brief Run the named concurrency qualification without interactive input.
 * \return Zero on success; nonzero on failure.
 */
int main(void)
{
	if (concurrency_test())
	{
		printf("[PASS] QSA-AEAD-THREAD-001 1024 independent-context records matched serial reference\n");
		return EXIT_SUCCESS;
	}
	fprintf(stderr, "[FAIL] QSA-AEAD-THREAD-001 worker creation or record agreement failed\n");
	return EXIT_FAILURE;
}
