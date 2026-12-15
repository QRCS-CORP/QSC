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

/*! \file qualification.c
 * \brief Initial QSA-14A deterministic qualification targets; no production keys or external endpoints.
 */
#include "async.h"
#include "threadpool.h"
#include <stdio.h>

/*! \brief Increment a caller-owned atomic counter from one synthetic task.
 * \param state Pointer to a live volatile int32_t; borrowed until task completion.
 */
static void qsa_count_task(void* state)
{
	(void)qsc_async_atomic_int32_increment((volatile int32_t*)state);
}

/*! \brief Record one completed index in the shared atomic counter.
 * \param context Borrowed counter valid until the parallel call returns.
 * \param index Public task index; unused.
 */
static void qsa_parallel_task(void* context, size_t index)
{
	(void)index;
	qsa_count_task(context);
}

/*! \brief Parallel task completion and atomic count.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_parallel(void)
{
	volatile int32_t count = 0;
	size_t i;

	for (i = 0U; i < 8U; ++i)
	{
		if (!qsc_async_parallel_for(qsa_parallel_task, (void*)&count, 16U))
		{
			printf("FAIL parallel schedule %zu\n", i);
			return false;
		}
	}
	return qsc_async_atomic_int32_load(&count) == 128;
}

/*! \brief Worker submission, completion, reuse and destruction.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_worker(void)
{
	volatile int32_t count = 0;
	qsc_threadpool_worker_state* pool;
	size_t i;
	bool pass;

	pool = qsc_threadpool_worker_create(4U, 64U);
	if (pool == NULL)
	{
		puts("FAIL worker create");
		return false;
	}
	pass = true;
	for (i = 0U; i < 64U && pass; ++i)
	{
		pass = qsc_threadpool_worker_submit(pool, qsa_count_task, (void*)&count);
		if (!pass)
		{
			printf("FAIL submit %zu\n", i);
		}
	}
	qsc_threadpool_worker_wait(pool);
	pass = pass && qsc_async_atomic_int32_load(&count) == 64;
	if (pass)
	{
		pass = qsc_threadpool_worker_submit(pool, qsa_count_task, (void*)&count);
		qsc_threadpool_worker_wait(pool);
	}
	qsc_threadpool_worker_destroy(pool);
	return pass && qsc_async_atomic_int32_load(&count) == 65;
}

/*! \brief Run named qualification tests directly and report an aggregate exit status.
 * \return Zero only when every named test passes.
 */
int main(void)
{
	bool pass;

	pass = true;
	puts("QRCS QSA-14A initial qualification");
	if (qsa_parallel())
	{
		puts("PASS QSA-14A-PARALLEL: Parallel task completion and atomic count");
	}
	else
	{
		puts("FAIL QSA-14A-PARALLEL: Parallel task completion and atomic count");
		pass = false;
	}
	if (qsa_worker())
	{
		puts("PASS QSA-14A-WORKER: Worker submission, completion, reuse and destruction");
	}
	else
	{
		puts("FAIL QSA-14A-WORKER: Worker submission, completion, reuse and destruction");
		pass = false;
	}

	puts(pass ? "SUMMARY PASS" : "SUMMARY FAIL");
	return pass ? 0 : 1;
}
