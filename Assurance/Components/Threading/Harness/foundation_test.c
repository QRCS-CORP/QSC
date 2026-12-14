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

/*! \file foundation_test.c
 * \brief Initial scoped qualification tests using public synthetic fixtures.
 */
#include "async.h"
#include "threadpool.h"
#include <stdio.h>

/*! \brief Set the caller-owned result at a distinct index.
 * \param context: Caller-owned array of 64 size_t elements; retained through join.
 * \param index: Unique index in [0, 63]; concurrent calls address distinct elements.
 */
static void indexed_task(void* context, size_t index)
{
	size_t* result;

	result = (size_t*)context;
	result[index] = index + 1U;
}

/*! \brief Increment a shared caller-owned counter through the QSC atomic API.
 * \param state: Caller-owned volatile int32_t retained until pool destruction.
 */
static void count_task(void* state)
{
	(void)qsc_async_atomic_int32_increment((volatile int32_t*)state);
}
/*! \brief Check indexed callbacks complete and publish their distinct results before return.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool parallel_completion(void)
{
	size_t result[64U] = { 0U };
	size_t i;

	if (qsc_async_parallel_for(indexed_task, result, 64U) == false)
	{
		return false;
	}

	for (i = 0U; i < 64U; ++i)
	{
		if (result[i] != i + 1U)
		{
			printf("callback index %zu\n", i);
			return false;
		}
	}

	return true;
}

/*! \brief Repeat worker creation, accepted task accounting, wait and destruction.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool pool_completion(void)
{
	qsc_threadpool_worker_state* pool;
	volatile int32_t count;
	size_t round;
	size_t i;
	bool ok;

	for (round = 0U; round < 20U; ++round)
	{
		count = 0;
		pool = qsc_threadpool_worker_create(4U, 64U);

		if (pool == NULL)
		{
			return false;
		}

		ok = true;

		for (i = 0U; i < 64U; ++i)
		{
			if (qsc_threadpool_worker_submit(pool, count_task, (void*)&count) == false)
			{
				ok = false;
				break;
			}
		}

		qsc_threadpool_worker_wait(pool);
		qsc_threadpool_worker_destroy(pool);

		if (ok == false || qsc_async_atomic_int32_load(&count) != 64)
		{
			printf("worker round %zu count %d\n", round, (int)count);
			return false;
		}
	}

	return true;
}

/*! \brief Run named tests sequentially in unattended mode.
 * \return Zero on success, nonzero if any named test fails.
 */
int main(void)
{
	int failures;

	failures = 0;
	puts("QSA-14A initial scoped qualification");

	if (parallel_completion())
	{
		puts("[PASS] QSA-14A-parallel_completion");
	}
	else
	{
		puts("[FAIL] QSA-14A-parallel_completion");
		++failures;
	}

	if (pool_completion())
	{
		puts("[PASS] QSA-14A-pool_completion");
	}
	else
	{
		puts("[FAIL] QSA-14A-pool_completion");
		++failures;
	}

	printf("Summary: %d failures\n", failures);
	return failures == 0 ? 0 : 1;
}
