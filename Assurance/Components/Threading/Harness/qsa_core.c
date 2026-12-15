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

/*! \file qsa_core.c
 * \brief Initial public-fixture QSA-14A contract checks; no interactive input.
 */
#include "async.h"
#include "testutils.h"

/*! \brief Records the completion of one indexed task in its exclusively assigned slot.
 * \param context: [void*] Caller-owned array of at least eight size_t entries.
 * \param index: [size_t] Unique slot index, less than eight.
 * \details The array remains live through the join; each worker writes a distinct slot.
 */
static void qsa_record_task(void* context, size_t index)
{
	size_t* slots;

	slots = (size_t*)context;
	slots[index] = index + 1U;
}

/*! \brief Adds one to a shared counter using the documented atomic API.
 * \param context: [void*] Caller-owned volatile int32_t counter, live through all joins.
 * \param index: [size_t] Task index, not used.
 */
static void qsa_count_task(void* context, size_t index)
{
	volatile int32_t* counter;

	(void)index;
	counter = (volatile int32_t*)context;
	(void)qsc_async_atomic_int32_increment(counter);
}
/*! \brief Checks that all eight indexed tasks complete before return.
 * \return [bool] True when all checked public-fixture expectations hold.
 */
static bool qsa_parallel_completion_test(void)
{
	size_t slots[8U] = { 0U };
	size_t i;
	bool pass;

	pass = qsc_async_parallel_for(qsa_record_task, slots, 8U);

	for (i = 0U; i < 8U; ++i)
	{
		if (slots[i] != i + 1U)
		{
			pass = false;
		}
	}

	return pass;
}

/*! \brief Checks repeated synchronized increments and joined task completion.
 * \return [bool] True when all checked public-fixture expectations hold.
 */
static bool qsa_atomic_counter_test(void)
{
	volatile int32_t counter;
	size_t i;
	bool pass;

	counter = 0;
	pass = true;

	for (i = 0U; i < 16U; ++i)
	{
		if (!qsc_async_parallel_for(qsa_count_task, (void*)&counter, 8U))
		{
			pass = false;
		}
	}

	return pass && qsc_async_atomic_int32_load(&counter) == 128;
}

/*! \brief Runs each named contract check directly and reports a noninteractive summary.
 * \return [int] Zero when all checks pass, one otherwise.
 */
int main(void)
{
	int failed;

	failed = 0;
	qsctest_print_line("QSA-14A Threading: initial contract checks");

	if (qsa_parallel_completion_test())
	{
		qsctest_print_line("PASS QSA-14A-F01: parallel_completion");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14A-F01: parallel_completion; public-fixture contract mismatch");
		++failed;
	}

	if (qsa_atomic_counter_test())
	{
		qsctest_print_line("PASS QSA-14A-F02: atomic_counter");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14A-F02: atomic_counter; public-fixture contract mismatch");
		++failed;
	}

	if (failed == 0)
	{
		qsctest_print_line("QSA-14A: all initial contract checks passed");
	}
	else
	{
		qsctest_print_line("QSA-14A: one or more initial contract checks failed");
	}

	return (failed == 0) ? 0 : 1;
}
