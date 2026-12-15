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

/*! \file supplemental.c
 * \brief QSA-14A supplemental public-fixture contracts.
 */
#include "async.h"
#include "event.h"
#include <stdio.h>
#include "testutils.h"

/*! \brief Harmless event callback used only to verify registration identity.
 * \param count Number of variadic arguments, ignored by this fixture.
 */
static void qsa_event_callback(size_t count, ...)
{
	(void)count;
}

/*! \brief Register and retrieve a distinct listener within a live event registry.
 * \param context Caller-owned event state; retained through the joined parallel operation.
 * \param index Unique public task index.
 */
static void qsa_event_task(void* context, size_t index)
{
	event_state* state;
	char name[QSC_EVENT_NAME_SIZE] = { 0 };

	state = (event_state*)context;
	if (snprintf(name, sizeof(name), "qsa-%zu", index) > 0)
	{
		(void)qsc_event_register(state, name, qsa_event_callback);
	}
}
/*! \brief Event registration, duplicate rejection, lookup, clear and disposal.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned resources; no interactive input.
 */
static bool qsa_event_lifecycle_test(void)
{
	event_state ctx = { 0 };
	const char name[QSC_EVENT_NAME_SIZE] = "fixture";
	bool pass;

	qsc_event_initialize(&ctx);
	pass = ctx.initialized;
	if (pass)
	{
		pass = qsc_event_register(&ctx, name, qsa_event_callback) == 0;
		pass = pass && qsc_event_register(&ctx, name, qsa_event_callback) != 0;
		pass = pass && qsc_event_listener_name_exists(&ctx, name);
		pass = pass && qsc_event_get_callback(&ctx, name) == qsa_event_callback;
		qsc_event_clear_listener(&ctx, name);
		pass = pass && !qsc_event_listener_name_exists(&ctx, name) && qsc_event_get_callback(&ctx, name) == NULL;
	}
	qsc_event_dispose(&ctx);
	return pass && !ctx.initialized;
}

/*! \brief Joined concurrent registration with distinct names and orderly cleanup.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned resources; no interactive input.
 */
static bool qsa_event_concurrency_test(void)
{
	event_state ctx = { 0 };
	char name[QSC_EVENT_NAME_SIZE] = { 0 };
	size_t i;
	bool pass;

	qsc_event_initialize(&ctx);
	pass = ctx.initialized;
	if (pass)
	{
		pass = qsc_async_parallel_for(qsa_event_task, &ctx, 32U);
		for (i = 0U; i < 32U; ++i)
		{
			(void)snprintf(name, sizeof(name), "qsa-%zu", i);
			if (qsc_event_get_callback(&ctx, name) != qsa_event_callback)
			{
				printf("missing listener %zu\n", i);
				pass = false;
			}
			qsc_event_clear_listener(&ctx, name);
		}
		pass = pass && ctx.lcount == 0U;
	}
	qsc_event_dispose(&ctx);
	return pass;
}

/*! \brief Mutex creation, lock, unlock and destruction.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned resources; no interactive input.
 */
static bool qsa_mutex_lifecycle_test(void)
{
	qsc_mutex mtx;

	mtx = qsc_async_mutex_create();
	if (mtx == NULL)
	{
		return false;
	}
	qsc_async_mutex_lock(mtx);
	qsc_async_mutex_unlock(mtx);
	return qsc_async_mutex_destroy(mtx);
}

/*! \brief Run named supplemental checks directly, without an interactive prompt.
 * \return Zero when all checks pass, one otherwise.
 */
int main(void)
{
	int failures;

	failures = 0;
	qsctest_print_line("QSA-14A supplemental qualification");

	if (qsa_event_lifecycle_test())
	{
		qsctest_print_line("PASS QSA-14A-S01: Event registration, duplicate rejection, lookup, clear and disposal");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14A-S01: Event registration, duplicate rejection, lookup, clear and disposal");
		++failures;
	}

	if (qsa_event_concurrency_test())
	{
		qsctest_print_line("PASS QSA-14A-S02: Joined concurrent registration with distinct names and orderly cleanup");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14A-S02: Joined concurrent registration with distinct names and orderly cleanup");
		++failures;
	}

	if (qsa_mutex_lifecycle_test())
	{
		qsctest_print_line("PASS QSA-14A-S03: Mutex creation, lock, unlock and destruction");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14A-S03: Mutex creation, lock, unlock and destruction");
		++failures;
	}

	printf("Summary: %d failures\n", failures);
	return failures == 0 ? 0 : 1;
}
