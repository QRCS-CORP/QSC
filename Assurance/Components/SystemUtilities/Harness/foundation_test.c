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
#include "arrayutils.h"
#include "qsort.h"
#include "list.h"
#include "queue.h"
#include <stdio.h>

/*! \brief Check all uint8 decimal values and failure atomicity for invalid and overflowing strings.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool decimal_bounds(void)
{
	char buf[8U];
	uint8_t value;
	size_t i;
	int len;

	for (i = 0U; i < 256U; ++i)
	{
		len = snprintf(buf, sizeof(buf), "%u", (unsigned int)i);
		value = 0U;

		if (len <= 0 || qsc_arrayutils_try_parse_uint8(buf, (size_t)len, &value) == false || value != (uint8_t)i)
		{
			printf("decimal vector %zu\n", i);
			return false;
		}
	}

	value = 37U;

	if (qsc_arrayutils_try_parse_uint8("256", 3U, &value) || value != 37U)
	{
		return false;
	}

	return qsc_arrayutils_try_parse_uint8("1x", 2U, &value) == false && value == 37U;
}

/*! \brief Compare integer sorting against independent insertion sort for deterministic public arrays.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool sort_model(void)
{
	int32_t a[129U];
	int32_t b[129U];
	int32_t x;
	size_t n;
	size_t i;
	size_t j;

	for (n = 1U; n <= 129U; ++n)
	{
		for (i = 0U; i < n; ++i)
		{
			a[i] = (int32_t)((i * 43U + n * 17U) % 31U) - 15;
			b[i] = a[i];
		}

		for (i = 1U; i < n; ++i)
		{
			x = b[i];
			j = i;

			while (j > 0U && b[j - 1U] > x)
			{
				b[j] = b[j - 1U];
				--j;
			}

			b[j] = x;
		}

		qsc_qsort_sort_i32(a, 0, (int32_t)n - 1);

		for (i = 0U; i < n; ++i)
		{
			if (a[i] != b[i])
			{
				printf("sort length %zu index %zu\n", n, i);
				return false;
			}
		}
	}

	return true;
}

/*! \brief Check public list item order and count across insertion and removal.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool list_selftest(void)
{
	qsc_list_state ctx = { 0 };
	uint8_t a[4U] = { 1U, 2U, 3U, 4U };
	uint8_t b[4U] = { 5U, 6U, 7U, 8U };
	uint8_t out[4U] = { 0U };
	bool ok;

	qsc_list_initialize(&ctx, sizeof(a));
	qsc_list_add(&ctx, a);
	qsc_list_add(&ctx, b);
	ok = qsc_list_count(&ctx) == 2U;

	if (ok)
	{
		qsc_list_remove(&ctx, 0U);
		ok = qsc_list_count(&ctx) == 1U;

		if (ok)
		{
			qsc_list_copy(&ctx, 0U, out);
			ok = out[0U] == 5U && out[1U] == 6U && out[2U] == 7U && out[3U] == 8U;
		}
	}

	qsc_list_dispose(&ctx);
	return ok;
}

/*! \brief Check bounded queue capacity, FIFO ordering and zero-tag handling.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool queue_selftest(void)
{
	qsc_queue_state ctx = { 0 };
	const uint8_t a[4U] = { 1U, 2U, 3U, 4U };
	const uint8_t b[4U] = { 5U, 6U, 7U, 8U };
	uint8_t out[4U] = { 0U };
	uint64_t tag;
	bool ok;

	qsc_queue_initialize(&ctx, 2U, sizeof(a));
	ok = qsc_queue_try_push(&ctx, a, sizeof(a), 0U);

	if (ok)
	{
		ok = qsc_queue_try_push(&ctx, b, sizeof(b), 7U);
	}

	if (ok)
	{
		ok = qsc_queue_try_push(&ctx, a, sizeof(a), 9U) == false;
	}

	if (ok)
	{
		ok = qsc_queue_try_pop(&ctx, out, sizeof(out), &tag) && tag == 0U && out[0U] == 1U && out[3U] == 4U;
	}

	if (ok)
	{
		ok = qsc_queue_try_pop(&ctx, out, sizeof(out), &tag) && tag == 7U && out[0U] == 5U && out[3U] == 8U;
	}

	if (ok)
	{
		ok = qsc_queue_try_pop(&ctx, out, sizeof(out), &tag) == false;
	}

	qsc_queue_dispose(&ctx);
	return ok;
}

/*! \brief Run named tests sequentially in unattended mode.
 * \return Zero on success, nonzero if any named test fails.
 */
int main(void)
{
	int failures;

	failures = 0;
	puts("QSA-13B initial scoped qualification");

	if (decimal_bounds())
	{
		puts("[PASS] QSA-13B-decimal_bounds");
	}
	else
	{
		puts("[FAIL] QSA-13B-decimal_bounds");
		++failures;
	}

	if (sort_model())
	{
		puts("[PASS] QSA-13B-sort_model");
	}
	else
	{
		puts("[FAIL] QSA-13B-sort_model");
		++failures;
	}

	if (list_selftest())
	{
		puts("[PASS] QSA-13B-list_selftest");
	}
	else
	{
		puts("[FAIL] QSA-13B-list_selftest");
		++failures;
	}

	if (queue_selftest())
	{
		puts("[PASS] QSA-13B-queue_selftest");
	}
	else
	{
		puts("[FAIL] QSA-13B-queue_selftest");
		++failures;
	}

	printf("Summary: %d failures\n", failures);
	return failures == 0 ? 0 : 1;
}
