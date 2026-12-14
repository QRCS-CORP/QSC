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
 * \brief Initial public-fixture QSA-13B contract checks; no interactive input.
 */
#include "arrayutils.h"
#include "qsort.h"
#include "testutils.h"

/*! \brief Checks documented unsigned decimal limits and unchanged output on rejection.
 * \return [bool] True when all checked public-fixture expectations hold.
 */
static bool qsa_decimal_conversion_test(void)
{
	uint8_t v8;
	uint64_t v64;
	bool pass;

	v8 = 0U;
	v64 = 0U;
	pass = qsc_arrayutils_try_parse_uint8("255", 3U, &v8) && v8 == 255U;

	if (qsc_arrayutils_try_parse_uint8("256", 3U, &v8) || v8 != 255U)
	{
		pass = false;
	}

	if (!qsc_arrayutils_try_parse_uint64("18446744073709551615", 20U, &v64) || v64 != UINT64_MAX)
	{
		pass = false;
	}

	if (qsc_arrayutils_try_parse_uint64("18446744073709551616", 20U, &v64) || v64 != UINT64_MAX)
	{
		pass = false;
	}

	return pass;
}

/*! \brief Checks inclusive sorting with duplicate values and untouched outer elements.
 * \return [bool] True when all checked public-fixture expectations hold.
 */
static bool qsa_sort_subrange_test(void)
{
	int32_t data[9U] = { 777, 5, -7, 2, 2, 0, 8, -1, -777 };
	const int32_t expected[9U] = { 777, -7, -1, 0, 2, 2, 5, 8, -777 };
	size_t i;
	bool pass;

	pass = true;
	qsc_qsort_sort_i32(data, 1, 7);

	for (i = 0U; i < 9U; ++i)
	{
		if (data[i] != expected[i])
		{
			pass = false;
		}
	}

	return pass;
}

/*! \brief Runs each named contract check directly and reports a noninteractive summary.
 * \return [int] Zero when all checks pass, one otherwise.
 */
int main(void)
{
	int failed;

	failed = 0;
	qsctest_print_line("QSA-13B SystemUtilities: initial contract checks");

	if (qsa_decimal_conversion_test())
	{
		qsctest_print_line("PASS QSA-13B-F01: decimal_conversion");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13B-F01: decimal_conversion; public-fixture contract mismatch");
		++failed;
	}

	if (qsa_sort_subrange_test())
	{
		qsctest_print_line("PASS QSA-13B-F02: sort_subrange");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13B-F02: sort_subrange; public-fixture contract mismatch");
		++failed;
	}

	if (failed == 0)
	{
		qsctest_print_line("QSA-13B: all initial contract checks passed");
	}
	else
	{
		qsctest_print_line("QSA-13B: one or more initial contract checks failed");
	}

	return (failed == 0) ? 0 : 1;
}
