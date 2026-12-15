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
 * \brief QSA-13A supplemental public-fixture contracts.
 */
#include "donna128.h"
#include "transpose.h"
#include "cpuidex.h"
#include "intutils.h"
#include "memutils.h"
#include <stdio.h>
#include "testutils.h"

/*! \brief Wide integer carry, borrow, multiplication, and all supported shifts.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned state; no shared mutable resources between tests.
 */
static bool qsa_wide_arithmetic_test(void)
{
	uint128 a = { 0U, UINT64_MAX };
	uint128 b = { 0U, 1U };
	uint128 r;
	size_t i;
	bool pass;

	r = qsc_donna128_add(&a, &b);
	pass = r.high == 1U && r.low == 0U;
	r = qsc_donna128_subtract(&r, &b);
	pass = pass && r.high == 0U && r.low == UINT64_MAX;
	r = qsc_donna128_multiply(&a, UINT64_MAX);
	pass = pass && r.high == UINT64_MAX - 1U && r.low == 1U;

	for (i = 0U; i < 128U; ++i)
	{
		r = qsc_donna128_shift_left(&b, i);
		if (i < 64U)
		{
			pass = pass && r.high == 0U && r.low == (UINT64_C(1) << i);
		}
		else
		{
			pass = pass && r.low == 0U && r.high == (UINT64_C(1) << (i - 64U));
		}
		r = qsc_donna128_shift_right(&r, i);
		pass = pass && r.high == 0U && r.low == 1U;
		if (!pass)
		{
			printf("wide arithmetic mismatch at shift %zu\n", i);
			break;
		}
	}
	return pass;
}

/*! \brief Partial native words, independent byte order and scalar conversion.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned state; no shared mutable resources between tests.
 */
static bool qsa_transpose_test(void)
{
	const uint8_t input[7U] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U };
	uint8_t output[9U] = { 0U };
	uint32_t words[3U] = { 0U, 0U, UINT32_MAX };
	size_t i;
	bool pass;

	output[0U] = 0xA5U;
	output[8U] = 0xA5U;
	qsc_transpose_bytes_to_native(words, input, sizeof(input));
	pass = words[0U] == UINT32_C(0x04050607) && words[1U] == UINT32_C(0x00010203) && words[2U] == UINT32_MAX;
	qsc_transpose_native_to_bytes(output + 1U, words, sizeof(input));
	for (i = 0U; i < sizeof(input); ++i)
	{
		pass = pass && output[i + 1U] == input[i];
	}
	pass = pass && output[0U] == 0xA5U && output[8U] == 0xA5U;
	qsc_transpose_string_to_scalar(words, "123456789", 2U);
	return pass && words[0U] == UINT32_C(0x23456789) && words[1U] == 1U && words[2U] == UINT32_MAX;
}

/*! \brief Repeated cached CPU feature queries.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned state; no shared mutable resources between tests.
 */
static bool qsa_cpu_snapshot_test(void)
{
	qsc_cpuidex_cpu_features a = { 0 };
	qsc_cpuidex_cpu_features b = { 0 };

	if (!qsc_cpuidex_features_set_cached(&a) || !qsc_cpuidex_features_set_cached(&b))
	{
		puts("CPU snapshot unavailable");
		return false;
	}
	return a.aesni == b.aesni && a.avx2 == b.avx2 && a.avx512f == b.avx512f && a.neon == b.neon && a.cpus == b.cpus && a.cores == b.cores;
}

/*! \brief Fixed-length verification, every differing position and conditional selection.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned state; no shared mutable resources between tests.
 */
static bool qsa_compare_selection_test(void)
{
	uint8_t a[64U] = { 0U };
	uint8_t b[64U] = { 0U };
	uint8_t c[64U] = { 0U };
	size_t i;
	size_t j;
	bool pass;

	qsc_memutils_set_value(a, sizeof(a), 0x5AU);
	qsc_memutils_copy(b, a, sizeof(a));
	pass = qsc_intutils_verify(a, b, sizeof(a)) == 0 && qsc_memutils_are_equal_512(a, b);
	for (i = 0U; i < sizeof(a); ++i)
	{
		b[i] ^= 1U;
		pass = pass && qsc_intutils_verify(a, b, sizeof(a)) != 0 && !qsc_memutils_are_equal_512(a, b);
		b[i] ^= 1U;
		if (!pass)
		{
			printf("comparison mismatch at byte %zu\n", i);
			break;
		}
	}
	qsc_intutils_cmov(c, a, sizeof(c), 0U);
	for (j = 0U; j < sizeof(c); ++j)
	{
		pass = pass && c[j] == 0U;
	}
	qsc_intutils_cmov(c, a, sizeof(c), 1U);
	for (j = 0U; j < sizeof(c); ++j)
	{
		pass = pass && c[j] == 0x5AU;
	}
	return pass;
}

/*! \brief Run named supplemental checks directly, without an interactive prompt.
 * \return Zero when all checks pass, one otherwise.
 */
int main(void)
{
	int failures;

	failures = 0;
	qsctest_print_line("QSA-13A supplemental qualification");

	if (qsa_wide_arithmetic_test())
	{
		qsctest_print_line("PASS QSA-13A-S01: Wide integer carry, borrow, multiplication, and all supported shifts");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13A-S01: Wide integer carry, borrow, multiplication, and all supported shifts");
		++failures;
	}

	if (qsa_transpose_test())
	{
		qsctest_print_line("PASS QSA-13A-S02: Partial native words, independent byte order and scalar conversion");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13A-S02: Partial native words, independent byte order and scalar conversion");
		++failures;
	}

	if (qsa_cpu_snapshot_test())
	{
		qsctest_print_line("PASS QSA-13A-S03: Repeated cached CPU feature queries");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13A-S03: Repeated cached CPU feature queries");
		++failures;
	}

	if (qsa_compare_selection_test())
	{
		qsctest_print_line("PASS QSA-13A-S04: Fixed-length verification, every differing position and conditional selection");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13A-S04: Fixed-length verification, every differing position and conditional selection");
		++failures;
	}

	printf("Summary: %d failures\n", failures);
	return failures == 0 ? 0 : 1;
}
