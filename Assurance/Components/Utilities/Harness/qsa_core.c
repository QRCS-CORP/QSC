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
 * \brief Initial public-fixture QSA-13A contract checks; no interactive input.
 */
#include "memutils.h"
#include "intutils.h"
#include "testutils.h"

/*! \brief Checks copy and overlapping move against a public byte model.
 * \return [bool] True when all checked public-fixture expectations hold.
 */
static bool qsa_memory_copy_move_test(void)
{
	uint8_t a[132U] = { 0U };
	uint8_t b[132U] = { 0U };
	size_t i;
	size_t n;
	bool pass;

	pass = true;

	for (n = 1U; n <= 128U; ++n)
	{
		for (i = 0U; i < sizeof(a); ++i)
		{
			a[i] = (uint8_t)i;
			b[i] = 0xA5U;
		}

		qsc_memutils_copy(b + 1U, a + 1U, n);

		for (i = 0U; i < sizeof(b); ++i)
		{
			if (b[i] != ((i >= 1U && i <= n) ? (uint8_t)i : 0xA5U))
			{
				pass = false;
			}
		}

		qsc_memutils_move(a + 2U, a + 1U, n);

		for (i = 0U; i < sizeof(a); ++i)
		{
			if (a[i] != ((i >= 2U && i <= n + 1U) ? (uint8_t)(i - 1U) : (uint8_t)i))
			{
				pass = false;
			}
		}
	}

	return pass;
}

/*! \brief Checks clear and secure erase against public bytes, including adjacent guards.
 * \return [bool] True when all checked public-fixture expectations hold.
 */
static bool qsa_memory_clear_test(void)
{
	uint8_t a[130U];
	size_t i;
	bool pass;

	pass = true;

	for (i = 0U; i < sizeof(a); ++i)
	{
		a[i] = 0xA5U;
	}

	qsc_memutils_clear(a + 1U, 64U);
	qsc_memutils_secure_erase(a + 65U, 64U);

	for (i = 0U; i < sizeof(a); ++i)
	{
		if (a[i] != ((i == 0U || i == 129U) ? 0xA5U : 0U))
		{
			pass = false;
		}
	}

	return pass;
}

/*! \brief Checks 64-bit byte order against fixed independent expected bytes.
 * \return [bool] True when all checked public-fixture expectations hold.
 */
static bool qsa_integer_endian_test(void)
{
	const uint8_t be[8U] = { 1U, 35U, 69U, 103U, 137U, 171U, 205U, 239U };
	const uint8_t le[8U] = { 239U, 205U, 171U, 137U, 103U, 69U, 35U, 1U };
	uint8_t out[8U] = { 0U };
	uint64_t value;
	size_t i;
	bool pass;

	value = UINT64_C(0x0123456789ABCDEF);
	pass = qsc_intutils_be8to64(be) == value && qsc_intutils_le8to64(le) == value;
	qsc_intutils_be64to8(out, value);

	for (i = 0U; i < sizeof(out); ++i)
	{
		if (out[i] != be[i])
		{
			pass = false;
		}
	}

	qsc_intutils_le64to8(out, value);

	for (i = 0U; i < sizeof(out); ++i)
	{
		if (out[i] != le[i])
		{
			pass = false;
		}
	}

	return pass;
}

/*! \brief Checks public calloc initialization and matching deallocation.
 * \return [bool] True when all checked public-fixture expectations hold.
 */
static bool qsa_allocation_test(void)
{
	uint8_t* data;
	size_t i;
	bool pass;

	data = (uint8_t*)qsc_memutils_calloc(32U, 4U);
	pass = data != NULL;

	if (data != NULL)
	{
		for (i = 0U; i < 128U; ++i)
		{
			if (data[i] != 0U)
			{
				pass = false;
			}
		}

		qsc_memutils_alloc_free(data);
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
	qsctest_print_line("QSA-13A Utilities: initial contract checks");

	if (qsa_memory_copy_move_test())
	{
		qsctest_print_line("PASS QSA-13A-F01: memory_copy_move");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13A-F01: memory_copy_move; public-fixture contract mismatch");
		++failed;
	}

	if (qsa_memory_clear_test())
	{
		qsctest_print_line("PASS QSA-13A-F02: memory_clear");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13A-F02: memory_clear; public-fixture contract mismatch");
		++failed;
	}

	if (qsa_integer_endian_test())
	{
		qsctest_print_line("PASS QSA-13A-F03: integer_endian");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13A-F03: integer_endian; public-fixture contract mismatch");
		++failed;
	}

	if (qsa_allocation_test())
	{
		qsctest_print_line("PASS QSA-13A-F04: allocation");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13A-F04: allocation; public-fixture contract mismatch");
		++failed;
	}

	if (failed == 0)
	{
		qsctest_print_line("QSA-13A: all initial contract checks passed");
	}
	else
	{
		qsctest_print_line("QSA-13A: one or more initial contract checks failed");
	}

	return (failed == 0) ? 0 : 1;
}
