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
#include "memutils.h"
#include "intutils.h"
#include <stdio.h>

/*! \brief Check disjoint byte copy, XOR, and clearing against byte-wise reference and guard bytes.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool memory_copy_bounds(void)
{
	uint8_t input[257U];
	uint8_t output[259U];
	size_t n;
	size_t i;

	for (i = 0U; i < sizeof(input); ++i)
	{
		input[i] = (uint8_t)(i * 37U + 11U);
	}

	for (n = 1U; n <= sizeof(input); ++n)
	{
		qsc_memutils_set_value(output, sizeof(output), 0xA5U);
		qsc_memutils_copy(output + 1U, input, n);

		if (output[0U] != 0xA5U || output[n + 1U] != 0xA5U)
		{
			printf("copy guards: length %zu\n", n);
			return false;
		}

		for (i = 0U; i < n; ++i)
		{
			if (output[i + 1U] != input[i])
			{
				printf("copy bytes: length %zu index %zu\n", n, i);
				return false;
			}
		}

		qsc_memutils_xor(output + 1U, input, n);

		for (i = 0U; i < n; ++i)
		{
			if (output[i + 1U] != 0U)
			{
				printf("xor bytes: length %zu index %zu\n", n, i);
				return false;
			}
		}

		qsc_memutils_set_value(output + 1U, n, 0x5AU);
		qsc_memutils_secure_erase(output + 1U, n);

		for (i = 0U; i < n; ++i)
		{
			if (output[i + 1U] != 0U)
			{
				printf("erase bytes: length %zu index %zu\n", n, i);
				return false;
			}
		}

		if (output[0U] != 0xA5U || output[n + 1U] != 0xA5U)
		{
			printf("erase guards: length %zu\n", n);
			return false;
		}
	}

	return true;
}

/*! \brief Compare 64-bit endian conversion against independent shifts and check rotations.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool integer_encoding(void)
{
	uint8_t be[8U];
	uint8_t le[8U];
	uint64_t x;
	size_t i;
	size_t j;

	for (i = 0U; i < 256U; ++i)
	{
		x = UINT64_C(0x0123456789ABCDEF) ^ ((uint64_t)i * UINT64_C(0x0101010101010101));
		qsc_intutils_be64to8(be, x);
		qsc_intutils_le64to8(le, x);

		for (j = 0U; j < 8U; ++j)
		{
			if (be[j] != (uint8_t)(x >> ((7U - j) * 8U)) || le[j] != (uint8_t)(x >> (j * 8U)))
			{
				printf("encoding: vector %zu byte %zu\n", i, j);
				return false;
			}
		}

		if (qsc_intutils_be8to64(be) != x || qsc_intutils_le8to64(le) != x)
		{
			printf("decoding: vector %zu\n", i);
			return false;
		}

		for (j = 1U; j < 64U; ++j)
		{
			if (qsc_intutils_rotl64(x, j) != ((x << j) | (x >> (64U - j))))
			{
				printf("rotation: vector %zu shift %zu\n", i, j);
				return false;
			}
		}
	}

	return true;
}

/*! \brief Exercise equality and conditional selection with a mismatch at every position.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool integer_verify_select(void)
{
	uint8_t a[65U] = { 0U };
	uint8_t b[65U] = { 0U };
	size_t i;
	size_t j;

	if (qsc_intutils_verify(a, b, sizeof(a)) != 0)
	{
		return false;
	}

	for (i = 0U; i < sizeof(a); ++i)
	{
		b[i] = 1U;

		if (qsc_intutils_verify(a, b, sizeof(a)) == 0)
		{
			printf("verify missed position %zu\n", i);
			return false;
		}

		qsc_intutils_cmov(a, b, sizeof(a), 0U);

		for (j = 0U; j < sizeof(a); ++j)
		{
			if (a[j] != 0U)
			{
				return false;
			}
		}

		qsc_intutils_cmov(a, b, sizeof(a), 1U);

		for (j = 0U; j < sizeof(a); ++j)
		{
			if (a[j] != b[j])
			{
				return false;
			}
		}

		a[i] = 0U;
		b[i] = 0U;
	}

	return true;
}

/*! \brief Validate zero allocation, aligned resize preservation, alignment and matching release.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool allocation_resize(void)
{
	uint8_t* p;
	uint8_t* r;
	size_t i;
	bool ok;

	p = qsc_memutils_calloc(32U, 2U);

	if (p == NULL)
	{
		return false;
	}

	ok = true;

	for (i = 0U; i < 64U; ++i)
	{
		if (p[i] != 0U)
		{
			ok = false;
		}
	}

	qsc_memutils_alloc_free(p);

	if (ok == false)
	{
		return false;
	}

	p = qsc_memutils_aligned_alloc(64, 64U);

	if (p == NULL)
	{
		return false;
	}

	qsc_memutils_set_value(p, 64U, 0x5AU);
	r = qsc_memutils_aligned_resize(p, 64U, 128U, 64);

	if (r == NULL)
	{
		qsc_memutils_aligned_free(p);
		return false;
	}

	ok = ((uintptr_t)r % 64U) == 0U;

	for (i = 0U; i < 64U; ++i)
	{
		if (r[i] != 0x5AU)
		{
			ok = false;
		}
	}

	qsc_memutils_aligned_free(r);
	return ok;
}

/*! \brief Run named tests sequentially in unattended mode.
 * \return Zero on success, nonzero if any named test fails.
 */
int main(void)
{
	int failures;

	failures = 0;
	puts("QSA-13A initial scoped qualification");

	if (memory_copy_bounds())
	{
		puts("[PASS] QSA-13A-memory_copy_bounds");
	}
	else
	{
		puts("[FAIL] QSA-13A-memory_copy_bounds");
		++failures;
	}

	if (integer_encoding())
	{
		puts("[PASS] QSA-13A-integer_encoding");
	}
	else
	{
		puts("[FAIL] QSA-13A-integer_encoding");
		++failures;
	}

	if (integer_verify_select())
	{
		puts("[PASS] QSA-13A-integer_verify_select");
	}
	else
	{
		puts("[FAIL] QSA-13A-integer_verify_select");
		++failures;
	}

	if (allocation_resize())
	{
		puts("[PASS] QSA-13A-allocation_resize");
	}
	else
	{
		puts("[FAIL] QSA-13A-allocation_resize");
		++failures;
	}

	printf("Summary: %d failures\n", failures);
	return failures == 0 ? 0 : 1;
}
