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

/*! \file contract.c
 * \brief Bounded C-model contracts using actual QSC production utilities.
 * \details Symbolic byte arrays, valid storage, lengths 1 through 8.
 * CBMC entry points are invoked separately; no unrestricted proof is implied.
 */
#include "memutils.h"
#include "intutils.h"
#include "donna128.h"
#include <assert.h>

/*! \brief CBMC nondeterministic public fixture byte.
 * \return Arbitrary 8-bit value supplied by the verifier.
 */
extern uint8_t nondet_uint8_t(void);

/*! \brief CBMC nondeterministic public fixture word.
 * \return Arbitrary 64-bit value supplied by the verifier.
 */
extern uint64_t nondet_uint64_t(void);

/*! \brief CBMC nondeterministic public fixture length.
 * \return Arbitrary size_t supplied by the verifier.
 */
extern size_t nondet_size_t(void);

/*! \brief Deliberately false property; verifier qualification control. */
void qsa_cbmc_positive(void)
{
	uint8_t x;

	x = nondet_uint8_t();
	__CPROVER_assert(x == 0U, "positive control must fail");
}

/*! \brief Identity property; verifier qualification control. */
void qsa_cbmc_negative(void)
{
	uint8_t x;
	uint8_t y;

	x = nondet_uint8_t();
	y = x;
	__CPROVER_assert(x == y, "negative control identity");
}

/*! \brief Copy, bounded guards, clear and erasure with arbitrary fixture bytes. */
void qsa_cbmc_copy_clear(void)
{
	uint8_t source[8U];
	uint8_t output[10U];
	uint8_t original[10U];
	size_t length;
	size_t i;

	length = nondet_size_t();
	__CPROVER_assume(length >= 1U && length <= 8U);

	for (i = 0U; i < 8U; ++i)
	{
		source[i] = nondet_uint8_t();
	}
	for (i = 0U; i < 10U; ++i)
	{
		original[i] = nondet_uint8_t();
		output[i] = original[i];
	}
	qsc_memutils_copy(output + 1U, source, length);
	for (i = 0U; i < 10U; ++i)
	{
		if (i >= 1U && i <= length)
		{
			__CPROVER_assert(output[i] == source[i - 1U], "copy bytes");
		}
		else
		{
			__CPROVER_assert(output[i] == original[i], "copy guards");
		}
	}
	qsc_memutils_secure_erase(output + 1U, length);
	for (i = 0U; i < 10U; ++i)
	{
		if (i >= 1U && i <= length)
		{
			__CPROVER_assert(output[i] == 0U, "erase bytes");
		}
		else
		{
			__CPROVER_assert(output[i] == original[i], "erase guards");
		}
	}
}

/*! \brief Overlapping rightward move with original-buffer reference. */
void qsa_cbmc_move(void)
{
	uint8_t original[10U];
	uint8_t data[10U];
	size_t length;
	size_t i;

	length = nondet_size_t();
	__CPROVER_assume(length >= 1U && length <= 8U);
	for (i = 0U; i < 10U; ++i)
	{
		original[i] = nondet_uint8_t();
		data[i] = original[i];
	}
	qsc_memutils_move(data + 2U, data + 1U, length);
	for (i = 0U; i < 10U; ++i)
	{
		if (i >= 2U && i <= length + 1U)
		{
			__CPROVER_assert(data[i] == original[i - 1U], "overlap reference");
		}
		else
		{
			__CPROVER_assert(data[i] == original[i], "overlap guards");
		}
	}
}

/*! \brief Bounded arbitrary byte equality and 0/1 conditional selection. */
void qsa_cbmc_compare_select(void)
{
	uint8_t a[8U];
	uint8_t b[8U];
	uint8_t original[8U];
	uint8_t cond;
	size_t length;
	size_t i;
	bool equal;

	length = nondet_size_t();
	__CPROVER_assume(length >= 1U && length <= 8U);
	cond = nondet_uint8_t();
	__CPROVER_assume(cond <= 1U);
	equal = true;
	for (i = 0U; i < 8U; ++i)
	{
		a[i] = nondet_uint8_t();
		b[i] = nondet_uint8_t();
		original[i] = b[i];
		if (i < length && a[i] != b[i])
		{
			equal = false;
		}
	}
	__CPROVER_assert(qsc_memutils_are_equal(a, b, length) == equal, "equality reference");
	__CPROVER_assert((qsc_intutils_verify(a, b, length) == 0) == equal, "verification reference");
	qsc_intutils_cmov(b, a, length, cond);
	for (i = 0U; i < 8U; ++i)
	{
		__CPROVER_assert(b[i] == ((i < length && cond == 1U) ? a[i] : original[i]), "selection reference and guards");
	}
}

/*! \brief Wide addition/subtraction modulo 2^128 over arbitrary two-limb operands. */
void qsa_cbmc_wide_add(void)
{
	uint128 a;
	uint128 b;
	uint128 sum;
	uint128 roundtrip;
	uint64_t low32;
	uint64_t high32;

	a.low = nondet_uint64_t();
	a.high = nondet_uint64_t();
	b.low = nondet_uint64_t();
	b.high = nondet_uint64_t();
	low32 = (a.low & UINT64_C(0xFFFFFFFF)) + (b.low & UINT64_C(0xFFFFFFFF));
	high32 = (a.low >> 32U) + (b.low >> 32U) + (low32 >> 32U);
	sum = qsc_donna128_add(&a, &b);
	__CPROVER_assert(sum.low == ((high32 << 32U) | (low32 & UINT64_C(0xFFFFFFFF))), "wide low word");
	__CPROVER_assert(sum.high == a.high + b.high + (high32 >> 32U), "wide carry");
	roundtrip = qsc_donna128_subtract(&sum, &b);
	__CPROVER_assert(roundtrip.low == a.low && roundtrip.high == a.high, "wide subtraction inverse");
}
