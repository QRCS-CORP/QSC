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
 * \brief Initial QSA-13A deterministic qualification targets; no production keys or external endpoints.
 */
#include "memutils.h"
#include "intutils.h"
#include <stdio.h>


/*! \brief Memory copy, comparison, XOR and erasure boundaries.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_memory_boundary(void)
{
	uint8_t src[130U];
	uint8_t dst[130U];
	size_t n;
	size_t i;

	for (n = 1U; n <= 128U; ++n)
	{
		qsc_memutils_set_value(src, sizeof(src), 0xA5U);
		qsc_memutils_set_value(dst, sizeof(dst), 0x5AU);
		qsc_memutils_copy(dst + 1U, src + 1U, n);
		if (dst[0U] != 0x5AU || dst[n + 1U] != 0x5AU || !qsc_memutils_are_equal(dst + 1U, src + 1U, n))
		{
			printf("FAIL copy length %zu\n", n);
			return false;
		}
		dst[n] ^= 1U;
		if (qsc_memutils_are_equal(dst + 1U, src + 1U, n))
		{
			printf("FAIL comparison length %zu\n", n);
			return false;
		}
		dst[n] ^= 1U;
		qsc_memutils_xor(dst + 1U, src + 1U, n);
		for (i = 1U; i <= n; ++i)
		{
			if (dst[i] != 0U)
			{
				printf("FAIL XOR length %zu index %zu\n", n, i);
				return false;
			}
		}
		qsc_memutils_set_value(dst + 1U, n, 0xA5U);
		qsc_memutils_secure_erase(dst + 1U, n);
		for (i = 1U; i <= n; ++i)
		{
			if (dst[i] != 0U)
			{
				printf("FAIL erase length %zu index %zu\n", n, i);
				return false;
			}
		}
		if (dst[0U] != 0x5AU || dst[n + 1U] != 0x5AU)
		{
			printf("FAIL guard length %zu\n", n);
			return false;
		}
	}
	return true;
}

/*! \brief Independent endian, rotate and counter reference.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_integer_reference(void)
{
	uint8_t out[8U];
	const uint8_t be[8U] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U };
	uint32_t ref;
	size_t i;

	qsc_intutils_be64to8(out, UINT64_C(0x0102030405060708));
	for (i = 0U; i < sizeof(out); ++i)
	{
		if (out[i] != be[i])
		{
			printf("FAIL BE byte %zu\n", i);
			return false;
		}
	}
	if (qsc_intutils_be8to64(be) != UINT64_C(0x0102030405060708) || qsc_intutils_le8to64(be) != UINT64_C(0x0807060504030201))
	{
		puts("FAIL endian decode");
		return false;
	}
	ref = UINT32_C(0x81234567);
	for (i = 0U; i < 32U; ++i)
	{
		if (qsc_intutils_rotl32(UINT32_C(0x81234567), i) != ref)
		{
			printf("FAIL rotate %zu\n", i);
			return false;
		}
		ref = (ref << 1U) | (ref >> 31U);
	}
	qsc_memutils_set_value(out, sizeof(out), 0xFFU);
	qsc_intutils_le8increment(out, sizeof(out));
	for (i = 0U; i < sizeof(out); ++i)
	{
		if (out[i] != 0U)
		{
			printf("FAIL counter carry byte %zu\n", i);
			return false;
		}
	}
	return true;
}

/*! \brief Allocation, zero initialization and ownership.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_allocation(void)
{
	uint8_t* p;
	size_t i;
	bool pass;

	p = (uint8_t*)qsc_memutils_calloc(32U, 4U);
	if (p == NULL)
	{
		puts("FAIL calloc");
		return false;
	}
	pass = true;
	for (i = 0U; i < 128U; ++i)
	{
		if (p[i] != 0U)
		{
			printf("FAIL calloc byte %zu\n", i);
			pass = false;
			break;
		}
	}
	qsc_memutils_alloc_free(p);
	return pass;
}

/*! \brief Run named qualification tests directly and report an aggregate exit status.
 * \return Zero only when every named test passes.
 */
int main(void)
{
	bool pass;

	pass = true;
	puts("QRCS QSA-13A initial qualification");
	if (qsa_memory_boundary())
	{
		puts("PASS QSA-13A-MEMORY_BOUNDARY: Memory copy, comparison, XOR and erasure boundaries");
	}
	else
	{
		puts("FAIL QSA-13A-MEMORY_BOUNDARY: Memory copy, comparison, XOR and erasure boundaries");
		pass = false;
	}
	if (qsa_integer_reference())
	{
		puts("PASS QSA-13A-INTEGER_REFERENCE: Independent endian, rotate and counter reference");
	}
	else
	{
		puts("FAIL QSA-13A-INTEGER_REFERENCE: Independent endian, rotate and counter reference");
		pass = false;
	}
	if (qsa_allocation())
	{
		puts("PASS QSA-13A-ALLOCATION: Allocation, zero initialization and ownership");
	}
	else
	{
		puts("FAIL QSA-13A-ALLOCATION: Allocation, zero initialization and ownership");
		pass = false;
	}

	puts(pass ? "SUMMARY PASS" : "SUMMARY FAIL");
	return pass ? 0 : 1;
}
