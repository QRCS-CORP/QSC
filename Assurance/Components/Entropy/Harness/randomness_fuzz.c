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

/*! \file randomness_fuzz.c
 * \brief Bounded public-fixture property fuzzing of generator APIs.
 * \details Inputs are synthetic; every request uses a sufficiently sized
 * local buffer. No native entropy or production secrets are used.
 */
#include "csg.h"
#include "hcg.h"
#include "secrand.h"
#include "memutils.h"
#include <stdlib.h>

/*! \brief Compare independent CSG contexts with identical public fixtures.
 * \param seed Borrowed 64-byte synthetic seed.
 * \param info Borrowed additional input of ilen bytes.
 * \param ilen Public additional-input length, at most 84 bytes.
 * \param length Positive request length, at most 344 bytes.
 */
static void csg_check(const uint8_t* seed, const uint8_t* info, size_t ilen, size_t length)
{
	qsc_csg_state a = { 0U };
	qsc_csg_state b = { 0U };
	uint8_t first[346U];
	uint8_t second[346U];
	bool res;

	qsc_memutils_set_value(first, sizeof(first), 0xA5U);
	qsc_memutils_set_value(second, sizeof(second), 0xA5U);
	res = qsc_csg_instantiate(&a, seed, 64U, info, ilen);
	res = res && qsc_csg_instantiate(&b, seed, 64U, info, ilen);
	res = res && qsc_csg_generate_ex(&a, first + 1U, length, info, ilen);
	res = res && qsc_csg_generate_ex(&b, second + 1U, length, info, ilen);
	res = res && qsc_memutils_are_equal(first + 1U, second + 1U, length);
	res = res && first[0U] == 0xA5U && first[length + 1U] == 0xA5U;
	res = res && second[0U] == 0xA5U && second[length + 1U] == 0xA5U;
	qsc_csg_dispose(&a);
	qsc_csg_dispose(&b);
	res = res && qsc_memutils_zeroed(&a, sizeof(a)) && qsc_memutils_zeroed(&b, sizeof(b));
	qsc_memutils_secure_erase(first, sizeof(first));
	qsc_memutils_secure_erase(second, sizeof(second));

	if (!res)
	{
		abort();
	}
}

/*! \brief Compare independent HCG contexts with identical public fixtures.
 * \param seed Borrowed 64-byte synthetic seed.
 * \param info Borrowed additional input of ilen bytes.
 * \param ilen Public additional-input length, at most 84 bytes.
 * \param length Positive request length, at most 344 bytes.
 */
static void hcg_check(const uint8_t* seed, const uint8_t* info, size_t ilen, size_t length)
{
	qsc_hcg_state a = { 0U };
	qsc_hcg_state b = { 0U };
	uint8_t first[346U];
	uint8_t second[346U];
	bool res;

	qsc_memutils_set_value(first, sizeof(first), 0xA5U);
	qsc_memutils_set_value(second, sizeof(second), 0xA5U);
	res = qsc_hcg_instantiate(&a, seed, 32U, seed + 32U, 16U, info, ilen);
	res = res && qsc_hcg_instantiate(&b, seed, 32U, seed + 32U, 16U, info, ilen);
	res = res && qsc_hcg_generate_ex(&a, first + 1U, length, info, ilen);
	res = res && qsc_hcg_generate_ex(&b, second + 1U, length, info, ilen);
	res = res && qsc_memutils_are_equal(first + 1U, second + 1U, length);
	res = res && first[0U] == 0xA5U && first[length + 1U] == 0xA5U;
	res = res && second[0U] == 0xA5U && second[length + 1U] == 0xA5U;
	qsc_hcg_dispose(&a);
	qsc_hcg_dispose(&b);
	res = res && qsc_memutils_zeroed(&a, sizeof(a)) && qsc_memutils_zeroed(&b, sizeof(b));
	qsc_memutils_secure_erase(first, sizeof(first));
	qsc_memutils_secure_erase(second, sizeof(second));

	if (!res)
	{
		abort();
	}
}

/*! \brief Compare segmented and contiguous deterministic cache consumption.
 * \param seed Borrowed 64-byte synthetic seed.
 * \param info Borrowed personalization of ilen bytes.
 * \param ilen Public personalization length, at most 84 bytes.
 * \param length Positive request length, at most 1280 bytes.
 */
static void cache_check(const uint8_t* seed, const uint8_t* info, size_t ilen, size_t length)
{
	uint8_t first[1282U];
	uint8_t second[1282U];
	const size_t split = length / 2U;
	bool res;

	qsc_memutils_set_value(first, sizeof(first), 0xA5U);
	qsc_memutils_set_value(second, sizeof(second), 0xA5U);
	qsc_secrand_initialize(seed, 64U, info, ilen);
	res = qsc_secrand_generate(first + 1U, length);
	qsc_secrand_initialize(seed, 64U, info, ilen);

	if (split != 0U)
	{
		res = res && qsc_secrand_generate(second + 1U, split);
	}

	res = res && qsc_secrand_generate(second + 1U + split, length - split);
	res = res && qsc_memutils_are_equal(first + 1U, second + 1U, length);
	res = res && first[0U] == 0xA5U && first[length + 1U] == 0xA5U;
	res = res && second[0U] == 0xA5U && second[length + 1U] == 0xA5U;
	qsc_secrand_dispose();
	res = res && !qsc_secrand_generate(first + 1U, length);
	res = res && qsc_memutils_zeroed(first + 1U, length);
	qsc_memutils_secure_erase(first, sizeof(first));
	qsc_memutils_secure_erase(second, sizeof(second));

	if (!res)
	{
		abort();
	}
}

/*! \brief libFuzzer entry point for a bounded synthetic property workload.
 * \param data Borrowed public fixture bytes.
 * \param size Number of available bytes.
 * \return Zero after a completed case.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	uint8_t seed[64U] = { 0U };
	uint8_t info[84U] = { 0U };
	size_t length;
	size_t ilen;

	if (size < 4U)
	{
		return 0;
	}

	length = 1U + (((size_t)data[1U] << 8U) | data[2U]);
	ilen = data[3U] % 85U;

	for (size_t i = 0U; i < sizeof(seed); ++i)
	{
		seed[i] = data[(4U + i) % size];
	}

	for (size_t i = 0U; i < ilen; ++i)
	{
		info[i] = data[(68U + i) % size];
	}

	switch (data[0U] % 3U)
	{
		case 0U:
		{
			csg_check(seed, info, ilen, 1U + ((length - 1U) % 344U));
			break;
		}
		case 1U:
		{
			hcg_check(seed, info, ilen, 1U + ((length - 1U) % 344U));
			break;
		}
		default:
		{
			cache_check(seed, info, ilen, 1U + ((length - 1U) % 1280U));
			break;
		}
	}

	qsc_memutils_secure_erase(seed, sizeof(seed));

	return 0;
}
