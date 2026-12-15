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

/*! \file randomness_lifecycle.c
 * \brief Public-fixture API, lifecycle and independent-context qualification.
 */
#include "async.h"
#include "csg.h"
#include "hcg.h"
#include "secrand.h"
#include "etr.h"
#include "memutils.h"
#include <stdio.h>

/*! \brief Exercise CSG valid and rejected boundary requests.
 * \return True if each checked API contract holds.
 */
static bool csg_boundaries(void)
{
	qsc_csg_state ctx = { 0U };
	uint8_t seed[65U] = { 1U };
	uint8_t info[85U] = { 2U };
	uint8_t output[346U];
	bool res;

	res = !qsc_csg_instantiate(&ctx, seed, 47U, NULL, 0U);
	res = res && !qsc_csg_instantiate(&ctx, seed, 65U, NULL, 0U);
	res = res && !qsc_csg_instantiate(&ctx, seed, 64U, info, 85U);
	res = res && qsc_csg_instantiate(&ctx, seed, 48U, info, 84U);
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	res = res && qsc_csg_generate_ex(&ctx, output + 1U, 344U, info, 84U);
	res = res && output[0U] == 0xA5U && output[345U] == 0xA5U;
	res = res && !qsc_csg_generate_ex(&ctx, output + 1U, 344U, NULL, 1U);
	res = res && qsc_memutils_zeroed(output + 1U, 344U);
	res = res && !qsc_csg_reseed(&ctx, seed, 31U, NULL, 0U);
	res = res && qsc_csg_reseed(&ctx, seed, 32U, info, 84U);
	res = res && qsc_csg_generate(&ctx, output, sizeof(output));
	res = res && !qsc_csg_instantiate(&ctx, NULL, 48U, NULL, 0U);
	res = res && qsc_memutils_zeroed(&ctx, sizeof(ctx));
	qsc_csg_dispose(&ctx);
	qsc_memutils_secure_erase(output, sizeof(output));

	return res;
}

/*! \brief Exercise HCG nonce and personalization boundaries and reinitialization.
 * \return True if each checked API contract holds.
 */
static bool hcg_boundaries(void)
{
	qsc_hcg_state ctx = { 0U };
	uint8_t seed[64U] = { 1U };
	uint8_t info[84U] = { 2U };
	uint8_t output[66U];
	bool res;

	res = !qsc_hcg_instantiate(&ctx, seed, 31U, seed + 32U, 16U, NULL, 0U);
	res = res && !qsc_hcg_instantiate(&ctx, seed, 32U, seed + 32U, 15U, NULL, 0U);
	res = res && !qsc_hcg_instantiate(&ctx, seed, 47U, NULL, 0U, NULL, 0U);
	res = res && qsc_hcg_instantiate(&ctx, seed, 32U, seed + 32U, 16U, info, sizeof(info));
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	res = res && qsc_hcg_generate_ex(&ctx, output + 1U, 64U, info, sizeof(info));
	res = res && output[0U] == 0xA5U && output[65U] == 0xA5U;
	res = res && !qsc_hcg_generate_ex(&ctx, output + 1U, 64U, NULL, 1U);
	res = res && qsc_memutils_zeroed(output + 1U, 64U);
	res = res && !qsc_hcg_reseed(&ctx, seed, 31U, NULL, 0U);
	res = res && qsc_hcg_reseed(&ctx, seed, 32U, info, sizeof(info));
	qsc_hcg_initialize(&ctx, seed, sizeof(seed), NULL, 0U, false);
	res = res && ctx.initialized && qsc_hcg_generate(&ctx, output, sizeof(output));
	res = res && !qsc_hcg_instantiate(&ctx, NULL, 48U, NULL, 0U, NULL, 0U);
	res = res && qsc_memutils_zeroed(&ctx, sizeof(ctx));
	qsc_hcg_dispose(&ctx);
	qsc_memutils_secure_erase(output, sizeof(output));

	return res;
}

/*! \brief Public deterministic fixture word; not a cryptographic source.
 * \param state Caller-owned 32-bit fixture state.
 * \return Next public fixture word.
 */
static uint32_t fixture_next(uint32_t* state)
{
	*state = (*state * 1664525U) + 1013904223U;

	return *state;
}

/*! \brief Run a bounded deterministic API property corpus for both generators.
 * \details All actual buffers are allocated for the requested extents.
 * Tests compare two independent contexts and check status, guards and disposal.
 * \return True if all 4096 public cases satisfy the specified properties.
 */
static bool generator_corpus(void)
{
	uint32_t fixture = 0x51415306U;
	uint8_t seed[64U];
	uint8_t info[84U];
	uint8_t a[346U];
	uint8_t b[346U];
	bool res = true;

	for (size_t i = 0U; i < 4096U && res; ++i)
	{
		qsc_csg_state ca = { 0U };
		qsc_csg_state cb = { 0U };
		qsc_hcg_state ha = { 0U };
		qsc_hcg_state hb = { 0U };
		const size_t length = 1U + (fixture_next(&fixture) % 344U);
		const size_t ilen = fixture_next(&fixture) % 85U;
		const size_t slen = 48U + (fixture_next(&fixture) % 17U);

		for (size_t j = 0U; j < sizeof(seed); ++j)
		{
			seed[j] = (uint8_t)(fixture_next(&fixture) >> 24U);
		}

		for (size_t j = 0U; j < sizeof(info); ++j)
		{
			info[j] = (uint8_t)(fixture_next(&fixture) >> 24U);
		}

		qsc_memutils_set_value(a, sizeof(a), 0xA5U);
		qsc_memutils_set_value(b, sizeof(b), 0xA5U);
		res = qsc_csg_instantiate(&ca, seed, slen, info, ilen);
		res = res && qsc_csg_instantiate(&cb, seed, slen, info, ilen);
		res = res && qsc_csg_generate_ex(&ca, a + 1U, length, info, ilen);
		res = res && qsc_csg_generate_ex(&cb, b + 1U, length, info, ilen);
		res = res && qsc_memutils_are_equal(a + 1U, b + 1U, length);
		res = res && a[0U] == 0xA5U && a[length + 1U] == 0xA5U;
		res = res && b[0U] == 0xA5U && b[length + 1U] == 0xA5U;
		res = res && qsc_csg_reseed(&ca, seed, 32U, info, ilen);
		res = res && qsc_csg_reseed(&cb, seed, 32U, info, ilen);
		res = res && qsc_csg_generate(&ca, a, length);
		res = res && qsc_csg_generate(&cb, b, length);
		res = res && qsc_memutils_are_equal(a, b, length);
		qsc_csg_dispose(&ca);
		qsc_csg_dispose(&cb);
		res = res && qsc_memutils_zeroed(&ca, sizeof(ca)) && qsc_memutils_zeroed(&cb, sizeof(cb));

		qsc_memutils_set_value(a, sizeof(a), 0xA5U);
		qsc_memutils_set_value(b, sizeof(b), 0xA5U);
		res = res && qsc_hcg_instantiate(&ha, seed, 32U, seed + 32U, 16U, info, ilen);
		res = res && qsc_hcg_instantiate(&hb, seed, 32U, seed + 32U, 16U, info, ilen);
		res = res && qsc_hcg_generate_ex(&ha, a + 1U, length, info, ilen);
		res = res && qsc_hcg_generate_ex(&hb, b + 1U, length, info, ilen);
		res = res && qsc_memutils_are_equal(a + 1U, b + 1U, length);
		res = res && a[0U] == 0xA5U && a[length + 1U] == 0xA5U;
		res = res && b[0U] == 0xA5U && b[length + 1U] == 0xA5U;
		res = res && qsc_hcg_reseed(&ha, seed, 32U, info, ilen);
		res = res && qsc_hcg_reseed(&hb, seed, 32U, info, ilen);
		res = res && qsc_hcg_generate(&ha, a, length);
		res = res && qsc_hcg_generate(&hb, b, length);
		res = res && qsc_memutils_are_equal(a, b, length);
		qsc_hcg_dispose(&ha);
		qsc_hcg_dispose(&hb);
		res = res && qsc_memutils_zeroed(&ha, sizeof(ha)) && qsc_memutils_zeroed(&hb, sizeof(hb));

		if (!res)
		{
			printf("Public corpus case %zu failed\n", i);
		}
	}

	qsc_memutils_secure_erase(seed, sizeof(seed));
	qsc_memutils_secure_erase(a, sizeof(a));
	qsc_memutils_secure_erase(b, sizeof(b));

	return res;
}

/*! \brief Independently initialize, generate and dispose both caller-owned contexts.
 * \param context Caller-owned array of per-worker results.
 * \param index Unique worker index; each worker owns its result element.
 */
static void independent_worker(void* context, size_t index)
{
	bool* status = (bool*)context;
	uint8_t seed[64U] = { 0U };
	uint8_t a[64U];
	uint8_t b[64U];
	bool res = true;

	seed[0U] = (uint8_t)(index + 1U);

	for (size_t i = 0U; i < 64U && res; ++i)
	{
		qsc_csg_state ca = { 0U };
		qsc_csg_state cb = { 0U };
		qsc_hcg_state ha = { 0U };
		qsc_hcg_state hb = { 0U };

		res = qsc_csg_instantiate(&ca, seed, sizeof(seed), NULL, 0U);
		res = res && qsc_csg_instantiate(&cb, seed, sizeof(seed), NULL, 0U);
		res = res && qsc_csg_generate(&ca, a, sizeof(a));
		res = res && qsc_csg_generate(&cb, b, sizeof(b));
		res = res && qsc_memutils_are_equal(a, b, sizeof(a));
		res = res && qsc_hcg_instantiate(&ha, seed, sizeof(seed), NULL, 0U, NULL, 0U);
		res = res && qsc_hcg_instantiate(&hb, seed, sizeof(seed), NULL, 0U, NULL, 0U);
		res = res && qsc_hcg_generate(&ha, a, sizeof(a));
		res = res && qsc_hcg_generate(&hb, b, sizeof(b));
		res = res && qsc_memutils_are_equal(a, b, sizeof(a));
		qsc_csg_dispose(&ca);
		qsc_csg_dispose(&cb);
		qsc_hcg_dispose(&ha);
		qsc_hcg_dispose(&hb);
	}

	qsc_memutils_secure_erase(a, sizeof(a));
	qsc_memutils_secure_erase(b, sizeof(b));
	status[index] = res;
}

/*! \brief Check independent contexts under concurrent lifecycle operations.
 * \return True when every independent worker passes.
 */
static bool independent_contexts(void)
{
	bool status[8U] = { false };
	bool res;

	res = qsc_async_parallel_for(independent_worker, status, 8U);

	for (size_t i = 0U; i < 8U; ++i)
	{
		res = res && status[i];
	}

	return res;
}

/*! \brief Exercise serialized global SecureRandom lifecycle alongside generation.
 * \param context Caller-owned array of worker results.
 * \param index Worker identity; zero performs lifecycle changes.
 */
static void lifecycle_worker(void* context, size_t index)
{
	bool* status = (bool*)context;
	uint8_t seed[64U] = { 1U };
	uint8_t output[1030U];
	bool res = true;

	for (size_t i = 0U; i < 128U && res; ++i)
	{
		if (index == 0U)
		{
			qsc_secrand_dispose();
			qsc_secrand_initialize(seed, sizeof(seed), NULL, 0U);
		}
		else
		{
			qsc_memutils_set_value(output, sizeof(output), 0xA5U);

			if (!qsc_secrand_generate(output + 1U, sizeof(output) - 2U))
			{
				res = qsc_memutils_zeroed(output + 1U, sizeof(output) - 2U);
			}

			res = res && output[0U] == 0xA5U && output[sizeof(output) - 1U] == 0xA5U;
		}
	}

	qsc_memutils_secure_erase(output, sizeof(output));
	status[index] = res;
}

/*! \brief Verify concurrent global lifecycle and post-join recovery.
 * \return True if each worker and final generation pass.
 */
static bool global_lifecycle(void)
{
	uint8_t seed[64U] = { 1U };
	uint8_t output[64U];
	bool status[8U] = { false };
	bool res;

	qsc_secrand_initialize(seed, sizeof(seed), NULL, 0U);
	res = qsc_async_parallel_for(lifecycle_worker, status, 8U);

	for (size_t i = 0U; i < 8U; ++i)
	{
		res = res && status[i];
	}

	qsc_secrand_initialize(seed, sizeof(seed), NULL, 0U);
	res = res && qsc_secrand_generate(output, sizeof(output));
	qsc_secrand_dispose();
	res = res && !qsc_secrand_generate(output, sizeof(output));
	res = res && qsc_memutils_zeroed(output, sizeof(output));

	return res;
}

/*! \brief Check full-domain and single-value numeric mapping.
 * \return True if the public API contracts hold.
 */
static bool numeric_ranges(void)
{
	uint8_t seed[64U] = { 1U };
	uint8_t raw[sizeof(uint64_t)];
	uint64_t expected;
	bool res;

	qsc_secrand_initialize(seed, sizeof(seed), NULL, 0U);
	res = qsc_secrand_generate(raw, sizeof(raw));
	qsc_memutils_copy(&expected, raw, sizeof(expected));
	qsc_secrand_initialize(seed, sizeof(seed), NULL, 0U);
	res = res && qsc_secrand_next_uint64_max(UINT64_MAX) == expected;
	res = res && qsc_secrand_next_uint16_max(0U) == 0U;
	res = res && qsc_secrand_next_uint32_max(0U) == 0U;
	res = res && qsc_secrand_next_uint64_max(0U) == 0U;

	for (size_t i = 0U; i < 256U && res; ++i)
	{
		const int16_t a = qsc_secrand_next_int16_max(7);
		const int32_t b = qsc_secrand_next_int32_max(7);
		const int64_t c = qsc_secrand_next_int64_max(7);

		res = a >= -7 && a <= 7 && b >= -7 && b <= 7 && c >= -7 && c <= 7;
		res = res && qsc_secrand_next_uint16_max(7U) <= 7U;
		res = res && qsc_secrand_next_uint32_max(7U) <= 7U;
		res = res && qsc_secrand_next_uint64_max(7U) <= 7U;
	}

	qsc_secrand_dispose();
	res = res && qsc_secrand_next_char() == 0 && qsc_secrand_next_uchar() == 0U;
	res = res && qsc_secrand_next_int16() == 0 && qsc_secrand_next_uint16() == 0U;
	res = res && qsc_secrand_next_int32() == 0 && qsc_secrand_next_uint32() == 0U;
	res = res && qsc_secrand_next_int64() == 0 && qsc_secrand_next_uint64() == 0U;
	res = res && qsc_secrand_next_double() == 0.0;

	return res;
}

/*! \brief Report one named assertion group.
 * \param status Group result.
 * \param id Stable identifier.
 * \param description Public test description.
 * \param failures Caller-owned failure count.
 */
static void report(bool status, const char* id, const char* description, unsigned int* failures)
{
	printf("%s %s %s\n", status ? "PASS" : "FAIL", id, description);

	if (!status)
	{
		++(*failures);
	}
}

/*! \brief Execute named qualification groups sequentially.
 * \return Zero on success; one on any group failure.
 */
int main(void)
{
	unsigned int failures = 0U;

	puts("QRCS QSA-06 extended API and lifecycle qualification");
	report(csg_boundaries(), "QSA-CSG-FUNC-004", "Strict API boundaries and reinitialization", &failures);
	report(hcg_boundaries(), "QSA-HCG-FUNC-004", "Nonce and API boundaries and reinitialization", &failures);
	report(generator_corpus(), "QSA-RANDOM-FUZZ-001", "4096 deterministic public API property cases", &failures);
	report(independent_contexts(), "QSA-RANDOM-TSAN-002", "Independent CSG and HCG contexts", &failures);
	report(global_lifecycle(), "QSA-SECURERANDOM-TSAN-002", "Concurrent lifecycle and recovery", &failures);
	report(numeric_ranges(), "QSA-SECURERANDOM-FUNC-003", "Numeric full domain and disposed-state API", &failures);
	printf("SUMMARY %u failed of 6 named groups\n", failures);

	return failures == 0U ? 0 : 1;
}
