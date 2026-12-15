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

/*! \file timing.c
 * \brief Dudect screening for selected fixed-length QSC utility operations.
 * \details Synthetic public fixtures only. Each compiled target is a separate
 * measurement process. No claim is made beyond the sampled inputs and binary.
 */
#include "memutils.h"
#include "intutils.h"
#include <stdio.h>
#include <math.h>

/*! \def DUDECT_IMPLEMENTATION
 * \brief Include the pinned measurement implementation.
 */
#define DUDECT_IMPLEMENTATION
#include "dudect.h"

/*! \def QSA_TIMING_TARGET
 * \brief Compile-time operation selection, supplied by the qualification runner.
 */
#ifndef QSA_TIMING_TARGET
#	error QSA_TIMING_TARGET is required
#endif

/*! \brief Deterministic public fixture generator state, not cryptographic randomness. */
static uint64_t fixture_state = UINT64_C(0x243F6A8885A308D3);

/*! \brief Volatile observable sink for timing controls. */
static volatile uint64_t control_sink;

/*! \brief Generate a deterministic public fixture word.
 * \return Next fixture word, single-threaded.
 */
static uint64_t qsa_fixture_word(void)
{
	fixture_state ^= fixture_state << 13U;
	fixture_state ^= fixture_state >> 7U;
	fixture_state ^= fixture_state << 17U;
	return fixture_state;
}

/*! \brief Prepare interleaved zero and nonzero synthetic classes.
 * \param c Borrowed Dudect configuration.
 * \param input_data Caller-owned chunk_size times number_measurements bytes.
 * \param classes Caller-owned number_measurements class labels.
 * \details Input preparation is outside the measured region.
 */
void prepare_inputs(dudect_config_t* c, uint8_t* input_data, uint8_t* classes)
{
	uint8_t* ptr;
	size_t i;
	size_t j;

	for (i = 0U; i < c->number_measurements; ++i)
	{
		ptr = input_data + i * c->chunk_size;
		classes[i] = (uint8_t)(qsa_fixture_word() & 1U);
		for (j = 0U; j < c->chunk_size; ++j)
		{
			ptr[j] = classes[i] == 0U ? 0U : (uint8_t)qsa_fixture_word();
		}
		ptr[0U] = classes[i];
	}
}

/*! \brief Execute exactly one compile-time selected fixed-length operation.
 * \param data Borrowed writable 64-byte fixture buffer.
 * \return Observable byte of the selected operation.
 */
uint8_t do_one_computation(uint8_t* data)
{
#if QSA_TIMING_TARGET == 0
	size_t i;
	size_t n;

	n = data[0U] == 0U ? 1U : 256U;
	for (i = 0U; i < n; ++i)
	{
		control_sink += i + 1U;
	}
	return (uint8_t)control_sink;
#elif QSA_TIMING_TARGET == 1
	size_t i;

	(void)data;
	for (i = 0U; i < 32U; ++i)
	{
		control_sink += i + 1U;
	}
	return (uint8_t)control_sink;
#elif QSA_TIMING_TARGET == 2
	const uint8_t reference[64U] = { 0U };

	return (uint8_t)qsc_memutils_are_equal(data, reference, sizeof(reference));
#elif QSA_TIMING_TARGET == 3
	const uint8_t reference[64U] = { 0U };

	return (uint8_t)qsc_intutils_verify(data, reference, sizeof(reference));
#elif QSA_TIMING_TARGET == 4
	uint8_t destination[64U] = { 0U };

	qsc_intutils_cmov(destination, data, sizeof(destination), data[0U] & 1U);
	return destination[0U];
#elif QSA_TIMING_TARGET == 5
	uint8_t destination[64U];

	qsc_memutils_copy(destination, data, sizeof(destination));
	qsc_memutils_secure_erase(destination, sizeof(destination));
	return destination[0U];
#else
#	error Invalid QSA_TIMING_TARGET
#endif
}

/*! \brief Execute the compiled timing target and preserve paired raw samples.
 * \param argc Must be two.
 * \param argv Program and raw trace output path.
 * \return Zero on completed measurement; nonzero on input or I/O failure.
 */
int main(int argc, char** argv)
{
	dudect_config_t config;
	dudect_ctx_t ctx;
	dudect_state_t status;
	ttest_ctx_t* test;
	FILE* fp;
	size_t batches;
	size_t i;
	double tv;
	int res;

	if (argc != 2)
	{
		return 2;
	}
	config.chunk_size = 64U;
	config.number_measurements = 50000U;
	fp = fopen(argv[1U], "wb");
	if (fp == NULL)
	{
		return 2;
	}
	dudect_init(&ctx, &config);
	status = DUDECT_NO_LEAKAGE_EVIDENCE_YET;
	batches = 0U;
	res = 0;

	for (i = 0U; i < 21U; ++i)
	{
		status = dudect_main(&ctx);
		++batches;
		if (i != 0U)
		{
			if (fwrite(ctx.classes, 1U, config.number_measurements - 1U, fp) != config.number_measurements - 1U ||
				fwrite(ctx.exec_times, sizeof(int64_t), config.number_measurements - 1U, fp) != config.number_measurements - 1U)
			{
				res = 2;
				break;
			}
		}
		if (status == DUDECT_LEAKAGE_FOUND)
		{
			break;
		}
	}
	if (res == 0)
	{
		test = max_test(&ctx);
		tv = fabs(t_compute(test));
		if (!isfinite(tv))
		{
			res = 2;
		}
		else
		{
			printf("QSA_RESULT %u %zu %.0f %.0f %.0f %.0f %.17g %d\n",
				(unsigned int)QSA_TIMING_TARGET, batches, ctx.ttest_ctxs[0U]->n[0U], ctx.ttest_ctxs[0U]->n[1U],
				test->n[0U], test->n[1U], tv, status == DUDECT_LEAKAGE_FOUND ? 1 : 0);
		}
	}
	dudect_free(&ctx);
	if (fclose(fp) != 0)
	{
		res = 2;
	}
	return res;
}
