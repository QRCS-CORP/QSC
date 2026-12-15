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
 * \brief Dudect screening of fixed-length synthetic QSA-16 operations.
 * \details One isolated public target per process, no production secrets.
 */
#include "chacha.h"
#include "poly1305.h"
#include "memutils.h"
#include <stdio.h>
#include <math.h>
#include <stdlib.h>

/*! \brief Include the pinned upstream measurement implementation. */
#define DUDECT_IMPLEMENTATION
#include "dudect.h"

/*! \brief Public operation selected before measurement. */
static unsigned int target;
/*! \brief Deterministic fixture generator, not a production random source. */
static uint64_t fixture_state = UINT64_C(0x243f6a8885a308d3);
/*! \brief Observable control work. */
static volatile uint64_t control_sink;

/*! \brief Generate a synthetic fixture word; single-threaded only.
 * \return Next deterministic word.
 */
static uint64_t fixture_word(void)
{
	fixture_state ^= fixture_state << 13U;
	fixture_state ^= fixture_state >> 7U;
	fixture_state ^= fixture_state << 17U;
	return fixture_state;
}

/*! \brief Generate randomly interleaved fixed and random synthetic keys.
 * \param c: Borrowed Dudect configuration; chunk_size must be 33.
 * \param input_data: Writable chunk_size * number_measurements bytes.
 * \param classes: Writable number_measurements bytes.
 */
void prepare_inputs(dudect_config_t* c, uint8_t* input_data, uint8_t* classes)
{
	for (size_t i = 0U; i < c->number_measurements; ++i)
	{
		uint8_t* ptr = input_data + i * c->chunk_size;
		classes[i] = (uint8_t)(fixture_word() & 1U);
		for (size_t j = 0U; j < 32U; ++j)
		{
			ptr[j] = classes[i] == 0U ? 0U : (uint8_t)fixture_word();
		}
		ptr[32U] = classes[i];
	}
}

/*! \brief Execute synthetic control work.
 * \param count: Public control iteration count.
 * \return Observable sink byte.
 */
static uint8_t control_work(size_t count)
{
	for (size_t i = 0U; i < count; ++i)
	{
		control_sink += i + 1U;
	}
	return (uint8_t)control_sink;
}

/*! \brief Measure stream initialization, transformation and disposal.
 * \param key: Borrowed 32-byte synthetic key.
 * \param length: Fixed public message length, at most 8320 bytes.
 * \return One output byte; abort if the initialized transform unexpectedly fails.
 */
static uint8_t measure_stream(const uint8_t* key, size_t length)
{
	uint8_t nonce[12U] = { 0U };
	static const uint8_t message[8320U] = { 0U };
	uint8_t output[8320U];
	qsc_chacha_state ctx;
	qsc_chacha_keyparams kp = { key, 32U, nonce };

	qsc_chacha_initialize(&ctx, &kp);
	if (!qsc_chacha_transform_checked(&ctx, output, message, length))
	{
		abort();
	}
	qsc_chacha_dispose(&ctx);
	return output[0U];
}

/*! \brief Measure Poly1305 computation and finalization.
 * \param key: Borrowed 32-byte synthetic key.
 * \param length: Fixed public length, at most 8320 bytes.
 * \return First computed tag byte.
 */
static uint8_t measure_poly(const uint8_t* key, size_t length)
{
	static const uint8_t message[8320U] = { 0U };
	uint8_t tag[16U];

	qsc_poly1305_compute(tag, message, length, key);
	return tag[0U];
}

/*! \brief Measure a complete single-use AEAD encryption.
 * \param key: Borrowed 32-byte synthetic key.
 * \return First output byte; abort if the valid encryption unexpectedly fails.
 */
static uint8_t measure_aead(const uint8_t* key)
{
	uint8_t nonce[12U] = { 0U };
	uint8_t aad[7U] = { 0U };
	uint8_t message[17U] = { 0U };
	uint8_t output[33U];
	qsc_chacha_poly1305_state ctx;
	qsc_chacha_keyparams kp = { key, 32U, nonce };

	qsc_chacha_poly1305_initialize(&ctx, &kp);
	qsc_chacha_poly1305_set_associated(&ctx, aad, sizeof(aad));
	if (!qsc_chacha_poly1305_encrypt_checked(&ctx, output, message, sizeof(message)))
	{
		abort();
	}
	return output[0U];
}

/*! \brief Dudect callback for one public target selected per process.
 * \param data: Borrowed 33-byte fixture; final byte used only by the control.
 * \return Observable computation byte.
 */
uint8_t do_one_computation(uint8_t* data)
{
	uint8_t res;

	if (target == 0U)
	{
		res = control_work(data[32U] == 0U ? 1U : 256U);
	}
	else if (target == 1U)
	{
		res = control_work(32U);
	}
	else if (target == 2U)
	{
		res = measure_stream(data, 64U);
	}
	else if (target == 3U)
	{
		res = measure_poly(data, 17U);
	}
	else if (target == 4U)
	{
		res = measure_aead(data);
	}
	else if (target == 5U)
	{
		res = measure_stream(data, 8320U);
	}
	else
	{
		res = measure_poly(data, 8320U);
	}
	return res;
}

/*! \brief Run one isolated timing experiment with retained observations.
 * \param argc: Must be three.
 * \param argv: Program, target 0..6, binary trace path.
 * \return Zero for completed measurement; nonzero on input or trace failure.
 */
int main(int argc, char** argv)
{
	dudect_config_t config;
	dudect_ctx_t ctx;
	dudect_state_t status;
	FILE* fp;
	size_t batches = 0U;
	int res = 0;

	if (argc != 3 || argv[1U][0U] < '0' || argv[1U][0U] > '6' || argv[1U][1U] != '\0')
	{
		return 2;
	}
	target = (unsigned int)(argv[1U][0U] - '0');
	config.chunk_size = 33U;
	config.number_measurements = 50000U;
	fp = fopen(argv[2U], "wb");
	if (fp == NULL)
	{
		return 2;
	}
	dudect_init(&ctx, &config);
	status = DUDECT_NO_LEAKAGE_EVIDENCE_YET;
	for (size_t i = 0U; i < 22U; ++i)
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
		ttest_ctx_t* t = max_test(&ctx);
		const double tv = fabs(t_compute(t));
		if (!isfinite(tv))
		{
			res = 2;
		}
		else
		{
			printf("QSA_RESULT %u %zu %.0f %.0f %.0f %.0f %.17g %d\n", target, batches,
				ctx.ttest_ctxs[0U]->n[0U], ctx.ttest_ctxs[0U]->n[1U], t->n[0U], t->n[1U], tv,
				status == DUDECT_LEAKAGE_FOUND ? 1 : 0);
		}
	}
	dudect_free(&ctx);
	if (fclose(fp) != 0)
	{
		res = 2;
	}
	return res;
}
