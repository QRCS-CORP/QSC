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

/** \file aes_timing_extended.c
 * \brief Dudect timing-screening harness for QSA-03B.
 * \details Public deterministic fixture inputs only. Each process executes one named
 * target, with independent state and no concurrent calls.
 */
#include "aes.h"
#include "memutils.h"
#include <stdio.h>
#include <string.h>
#include <math.h>

/** \def DUDECT_IMPLEMENTATION
 * \brief Include the pinned upstream measurement implementation.
 */
#define DUDECT_IMPLEMENTATION
#include "dudect.h"

/* The profile runner selects exactly one expected compile-time backend. */
#if defined(QSA_EXPECT_SCALAR) && (defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS))
#	error Unexpected accelerated backend in scalar profile
#endif
#if defined(QSA_EXPECT_AESNI) && (!defined(QSC_SYSTEM_AESNI_ENABLED) || !defined(QSC_SYSTEM_HAS_PCLMUL))
#	error AES-NI/PCLMUL profile did not enable the expected backend
#endif
#if defined(QSA_EXPECT_VAES256) && (!defined(QSC_SYSTEM_AESNI_ENABLED) || !defined(__AVX2__) || !defined(__VAES__) || !defined(__VPCLMULQDQ__) || defined(QSC_SYSTEM_HAS_VAES512))
#	error VAES-256 profile did not enable the expected backend
#endif
#if defined(QSA_EXPECT_VAES512) && (!defined(QSC_SYSTEM_HAS_VAES512) || !defined(__VPCLMULQDQ__))
#	error VAES-512 profile did not enable the expected backend
#endif
#if defined(QSA_EXPECT_ARM_AES) && !defined(QSC_SYSTEM_ARM_AES_ENABLED)
#	error ARM AES profile did not enable the expected backend
#endif
#if defined(QSA_EXPECT_HKDF) && !defined(QSC_HBA_HKDF_EXTENSION)
#	error HBA HKDF profile did not select HKDF
#endif
#if defined(QSA_EXPECT_HKDF) && defined(QSC_HBA_KMAC_EXTENSION)
#	error HBA HKDF profile unexpectedly selected KMAC
#endif


/** \brief Public selected operation, fixed for the duration of each process. */
static unsigned int target;
/** \brief Deterministic public fixture PRNG state, not for cryptographic use. */
static uint64_t fixture_state = UINT64_C(0x243f6a8885a308d3);
/** \brief Volatile sink prevents elimination of the timing controls. */
static volatile uint64_t control_sink;

/**
 * \brief Generate a public pseudorandom fixture word.
 * \return Next deterministic 64-bit word. Single-threaded fixture only.
 */
static uint64_t fixture_word(void)
{
	fixture_state ^= fixture_state << 13U;
	fixture_state ^= fixture_state >> 7U;
	fixture_state ^= fixture_state << 17U;
	return fixture_state;
}

/**
 * \brief Prepare randomly interleaved fixed-zero and pseudorandom key bytes.
 * \param c: Borrowed dudect configuration.
 * \param input_data: Writable chunk_size * number_measurements bytes.
 * \param classes: Writable number_measurements bytes.
 * \remarks Key bytes vary by class; message and customization bytes are identical across classes.
 * Input generation is outside the measured region.
 */
void prepare_inputs(dudect_config_t* c, uint8_t* input_data, uint8_t* classes)
{
	for (size_t i = 0U; i < c->number_measurements; ++i)
	{
		uint8_t* ptr = input_data + i * c->chunk_size;
		classes[i] = (uint8_t)(fixture_word() & 1U);

		for (size_t j = 0U; j < c->chunk_size; ++j)
		{
			const size_t keylen = target == 2U ? 16U : 32U;
			ptr[j] = j < keylen ? (classes[i] == 0U ? 0U : (uint8_t)fixture_word()) : (uint8_t)(j * 29U + 17U);
		}
	}
}

/**
 * \brief Measure one selected operation with fixed public length and alignment.
 * \param data: Borrowed input of at least the configured chunk length.
 * \return One byte of the operation output.
 * \remarks Public input and output lengths are fixed per target.
 */
uint8_t do_one_computation(uint8_t* data)
{
	uint8_t hash[4129U];
	uint8_t res;

	switch (target)
	{
		case 0U:
		{
			/* Positive control: deliberately different public fixture workloads. */
			const size_t n = data[0U] == 0U ? 1U : 256U;

			for (size_t i = 0U; i < n; ++i)
			{
				control_sink += i + 1U;
			}

			res = (uint8_t)control_sink;
			break;
		}
		case 1U:
		{
			/* Negative control: identical operations for both fixture classes. */
			for (size_t i = 0U; i < 32U; ++i)
			{
				control_sink += i + 1U;
			}

			res = (uint8_t)control_sink;
			break;
		}
		case 2U:
		{
			uint8_t iv[16U] = { 0U };
			qsc_aes_keyparams kp = { .key = data, .keylen = 16U, .nonce = iv, .noncelen = 16U };
			qsc_aes_state ctx = { 0U };

			qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_128);
			qsc_aes_ecb_encrypt_block(&ctx, hash, data + 32U);
			qsc_aes_dispose(&ctx);
			res = hash[0U];
			break;
		}
		case 3U:
		{
			uint8_t iv[16U] = { 0U };
			qsc_aes_keyparams kp = { .key = data, .keylen = 32U, .nonce = iv, .noncelen = 16U };
			qsc_aes_state ctx = { 0U };

			qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_256);
			qsc_aes_ecb_encrypt_block(&ctx, hash, data + 32U);
			qsc_aes_dispose(&ctx);
			res = hash[0U];
			break;
		}
		case 4U:
		{
			uint8_t iv[16U] = { 0U };
			qsc_aes_keyparams kp = { .key = data, .keylen = 32U, .nonce = iv, .noncelen = 16U };
			qsc_aes_state ctx = { 0U };

			qsc_aes_initialize(&ctx, &kp, false, qsc_aes_cipher_256);
			qsc_aes_ecb_decrypt_block(&ctx, hash, data + 32U);
			qsc_aes_dispose(&ctx);
			res = hash[0U];
			break;
		}
		case 5U:
		{
			uint8_t iv[16U] = { 0U };
			qsc_aes_keyparams kp = { .key = data, .keylen = 32U, .nonce = iv, .noncelen = 16U };
			qsc_aes_state ctx = { 0U };

			qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_256);
			qsc_aes_ecb_encrypt_blocks(&ctx, hash, data + 32U, 64U);
			qsc_aes_dispose(&ctx);
			res = hash[0U];
			break;
		}
		case 6U:
		{
			uint8_t iv[16U] = { 0U };
			qsc_aes_keyparams kp = { .key = data, .keylen = 32U, .nonce = iv, .noncelen = 16U };
			qsc_aes_state ctx = { 0U };

			qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_256);
			qsc_aes_ctrle_transform(&ctx, hash, data + 32U, 65U);
			qsc_aes_dispose(&ctx);
			res = hash[0U];
			break;
		}
		case 7U:
		{
			uint8_t iv[16U] = { 0U };
			qsc_aes_keyparams kp = { .key = data, .keylen = 32U, .nonce = iv, .noncelen = 16U };
			qsc_aes_state ctx = { 0U };

			qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_256);
			qsc_aes_cbc_encrypt(&ctx, hash, data + 32U, 17U);
			qsc_aes_dispose(&ctx);
			res = hash[0U];
			break;
		}
		case 8U:
		{
			uint8_t iv[16U] = { 0U };
			qsc_aes_keyparams kp = { .key = data, .keylen = 32U, .nonce = iv, .noncelen = 12U };
			qsc_aes_gcm256_state ctx = { 0U };

			qsc_aes_gcm256_initialize(&ctx, &kp, true);
			qsc_aes_gcm256_set_associated(&ctx, data + 96U, 7U);
			/* Fixed public message reaches both GCM accelerated thresholds. */
			static const uint8_t public_message[4097U] = { 0U };

			qsc_aes_gcm256_encrypt(&ctx, hash, public_message, sizeof(public_message));
			qsc_aes_gcm256_dispose(&ctx);
			res = hash[0U];
			break;
		}
		case 9U:
		{
			uint8_t iv[16U] = { 0U };
			qsc_aes_keyparams kp = { .key = data, .keylen = 32U, .nonce = iv, .noncelen = 16U };
			qsc_aes_hba256_state ctx = { 0U };

			qsc_aes_hba256_initialize(&ctx, &kp, true);
			qsc_aes_hba256_set_associated(&ctx, data + 96U, 7U);
			(void)qsc_aes_hba256_transform(&ctx, hash, data + 32U, 17U);
			qsc_aes_hba256_dispose(&ctx);
			res = hash[0U];
			break;
		}
		default:
		{
			res = 0U;
			break;
		}
	}

	return res;
}

/**
 * \brief Execute one isolated measurement campaign.
 * \param argc: Argument count; must be three.
 * \param argv: Program, numeric public target (0..9), raw trace path.
 * \return Zero for a completed measurement; nonzero for input or I/O failure.
 * \remarks A detected timing difference is recorded in the result, not hidden
 * by process failure. The runner interprets controls and measurement outcomes.
 */
int main(int argc, char** argv)
{
	dudect_config_t config;
	dudect_ctx_t ctx;
	dudect_state_t status;
	FILE* fp;
	size_t batches;
	int res = 0;

	if (argc != 3 || argv[1U][0U] < '0' || argv[1U][0U] > '9' || argv[1U][1U] != '\0')
	{
		return 2;
	}

	target = (unsigned int)(argv[1U][0U] - '0');
	config.chunk_size = 112U;
	config.number_measurements = 50000U;
	fp = fopen(argv[2U], "wb");

	if (fp == NULL)
	{
		return 2;
	}

	dudect_init(&ctx, &config);
	status = DUDECT_NO_LEAKAGE_EVIDENCE_YET;
	batches = 0U;

	for (size_t i = 0U; i < 21U; ++i)
	{
		status = dudect_main(&ctx);
		++batches;

		if (i != 0U)
		{
			/* Preserve paired class and timing samples, excluding the sorted warm-up. */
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
			printf("QSA_RESULT %u %zu %.0f %.0f %.0f %.0f %.17g %d\n",
				target, batches, ctx.ttest_ctxs[0U]->n[0U], ctx.ttest_ctxs[0U]->n[1U],
				t->n[0U], t->n[1U], tv, status == DUDECT_LEAKAGE_FOUND ? 1 : 0);
		}
	}

	dudect_free(&ctx);

	if (fclose(fp) != 0)
	{
		res = 2;
	}

	return res;
}
