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
 * \brief QSA-05C public synthetic tag, field and lifecycle qualification.
 * \details Input records are generated independently; no production keys are used.
 */
#include "qmac.h"
#include "intutils.h"
#include "memutils.h"
#include <stdio.h>
#include <stdlib.h>

/*! \brief Expected field backend: 0 portable, 1 PCLMUL, 2 PMULL. */
#ifndef QSA_EXPECT_FIELD
#define QSA_EXPECT_FIELD 0
#endif
#if QSA_EXPECT_FIELD == 1 && !defined(QSC_SYSTEM_HAS_PCLMUL)
#error PCLMUL profile not compiled
#elif QSA_EXPECT_FIELD == 2 && !defined(QSC_SYSTEM_ARM_AES_ENABLED)
#error PMULL profile not compiled
#elif QSA_EXPECT_FIELD == 0 && (defined(QSC_SYSTEM_HAS_PCLMUL) || defined(QSC_SYSTEM_ARM_AES_ENABLED))
#error Portable profile unexpectedly accelerated
#endif

/*! \brief Read a fixed-size fixture segment.
 * \param file: Borrowed open input stream.
 * \param output: Writable length-byte buffer.
 * \param length: Number of requested bytes.
 * \return True on complete read; false on short read or error.
 */
static bool read_exact(FILE* file, uint8_t* output, size_t length)
{
	return length == 0U || fread(output, 1U, length, file) == length;
}

/*! \brief Check documented QMAC state fields after disposal.
 * \param ctx: Borrowed state, not modified.
 * \return True if all secret-bearing fields and metadata are clear.
 */
static bool cleared(const qsc_qmac_state* ctx)
{
	const uint8_t zero[32U] = { 0U };
	return !ctx->initialized && ctx->position == 0U && ctx->msglen == 0U &&
		qsc_memutils_are_equal((const uint8_t*)ctx->F, zero, sizeof(zero)) &&
		qsc_memutils_are_equal((const uint8_t*)ctx->H, zero, sizeof(zero)) &&
		qsc_memutils_are_equal((const uint8_t*)ctx->Y, zero, sizeof(zero)) &&
		qsc_memutils_are_equal(ctx->buffer, zero, sizeof(zero));
}

/*! \brief Check the actual QMAC multiplication path with synthetic field operands.
 * \param path: Readable fixture path; opened and closed locally.
 * \return True if every record and its state accounting agree.
 */
static bool field_test(const char* path)
{
	FILE* file = fopen(path, "rb");
	uint8_t count[4U];
	uint8_t record[96U];
	uint8_t actual[32U];
	qsc_qmac_state ctx = { 0U };
	bool res = false;

	if (file != NULL)
	{
		res = read_exact(file, count, sizeof(count)) && qsc_intutils_le8to32(count) == 641U;
		for (size_t i = 0U; i < 641U && res; ++i)
		{
			res = read_exact(file, record, sizeof(record));
			if (res)
			{
				/* Harness-only state injection to isolate actual full-block arithmetic. */
				qsc_qmac_dispose(&ctx);
				ctx.initialized = true;
				for (size_t j = 0U; j < 4U; ++j)
				{
					ctx.H[j] = qsc_intutils_le8to64(record + j * 8U);
				}
				qsc_qmac_update(&ctx, record + 32U, 32U);
				for (size_t j = 0U; j < 4U; ++j)
				{
					qsc_intutils_le64to8(actual + j * 8U, ctx.Y[j]);
				}
				res = qsc_memutils_are_equal(actual, record + 64U, 32U) && ctx.msglen == 32U && ctx.position == 0U;
			}
			if (!res)
			{
				printf("Field fixture %zu failed -FIELD\n", i);
			}
		}
		res = res && fgetc(file) == EOF && !ferror(file);
		if (fclose(file) != 0)
		{
			res = false;
		}
	}
	qsc_qmac_dispose(&ctx);
	return res;
}

/*! \brief Reconcile one-shot and streaming QMAC against independent tags.
 * \param path: Readable fixture path; opened and closed locally.
 * \return True for all 49 records and guard/erasure checks.
 */
static bool tag_test(const char* path)
{
	FILE* file = fopen(path, "rb");
	uint8_t count[4U];
	uint8_t head[5U];
	uint8_t key[64U];
	uint8_t nonce[32U];
	uint8_t info[32U];
	uint8_t message[513U];
	uint8_t expected[32U];
	uint8_t guarded[34U];
	qsc_qmac_keyparams kp = { 0U };
	qsc_qmac_state ctx = { 0U };
	size_t length;
	size_t pos;
	size_t take;
	bool res = false;

	if (file != NULL)
	{
		res = read_exact(file, count, sizeof(count)) && qsc_intutils_le8to32(count) == 49U;
		for (size_t i = 0U; i < 49U && res; ++i)
		{
			res = read_exact(file, head, sizeof(head));
			if (!res)
			{
				break;
			}
			length = (size_t)head[3U] | ((size_t)head[4U] << 8U);
			res = head[0U] > 0U && head[0U] <= sizeof(key) && head[1U] <= sizeof(nonce) && head[2U] <= sizeof(info) && length <= sizeof(message) &&
				read_exact(file, key, head[0U]) && read_exact(file, nonce, head[1U]) && read_exact(file, info, head[2U]) &&
				read_exact(file, message, length) && read_exact(file, expected, sizeof(expected));
			if (!res)
			{
				break;
			}
			kp.key = key;
			kp.keylen = head[0U];
			kp.nonce = head[1U] != 0U ? nonce : NULL;
			kp.noncelen = head[1U];
			kp.info = head[2U] != 0U ? info : NULL;
			kp.infolen = head[2U];
			qsc_memutils_set_value(guarded, sizeof(guarded), 0xA5U);
			if (length != 0U)
			{
				qsc_qmac_compute(guarded + 1U, &kp, message, length);
				res = qsc_memutils_are_equal(guarded + 1U, expected, sizeof(expected)) && guarded[0U] == 0xA5U && guarded[33U] == 0xA5U;
			}
			if (res)
			{
				qsc_memutils_set_value(guarded, sizeof(guarded), 0xA5U);
				qsc_qmac_initialize(&ctx, &kp);
				res = ctx.initialized;
				pos = 0U;
				while (pos < length && res)
				{
					take = 1U + pos % 43U;
					if (take > length - pos)
					{
						take = length - pos;
					}
					qsc_qmac_update(&ctx, message + pos, take);
					pos += take;
					res = ctx.msglen == pos && ctx.position == pos % 32U;
				}
				qsc_qmac_finalize(&ctx, guarded + 1U);
				res = res && cleared(&ctx) && qsc_memutils_are_equal(guarded + 1U, expected, sizeof(expected)) && guarded[0U] == 0xA5U && guarded[33U] == 0xA5U;
			}
			if (!res)
			{
				printf("Tag fixture %zu, length %zu failed -TAG\n", i, length);
			}
		}
		res = res && fgetc(file) == EOF && !ferror(file);
		if (fclose(file) != 0)
		{
			res = false;
		}
	}
	qsc_qmac_dispose(&ctx);
	return res;
}

/*! \brief Validate disposed and rejected-parameter behavior with public fixtures.
 * \return True if invalid states preserve output and documented fields clear.
 */
static bool lifecycle_test(void)
{
	uint8_t key[32U] = { 1U };
	uint8_t nonce[32U] = { 2U };
	uint8_t data[1U] = { 3U };
	uint8_t output[32U];
	qsc_qmac_state ctx = { 0U };
	qsc_qmac_keyparams kp = { 0U };
	bool res;

	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
	kp.noncelen = sizeof(nonce);
	qsc_qmac_initialize(&ctx, &kp);
	qsc_qmac_update(&ctx, data, sizeof(data));
	qsc_qmac_dispose(&ctx);
	res = cleared(&ctx);
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	qsc_qmac_update(&ctx, data, sizeof(data));
	qsc_qmac_finalize(&ctx, output);
	res = res && cleared(&ctx) && qsc_memutils_array_uniform(output, sizeof(output)) && output[0U] == 0xA5U;
	qsc_qmac_initialize(&ctx, &kp);
	kp.nonce = NULL;
	qsc_qmac_initialize(&ctx, &kp);
	res = res && cleared(&ctx);
	qsc_qmac_compute(output, &kp, data, sizeof(data));
	res = res && qsc_memutils_array_uniform(output, sizeof(output)) && output[0U] == 0xA5U;
	kp.nonce = nonce;
	qsc_qmac_compute(output, &kp, data, 0U);
	res = res && qsc_memutils_array_uniform(output, sizeof(output)) && output[0U] == 0xA5U;
	qsc_qmac_dispose(&ctx);
	return res;
}

/*! \brief Noninteractive qualification driver; explicit named tests.
 * \param argc: Expected 3.
 * \param argv: Program and two fixture paths (field, tag).
 * \return Zero for all groups passing; nonzero on any failure.
 */
int main(int argc, char** argv)
{
	unsigned int passed = 0U;
	unsigned int failed = 0U;

	if (argc != 3)
	{
		return EXIT_FAILURE;
	}
	printf("QSA-05C QMAC qualification; field profile %d\n", QSA_EXPECT_FIELD);
	if (field_test(argv[1U]))
	{
		puts("[PASS] QSA-QMAC-FIELD-001 641 independent field products");
		++passed;
	}
	else
	{
		puts("[FAIL] QSA-QMAC-FIELD-001 Field representation or product mismatch");
		++failed;
	}
	if (tag_test(argv[2U]))
	{
		puts("[PASS] QSA-QMAC-FUNC-001 49 independent tags and streaming records");
		++passed;
	}
	else
	{
		puts("[FAIL] QSA-QMAC-FUNC-001 Tag, streaming, guard or erasure mismatch");
		++failed;
	}
	if (lifecycle_test())
	{
		puts("[PASS] QSA-QMAC-STATE-001 Lifecycle rejection and state clearing");
		++passed;
	}
	else
	{
		puts("[FAIL] QSA-QMAC-STATE-001 Lifecycle or output preservation mismatch");
		++failed;
	}
	printf("Summary: %u passed, %u failed\n", passed, failed);
	return failed == 0U ? EXIT_SUCCESS : EXIT_FAILURE;
}
