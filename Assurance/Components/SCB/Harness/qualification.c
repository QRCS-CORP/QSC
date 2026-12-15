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
 * \brief QSA-05B SCB native qualification with public deterministic fixtures.
 */
#include "scb.h"
#include "memutils.h"
#include "intutils.h"
#include <stdio.h>
#include <stdlib.h>

/*! \brief Compare a disposed state by documented fields, not struct padding.
 * \param ctx: Borrowed SCB state.
 * \return True when all documented fields are cleared.
 */
static bool scb_cleared(const qsc_scb_state* ctx)
{
	const uint8_t zeros[64U] = { 0U };
	return qsc_memutils_are_equal(ctx->ckey, zeros, sizeof(zeros)) && ctx->cpuc == 0U && ctx->memc == 0U && ctx->klen == 0U && ctx->rate == qsc_keccak_rate_none;
}

/*! \brief Check the repository's frozen public known-answer vector.
 * \param seed: Borrowed seed of length klen bytes.
 * \param klen: Seed length, 32 or 64 bytes.
 * \param expected: Borrowed expected klen-byte output.
 * \return True on successful generation, comparison and disposal.
 */
static bool scb_kat(const uint8_t* seed, size_t klen, const uint8_t* expected)
{
	qsc_scb_state ctx = { 0U };
	uint8_t output[64U] = { 0U };
	bool res;

	qsc_scb_initialize(&ctx, seed, klen, NULL, 0U, 1U, 1U);
	res = qsc_scb_generate(&ctx, output, klen) && qsc_memutils_are_equal(output, expected, klen);
	qsc_scb_dispose(&ctx);
	return res && scb_cleared(&ctx);
}

/*! \brief Test the frozen SCB-256 known-answer vector.
 * \return True on match.
 */
static bool scb_256_kat(void)
{
	const uint8_t seed[32U] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 };
	const uint8_t expected[32U] = { 0x8DU,0xFDU,0x94U,0xA8U,0xF6U,0x90U,0xDDU,0x9FU,0x7FU,0xA9U,0x81U,0x80U,0x88U,0x05U,0x0AU,0x25U,0x6FU,0xD6U,0xB1U,0xDEU,0xE9U,0xF3U,0xAFU,0x7CU,0xC0U,0x39U,0x93U,0x68U,0x3DU,0x54U,0x18U,0x24U };
	return scb_kat(seed, sizeof(seed), expected);
}

/*! \brief Test the frozen SCB-512 known-answer vector.
 * \return True on match.
 */
static bool scb_512_kat(void)
{
	const uint8_t seed[64U] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47 };
	const uint8_t expected[64U] = { 0xE0U,0x35U,0xE4U,0x6CU,0x1BU,0xE6U,0xC3U,0xBCU,0x4FU,0x91U,0xF2U,0xB4U,0xB9U,0x83U,0xB1U,0x91U,0x48U,0x68U,0x84U,0xEBU,0x3EU,0xF6U,0x5AU,0x50U,0x10U,0x64U,0xFAU,0x40U,0x16U,0xE8U,0x4EU,0x7EU,0xB7U,0xB5U,0xABU,0x4BU,0xFFU,0x88U,0x58U,0x99U,0x33U,0x37U,0x7BU,0x43U,0xAAU,0xA2U,0x70U,0x9FU,0x2DU,0x84U,0x91U,0x82U,0x6FU,0xECU,0xC4U,0xDDU,0x79U,0x11U,0x02U,0x75U,0xEFU,0x68U,0x63U,0xA6U };
	return scb_kat(seed, sizeof(seed), expected);
}

/*! \brief Read an exact public fixture record segment.
 * \param fp: Borrowed open binary stream.
 * \param dst: Writable buffer of at least length bytes.
 * \param length: Requested byte count.
 * \return True on complete read.
 */
static bool scb_read(FILE* fp, uint8_t* dst, size_t length)
{
	return fread(dst, 1U, length, fp) == length;
}

/*! \brief Check independent reference records, state transitions and output canaries.
 * \param path: Borrowed path to generated binary fixture file.
 * \return True when every record matches and no trailing data exists.
 * \note Fixture records are limited to public costs 1..2 and output 1..273 bytes.
 */
static bool scb_reference(const char* path)
{
	FILE* fp;
	uint8_t hdr[6U];
	uint8_t seed[64U];
	uint8_t info[32U];
	uint8_t update[17U];
	uint8_t initial[64U];
	uint8_t firstkey[64U];
	uint8_t updated[64U];
	uint8_t finalkey[64U];
	uint8_t expected[273U];
	uint8_t second[273U];
	uint8_t out[275U];
	qsc_scb_state ctx = { 0U };
	size_t len;
	size_t klen;
	size_t count;
	bool res;

	fp = fopen(path, "rb");
	res = fp != NULL;
	count = 0U;

	if (res)
	{
		for (size_t n = 0U; n < 10U && res; ++n)
		{
			res = scb_read(fp, hdr, sizeof(hdr));
			if (!res)
			{
				break;
			}

			klen = hdr[0U];
			len = (size_t)hdr[4U] + (size_t)hdr[5U] * 256U;
			if ((klen != 32U && klen != 64U) || hdr[1U] > sizeof(info) || hdr[2U] < 1U || hdr[2U] > 2U || hdr[3U] < 1U || hdr[3U] > 2U || len < 1U || len > sizeof(expected))
			{
				res = false;
				break;
			}

			res = scb_read(fp, seed, klen) && scb_read(fp, info, hdr[1U]) && scb_read(fp, update, sizeof(update)) && scb_read(fp, initial, klen) && scb_read(fp, firstkey, klen) && scb_read(fp, updated, klen) && scb_read(fp, finalkey, klen) && scb_read(fp, expected, len) && scb_read(fp, second, len);
			if (!res)
			{
				break;
			}

			qsc_scb_initialize(&ctx, seed, klen, info, hdr[1U], hdr[2U], hdr[3U]);
			res = ctx.klen == klen && ctx.cpuc == hdr[2U] && ctx.memc == hdr[3U] && qsc_memutils_are_equal(ctx.ckey, initial, klen);
			if (res)
			{
				out[0U] = 0xA5U;
				out[len + 1U] = 0x5AU;
				res = qsc_scb_generate(&ctx, out + 1U, len) && out[0U] == 0xA5U && out[len + 1U] == 0x5AU && qsc_memutils_are_equal(out + 1U, expected, len) && qsc_memutils_are_equal(ctx.ckey, firstkey, klen);
			}
			if (res)
			{
				qsc_scb_update(&ctx, update, sizeof(update));
				res = qsc_memutils_are_equal(ctx.ckey, updated, klen) && qsc_scb_generate(&ctx, out + 1U, len) && out[0U] == 0xA5U && out[len + 1U] == 0x5AU && qsc_memutils_are_equal(out + 1U, second, len) && qsc_memutils_are_equal(ctx.ckey, finalkey, klen);
			}
			qsc_scb_dispose(&ctx);
			res = res && scb_cleared(&ctx);
			if (!res)
			{
				printf("SCB reference mismatch at record %zu (seed length %zu, output %zu)\n", n, klen, len);
			}
			else
			{
				++count;
			}
		}
		res = res && count == 10U && fgetc(fp) == EOF && !ferror(fp);
		if (fclose(fp) != 0)
		{
			res = false;
		}
	}
	printf("Reference records completed: %zu/10\n", count);
	return res;
}

/*! \brief Check documented release-mode invalid parameter and disposal behavior.
 * \return True if invalid initializations dispose the context and rejected output stays unchanged.
 */
static bool scb_lifecycle(void)
{
	qsc_scb_state ctx = { 0U };
	const uint8_t seed[64U] = { 1U };
	uint8_t out[1U] = { 0xA5U };
	bool res;

	qsc_scb_initialize(&ctx, seed, 32U, NULL, 0U, 1U, 1U);
	res = !qsc_scb_generate(&ctx, out, 0U) && out[0U] == 0xA5U;
	qsc_scb_initialize(&ctx, seed, 31U, NULL, 0U, 1U, 1U);
	res = res && scb_cleared(&ctx) && !qsc_scb_generate(&ctx, out, sizeof(out));
	qsc_scb_initialize(&ctx, seed, 64U, NULL, 0U, 0U, 1U);
	res = res && scb_cleared(&ctx);
	qsc_scb_initialize(&ctx, seed, 64U, NULL, 0U, 1001U, 1U);
	res = res && scb_cleared(&ctx);
	qsc_scb_initialize(&ctx, seed, 64U, NULL, 0U, 1U, 0U);
	res = res && scb_cleared(&ctx);
	qsc_scb_initialize(&ctx, seed, 64U, NULL, 0U, 1U, 129U);
	res = res && scb_cleared(&ctx);
	qsc_scb_initialize(&ctx, seed, 64U, NULL, 1U, 1U, 1U);
	res = res && scb_cleared(&ctx);
	qsc_scb_initialize(&ctx, seed, 64U, NULL, 0U, 1000U, 128U);
	res = res && ctx.cpuc == 1000U && ctx.memc == 128U && ctx.klen == 64U;
	qsc_scb_dispose(&ctx);
	qsc_scb_update(&ctx, seed, sizeof(seed));
	res = res && scb_cleared(&ctx) && !qsc_scb_generate(&ctx, out, sizeof(out)) && out[0U] == 0xA5U;
	if (!res)
	{
		puts("SCB invalid-parameter, upper-cost initialization or disposed-output contract mismatch");
	}
	return res;
}

/*! \brief Standalone CI qualification driver, no interactive blocking.
 * \param argc: Argument count; must be two.
 * \param argv: Program name and public reference fixture path.
 * \return Zero if every named test passes; nonzero otherwise.
 */
int main(int argc, char** argv)
{
	unsigned int passed = 0U;
	unsigned int failed = 0U;

	if (argc != 2)
	{
		return EXIT_FAILURE;
	}
	puts("QRCS QSA-05B SCB native qualification");
	if (scb_256_kat())
	{
		puts("[PASS] QSA-SCB-FUNC-001 SCB-256 frozen known-answer vector");
		++passed;
	}
	else
	{
		puts("[FAIL] QSA-SCB-FUNC-001 SCB-256 frozen vector or disposal mismatch");
		++failed;
	}
	if (scb_512_kat())
	{
		puts("[PASS] QSA-SCB-FUNC-002 SCB-512 frozen known-answer vector");
		++passed;
	}
	else
	{
		puts("[FAIL] QSA-SCB-FUNC-002 SCB-512 frozen vector or disposal mismatch");
		++failed;
	}
	if (scb_reference(argv[1U]))
	{
		puts("[PASS] QSA-SCB-FUNC-003 Independent sequences and state agreement");
		++passed;
	}
	else
	{
		puts("[FAIL] QSA-SCB-FUNC-003 Independent sequence, state, bounds or fixture mismatch");
		++failed;
	}
	if (scb_lifecycle())
	{
		puts("[PASS] QSA-SCB-STATE-001 Invalid parameters and lifecycle contracts");
		++passed;
	}
	else
	{
		puts("[FAIL] QSA-SCB-STATE-001 Invalid parameters or lifecycle contract");
		++failed;
	}
	printf("Summary: %u passed, %u failed\n", passed, failed);
	return failed == 0U ? EXIT_SUCCESS : EXIT_FAILURE;
}
