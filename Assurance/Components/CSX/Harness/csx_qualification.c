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

/** \file csx_qualification.c
 * \brief Public-fixture and lifecycle qualification for CSX.
 */
#include "csx.h"
#include "intutils.h"
#include "memutils.h"
#include <stdio.h>

/** \brief Compile-time backend correspondence guard. */
#if defined(QSA_EXPECT_SCALAR) && (defined(QSC_SYSTEM_HAS_AVX2) || defined(QSC_SYSTEM_HAS_AVX512) || defined(QSC_SYSTEM_ARM_INTRINSICS))
#	error Expected scalar CSX
#endif
#if defined(QSA_EXPECT_AVX2) && (!defined(QSC_SYSTEM_HAS_AVX2) || defined(QSC_SYSTEM_HAS_AVX512))
#	error Expected AVX2 CSX
#endif
#if defined(QSA_EXPECT_AVX512) && !defined(QSC_SYSTEM_HAS_AVX512)
#	error Expected AVX512 CSX
#endif
#if defined(QSA_EXPECT_ARM) && !defined(QSC_SYSTEM_ARM_INTRINSICS)
#	error Expected ARM CSX
#endif

/** \brief Read one public little-endian fixture field.
 * \param fp: Borrowed readable stream.
 * \param value: Writable decoded field.
 * \return True on complete read.
 */
static bool read_u16(FILE* fp, size_t* value)
{
	uint8_t b[2U];

	if (fread(b, 1U, sizeof(b), fp) != sizeof(b))
	{
		return false;
	}

	*value = (size_t)b[0U] | ((size_t)b[1U] << 8U);

	return true;
}

/** \brief Compare two historical chained known-answer records.
 * \return True on exact encryption and decryption agreement.
 */
static bool kat_test(void)
{
	uint8_t key[64U];
	uint8_t nonce[16U];
	uint8_t expected[384U];
	uint8_t output[192U];
	uint8_t msg[128U] = { 0U };
	uint8_t aad[20U];
	qsc_csx_state enc = { 0U };
	qsc_csx_state dec = { 0U };
	qsc_csx_keyparams kp = { .key = key, .keylen = sizeof(key), .nonce = nonce };
	FILE* fp = fopen("kat.bin", "rb");
	bool res;

	if (fp == NULL)
	{
		return false;
	}

	res = fread(key, 1U, sizeof(key), fp) == sizeof(key) &&
		fread(nonce, 1U, sizeof(nonce), fp) == sizeof(nonce) &&
		fread(expected, 1U, sizeof(expected), fp) == sizeof(expected) && fgetc(fp) == EOF;
	fclose(fp);

	if (!res)
	{
		return false;
	}

	qsc_memutils_set_value(aad, sizeof(aad), 1U);
	qsc_csx_initialize(&enc, &kp, true);
	qsc_csx_initialize(&dec, &kp, false);

	for (size_t i = 0U; i < 2U; ++i)
	{
		qsc_csx_set_associated(&enc, aad, sizeof(aad));
		qsc_csx_set_associated(&dec, aad, sizeof(aad));
		res = qsc_csx_transform(&enc, output, msg, sizeof(msg)) && res;
		res = qsc_intutils_verify(output, expected + i * sizeof(output), sizeof(output)) == 0 && res;
		res = qsc_csx_transform(&dec, output, expected + i * sizeof(output), sizeof(msg)) && res;
		res = qsc_intutils_verify(output, msg, sizeof(msg)) == 0 && res;
	}

	qsc_csx_dispose(&enc);
	qsc_csx_dispose(&dec);

	return res;
}

/** \brief Compare independent records including SIMD lengths and public nonce carry.
 * \return True on encryption, decryption and next-counter agreement.
 */
static bool reference_test(void)
{
	uint8_t key[64U];
	uint8_t nonce[16U];
	uint8_t info[72U];
	uint8_t aad[137U];
	uint8_t msg[4097U];
	uint8_t expected[4161U];
	uint8_t work[4161U];
	uint8_t stored[16U];
	uint8_t next[16U];
	qsc_csx_state ctx = { 0U };
	qsc_csx_keyparams kp = { .key = key, .keylen = sizeof(key), .nonce = nonce, .info = info };
	size_t il;
	size_t al;
	size_t ml;
	size_t count = 0U;
	bool res = true;
	FILE* fp = fopen("fixtures.bin", "rb");

	if (fp == NULL)
	{
		return false;
	}

	while (read_u16(fp, &il))
	{
		if (!read_u16(fp, &al) || !read_u16(fp, &ml) || il > sizeof(info) || al > sizeof(aad) ||
			ml == 0U || ml > sizeof(msg) || fread(key, 1U, sizeof(key), fp) != sizeof(key) ||
			fread(nonce, 1U, sizeof(nonce), fp) != sizeof(nonce) || fread(info, 1U, il, fp) != il ||
			fread(aad, 1U, al, fp) != al || fread(msg, 1U, ml, fp) != ml ||
			fread(expected, 1U, ml + 64U, fp) != ml + 64U)
		{
			res = false;
			break;
		}

		kp.infolen = il;
		qsc_csx_initialize(&ctx, &kp, true);
		qsc_csx_set_associated(&ctx, aad, al);
		qsc_memutils_copy(work, msg, ml);
		res = qsc_csx_transform(&ctx, work, work, ml) && qsc_intutils_verify(work, expected, ml + 64U) == 0;
		qsc_csx_store_nonce(&ctx, stored);
		qsc_memutils_copy(next, nonce, sizeof(next));

		for (size_t i = 0U; i < (ml + 127U) / 128U; ++i)
		{
			qsc_intutils_le8increment(next, sizeof(next));
		}

		res = qsc_intutils_verify(stored, next, sizeof(next)) == 0 && res;
		qsc_csx_dispose(&ctx);

		if (res)
		{
			qsc_csx_initialize(&ctx, &kp, false);
			qsc_csx_set_associated(&ctx, aad, al);
			res = qsc_csx_transform(&ctx, work, work, ml) && qsc_intutils_verify(work, msg, ml) == 0;
			qsc_csx_dispose(&ctx);
		}

		if (!res)
		{
			printf("Reference case %zu mismatch; payload %zu\n", count, ml);
			break;
		}

		++count;
	}

	res = res && feof(fp) && count == 28U;
	fclose(fp);
	printf("Reference records passed: %zu\n", count);

	return res;
}

/** \brief Verify matching chunks, AAD, in-place operation and nonce progression.
 * \return True on exact agreement.
 */
static bool stream_test(void)
{
	uint8_t key[64U] = { 0U };
	uint8_t nonce[16U] = { 0U };
	uint8_t msg[1155U];
	uint8_t work[1219U];
	uint8_t n1[16U];
	uint8_t n2[16U];
	uint8_t aad[7U] = { 1U };
	qsc_csx_state enc = { 0U };
	qsc_csx_state dec = { 0U };
	qsc_csx_keyparams kp = { .key = key, .keylen = sizeof(key), .nonce = nonce };
	bool res;

	for (size_t i = 0U; i < sizeof(msg); ++i)
	{
		msg[i] = (uint8_t)i;
	}

	qsc_memutils_copy(work, msg, sizeof(msg));
	qsc_csx_initialize(&enc, &kp, true);
	qsc_csx_initialize(&dec, &kp, false);
	qsc_csx_set_associated(&enc, aad, sizeof(aad));
	qsc_csx_set_associated(&dec, aad, sizeof(aad));
	res = qsc_csx_extended_transform(&enc, work, work, 131U, false);
	res = qsc_csx_extended_transform(&enc, work + 131U, work + 131U, 1024U, true) && res;
	res = qsc_csx_extended_transform(&dec, work, work, 131U, false) && res;
	res = qsc_csx_extended_transform(&dec, work + 131U, work + 131U, 1024U, true) && res;
	qsc_csx_store_nonce(&enc, n1);
	qsc_csx_store_nonce(&dec, n2);
	res = qsc_intutils_verify(work, msg, sizeof(msg)) == 0 &&
		qsc_intutils_verify(n1, n2, sizeof(n1)) == 0 && n1[0U] == 10U && res;
	qsc_csx_dispose(&enc);
	qsc_csx_dispose(&dec);

	return res;
}

/** \brief Verify finalized rejection preserves output and invalidates state.
 * \return True on the expected negative-path contract.
 */
static bool rejection_test(void)
{
	uint8_t key[64U] = { 0U };
	uint8_t nonce[16U] = { 0U };
	uint8_t input[1U] = { 0U };
	uint8_t ciphertext[65U];
	uint8_t output[1U] = { 0xA5U };
	qsc_csx_state enc = { 0U };
	qsc_csx_state dec = { 0U };
	qsc_csx_keyparams kp = { .key = key, .keylen = sizeof(key), .nonce = nonce };
	bool res;

	qsc_csx_initialize(&enc, &kp, true);
	res = qsc_csx_transform(&enc, ciphertext, input, sizeof(input));
	qsc_csx_initialize(&dec, &kp, false);
	ciphertext[64U] ^= 1U;
	res = !qsc_csx_transform(&dec, output, ciphertext, sizeof(input)) && output[0U] == 0xA5U && dec.counter == UINT64_MAX && res;
	res = !qsc_csx_transform(&dec, output, ciphertext, sizeof(input)) && output[0U] == 0xA5U && res;
	qsc_csx_dispose(&enc);
	qsc_csx_dispose(&dec);

	return res;
}

/** \brief Verify invalid initialization, AAD, zero length and counter limits.
 * \return True on expected rejection and state preservation.
 */
static bool boundary_test(void)
{
	uint8_t key[64U] = { 0U };
	uint8_t nonce[16U] = { 0U };
	uint8_t input[1U] = { 0U };
	uint8_t output[65U] = { 0xA5U };
	qsc_csx_state ctx = { 0U };
	qsc_csx_keyparams kp = { .key = key, .keylen = sizeof(key), .nonce = nonce };
	bool res;

	qsc_csx_initialize(&ctx, &kp, true);
	res = !qsc_csx_transform(&ctx, output, input, 0U) && ctx.counter == 0U;
	ctx.counter = UINT64_MAX - 1U;
	res = !qsc_csx_transform(&ctx, output, input, 1U) && res;
	qsc_memutils_set_value(nonce, sizeof(nonce), 0xFFU);
	qsc_csx_initialize(&ctx, &kp, true);
	res = !qsc_csx_transform(&ctx, output, input, 1U) && res;
	kp.keylen = 63U;
	qsc_csx_initialize(&ctx, &kp, true);
	res = ctx.counter == UINT64_MAX && res;
	kp.keylen = sizeof(key);
	qsc_csx_initialize(&ctx, &kp, true);
	qsc_csx_set_associated(&ctx, NULL, 1U);
	res = ctx.counter == UINT64_MAX && output[0U] == 0xA5U && res;
	qsc_csx_dispose(&ctx);

	return res;
}

/** \brief Emit the distinct named outcome.
 * \param id: Borrowed NUL-terminated test identifier and description.
 * \param res: Test outcome.
 * \return Unchanged test outcome.
 */
static bool report(const char* id, bool res)
{
	printf("[%s] %s\n", res ? "PASS" : "FAIL", id);

	if (!res)
	{
		printf("Diagnostic: the named comparison or state contract did not hold.\n");
	}

	return res;
}

/** \brief Execute the named tests sequentially.
 * \return Zero only if all tests pass.
 */
int main(void)
{
	bool res = true;

	printf("QRCS QSA-05A CSX qualification\n");
	res = report("QSA-CSX-FUNC-001 frozen chained KAT", kat_test()) && res;
	res = report("QSA-CSX-FUNC-002 independent reference", reference_test()) && res;
	res = report("QSA-CSX-STATE-001 incremental in-place", stream_test()) && res;
	res = report("QSA-CSX-STATE-002 finalized rejection", rejection_test()) && res;
	res = report("QSA-CSX-STATE-003 lifecycle limits", boundary_test()) && res;
	printf("Summary: %s\n", res ? "PASS" : "FAIL");

	return res ? 0 : 1;
}
