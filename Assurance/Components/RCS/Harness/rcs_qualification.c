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

/** \file rcs_qualification.c
 * \brief Public-fixture differential and lifecycle qualification.
 */
#include "rcs.h"
#include "memutils.h"
#include "rcs_test.h"
#include <stdio.h>
#include <string.h>

/** \brief Reject builds that do not select the requested public backend. */
#if defined(QSA_EXPECT_SCALAR) && (defined(QSC_SYSTEM_RCS_AESNI_ENABLED) || defined(QSC_SYSTEM_ARM_AES_ENABLED))
#	error Expected scalar RCS backend
#endif
#if defined(QSA_EXPECT_AESNI) && (!defined(QSC_SYSTEM_RCS_AESNI_ENABLED) || defined(QSC_SYSTEM_HAS_VAES512))
#	error Expected AES-NI RCS backend
#endif
#if defined(QSA_EXPECT_VAES256) && (!defined(QSC_SYSTEM_RCS_AESNI_ENABLED) || !defined(QSC_RCS_ENABLE_VAES256) || !defined(__VAES__) || !defined(__AVX2__) || defined(QSC_SYSTEM_HAS_VAES512))
#	error Expected VAES256 RCS backend
#endif
#if defined(QSA_EXPECT_VAES512) && !defined(QSC_SYSTEM_HAS_VAES512)
#	error Expected VAES512 RCS backend
#endif
#if defined(QSA_EXPECT_ARM) && !defined(QSC_SYSTEM_ARM_AES_ENABLED)
#	error Expected ARM AES RCS backend
#endif


/** \brief Output callback for retained original-source KATs.
 * \param input: Borrowed NUL-terminated diagnostic.
 */
void qsctest_print_safe(const char* input)
{
	printf("%s", input);
}

/** \brief Read one public little-endian unsigned 16-bit field.
 * \param fp: Borrowed fixture stream.
 * \param value: Writable decoded value.
 * \return True on complete read.
 */
static bool read_u16(FILE* fp, size_t* value)
{
	uint8_t data[2U];

	if (fread(data, 1U, sizeof(data), fp) != sizeof(data))
	{
		return false;
	}

	*value = (size_t)data[0U] | ((size_t)data[1U] << 8U);
	return true;
}

/** \brief Execute independent one-shot reference records and decrypt them.
 * \return True if all 56 complete records match exactly.
 */
static bool reference_test(void)
{
	uint8_t key[64U];
	uint8_t nonce[32U];
	uint8_t info[136U];
	uint8_t aad[137U];
	uint8_t msg[4097U];
	uint8_t expected[4161U];
	uint8_t enc[4161U];
	uint8_t dec[4097U];
	qsc_rcs_state ctx;
	qsc_rcs_keyparams kp;
	size_t k;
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

	while (read_u16(fp, &k))
	{
		if (!read_u16(fp, &il) || !read_u16(fp, &al) || !read_u16(fp, &ml) ||
			(k != 32U && k != 64U) || il > sizeof(info) || al > sizeof(aad) || ml > sizeof(msg) ||
			fread(key, 1U, k, fp) != k || fread(nonce, 1U, sizeof(nonce), fp) != sizeof(nonce) ||
			fread(info, 1U, il, fp) != il || fread(aad, 1U, al, fp) != al ||
			fread(msg, 1U, ml, fp) != ml || fread(expected, 1U, ml + k, fp) != ml + k)
		{
			res = false;
			break;
		}

		kp.key = key;
		kp.keylen = k;
		kp.nonce = nonce;
		kp.info = info;
		kp.infolen = il;
		qsc_rcs_initialize(&ctx, &kp, true);
		qsc_rcs_set_associated(&ctx, aad, al);
		res = qsc_rcs_transform(&ctx, enc, msg, ml) && memcmp(enc, expected, ml + k) == 0;
		qsc_rcs_dispose(&ctx);

		if (res)
		{
			qsc_rcs_initialize(&ctx, &kp, false);
			qsc_rcs_set_associated(&ctx, aad, al);
			res = qsc_rcs_transform(&ctx, dec, expected, ml) && memcmp(dec, msg, ml) == 0;
			qsc_rcs_dispose(&ctx);
		}

		if (!res)
		{
			printf("Reference mismatch at case %zu; key %zu; message %zu\n", count, k, ml);
			break;
		}

		++count;
	}

	res = res && feof(fp) && count == 56U;
	fclose(fp);
	printf("Reference records passed: %zu\n", count);
	return res;
}

/** \brief Verify matching chunk boundaries, independent states and exact in-place operation.
 * \param keylen: Public key size in bytes, 32 or 64.
 * \return True on all exact comparisons.
 */
static bool stream_test(size_t keylen)
{
	uint8_t key[64U] = { 0U };
	uint8_t nonce[32U] = { 0U };
	uint8_t msg[97U];
	uint8_t work[161U];
	uint8_t n1[32U];
	uint8_t n2[32U];
	qsc_rcs_state enc;
	qsc_rcs_state dec;
	qsc_rcs_keyparams kp = { .key = key, .keylen = keylen, .nonce = nonce };
	bool res;

	for (size_t i = 0U; i < sizeof(msg); ++i)
	{
		msg[i] = (uint8_t)i;
	}

	qsc_memutils_copy(work, msg, sizeof(msg));
	qsc_rcs_initialize(&enc, &kp, true);
	qsc_rcs_initialize(&dec, &kp, false);
	res = qsc_rcs_extended_transform(&enc, work, work, 33U, false);
	res = qsc_rcs_extended_transform(&enc, work + 33U, work + 33U, 64U, true) && res;
	res = qsc_rcs_extended_transform(&dec, work, work, 33U, false) && res;
	res = qsc_rcs_extended_transform(&dec, work + 33U, work + 33U, 64U, true) && res;
	qsc_rcs_store_nonce(&enc, n1);
	qsc_rcs_store_nonce(&dec, n2);
	res = res && memcmp(work, msg, sizeof(msg)) == 0 && memcmp(n1, n2, sizeof(n1)) == 0 && n1[0U] == 4U;
	qsc_rcs_dispose(&enc);
	qsc_rcs_dispose(&dec);
	return res;
}

/** \brief Verify the 256-bit profile's streaming lifecycle. \return True on success. */
static bool stream256_test(void)
{
	return stream_test(32U);
}

/** \brief Verify the 512-bit profile's streaming lifecycle. \return True on success. */
static bool stream512_test(void)
{
	return stream_test(64U);
}

/** \brief Emit an individual named outcome.
 * \param id: Borrowed stable test identifier.
 * \param res: Test outcome.
 * \return Unmodified outcome.
 */
static bool report(const char* id, bool res)
{
	printf("[%s] %s\n", res ? "PASS" : "FAIL", id);
	return res;
}

/** \brief Run the direct sequential assurance tests. \return Zero only if all pass. */
int main(void)
{
	bool res = true;

	res = report("QSA-RCS-FUNC-001 frozen RCS256 KATs", qsctest_rcs256_kat()) && res;
	res = report("QSA-RCS-FUNC-002 frozen RCS512 KATs", qsctest_rcs512_kat()) && res;
	res = report("QSA-RCS-FUNC-003 independent reference records", reference_test()) && res;
	res = report("QSA-RCS-STATE-001 RCS256 streaming and in-place", stream256_test()) && res;
	res = report("QSA-RCS-STATE-002 RCS512 streaming and in-place", stream512_test()) && res;
	printf("Summary: %s\n", res ? "PASS" : "FAIL");
	return res ? 0 : 1;
}
