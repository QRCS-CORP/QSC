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

/**
 * \file rcs_closeout.c
 * \brief Supplemental negative-path qualification using synthetic inputs.
 */
#include "rcs.h"
#include "intutils.h"
#include <stdio.h>

/**
 * \brief Test disposal after an invalid key length supplied to initialization.
 * \return True if the state is rejected and the output is unchanged.
 */
static bool invalid_initialization_test(void)
{
	uint8_t key[32U] = { 0U };
	uint8_t nonce[32U] = { 0U };
	uint8_t input[1U] = { 0U };
	uint8_t output[33U] = { 0U };
	uint8_t expected[33U] = { 0U };
	qsc_rcs_state ctx = { 0U };
	qsc_rcs_keyparams kp = { 0U };
	bool res;

	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
	qsc_rcs_initialize(&ctx, &kp, true);
	res = ctx.rounds != 0U;
	kp.keylen = sizeof(key) - 1U;
	qsc_rcs_initialize(&ctx, &kp, true);
	res = res && ctx.rounds == 0U && ctx.roundkeylen == 0U && ctx.counter == 0U;
	res = !qsc_rcs_transform(&ctx, output, input, sizeof(input)) && res;
	res = qsc_intutils_verify(output, expected, sizeof(output)) == 0 && res;
	qsc_rcs_dispose(&ctx);

	return res;
}

/**
 * \brief Test disposal after invalid nonempty associated data.
 * \return True if the state is rejected and the output is unchanged.
 */
static bool invalid_associated_test(void)
{
	uint8_t key[32U] = { 0U };
	uint8_t nonce[32U] = { 0U };
	uint8_t input[1U] = { 0U };
	uint8_t output[33U] = { 0U };
	uint8_t expected[33U] = { 0U };
	qsc_rcs_state ctx = { 0U };
	qsc_rcs_keyparams kp = { 0U };
	bool res;

	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
	qsc_rcs_initialize(&ctx, &kp, true);
	res = ctx.rounds != 0U;
	qsc_rcs_set_associated(&ctx, NULL, 1U);
	res = res && ctx.rounds == 0U && ctx.roundkeylen == 0U && ctx.counter == 0U;
	res = !qsc_rcs_transform(&ctx, output, input, sizeof(input)) && res;
	res = qsc_intutils_verify(output, expected, sizeof(output)) == 0 && res;
	qsc_rcs_dispose(&ctx);

	return res;
}

/**
 * \brief Test rejection of an invalid final tag following a non-final chunk.
 * \param keylen: Public key length, 32 or 64 bytes.
 * \return True if the final output is unchanged and the receiving state is disposed.
 * \details The earlier non-final output is a synthetic quarantine buffer; it is never released.
 */
static bool incremental_rejection_test(size_t keylen)
{
	uint8_t key[64U] = { 0U };
	uint8_t nonce[32U] = { 0U };
	uint8_t input[2U] = { 0U, 1U };
	uint8_t first[1U] = { 0U };
	uint8_t final[65U] = { 0U };
	uint8_t quarantine[1U] = { 0U };
	uint8_t output[1U] = { 0xA5U };
	qsc_rcs_state enc = { 0U };
	qsc_rcs_state dec = { 0U };
	qsc_rcs_keyparams kp = { 0U };
	bool res;

	kp.key = key;
	kp.keylen = keylen;
	kp.nonce = nonce;
	qsc_rcs_initialize(&enc, &kp, true);
	qsc_rcs_initialize(&dec, &kp, false);
	res = qsc_rcs_extended_transform(&enc, first, input, 1U, false);
	res = qsc_rcs_extended_transform(&enc, final, input + 1U, 1U, true) && res;
	res = qsc_rcs_extended_transform(&dec, quarantine, first, 1U, false) && res;
	final[keylen] ^= 1U;
	res = !qsc_rcs_extended_transform(&dec, output, final, 1U, true) && res;
	res = output[0U] == 0xA5U && dec.rounds == 0U && dec.roundkeylen == 0U && dec.counter == 0U && res;
	quarantine[0U] = 0U;
	qsc_rcs_dispose(&enc);
	qsc_rcs_dispose(&dec);

	return res;
}

/**
 * \brief Test RCS-256 incremental finalization rejection.
 * \return True on correct rejection and disposal.
 */
static bool incremental_256_test(void)
{
	return incremental_rejection_test(QSC_RCS256_KEY_SIZE);
}

/**
 * \brief Test RCS-512 incremental finalization rejection.
 * \return True on correct rejection and disposal.
 */
static bool incremental_512_test(void)
{
	return incremental_rejection_test(QSC_RCS512_KEY_SIZE);
}

/**
 * \brief Print the distinct outcome of a named supplemental test.
 * \param name: Borrowed NUL-terminated test identifier and description.
 * \param result: Test outcome.
 * \return Unchanged test outcome.
 */
static bool report(const char* name, bool result)
{
	printf("[%s] %s\n", result ? "PASS" : "FAIL", name);

	if (!result)
	{
		printf("Diagnostic: expected rejection, unchanged output and cleared state were not all established.\n");
	}

	return result;
}

/**
 * \brief Execute the four supplemental tests sequentially.
 * \return Zero only if all tests pass; otherwise one.
 */
int main(void)
{
	bool res = true;

	printf("QRCS QSA-04 supplemental negative-path qualification\n");
	res = report("QSA-RCS-NEG-001 invalid initialization", invalid_initialization_test()) && res;
	res = report("QSA-RCS-NEG-002 invalid associated data", invalid_associated_test()) && res;
	res = report("QSA-RCS-NEG-003 RCS-256 incremental rejection", incremental_256_test()) && res;
	res = report("QSA-RCS-NEG-004 RCS-512 incremental rejection", incremental_512_test()) && res;
	printf("Summary: %s\n", res ? "PASS" : "FAIL");

	return res ? 0 : 1;
}
