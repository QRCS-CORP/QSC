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

/** \file rcs_contract.c
 * \brief Bounded RCS implementation contracts. All fixture storage is local.
 */
#include "rcs.h"

#if defined(QSC_SYSTEM_RCS_AESNI_ENABLED) || defined(QSC_SYSTEM_ARM_AES_ENABLED)
#	error Expected scalar model
#endif

/** \brief Verify that the checker detects a false assertion. */
void qsa_cbmc_positive(void)
{
	uint64_t value;

	__CPROVER_havoc_object(&value);
	__CPROVER_assert(value == 0U, "positive control must fail");
}

/** \brief Verify that the checker accepts an identity. */
void qsa_cbmc_negative(void)
{
	uint64_t value;

	__CPROVER_havoc_object(&value);
	__CPROVER_assert((value ^ value) == 0U, "negative control identity");
}

/** \brief Check all bytes of a borrowed field.
 * \param data: Readable bytes.
 * \param length: Number of bytes.
 * \return True if the field is entirely zero.
 */
static bool cleared(const uint8_t* data, size_t length)
{
	bool res = true;

	for (size_t i = 0U; i < length; ++i)
	{
		res = (data[i] == 0U) && res;
	}

	return res;
}

/** \brief Verify actual disposal of arbitrary initialized storage and invalid-state rejection. */
void qsa_cbmc_erasure(void)
{
	qsc_rcs_state ctx;
	uint8_t input[1U] = { 0U };
	uint8_t output[65U] = { 0U };

	__CPROVER_havoc_object(&ctx);
	qsc_rcs_dispose(&ctx);
	__CPROVER_assert(cleared((const uint8_t*)ctx.roundkeys, sizeof(ctx.roundkeys)), "round keys cleared");
	__CPROVER_assert(cleared(ctx.nonce, sizeof(ctx.nonce)), "nonce cleared");
	__CPROVER_assert(cleared((const uint8_t*)ctx.kstate.state, sizeof(ctx.kstate.state)), "MAC lanes cleared");
	__CPROVER_assert(cleared(ctx.kstate.buffer, sizeof(ctx.kstate.buffer)), "MAC buffer cleared");
	__CPROVER_assert(ctx.kstate.position == 0U && ctx.counter == 0U && ctx.rounds == 0U &&
		ctx.roundkeylen == 0U && !ctx.encrypt, "metadata cleared");
	__CPROVER_assert(!qsc_rcs_transform(&ctx, output, input, sizeof(input)), "disposed state rejected");
	__CPROVER_assert(cleared(output, sizeof(output)), "rejected output preserved");
}

/** \brief Check a bounded initialized encryption transaction with arbitrary key and one-byte payload.
 * \param keylen: Public 32-byte or 64-byte key selection.
 */
static void transaction(size_t keylen)
{
	uint8_t key[64U];
	uint8_t nonce[32U] = { 0U };
	uint8_t stored[32U];
	uint8_t input[1U];
	uint8_t output[65U];
	qsc_rcs_state ctx = { 0U };
	qsc_rcs_keyparams kp = { .key = key, .keylen = keylen, .nonce = nonce };
	bool res;

	__CPROVER_havoc_object(&key);
	__CPROVER_havoc_object(&input);
	qsc_rcs_initialize(&ctx, &kp, true);
	__CPROVER_assert(ctx.counter == 1U && ctx.encrypt && ctx.roundkeylen != 0U, "initialized state");
	res = qsc_rcs_transform(&ctx, output, input, sizeof(input));
	__CPROVER_assert(res, "transform success");
	__CPROVER_assert(ctx.counter == 2U, "payload accounting");
	qsc_rcs_store_nonce(&ctx, stored);
	__CPROVER_assert(stored[0U] == 1U && cleared(stored + 1U, 31U), "nonce advancement");
	qsc_rcs_dispose(&ctx);
	__CPROVER_assert(ctx.rounds == 0U && ctx.counter == 0U, "disposed metadata");
}

/** \brief Verify the selected RCS-256 transaction. */
void qsa_cbmc_rcs256(void)
{
	transaction(32U);
}

/** \brief Verify the selected RCS-512 transaction. */
void qsa_cbmc_rcs512(void)
{
	transaction(64U);
}
