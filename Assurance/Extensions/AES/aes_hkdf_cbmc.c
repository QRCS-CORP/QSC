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

/** \file aes_hkdf_cbmc.c
 * \brief Fixed-length HBA-HKDF C-model qualification and verification controls.
 * \details Arbitrary fixture bytes, exact-sized disjoint buffers, no shared state.
 * All verification assertions apply to the actual, unmodified QSC implementation.
 */
#include "aes.h"

#if !defined(QSC_HBA_HKDF_EXTENSION) || defined(QSC_HBA_KMAC_EXTENSION) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS)
#	error Expected scalar HBA-HKDF configuration
#endif

/** \brief Qualify detection of a deliberate assertion violation. */
void qsa_cbmc_positive(void)
{
	uint64_t value;

	__CPROVER_havoc_object(&value);
	__CPROVER_assert(value == 0U, "positive control must fail");
}

/** \brief Qualify verification of a valid identity. */
void qsa_cbmc_negative(void)
{
	uint64_t value;

	__CPROVER_havoc_object(&value);
	__CPROVER_assert((value ^ value) == 0U, "negative control identity");
}

/** \brief Check every byte of a disposed field.
 * \param input: Borrowed readable buffer of length bytes.
 * \param length: Size of the field in bytes.
 * \return True if every byte is zero. No shared state or ownership transfer.
 */
static bool qsa_cbmc_is_zero(const uint8_t* input, size_t length)
{
	bool res = true;

	for (size_t i = 0U; i < length; ++i)
	{
		res = (input[i] == 0U) && res;
	}

	return res;
}

/** \brief Verify one complete alternate HBA encryption transaction and disposal.
 * \details A 32-byte arbitrary key, 7-byte arbitrary AAD, 17-byte arbitrary
 * message, zero initial 16-byte nonce, no customization, and exact 49-byte
 * output. The nonce is borrowed and advanced in place. All storage is local.
 * Assertions cover initialization, transform success, counter advancement,
 * AAD reset, and erasure of named sensitive fields, in addition to tool checks.
 */
void qsa_cbmc_hba256(void)
{
	uint8_t key[32U];
	uint8_t aad[7U];
	uint8_t input[17U];
	uint8_t output[17U + QSC_HBA256_MAC_SIZE];
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = key, .keylen = sizeof(key), .nonce = iv, .noncelen = sizeof(iv) };
	qsc_aes_hba256_state ctx = { 0U };
	bool res;

	__CPROVER_havoc_object(&key);
	__CPROVER_havoc_object(&aad);
	__CPROVER_havoc_object(&input);
	qsc_aes_hba256_initialize(&ctx, &kp, true);
	__CPROVER_assert(ctx.cstate.rounds == 14U && ctx.cstate.roundkeylen != 0U && ctx.cstate.nonce == iv, "HBA cipher initialized");
	__CPROVER_assert(ctx.counter == 1U && ctx.aadlen == 0U && ctx.encrypt && ctx.custlen == 0U, "HBA initial state");
	qsc_aes_hba256_set_associated(&ctx, aad, sizeof(aad));
	__CPROVER_assert(ctx.aadlen == sizeof(aad), "HBA AAD accounted");
	res = qsc_aes_hba256_transform(&ctx, output, input, sizeof(input));
	__CPROVER_assert(res, "HBA encryption succeeds");
	__CPROVER_assert(ctx.counter == 18U && ctx.aadlen == 0U, "HBA message accounting");
	__CPROVER_assert(iv[0U] == 2U && qsa_cbmc_is_zero(iv + 1U, sizeof(iv) - 1U), "HBA CTR nonce advanced");
	qsc_aes_hba256_dispose(&ctx);
	__CPROVER_assert(ctx.counter == 0U && ctx.custlen == 0U && ctx.aadlen == 0U && !ctx.encrypt, "HBA disposed metadata");
	__CPROVER_assert(ctx.cstate.roundkeylen == 0U && ctx.cstate.rounds == 0U && ctx.cstate.nonce == NULL, "HBA disposed cipher state");
	__CPROVER_assert(qsa_cbmc_is_zero((const uint8_t*)ctx.cstate.roundkeys, sizeof(ctx.cstate.roundkeys)), "HBA disposed round keys");
	__CPROVER_assert(qsa_cbmc_is_zero(ctx.mkey, sizeof(ctx.mkey)), "HBA disposed MAC key");
	__CPROVER_assert(qsa_cbmc_is_zero(ctx.cust, sizeof(ctx.cust)), "HBA disposed customization");
	__CPROVER_assert(qsa_cbmc_is_zero(ctx.kstate.ipad, sizeof(ctx.kstate.ipad)) && qsa_cbmc_is_zero(ctx.kstate.opad, sizeof(ctx.kstate.opad)), "HBA disposed HMAC pads");
	__CPROVER_assert(qsa_cbmc_is_zero((const uint8_t*)ctx.kstate.pstate.state, sizeof(ctx.kstate.pstate.state)) &&
		qsa_cbmc_is_zero(ctx.kstate.pstate.buffer, sizeof(ctx.kstate.pstate.buffer)) &&
		ctx.kstate.pstate.t == 0U && ctx.kstate.pstate.position == 0U, "HBA disposed SHA state");
}
