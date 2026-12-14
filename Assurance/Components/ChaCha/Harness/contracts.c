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

/*! \file contracts.c
 * \brief QSA-16 bounded C-model checks on synthetic local contexts.
 * \details CBMC entry points are independent; no production code is altered.
 */
#include "chacha.h"
#include "poly1305.h"
#include "memutils.h"
#include <assert.h>

/*! \brief CBMC-provided unconstrained byte.
 * \return An arbitrary byte in the C model.
 */
extern uint8_t nondet_uchar(void);

/*! \brief Check that the checker detects a deliberately false assertion. */
void qsa16_positive(void)
{
	__CPROVER_assert(nondet_uchar() == 0U, "positive control must fail");
}

/*! \brief Check that the checker accepts an elementary identity. */
void qsa16_negative(void)
{
	const uint8_t x = nondet_uchar();
	__CPROVER_assert((x ^ x) == 0U, "negative control identity");
}

/*! \brief Check erasure and zero-length lifecycle behavior of a fresh stream context. */
void qsa16_chacha_lifecycle(void)
{
	uint8_t key[32U];
	uint8_t nonce[12U] = { 0U };
	qsc_chacha_state ctx;
	qsc_chacha_keyparams kp = { key, sizeof(key), nonce };

	for (size_t i = 0U; i < sizeof(key); ++i)
	{
		key[i] = nondet_uchar();
	}
	qsc_chacha_initialize(&ctx, &kp);
	__CPROVER_assert(ctx.available == 0U && !ctx.exhausted && ctx.state[12U] == 0U, "fresh stream metadata");
	__CPROVER_assert(qsc_chacha_transform_checked(&ctx, NULL, NULL, 0U), "valid empty stream");
	qsc_chacha_dispose(&ctx);
	for (size_t i = 0U; i < 16U; ++i)
	{
		__CPROVER_assert(ctx.state[i] == 0U, "cipher words erased");
	}
	for (size_t i = 0U; i < sizeof(ctx.stream); ++i)
	{
		__CPROVER_assert(ctx.stream[i] == 0U, "cached stream erased");
	}
	__CPROVER_assert(ctx.available == 0U && !ctx.exhausted, "cipher metadata erased");
	__CPROVER_assert(!qsc_chacha_transform_checked(&ctx, NULL, NULL, 0U), "disposed stream rejected");
}

/*! \brief Check key reset and field erasure following initialized Poly1305 state. */
void qsa16_poly_lifecycle(void)
{
	uint8_t key[32U];
	qsc_poly1305_state ctx;

	for (size_t i = 0U; i < sizeof(key); ++i)
	{
		key[i] = nondet_uchar();
	}
	qsc_poly1305_initialize(&ctx, key);
	qsc_poly1305_reset(&ctx);
	for (size_t i = 0U; i < 5U; ++i)
	{
		__CPROVER_assert(ctx.h[i] == 0U && ctx.r[i] == 0U, "Poly1305 accumulator and multiplier erased");
	}
	for (size_t i = 0U; i < 4U; ++i)
	{
		__CPROVER_assert(ctx.k[i] == 0U && ctx.s[i] == 0U, "Poly1305 key and derived limbs erased");
	}
	for (size_t i = 0U; i < sizeof(ctx.buf); ++i)
	{
		__CPROVER_assert(ctx.buf[i] == 0U, "Poly1305 buffer erased");
	}
	__CPROVER_assert(ctx.fnl == 0U && ctx.rmd == 0U, "Poly1305 metadata erased");
}

/*! \brief Check bounded empty-record encryption and single-use lifecycle. */
void qsa16_aead_lifecycle(void)
{
	uint8_t key[32U] = { 0U };
	uint8_t nonce[12U] = { 0U };
	uint8_t record[16U] = { 0U };
	qsc_chacha_keyparams kp = { key, sizeof(key), nonce };
	qsc_chacha_poly1305_state ctx;

	qsc_chacha_poly1305_initialize(&ctx, &kp);
	__CPROVER_assert(qsc_chacha_poly1305_encrypt_checked(&ctx, record, NULL, 0U), "empty AEAD encryption succeeds");
	__CPROVER_assert(ctx.aadlen == 0U && ctx.msglen == 0U && ctx.cstate.state[0U] == 0U, "AEAD state consumed");
	__CPROVER_assert(!qsc_chacha_poly1305_encrypt_checked(&ctx, record, NULL, 0U), "AEAD reuse rejected");
}
