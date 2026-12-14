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
 * \brief Selected actual QMAC lifecycle and field identity contracts.
 */
#include "qmac.h"
#include <assert.h>

/*! \brief Formal-tool positive control. */
void qsa_qmac_positive(void)
{
	__CPROVER_assert(false, "positive control must fail");
}

/*! \brief Formal-tool negative control. */
void qsa_qmac_negative(void)
{
	__CPROVER_assert(1U == 1U, "negative control identity");
}

/*! \brief Verify disposed-state field erasure and rejected finalization. */
void qsa_qmac_lifecycle(void)
{
	qsc_qmac_state ctx;
	uint8_t output[32U] = { 0U };
	qsc_qmac_dispose(&ctx);
	for (size_t i = 0U; i < 4U; ++i)
	{
		__CPROVER_assert(ctx.F[i] == 0U && ctx.H[i] == 0U && ctx.Y[i] == 0U, "QMAC lanes cleared");
	}
	for (size_t i = 0U; i < 32U; ++i)
	{
		__CPROVER_assert(ctx.buffer[i] == 0U, "QMAC buffer cleared");
	}
	__CPROVER_assert(!ctx.initialized && ctx.msglen == 0U && ctx.position == 0U, "QMAC metadata cleared");
	output[0U] = 0xA5U;
	qsc_qmac_finalize(&ctx, output);
	__CPROVER_assert(output[0U] == 0xA5U, "QMAC rejected output preserved");
}

/*! \brief Verify identity multiplication of an arbitrary full public fixture block.
 * \details A nondeterministic block models all possible field values, with H=1.
 */
void qsa_qmac_identity(void)
{
	uint8_t block[32U];
	qsc_qmac_state ctx = { 0U };
	ctx.H[0U] = 1U;
	ctx.initialized = true;
	qsc_qmac_update(&ctx, block, sizeof(block));
	for (size_t i = 0U; i < 32U; ++i)
	{
		__CPROVER_assert((uint8_t)(ctx.Y[i / 8U] >> (8U * (i % 8U))) == block[i], "QMAC field identity");
	}
	__CPROVER_assert(ctx.msglen == 32U && ctx.position == 0U, "QMAC block accounting");
}
