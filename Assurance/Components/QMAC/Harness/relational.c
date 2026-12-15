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

/*! \file relational.c
 * \brief Scalar fixed-public-parameter QMAC field and tag relational targets.
 */
#include "qmac.h"
#include "intutils.h"
#include <stdlib.h>

/*! \brief Symbolic synthetic seed bytes, separate from public parameters. */
uint8_t qsa_input[64U] = { 0U };
/*! \brief Observable synthetic computation sink. */
volatile uint64_t qsa_sink;

/*! \brief Named BINSEC halt point. */
__attribute__((noinline, noreturn)) void qsa_ct_done(void)
{
	exit(0);
}

/*! \brief Deliberately differentiated synthetic control path. */
void qsa_qmac_positive(void)
{
	if ((qsa_input[0U] & 1U) != 0U)
	{
		qsa_sink = 1U;
		qsa_sink = 2U;
	}
	else
	{
		qsa_sink = 3U;
	}
	qsa_ct_done();
}

/*! \brief Fixed-path synthetic negative control. */
void qsa_qmac_negative(void)
{
	qsa_sink = qsa_input[0U] ^ qsa_input[1U];
	qsa_ct_done();
}

/*! \brief Actual fixed-length scalar QMAC field operation on synthetic input. */
void qsa_qmac_field(void)
{
	qsc_qmac_state ctx = { 0U };
	ctx.initialized = true;
	for (size_t i = 0U; i < 4U; ++i)
	{
		ctx.H[i] = qsc_intutils_le8to64(qsa_input + i * 8U);
	}
	qsc_qmac_update(&ctx, qsa_input + 32U, 32U);
	qsa_sink = ctx.Y[0U];
	qsc_qmac_dispose(&ctx);
	qsa_ct_done();
}

/*! \brief Actual fixed-public-length QMAC initialization and finalization. */
void qsa_qmac_tag(void)
{
	uint8_t nonce[32U] = { 1U };
	uint8_t message[33U] = { 2U };
	uint8_t tag[32U];
	qsc_qmac_keyparams kp = { 0U };
	qsc_qmac_state ctx = { 0U };
	kp.key = qsa_input;
	kp.keylen = 32U;
	kp.nonce = nonce;
	kp.noncelen = sizeof(nonce);
	qsc_qmac_initialize(&ctx, &kp);
	qsc_qmac_update(&ctx, message, sizeof(message));
	qsc_qmac_finalize(&ctx, tag);
	qsa_sink = tag[0U];
	qsa_ct_done();
}

/*! \brief Native entry; BINSEC selects the named target entries instead.
 * \return Zero on completion.
 */
int main(void)
{
	qsa_qmac_field();
	return 0;
}
