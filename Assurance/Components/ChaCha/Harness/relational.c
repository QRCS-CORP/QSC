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
 * \brief Bounded relational verification entry points for QSA-16.
 * \details Each target uses synthetic input bytes and fixed public lengths.
 * Scope is the dedicated scalar GCC executable, not every deployment binary.
 */
#include "chacha.h"
#include "poly1305.h"
#include <stdlib.h>

/*! \brief Symbolic synthetic key bytes for the selected fixed-length operation. */
uint8_t qsa_input[32U] = { 0U };
/*! \brief Separate output storage for each modeled computation. */
uint8_t qsa_output[64U] = { 0U };
/*! \brief Observable control value. */
volatile uint64_t qsa_sink;

/*! \brief Named halt point for the dedicated verification binary; never returns. */
__attribute__((noinline, noreturn)) void qsa_ct_done(void)
{
	exit(0);
}

/*! \brief Deliberately nonuniform synthetic control, not a library operation. */
void qsa16_positive(void)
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

/*! \brief Fixed-work synthetic negative control. */
void qsa16_negative(void)
{
	qsa_sink = qsa_input[0U] ^ qsa_input[1U];
	qsa_ct_done();
}

/*! \brief Check a fixed 64-byte scalar stream transform and disposal. */
void qsa16_ct_stream(void)
{
	uint8_t nonce[12U] = { 0U };
	uint8_t message[64U] = { 0U };
	qsc_chacha_state ctx;
	qsc_chacha_keyparams kp = { qsa_input, sizeof(qsa_input), nonce };

	qsc_chacha_initialize(&ctx, &kp);
	qsa_sink = (uint64_t)qsc_chacha_transform_checked(&ctx, qsa_output, message, sizeof(message));
	qsc_chacha_dispose(&ctx);
	qsa_ct_done();
}

/*! \brief Check a fixed 17-byte scalar Poly1305 computation. */
void qsa16_ct_poly(void)
{
	uint8_t message[17U] = { 0U };

	qsc_poly1305_compute(qsa_output, message, sizeof(message), qsa_input);
	qsa_ct_done();
}

/*! \brief Check one fixed 17-byte scalar authenticated encryption. */
void qsa16_ct_aead(void)
{
	uint8_t nonce[12U] = { 0U };
	uint8_t message[17U] = { 0U };
	uint8_t aad[7U] = { 0U };
	qsc_chacha_poly1305_state ctx;
	qsc_chacha_keyparams kp = { qsa_input, sizeof(qsa_input), nonce };

	qsc_chacha_poly1305_initialize(&ctx, &kp);
	qsc_chacha_poly1305_set_associated(&ctx, aad, sizeof(aad));
	qsa_sink = (uint64_t)qsc_chacha_poly1305_encrypt_checked(&ctx, qsa_output, message, sizeof(message));
	qsa_ct_done();
}

/*! \brief Native entry point; symbolic verification uses the named entries.
 * \return Zero on completion.
 */
int main(void)
{
	qsa16_ct_stream();
	return 0;
}
