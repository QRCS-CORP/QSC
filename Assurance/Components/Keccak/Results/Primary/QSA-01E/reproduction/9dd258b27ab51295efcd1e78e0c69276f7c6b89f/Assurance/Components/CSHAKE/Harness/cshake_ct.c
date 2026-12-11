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

/** \file cshake_ct.c
 * \brief Relational binary verification entry points for cSHAKE.
 * \details Fixed public lengths and disjoint buffers; input, name, customization
 * and direct-state update bytes are symbolic secret data.
 */
#include "sha3.h"

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected scalar configuration
#endif

#include <stdlib.h>

/** \brief Symbolic input bytes for all selected fixed-length fields. */
uint8_t qsa_input[392U] = { 0U };
/** \brief Separate writable output storage. */
uint8_t qsa_output[273U] = { 0U };
/** \brief Observable sink for qualification controls. */
volatile uint64_t qsa_sink;

/** \brief Named analysis halt point; never returns. */
__attribute__((noinline, noreturn)) void qsa_ct_done(void)
{
	exit(0);
}

/** \brief Deliberately secret-dependent control-flow qualification control. */
void qsa_ct_positive(void)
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

/** \brief Fixed control-flow and addressing qualification control. */
void qsa_ct_negative(void)
{
	qsa_sink = qsa_input[0U] ^ qsa_input[1U];
	qsa_ct_done();
}

/** \brief Verify cSHAKE128 customized short with symbolic field bytes. */
void qsa_ct_short128(void)
{
	qsc_cshake128_compute(qsa_output, 32U, qsa_input, 32U, qsa_input + 32U, 5U, qsa_input + 37U, 11U);
	qsa_ct_done();
}

/** \brief Verify cSHAKE256 customized short with symbolic field bytes. */
void qsa_ct_short256(void)
{
	qsc_cshake256_compute(qsa_output, 32U, qsa_input, 32U, qsa_input + 32U, 5U, qsa_input + 37U, 11U);
	qsa_ct_done();
}

/** \brief Verify cSHAKE512 customized short with symbolic field bytes. */
void qsa_ct_short512(void)
{
	qsc_cshake512_compute(qsa_output, 32U, qsa_input, 32U, qsa_input + 32U, 5U, qsa_input + 37U, 11U);
	qsa_ct_done();
}

/** \brief Verify cSHAKE256 multi-block with exact bytepad prefix with symbolic field bytes. */
void qsa_ct_long256(void)
{
	qsc_cshake256_compute(qsa_output, 273U, qsa_input, 257U, qsa_input + 257U, 32U, qsa_input + 289U, 96U);
	qsa_ct_done();
}

/** \brief Verify cSHAKE256 exact-rate customization prefix with symbolic field bytes. */
void qsa_ct_prefix256(void)
{
	qsc_keccak_state ctx;

	qsc_keccak_initialize_state(&ctx);
	qsc_keccak_absorb_custom(&ctx, qsc_keccak_rate_256, qsa_input + 32U, 96U, qsa_input, 32U, QSC_KECCAK_PERMUTATION_ROUNDS);
	qsa_sink = ctx.state[0U];
	qsc_keccak_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Verify cSHAKE256 direct-state full-plus-partial update with symbolic field bytes. */
void qsa_ct_update256(void)
{
	qsc_keccak_state ctx;

	qsc_cshake_initialize(&ctx, qsc_keccak_rate_256, qsa_input, 17U, qsa_input + 17U, 5U, qsa_input + 22U, 11U);
	qsc_cshake_update(&ctx, qsc_keccak_rate_256, qsa_input + 33U, 137U);
	qsc_cshake_squeezeblocks(&ctx, qsc_keccak_rate_256, qsa_output, 2U);
	qsc_keccak_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Native entry point; named entries are selected by BINSEC.
 * \return Zero on normal completion.
 */
int main(void)
{
	qsa_ct_short128();
	return 0;
}
