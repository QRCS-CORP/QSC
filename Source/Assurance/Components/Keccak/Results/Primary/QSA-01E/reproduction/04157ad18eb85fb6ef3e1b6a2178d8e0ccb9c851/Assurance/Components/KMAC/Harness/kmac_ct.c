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

/** \file kmac_ct.c
 * \brief Relational binary verification entry points for KMAC and KMACXOF.
 * \details Fixed public lengths and disjoint buffers; key, message and customization
 * bytes are symbolic secret data.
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


/** \brief Verify KMAC128 fixed-output with symbolic field bytes. */
void qsa_ct_fixed128(void)
{
	qsc_kmac128_compute(qsa_output, 32U, qsa_input + 32U, 32U, qsa_input, 32U, qsa_input + 64U, 11U);
	qsa_ct_done();
}

/** \brief Verify KMAC256 fixed-output with symbolic field bytes. */
void qsa_ct_fixed256(void)
{
	qsc_kmac256_compute(qsa_output, 32U, qsa_input + 32U, 32U, qsa_input, 32U, qsa_input + 64U, 11U);
	qsa_ct_done();
}

/** \brief Verify KMAC512 fixed-output with symbolic field bytes. */
void qsa_ct_fixed512(void)
{
	qsc_kmac512_compute(qsa_output, 32U, qsa_input + 32U, 32U, qsa_input, 32U, qsa_input + 64U, 11U);
	qsa_ct_done();
}

/** \brief Verify KMACXOF128 rate-boundary suffix with symbolic field bytes. */
void qsa_ct_xof128(void)
{
	qsc_kmac_xof128_compute(qsa_output, 169U, qsa_input + 32U, 167U, qsa_input, 32U, qsa_input + 199U, 11U);
	qsa_ct_done();
}

/** \brief Verify KMACXOF256 rate-boundary suffix with symbolic field bytes. */
void qsa_ct_xof256(void)
{
	qsc_kmac_xof256_compute(qsa_output, 137U, qsa_input + 32U, 135U, qsa_input, 32U, qsa_input + 167U, 11U);
	qsa_ct_done();
}

/** \brief Verify KMACXOF512 rate-boundary suffix with symbolic field bytes. */
void qsa_ct_xof512(void)
{
	qsc_kmac_xof512_compute(qsa_output, 73U, qsa_input + 32U, 71U, qsa_input, 32U, qsa_input + 103U, 11U);
	qsa_ct_done();
}

/** \brief Verify KMAC256 fragmented, exact bytepads and right-encoding crossing with symbolic field bytes. */
void qsa_ct_fragmented256(void)
{
	qsc_keccak_state ctx;

	qsc_kmac_initialize(&ctx, qsc_keccak_rate_256, qsa_input, 131U, qsa_input + 266U, 125U);
	qsc_kmac_update(&ctx, qsc_keccak_rate_256, qsa_input + 131U, 7U);
	qsc_kmac_update(&ctx, qsc_keccak_rate_256, qsa_input + 138U, 128U);
	qsc_kmac_finalize(&ctx, qsc_keccak_rate_256, qsa_output, 273U);
	qsc_keccak_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Verify KMAC256 exact-rate key and customization bytepads with symbolic field bytes. */
void qsa_ct_prefix256(void)
{
	qsc_keccak_state ctx;

	qsc_kmac_initialize(&ctx, qsc_keccak_rate_256, qsa_input, 131U, qsa_input + 131U, 125U);
	qsa_sink = ctx.state[0U];
	qsc_keccak_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Native entry point; named entries are selected by BINSEC.
 * \return Zero on normal completion.
 */
int main(void)
{
	qsa_ct_fixed128();
	return 0;
}
