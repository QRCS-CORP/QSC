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

/** \file sha3_ct.c
 * \brief Binary relational-verification entry points for the scalar permutation.
 * \details BINSEC starts directly at one entry point and halts at qsa_ct_done.
 * State is symbolic in the verifier; pointer, round count and stack are public.
 * This is a single-threaded analysis harness.
 */
#include "sha3.h"
#include <stdlib.h>

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected scalar configuration
#endif

/** \brief All 25 lanes are classified as secret in the relational model. */
uint64_t qsa_state[QSC_KECCAK_STATE_SIZE] = { 0U };
/** \brief Volatile output for the control fixtures. */
volatile uint64_t qsa_sink;

/** \brief Named halt point; reached after the selected operation. Never returns. */
__attribute__((noinline, noreturn)) void qsa_ct_done(void)
{
	exit(0);
}

/** \brief Positive control with a secret-dependent branch and volatile writes. */
void qsa_ct_positive(void)
{
	if ((qsa_state[0U] & 1U) != 0U)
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

/** \brief Negative control with data-independent addressing and control flow. */
void qsa_ct_negative(void)
{
	qsa_sink = qsa_state[0U] ^ qsa_state[1U];
	qsa_ct_done();
}

/** \brief Verify the compact permutation with a fixed public 24-round count. */
void qsa_ct_compact(void)
{
	qsc_keccak_permute_p1600c(qsa_state, QSC_KECCAK_PERMUTATION_ROUNDS);
	qsa_ct_done();
}

/** \brief Verify the fixed 24-round unrolled permutation. */
void qsa_ct_unrolled(void)
{
	qsc_keccak_permute_p1600u(qsa_state);
	qsa_ct_done();
}

/** \brief Native executable entry; symbolic analysis uses named entries instead.
 * \return Zero after the compact permutation and named halt point.
 */
int main(void)
{
	qsa_ct_compact();
	return 0;
}
