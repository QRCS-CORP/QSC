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

/*! \file ct.c
 * \brief Fixed-length, dedicated scalar relational verification entry points.
 * \details Symbolic bytes model synthetic secret fields; addresses, length and ABI are public.
 */
#include "memutils.h"
#include "intutils.h"
#include <stdlib.h>

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED)
#	error Unexpected scalar configuration
#endif

/*! \brief Symbolic bytes in two disjoint, fixed-length 64-byte fixture regions. */
uint8_t qsa_input[128U] = { 0U };

/*! \brief Observable sink for controls and return values. */
volatile uint64_t qsa_sink;

/*! \brief Named analysis halt point, never returns. */
__attribute__((noinline, noreturn)) void qsa_ct_done(void)
{
	exit(0);
}

/*! \brief Deliberately data-dependent control-flow qualification control. */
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

/*! \brief Fixed control-flow and address qualification control. */
void qsa_ct_negative(void)
{
	qsa_sink = qsa_input[0U] ^ qsa_input[1U];
	qsa_ct_done();
}

/*! \brief Fixed-length general memory equality; return value observable, not a branch. */
void qsa_ct_equal(void)
{
	qsa_sink = (uint64_t)qsc_memutils_are_equal(qsa_input, qsa_input + 64U, 64U);
	qsa_ct_done();
}

/*! \brief Fixed-length integer verification. */
void qsa_ct_verify(void)
{
	qsa_sink = (uint64_t)qsc_intutils_verify(qsa_input, qsa_input + 64U, 64U);
	qsa_ct_done();
}

/*! \brief Fixed-length conditional move with symbolic 0/1 condition. */
void qsa_ct_select(void)
{
	qsc_intutils_cmov(qsa_input, qsa_input + 64U, 64U, qsa_input[0U] & 1U);
	qsa_sink = qsa_input[0U];
	qsa_ct_done();
}

/*! \brief Fixed-length erasure of symbolic fixture storage. */
void qsa_ct_erase(void)
{
	qsc_memutils_secure_erase(qsa_input, 64U);
	qsa_ct_done();
}

/*! \brief Native entry point for the dedicated analysis executable.
 * \return Zero on completion.
 */
int main(void)
{
	qsa_ct_equal();
	return 0;
}
