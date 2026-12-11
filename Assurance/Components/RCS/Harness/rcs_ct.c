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

/** \file rcs_ct.c
 * \brief Relational binary verification entry points for RCS.
 * \details Fixed public lengths and disjoint buffers; key, message and customization
 * bytes are symbolic secret data.
 */
#include "rcs.h"

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected scalar configuration
#endif

#include <stdlib.h>

/** \brief Symbolic input bytes for all selected fixed-length fields. */
uint8_t qsa_input[112U] = { 0U };
/** \brief Separate writable output storage. */
uint8_t qsa_output[128U] = { 0U };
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



/** \brief Measure a fixed-length RCS-256 encryption with symbolic fixture bytes. */
void qsa_ct_rcs256(void)
{
	uint8_t nonce[32U] = { 0U };
	qsc_rcs_keyparams kp = { .key = qsa_input, .keylen = 32U, .nonce = nonce };
	qsc_rcs_state ctx = { 0U };

	qsc_rcs_initialize(&ctx, &kp, true);
	qsc_rcs_set_associated(&ctx, qsa_input + 96U, 7U);
	qsa_sink = (uint64_t)qsc_rcs_transform(&ctx, qsa_output, qsa_input + 64U, 17U);
	qsc_rcs_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Measure a fixed-length RCS-512 encryption with symbolic fixture bytes. */
void qsa_ct_rcs512(void)
{
	uint8_t nonce[32U] = { 0U };
	qsc_rcs_keyparams kp = { .key = qsa_input, .keylen = 64U, .nonce = nonce };
	qsc_rcs_state ctx = { 0U };

	qsc_rcs_initialize(&ctx, &kp, true);
	qsc_rcs_set_associated(&ctx, qsa_input + 96U, 7U);
	qsa_sink = (uint64_t)qsc_rcs_transform(&ctx, qsa_output, qsa_input + 64U, 17U);
	qsc_rcs_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Native entry point; BINSEC selects named entries. \return Zero on completion. */
int main(void)
{
	qsa_ct_rcs256();
	return 0;
}
