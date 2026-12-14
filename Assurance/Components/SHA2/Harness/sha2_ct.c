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

/** \file sha2_ct.c
 * \brief Relational binary verification entry points for SHA-2.
 * \details Fixed public lengths and disjoint buffers; key and message
 * bytes are symbolic secret data.
 */
#include "sha2.h"

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SHA2_SHANI_ENABLED)
#	error Unexpected scalar configuration
#endif

#include <stdlib.h>

/** \brief Symbolic input bytes for all selected fixed-length fields. */
uint8_t qsa_input[128U] = { 0U };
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




/*! \brief Relational check of SHA-256 compression with a symbolic block. */
void qsa_ct_sha256(void)
{
	qsc_sha256_state ctx;

	qsc_sha256_initialize(&ctx);
	qsc_sha256_permute(ctx.state, qsa_input);
	qsa_sink = ctx.state[0U];
	qsa_ct_done();
}

/*! \brief Relational check of SHA-512 compression with a symbolic block. */
void qsa_ct_sha512(void)
{
	qsc_sha512_state ctx;

	qsc_sha512_initialize(&ctx);
	qsc_sha512_permute(ctx.state, qsa_input);
	qsa_sink = ctx.state[0U];
	qsa_ct_done();
}

/*! \brief Fixed-length HMAC-SHA-256 with symbolic key and message bytes. */
void qsa_ct_hmac256(void)
{
	qsc_hmac256_compute(qsa_output, qsa_input + 64U, 17U, qsa_input, 64U);
	qsa_ct_done();
}

/*! \brief Native entry point; formal tool selects named entry.
 * \return Zero on completion.
 */
int main(void)
{
	qsa_ct_sha256();
	return 0;
}
