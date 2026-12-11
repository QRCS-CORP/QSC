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

/** \file shake_ct.c
 * \brief Relational verification entry points for SHAKE scalar operations.
 * \details Single-threaded named entries with fixed public lengths and addresses.
 * All bytes of qsa_input are secret in the relational model.
 */
#include "sha3.h"
#include <stdlib.h>

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected scalar configuration
#endif

/** \brief Symbolic secret input, valid for every selected public length. */
uint8_t qsa_input[264U] = { 0U };
/** \brief Separate writable output for each analysis entry. */
uint8_t qsa_output[337U] = { 0U };
/** \brief Observable sink for qualification controls. */
volatile uint64_t qsa_sink;

/** \brief Named analysis halt point; never returns. */
__attribute__((noinline, noreturn)) void qsa_ct_done(void)
{
	exit(0);
}

/** \brief Positive control with a secret-dependent conditional branch. */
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

/** \brief Negative control with fixed addresses and control flow. */
void qsa_ct_negative(void)
{
	qsa_sink = qsa_input[0U] ^ qsa_input[1U];
	qsa_ct_done();
}

/** \brief Verify SHAKE128 short input and output paths at fixed public lengths. */
void qsa_ct_shake128_short(void)
{
	qsc_shake128_compute(qsa_output, 32U, qsa_input, 32U);
	qsa_ct_done();
}

/** \brief Verify SHAKE128 long input and output paths at fixed public lengths. */
void qsa_ct_shake128_long(void)
{
	qsc_shake128_compute(qsa_output, 337U, qsa_input, 257U);
	qsa_ct_done();
}

/** \brief Verify SHAKE256 short input and output paths at fixed public lengths. */
void qsa_ct_shake256_short(void)
{
	qsc_shake256_compute(qsa_output, 32U, qsa_input, 32U);
	qsa_ct_done();
}

/** \brief Verify SHAKE256 long input and output paths at fixed public lengths. */
void qsa_ct_shake256_long(void)
{
	qsc_shake256_compute(qsa_output, 273U, qsa_input, 257U);
	qsa_ct_done();
}

/** \brief Verify SHAKE512 short input and output paths at fixed public lengths. */
void qsa_ct_shake512_short(void)
{
	qsc_shake512_compute(qsa_output, 32U, qsa_input, 32U);
	qsa_ct_done();
}

/** \brief Verify SHAKE512 long input and output paths at fixed public lengths. */
void qsa_ct_shake512_long(void)
{
	qsc_shake512_compute(qsa_output, 145U, qsa_input, 257U);
	qsa_ct_done();
}

/** \brief Verify fragmented SHAKE256 absorb, finalize and squeeze. */
void qsa_ct_incremental(void)
{
	qsc_keccak_state ctx;

	qsc_keccak_initialize_state(&ctx);
	qsc_keccak_incremental_absorb(&ctx, (uint32_t)qsc_keccak_rate_256, qsa_input, 7U);
	qsc_keccak_incremental_absorb(&ctx, (uint32_t)qsc_keccak_rate_256, qsa_input + 7U, 10U);
	qsc_keccak_incremental_finalize(&ctx, (uint32_t)qsc_keccak_rate_256, QSC_KECCAK_SHAKE_DOMAIN_ID);
	qsc_keccak_incremental_squeeze(&ctx, qsc_keccak_rate_256, qsa_output, 7U);
	qsc_keccak_incremental_squeeze(&ctx, qsc_keccak_rate_256, qsa_output + 7U, 130U);
	qsc_keccak_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Native entry point; analysis begins at the selected named entry.
 * \return Zero on normal completion.
 */
int main(void)
{
	qsa_ct_shake128_short();
	return 0;
}
