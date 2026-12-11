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

/** \file kmac_formal.c
 * \brief CBMC bounds, arithmetic and state contracts for KMAC and KMACXOF.
 * \details Independent entry points, exact-sized valid buffers, arbitrary input bytes.
 */
#include "sha3.h"

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected scalar configuration
#endif

/** \brief Positive control for counterexample detection. */
void qsa_cbmc_positive(void)
{
	uint64_t value;

	__CPROVER_havoc_object(&value);
	__CPROVER_assert(value == 0U, "positive control must fail");
}

/** \brief Negative control for valid property verification. */
void qsa_cbmc_negative(void)
{
	uint64_t value;

	__CPROVER_havoc_object(&value);
	__CPROVER_assert((value ^ value) == 0U, "negative control identity");
}



/** \brief Check KMAC128 fixed-output; exact buffer sizes and arbitrary field bytes. */
void qsa_cbmc_fixed128(void)
{
	uint8_t input[75U];
	uint8_t output[32U];

	__CPROVER_havoc_object(&input);
	qsc_kmac128_compute(output, 32U, input + 32U, 32U, input, 32U, input + 64U, 11U);
}

/** \brief Check KMAC256 fixed-output; exact buffer sizes and arbitrary field bytes. */
void qsa_cbmc_fixed256(void)
{
	uint8_t input[75U];
	uint8_t output[32U];

	__CPROVER_havoc_object(&input);
	qsc_kmac256_compute(output, 32U, input + 32U, 32U, input, 32U, input + 64U, 11U);
}

/** \brief Check KMAC512 fixed-output; exact buffer sizes and arbitrary field bytes. */
void qsa_cbmc_fixed512(void)
{
	uint8_t input[75U];
	uint8_t output[32U];

	__CPROVER_havoc_object(&input);
	qsc_kmac512_compute(output, 32U, input + 32U, 32U, input, 32U, input + 64U, 11U);
}

/** \brief Check KMACXOF128 rate-boundary suffix; exact buffer sizes and arbitrary field bytes. */
void qsa_cbmc_xof128(void)
{
	uint8_t input[210U];
	uint8_t output[169U];

	__CPROVER_havoc_object(&input);
	qsc_kmac_xof128_compute(output, 169U, input + 32U, 167U, input, 32U, input + 199U, 11U);
}

/** \brief Check KMACXOF256 rate-boundary suffix; exact buffer sizes and arbitrary field bytes. */
void qsa_cbmc_xof256(void)
{
	uint8_t input[178U];
	uint8_t output[137U];

	__CPROVER_havoc_object(&input);
	qsc_kmac_xof256_compute(output, 137U, input + 32U, 135U, input, 32U, input + 167U, 11U);
}

/** \brief Check KMACXOF512 rate-boundary suffix; exact buffer sizes and arbitrary field bytes. */
void qsa_cbmc_xof512(void)
{
	uint8_t input[114U];
	uint8_t output[73U];

	__CPROVER_havoc_object(&input);
	qsc_kmac_xof512_compute(output, 73U, input + 32U, 71U, input, 32U, input + 103U, 11U);
}

/** \brief Check KMAC256 fragmented, exact bytepads and right-encoding crossing; exact buffer sizes and arbitrary field bytes. */
void qsa_cbmc_fragmented256(void)
{
	uint8_t input[391U];
	uint8_t output[273U];
	qsc_keccak_state ctx;

	__CPROVER_havoc_object(&input);
	qsc_kmac_initialize(&ctx, qsc_keccak_rate_256, input, 131U, input + 266U, 125U);
	__CPROVER_assert(ctx.position == 0U, "keyed position cleared");
	qsc_kmac_update(&ctx, qsc_keccak_rate_256, input + 131U, 7U);
	__CPROVER_assert(ctx.position == 7U, "first message position");
	qsc_kmac_update(&ctx, qsc_keccak_rate_256, input + 138U, 128U);
	__CPROVER_assert(ctx.position == 135U, "right-encoding boundary position");
	qsc_kmac_finalize(&ctx, qsc_keccak_rate_256, output, 273U);
	qsc_keccak_dispose(&ctx);
	__CPROVER_assert(ctx.position == 0U, "disposed position cleared");
}

/** \brief Check KMAC256 exact-rate key and customization bytepads; exact buffer sizes and arbitrary field bytes. */
void qsa_cbmc_prefix256(void)
{
	uint8_t input[256U];
	qsc_keccak_state ctx;

	__CPROVER_havoc_object(&input);
	qsc_kmac_initialize(&ctx, qsc_keccak_rate_256, input, 131U, input + 131U, 125U);
	__CPROVER_assert(ctx.position == 0U, "key bytepad position cleared");
	for (size_t i = 0U; i < sizeof(ctx.buffer); ++i)
	{
		__CPROVER_assert(ctx.buffer[i] == 0U, "key bytepad buffer cleared");
	}
	qsc_keccak_dispose(&ctx);
}
