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

/** \file cshake_formal.c
 * \brief CBMC bounds, arithmetic and state contracts for cSHAKE.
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


/** \brief Check cSHAKE128 customized short; fixed public lengths and arbitrary field bytes. */
void qsa_cbmc_short128(void)
{
	uint8_t input[48U];
	uint8_t output[32U];

	__CPROVER_havoc_object(&input);
	qsc_cshake128_compute(output, 32U, input, 32U, input + 32U, 5U, input + 37U, 11U);
}

/** \brief Check cSHAKE256 customized short; fixed public lengths and arbitrary field bytes. */
void qsa_cbmc_short256(void)
{
	uint8_t input[48U];
	uint8_t output[32U];

	__CPROVER_havoc_object(&input);
	qsc_cshake256_compute(output, 32U, input, 32U, input + 32U, 5U, input + 37U, 11U);
}

/** \brief Check cSHAKE512 customized short; fixed public lengths and arbitrary field bytes. */
void qsa_cbmc_short512(void)
{
	uint8_t input[48U];
	uint8_t output[32U];

	__CPROVER_havoc_object(&input);
	qsc_cshake512_compute(output, 32U, input, 32U, input + 32U, 5U, input + 37U, 11U);
}

/** \brief Check cSHAKE256 multi-block with exact bytepad prefix; fixed public lengths and arbitrary field bytes. */
void qsa_cbmc_long256(void)
{
	uint8_t input[385U];
	uint8_t output[273U];

	__CPROVER_havoc_object(&input);
	qsc_cshake256_compute(output, 273U, input, 257U, input + 257U, 32U, input + 289U, 96U);
}

/** \brief Check cSHAKE256 exact-rate customization prefix; fixed public lengths and arbitrary field bytes. */
void qsa_cbmc_prefix256(void)
{
	uint8_t input[128U];
	qsc_keccak_state ctx;

	__CPROVER_havoc_object(&input);
	qsc_keccak_initialize_state(&ctx);
	qsc_keccak_absorb_custom(&ctx, qsc_keccak_rate_256, input + 32U, 96U, input, 32U, QSC_KECCAK_PERMUTATION_ROUNDS);
	__CPROVER_assert(ctx.position == 0U, "bytepad position cleared");
	for (size_t i = 0U; i < sizeof(ctx.buffer); ++i)
	{
		__CPROVER_assert(ctx.buffer[i] == 0U, "bytepad buffer cleared");
	}
	qsc_keccak_dispose(&ctx);
}

/** \brief Check cSHAKE256 direct-state full-plus-partial update; fixed public lengths and arbitrary field bytes. */
void qsa_cbmc_update256(void)
{
	uint8_t input[170U];
	uint8_t output[272U];
	qsc_keccak_state ctx;

	__CPROVER_havoc_object(&input);
	qsc_cshake_initialize(&ctx, qsc_keccak_rate_256, input, 17U, input + 17U, 5U, input + 22U, 11U);
	__CPROVER_assert(ctx.position == 0U, "initial position cleared");
	qsc_cshake_update(&ctx, qsc_keccak_rate_256, input + 33U, 137U);
	__CPROVER_assert(ctx.position == 0U, "direct update position preserved");
	qsc_cshake_squeezeblocks(&ctx, qsc_keccak_rate_256, output, 2U);
	qsc_keccak_dispose(&ctx);
}
