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

/** \file shake_formal.c
 * \brief CBMC safety and state-position contracts for scalar SHAKE.
 * \details Independent entry points over arbitrary message bytes and fixed lengths.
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

/** \brief Check SHAKE128 short path with exact-size buffers and arbitrary input. */
void qsa_cbmc_shake128_short(void)
{
	uint8_t input[32U];
	uint8_t output[32U];

	__CPROVER_havoc_object(&input);
	qsc_shake128_compute(output, sizeof(output), input, sizeof(input));
}

/** \brief Check SHAKE128 long path with exact-size buffers and arbitrary input. */
void qsa_cbmc_shake128_long(void)
{
	uint8_t input[257U];
	uint8_t output[337U];

	__CPROVER_havoc_object(&input);
	qsc_shake128_compute(output, sizeof(output), input, sizeof(input));
}

/** \brief Check SHAKE256 short path with exact-size buffers and arbitrary input. */
void qsa_cbmc_shake256_short(void)
{
	uint8_t input[32U];
	uint8_t output[32U];

	__CPROVER_havoc_object(&input);
	qsc_shake256_compute(output, sizeof(output), input, sizeof(input));
}

/** \brief Check SHAKE256 long path with exact-size buffers and arbitrary input. */
void qsa_cbmc_shake256_long(void)
{
	uint8_t input[257U];
	uint8_t output[273U];

	__CPROVER_havoc_object(&input);
	qsc_shake256_compute(output, sizeof(output), input, sizeof(input));
}

/** \brief Check SHAKE512 short path with exact-size buffers and arbitrary input. */
void qsa_cbmc_shake512_short(void)
{
	uint8_t input[32U];
	uint8_t output[32U];

	__CPROVER_havoc_object(&input);
	qsc_shake512_compute(output, sizeof(output), input, sizeof(input));
}

/** \brief Check SHAKE512 long path with exact-size buffers and arbitrary input. */
void qsa_cbmc_shake512_long(void)
{
	uint8_t input[257U];
	uint8_t output[145U];

	__CPROVER_havoc_object(&input);
	qsc_shake512_compute(output, sizeof(output), input, sizeof(input));
}

/** \brief Verify fragmented SHAKE256 safety and public state-position transitions. */
void qsa_cbmc_incremental(void)
{
	qsc_keccak_state ctx;
	uint8_t input[17U];
	uint8_t output[137U];

	__CPROVER_havoc_object(&input);
	qsc_keccak_initialize_state(&ctx);
	qsc_keccak_incremental_absorb(&ctx, (uint32_t)qsc_keccak_rate_256, input, 7U);
	__CPROVER_assert(ctx.position == 7U, "first absorb position");
	qsc_keccak_incremental_absorb(&ctx, (uint32_t)qsc_keccak_rate_256, input + 7U, 10U);
	__CPROVER_assert(ctx.position == 17U, "second absorb position");
	qsc_keccak_incremental_finalize(&ctx, (uint32_t)qsc_keccak_rate_256, QSC_KECCAK_SHAKE_DOMAIN_ID);
	__CPROVER_assert(ctx.position == 0U, "finalized position");
	qsc_keccak_incremental_squeeze(&ctx, qsc_keccak_rate_256, output, 7U);
	__CPROVER_assert(ctx.position == 7U, "first squeeze position");
	qsc_keccak_incremental_squeeze(&ctx, qsc_keccak_rate_256, output + 7U, 130U);
	__CPROVER_assert(ctx.position == 1U, "second squeeze position");
	qsc_keccak_dispose(&ctx);
}
