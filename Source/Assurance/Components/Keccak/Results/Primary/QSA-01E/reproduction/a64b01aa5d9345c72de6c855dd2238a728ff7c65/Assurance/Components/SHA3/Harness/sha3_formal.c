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

/** \file sha3_formal.c
 * \brief CBMC contracts for Keccak state lifecycle and permutation memory safety.
 * \details Each proof entry is verified independently over arbitrary input state.
 * The harness does not alter QSC source or substitute any library function.
 */
#include "sha3.h"

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected scalar configuration
#endif

/**
 * \brief Assert that all documented Keccak state fields are zero.
 * \param ctx: Borrowed, initialized state; valid for the duration of the call.
 */
static void assert_cleared(const qsc_keccak_state* ctx)
{
	for (size_t i = 0U; i < QSC_KECCAK_STATE_SIZE; ++i)
	{
		__CPROVER_assert(ctx->state[i] == 0U, "state lane cleared");
	}

	for (size_t i = 0U; i < QSC_KECCAK_STATE_BYTE_SIZE; ++i)
	{
		__CPROVER_assert(ctx->buffer[i] == 0U, "buffer byte cleared");
	}

	__CPROVER_assert(ctx->position == 0U, "position cleared");
}

/** \brief Positive control: an intentionally false assertion over arbitrary input. */
void qsa_cbmc_positive(void)
{
	uint64_t value;

	__CPROVER_havoc_object(&value);
	__CPROVER_assert(value == 0U, "positive control must fail");
}

/** \brief Negative control: a valid identity for every unsigned input. */
void qsa_cbmc_negative(void)
{
	uint64_t value;

	__CPROVER_havoc_object(&value);
	__CPROVER_assert((value ^ value) == 0U, "negative control identity");
}

/** \brief Prove initialization clears every documented field from arbitrary state. */
void qsa_cbmc_initialize(void)
{
	qsc_keccak_state ctx;

	__CPROVER_havoc_object(&ctx);
	qsc_keccak_initialize_state(&ctx);
	assert_cleared(&ctx);
}

/** \brief Prove disposal clears every documented field from arbitrary state. */
void qsa_cbmc_dispose(void)
{
	qsc_keccak_state ctx;

	__CPROVER_havoc_object(&ctx);
	qsc_keccak_dispose(&ctx);
	assert_cleared(&ctx);
}

/** \brief Check compact permutation memory and arithmetic properties for 24 rounds. */
void qsa_cbmc_compact(void)
{
	uint64_t state[QSC_KECCAK_STATE_SIZE];

	__CPROVER_havoc_object(&state);
	qsc_keccak_permute_p1600c(state, QSC_KECCAK_PERMUTATION_ROUNDS);
}

/** \brief Check unrolled permutation memory and arithmetic properties for 24 rounds. */
void qsa_cbmc_unrolled(void)
{
	uint64_t state[QSC_KECCAK_STATE_SIZE];

	__CPROVER_havoc_object(&state);
	qsc_keccak_permute_p1600u(state);
}
