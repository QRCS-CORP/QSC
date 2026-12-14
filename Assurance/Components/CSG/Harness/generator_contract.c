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

/*! \file generator_contract.c
 * \brief Bounded actual-source contracts for scalar CSG and HCG.
 * \details Only public synthetic fixtures and rejected API inputs are modeled.
 * The external ACP dependency is represented by an assurance-only failure stub;
 * no successful automatic entropy acquisition is asserted by this model.
 */
#include "csg.h"
#include "hcg.h"
#include "acp.h"
#include "memutils.h"

/*! \brief Model an unavailable entropy source for isolated verification.
 * \param output Borrowed writable output of length bytes.
 * \param length Requested bytes.
 * \return False; no entropy is supplied.
 */
bool qsc_acp_generate(uint8_t* output, size_t length)
{
	qsc_memutils_clear(output, length);

	return false;
}

/*! \brief Checker positive control; must find a counterexample. */
void qsa_cbmc_positive(void)
{
	uint8_t x;

	__CPROVER_havoc_object(&x);
	__CPROVER_assert(x == 0U, "positive control must fail");
}

/*! \brief Checker negative control; must prove the identity. */
void qsa_cbmc_negative(void)
{
	uint8_t x;

	__CPROVER_havoc_object(&x);
	__CPROVER_assert((x ^ x) == 0U, "negative control identity");
}

/*! \brief Check CSG rejected inputs and failure clearing in a bounded context. */
void qsa_cbmc_csg_reject(void)
{
	qsc_csg_state ctx = { 0U };
	uint8_t seed[64U] = { 0U };
	uint8_t output[64U];

	__CPROVER_havoc_object(&seed);
	__CPROVER_havoc_object(&output);
	__CPROVER_assert(!qsc_csg_instantiate(&ctx, seed, 32U, NULL, 0U), "strict short seed rejected");
	__CPROVER_assert(!ctx.initialized, "invalid instantiation unavailable");
	ctx.initialized = true;
	ctx.reseed_counter = 1U;
	__CPROVER_assert(!qsc_csg_generate_ex(&ctx, output, sizeof(output), NULL, 1U), "invalid additional input rejected");
	__CPROVER_assert(qsc_memutils_zeroed(output, sizeof(output)), "rejected output cleared");
	__CPROVER_assert(ctx.reseed_counter == 1U, "rejected request preserves counter");
}

/*! \brief Check HCG rejected inputs and failure clearing in a bounded context. */
void qsa_cbmc_hcg_reject(void)
{
	qsc_hcg_state ctx = { 0U };
	uint8_t seed[64U] = { 0U };
	uint8_t output[64U];

	__CPROVER_havoc_object(&seed);
	__CPROVER_havoc_object(&output);
	__CPROVER_assert(!qsc_hcg_instantiate(&ctx, seed, 32U, NULL, 0U, NULL, 0U), "short combined entropy rejected");
	__CPROVER_assert(!ctx.initialized, "invalid instantiation unavailable");
	ctx.initialized = true;
	ctx.reseed_counter = 1U;
	__CPROVER_assert(!qsc_hcg_generate_ex(&ctx, output, sizeof(output), NULL, 1U), "invalid additional input rejected");
	__CPROVER_assert(qsc_memutils_zeroed(output, sizeof(output)), "rejected output cleared");
	__CPROVER_assert(ctx.reseed_counter == 1U, "rejected request preserves counter");
}

/*! \brief Check CSG disposal of symbolic state bytes and lifecycle fields. */
void qsa_cbmc_csg_erase(void)
{
	qsc_csg_state ctx = { 0U };

	__CPROVER_havoc_object(&ctx.value);
	__CPROVER_havoc_object(&ctx.reseed_counter);
	__CPROVER_havoc_object(&ctx.generated_bytes);
	ctx.initialized = true;
	ctx.auto_reseed = true;
	ctx.pres = true;
	ctx.legacy_seed = true;
	qsc_csg_dispose(&ctx);
	__CPROVER_assert(qsc_memutils_zeroed(&ctx, sizeof(ctx)), "CSG entire state cleared");
}

/*! \brief Check HCG disposal of symbolic state bytes and lifecycle fields. */
void qsa_cbmc_hcg_erase(void)
{
	qsc_hcg_state ctx = { 0U };

	__CPROVER_havoc_object(&ctx.key);
	__CPROVER_havoc_object(&ctx.value);
	__CPROVER_havoc_object(&ctx.reseed_counter);
	__CPROVER_havoc_object(&ctx.generated_bytes);
	ctx.initialized = true;
	ctx.auto_reseed = true;
	ctx.pres = true;
	qsc_hcg_dispose(&ctx);
	__CPROVER_assert(qsc_memutils_zeroed(&ctx, sizeof(ctx)), "HCG entire state cleared");
}
