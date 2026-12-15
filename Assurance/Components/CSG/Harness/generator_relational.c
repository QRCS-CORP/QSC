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

/*! \file generator_relational.c
 * \brief Selected fixed-length generator relational binary checks.
 * \details Public lengths, distinct state/output buffers and deterministic mode.
 * Only synthetic symbolic input is used; native entropy is not modeled.
 */
#include "csg.h"
#include "hcg.h"
#include "acp.h"
#include "memutils.h"
#include <stdlib.h>

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SHA2_SHANI_ENABLED)
#	error Unexpected scalar configuration
#endif

/*! \brief Symbolic input bytes for synthetic state and seed fixtures. */
uint8_t qsa_input[128U] = { 0U };
/*! \brief Separate writable result storage. */
uint8_t qsa_output[64U] = { 0U };
/*! \brief Observable qualification control result. */
volatile uint64_t qsa_sink;

/*! \brief Named verification halt point. */
__attribute__((noinline, noreturn)) void qsa_ct_done(void)
{
	exit(0);
}

/*! \brief Unavailable entropy boundary for deterministic-only verification.
 * \param output Writable buffer of length bytes.
 * \param length Byte count.
 * \return False; native entropy acquisition is outside this model.
 */
bool qsc_acp_generate(uint8_t* output, size_t length)
{
	qsc_memutils_clear(output, length);

	return false;
}

/*! \brief Deliberately class-dependent positive checker control. */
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

/*! \brief Fixed-control-flow negative checker control. */
void qsa_ct_negative(void)
{
	qsa_sink = qsa_input[0U] ^ qsa_input[1U];
	qsa_ct_done();
}

/*! \brief Check fixed-length deterministic CSG generation. */
void qsa_ct_csg_generate(void)
{
	qsc_csg_state ctx = { 0U };
	const uint8_t info[17U] = { 0U };

	qsc_memutils_copy(ctx.value, qsa_input, sizeof(ctx.value));
	ctx.initialized = true;
	ctx.reseed_counter = 1U;
	qsa_sink = (uint64_t)qsc_csg_generate_ex(&ctx, qsa_output, sizeof(qsa_output), info, sizeof(info));
	qsc_csg_dispose(&ctx);
	qsa_ct_done();
}

/*! \brief Check fixed-length deterministic HCG generation. */
void qsa_ct_hcg_generate(void)
{
	qsc_hcg_state ctx = { 0U };
	const uint8_t info[17U] = { 0U };

	qsc_memutils_copy(ctx.key, qsa_input, sizeof(ctx.key));
	qsc_memutils_copy(ctx.value, qsa_input + sizeof(ctx.key), sizeof(ctx.value));
	ctx.initialized = true;
	ctx.reseed_counter = 1U;
	qsa_sink = (uint64_t)qsc_hcg_generate_ex(&ctx, qsa_output, sizeof(qsa_output), info, sizeof(info));
	qsc_hcg_dispose(&ctx);
	qsa_ct_done();
}

/*! \brief Check CSG explicit reseed using synthetic symbolic state and seed. */
void qsa_ct_csg_reseed(void)
{
	qsc_csg_state ctx = { 0U };

	qsc_memutils_copy(ctx.value, qsa_input, sizeof(ctx.value));
	ctx.initialized = true;
	ctx.reseed_counter = 1U;
	qsa_sink = (uint64_t)qsc_csg_reseed(&ctx, qsa_input + 64U, 32U, NULL, 0U);
	qsc_csg_dispose(&ctx);
	qsa_ct_done();
}

/*! \brief Check HCG explicit update using symbolic state and public input. */
void qsa_ct_hcg_update(void)
{
	qsc_hcg_state ctx = { 0U };
	const uint8_t info[32U] = { 0U };

	qsc_memutils_copy(ctx.key, qsa_input, sizeof(ctx.key));
	qsc_memutils_copy(ctx.value, qsa_input + sizeof(ctx.key), sizeof(ctx.value));
	ctx.initialized = true;
	ctx.reseed_counter = 1U;
	qsc_hcg_update(&ctx, info, sizeof(info));
	qsc_memutils_copy(qsa_output, ctx.value, sizeof(qsa_output));
	qsc_hcg_dispose(&ctx);
	qsa_ct_done();
}

/*! \brief Native entry point; the checker selects named verification entries.
 * \return Zero on completion.
 */
int main(void)
{
	qsa_ct_csg_generate();

	return 0;
}
