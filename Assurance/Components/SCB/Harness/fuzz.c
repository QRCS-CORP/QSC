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

/*! \file fuzz.c
 * \brief Bounded public parameter/lifecycle fuzzing. No full-cost generation.
 */
#include "scb.h"
#include "memutils.h"
#include <stdlib.h>

/*! \brief LibFuzzer callback for valid or invalid bounded initialization and update.
 * \param data: Borrowed public fixture bytes.
 * \param size: Fixture length.
 * \return Zero; abort on a contract violation.
 * \note All buffers are local; no workspace allocation or host-exhaustion workloads.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	qsc_scb_state ctx = { 0U };
	uint8_t seed[64U] = { 0U };
	const uint8_t zeros[64U] = { 0U };
	size_t klen;
	size_t cpu;
	size_t mem;
	bool valid;

	if (size < 4U)
	{
		return 0;
	}
	klen = (data[0U] % 3U == 0U) ? 32U : ((data[0U] % 3U == 1U) ? 64U : 31U);
	cpu = (size_t)data[1U] * 5U;
	mem = (size_t)data[2U];
	for (size_t i = 0U; i < sizeof(seed); ++i)
	{
		seed[i] = data[3U + (i % (size - 3U))];
	}
	valid = (klen == 32U || klen == 64U) && cpu >= 1U && cpu <= 1000U && mem >= 1U && mem <= 128U;
	qsc_scb_initialize(&ctx, seed, klen, NULL, 0U, cpu, mem);
	if (valid)
	{
		if (ctx.klen != klen || ctx.cpuc != cpu || ctx.memc != mem)
		{
			abort();
		}
		qsc_scb_update(&ctx, seed, sizeof(seed));
	}
	else if (ctx.klen != 0U || ctx.cpuc != 0U || ctx.memc != 0U || ctx.rate != qsc_keccak_rate_none || !qsc_memutils_are_equal(ctx.ckey, zeros, sizeof(zeros)))
	{
		abort();
	}
	qsc_scb_dispose(&ctx);
	if (ctx.klen != 0U || ctx.cpuc != 0U || ctx.memc != 0U || ctx.rate != qsc_keccak_rate_none || !qsc_memutils_are_equal(ctx.ckey, zeros, sizeof(zeros)))
	{
		abort();
	}
	return 0;
}
