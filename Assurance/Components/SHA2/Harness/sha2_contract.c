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

/*! \file sha2_contract.c
 * \brief Bounded actual implementation contracts; release assertions disabled.
 */
#include "sha2.h"
#include "pbmac1.h"

#if defined(QSC_SYSTEM_HAS_AVX2) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SHA2_SHANI_ENABLED)
#error Expected scalar model
#endif

/*! \brief Positive checker control; must produce counterexample. */
void qsa_cbmc_positive(void)
{
	uint64_t x;

	__CPROVER_havoc_object(&x);
	__CPROVER_assert(x == 0U, "positive control must fail");
}

/*! \brief Negative checker control; must prove identity. */
void qsa_cbmc_negative(void)
{
	uint64_t x;

	__CPROVER_havoc_object(&x);
	__CPROVER_assert((x ^ x) == 0U, "negative control identity");
}

/*! \brief Check a readable byte extent for a public value.
 * \param data: Readable buffer of length bytes.
 * \param length: Extent in bytes.
 * \param value: Expected byte.
 * \return True for uniform extent.
 */
static bool uniform(const uint8_t* data, size_t length, uint8_t value)
{
	size_t i;
	bool res = true;

	for (i = 0U; i < length; ++i)
	{
		res = res && data[i] == value;
	}

	return res;
}

/*! \brief Check rejected HKDF length contracts for all exported variants. */
void qsa_cbmc_hkdf_limits(void)
{
	uint8_t out[66U];
	uint8_t key[64U];
	size_t i;

	__CPROVER_havoc_object(&key);
	for (i = 0U; i < sizeof(out); ++i)
	{
		out[i] = 0xA5U;
	}
	qsc_hkdf256_expand(out, 8161U, key, sizeof(key), NULL, 0U);
	qsc_hkdf384_expand(out, 12241U, key, sizeof(key), NULL, 0U);
	qsc_hkdf512_expand(out, 16321U, key, sizeof(key), NULL, 0U);
	__CPROVER_assert(uniform(out, sizeof(out), 0xA5U), "oversized expands preserve output");
	qsc_hkdf256_extract(out, 31U, key, sizeof(key), NULL, 0U);
	qsc_hkdf384_extract(out, 47U, key, sizeof(key), NULL, 0U);
	qsc_hkdf512_extract(out, 63U, key, sizeof(key), NULL, 0U);
	__CPROVER_assert(uniform(out, sizeof(out), 0xA5U), "undersized extracts preserve output");
}

/*! \brief Verify PBMAC1 zero/over-limit iterations, output limits and state rejection. */
void qsa_cbmc_pbmac_reject(void)
{
	qsc_pbmac1_keyparams kp = { 0 };
	qsc_pbmac1_state ctx = { 0 };
	uint8_t out[64U];
	uint8_t pw[8U];
	size_t i;

	__CPROVER_havoc_object(&pw);
	for (i = 0U; i < sizeof(out); ++i)
	{
		out[i] = 0xA5U;
	}
	kp.password = pw;
	kp.passwordlen = sizeof(pw);
	kp.hash = qsc_pbmac1_hash_sha256;
	__CPROVER_assert(!qsc_pbmac1_initialize(&ctx, &kp), "zero iteration rejected");
	kp.iterations = QSC_PBMAC1_MAX_ITERATIONS + 1U;
	__CPROVER_assert(!qsc_pbmac1_initialize(&ctx, &kp), "excess iteration rejected");
	kp.iterations = 1U;
	__CPROVER_assert(!qsc_pbmac1_derive_key(out, 65U, &kp), "oversized derived key rejected");
	__CPROVER_assert(!qsc_pbmac1_derive_key(out, 0U, &kp), "zero derived key rejected");
	__CPROVER_assert(!qsc_pbmac1_finalize(&ctx, out), "uninitialized finalization rejected");
	__CPROVER_assert(uniform(out, sizeof(out), 0xA5U), "rejections preserve output");
}

/*! \brief Verify SHA-256 and HMAC-256 disposal over arbitrary state fields. */
void qsa_cbmc_dispose256(void)
{
	qsc_hmac256_state ctx;

	__CPROVER_havoc_object(&ctx);
	qsc_hmac256_dispose(&ctx);
	__CPROVER_assert(uniform(ctx.ipad, sizeof(ctx.ipad), 0U), "inner pad cleared");
	__CPROVER_assert(uniform(ctx.opad, sizeof(ctx.opad), 0U), "outer pad cleared");
	__CPROVER_assert(uniform((const uint8_t*)ctx.pstate.state, sizeof(ctx.pstate.state), 0U), "digest state cleared");
	__CPROVER_assert(uniform(ctx.pstate.buffer, sizeof(ctx.pstate.buffer), 0U), "digest buffer cleared");
	__CPROVER_assert(ctx.pstate.position == 0U && ctx.pstate.t == 0U, "digest counters cleared");
}

/*! \brief Verify SHA-384 and HMAC-384 disposal over arbitrary state fields. */
void qsa_cbmc_dispose384(void)
{
	qsc_hmac384_state ctx;

	__CPROVER_havoc_object(&ctx);
	qsc_hmac384_dispose(&ctx);
	__CPROVER_assert(uniform(ctx.ipad, sizeof(ctx.ipad), 0U), "inner pad cleared");
	__CPROVER_assert(uniform(ctx.opad, sizeof(ctx.opad), 0U), "outer pad cleared");
	__CPROVER_assert(uniform((const uint8_t*)ctx.pstate.state, sizeof(ctx.pstate.state), 0U), "digest state cleared");
	__CPROVER_assert(uniform(ctx.pstate.buffer, sizeof(ctx.pstate.buffer), 0U), "digest buffer cleared");
	__CPROVER_assert(ctx.pstate.position == 0U && ctx.pstate.t[0U] == 0U && ctx.pstate.t[1U] == 0U, "digest counters cleared");
}

/*! \brief Verify SHA-512 and HMAC-512 disposal over arbitrary state fields. */
void qsa_cbmc_dispose512(void)
{
	qsc_hmac512_state ctx;

	__CPROVER_havoc_object(&ctx);
	qsc_hmac512_dispose(&ctx);
	__CPROVER_assert(uniform(ctx.ipad, sizeof(ctx.ipad), 0U), "inner pad cleared");
	__CPROVER_assert(uniform(ctx.opad, sizeof(ctx.opad), 0U), "outer pad cleared");
	__CPROVER_assert(uniform((const uint8_t*)ctx.pstate.state, sizeof(ctx.pstate.state), 0U), "digest state cleared");
	__CPROVER_assert(uniform(ctx.pstate.buffer, sizeof(ctx.pstate.buffer), 0U), "digest buffer cleared");
	__CPROVER_assert(ctx.pstate.position == 0U && ctx.pstate.t[0U] == 0U && ctx.pstate.t[1U] == 0U, "digest counters cleared");
}

