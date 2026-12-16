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

/*! \file polynomial_contract.c
 * \brief ML-DSA scalar polynomial representation contracts.
 * \details Test-only inclusion of the unmodified native arithmetic source.
 */
#include "dilithiumbase.c"
#include <stdlib.h>

#if defined(__CPROVER__)
/*! \brief Symbolic signed coefficient.
 * \return Arbitrary signed 32-bit value.
 */
extern int32_t nondet_int32(void);

/*! \brief Positive verification control. */
void qsa_cbmc_positive(void)
{
	__CPROVER_assert(false, "positive control must fail");
}

/*! \brief Negative verification control. */
void qsa_cbmc_negative(void)
{
	__CPROVER_assert(true, "negative control identity");
}

/*! \brief Prove a full eta codec round trip for a repeated symbolic group of eight valid coefficients. */
void qsa_cbmc_eta(void)
{
	dilithium_poly a;
	dilithium_poly b;
	int32_t group[8U];
	uint8_t packed[DILITHIUM_POLYETA_PACKEDBYTES];

	for (size_t i = 0U; i < 8U; ++i)
	{
		group[i] = nondet_int32();
		__CPROVER_assume(group[i] >= -DILITHIUM_ETA && group[i] <= DILITHIUM_ETA);
	}

	for (size_t i = 0U; i < DILITHIUM_N; ++i)
	{
		a.coeffs[i] = group[i % 8U];
	}

	dilithium_polyeta_pack(packed, &a);
	dilithium_polyeta_unpack(&b, packed);

	for (size_t i = 0U; i < DILITHIUM_N; ++i)
	{
		__CPROVER_assert(b.coeffs[i] == a.coeffs[i], "eta coefficient round trip");
	}
}

/*! \brief Prove a full t1 codec round trip for a repeated symbolic group of four canonical coefficients. */
void qsa_cbmc_t1(void)
{
	dilithium_poly a;
	dilithium_poly b;
	int32_t group[4U];
	uint8_t packed[DILITHIUM_POLYT1_PACKEDBYTES];

	for (size_t i = 0U; i < 4U; ++i)
	{
		group[i] = nondet_int32();
		__CPROVER_assume(group[i] >= 0 && group[i] < 1024);
	}

	for (size_t i = 0U; i < DILITHIUM_N; ++i)
	{
		a.coeffs[i] = group[i % 4U];
	}

	dilithium_polyt1_pack(packed, &a);
	dilithium_polyt1_unpack(&b, packed);

	for (size_t i = 0U; i < DILITHIUM_N; ++i)
	{
		__CPROVER_assert(b.coeffs[i] == a.coeffs[i], "t1 coefficient round trip");
	}
}
#else
/*! \brief Symbolic synthetic bytes, mapped to the valid eta range. */
uint8_t qsa_input[DILITHIUM_N] = { 0U };
/*! \brief Writable observable packed polynomial. */
uint8_t qsa_output[DILITHIUM_POLYETA_PACKEDBYTES];
/*! \brief Writable observable recovered polynomial. */
dilithium_poly qsa_poly;
/*! \brief Observable checker control result. */
volatile uint32_t qsa_sink;

/*! \brief Named verification halt point. */
__attribute__((noinline, noreturn)) void qsa_ct_done(void)
{
	exit(0);
}

/*! \brief Positive checker control with intentional class-dependent control flow. */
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

/*! \brief Negative checker control with fixed control flow. */
void qsa_ct_negative(void)
{
	qsa_sink = qsa_input[0U] ^ qsa_input[1U];
	qsa_ct_done();
}

/*! \brief Check eta packing and unpacking for fixed public dimensions. */
void qsa_ct_eta(void)
{
	dilithium_poly a;

	for (size_t i = 0U; i < DILITHIUM_N; ++i)
	{
		a.coeffs[i] = (int32_t)(qsa_input[i] % (2U * DILITHIUM_ETA + 1U)) - DILITHIUM_ETA;
	}

	dilithium_polyeta_pack(qsa_output, &a);
	dilithium_polyeta_unpack(&qsa_poly, qsa_output);
	qsa_ct_done();
}

/*! \brief Native entry point.
 * \return Zero on completion.
 */
int main(void)
{
	qsa_ct_eta();

	return 0;
}
#endif
