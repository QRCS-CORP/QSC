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
 * \brief Bounded polynomial representation and encoding checks.
 * \details Include the unmodified scalar implementation in this test unit.
 * All coefficients and message bytes are synthetic fixture inputs.
 */
#include "kyberbase.c"
#include <assert.h>
#include <stdlib.h>

#if defined(__CPROVER__)
/*! \brief Nondeterministic symbolic coefficient.
 * \return Arbitrary signed 16-bit value.
 */
extern int16_t nondet_int16(void);
/*! \brief Nondeterministic symbolic byte.
 * \return Arbitrary byte.
 */
extern uint8_t nondet_uint8(void);

/*! \brief Positive checker control. */
void qsa_cbmc_positive(void)
{
	__CPROVER_assert(false, "positive control must fail");
}

/*! \brief Negative checker control. */
void qsa_cbmc_negative(void)
{
	__CPROVER_assert(true, "negative control identity");
}

/*! \brief Verify packing and unpacking for all pairs of canonical signed representatives. */
void qsa_cbmc_encoding(void)
{
	qsc_kyber_poly a;
	qsc_kyber_poly b;
	uint8_t packed[QSC_KYBER_POLYBYTES];
	int16_t x = nondet_int16();
	int16_t y = nondet_int16();

	__CPROVER_assume(x > -3329 && x < 3329);
	__CPROVER_assume(y > -3329 && y < 3329);

	for (size_t i = 0U; i < QSC_KYBER_N; i += 2U)
	{
		a.coeffs[i] = x;
		a.coeffs[i + 1U] = y;
	}

	kyber_poly_to_bytes(packed, &a);
	kyber_poly_from_bytes(&b, packed);

	for (size_t i = 0U; i < QSC_KYBER_N; i += 2U)
	{
		__CPROVER_assert(b.coeffs[i] == (x < 0 ? x + 3329 : x), "first coefficient canonical round trip");
		__CPROVER_assert(b.coeffs[i + 1U] == (y < 0 ? y + 3329 : y), "second coefficient canonical round trip");
	}
}

/*! \brief Verify message encoding and decoding for an arbitrary repeated byte. */
void qsa_cbmc_message(void)
{
	qsc_kyber_poly a;
	uint8_t input[32U];
	uint8_t output[32U];
	uint8_t value = nondet_uint8();

	for (size_t i = 0U; i < sizeof(input); ++i)
	{
		input[i] = value;
	}

	kyber_poly_from_msg(&a, input);
	kyber_poly_to_msg(output, &a);

	for (size_t i = 0U; i < sizeof(output); ++i)
	{
		__CPROVER_assert(output[i] == value, "message byte round trip");
	}
}
#else
/*! \brief Symbolic synthetic fixture bytes. */
uint8_t qsa_input[32U] = { 0U };
/*! \brief Observable output storage. */
uint8_t qsa_output[QSC_KYBER_POLYBYTES];
/*! \brief Observable checker control result. */
volatile uint32_t qsa_sink;

/*! \brief Named halt point. */
__attribute__((noinline, noreturn)) void qsa_ct_done(void)
{
	exit(0);
}

/*! \brief Artificial positive checker control. */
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

/*! \brief Artificial negative checker control. */
void qsa_ct_negative(void)
{
	qsa_sink = qsa_input[0U] ^ qsa_input[1U];
	qsa_ct_done();
}

/*! \brief Check fixed-length polynomial message encoding and packing. */
void qsa_ct_encoding(void)
{
	qsc_kyber_poly a;

	kyber_poly_from_msg(&a, qsa_input);
	kyber_poly_to_bytes(qsa_output, &a);
	qsa_ct_done();
}

/*! \brief Check fixed-length polynomial message encode/decode composition. */
void qsa_ct_message(void)
{
	qsc_kyber_poly a;

	kyber_poly_from_msg(&a, qsa_input);
	kyber_poly_to_msg(qsa_output, &a);
	qsa_ct_done();
}

/*! \brief Native checker entry point.
 * \return Zero on completion.
 */
int main(void)
{
	qsa_ct_encoding();

	return 0;
}
#endif
