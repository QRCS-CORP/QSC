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

#include "encoding.h"
#include "memutils.h"

/*! \brief Symbolic public fixture byte supplied by CBMC. */
extern uint8_t nondet_uint8_t(void);

/*! \brief Symbolic public fixture length supplied by CBMC. */
extern size_t nondet_size_t(void);

/*! \brief Positive verification control; expected counterexample. */
void qsa_cbmc_positive(void)
{
	uint8_t value;

	value = nondet_uint8_t();
	__CPROVER_assert(value == 0U, "positive control must fail");
}

/*! \brief Negative verification control; expected proof. */
void qsa_cbmc_negative(void)
{
	uint8_t value;
	uint8_t copy;

	value = nondet_uint8_t();
	copy = value;
	__CPROVER_assert(copy == value, "negative control identity");
}

/*! \brief Bounded actual Base64 public size contract for lengths 0 through 64. */
void qsa_cbmc_base64_size(void)
{
	size_t length;

	length = nondet_size_t();
	__CPROVER_assume(length <= 64U);
	__CPROVER_assert(qsc_encoding_base64_encoded_size(length) == 4U * ((length + 2U) / 3U), "public encoded length");
}

/*! \brief Bounded actual secure erase postcondition on allocated public storage. */
void qsa_cbmc_erase(void)
{
	uint8_t buffer[8U];
	size_t i;

	for (i = 0U; i < sizeof(buffer); ++i)
	{
		buffer[i] = nondet_uint8_t();
	}

	qsc_memutils_secure_erase(buffer, sizeof(buffer));

	for (i = 0U; i < sizeof(buffer); ++i)
	{
		__CPROVER_assert(buffer[i] == 0U, "explicit storage cleared");
	}
}
