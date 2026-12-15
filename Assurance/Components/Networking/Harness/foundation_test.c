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

/*! \file foundation_test.c
 * \brief Initial scoped qualification tests using public synthetic fixtures.
 */
#include "ipinfo.h"
#include <stdio.h>

/*! \brief Check IPv4 loopback and byte-array conversion without external network access.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool ipv4_conversion(void)
{
	const uint8_t expected[4U] = { 127U, 0U, 0U, 1U };
	uint8_t actual[4U];
	char text[QSC_IPINFO_IPV4_STRNLEN] = { 0 };
	qsc_ipinfo_ipv4_address a;
	qsc_ipinfo_ipv4_address b;
	size_t i;

	a = qsc_ipinfo_ipv4_address_loopback();
	b = qsc_ipinfo_ipv4_address_from_array(expected);
	qsc_ipinfo_ipv4_address_to_array(actual, &a);

	for (i = 0U; i < sizeof(expected); ++i)
	{
		if (actual[i] != expected[i])
		{
			return false;
		}
	}

	qsc_ipinfo_ipv4_address_to_string(text, &b);
	b = qsc_ipinfo_ipv4_address_from_string(text);
	return qsc_ipinfo_ipv4_address_is_equal(&a, &b);
}

/*! \brief Check IPv6 loopback byte-array and string conversion without external network access.
 * \return True if the checks pass, false otherwise. No external resources retained.
 */
static bool ipv6_conversion(void)
{
	const uint8_t expected[16U] = { 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U };
	uint8_t actual[16U];
	char text[QSC_IPINFO_IPV6_STRNLEN] = { 0 };
	qsc_ipinfo_ipv6_address a;
	qsc_ipinfo_ipv6_address b;
	size_t i;

	a = qsc_ipinfo_ipv6_address_loopback();
	b = qsc_ipinfo_ipv6_address_from_array(expected);
	qsc_ipinfo_ipv6_address_to_array(actual, &a);

	for (i = 0U; i < sizeof(expected); ++i)
	{
		if (actual[i] != expected[i])
		{
			return false;
		}
	}

	qsc_ipinfo_ipv6_address_to_string(text, &b);
	b = qsc_ipinfo_ipv6_address_from_string(text);
	return qsc_ipinfo_ipv6_address_is_equal(&a, &b);
}

/*! \brief Run named tests sequentially in unattended mode.
 * \return Zero on success, nonzero if any named test fails.
 */
int main(void)
{
	int failures;

	failures = 0;
	puts("QSA-14B initial scoped qualification");

	if (ipv4_conversion())
	{
		puts("[PASS] QSA-14B-ipv4_conversion");
	}
	else
	{
		puts("[FAIL] QSA-14B-ipv4_conversion");
		++failures;
	}

	if (ipv6_conversion())
	{
		puts("[PASS] QSA-14B-ipv6_conversion");
	}
	else
	{
		puts("[FAIL] QSA-14B-ipv6_conversion");
		++failures;
	}

	printf("Summary: %d failures\n", failures);
	return failures == 0 ? 0 : 1;
}
