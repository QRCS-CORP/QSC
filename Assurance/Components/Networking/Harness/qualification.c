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

/*! \file qualification.c
 * \brief Initial QSA-14B deterministic qualification targets; no production keys or external endpoints.
 */
#include "ipinfo.h"
#include <stdio.h>


/*! \brief IPv4 loopback conversion and invalid public address rejection.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_ipv4(void)
{
	qsc_ipinfo_ipv4_address a;
	qsc_ipinfo_ipv4_address b;
	uint8_t out[QSC_IPINFO_IPV4_BYTELEN];
	char str[QSC_IPINFO_IPV4_STRNLEN] = { 0 };

	a = qsc_ipinfo_ipv4_address_loopback();
	qsc_ipinfo_ipv4_address_to_string(str, &a);
	b = qsc_ipinfo_ipv4_address_from_string(str);
	qsc_ipinfo_ipv4_address_to_array(out, &b);
	if (!qsc_ipinfo_ipv4_address_is_equal(&a, &b) || out[0U] != 127U || out[1U] != 0U || out[2U] != 0U || out[3U] != 1U)
	{
		puts("FAIL IPv4 round trip");
		return false;
	}
	return !qsc_ipinfo_ipv4_address_string_is_valid("256.0.0.1") && !qsc_ipinfo_ipv4_address_string_is_valid("127.0.0.1x");
}

/*! \brief IPv6 loopback conversion and invalid public address rejection.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_ipv6(void)
{
	qsc_ipinfo_ipv6_address a;
	qsc_ipinfo_ipv6_address b;
	uint8_t out[QSC_IPINFO_IPV6_BYTELEN];
	char str[QSC_IPINFO_IPV6_STRNLEN] = { 0 };
	size_t i;

	a = qsc_ipinfo_ipv6_address_loopback();
	qsc_ipinfo_ipv6_address_to_string(str, &a);
	b = qsc_ipinfo_ipv6_address_from_string(str);
	qsc_ipinfo_ipv6_address_to_array(out, &b);
	for (i = 0U; i < 15U; ++i)
	{
		if (out[i] != 0U)
		{
			printf("FAIL IPv6 byte %zu\n", i);
			return false;
		}
	}
	return out[15U] == 1U && qsc_ipinfo_ipv6_address_is_equal(&a, &b) && !qsc_ipinfo_ipv6_address_string_is_valid(":::");
}

/*! \brief Run named qualification tests directly and report an aggregate exit status.
 * \return Zero only when every named test passes.
 */
int main(void)
{
	bool pass;

	pass = true;
	puts("QRCS QSA-14B initial qualification");
	if (qsa_ipv4())
	{
		puts("PASS QSA-14B-IPV4: IPv4 loopback conversion and invalid public address rejection");
	}
	else
	{
		puts("FAIL QSA-14B-IPV4: IPv4 loopback conversion and invalid public address rejection");
		pass = false;
	}
	if (qsa_ipv6())
	{
		puts("PASS QSA-14B-IPV6: IPv6 loopback conversion and invalid public address rejection");
	}
	else
	{
		puts("FAIL QSA-14B-IPV6: IPv6 loopback conversion and invalid public address rejection");
		pass = false;
	}

	puts(pass ? "SUMMARY PASS" : "SUMMARY FAIL");
	return pass ? 0 : 1;
}
