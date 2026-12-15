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

/*! \file qsa_core.c
 * \brief Initial public-fixture QSA-14B contract checks; no interactive input.
 */
#include "ipinfo.h"
#include "testutils.h"

/*! \brief Checks loopback address representation against fixed public IPv4 bytes.
 * \return [bool] True when all checked public-fixture expectations hold.
 */
static bool qsa_ipv4_local_address_test(void)
{
	const uint8_t expected[4U] = { 127U, 0U, 0U, 1U };
	uint8_t out[4U] = { 0U };
	qsc_ipinfo_ipv4_address address;
	size_t i;
	bool pass;

	address = qsc_ipinfo_ipv4_address_loopback();
	qsc_ipinfo_ipv4_address_to_array(out, &address);
	pass = true;

	for (i = 0U; i < sizeof(out); ++i)
	{
		if (out[i] != expected[i])
		{
			pass = false;
		}
	}

	return pass;
}

/*! \brief Checks IPv6 loopback bytes against the independent ::1 representation.
 * \return [bool] True when all checked public-fixture expectations hold.
 */
static bool qsa_ipv6_local_address_test(void)
{
	uint8_t out[16U] = { 0U };
	qsc_ipinfo_ipv6_address address;
	size_t i;
	bool pass;

	address = qsc_ipinfo_ipv6_address_loopback();
	qsc_ipinfo_ipv6_address_to_array(out, &address);
	pass = true;

	for (i = 0U; i < sizeof(out); ++i)
	{
		if (out[i] != ((i == 15U) ? 1U : 0U))
		{
			pass = false;
		}
	}

	return pass;
}

/*! \brief Runs each named contract check directly and reports a noninteractive summary.
 * \return [int] Zero when all checks pass, one otherwise.
 */
int main(void)
{
	int failed;

	failed = 0;
	qsctest_print_line("QSA-14B Networking: initial contract checks");

	if (qsa_ipv4_local_address_test())
	{
		qsctest_print_line("PASS QSA-14B-F01: ipv4_local_address");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14B-F01: ipv4_local_address; public-fixture contract mismatch");
		++failed;
	}

	if (qsa_ipv6_local_address_test())
	{
		qsctest_print_line("PASS QSA-14B-F02: ipv6_local_address");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14B-F02: ipv6_local_address; public-fixture contract mismatch");
		++failed;
	}

	if (failed == 0)
	{
		qsctest_print_line("QSA-14B: all initial contract checks passed");
	}
	else
	{
		qsctest_print_line("QSA-14B: one or more initial contract checks failed");
	}

	return (failed == 0) ? 0 : 1;
}
