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

/*! \file csp_native_contract.c
 * \brief Isolated Windows and Darwin CSP boundary contract tests.
 * \details Includes the original CSP implementation in a test translation
 * unit after selecting a public synthetic platform response. No production
 * objects or real entropy samples are changed or retained.
 */
#include "csp.h"
#include "memutils.h"
#include <stdio.h>
#include <stdlib.h>

#if defined(QSC_SYSTEM_OS_WINDOWS)
#	include <Windows.h>
#	include <bcrypt.h>
#elif !defined(QSC_SYSTEM_OS_MAC) && !defined(QSC_SYSTEM_OS_BSD)
#	error This fixture is limited to Windows and Darwin/BSD
#endif

/*! \brief Number of invocations in the current public fixture. */
static size_t m_calls;
/*! \brief Last requested byte count. */
static size_t m_length;

#if defined(QSC_SYSTEM_OS_WINDOWS)
/*! \brief Configured native status failure fixture. */
static bool m_failure;
/*! \brief Whether the system-preferred provider argument was supplied. */
static bool m_preferred;

/*! \brief Model the Windows platform boundary in this test only.
 * \param algorithm Borrowed platform provider handle.
 * \param output Writable buffer of length bytes.
 * \param length Requested byte count.
 * \param flags Public platform operation flags.
 * \return Zero on success or a failing synthetic NTSTATUS.
 */
static NTSTATUS qsa_fixture_bcrypt(BCRYPT_ALG_HANDLE algorithm, PUCHAR output, ULONG length, ULONG flags)
{
	++m_calls;
	m_length = length;
	m_preferred = algorithm == NULL && flags == BCRYPT_USE_SYSTEM_PREFERRED_RNG;
	qsc_memutils_set_value(output, m_failure ? (length / 2U) : length, 0x39U);

	return m_failure ? (NTSTATUS)0xC0000001UL : (NTSTATUS)0;
}

/*! \def BCryptGenRandom
 * \brief Redirect only the test translation unit to the synthetic provider.
 */
#define BCryptGenRandom qsa_fixture_bcrypt
#else

/*! \brief Model the successful void-returning Darwin/BSD provider contract.
 * \param output Writable buffer of length bytes.
 * \param length Requested bytes.
 * \note This native API does not expose an acquisition error return.
 */
static void qsa_fixture_arc4random(void* output, size_t length)
{
	++m_calls;
	m_length = length;
	qsc_memutils_set_value(output, length, 0x39U);
}

/*! \def arc4random_buf
 * \brief Redirect only this test translation unit to a public fixture.
 */
#define arc4random_buf qsa_fixture_arc4random
#endif

#include "csp.c"

/*! \brief Verify exact native request forwarding and guard preservation.
 * \return True if the expected byte count and output contract hold.
 */
static bool native_success(void)
{
	uint8_t output[19U];
	bool res;

	m_calls = 0U;
	m_length = 0U;
#if defined(QSC_SYSTEM_OS_WINDOWS)
	m_failure = false;
#endif
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	res = qsc_csp_generate(output + 1U, 17U);
	res = res && m_calls == 1U && m_length == 17U;
	res = res && output[0U] == 0xA5U && output[18U] == 0xA5U;

	for (size_t i = 1U; i <= 17U; ++i)
	{
		res = res && output[i] == 0x39U;
	}

#if defined(QSC_SYSTEM_OS_WINDOWS)
	res = res && m_preferred;
#endif

	return res;
}

#if defined(QSC_SYSTEM_OS_WINDOWS)
/*! \brief Verify that a failing Windows status clears the requested output.
 * \return True if the failure is reported and guard bytes are preserved.
 */
static bool native_failure(void)
{
	uint8_t output[19U];
	bool res;

	m_calls = 0U;
	m_length = 0U;
	m_failure = true;
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	res = !qsc_csp_generate(output + 1U, 17U);
	res = res && m_calls == 1U && m_length == 17U && m_preferred;
	res = res && qsc_memutils_zeroed(output + 1U, 17U);
	res = res && output[0U] == 0xA5U && output[18U] == 0xA5U;

	return res;
}
#endif

/*! \brief Execute the applicable native-boundary contracts.
 * \return Zero if every applicable group passes.
 */
int main(void)
{
	unsigned int failures = 0U;

	puts("QRCS QSA-06A isolated native CSP boundary qualification");

	if (native_success())
	{
		puts("PASS QSA-CSP-NATIVE-001 Exact platform request and guards");
	}
	else
	{
		puts("FAIL QSA-CSP-NATIVE-001 Platform request or guard mismatch");
		++failures;
	}

#if defined(QSC_SYSTEM_OS_WINDOWS)
	if (native_failure())
	{
		puts("PASS QSA-CSP-NATIVE-002 Windows failure status and output clearing");
	}
	else
	{
		puts("FAIL QSA-CSP-NATIVE-002 Windows status or output-clearing mismatch");
		++failures;
	}
#else
	puts("NOT_APPLICABLE QSA-CSP-NATIVE-002 Void-returning platform API");
#endif

	printf("SUMMARY %u failed of 2 registered groups\n", failures);

	return failures == 0U ? 0 : 1;
}
