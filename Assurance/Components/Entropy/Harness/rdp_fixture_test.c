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

/*! \file rdp_fixture_test.c
 * \brief RDP synthetic instruction-status and CPU-availability qualification.
 * \details Single-threaded public fixture. No native random words are collected.
 */
#include "rdp_fixture.h"
#include "rdp.h"
#include "cpuidex.h"
#include "memutils.h"
#include <stdio.h>

/*! \brief Synthetic instruction response mode. */
typedef enum
{
	step_complete = 0, /*!< Every call supplies a public word. */
	step_retry = 1, /*!< Two temporary failures before each successful word. */
	step_failure = 2, /*!< Every call reports failure. */
	step_partial = 3 /*!< First word succeeds; subsequent calls fail. */
} step_mode;

/*! \brief Current synthetic instruction response mode. */
static step_mode m_mode;
/*! \brief Number of calls to the instruction fixture. */
static size_t m_calls;
/*! \brief Number of words supplied. */
static size_t m_words;
/*! \brief Synthetic CPU feature result. */
static bool m_feature;
/*! \brief Synthetic CPU feature query success. */
static bool m_query;

/*! \brief Reset the public fixture.
 * \param mode Synthetic instruction behavior.
 * \param feature Whether RDRAND is reported.
 * \param query Whether the CPU feature query succeeds.
 */
static void fixture_reset(step_mode mode, bool feature, bool query)
{
	m_mode = mode;
	m_calls = 0U;
	m_words = 0U;
	m_feature = feature;
	m_query = query;
}

/*! \brief Substitute the CPU feature query only in this dedicated test.
 * \param features Writable CPU-feature structure, initialized on return.
 * \return Configured synthetic query status.
 */
bool qsc_cpuidex_features_set(qsc_cpuidex_cpu_features* const features)
{
	qsc_memutils_clear(features, sizeof(*features));
	features->rdrand = m_feature;

	return m_query;
}

/*! \brief Supply the configured public instruction fixture response.
 * \param output Writable word destination.
 * \return 1 for a supplied word or 0 for a temporary failure.
 */
int qsa_rdp_fixture_step(unsigned long long* output)
{
	++m_calls;

	if (m_mode == step_failure ||
		(m_mode == step_partial && m_words != 0U) ||
		(m_mode == step_retry && (m_calls % 3U) != 0U))
	{
		return 0;
	}

	*output = 0x0807060504030201ULL;
	++m_words;

	return 1;
}

/*! \brief Verify partial-word output and temporary retry recovery.
 * \return True when all requested bytes, guards and call counts match.
 */
static bool rdp_retry_test(void)
{
	uint8_t output[19U];
	bool res;

	fixture_reset(step_retry, true, true);
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	res = qsc_rdrand_available();
	res = res && qsc_rdp_generate(output + 1U, 17U);
	res = res && m_calls == 9U && m_words == 3U;
	res = res && output[0U] == 0xA5U && output[18U] == 0xA5U;

	for (size_t i = 0U; i < 17U; ++i)
	{
		res = res && output[i + 1U] == (uint8_t)((i % 8U) + 1U);
	}

	return res;
}

/*! \brief Verify bounded retries and erasure on exhausted acquisition.
 * \return True when failure clears the requested extent and preserves guards.
 */
static bool rdp_exhaustion_test(void)
{
	uint8_t output[19U];
	bool res;

	fixture_reset(step_failure, true, true);
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	res = !qsc_rdp_generate(output + 1U, 17U);
	res = res && m_calls == 11U && m_words == 0U;
	res = res && qsc_memutils_zeroed(output + 1U, 17U);
	res = res && output[0U] == 0xA5U && output[18U] == 0xA5U;
	fixture_reset(step_partial, true, true);
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	res = res && !qsc_rdp_generate(output + 1U, 17U);
	res = res && m_calls == 12U && m_words == 1U;
	res = res && qsc_memutils_zeroed(output + 1U, 17U);
	res = res && output[0U] == 0xA5U && output[18U] == 0xA5U;

	return res;
}

/*! \brief Verify unavailable CPU features and failed feature-query behavior.
 * \return True when both unavailable cases avoid the instruction fixture.
 */
static bool rdp_unavailable_test(void)
{
	uint8_t output[19U];
	bool res;

	fixture_reset(step_complete, false, true);
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	res = !qsc_rdrand_available();
	res = res && !qsc_rdp_generate(output + 1U, 17U);
	res = res && m_calls == 0U && qsc_memutils_zeroed(output + 1U, 17U);
	res = res && output[0U] == 0xA5U && output[18U] == 0xA5U;
	fixture_reset(step_complete, true, false);
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	res = res && !qsc_rdrand_available();
	res = res && !qsc_rdp_generate(output + 1U, 17U);
	res = res && m_calls == 0U && qsc_memutils_zeroed(output + 1U, 17U);
	res = res && output[0U] == 0xA5U && output[18U] == 0xA5U;

	return res;
}

/*! \brief Report a named test and update the caller-owned failure counter.
 * \param status Group result.
 * \param id Stable test identity.
 * \param description Public description.
 * \param failures Writable failure counter.
 */
static void report(bool status, const char* id, const char* description, unsigned int* failures)
{
	printf("%s %s %s\n", status ? "PASS" : "FAIL", id, description);

	if (status == false)
	{
		++(*failures);
	}
}

/*! \brief Run the three named synthetic RDP test groups sequentially.
 * \return Zero on success, one on a failed group.
 */
int main(void)
{
	unsigned int failures = 0U;

	puts("QRCS QSA-06A isolated RDP instruction contract qualification");
	report(rdp_retry_test(), "QSA-RDP-FAULT-001", "Temporary instruction failure and partial-word recovery", &failures);
	report(rdp_exhaustion_test(), "QSA-RDP-FAULT-002", "Retry exhaustion and partial-output clearing", &failures);
	report(rdp_unavailable_test(), "QSA-RDP-FAULT-003", "Unavailable CPU feature and query failure", &failures);
	printf("SUMMARY %u failed of 3 named RDP contract groups\n", failures);

	return failures == 0U ? 0 : 1;
}
