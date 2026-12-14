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

/*! \file provider_qualification.c
 * \brief QSA-06A native provider and external callback functional tests.
 * \details Native random bytes are erased and never emitted. Synthetic callback
 * bytes are public fixtures and do not represent assessed entropy.
 */
#include "acp.h"
#include "cjp.h"
#include "csp.h"
#include "etr.h"
#include "rdp.h"
#include "memutils.h"
#include "async.h"
#include <stdio.h>

/*! \brief Check the CSP request and guard-byte contract across short and bulk lengths.
 * \return True when all requests succeed and guards remain unchanged.
 */
static bool entropy_csp_test(void)
{
	uint8_t output[4099U];
	const size_t lengths[] = { 1U, 3U, 7U, 8U, 9U, 31U, 64U, 256U, 4097U };
	bool res = true;

	for (size_t i = 0U; i < sizeof(lengths) / sizeof(lengths[0U]); ++i)
	{
		qsc_memutils_set_value(output, sizeof(output), 0xA5U);

		if (qsc_csp_generate(output + 1U, lengths[i]) == false ||
			output[0U] != 0xA5U || output[lengths[i] + 1U] != 0xA5U)
		{
			printf("CSP request/guard failure at length %zu\n", lengths[i]);
			res = false;
		}
	}

	qsc_memutils_secure_erase(output, sizeof(output));

	return res;
}

/*! \brief Check ACP requests across conditioning and squeeze boundaries.
 * \return True when all requests succeed and guards remain unchanged.
 */
static bool entropy_acp_test(void)
{
	uint8_t output[259U];
	const size_t lengths[] = { 1U, 31U, 71U, 72U, 73U, 256U, 257U };
	bool res = true;

	for (size_t i = 0U; i < sizeof(lengths) / sizeof(lengths[0U]); ++i)
	{
		qsc_memutils_set_value(output, sizeof(output), 0xA5U);

		if (qsc_acp_generate(output + 1U, lengths[i]) == false ||
			output[0U] != 0xA5U || output[lengths[i] + 1U] != 0xA5U)
		{
			printf("ACP request/guard failure at length %zu\n", lengths[i]);
			res = false;
		}
	}

	qsc_memutils_secure_erase(output, sizeof(output));

	return res;
}

/*! \brief Check CJP request bounds and failure clearing on the actual host.
 * \param available Destination for timer/provider availability.
 * \return True when guards and the applicable status/clearing contract hold.
 * \note False availability is reported separately, not as successful acquisition.
 */
static bool entropy_cjp_test(bool* available)
{
	uint8_t output[75U];
	bool generated;
	bool res;

	*available = qsc_cjp_available();
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	generated = qsc_cjp_generate(output + 1U, 73U);
	res = output[0U] == 0xA5U && output[74U] == 0xA5U;

	if (generated == false)
	{
		res = res && qsc_memutils_zeroed(output + 1U, 73U);

		if (*available == true)
		{
			puts("CJP acquisition failed after successful availability check");
			res = false;
		}
	}
	else
	{
		*available = true;
	}

	qsc_memutils_secure_erase(output, sizeof(output));

	return res;
}

/*! \brief Check RDP partial-word requests and unsupported-provider clearing.
 * \param available Destination for compile-time/runtime RDRAND availability.
 * \return True when request, guard and availability contracts hold.
 */
static bool entropy_rdp_test(bool* available)
{
	uint8_t output[19U];
	const size_t lengths[] = { 1U, 3U, 7U, 8U, 9U, 15U, 16U, 17U };
	bool generated;
	bool res = true;

	*available = qsc_rdrand_available();

	for (size_t i = 0U; i < sizeof(lengths) / sizeof(lengths[0U]); ++i)
	{
		qsc_memutils_set_value(output, sizeof(output), 0xA5U);
		generated = qsc_rdp_generate(output + 1U, lengths[i]);

		if (generated != *available ||
			output[0U] != 0xA5U || output[lengths[i] + 1U] != 0xA5U ||
			(generated == false && qsc_memutils_zeroed(output + 1U, lengths[i]) == false))
		{
			printf("RDP status/guard failure at length %zu\n", lengths[i]);
			res = false;
		}
	}

	qsc_memutils_secure_erase(output, sizeof(output));

	return res;
}

/*! \brief Supply non-uniform public bytes to an ETR test invocation.
 * \param output Writable buffer of length bytes.
 * \param length Requested byte count.
 * \param written Destination for the number of bytes supplied.
 * \param context Unused caller-owned context.
 * \return True; this fixture is not a physical source.
 */
static bool etr_fixture(uint8_t* output, size_t length, size_t* written, void* context)
{
	(void)context;

	for (size_t i = 0U; i < length; ++i)
	{
		output[i] = (uint8_t)i;
	}

	*written = length;

	return true;
}

/*! \brief Check ETR registration, guarded generation and disposal.
 * \return True when registration, generation, guards and disposal behavior hold.
 */
static bool entropy_etr_test(void)
{
	uint8_t output[66U];
	bool res;

	qsc_etr_dispose();
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	res = qsc_etr_initialize(etr_fixture, NULL);
	res = res && !qsc_etr_initialize(etr_fixture, NULL);
	res = res && qsc_etr_generate(output + 1U, 64U);
	res = res && output[0U] == 0xA5U && output[65U] == 0xA5U;
	qsc_etr_dispose();
	res = res && !qsc_etr_generate(output + 1U, 64U);
	res = res && qsc_memutils_zeroed(output + 1U, 64U);

	qsc_memutils_secure_erase(output, sizeof(output));

	return res;
}

/*! \brief Synthetic ETR callback returning a rejected source response.
 * \param output Writable buffer of length bytes.
 * \param length Requested byte count.
 * \param written Destination for reported bytes supplied.
 * \param context Borrowed pointer to a public fixture selector.
 * \return False for a failed source; true for a short or uniform response.
 */
static bool etr_rejected_fixture(uint8_t* output, size_t length, size_t* written, void* context)
{
	const unsigned int mode = *(const unsigned int*)context;

	qsc_memutils_set_value(output, length, 0x35U);
	*written = length;

	if (mode == 0U)
	{
		return false;
	}
	else if (mode == 1U)
	{
		*written = length - 1U;
	}
	else if (mode == 2U)
	{
		qsc_memutils_clear(output, length);
	}

	return true;
}

/*! \brief Exercise external-source failure, short response and uniform rejection.
 * \return True when every rejected fixture clears the output and preserves guards.
 */
static bool entropy_etr_rejection_test(void)
{
	uint8_t output[66U];
	bool res = true;

	for (unsigned int mode = 0U; mode < 4U; ++mode)
	{
		bool ok;

		qsc_etr_dispose();
		qsc_memutils_set_value(output, sizeof(output), 0xA5U);
		ok = qsc_etr_initialize(etr_rejected_fixture, &mode);
		ok = ok && !qsc_etr_generate(output + 1U, 64U);
		ok = ok && qsc_memutils_zeroed(output + 1U, 64U);
		ok = ok && output[0U] == 0xA5U && output[65U] == 0xA5U;
		qsc_etr_dispose();

		if (ok == false)
		{
			printf("ETR rejected fixture %u failed\n", mode);
			res = false;
		}
	}

	qsc_memutils_secure_erase(output, sizeof(output));

	return res;
}

/*! \brief Exercise concurrent native CSP and ACP requests in an independent worker.
 * \param context Borrowed array of worker results, one element per worker.
 * \param index Unique worker index.
 * \note Native output is erased and not printed.
 */
static void entropy_worker(void* context, size_t index)
{
	bool* statuses = (bool*)context;
	uint8_t output[64U];
	bool res = true;

	for (size_t i = 0U; i < 32U; ++i)
	{
		if (qsc_csp_generate(output, sizeof(output)) == false ||
			qsc_acp_generate(output, sizeof(output)) == false)
		{
			res = false;
		}
	}

	qsc_memutils_secure_erase(output, sizeof(output));
	statuses[index] = res;
}

/*! \brief Check concurrent CSP and ACP requests using eight independent workers.
 * \return True when all worker requests succeed.
 */
static bool entropy_parallel_test(void)
{
	bool statuses[8U] = { false };
	bool res;

	res = qsc_async_parallel_for(entropy_worker, statuses, sizeof(statuses) / sizeof(statuses[0U]));

	for (size_t i = 0U; i < sizeof(statuses) / sizeof(statuses[0U]); ++i)
	{
		res = res && statuses[i];
	}

	return res;
}

/*! \brief Execute provider tests sequentially without interactive prompts.
 * \return Zero for successful applicable tests; one for any failed assertion.
 */
int main(void)
{
	unsigned int failures = 0U;
	bool available;

	puts("QRCS QSA-06A entropy provider qualification");

	if (entropy_csp_test() == true)
	{
		puts("PASS QSA-ENTROPY-FUNC-001 CSP request and guards");
	}
	else
	{
		puts("FAIL QSA-ENTROPY-FUNC-001 CSP request and guards");
		++failures;
	}

	if (entropy_acp_test() == true)
	{
		puts("PASS QSA-ENTROPY-FUNC-002 ACP request and guards");
	}
	else
	{
		puts("FAIL QSA-ENTROPY-FUNC-002 ACP request and guards");
		++failures;
	}

	if (entropy_etr_test() == true)
	{
		puts("PASS QSA-ENTROPY-FUNC-003 ETR registration and disposal");
	}
	else
	{
		puts("FAIL QSA-ENTROPY-FUNC-003 ETR registration and disposal");
		++failures;
	}

	if (entropy_cjp_test(&available) == true)
	{
		if (available == true)
		{
			puts("PASS QSA-ENTROPY-FUNC-004 CJP native request and guards");
		}
		else
		{
			puts("UNAVAILABLE QSA-ENTROPY-FUNC-004 CJP timer/provider; failure clearing checked");
		}
	}
	else
	{
		puts("FAIL QSA-ENTROPY-FUNC-004 CJP request and guards");
		++failures;
	}

	if (entropy_rdp_test(&available) == true)
	{
		if (available == true)
		{
			puts("PASS QSA-ENTROPY-FUNC-005 RDP native request and guards");
		}
		else
		{
			puts("UNAVAILABLE QSA-ENTROPY-FUNC-005 RDP hardware/backend; failure clearing checked");
		}
	}
	else
	{
		puts("FAIL QSA-ENTROPY-FUNC-005 RDP request and guards");
		++failures;
	}

	if (entropy_etr_rejection_test() == true)
	{
		puts("PASS QSA-ENTROPY-FUNC-006 ETR rejected synthetic source responses");
	}
	else
	{
		puts("FAIL QSA-ENTROPY-FUNC-006 ETR rejected synthetic source responses");
		++failures;
	}

	if (entropy_parallel_test() == true)
	{
		puts("PASS QSA-ENTROPY-TSAN-001 CSP and ACP concurrent requests");
	}
	else
	{
		puts("FAIL QSA-ENTROPY-TSAN-001 CSP and ACP concurrent requests");
		++failures;
	}

	printf("SUMMARY %u failed of 7 named provider test groups\n", failures);

	return failures == 0U ? 0 : 1;
}
