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

/*! \file randomness_performance.c
 * \brief Host-specific QSA-06 latency measurements.
 * \details Native samples are never printed or retained. Deterministic
 * generators and the ETR callback use public fixtures only. Measurements
 * are single-threaded and not cross-host performance guarantees.
 */
#include "acp.h"
#include "cjp.h"
#include "csp.h"
#include "etr.h"
#include "rdp.h"
#include "csg.h"
#include "hcg.h"
#include "secrand.h"
#include "timerex.h"
#include "memutils.h"
#include <stdio.h>
#include <inttypes.h>

/*! \brief Byte-generation callback for a single performance measurement.
 * \param output Writable buffer of length bytes.
 * \param length Requested byte count.
 * \return True only on successful generation.
 */
typedef bool (*measure_callback)(uint8_t* output, size_t length);

/*! \brief Emit a single host timing sample without retaining generated data.
 * \param name Stable public measurement target.
 * \param length Bytes per operation.
 * \param batch Successful operations in this measurement.
 * \param sample Sample index.
 * \param elapsed Elapsed nanoseconds, including the public call overhead.
 */
static void emit_sample(const char* name, size_t length, size_t batch, size_t sample, uint64_t elapsed)
{
	printf("PERF %s %zu %zu %zu %" PRIu64 "\n", name, length, batch, sample, elapsed);
}

/*! \brief Measure a selected provider over two public request sizes.
 * \param name Public target identity.
 * \param generate Borrowed generation callback, invoked synchronously.
 * \param batch Positive number of operations per sample.
 * \param samples Number of repeated samples per request size.
 * \return True only if all acquisitions and monotonic readings succeed.
 */
static bool measure_provider(const char* name, measure_callback generate, size_t batch, size_t samples)
{
	uint8_t output[4096U];
	const size_t lengths[] = { 64U, 4096U };
	bool res = true;

	for (size_t i = 0U; i < sizeof(lengths) / sizeof(lengths[0U]) && res; ++i)
	{
		res = generate(output, lengths[i]);

		for (size_t j = 0U; j < samples && res; ++j)
		{
			uint64_t start = qsc_timerex_stopwatch_start();

			for (size_t k = 0U; k < batch && res; ++k)
			{
				res = generate(output, lengths[i]);
			}

			uint64_t elapsed = qsc_timerex_stopwatch_elapsed_nanoseconds(start);

			if (res && elapsed != 0U)
			{
				emit_sample(name, lengths[i], batch, j, elapsed);
			}
			else
			{
				res = false;
			}
		}
	}

	qsc_memutils_secure_erase(output, sizeof(output));

	return res;
}

/*! \brief Supply a nonuniform, distinct public external-source fixture block.
 * \param output Writable buffer of length bytes.
 * \param length Requested byte count.
 * \param written Destination for actual bytes supplied.
 * \param context Borrowed mutable public block counter.
 * \return True; this callback does not supply assessed entropy.
 */
static bool etr_fixture(uint8_t* output, size_t length, size_t* written, void* context)
{
	uint32_t* count = (uint32_t*)context;

	++(*count);

	for (size_t i = 0U; i < length; ++i)
	{
		output[i] = (uint8_t)(i + *count);
	}

	*written = length;

	return true;
}

/*! \brief Measure ETR conditioning separately from native acquisition.
 * \return True on all synthetic callback measurements.
 */
static bool etr_measure(void)
{
	uint32_t count = 0U;
	bool res;

	qsc_etr_dispose();
	res = qsc_etr_initialize(etr_fixture, &count);
	res = res && measure_provider("ETR-mock", qsc_etr_generate, 16U, 5U);
	qsc_etr_dispose();

	return res;
}

/*! \brief Measure deterministic CSG generation at two fixed request sizes.
 * \return True if all generation and timing samples succeed.
 */
static bool csg_measure(void)
{
	qsc_csg_state ctx = { 0U };
	uint8_t seed[64U] = { 1U };
	uint8_t output[344U];
	const size_t lengths[] = { 64U, 344U };
	bool res;

	res = qsc_csg_instantiate(&ctx, seed, sizeof(seed), NULL, 0U);

	for (size_t i = 0U; i < sizeof(lengths) / sizeof(lengths[0U]) && res; ++i)
	{
		res = qsc_csg_generate_ex(&ctx, output, lengths[i], NULL, 0U);

		for (size_t j = 0U; j < 5U && res; ++j)
		{
			uint64_t start = qsc_timerex_stopwatch_start();

			for (size_t k = 0U; k < 256U && res; ++k)
			{
				res = qsc_csg_generate_ex(&ctx, output, lengths[i], NULL, 0U);
			}

			uint64_t elapsed = qsc_timerex_stopwatch_elapsed_nanoseconds(start);

			if (res && elapsed != 0U)
			{
				emit_sample("CSG", lengths[i], 256U, j, elapsed);
			}
			else
			{
				res = false;
			}
		}
	}

	qsc_csg_dispose(&ctx);
	qsc_memutils_secure_erase(output, sizeof(output));

	return res;
}

/*! \brief Measure deterministic HCG generation at two fixed request sizes.
 * \return True if all generation and timing samples succeed.
 */
static bool hcg_measure(void)
{
	qsc_hcg_state ctx = { 0U };
	uint8_t seed[64U] = { 1U };
	uint8_t output[4096U];
	const size_t lengths[] = { 64U, 4096U };
	bool res;

	res = qsc_hcg_instantiate(&ctx, seed, sizeof(seed), NULL, 0U, NULL, 0U);

	for (size_t i = 0U; i < sizeof(lengths) / sizeof(lengths[0U]) && res; ++i)
	{
		res = qsc_hcg_generate(&ctx, output, lengths[i]);

		for (size_t j = 0U; j < 5U && res; ++j)
		{
			uint64_t start = qsc_timerex_stopwatch_start();

			for (size_t k = 0U; k < 256U && res; ++k)
			{
				res = qsc_hcg_generate(&ctx, output, lengths[i]);
			}

			uint64_t elapsed = qsc_timerex_stopwatch_elapsed_nanoseconds(start);

			if (res && elapsed != 0U)
			{
				emit_sample("HCG", lengths[i], 256U, j, elapsed);
			}
			else
			{
				res = false;
			}
		}
	}

	qsc_hcg_dispose(&ctx);
	qsc_memutils_secure_erase(output, sizeof(output));

	return res;
}

/*! \brief Measure process-wide SecureRandom cache service.
 * \return True on successful timed requests.
 */
static bool secrand_measure(void)
{
	uint8_t seed[64U] = { 1U };
	bool res;

	qsc_secrand_initialize(seed, sizeof(seed), NULL, 0U);
	res = measure_provider("SecureRandom", qsc_secrand_generate, 256U, 5U);
	qsc_secrand_dispose();

	return res;
}

/*! \brief Report the result of a complete measurement group.
 * \param status Success state.
 * \param name Public target identity.
 * \param failures Writable failure counter.
 */
static void report(bool status, const char* name, unsigned int* failures)
{
	printf("%s %s\n", status ? "PASS" : "FAIL", name);

	if (status == false)
	{
		++(*failures);
	}
}

/*! \brief Execute native and public-fixture measurement groups sequentially.
 * \return Zero if all applicable groups completed successfully.
 */
int main(void)
{
	unsigned int failures = 0U;

	puts("QRCS QSA-06 host-specific performance qualification");
	report(measure_provider("CSP", qsc_csp_generate, 32U, 5U), "CSP", &failures);
	report(measure_provider("ACP", qsc_acp_generate, 16U, 5U), "ACP", &failures);

	if (qsc_cjp_available() == true)
	{
		report(measure_provider("CJP", qsc_cjp_generate, 1U, 5U), "CJP", &failures);
	}
	else
	{
		puts("UNAVAILABLE CJP");
	}

	if (qsc_rdrand_available() == true)
	{
		report(measure_provider("RDP", qsc_rdp_generate, 32U, 5U), "RDP", &failures);
	}
	else
	{
		puts("UNAVAILABLE RDP");
	}

	report(etr_measure(), "ETR-mock", &failures);
	report(csg_measure(), "CSG", &failures);
	report(hcg_measure(), "HCG", &failures);
	report(secrand_measure(), "SecureRandom", &failures);
	printf("SUMMARY %u failed of 8 measurement groups\n", failures);

	return failures == 0U ? 0 : 1;
}
