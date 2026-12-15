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
 * \brief Initial QSA-13B deterministic qualification targets; no production keys or external endpoints.
 */
#include "arrayutils.h"
#include "queue.h"
#include "list.h"
#include <stdio.h>


/*! \brief Decimal range and rejected-input output preservation.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_decimal(void)
{
	uint8_t value;
	uint64_t wide;

	value = 0U;
	if (!qsc_arrayutils_try_parse_uint8("255", 3U, &value) || value != 255U)
	{
		puts("FAIL uint8 maximum");
		return false;
	}
	if (qsc_arrayutils_try_parse_uint8("256", 3U, &value) || value != 255U)
	{
		puts("FAIL uint8 overflow");
		return false;
	}
	if (qsc_arrayutils_try_parse_uint8("2x", 2U, &value) || value != 255U)
	{
		puts("FAIL non-digit");
		return false;
	}
	wide = 0U;
	if (!qsc_arrayutils_try_parse_uint64("18446744073709551615", 20U, &wide) || wide != UINT64_MAX)
	{
		puts("FAIL uint64 maximum");
		return false;
	}
	if (qsc_arrayutils_try_parse_uint64("18446744073709551616", 20U, &wide) || wide != UINT64_MAX)
	{
		puts("FAIL uint64 overflow");
		return false;
	}
	return true;
}

/*! \brief Queue bounded FIFO, wrap, full and empty.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_queue_fifo(void)
{
	qsc_queue_state ctx = { 0 };
	uint8_t in;
	uint8_t out;
	uint64_t tag;
	size_t i;
	bool pass;

	qsc_queue_initialize(&ctx, 4U, 1U);
	pass = qsc_queue_empty(&ctx);
	for (i = 0U; i < 4U && pass; ++i)
	{
		in = (uint8_t)i;
		pass = qsc_queue_try_push(&ctx, &in, 1U, (uint64_t)i + 10U);
	}
	in = 99U;
	pass = pass && qsc_queue_full(&ctx) && !qsc_queue_try_push(&ctx, &in, 1U, 99U);
	pass = pass && qsc_queue_try_pop(&ctx, &out, 1U, &tag) && out == 0U && tag == 10U;
	pass = pass && qsc_queue_try_push(&ctx, &in, 1U, 99U);
	for (i = 1U; i < 4U && pass; ++i)
	{
		pass = qsc_queue_try_pop(&ctx, &out, 1U, &tag) && out == (uint8_t)i && tag == (uint64_t)i + 10U;
		if (!pass)
		{
			printf("FAIL FIFO index %zu\n", i);
		}
	}
	pass = pass && qsc_queue_try_pop(&ctx, &out, 1U, &tag) && out == 99U && tag == 99U;
	pass = pass && qsc_queue_empty(&ctx) && !qsc_queue_try_pop(&ctx, &out, 1U, &tag);
	qsc_queue_dispose(&ctx);
	return pass;
}

/*! \brief Existing list self-test.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_list(void)
{
	return qsc_list_self_test();
}

/*! \brief Existing array utility self-test.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_array(void)
{
	return qsc_arrayutils_self_test();
}

/*! \brief Existing queue self-test.
 * \return True on the specified check, false on a mismatch.
 */
static bool qsa_queue(void)
{
	return qsc_queue_self_test();
}

/*! \brief Run named qualification tests directly and report an aggregate exit status.
 * \return Zero only when every named test passes.
 */
int main(void)
{
	bool pass;

	pass = true;
	puts("QRCS QSA-13B initial qualification");
	if (qsa_decimal())
	{
		puts("PASS QSA-13B-DECIMAL: Decimal range and rejected-input output preservation");
	}
	else
	{
		puts("FAIL QSA-13B-DECIMAL: Decimal range and rejected-input output preservation");
		pass = false;
	}
	if (qsa_queue_fifo())
	{
		puts("PASS QSA-13B-QUEUE_FIFO: Queue bounded FIFO, wrap, full and empty");
	}
	else
	{
		puts("FAIL QSA-13B-QUEUE_FIFO: Queue bounded FIFO, wrap, full and empty");
		pass = false;
	}
	if (qsa_list())
	{
		puts("PASS QSA-13B-LIST: Existing list self-test");
	}
	else
	{
		puts("FAIL QSA-13B-LIST: Existing list self-test");
		pass = false;
	}
	if (qsa_array())
	{
		puts("PASS QSA-13B-ARRAY: Existing array utility self-test");
	}
	else
	{
		puts("FAIL QSA-13B-ARRAY: Existing array utility self-test");
		pass = false;
	}
	if (qsa_queue())
	{
		puts("PASS QSA-13B-QUEUE: Existing queue self-test");
	}
	else
	{
		puts("FAIL QSA-13B-QUEUE: Existing queue self-test");
		pass = false;
	}

	puts(pass ? "SUMMARY PASS" : "SUMMARY FAIL");
	return pass ? 0 : 1;
}
