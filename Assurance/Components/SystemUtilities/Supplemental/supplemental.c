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

/*! \file supplemental.c
 * \brief QSA-13B supplemental public-fixture contracts.
 */
#include "collection.h"
#include "stringutils.h"
#include "fileutils.h"
#include "folderutils.h"
#include "timestamp.h"
#include "timerex.h"
#include "sysutils.h"
#include "consoleutils.h"
#include "memutils.h"
#include <stdio.h>
#include "testutils.h"

/*! \brief Collection reserve, index, lookup and remove.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned state; no shared mutable resources between tests.
 */
static bool qsa_collection_test(void)
{
	qsc_collection_state ctx = { 0 };
	uint8_t key[QSC_COLLECTION_KEY_WIDTH] = { 1U };
	const uint8_t item[4U] = { 9U, 7U, 5U, 3U };
	uint8_t out[4U] = { 0U };
	bool pass;

	qsc_collection_initialize(&ctx, sizeof(item));
	pass = qsc_collection_reserve(&ctx, 8U);
	if (pass)
	{
		qsc_collection_add(&ctx, item, key);
		pass = qsc_collection_enable_index(&ctx) && qsc_collection_item_exists(&ctx, key) && qsc_collection_find(&ctx, out, key);
		pass = pass && out[0U] == 9U && out[1U] == 7U && out[2U] == 5U && out[3U] == 3U;
		qsc_collection_remove(&ctx, key);
		pass = pass && !qsc_collection_item_exists(&ctx, key);
	}
	qsc_collection_dispose(&ctx);
	return pass;
}

/*! \brief Public string case conversion, numeric and console comparison.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned state; no shared mutable resources between tests.
 */
static bool qsa_string_console_test(void)
{
	char data[16U] = "aBcD";
	bool pass;

	qsc_stringutils_to_uppercase(data);
	pass = qsc_consoleutils_line_equals(data, "ABCD");
	qsc_stringutils_to_lowercase(data);
	pass = pass && qsc_consoleutils_line_equals(data, "abcd");
	return pass && qsc_stringutils_is_numeric("123456", 6U) && !qsc_stringutils_is_numeric("12x", 3U) && qsc_consoleutils_line_contains(data, "bc");
}

/*! \brief Disposable directory and binary file write/read/delete lifecycle.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned state; no shared mutable resources between tests.
 */
static bool qsa_file_folder_test(void)
{
	const char directory[QSC_SYSTEM_MAX_PATH] = "qsa-local-fixture";
	const char path[QSC_SYSTEM_MAX_PATH] = "qsa-local-fixture/sample.bin";
	const uint8_t input[6U] = { 0U, 1U, 2U, 127U, 128U, 255U };
	uint8_t out[6U] = { 0U };
	size_t i;
	bool pass;

	if (qsc_folderutils_directory_exists(directory))
	{
		puts("fixture directory unexpectedly exists");
		return false;
	}
	if (!qsc_folderutils_create_directory(directory))
	{
		puts("fixture directory creation failed");
		return false;
	}
	pass = qsc_fileutils_copy_object_to_file(path, input, sizeof(input)) && qsc_fileutils_exists(path);
	if (pass)
	{
		pass = qsc_fileutils_get_size(path) == sizeof(input) && qsc_fileutils_copy_file_to_object(path, out, sizeof(out)) == sizeof(out);
		for (i = 0U; i < sizeof(out); ++i)
		{
			pass = pass && out[i] == input[i];
		}
	}
	if (qsc_fileutils_exists(path))
	{
		if (!qsc_fileutils_delete(path))
		{
			pass = false;
		}
	}
	if (!qsc_folderutils_delete_directory(directory))
	{
		pass = false;
	}
	return pass && !qsc_folderutils_directory_exists(directory);
}

/*! \brief Calendar validity, canonical round trip and basic system/time queries.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned state; no shared mutable resources between tests.
 */
static bool qsa_timestamp_system_test(void)
{
	const char date[QSC_TIMESTAMP_STRING_SIZE] = "2024-02-29 12-34-56";
	const char invalid[QSC_TIMESTAMP_STRING_SIZE] = "2023-02-29 12-34-56";
	char out[QSC_TIMESTAMP_STRING_SIZE] = { 0U };
	struct tm value = { 0 };
	uint64_t start;
	bool pass;

	pass = qsc_timestamp_string_to_time_struct_checked(&value, date);
	if (pass)
	{
		qsc_timestamp_time_struct_to_string(out, &value);
		pass = qsc_stringutils_strings_equal(out, date);
	}
	pass = pass && !qsc_timestamp_string_to_time_struct_checked(&value, invalid);
	start = qsc_timerex_stopwatch_start();
	(void)qsc_timerex_stopwatch_elapsed(start);
	return pass && qsc_sysutils_cpu_count() > 0U && qsc_sysutils_process_id() > 0U && qsc_timestamp_epochtime_seconds() > 0U;
}

/*! \brief Run named supplemental checks directly, without an interactive prompt.
 * \return Zero when all checks pass, one otherwise.
 */
int main(void)
{
	int failures;

	failures = 0;
	qsctest_print_line("QSA-13B supplemental qualification");

	if (qsa_collection_test())
	{
		qsctest_print_line("PASS QSA-13B-S01: Collection reserve, index, lookup and remove");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13B-S01: Collection reserve, index, lookup and remove");
		++failures;
	}

	if (qsa_string_console_test())
	{
		qsctest_print_line("PASS QSA-13B-S02: Public string case conversion, numeric and console comparison");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13B-S02: Public string case conversion, numeric and console comparison");
		++failures;
	}

	if (qsa_file_folder_test())
	{
		qsctest_print_line("PASS QSA-13B-S03: Disposable directory and binary file write/read/delete lifecycle");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13B-S03: Disposable directory and binary file write/read/delete lifecycle");
		++failures;
	}

	if (qsa_timestamp_system_test())
	{
		qsctest_print_line("PASS QSA-13B-S04: Calendar validity, canonical round trip and basic system/time queries");
	}
	else
	{
		qsctest_print_line("FAIL QSA-13B-S04: Calendar validity, canonical round trip and basic system/time queries");
		++failures;
	}

	printf("Summary: %d failures\n", failures);
	return failures == 0 ? 0 : 1;
}
