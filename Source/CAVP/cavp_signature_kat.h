/* 2026 Quantum Resistant Cryptographic Solutions Corporation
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

#ifndef CAVP_SIGNATURE_KAT_H
/*! \brief Prevent multiple inclusion of this header. */
#define CAVP_SIGNATURE_KAT_H

/*! \file cavp_signature_kat.h
 * \brief Private signature-vector reader shared by the two CAVP test modules.
 * \details Reads only the repository's fixed-format, public test vectors.
 */
#include "cavp_utils.h"
#include "fileutils.h"
#include "memutils.h"

/*! \brief Read a line, removing an optional carriage return.
 * \param fp: Open input stream, owned by caller.
 * \param line: Receives allocated text; caller frees with qsc_memutils_alloc_free.
 * \return True if a complete line was read, false at EOF or on read failure.
 */
static bool cavp_signature_read_line(FILE* fp, char** line)
{
	size_t capacity;
	size_t length;
	bool res;

	capacity = 0U;
	*line = NULL;
	res = qsc_fileutils_get_line(line, &capacity, fp) >= 0;

	if (res == true)
	{
		length = strlen(*line);

		if (length != 0U && (*line)[length - 1U] == '\r')
		{
			(*line)[length - 1U] = '\0';
		}
	}

	return res;
}

/*! \brief Read and validate the next ordered vector identifier.
 * \param fp: Caller-owned input stream.
 * \param expected: Exact expected decimal identifier; zero requests clean EOF.
 * \return True if the expected identifier or clean EOF was found.
 */
static bool cavp_signature_read_id(FILE* fp, size_t expected)
{
	char* line;
	char* end;
	unsigned long id;
	bool res;

	res = false;

	while (cavp_signature_read_line(fp, &line) == true)
	{
		if (line[0U] == '\0' || line[0U] == '#')
		{
			qsc_memutils_alloc_free(line);
			continue;
		}

		if (expected != 0U && strncmp(line, "Tcid = ", 7U) == 0)
		{
			id = strtoul(line + 7U, &end, 10);
			res = end != line + 7U && *end == '\0' && id == expected;
		}

		qsc_memutils_alloc_free(line);
		return res;
	}

	return expected == 0U && feof(fp) != 0 && ferror(fp) == 0;
}

/*! \brief Read a required uppercase hexadecimal field without exceeding its buffer.
 * \param fp: Caller-owned input stream.
 * \param field: Exact field prefix including the separator.
 * \param output: Caller-owned buffer of capacity bytes.
 * \param capacity: Maximum decoded byte count.
 * \param length: Receives decoded length on success, zero on failure.
 * \return True if the field is present, well-formed and fits the buffer.
 */
static bool cavp_signature_read_hex(FILE* fp, const char* field, uint8_t* output, size_t capacity, size_t* length)
{
	char* line;
	size_t prefix;
	size_t count;
	bool res;

	*length = 0U;
	res = false;

	if (cavp_signature_read_line(fp, &line) == true)
	{
		prefix = strlen(field);
		count = strlen(line);

		if (count >= prefix && strncmp(line, field, prefix) == 0)
		{
			count -= prefix;
			res = (count % 2U == 0U && count / 2U <= capacity);

			for (size_t i = 0U; res == true && i < count; ++i)
			{
				const char ch = line[prefix + i];
				res = (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'F');
			}

			if (res == true)
			{
				*length = count / 2U;

				if (*length != 0U)
				{
					cavp_hex_to_bin(line + prefix, output, *length);
				}
			}
		}

		qsc_memutils_alloc_free(line);
	}

	return res;
}

/*! \brief Read a hexadecimal field with an exact required byte length.
 * \param fp: Caller-owned input stream.
 * \param field: Exact field prefix.
 * \param output: Caller-owned output of length bytes.
 * \param length: Required decoded length.
 * \return True if the field has the exact expected length.
 */
static bool cavp_signature_read_exact(FILE* fp, const char* field, uint8_t* output, size_t length)
{
	size_t actual;

	return cavp_signature_read_hex(fp, field, output, length, &actual) == true && actual == length;
}

/*! \brief Report a failing public vector identifier.
 * \param path: Vector filename.
 * \param id: Expected vector identifier, or zero for trailing input.
 */
static void cavp_signature_diagnostic(const char* path, size_t id)
{
	char text[160U];

	(void)snprintf(text, sizeof(text), "Failure! Signature vector %s, expected case %lu.", path, (unsigned long)id);
	cavp_print_line(text);
}

#endif
