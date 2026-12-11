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

/** \file sha3_qualification.c
 * \brief Independent-vector qualification harness for scalar Keccak and SHA-3.
 * \details Reads public, deterministic reference vectors from the current directory.
 * Each test is called explicitly. No shared mutable state; run one process per directory.
 */
#include "sha3.h"
#include "memutils.h"
#include <stdio.h>
#include <string.h>

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected configuration for the compact scalar baseline
#endif

/**
 * \brief Compare a compact or unrolled permutation with independent 24-round vectors.
 * \param unrolled: True selects the unrolled public function; false selects compact.
 * \return True if all 34 records match and the vector file is complete.
 * \remarks Reads public test data; no state is retained.
 */
static bool permutation_test(bool unrolled)
{
	FILE* fp;
	uint64_t state[25U];
	uint64_t expected[25U];
	bool res;

	fp = fopen("permutation.bin", "rb");
	res = (fp != NULL);

	if (res)
	{
		for (size_t i = 0U; i < 34U; ++i)
		{
			if (fread(state, sizeof(uint64_t), 25U, fp) != 25U ||
				fread(expected, sizeof(uint64_t), 25U, fp) != 25U)
			{
				res = false;
				break;
			}

			if (unrolled)
			{
				qsc_keccak_permute_p1600u(state);
			}
			else
			{
				qsc_keccak_permute_p1600c(state, 24U);
			}

			/* Independent test oracle; do not depend on the library comparison implementation. */
			if (memcmp(state, expected, sizeof(state)) != 0)
			{
				printf("Permutation mismatch: case %zu\n", i);
				res = false;
				break;
			}
		}

		if (fgetc(fp) != EOF || ferror(fp) != 0)
		{
			res = false;
		}

		if (fclose(fp) != 0)
		{
			res = false;
		}
	}

	return res;
}

/**
 * \brief Validate one SHA-3 profile against independent vectors.
 * \param rate: Valid QSC rate corresponding to the selected digest size.
 * \param streaming: Zero exercises one-shot; one exercises fragmented updates; two exercises full-block updates.
 * \param filename: NUL-terminated vector-file path, borrowed during the call.
 * \return True if all 22 digest cases match; false on mismatch or I/O/allocation failure.
 * \remarks Uses exact-size allocations (one byte for an empty input), no secret material.
 */
static bool digest_test(qsc_keccak_rate rate, unsigned int streaming, const char* filename)
{
	static const size_t lengths[] = { 0U, 1U, 2U, 31U, 32U, 71U, 72U, 73U, 135U, 136U, 137U, 167U, 168U, 169U, 255U, 256U, 257U, 335U, 336U, 337U, 1024U, 4097U };
	const size_t dlen = (200U - (size_t)rate) / 2U;
	FILE* fp;
	bool res;

	fp = fopen(filename, "rb");
	res = (fp != NULL);

	if (res)
	{
		for (size_t k = 0U; k < sizeof(lengths) / sizeof(lengths[0U]); ++k)
		{
			const size_t len = lengths[k];
			uint8_t expected[64U];
			uint8_t* msg = qsc_memutils_malloc(len == 0U ? 1U : len);
			uint8_t* out = qsc_memutils_malloc(dlen);

			if (msg == NULL || out == NULL || fread(expected, 1U, dlen, fp) != dlen)
			{
				res = false;
			}
			else
			{
				for (size_t j = 0U; j < len; ++j)
				{
					msg[j] = (uint8_t)((j * 29U + len * 17U + (j >> 3U)) & 255U);
				}

				if (streaming != 0U)
				{
					qsc_keccak_state ctx;
					size_t pos = 0U;

					qsc_sha3_initialize(&ctx);
					qsc_sha3_update(&ctx, rate, msg, 0U);

					while (pos < len)
					{
						const size_t rem = len - pos;
						const size_t chunk = streaming == 2U ? (size_t)rate * 2U : (pos % 41U) + 1U;
						const size_t take = rem < chunk ? rem : chunk;

						qsc_sha3_update(&ctx, rate, msg + pos, take);
						pos += take;
					}

					qsc_sha3_finalize(&ctx, rate, out);
				}
				else if (rate == qsc_keccak_rate_128)
				{
					qsc_sha3_compute128(out, msg, len);
				}
				else if (rate == qsc_keccak_rate_256)
				{
					qsc_sha3_compute256(out, msg, len);
				}
				else
				{
					qsc_sha3_compute512(out, msg, len);
				}

				if (memcmp(out, expected, dlen) != 0)
				{
					printf("Digest mismatch: file %s, length %zu, streaming %d\n", filename, len, (int)streaming);
					res = false;
				}
			}

			if (msg != NULL)
			{
				qsc_memutils_alloc_free(msg);
			}

			if (out != NULL)
			{
				qsc_memutils_alloc_free(out);
			}

			if (!res)
			{
				break;
			}
		}

		if (fgetc(fp) != EOF || ferror(fp) != 0)
		{
			res = false;
		}

		if (fclose(fp) != 0)
		{
			res = false;
		}
	}

	return res;
}

/** \brief Verify compact 24-round permutation; returns true on success. */
static bool compact_test(void)
{
	return permutation_test(false);
}

/** \brief Verify unrolled 24-round permutation; returns true on success. */
static bool unrolled_test(void)
{
	return permutation_test(true);
}

/** \brief Verify SHA3-256 one-shot; returns true on success. */
static bool sha256_test(void)
{
	return digest_test(qsc_keccak_rate_256, 0U, "sha256.bin");
}

/** \brief Verify SHA3-512 one-shot; returns true on success. */
static bool sha512_test(void)
{
	return digest_test(qsc_keccak_rate_512, 0U, "sha512.bin");
}

/** \brief Verify QSC's 128-bit digest extension; returns true on success. */
static bool sha128_test(void)
{
	return digest_test(qsc_keccak_rate_128, 0U, "sha128.bin");
}

/** \brief Verify SHA3-256 incremental processing; returns true on success. */
static bool sha256_stream_test(void)
{
	return digest_test(qsc_keccak_rate_256, 1U, "sha256.bin");
}

/** \brief Verify SHA3-512 incremental processing; returns true on success. */
static bool sha512_stream_test(void)
{
	return digest_test(qsc_keccak_rate_512, 1U, "sha512.bin");
}

/** \brief Verify QSC 128-bit digest incremental processing; returns true on success. */
static bool sha128_stream_test(void)
{
	return digest_test(qsc_keccak_rate_128, 1U, "sha128.bin");
}


/** \brief Verify SHA3-256 direct full-block updates; returns true on success. */
static bool sha256_block_test(void)
{
	return digest_test(qsc_keccak_rate_256, 2U, "sha256.bin");
}

/** \brief Verify SHA3-512 direct full-block updates; returns true on success. */
static bool sha512_block_test(void)
{
	return digest_test(qsc_keccak_rate_512, 2U, "sha512.bin");
}

/** \brief Verify QSC SHA3-128 direct full-block updates; returns true on success. */
static bool sha128_block_test(void)
{
	return digest_test(qsc_keccak_rate_128, 2U, "sha128.bin");
}

/**
 * \brief Verify observable state, buffer and position clearing after disposal.
 * \return True if every documented field is cleared.
 * \remarks Does not establish register erasure or compiled-code non-elision.
 */
static bool disposal_test(void)
{
	qsc_keccak_state ctx;
	bool res;

	qsc_memutils_set_value(ctx.state, sizeof(ctx.state), 0xA5U);
	qsc_memutils_set_value(ctx.buffer, sizeof(ctx.buffer), 0x5AU);
	ctx.position = 17U;
	qsc_keccak_dispose(&ctx);
	res = (ctx.position == 0U);

	for (size_t i = 0U; i < 25U; ++i)
	{
		res = (ctx.state[i] == 0U) && res;
	}

	for (size_t i = 0U; i < sizeof(ctx.buffer); ++i)
	{
		res = (ctx.buffer[i] == 0U) && res;
	}

	return res;
}

/**
 * \brief Print an individually identifiable result and return its status.
 * \param id: Stable NUL-terminated test identifier; borrowed.
 * \param name: NUL-terminated descriptive test name; borrowed.
 * \param passed: Actual outcome of the executed test.
 * \return The supplied outcome.
 */
static bool report(const char* id, const char* name, bool passed)
{
	printf("[%s] %s %s\n", passed ? "PASS" : "FAIL", id, name);
	return passed;
}

/**
 * \brief Execute all qualification tests sequentially without interactive prompts.
 * \return Zero only if all tests pass; otherwise one.
 */
int main(void)
{
	bool res = true;

	printf("QRCS QSA-01A: Keccak and SHA-3 scalar qualification\n");
	res = report("QSC-SHA3-FUNC-001", "Compact permutation reference equivalence", compact_test()) && res;
	res = report("QSC-SHA3-FUNC-002", "Unrolled permutation reference equivalence", unrolled_test()) && res;
	res = report("QSC-SHA3-FUNC-003", "SHA3-256 independent digest vectors", sha256_test()) && res;
	res = report("QSC-SHA3-FUNC-004", "SHA3-512 independent digest vectors", sha512_test()) && res;
	res = report("QSC-SHA3-FUNC-005", "QSC SHA3-128 extension vectors", sha128_test()) && res;
	res = report("QSC-SHA3-FUNC-006", "SHA3-256 incremental boundaries", sha256_stream_test()) && res;
	res = report("QSC-SHA3-FUNC-007", "SHA3-512 incremental boundaries", sha512_stream_test()) && res;
	res = report("QSC-SHA3-FUNC-008", "QSC SHA3-128 incremental boundaries", sha128_stream_test()) && res;
	res = report("QSC-SHA3-FUNC-009", "Keccak context disposal", disposal_test()) && res;
	res = report("QSC-SHA3-FUNC-010", "SHA3-256 direct full-block updates", sha256_block_test()) && res;
	res = report("QSC-SHA3-FUNC-011", "SHA3-512 direct full-block updates", sha512_block_test()) && res;
	res = report("QSC-SHA3-FUNC-012", "QSC SHA3-128 direct full-block updates", sha128_block_test()) && res;
	printf("Summary: %s\n", res ? "PASS" : "FAIL");
	return res ? 0 : 1;
}
