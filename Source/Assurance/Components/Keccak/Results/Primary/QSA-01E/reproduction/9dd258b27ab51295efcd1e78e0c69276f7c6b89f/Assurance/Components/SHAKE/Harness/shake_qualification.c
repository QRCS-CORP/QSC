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

/** \file shake_qualification.c
 * \brief Scalar SHAKE qualification using independent public reference vectors.
 * \details Single-process test harness. Tests execute sequentially with private buffers.
 */
#include "sha3.h"
#include "memutils.h"
#include <stdio.h>
#include <string.h>

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected scalar configuration
#endif

/** \brief Maximum output bytes in each reference record. */
#define QSA_XOF_MAX 513U
/** \brief Number of independent lanes per reference input length. */
#define QSA_LANES 8U
/** \brief Maximum input bytes per lane. */
#define QSA_INPUT_MAX 1024U

/**
 * \brief Execute a single one-shot XOF operation.
 * \param rate: Valid Keccak rate.
 * \param output: Writable buffer of at least max(1, outlen) bytes.
 * \param outlen: Requested output bytes.
 * \param input: Borrowed non-null message buffer.
 * \param inlen: Input bytes.
 */
static void compute(qsc_keccak_rate rate, uint8_t* output, size_t outlen, const uint8_t* input, size_t inlen)
{
	if (rate == qsc_keccak_rate_128)
	{
		qsc_shake128_compute(output, outlen, input, inlen);
	}
	else if (rate == qsc_keccak_rate_256)
	{
		qsc_shake256_compute(output, outlen, input, inlen);
	}
	else
	{
		qsc_shake512_compute(output, outlen, input, inlen);
	}
}

/**
 * \brief Execute incremental SHAKE with fragmented or full-block updates.
 * \param rate: Valid Keccak rate.
 * \param output: Writable buffer of at least max(1, outlen) bytes.
 * \param outlen: Requested output bytes.
 * \param input: Borrowed non-null message.
 * \param inlen: Input bytes.
 * \param fragmented: True selects fragmented absorb and squeeze; false selects full calls.
 */
static void incremental(qsc_keccak_rate rate, uint8_t* output, size_t outlen, const uint8_t* input, size_t inlen, bool fragmented)
{
	qsc_keccak_state ctx;
	size_t pos = 0U;

	qsc_keccak_initialize_state(&ctx);

	if (fragmented)
	{
		qsc_keccak_incremental_absorb(&ctx, (uint32_t)rate, input, 0U);

		while (pos < inlen)
		{
			const size_t rem = inlen - pos;
			const size_t chunk = (pos % 19U) + 1U;
			const size_t take = rem < chunk ? rem : chunk;

			qsc_keccak_incremental_absorb(&ctx, (uint32_t)rate, input + pos, take);
			pos += take;
		}
	}
	else
	{
		qsc_keccak_incremental_absorb(&ctx, (uint32_t)rate, input, inlen);
	}

	qsc_keccak_incremental_finalize(&ctx, (uint32_t)rate, QSC_KECCAK_SHAKE_DOMAIN_ID);
	pos = 0U;

	if (fragmented)
	{
		qsc_keccak_incremental_squeeze(&ctx, (size_t)rate, output, 0U);

		while (pos < outlen)
		{
			const size_t rem = outlen - pos;
			const size_t chunk = (pos % 23U) + 1U;
			const size_t take = rem < chunk ? rem : chunk;

			qsc_keccak_incremental_squeeze(&ctx, (size_t)rate, output + pos, take);
			pos += take;
		}
	}
	else
	{
		qsc_keccak_incremental_squeeze(&ctx, (size_t)rate, output, outlen);
	}

	qsc_keccak_dispose(&ctx);
}

/**
 * \brief Check full-block squeeze continuation.
 * \param rate: Valid Keccak rate.
 * \param output: Writable buffer of at least three rate blocks.
 * \param input: Borrowed non-null message.
 * \param inlen: Input bytes.
 */
static void blocks(qsc_keccak_rate rate, uint8_t* output, const uint8_t* input, size_t inlen)
{
	qsc_keccak_state ctx;

	qsc_shake_initialize(&ctx, rate, input, inlen);
	qsc_shake_squeezeblocks(&ctx, rate, output, 0U);
	qsc_shake_squeezeblocks(&ctx, rate, output, 1U);
	qsc_shake_squeezeblocks(&ctx, rate, output + (size_t)rate, 2U);
	qsc_keccak_dispose(&ctx);
}

/**
 * \brief Exercise the four- or eight-lane public scalar fallback.
 * \param rate: Valid Keccak rate.
 * \param out: Array of eight writable, independently allocated output pointers.
 * \param outlen: Bytes per output.
 * \param in: Eight separate input buffers of QSA_INPUT_MAX bytes each.
 * \param inlen: Bytes per input.
 * \param eight: True selects x8; false selects x4.
 */
static void parallel(qsc_keccak_rate rate, uint8_t* out[QSA_LANES], size_t outlen, uint8_t in[QSA_LANES][QSA_INPUT_MAX], size_t inlen, bool eight)
{
	if (rate == qsc_keccak_rate_128)
	{
		if (eight)
		{
			qsc_shake_128x8(out[0U], out[1U], out[2U], out[3U], out[4U], out[5U], out[6U], out[7U], outlen, in[0U], in[1U], in[2U], in[3U], in[4U], in[5U], in[6U], in[7U], inlen);
		}
		else
		{
			qsc_shake_128x4(out[0U], out[1U], out[2U], out[3U], outlen, in[0U], in[1U], in[2U], in[3U], inlen);
		}
	}
	else if (rate == qsc_keccak_rate_256)
	{
		if (eight)
		{
			qsc_shake_256x8(out[0U], out[1U], out[2U], out[3U], out[4U], out[5U], out[6U], out[7U], outlen, in[0U], in[1U], in[2U], in[3U], in[4U], in[5U], in[6U], in[7U], inlen);
		}
		else
		{
			qsc_shake_256x4(out[0U], out[1U], out[2U], out[3U], outlen, in[0U], in[1U], in[2U], in[3U], inlen);
		}
	}
	else
	{
		if (eight)
		{
			qsc_shake_512x8(out[0U], out[1U], out[2U], out[3U], out[4U], out[5U], out[6U], out[7U], outlen, in[0U], in[1U], in[2U], in[3U], in[4U], in[5U], in[6U], in[7U], inlen);
		}
		else
		{
			qsc_shake_512x4(out[0U], out[1U], out[2U], out[3U], outlen, in[0U], in[1U], in[2U], in[3U], inlen);
		}
	}
}

/**
 * \brief Compare one operation family with deterministic independent vectors.
 * \param rate: Valid SHAKE profile rate.
 * \param mode: 0 one-shot, 1 block continuation, 2 fragmented, 3 full incremental,
 * 4 four-lane fallback, 5 eight-lane fallback.
 * \param filename: Borrowed NUL-terminated reference file path.
 * \return True when all cases and reference-file checks pass.
 */
static bool vector_test(qsc_keccak_rate rate, unsigned int mode, const char* filename)
{
	const size_t r = (size_t)rate;
	const size_t lengths[] = { 0U, 1U, 7U, 8U, r - 1U, r, r + 1U, 255U, 256U, 257U, 2U * r - 1U, 2U * r, 2U * r + 1U, QSA_INPUT_MAX };
	const size_t outputs[] = { 0U, 1U, 7U, 8U, r - 1U, r, r + 1U, 2U * r - 1U, 2U * r, 2U * r + 1U, QSA_XOF_MAX };
	const size_t lanes = mode == 5U ? 8U : (mode == 4U ? 4U : 1U);
	uint8_t msg[QSA_LANES][QSA_INPUT_MAX];
	uint8_t expected[QSA_LANES][QSA_XOF_MAX];
	FILE* fp = fopen(filename, "rb");
	bool res = (fp != NULL);

	if (res)
	{
		for (size_t k = 0U; k < sizeof(lengths) / sizeof(lengths[0U]) && res; ++k)
		{
			const size_t len = lengths[k];

			if (fread(expected, 1U, sizeof(expected), fp) != sizeof(expected))
			{
				res = false;
				break;
			}

			for (size_t lane = 0U; lane < lanes; ++lane)
			{
				for (size_t j = 0U; j < len; ++j)
				{
					msg[lane][j] = (uint8_t)((j * 29U + len * 17U + (j >> 3U) + lane * 43U) & 255U);
				}
			}

			const size_t iterations = mode == 1U ? 1U : sizeof(outputs) / sizeof(outputs[0U]);

			for (size_t j = 0U; j < iterations && res; ++j)
			{
				const size_t olen = mode == 1U ? 3U * r : outputs[j];
				uint8_t* out[QSA_LANES] = { 0 };

				for (size_t lane = 0U; lane < lanes; ++lane)
				{
					out[lane] = qsc_memutils_malloc(olen == 0U ? 1U : olen);

					if (out[lane] == NULL)
					{
						res = false;
						break;
					}

					qsc_memutils_set_value(out[lane], olen == 0U ? 1U : olen, 0xA5U);
				}

				if (res)
				{
					if (mode == 0U)
					{
						compute(rate, out[0U], olen, msg[0U], len);
					}
					else if (mode == 1U)
					{
						blocks(rate, out[0U], msg[0U], len);
					}
					else if (mode == 2U || mode == 3U)
					{
						incremental(rate, out[0U], olen, msg[0U], len, mode == 2U);
					}
					else
					{
						parallel(rate, out, olen, msg, len, mode == 5U);
					}

					for (size_t lane = 0U; lane < lanes; ++lane)
					{
						if ((olen == 0U && out[lane][0U] != 0xA5U) ||
							memcmp(out[lane], expected[lane], olen) != 0)
						{
							printf("Mismatch: %s mode=%u input=%zu output=%zu lane=%zu\n", filename, mode, len, olen, lane);
							res = false;
						}
					}
				}

				for (size_t lane = 0U; lane < lanes; ++lane)
				{
					if (out[lane] != NULL)
					{
						qsc_memutils_alloc_free(out[lane]);
					}
				}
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

/** \brief Verify SHAKE128 one-shot length matrix; returns true on success. */
static bool shake128_oneshot_test(void)
{
	return vector_test(qsc_keccak_rate_128, 0U, "shake128.bin");
}

/** \brief Verify SHAKE128 full-block continuation; returns true on success. */
static bool shake128_blocks_test(void)
{
	return vector_test(qsc_keccak_rate_128, 1U, "shake128.bin");
}

/** \brief Verify SHAKE128 fragmented absorb/squeeze; returns true on success. */
static bool shake128_fragmented_test(void)
{
	return vector_test(qsc_keccak_rate_128, 2U, "shake128.bin");
}

/** \brief Verify SHAKE128 full-call incremental; returns true on success. */
static bool shake128_incremental_test(void)
{
	return vector_test(qsc_keccak_rate_128, 3U, "shake128.bin");
}

/** \brief Verify SHAKE128 four-lane scalar fallback; returns true on success. */
static bool shake128_x4_test(void)
{
	return vector_test(qsc_keccak_rate_128, 4U, "shake128.bin");
}

/** \brief Verify SHAKE128 eight-lane scalar fallback; returns true on success. */
static bool shake128_x8_test(void)
{
	return vector_test(qsc_keccak_rate_128, 5U, "shake128.bin");
}

/** \brief Verify SHAKE256 one-shot length matrix; returns true on success. */
static bool shake256_oneshot_test(void)
{
	return vector_test(qsc_keccak_rate_256, 0U, "shake256.bin");
}

/** \brief Verify SHAKE256 full-block continuation; returns true on success. */
static bool shake256_blocks_test(void)
{
	return vector_test(qsc_keccak_rate_256, 1U, "shake256.bin");
}

/** \brief Verify SHAKE256 fragmented absorb/squeeze; returns true on success. */
static bool shake256_fragmented_test(void)
{
	return vector_test(qsc_keccak_rate_256, 2U, "shake256.bin");
}

/** \brief Verify SHAKE256 full-call incremental; returns true on success. */
static bool shake256_incremental_test(void)
{
	return vector_test(qsc_keccak_rate_256, 3U, "shake256.bin");
}

/** \brief Verify SHAKE256 four-lane scalar fallback; returns true on success. */
static bool shake256_x4_test(void)
{
	return vector_test(qsc_keccak_rate_256, 4U, "shake256.bin");
}

/** \brief Verify SHAKE256 eight-lane scalar fallback; returns true on success. */
static bool shake256_x8_test(void)
{
	return vector_test(qsc_keccak_rate_256, 5U, "shake256.bin");
}

/** \brief Verify SHAKE512 one-shot length matrix; returns true on success. */
static bool shake512_oneshot_test(void)
{
	return vector_test(qsc_keccak_rate_512, 0U, "shake512.bin");
}

/** \brief Verify SHAKE512 full-block continuation; returns true on success. */
static bool shake512_blocks_test(void)
{
	return vector_test(qsc_keccak_rate_512, 1U, "shake512.bin");
}

/** \brief Verify SHAKE512 fragmented absorb/squeeze; returns true on success. */
static bool shake512_fragmented_test(void)
{
	return vector_test(qsc_keccak_rate_512, 2U, "shake512.bin");
}

/** \brief Verify SHAKE512 full-call incremental; returns true on success. */
static bool shake512_incremental_test(void)
{
	return vector_test(qsc_keccak_rate_512, 3U, "shake512.bin");
}

/** \brief Verify SHAKE512 four-lane scalar fallback; returns true on success. */
static bool shake512_x4_test(void)
{
	return vector_test(qsc_keccak_rate_512, 4U, "shake512.bin");
}

/** \brief Verify SHAKE512 eight-lane scalar fallback; returns true on success. */
static bool shake512_x8_test(void)
{
	return vector_test(qsc_keccak_rate_512, 5U, "shake512.bin");
}

/**
 * \brief Print an individually identifiable qualification outcome.
 * \param id: Borrowed NUL-terminated stable identifier.
 * \param name: Borrowed NUL-terminated test name.
 * \param passed: Actual test outcome.
 * \return The supplied outcome.
 */
static bool report(const char* id, const char* name, bool passed)
{
	printf("[%s] %s %s\n", passed ? "PASS" : "FAIL", id, name);
	return passed;
}

/** \brief Execute all named tests sequentially.
 * \return Zero if all pass; otherwise one.
 */
int main(void)
{
	bool res = true;

	printf("QRCS QSA-01B SHAKE scalar qualification\n");
	res = report("QSC-SHAKE-FUNC-001", "SHAKE128 one-shot length matrix", shake128_oneshot_test()) && res;
	res = report("QSC-SHAKE-FUNC-002", "SHAKE128 full-block continuation", shake128_blocks_test()) && res;
	res = report("QSC-SHAKE-FUNC-003", "SHAKE128 fragmented absorb/squeeze", shake128_fragmented_test()) && res;
	res = report("QSC-SHAKE-FUNC-004", "SHAKE128 full-call incremental", shake128_incremental_test()) && res;
	res = report("QSC-SHAKE-FUNC-005", "SHAKE128 four-lane scalar fallback", shake128_x4_test()) && res;
	res = report("QSC-SHAKE-FUNC-006", "SHAKE128 eight-lane scalar fallback", shake128_x8_test()) && res;
	res = report("QSC-SHAKE-FUNC-007", "SHAKE256 one-shot length matrix", shake256_oneshot_test()) && res;
	res = report("QSC-SHAKE-FUNC-008", "SHAKE256 full-block continuation", shake256_blocks_test()) && res;
	res = report("QSC-SHAKE-FUNC-009", "SHAKE256 fragmented absorb/squeeze", shake256_fragmented_test()) && res;
	res = report("QSC-SHAKE-FUNC-010", "SHAKE256 full-call incremental", shake256_incremental_test()) && res;
	res = report("QSC-SHAKE-FUNC-011", "SHAKE256 four-lane scalar fallback", shake256_x4_test()) && res;
	res = report("QSC-SHAKE-FUNC-012", "SHAKE256 eight-lane scalar fallback", shake256_x8_test()) && res;
	res = report("QSC-SHAKE-FUNC-013", "SHAKE512 one-shot length matrix", shake512_oneshot_test()) && res;
	res = report("QSC-SHAKE-FUNC-014", "SHAKE512 full-block continuation", shake512_blocks_test()) && res;
	res = report("QSC-SHAKE-FUNC-015", "SHAKE512 fragmented absorb/squeeze", shake512_fragmented_test()) && res;
	res = report("QSC-SHAKE-FUNC-016", "SHAKE512 full-call incremental", shake512_incremental_test()) && res;
	res = report("QSC-SHAKE-FUNC-017", "SHAKE512 four-lane scalar fallback", shake512_x4_test()) && res;
	res = report("QSC-SHAKE-FUNC-018", "SHAKE512 eight-lane scalar fallback", shake512_x8_test()) && res;
	printf("Summary: %s\n", res ? "PASS" : "FAIL");
	return res ? 0 : 1;
}
