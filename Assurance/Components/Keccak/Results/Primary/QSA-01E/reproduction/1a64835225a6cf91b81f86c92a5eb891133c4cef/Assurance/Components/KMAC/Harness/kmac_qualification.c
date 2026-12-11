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

/** \file kmac_qualification.c
 * \brief Scalar KMAC and KMACXOF independent reference qualification.
 * \details All fixtures are public; named tests run sequentially with independent state.
 */
#include "sha3.h"
#include "memutils.h"
#include <stdio.h>
#include <string.h>

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected scalar configuration
#endif

/** \brief Maximum message fixture size. */
#define QSA_MESSAGE_MAX 1024U
/** \brief Maximum key or customization fixture size. */
#define QSA_FIELD_MAX 8192U
/** \brief Maximum MAC or XOF output size. */
#define QSA_OUTPUT_MAX 513U
/** \brief Independent scalar fallback lane count. */
#define QSA_LANES 8U

/**
 * \brief Fill public deterministic lane-specific fixture bytes.
 * \param output: Writable buffer of length bytes.
 * \param length: Public byte count.
 * \param tag: Field discriminator.
 * \param lane: Independent lane discriminator.
 */
static void fixture(uint8_t* output, size_t length, size_t tag, size_t lane)
{
	for (size_t i = 0U; i < length; ++i)
	{
		output[i] = (uint8_t)((i * 29U + length * 17U + (i >> 3U) + tag * 43U + lane * 61U) & 255U);
	}
}

/**
 * \brief Execute one fixed-output KMAC or KMACXOF operation.
 * \param rate: Valid selected rate.
 * \param output: Writable buffer of max(1, olen) bytes.
 * \param olen: Output byte count.
 * \param message: Borrowed non-null message.
 * \param mlen: Message byte count.
 * \param key: Borrowed non-null key.
 * \param klen: Key byte count.
 * \param custom: Borrowed customization; nullable when slen is zero.
 * \param slen: Customization byte count.
 * \param xof: Select KMACXOF instead of length-bound KMAC.
 */
static void compute(qsc_keccak_rate rate, uint8_t* output, size_t olen, const uint8_t* message, size_t mlen, const uint8_t* key, size_t klen, const uint8_t* custom, size_t slen, bool xof)
{
	if (rate == qsc_keccak_rate_128)
	{
		if (xof)
		{
			qsc_kmac_xof128_compute(output, olen, message, mlen, key, klen, custom, slen);
		}
		else
		{
			qsc_kmac128_compute(output, olen, message, mlen, key, klen, custom, slen);
		}
	}
	else if (rate == qsc_keccak_rate_256)
	{
		if (xof)
		{
			qsc_kmac_xof256_compute(output, olen, message, mlen, key, klen, custom, slen);
		}
		else
		{
			qsc_kmac256_compute(output, olen, message, mlen, key, klen, custom, slen);
		}
	}
	else
	{
		if (xof)
		{
			qsc_kmac_xof512_compute(output, olen, message, mlen, key, klen, custom, slen);
		}
		else
		{
			qsc_kmac512_compute(output, olen, message, mlen, key, klen, custom, slen);
		}
	}
}

/**
 * \brief Execute full or fragmented incremental KMAC.
 * \param rate: Valid selected rate.
 * \param output: Writable buffer of max(1, olen) bytes.
 * \param olen: Output byte count.
 * \param message: Borrowed non-null message.
 * \param mlen: Message byte count.
 * \param key: Borrowed non-null key.
 * \param klen: Key byte count.
 * \param custom: Borrowed customization; nullable when slen is zero.
 * \param slen: Customization byte count.
 * \param fragmented: Select variable-length fragments rather than a full update.
 */
static void incremental(qsc_keccak_rate rate, uint8_t* output, size_t olen, const uint8_t* message, size_t mlen, const uint8_t* key, size_t klen, const uint8_t* custom, size_t slen, bool fragmented)
{
	qsc_keccak_state ctx;

	qsc_kmac_initialize(&ctx, rate, key, klen, custom, slen);
	qsc_kmac_update(&ctx, rate, message, 0U);

	if (fragmented)
	{
		size_t pos = 0U;

		while (pos < mlen)
		{
			const size_t chunk = (pos % 23U) + 1U;
			const size_t rem = mlen - pos;
			const size_t take = rem < chunk ? rem : chunk;

			qsc_kmac_update(&ctx, rate, message + pos, take);
			pos += take;
		}
	}
	else
	{
		qsc_kmac_update(&ctx, rate, message, mlen);
	}

	qsc_kmac_finalize(&ctx, rate, output, olen);
	qsc_keccak_dispose(&ctx);
}

/**
 * \brief Execute independent four- or eight-lane scalar KMAC fallbacks.
 * \param rate: Valid selected rate.
 * \param output: Eight independent output pointers, selected lanes allocated.
 * \param olen: Output bytes per lane.
 * \param message: Eight independent message arrays.
 * \param mlen: Message bytes per lane.
 * \param key: Eight independent key arrays.
 * \param klen: Key bytes per lane.
 * \param custom: Eight independent customization arrays.
 * \param slen: Customization bytes per lane.
 * \param eight: Select eight rather than four lanes.
 */
static void parallel(qsc_keccak_rate rate, uint8_t* output[QSA_LANES], size_t olen, uint8_t message[QSA_LANES][QSA_MESSAGE_MAX], size_t mlen, uint8_t key[QSA_LANES][QSA_FIELD_MAX], size_t klen, uint8_t custom[QSA_LANES][QSA_FIELD_MAX], size_t slen, bool eight)
{
	if (rate == qsc_keccak_rate_128)
	{
		if (eight)
		{
			qsc_kmac_128x8(output[0U], output[1U], output[2U], output[3U], output[4U], output[5U], output[6U], output[7U], olen,
				key[0U], key[1U], key[2U], key[3U], key[4U], key[5U], key[6U], key[7U], klen,
				custom[0U], custom[1U], custom[2U], custom[3U], custom[4U], custom[5U], custom[6U], custom[7U], slen,
				message[0U], message[1U], message[2U], message[3U], message[4U], message[5U], message[6U], message[7U], mlen);
		}
		else
		{
			qsc_kmac_128x4(output[0U], output[1U], output[2U], output[3U], olen,
				key[0U], key[1U], key[2U], key[3U], klen,
				custom[0U], custom[1U], custom[2U], custom[3U], slen,
				message[0U], message[1U], message[2U], message[3U], mlen);
		}
	}
	else if (rate == qsc_keccak_rate_256)
	{
		if (eight)
		{
			qsc_kmac_256x8(output[0U], output[1U], output[2U], output[3U], output[4U], output[5U], output[6U], output[7U], olen,
				key[0U], key[1U], key[2U], key[3U], key[4U], key[5U], key[6U], key[7U], klen,
				custom[0U], custom[1U], custom[2U], custom[3U], custom[4U], custom[5U], custom[6U], custom[7U], slen,
				message[0U], message[1U], message[2U], message[3U], message[4U], message[5U], message[6U], message[7U], mlen);
		}
		else
		{
			qsc_kmac_256x4(output[0U], output[1U], output[2U], output[3U], olen,
				key[0U], key[1U], key[2U], key[3U], klen,
				custom[0U], custom[1U], custom[2U], custom[3U], slen,
				message[0U], message[1U], message[2U], message[3U], mlen);
		}
	}
	else
	{
		if (eight)
		{
			qsc_kmac_512x8(output[0U], output[1U], output[2U], output[3U], output[4U], output[5U], output[6U], output[7U], olen,
				key[0U], key[1U], key[2U], key[3U], key[4U], key[5U], key[6U], key[7U], klen,
				custom[0U], custom[1U], custom[2U], custom[3U], custom[4U], custom[5U], custom[6U], custom[7U], slen,
				message[0U], message[1U], message[2U], message[3U], message[4U], message[5U], message[6U], message[7U], mlen);
		}
		else
		{
			qsc_kmac_512x4(output[0U], output[1U], output[2U], output[3U], olen,
				key[0U], key[1U], key[2U], key[3U], klen,
				custom[0U], custom[1U], custom[2U], custom[3U], slen,
				message[0U], message[1U], message[2U], message[3U], mlen);
		}
	}
}

/**
 * \brief Compare all selected cases against independent public reference records.
 * \param rate: Valid selected rate.
 * \param filename: Borrowed NUL-terminated reference file path.
 * \param mode: 0 fixed-output, 1 full update, 2 fragmented update, 3 XOF,
 * 4 four-lane fallback, 5 eight-lane fallback.
 * \return True if all selected cases and reference I/O checks pass.
 */
static bool vector_test(qsc_keccak_rate rate, const char* filename, unsigned int mode)
{
	const size_t r = (size_t)rate;
	const size_t cases[][3U] =
	{
		{ 0U, 0U, 0U },
		{ 1U, 1U, 0U },
		{ 7U, 7U, 1U },
		{ 8U, 8U, 7U },
		{ 31U, 31U, 31U },
		{ 32U, 32U, 32U },
		{ r-4U, 32U, 0U },
		{ r-3U, 32U, 0U },
		{ r-2U, 32U, 0U },
		{ r-1U, 32U, 0U },
		{ r, 32U, 0U },
		{ r+1U, 32U, 0U },
		{ 2U*r-1U, 64U, 11U },
		{ 2U*r, 64U, 11U },
		{ 2U*r+1U, 64U, 11U },
		{ 17U, r-6U, 0U },
		{ 17U, r-5U, 0U },
		{ 17U, r-4U, 0U },
		{ 17U, 32U, r-12U },
		{ 17U, 32U, r-11U },
		{ 17U, 32U, r-10U },
		{ 255U, 255U, 255U },
		{ 256U, 256U, 256U },
		{ 257U, 257U, 257U },
		{ 1024U, r+1U, r+1U },
		{ 17U, 8191U, 1U },
		{ 17U, 8192U, 1U },
		{ 17U, 32U, 8192U }
	};
	const size_t lengths[] = { 0U, 1U, 7U, 8U, 31U, 32U, r-1U, r, r+1U, 2U*r+1U, 513U };
	const size_t lanes = mode == 5U ? 8U : (mode == 4U ? 4U : 1U);
	uint8_t message[QSA_LANES][QSA_MESSAGE_MAX];
	uint8_t key[QSA_LANES][QSA_FIELD_MAX];
	uint8_t custom[QSA_LANES][QSA_FIELD_MAX];
	uint8_t expected[QSA_LANES][QSA_OUTPUT_MAX];
	uint8_t xof[QSA_OUTPUT_MAX];
	FILE* fp = fopen(filename, "rb");
	bool res = (fp != NULL);

	if (!res)
	{
		printf("Reference open failed: %s\n", filename);
	}

	for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0U]) && res; ++i)
	{
		const size_t mlen = cases[i][0U];
		const size_t klen = cases[i][1U];
		const size_t slen = cases[i][2U];

		if (fread(xof, 1U, sizeof(xof), fp) != sizeof(xof))
		{
			printf("XOF reference read failed: %s row=%zu\n", filename, i);
			res = false;
			break;
		}

		for (size_t lane = 0U; lane < lanes; ++lane)
		{
			fixture(message[lane], mlen, 0U, lane);
			fixture(key[lane], klen, 1U, lane);
			fixture(custom[lane], slen, 2U, lane);
		}

		for (size_t j = 0U; j < sizeof(lengths) / sizeof(lengths[0U]) && res; ++j)
		{
			const size_t olen = lengths[j];
			const size_t alloclen = olen == 0U ? 1U : olen;
			uint8_t* output[QSA_LANES] = { 0 };

			for (size_t lane = 0U; lane < QSA_LANES; ++lane)
			{
				if (fread(expected[lane], 1U, olen, fp) != olen)
				{
					printf("MAC reference read failed: %s row=%zu output=%zu lane=%zu\n", filename, i, olen, lane);
					res = false;
					break;
				}
			}

			for (size_t lane = 0U; lane < lanes && res; ++lane)
			{
				output[lane] = qsc_memutils_malloc(alloclen);

				if (output[lane] == NULL)
				{
					printf("Allocation failed: %zu bytes\n", alloclen);
					res = false;
					break;
				}

				qsc_memutils_set_value(output[lane], alloclen, 0xA5U);
			}

			if (res)
			{
				const uint8_t* sp = slen == 0U ? NULL : custom[0U];

				if (mode == 0U || mode == 3U)
				{
					compute(rate, output[0U], olen, message[0U], mlen, key[0U], klen, sp, slen, mode == 3U);
				}
				else if (mode == 1U || mode == 2U)
				{
					incremental(rate, output[0U], olen, message[0U], mlen, key[0U], klen, sp, slen, mode == 2U);
				}
				else
				{
					parallel(rate, output, olen, message, mlen, key, klen, custom, slen, mode == 5U);
				}

				for (size_t lane = 0U; lane < lanes; ++lane)
				{
					const uint8_t* exp = mode == 3U ? xof : expected[lane];

					if ((olen == 0U && output[lane][0U] != 0xA5U) || memcmp(output[lane], exp, olen) != 0)
					{
						printf("Mismatch: %s mode=%u message=%zu key=%zu custom=%zu output=%zu lane=%zu\n", filename, mode, mlen, klen, slen, olen, lane);
						res = false;
					}
				}
			}

			for (size_t lane = 0U; lane < lanes; ++lane)
			{
				if (output[lane] != NULL)
				{
					qsc_memutils_alloc_free(output[lane]);
				}
			}
		}
	}

	if (fp != NULL)
	{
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

/** \brief Verify the NIST KMAC128 sample; returns true on success. */
static bool kmac128_nist_test(void)
{
	const uint8_t expected[32U] =
	{
		0xE5U, 0x78U, 0x0BU, 0x0DU, 0x3EU, 0xA6U, 0xF7U, 0xD3U,
		0xA4U, 0x29U, 0xC5U, 0x70U, 0x6AU, 0xA4U, 0x3AU, 0x00U,
		0xFAU, 0xDBU, 0xD7U, 0xD4U, 0x96U, 0x28U, 0x83U, 0x9EU,
		0x31U, 0x87U, 0x24U, 0x3FU, 0x45U, 0x6EU, 0xE1U, 0x4EU
	};
	const uint8_t message[4U] = { 0U, 1U, 2U, 3U };
	uint8_t key[32U];
	uint8_t output[sizeof(expected)];

	for (size_t i = 0U; i < sizeof(key); ++i)
	{
		key[i] = (uint8_t)(0x40U + i);
	}

	qsc_kmac128_compute(output, sizeof(output), message, sizeof(message), key, sizeof(key), NULL, 0U);
	const bool res = (memcmp(output, expected, sizeof(expected)) == 0);

	if (!res)
	{
		printf("NIST KMAC128 known-answer mismatch\n");
	}

	return res;
}

/** \brief Verify the NIST KMAC256 sample; returns true on success. */
static bool kmac256_nist_test(void)
{
	const uint8_t expected[64U] =
	{
		0x20U, 0xC5U, 0x70U, 0xC3U, 0x13U, 0x46U, 0xF7U, 0x03U,
		0xC9U, 0xACU, 0x36U, 0xC6U, 0x1CU, 0x03U, 0xCBU, 0x64U,
		0xC3U, 0x97U, 0x0DU, 0x0CU, 0xFCU, 0x78U, 0x7EU, 0x9BU,
		0x79U, 0x59U, 0x9DU, 0x27U, 0x3AU, 0x68U, 0xD2U, 0xF7U,
		0xF6U, 0x9DU, 0x4CU, 0xC3U, 0xDEU, 0x9DU, 0x10U, 0x4AU,
		0x35U, 0x16U, 0x89U, 0xF2U, 0x7CU, 0xF6U, 0xF5U, 0x95U,
		0x1FU, 0x01U, 0x03U, 0xF3U, 0x3FU, 0x4FU, 0x24U, 0x87U,
		0x10U, 0x24U, 0xD9U, 0xC2U, 0x77U, 0x73U, 0xA8U, 0xDDU
	};
	const uint8_t message[4U] = { 0U, 1U, 2U, 3U };
	const uint8_t custom[] = "My Tagged Application";
	uint8_t key[32U];
	uint8_t output[sizeof(expected)];

	for (size_t i = 0U; i < sizeof(key); ++i)
	{
		key[i] = (uint8_t)(0x40U + i);
	}

	qsc_kmac256_compute(output, sizeof(output), message, sizeof(message), key, sizeof(key), custom, sizeof(custom) - 1U);
	const bool res = (memcmp(output, expected, sizeof(expected)) == 0);

	if (!res)
	{
		printf("NIST KMAC256 known-answer mismatch\n");
	}

	return res;
}

/** \brief Verify KMAC128 fixed-output matrix; returns true on success. */
static bool kmac128_fixed_test(void)
{
	return vector_test(qsc_keccak_rate_128, "kmac128.bin", 0U);
}

/** \brief Verify KMAC128 full incremental update; returns true on success. */
static bool kmac128_full_test(void)
{
	return vector_test(qsc_keccak_rate_128, "kmac128.bin", 1U);
}

/** \brief Verify KMAC128 fragmented incremental update; returns true on success. */
static bool kmac128_fragmented_test(void)
{
	return vector_test(qsc_keccak_rate_128, "kmac128.bin", 2U);
}

/** \brief Verify KMAC128 KMACXOF output matrix; returns true on success. */
static bool kmac128_xof_test(void)
{
	return vector_test(qsc_keccak_rate_128, "kmac128.bin", 3U);
}

/** \brief Verify KMAC128 four-lane scalar fallback; returns true on success. */
static bool kmac128_x4_test(void)
{
	return vector_test(qsc_keccak_rate_128, "kmac128.bin", 4U);
}

/** \brief Verify KMAC128 eight-lane scalar fallback; returns true on success. */
static bool kmac128_x8_test(void)
{
	return vector_test(qsc_keccak_rate_128, "kmac128.bin", 5U);
}

/** \brief Verify KMAC256 fixed-output matrix; returns true on success. */
static bool kmac256_fixed_test(void)
{
	return vector_test(qsc_keccak_rate_256, "kmac256.bin", 0U);
}

/** \brief Verify KMAC256 full incremental update; returns true on success. */
static bool kmac256_full_test(void)
{
	return vector_test(qsc_keccak_rate_256, "kmac256.bin", 1U);
}

/** \brief Verify KMAC256 fragmented incremental update; returns true on success. */
static bool kmac256_fragmented_test(void)
{
	return vector_test(qsc_keccak_rate_256, "kmac256.bin", 2U);
}

/** \brief Verify KMAC256 KMACXOF output matrix; returns true on success. */
static bool kmac256_xof_test(void)
{
	return vector_test(qsc_keccak_rate_256, "kmac256.bin", 3U);
}

/** \brief Verify KMAC256 four-lane scalar fallback; returns true on success. */
static bool kmac256_x4_test(void)
{
	return vector_test(qsc_keccak_rate_256, "kmac256.bin", 4U);
}

/** \brief Verify KMAC256 eight-lane scalar fallback; returns true on success. */
static bool kmac256_x8_test(void)
{
	return vector_test(qsc_keccak_rate_256, "kmac256.bin", 5U);
}

/** \brief Verify KMAC512 fixed-output matrix; returns true on success. */
static bool kmac512_fixed_test(void)
{
	return vector_test(qsc_keccak_rate_512, "kmac512.bin", 0U);
}

/** \brief Verify KMAC512 full incremental update; returns true on success. */
static bool kmac512_full_test(void)
{
	return vector_test(qsc_keccak_rate_512, "kmac512.bin", 1U);
}

/** \brief Verify KMAC512 fragmented incremental update; returns true on success. */
static bool kmac512_fragmented_test(void)
{
	return vector_test(qsc_keccak_rate_512, "kmac512.bin", 2U);
}

/** \brief Verify KMAC512 KMACXOF output matrix; returns true on success. */
static bool kmac512_xof_test(void)
{
	return vector_test(qsc_keccak_rate_512, "kmac512.bin", 3U);
}

/** \brief Verify KMAC512 four-lane scalar fallback; returns true on success. */
static bool kmac512_x4_test(void)
{
	return vector_test(qsc_keccak_rate_512, "kmac512.bin", 4U);
}

/** \brief Verify KMAC512 eight-lane scalar fallback; returns true on success. */
static bool kmac512_x8_test(void)
{
	return vector_test(qsc_keccak_rate_512, "kmac512.bin", 5U);
}

/**
 * \brief Record the actual result of a named qualification test.
 * \param id: Borrowed stable identifier.
 * \param name: Borrowed test description.
 * \param passed: Actual outcome.
 * \return Supplied outcome.
 */
static bool report(const char* id, const char* name, bool passed)
{
	printf("[%s] %s %s\n", passed ? "PASS" : "FAIL", id, name);
	return passed;
}

/** \brief Execute the named tests sequentially.
 * \return Zero on success; otherwise one.
 */
int main(void)
{
	bool res = true;
	printf("QRCS QSA-01D KMAC scalar qualification\n");
	res = report("QSC-KMAC-FUNC-001", "KMAC128 NIST known-answer vector", kmac128_nist_test()) && res;
	res = report("QSC-KMAC-FUNC-002", "KMAC256 NIST known-answer vector", kmac256_nist_test()) && res;
	res = report("QSC-KMAC-FUNC-003", "KMAC128 fixed-output matrix", kmac128_fixed_test()) && res;
	res = report("QSC-KMAC-FUNC-004", "KMAC128 full incremental update", kmac128_full_test()) && res;
	res = report("QSC-KMAC-FUNC-005", "KMAC128 fragmented incremental update", kmac128_fragmented_test()) && res;
	res = report("QSC-KMAC-FUNC-006", "KMAC128 KMACXOF output matrix", kmac128_xof_test()) && res;
	res = report("QSC-KMAC-FUNC-007", "KMAC128 four-lane scalar fallback", kmac128_x4_test()) && res;
	res = report("QSC-KMAC-FUNC-008", "KMAC128 eight-lane scalar fallback", kmac128_x8_test()) && res;
	res = report("QSC-KMAC-FUNC-009", "KMAC256 fixed-output matrix", kmac256_fixed_test()) && res;
	res = report("QSC-KMAC-FUNC-010", "KMAC256 full incremental update", kmac256_full_test()) && res;
	res = report("QSC-KMAC-FUNC-011", "KMAC256 fragmented incremental update", kmac256_fragmented_test()) && res;
	res = report("QSC-KMAC-FUNC-012", "KMAC256 KMACXOF output matrix", kmac256_xof_test()) && res;
	res = report("QSC-KMAC-FUNC-013", "KMAC256 four-lane scalar fallback", kmac256_x4_test()) && res;
	res = report("QSC-KMAC-FUNC-014", "KMAC256 eight-lane scalar fallback", kmac256_x8_test()) && res;
	res = report("QSC-KMAC-FUNC-015", "KMAC512 fixed-output matrix", kmac512_fixed_test()) && res;
	res = report("QSC-KMAC-FUNC-016", "KMAC512 full incremental update", kmac512_full_test()) && res;
	res = report("QSC-KMAC-FUNC-017", "KMAC512 fragmented incremental update", kmac512_fragmented_test()) && res;
	res = report("QSC-KMAC-FUNC-018", "KMAC512 KMACXOF output matrix", kmac512_xof_test()) && res;
	res = report("QSC-KMAC-FUNC-019", "KMAC512 four-lane scalar fallback", kmac512_x4_test()) && res;
	res = report("QSC-KMAC-FUNC-020", "KMAC512 eight-lane scalar fallback", kmac512_x8_test()) && res;
	printf("Summary: %s\n", res ? "PASS" : "FAIL");
	return res ? 0 : 1;
}
