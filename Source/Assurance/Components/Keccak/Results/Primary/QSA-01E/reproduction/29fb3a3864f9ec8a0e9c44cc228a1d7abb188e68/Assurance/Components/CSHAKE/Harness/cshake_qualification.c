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

/** \file cshake_qualification.c
 * \brief Scalar SP 800-185 cSHAKE and QSC direct-state update qualification.
 * \details Independent public vectors; sequential tests with private buffers.
 */
#include "sha3.h"
#include "memutils.h"
#include <stdio.h>
#include <string.h>

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected scalar configuration
#endif

/** \brief Maximum reference output length. */
#define QSA_OUTPUT_MAX 513U
/** \brief Maximum fixture input length. */
#define QSA_INPUT_MAX 1024U
/** \brief Maximum name and customization field size. */
#define QSA_DOMAIN_MAX 8192U

/**
 * \brief Fill an independently allocated public fixture.
 * \param output: Writable buffer of at least length bytes.
 * \param length: Number of fixture bytes.
 * \param tag: Public fixture discriminator.
 */
static void fixture(uint8_t* output, size_t length, size_t tag)
{
	for (size_t i = 0U; i < length; ++i)
	{
		output[i] = (uint8_t)((i * 29U + length * 17U + (i >> 3U) + tag * 43U) & 255U);
	}
}

/**
 * \brief Execute the selected one-shot cSHAKE profile.
 * \param rate: Selected valid Keccak rate.
 * \param output: Writable buffer of max(1, outlen) bytes.
 * \param outlen: Requested output size.
 * \param input: Borrowed non-null message.
 * \param inlen: Message bytes.
 * \param name: Borrowed name, nullable at zero length.
 * \param namelen: Name bytes.
 * \param custom: Borrowed customization, nullable at zero length.
 * \param custlen: Customization bytes.
 */
static void compute(qsc_keccak_rate rate, uint8_t* output, size_t outlen, const uint8_t* input, size_t inlen, const uint8_t* name, size_t namelen, const uint8_t* custom, size_t custlen)
{
	if (rate == qsc_keccak_rate_128)
	{
		qsc_cshake128_compute(output, outlen, input, inlen, name, namelen, custom, custlen);
	}
	else if (rate == qsc_keccak_rate_256)
	{
		qsc_cshake256_compute(output, outlen, input, inlen, name, namelen, custom, custlen);
	}
	else
	{
		qsc_cshake512_compute(output, outlen, input, inlen, name, namelen, custom, custlen);
	}
}

/**
 * \brief Compare independent reference records for one-shot or block continuation.
 * \param rate: Valid selected rate.
 * \param filename: Borrowed reference file path.
 * \param blocks: True selects long-form block continuation; false selects one-shot.
 * \return True if all reference comparisons and file checks pass.
 */
static bool vector_test(qsc_keccak_rate rate, const char* filename, bool blocks)
{
	const size_t r = (size_t)rate;
	const size_t lengths[] = { 0U, 1U, 7U, 8U, r - 1U, r, r + 1U, 255U, 256U, 257U, 2U * r - 1U, 2U * r, 2U * r + 1U, QSA_INPUT_MAX };
	const size_t domains[][2U] = { {0U,0U}, {0U,1U}, {1U,0U}, {1U,1U}, {31U,32U}, {32U,31U}, {0U,r-8U}, {0U,r-7U}, {0U,r-6U}, {r-8U,0U}, {r-7U,0U}, {r-6U,0U}, {r-1U,r+1U}, {r,r}, {r+1U,r-1U}, {255U,257U}, {8191U,8192U}, {8192U,8191U} };
	const size_t outputs[] = { 0U, 1U, 7U, 8U, r - 1U, r, r + 1U, 2U * r - 1U, 2U * r, 2U * r + 1U, QSA_OUTPUT_MAX };
	uint8_t input[QSA_INPUT_MAX];
	uint8_t name[QSA_DOMAIN_MAX];
	uint8_t custom[QSA_DOMAIN_MAX];
	uint8_t expected[QSA_OUTPUT_MAX];
	FILE* fp = fopen(filename, "rb");
	bool res = (fp != NULL);

	if (!res)
	{
		printf("Reference open failed: %s\n", filename);
	}

	for (size_t i = 0U; i < sizeof(lengths) / sizeof(lengths[0U]) && res; ++i)
	{
		const size_t len = lengths[i];
		fixture(input, len, 0U);

		for (size_t j = 0U; j < sizeof(domains) / sizeof(domains[0U]) && res; ++j)
		{
			const size_t nl = domains[j][0U];
			const size_t sl = domains[j][1U];
			fixture(name, nl, 1U);
			fixture(custom, sl, 2U);

			if (fread(expected, 1U, sizeof(expected), fp) != sizeof(expected))
			{
				printf("Reference read failed: %s input=%zu name=%zu custom=%zu\n", filename, len, nl, sl);
				res = false;
				break;
			}

			const size_t count = blocks ? 1U : sizeof(outputs) / sizeof(outputs[0U]);

			for (size_t k = 0U; k < count && res; ++k)
			{
				const size_t olen = blocks ? 3U * r : outputs[k];
				const size_t alloclen = olen == 0U ? 1U : olen;
				uint8_t* output = qsc_memutils_malloc(alloclen);

				if (output == NULL)
				{
					printf("Allocation failed: %zu bytes\n", alloclen);
					res = false;
					break;
				}

				qsc_memutils_set_value(output, alloclen, 0xA5U);
				const uint8_t* np = nl == 0U ? NULL : name;
				const uint8_t* sp = sl == 0U ? NULL : custom;

				if (blocks)
				{
					qsc_keccak_state ctx;
					qsc_cshake_initialize(&ctx, rate, input, len, np, nl, sp, sl);
					qsc_cshake_squeezeblocks(&ctx, rate, output, 0U);
					qsc_cshake_squeezeblocks(&ctx, rate, output, 1U);
					qsc_cshake_squeezeblocks(&ctx, rate, output + r, 2U);
					qsc_keccak_dispose(&ctx);
				}
				else
				{
					compute(rate, output, olen, input, len, np, nl, sp, sl);
				}

				if ((olen == 0U && output[0U] != 0xA5U) || memcmp(output, expected, olen) != 0)
				{
					printf("Mismatch: %s blocks=%d input=%zu name=%zu custom=%zu output=%zu\n", filename, blocks, len, nl, sl, olen);
					res = false;
				}

				qsc_memutils_alloc_free(output);
			}
		}
	}

	if (fp != NULL)
	{
		if (fgetc(fp) != EOF || ferror(fp) != 0)
		{
			printf("Reference size or I/O error: %s\n", filename);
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
 * \brief Verify the documented QSC direct-state update independently.
 * \param rate: Valid selected rate.
 * \param filename: Borrowed reference file path.
 * \return True if all update and squeeze comparisons pass.
 */
static bool update_test(qsc_keccak_rate rate, const char* filename)
{
	const size_t r = (size_t)rate;
	const size_t lengths[] = { 0U, 1U, 7U, 8U, r - 1U, r, r + 1U, 255U, 256U, 257U, 2U * r - 1U, 2U * r, 2U * r + 1U, QSA_INPUT_MAX };
	uint8_t input[17U];
	uint8_t name[5U];
	uint8_t custom[11U];
	uint8_t data[QSA_INPUT_MAX];
	uint8_t output[QSA_OUTPUT_MAX];
	uint8_t expected[QSA_OUTPUT_MAX];
	FILE* fp = fopen(filename, "rb");
	bool res = (fp != NULL);
	fixture(input, sizeof(input), 0U);
	fixture(name, sizeof(name), 1U);
	fixture(custom, sizeof(custom), 2U);

	if (!res)
	{
		printf("Reference open failed: %s\n", filename);
	}

	for (size_t i = 0U; i < sizeof(lengths) / sizeof(lengths[0U]) && res; ++i)
	{
		qsc_keccak_state ctx;
		const size_t len = lengths[i];
		fixture(data, len, 3U);

		if (fread(expected, 1U, 3U * r, fp) != 3U * r)
		{
			printf("Reference read failed: %s update=%zu\n", filename, len);
			res = false;
			break;
		}

		qsc_cshake_initialize(&ctx, rate, input, sizeof(input), name, sizeof(name), custom, sizeof(custom));
		qsc_cshake_update(&ctx, rate, data, len);
		qsc_cshake_squeezeblocks(&ctx, rate, output, 3U);
		qsc_keccak_dispose(&ctx);

		if (memcmp(output, expected, 3U * r) != 0)
		{
			printf("Direct-state mismatch: %s update=%zu\n", filename, len);
			res = false;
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

/** \brief Verify cSHAKE128 one-shot message/domain/output matrix; returns true on success. */
static bool cshake128_oneshot_test(void)
{
	return vector_test(qsc_keccak_rate_128, "cshake128.bin", false);
}

/** \brief Verify cSHAKE128 block continuation; returns true on success. */
static bool cshake128_blocks_test(void)
{
	return vector_test(qsc_keccak_rate_128, "cshake128.bin", true);
}

/** \brief Verify cSHAKE128 direct-state update; returns true on success. */
static bool cshake128_update_test(void)
{
	return update_test(qsc_keccak_rate_128, "cshake128_update.bin");
}

/** \brief Verify cSHAKE256 one-shot message/domain/output matrix; returns true on success. */
static bool cshake256_oneshot_test(void)
{
	return vector_test(qsc_keccak_rate_256, "cshake256.bin", false);
}

/** \brief Verify cSHAKE256 block continuation; returns true on success. */
static bool cshake256_blocks_test(void)
{
	return vector_test(qsc_keccak_rate_256, "cshake256.bin", true);
}

/** \brief Verify cSHAKE256 direct-state update; returns true on success. */
static bool cshake256_update_test(void)
{
	return update_test(qsc_keccak_rate_256, "cshake256_update.bin");
}

/** \brief Verify cSHAKE512 one-shot message/domain/output matrix; returns true on success. */
static bool cshake512_oneshot_test(void)
{
	return vector_test(qsc_keccak_rate_512, "cshake512.bin", false);
}

/** \brief Verify cSHAKE512 block continuation; returns true on success. */
static bool cshake512_blocks_test(void)
{
	return vector_test(qsc_keccak_rate_512, "cshake512.bin", true);
}

/** \brief Verify cSHAKE512 direct-state update; returns true on success. */
static bool cshake512_update_test(void)
{
	return update_test(qsc_keccak_rate_512, "cshake512_update.bin");
}

/**
 * \brief Record each named test result.
 * \param id: Borrowed stable test identifier.
 * \param name: Borrowed descriptive test name.
 * \param passed: Actual test result.
 * \return Supplied result.
 */
static bool report(const char* id, const char* name, bool passed)
{
	printf("[%s] %s %s\n", passed ? "PASS" : "FAIL", id, name);
	return passed;
}

/** \brief Execute named qualification tests sequentially.
 * \return Zero on success, otherwise one.
 */
int main(void)
{
	bool res = true;
	printf("QRCS QSA-01C cSHAKE scalar qualification\n");
	res = report("QSC-CSHAKE-FUNC-001", "cSHAKE128 one-shot message/domain/output matrix", cshake128_oneshot_test()) && res;
	res = report("QSC-CSHAKE-FUNC-002", "cSHAKE128 block continuation", cshake128_blocks_test()) && res;
	res = report("QSC-CSHAKE-FUNC-003", "cSHAKE128 direct-state update", cshake128_update_test()) && res;
	res = report("QSC-CSHAKE-FUNC-004", "cSHAKE256 one-shot message/domain/output matrix", cshake256_oneshot_test()) && res;
	res = report("QSC-CSHAKE-FUNC-005", "cSHAKE256 block continuation", cshake256_blocks_test()) && res;
	res = report("QSC-CSHAKE-FUNC-006", "cSHAKE256 direct-state update", cshake256_update_test()) && res;
	res = report("QSC-CSHAKE-FUNC-007", "cSHAKE512 one-shot message/domain/output matrix", cshake512_oneshot_test()) && res;
	res = report("QSC-CSHAKE-FUNC-008", "cSHAKE512 block continuation", cshake512_blocks_test()) && res;
	res = report("QSC-CSHAKE-FUNC-009", "cSHAKE512 direct-state update", cshake512_update_test()) && res;
	printf("Summary: %s\n", res ? "PASS" : "FAIL");
	return res ? 0 : 1;
}
