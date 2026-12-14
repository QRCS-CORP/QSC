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

/*! \file sha2_qualification.c
 * \brief QSA-02 deterministic independent-reference qualification.
 * \details Test-only driver; generated reference vectors are not derived from QSC.
 */
#include "sha2.h"
#include "pbmac1.h"
#include "memutils.h"
#include <stdio.h>
#include <string.h>
#include "qsa02_vectors.h"

/*! \brief Check requested backend macros at compilation. */
#if defined(QSA_EXPECT_SCALAR) && (defined(QSC_SHA2_SHANI_ENABLED) || defined(QSC_SYSTEM_HAS_AVX) || defined(QSC_SYSTEM_ARM_SHA256_ENABLED) || defined(QSC_SYSTEM_ARM_SHA512_ENABLED))
#error Unexpected accelerated SHA-2 backend
#endif
#if defined(QSA_EXPECT_SHANI) && !defined(QSC_SHA2_SHANI_ENABLED)
#error SHA-NI path not enabled
#endif
#if defined(QSA_EXPECT_AVX2) && (!defined(__AVX2__) || !defined(__BMI2__))
#error AVX2/BMI2 path not enabled
#endif
#if defined(QSA_EXPECT_AVX512) && (!defined(__AVX512F__) || !defined(__BMI2__))
#error AVX512/BMI2 path not enabled
#endif
#if defined(QSA_EXPECT_ARM256) && !defined(QSC_SYSTEM_ARM_SHA256_ENABLED)
#error ARM SHA256 path not enabled
#endif
#if defined(QSA_EXPECT_ARM512) && !defined(QSC_SYSTEM_ARM_SHA512_ENABLED)
#error ARM SHA512 path not enabled
#endif

/*! \brief Fill a public deterministic fixture.
 * \param output: Writable buffer of length bytes.
 * \param length: Number of bytes.
 * \param factor: Public fixture multiplier.
 * \param offset: Public fixture offset.
 */
static void fixture(uint8_t* output, size_t length, size_t factor, size_t offset)
{
	size_t i;

	for (i = 0U; i < length; ++i)
	{
		output[i] = (uint8_t)((i * factor + offset) & 255U);
	}
}

/*! \brief Independent byte comparison, deliberately not using the tested library.
 * \param actual: Actual buffer of length bytes.
 * \param expected: Reference buffer of length bytes.
 * \param length: Public length.
 * \param id: Stable test identifier.
 * \param index: Vector index.
 * \return True on exact agreement.
 */
static bool check_bytes(const uint8_t* actual, const uint8_t* expected, size_t length, const char* id, size_t index)
{
	size_t i;

	for (i = 0U; i < length; ++i)
	{
		if (actual[i] != expected[i])
		{
			printf("[DETAIL] %s case %zu byte %zu actual=%02x expected=%02x\n", id, index, i, (unsigned int)actual[i], (unsigned int)expected[i]);
			return false;
		}
	}

	return true;
}

/*! \brief Independently check a public byte range for a constant.
 * \param input: Readable range of length bytes.
 * \param length: Range length.
 * \param value: Expected value.
 * \return True if all bytes equal value.
 */
static bool check_fill(const void* input, size_t length, uint8_t value)
{
	const uint8_t* p = (const uint8_t*)input;
	size_t i;

	for (i = 0U; i < length; ++i)
	{
		if (p[i] != value)
		{
			return false;
		}
	}

	return true;
}

/*! \brief Test SHA-256 one-shot, streaming, compression, and disposal.
 * \return True if every independent reference and lifecycle check passes.
 */
static bool sha256_test(void)
{
	qsc_sha256_state ctx;
	uint8_t msg[4097U];
	uint8_t out[32U];
	uint8_t block[64U] = { 0U };
	size_t i;
	size_t len;
	size_t pos;
	size_t chunk;

	fixture(msg + 1U, sizeof(msg) - 1U, 29U, 7U);
	for (i = 0U; i < sizeof(sha_lengths) / sizeof(sha_lengths[0U]); ++i)
	{
		len = sha_lengths[i];
		qsc_sha256_compute(out, msg + 1U, len);
		if (!check_bytes(out, sha256_expected[i], sizeof(out), "QSA-SHA2-FUNC-256-oneshot", i))
		{
			return false;
		}
		qsc_sha256_initialize(&ctx);
		qsc_sha256_update(&ctx, msg + 1U, 0U);
		pos = 0U;
		while (pos < len)
		{
			chunk = (pos % 137U) + 1U;
			if (chunk > len - pos)
			{
				chunk = len - pos;
			}
			qsc_sha256_update(&ctx, msg + 1U + pos, chunk);
			pos += chunk;
		}
		qsc_sha256_finalize(&ctx, out);
		if (!check_bytes(out, sha256_expected[i], sizeof(out), "QSA-SHA2-FUNC-256-stream", i))
		{
			return false;
		}
		qsc_sha256_dispose(&ctx);
		if (!check_fill(ctx.state, sizeof(ctx.state), 0U) || !check_fill(ctx.buffer, sizeof(ctx.buffer), 0U) || !(ctx.t == 0U) || ctx.position != 0U)
		{
			printf("[DETAIL] QSA-SHA2-FUNC-256 disposal case %zu\n", i);
			return false;
		}
	}

	block[0U] = 0x61U;
	block[1U] = 0x62U;
	block[2U] = 0x63U;
	block[3U] = 0x80U;
	block[sizeof(block) - 1U] = 24U;
	qsc_sha256_initialize(&ctx);
	qsc_sha256_permute(ctx.state, block);
	for (i = 0U; i < sizeof(out); ++i)
	{
		out[i] = (uint8_t)(ctx.state[i / 4U] >> (8U * (3U - i % 4U)));
	}
	qsc_sha256_dispose(&ctx);
	return check_bytes(out, sha256_abc, sizeof(out), "QSA-SHA2-FUNC-256-compression", 0U);
}

/*! \brief Test HMAC-SHA-256 independent vectors and lifecycle.
 * \return True on exact agreement and cleared state.
 */
static bool hmac256_test(void)
{
	qsc_hmac256_state ctx;
	uint8_t msg[4097U];
	uint8_t key[258U];
	uint8_t out[32U];
	size_t i;
	size_t j;
	size_t len;
	size_t klen;
	size_t half;

	fixture(msg + 1U, sizeof(msg) - 1U, 29U, 7U);
	fixture(key + 1U, sizeof(key) - 1U, 13U, 11U);
	for (i = 0U; i < sizeof(hmac256_key_lengths) / sizeof(hmac256_key_lengths[0U]); ++i)
	{
		klen = hmac256_key_lengths[i];
		for (j = 0U; j < sizeof(sha_lengths) / sizeof(sha_lengths[0U]); ++j)
		{
			len = sha_lengths[j];
			qsc_hmac256_compute(out, msg + 1U, len, key + 1U, klen);
			if (!check_bytes(out, hmac256_expected[i][j], sizeof(out), "QSA-HMAC-FUNC-256-oneshot", i * 32U + j))
			{
				return false;
			}
			half = len / 2U;
			qsc_hmac256_initialize(&ctx, key + 1U, klen);
			qsc_hmac256_update(&ctx, msg + 1U, half);
			qsc_hmac256_update(&ctx, msg + 1U + half, len - half);
			qsc_hmac256_finalize(&ctx, out);
			if (!check_bytes(out, hmac256_expected[i][j], sizeof(out), "QSA-HMAC-FUNC-256-stream", i * 32U + j))
			{
				return false;
			}
			if (!check_fill(ctx.ipad, sizeof(ctx.ipad), 0U) || !check_fill(ctx.opad, sizeof(ctx.opad), 0U) || !check_fill(ctx.pstate.state, sizeof(ctx.pstate.state), 0U) || !check_fill(ctx.pstate.buffer, sizeof(ctx.pstate.buffer), 0U))
			{
				printf("[DETAIL] QSA-HMAC-FUNC-256 finalization erasure case %zu/%zu\n", i, j);
				return false;
			}
			qsc_hmac256_initialize(&ctx, key + 1U, klen);
			qsc_hmac256_dispose(&ctx);
			if (!check_fill(ctx.ipad, sizeof(ctx.ipad), 0U) || !check_fill(ctx.opad, sizeof(ctx.opad), 0U) || !check_fill(ctx.pstate.state, sizeof(ctx.pstate.state), 0U))
			{
				printf("[DETAIL] QSA-HMAC-FUNC-256 explicit disposal case %zu/%zu\n", i, j);
				return false;
			}
		}
	}

	return true;
}

/*! \brief Test HKDF-SHA-256 extract, expand and output-limit behavior.
 * \return True on independent agreement and untouched canaries.
 */
static bool hkdf256_test(void)
{
	uint8_t key[37U];
	uint8_t salt[129U];
	uint8_t info[41U];
	uint8_t prk[34U];
	uint8_t out[8163U];
	const size_t lengths[] = { 0U, 1U, 31U, 32U, 33U, 65U, 8159U, 8160U };
	const size_t salts[] = { 0U, 129U };
	size_t i;
	size_t j;
	size_t k;
	size_t len;
	size_t ilen;

	fixture(key, sizeof(key), 13U, 11U);
	fixture(salt, sizeof(salt), 17U, 5U);
	fixture(info, sizeof(info), 7U, 3U);
	for (i = 0U; i < 2U; ++i)
	{
		qsc_memutils_set_value(prk, sizeof(prk), 0xA5U);
		qsc_hkdf256_extract(prk + 1U, 32U, key, sizeof(key), i == 0U ? NULL : salt, salts[i]);
		if (!check_bytes(prk + 1U, hkdf256_prk[i], 32U, "QSA-HKDF-FUNC-256-extract", i) || prk[0U] != 0xA5U || prk[33U] != 0xA5U)
		{
			return false;
		}
		for (j = 0U; j < 2U; ++j)
		{
			ilen = j == 0U ? 0U : sizeof(info);
			for (k = 0U; k < sizeof(lengths) / sizeof(lengths[0U]); ++k)
			{
				len = lengths[k];
				qsc_memutils_set_value(out, sizeof(out), 0xA5U);
				qsc_hkdf256_expand(out + 1U, len, prk + 1U, 32U, j == 0U ? NULL : info, ilen);
				if (!check_bytes(out + 1U, hkdf256_okm[i][j], len, "QSA-HKDF-FUNC-256-expand", i * 32U + j * 16U + k) || out[0U] != 0xA5U || !check_fill(out + 1U + len, sizeof(out) - 1U - len, 0xA5U))
				{
					printf("[DETAIL] QSA-HKDF-FUNC-256 output boundary %zu\n", len);
					return false;
				}
			}
		}
	}

	qsc_memutils_set_value(out, sizeof(out), 0xA5U);
	qsc_hkdf256_expand(out + 1U, 8161U, prk + 1U, 32U, NULL, 0U);
	if (!check_fill(out, sizeof(out), 0xA5U))
	{
		printf("[DETAIL] QSA-HKDF-FUNC-256 oversized expand changed output\n");
		return false;
	}
	qsc_memutils_set_value(prk, sizeof(prk), 0xA5U);
	qsc_hkdf256_extract(prk + 1U, 31U, key, sizeof(key), NULL, 0U);
	if (!check_fill(prk, sizeof(prk), 0xA5U))
	{
		printf("[DETAIL] QSA-HKDF-FUNC-256 undersized extract changed output\n");
		return false;
	}
	return true;
}

/*! \brief Test PBKDF2 and PBMAC1 SHA-256 with independent public references.
 * \return True if derivation, authentication, rejection and lifecycle agree.
 */
static bool pbmac256_test(void)
{
	qsc_pbmac1_keyparams kp = { 0 };
	qsc_pbmac1_state ctx = { 0 };
	uint8_t password[37U];
	uint8_t salt[129U];
	uint8_t msg[257U];
	uint8_t key[66U];
	uint8_t mac[34U];
	const size_t lengths[] = { 1U, 32U, 64U };
	const uint64_t iterations[] = { 1U, 2U, 17U };
	size_t i;
	size_t j;
	size_t k;
	size_t len;

	fixture(password, sizeof(password), 13U, 11U);
	fixture(salt, sizeof(salt), 17U, 5U);
	fixture(msg, sizeof(msg), 29U, 7U);
	kp.hash = qsc_pbmac1_hash_sha256;
	if (qsc_pbmac1_mac_size(kp.hash) != 32U)
	{
		return false;
	}
	for (i = 0U; i < 2U; ++i)
	{
		kp.password = i == 0U ? NULL : password;
		kp.passwordlen = i == 0U ? 0U : sizeof(password);
		kp.salt = i == 0U ? NULL : salt;
		kp.saltlen = i == 0U ? 0U : sizeof(salt);
		for (j = 0U; j < 3U; ++j)
		{
			kp.iterations = iterations[j];
			for (k = 0U; k < 3U; ++k)
			{
				len = lengths[k];
				kp.keylen = k == 1U ? 0U : len;
				qsc_memutils_set_value(key, sizeof(key), 0xA5U);
				if (!qsc_pbmac1_derive_key(key + 1U, len, &kp) || !check_bytes(key + 1U, pbmac256_keys[i][j][k], len, "QSA-PBMAC1-FUNC-256-pbkdf2", i * 9U + j * 3U + k) || key[0U] != 0xA5U || !check_fill(key + 1U + len, sizeof(key) - 1U - len, 0xA5U))
				{
					printf("[DETAIL] QSA-PBMAC1-FUNC-256 derive case %zu/%zu/%zu\n", i, j, k);
					return false;
				}
				qsc_memutils_set_value(mac, sizeof(mac), 0xA5U);
				if (!qsc_pbmac1_compute(mac + 1U, &kp, msg, sizeof(msg)) || !check_bytes(mac + 1U, pbmac256_macs[i][j][k], 32U, "QSA-PBMAC1-FUNC-256-compute", i * 9U + j * 3U + k) || mac[0U] != 0xA5U || mac[33U] != 0xA5U)
				{
					return false;
				}
				if (!qsc_pbmac1_initialize(&ctx, &kp) || !qsc_pbmac1_update(&ctx, msg, 113U) || !qsc_pbmac1_update(&ctx, msg + 113U, sizeof(msg) - 113U) || !qsc_pbmac1_finalize(&ctx, mac + 1U) || !check_bytes(mac + 1U, pbmac256_macs[i][j][k], 32U, "QSA-PBMAC1-FUNC-256-stream", i * 9U + j * 3U + k))
				{
					return false;
				}
				if (ctx.initialized || !check_fill(&ctx.state, sizeof(ctx.state), 0U) || qsc_pbmac1_update(&ctx, msg, 1U) || qsc_pbmac1_finalize(&ctx, mac + 1U))
				{
					printf("[DETAIL] QSA-PBMAC1-FUNC-256 final state case %zu/%zu/%zu\n", i, j, k);
					return false;
				}
				if (!qsc_pbmac1_verify(mac + 1U, 32U, &kp, msg, sizeof(msg)) || qsc_pbmac1_verify(mac + 1U, 31U, &kp, msg, sizeof(msg)))
				{
					return false;
				}
				mac[1U] ^= 1U;
				if (qsc_pbmac1_verify(mac + 1U, 32U, &kp, msg, sizeof(msg)))
				{
					printf("[DETAIL] QSA-PBMAC1-FUNC-256 altered tag accepted\n");
					return false;
				}
			}
		}
	}
	kp.iterations = 0U;
	if (qsc_pbmac1_initialize(&ctx, &kp) || qsc_pbmac1_derive_key(key + 1U, 1U, &kp))
	{
		return false;
	}
	kp.iterations = QSC_PBMAC1_MAX_ITERATIONS + 1U;
	if (qsc_pbmac1_initialize(&ctx, &kp))
	{
		return false;
	}
	kp.iterations = 1U;
	kp.keylen = QSC_PBMAC1_MAX_KEY_SIZE + 1U;
	if (qsc_pbmac1_initialize(&ctx, &kp) || qsc_pbmac1_derive_key(key + 1U, QSC_PBMAC1_MAX_KEY_SIZE + 1U, &kp) || qsc_pbmac1_derive_key(key + 1U, 0U, &kp))
	{
		return false;
	}
	kp.hash = qsc_pbmac1_hash_none;
	if (qsc_pbmac1_mac_size(kp.hash) != 0U || qsc_pbmac1_initialize(&ctx, &kp))
	{
		return false;
	}
	qsc_pbmac1_dispose(&ctx);
	return true;
}

/*! \brief Test SHA-384 one-shot, streaming, compression, and disposal.
 * \return True if every independent reference and lifecycle check passes.
 */
static bool sha384_test(void)
{
	qsc_sha384_state ctx;
	uint8_t msg[4097U];
	uint8_t out[48U];
	uint8_t block[128U] = { 0U };
	size_t i;
	size_t len;
	size_t pos;
	size_t chunk;

	fixture(msg + 1U, sizeof(msg) - 1U, 29U, 7U);
	for (i = 0U; i < sizeof(sha_lengths) / sizeof(sha_lengths[0U]); ++i)
	{
		len = sha_lengths[i];
		qsc_sha384_compute(out, msg + 1U, len);
		if (!check_bytes(out, sha384_expected[i], sizeof(out), "QSA-SHA2-FUNC-384-oneshot", i))
		{
			return false;
		}
		qsc_sha384_initialize(&ctx);
		qsc_sha384_update(&ctx, msg + 1U, 0U);
		pos = 0U;
		while (pos < len)
		{
			chunk = (pos % 137U) + 1U;
			if (chunk > len - pos)
			{
				chunk = len - pos;
			}
			qsc_sha384_update(&ctx, msg + 1U + pos, chunk);
			pos += chunk;
		}
		qsc_sha384_finalize(&ctx, out);
		if (!check_bytes(out, sha384_expected[i], sizeof(out), "QSA-SHA2-FUNC-384-stream", i))
		{
			return false;
		}
		qsc_sha384_dispose(&ctx);
		if (!check_fill(ctx.state, sizeof(ctx.state), 0U) || !check_fill(ctx.buffer, sizeof(ctx.buffer), 0U) || !(ctx.t[0U] == 0U && ctx.t[1U] == 0U) || ctx.position != 0U)
		{
			printf("[DETAIL] QSA-SHA2-FUNC-384 disposal case %zu\n", i);
			return false;
		}
	}

	block[0U] = 0x61U;
	block[1U] = 0x62U;
	block[2U] = 0x63U;
	block[3U] = 0x80U;
	block[sizeof(block) - 1U] = 24U;
	qsc_sha384_initialize(&ctx);
	qsc_sha512_permute(ctx.state, block);
	for (i = 0U; i < sizeof(out); ++i)
	{
		out[i] = (uint8_t)(ctx.state[i / 8U] >> (8U * (7U - i % 8U)));
	}
	qsc_sha384_dispose(&ctx);
	return check_bytes(out, sha384_abc, sizeof(out), "QSA-SHA2-FUNC-384-compression", 0U);
}

/*! \brief Test HMAC-SHA-384 independent vectors and lifecycle.
 * \return True on exact agreement and cleared state.
 */
static bool hmac384_test(void)
{
	qsc_hmac384_state ctx;
	uint8_t msg[4097U];
	uint8_t key[258U];
	uint8_t out[48U];
	size_t i;
	size_t j;
	size_t len;
	size_t klen;
	size_t half;

	fixture(msg + 1U, sizeof(msg) - 1U, 29U, 7U);
	fixture(key + 1U, sizeof(key) - 1U, 13U, 11U);
	for (i = 0U; i < sizeof(hmac384_key_lengths) / sizeof(hmac384_key_lengths[0U]); ++i)
	{
		klen = hmac384_key_lengths[i];
		for (j = 0U; j < sizeof(sha_lengths) / sizeof(sha_lengths[0U]); ++j)
		{
			len = sha_lengths[j];
			qsc_hmac384_compute(out, msg + 1U, len, key + 1U, klen);
			if (!check_bytes(out, hmac384_expected[i][j], sizeof(out), "QSA-HMAC-FUNC-384-oneshot", i * 32U + j))
			{
				return false;
			}
			half = len / 2U;
			qsc_hmac384_initialize(&ctx, key + 1U, klen);
			qsc_hmac384_update(&ctx, msg + 1U, half);
			qsc_hmac384_update(&ctx, msg + 1U + half, len - half);
			qsc_hmac384_finalize(&ctx, out);
			if (!check_bytes(out, hmac384_expected[i][j], sizeof(out), "QSA-HMAC-FUNC-384-stream", i * 32U + j))
			{
				return false;
			}
			if (!check_fill(ctx.ipad, sizeof(ctx.ipad), 0U) || !check_fill(ctx.opad, sizeof(ctx.opad), 0U) || !check_fill(ctx.pstate.state, sizeof(ctx.pstate.state), 0U) || !check_fill(ctx.pstate.buffer, sizeof(ctx.pstate.buffer), 0U))
			{
				printf("[DETAIL] QSA-HMAC-FUNC-384 finalization erasure case %zu/%zu\n", i, j);
				return false;
			}
			qsc_hmac384_initialize(&ctx, key + 1U, klen);
			qsc_hmac384_dispose(&ctx);
			if (!check_fill(ctx.ipad, sizeof(ctx.ipad), 0U) || !check_fill(ctx.opad, sizeof(ctx.opad), 0U) || !check_fill(ctx.pstate.state, sizeof(ctx.pstate.state), 0U))
			{
				printf("[DETAIL] QSA-HMAC-FUNC-384 explicit disposal case %zu/%zu\n", i, j);
				return false;
			}
		}
	}

	return true;
}

/*! \brief Test HKDF-SHA-384 extract, expand and output-limit behavior.
 * \return True on independent agreement and untouched canaries.
 */
static bool hkdf384_test(void)
{
	uint8_t key[37U];
	uint8_t salt[129U];
	uint8_t info[41U];
	uint8_t prk[50U];
	uint8_t out[12243U];
	const size_t lengths[] = { 0U, 1U, 47U, 48U, 49U, 97U, 12239U, 12240U };
	const size_t salts[] = { 0U, 129U };
	size_t i;
	size_t j;
	size_t k;
	size_t len;
	size_t ilen;

	fixture(key, sizeof(key), 13U, 11U);
	fixture(salt, sizeof(salt), 17U, 5U);
	fixture(info, sizeof(info), 7U, 3U);
	for (i = 0U; i < 2U; ++i)
	{
		qsc_memutils_set_value(prk, sizeof(prk), 0xA5U);
		qsc_hkdf384_extract(prk + 1U, 48U, key, sizeof(key), i == 0U ? NULL : salt, salts[i]);
		if (!check_bytes(prk + 1U, hkdf384_prk[i], 48U, "QSA-HKDF-FUNC-384-extract", i) || prk[0U] != 0xA5U || prk[49U] != 0xA5U)
		{
			return false;
		}
		for (j = 0U; j < 2U; ++j)
		{
			ilen = j == 0U ? 0U : sizeof(info);
			for (k = 0U; k < sizeof(lengths) / sizeof(lengths[0U]); ++k)
			{
				len = lengths[k];
				qsc_memutils_set_value(out, sizeof(out), 0xA5U);
				qsc_hkdf384_expand(out + 1U, len, prk + 1U, 48U, j == 0U ? NULL : info, ilen);
				if (!check_bytes(out + 1U, hkdf384_okm[i][j], len, "QSA-HKDF-FUNC-384-expand", i * 32U + j * 16U + k) || out[0U] != 0xA5U || !check_fill(out + 1U + len, sizeof(out) - 1U - len, 0xA5U))
				{
					printf("[DETAIL] QSA-HKDF-FUNC-384 output boundary %zu\n", len);
					return false;
				}
			}
		}
	}

	qsc_memutils_set_value(out, sizeof(out), 0xA5U);
	qsc_hkdf384_expand(out + 1U, 12241U, prk + 1U, 48U, NULL, 0U);
	if (!check_fill(out, sizeof(out), 0xA5U))
	{
		printf("[DETAIL] QSA-HKDF-FUNC-384 oversized expand changed output\n");
		return false;
	}
	qsc_memutils_set_value(prk, sizeof(prk), 0xA5U);
	qsc_hkdf384_extract(prk + 1U, 47U, key, sizeof(key), NULL, 0U);
	if (!check_fill(prk, sizeof(prk), 0xA5U))
	{
		printf("[DETAIL] QSA-HKDF-FUNC-384 undersized extract changed output\n");
		return false;
	}
	return true;
}

/*! \brief Test PBKDF2 and PBMAC1 SHA-384 with independent public references.
 * \return True if derivation, authentication, rejection and lifecycle agree.
 */
static bool pbmac384_test(void)
{
	qsc_pbmac1_keyparams kp = { 0 };
	qsc_pbmac1_state ctx = { 0 };
	uint8_t password[37U];
	uint8_t salt[129U];
	uint8_t msg[257U];
	uint8_t key[66U];
	uint8_t mac[50U];
	const size_t lengths[] = { 1U, 48U, 64U };
	const uint64_t iterations[] = { 1U, 2U, 17U };
	size_t i;
	size_t j;
	size_t k;
	size_t len;

	fixture(password, sizeof(password), 13U, 11U);
	fixture(salt, sizeof(salt), 17U, 5U);
	fixture(msg, sizeof(msg), 29U, 7U);
	kp.hash = qsc_pbmac1_hash_sha384;
	if (qsc_pbmac1_mac_size(kp.hash) != 48U)
	{
		return false;
	}
	for (i = 0U; i < 2U; ++i)
	{
		kp.password = i == 0U ? NULL : password;
		kp.passwordlen = i == 0U ? 0U : sizeof(password);
		kp.salt = i == 0U ? NULL : salt;
		kp.saltlen = i == 0U ? 0U : sizeof(salt);
		for (j = 0U; j < 3U; ++j)
		{
			kp.iterations = iterations[j];
			for (k = 0U; k < 3U; ++k)
			{
				len = lengths[k];
				kp.keylen = k == 1U ? 0U : len;
				qsc_memutils_set_value(key, sizeof(key), 0xA5U);
				if (!qsc_pbmac1_derive_key(key + 1U, len, &kp) || !check_bytes(key + 1U, pbmac384_keys[i][j][k], len, "QSA-PBMAC1-FUNC-384-pbkdf2", i * 9U + j * 3U + k) || key[0U] != 0xA5U || !check_fill(key + 1U + len, sizeof(key) - 1U - len, 0xA5U))
				{
					printf("[DETAIL] QSA-PBMAC1-FUNC-384 derive case %zu/%zu/%zu\n", i, j, k);
					return false;
				}
				qsc_memutils_set_value(mac, sizeof(mac), 0xA5U);
				if (!qsc_pbmac1_compute(mac + 1U, &kp, msg, sizeof(msg)) || !check_bytes(mac + 1U, pbmac384_macs[i][j][k], 48U, "QSA-PBMAC1-FUNC-384-compute", i * 9U + j * 3U + k) || mac[0U] != 0xA5U || mac[49U] != 0xA5U)
				{
					return false;
				}
				if (!qsc_pbmac1_initialize(&ctx, &kp) || !qsc_pbmac1_update(&ctx, msg, 113U) || !qsc_pbmac1_update(&ctx, msg + 113U, sizeof(msg) - 113U) || !qsc_pbmac1_finalize(&ctx, mac + 1U) || !check_bytes(mac + 1U, pbmac384_macs[i][j][k], 48U, "QSA-PBMAC1-FUNC-384-stream", i * 9U + j * 3U + k))
				{
					return false;
				}
				if (ctx.initialized || !check_fill(&ctx.state, sizeof(ctx.state), 0U) || qsc_pbmac1_update(&ctx, msg, 1U) || qsc_pbmac1_finalize(&ctx, mac + 1U))
				{
					printf("[DETAIL] QSA-PBMAC1-FUNC-384 final state case %zu/%zu/%zu\n", i, j, k);
					return false;
				}
				if (!qsc_pbmac1_verify(mac + 1U, 48U, &kp, msg, sizeof(msg)) || qsc_pbmac1_verify(mac + 1U, 47U, &kp, msg, sizeof(msg)))
				{
					return false;
				}
				mac[1U] ^= 1U;
				if (qsc_pbmac1_verify(mac + 1U, 48U, &kp, msg, sizeof(msg)))
				{
					printf("[DETAIL] QSA-PBMAC1-FUNC-384 altered tag accepted\n");
					return false;
				}
			}
		}
	}
	kp.iterations = 0U;
	if (qsc_pbmac1_initialize(&ctx, &kp) || qsc_pbmac1_derive_key(key + 1U, 1U, &kp))
	{
		return false;
	}
	kp.iterations = QSC_PBMAC1_MAX_ITERATIONS + 1U;
	if (qsc_pbmac1_initialize(&ctx, &kp))
	{
		return false;
	}
	kp.iterations = 1U;
	kp.keylen = QSC_PBMAC1_MAX_KEY_SIZE + 1U;
	if (qsc_pbmac1_initialize(&ctx, &kp) || qsc_pbmac1_derive_key(key + 1U, QSC_PBMAC1_MAX_KEY_SIZE + 1U, &kp) || qsc_pbmac1_derive_key(key + 1U, 0U, &kp))
	{
		return false;
	}
	kp.hash = qsc_pbmac1_hash_none;
	if (qsc_pbmac1_mac_size(kp.hash) != 0U || qsc_pbmac1_initialize(&ctx, &kp))
	{
		return false;
	}
	qsc_pbmac1_dispose(&ctx);
	return true;
}

/*! \brief Test SHA-512 one-shot, streaming, compression, and disposal.
 * \return True if every independent reference and lifecycle check passes.
 */
static bool sha512_test(void)
{
	qsc_sha512_state ctx;
	uint8_t msg[4097U];
	uint8_t out[64U];
	uint8_t block[128U] = { 0U };
	size_t i;
	size_t len;
	size_t pos;
	size_t chunk;

	fixture(msg + 1U, sizeof(msg) - 1U, 29U, 7U);
	for (i = 0U; i < sizeof(sha_lengths) / sizeof(sha_lengths[0U]); ++i)
	{
		len = sha_lengths[i];
		qsc_sha512_compute(out, msg + 1U, len);
		if (!check_bytes(out, sha512_expected[i], sizeof(out), "QSA-SHA2-FUNC-512-oneshot", i))
		{
			return false;
		}
		qsc_sha512_initialize(&ctx);
		qsc_sha512_update(&ctx, msg + 1U, 0U);
		pos = 0U;
		while (pos < len)
		{
			chunk = (pos % 137U) + 1U;
			if (chunk > len - pos)
			{
				chunk = len - pos;
			}
			qsc_sha512_update(&ctx, msg + 1U + pos, chunk);
			pos += chunk;
		}
		qsc_sha512_finalize(&ctx, out);
		if (!check_bytes(out, sha512_expected[i], sizeof(out), "QSA-SHA2-FUNC-512-stream", i))
		{
			return false;
		}
		qsc_sha512_dispose(&ctx);
		if (!check_fill(ctx.state, sizeof(ctx.state), 0U) || !check_fill(ctx.buffer, sizeof(ctx.buffer), 0U) || !(ctx.t[0U] == 0U && ctx.t[1U] == 0U) || ctx.position != 0U)
		{
			printf("[DETAIL] QSA-SHA2-FUNC-512 disposal case %zu\n", i);
			return false;
		}
	}

	block[0U] = 0x61U;
	block[1U] = 0x62U;
	block[2U] = 0x63U;
	block[3U] = 0x80U;
	block[sizeof(block) - 1U] = 24U;
	qsc_sha512_initialize(&ctx);
	qsc_sha512_permute(ctx.state, block);
	for (i = 0U; i < sizeof(out); ++i)
	{
		out[i] = (uint8_t)(ctx.state[i / 8U] >> (8U * (7U - i % 8U)));
	}
	qsc_sha512_dispose(&ctx);
	return check_bytes(out, sha512_abc, sizeof(out), "QSA-SHA2-FUNC-512-compression", 0U);
}

/*! \brief Test HMAC-SHA-512 independent vectors and lifecycle.
 * \return True on exact agreement and cleared state.
 */
static bool hmac512_test(void)
{
	qsc_hmac512_state ctx;
	uint8_t msg[4097U];
	uint8_t key[258U];
	uint8_t out[64U];
	size_t i;
	size_t j;
	size_t len;
	size_t klen;
	size_t half;

	fixture(msg + 1U, sizeof(msg) - 1U, 29U, 7U);
	fixture(key + 1U, sizeof(key) - 1U, 13U, 11U);
	for (i = 0U; i < sizeof(hmac512_key_lengths) / sizeof(hmac512_key_lengths[0U]); ++i)
	{
		klen = hmac512_key_lengths[i];
		for (j = 0U; j < sizeof(sha_lengths) / sizeof(sha_lengths[0U]); ++j)
		{
			len = sha_lengths[j];
			qsc_hmac512_compute(out, msg + 1U, len, key + 1U, klen);
			if (!check_bytes(out, hmac512_expected[i][j], sizeof(out), "QSA-HMAC-FUNC-512-oneshot", i * 32U + j))
			{
				return false;
			}
			half = len / 2U;
			qsc_hmac512_initialize(&ctx, key + 1U, klen);
			qsc_hmac512_update(&ctx, msg + 1U, half);
			qsc_hmac512_update(&ctx, msg + 1U + half, len - half);
			qsc_hmac512_finalize(&ctx, out);
			if (!check_bytes(out, hmac512_expected[i][j], sizeof(out), "QSA-HMAC-FUNC-512-stream", i * 32U + j))
			{
				return false;
			}
			if (!check_fill(ctx.ipad, sizeof(ctx.ipad), 0U) || !check_fill(ctx.opad, sizeof(ctx.opad), 0U) || !check_fill(ctx.pstate.state, sizeof(ctx.pstate.state), 0U) || !check_fill(ctx.pstate.buffer, sizeof(ctx.pstate.buffer), 0U))
			{
				printf("[DETAIL] QSA-HMAC-FUNC-512 finalization erasure case %zu/%zu\n", i, j);
				return false;
			}
			qsc_hmac512_initialize(&ctx, key + 1U, klen);
			qsc_hmac512_dispose(&ctx);
			if (!check_fill(ctx.ipad, sizeof(ctx.ipad), 0U) || !check_fill(ctx.opad, sizeof(ctx.opad), 0U) || !check_fill(ctx.pstate.state, sizeof(ctx.pstate.state), 0U))
			{
				printf("[DETAIL] QSA-HMAC-FUNC-512 explicit disposal case %zu/%zu\n", i, j);
				return false;
			}
		}
	}

	return true;
}

/*! \brief Test HKDF-SHA-512 extract, expand and output-limit behavior.
 * \return True on independent agreement and untouched canaries.
 */
static bool hkdf512_test(void)
{
	uint8_t key[37U];
	uint8_t salt[129U];
	uint8_t info[41U];
	uint8_t prk[66U];
	uint8_t out[16323U];
	const size_t lengths[] = { 0U, 1U, 63U, 64U, 65U, 129U, 16319U, 16320U };
	const size_t salts[] = { 0U, 129U };
	size_t i;
	size_t j;
	size_t k;
	size_t len;
	size_t ilen;

	fixture(key, sizeof(key), 13U, 11U);
	fixture(salt, sizeof(salt), 17U, 5U);
	fixture(info, sizeof(info), 7U, 3U);
	for (i = 0U; i < 2U; ++i)
	{
		qsc_memutils_set_value(prk, sizeof(prk), 0xA5U);
		qsc_hkdf512_extract(prk + 1U, 64U, key, sizeof(key), i == 0U ? NULL : salt, salts[i]);
		if (!check_bytes(prk + 1U, hkdf512_prk[i], 64U, "QSA-HKDF-FUNC-512-extract", i) || prk[0U] != 0xA5U || prk[65U] != 0xA5U)
		{
			return false;
		}
		for (j = 0U; j < 2U; ++j)
		{
			ilen = j == 0U ? 0U : sizeof(info);
			for (k = 0U; k < sizeof(lengths) / sizeof(lengths[0U]); ++k)
			{
				len = lengths[k];
				qsc_memutils_set_value(out, sizeof(out), 0xA5U);
				qsc_hkdf512_expand(out + 1U, len, prk + 1U, 64U, j == 0U ? NULL : info, ilen);
				if (!check_bytes(out + 1U, hkdf512_okm[i][j], len, "QSA-HKDF-FUNC-512-expand", i * 32U + j * 16U + k) || out[0U] != 0xA5U || !check_fill(out + 1U + len, sizeof(out) - 1U - len, 0xA5U))
				{
					printf("[DETAIL] QSA-HKDF-FUNC-512 output boundary %zu\n", len);
					return false;
				}
			}
		}
	}

	qsc_memutils_set_value(out, sizeof(out), 0xA5U);
	qsc_hkdf512_expand(out + 1U, 16321U, prk + 1U, 64U, NULL, 0U);
	if (!check_fill(out, sizeof(out), 0xA5U))
	{
		printf("[DETAIL] QSA-HKDF-FUNC-512 oversized expand changed output\n");
		return false;
	}
	qsc_memutils_set_value(prk, sizeof(prk), 0xA5U);
	qsc_hkdf512_extract(prk + 1U, 63U, key, sizeof(key), NULL, 0U);
	if (!check_fill(prk, sizeof(prk), 0xA5U))
	{
		printf("[DETAIL] QSA-HKDF-FUNC-512 undersized extract changed output\n");
		return false;
	}
	return true;
}

/*! \brief Test PBKDF2 and PBMAC1 SHA-512 with independent public references.
 * \return True if derivation, authentication, rejection and lifecycle agree.
 */
static bool pbmac512_test(void)
{
	qsc_pbmac1_keyparams kp = { 0 };
	qsc_pbmac1_state ctx = { 0 };
	uint8_t password[37U];
	uint8_t salt[129U];
	uint8_t msg[257U];
	uint8_t key[66U];
	uint8_t mac[66U];
	const size_t lengths[] = { 1U, 64U, 64U };
	const uint64_t iterations[] = { 1U, 2U, 17U };
	size_t i;
	size_t j;
	size_t k;
	size_t len;

	fixture(password, sizeof(password), 13U, 11U);
	fixture(salt, sizeof(salt), 17U, 5U);
	fixture(msg, sizeof(msg), 29U, 7U);
	kp.hash = qsc_pbmac1_hash_sha512;
	if (qsc_pbmac1_mac_size(kp.hash) != 64U)
	{
		return false;
	}
	for (i = 0U; i < 2U; ++i)
	{
		kp.password = i == 0U ? NULL : password;
		kp.passwordlen = i == 0U ? 0U : sizeof(password);
		kp.salt = i == 0U ? NULL : salt;
		kp.saltlen = i == 0U ? 0U : sizeof(salt);
		for (j = 0U; j < 3U; ++j)
		{
			kp.iterations = iterations[j];
			for (k = 0U; k < 3U; ++k)
			{
				len = lengths[k];
				kp.keylen = k == 1U ? 0U : len;
				qsc_memutils_set_value(key, sizeof(key), 0xA5U);
				if (!qsc_pbmac1_derive_key(key + 1U, len, &kp) || !check_bytes(key + 1U, pbmac512_keys[i][j][k], len, "QSA-PBMAC1-FUNC-512-pbkdf2", i * 9U + j * 3U + k) || key[0U] != 0xA5U || !check_fill(key + 1U + len, sizeof(key) - 1U - len, 0xA5U))
				{
					printf("[DETAIL] QSA-PBMAC1-FUNC-512 derive case %zu/%zu/%zu\n", i, j, k);
					return false;
				}
				qsc_memutils_set_value(mac, sizeof(mac), 0xA5U);
				if (!qsc_pbmac1_compute(mac + 1U, &kp, msg, sizeof(msg)) || !check_bytes(mac + 1U, pbmac512_macs[i][j][k], 64U, "QSA-PBMAC1-FUNC-512-compute", i * 9U + j * 3U + k) || mac[0U] != 0xA5U || mac[65U] != 0xA5U)
				{
					return false;
				}
				if (!qsc_pbmac1_initialize(&ctx, &kp) || !qsc_pbmac1_update(&ctx, msg, 113U) || !qsc_pbmac1_update(&ctx, msg + 113U, sizeof(msg) - 113U) || !qsc_pbmac1_finalize(&ctx, mac + 1U) || !check_bytes(mac + 1U, pbmac512_macs[i][j][k], 64U, "QSA-PBMAC1-FUNC-512-stream", i * 9U + j * 3U + k))
				{
					return false;
				}
				if (ctx.initialized || !check_fill(&ctx.state, sizeof(ctx.state), 0U) || qsc_pbmac1_update(&ctx, msg, 1U) || qsc_pbmac1_finalize(&ctx, mac + 1U))
				{
					printf("[DETAIL] QSA-PBMAC1-FUNC-512 final state case %zu/%zu/%zu\n", i, j, k);
					return false;
				}
				if (!qsc_pbmac1_verify(mac + 1U, 64U, &kp, msg, sizeof(msg)) || qsc_pbmac1_verify(mac + 1U, 63U, &kp, msg, sizeof(msg)))
				{
					return false;
				}
				mac[1U] ^= 1U;
				if (qsc_pbmac1_verify(mac + 1U, 64U, &kp, msg, sizeof(msg)))
				{
					printf("[DETAIL] QSA-PBMAC1-FUNC-512 altered tag accepted\n");
					return false;
				}
			}
		}
	}
	kp.iterations = 0U;
	if (qsc_pbmac1_initialize(&ctx, &kp) || qsc_pbmac1_derive_key(key + 1U, 1U, &kp))
	{
		return false;
	}
	kp.iterations = QSC_PBMAC1_MAX_ITERATIONS + 1U;
	if (qsc_pbmac1_initialize(&ctx, &kp))
	{
		return false;
	}
	kp.iterations = 1U;
	kp.keylen = QSC_PBMAC1_MAX_KEY_SIZE + 1U;
	if (qsc_pbmac1_initialize(&ctx, &kp) || qsc_pbmac1_derive_key(key + 1U, QSC_PBMAC1_MAX_KEY_SIZE + 1U, &kp) || qsc_pbmac1_derive_key(key + 1U, 0U, &kp))
	{
		return false;
	}
	kp.hash = qsc_pbmac1_hash_none;
	if (qsc_pbmac1_mac_size(kp.hash) != 0U || qsc_pbmac1_initialize(&ctx, &kp))
	{
		return false;
	}
	qsc_pbmac1_dispose(&ctx);
	return true;
}


/*! \brief Test frozen RFC 4231 case 1 and RFC 5869 case 1.
 * \return True on exact published vector agreement.
 */
static bool standards_test(void)
{
	uint8_t key[22U];
	uint8_t salt[13U];
	uint8_t info[10U];
	uint8_t output[64U];
	uint8_t prk[32U];
	static const uint8_t message[] = { 0x48U, 0x69U, 0x20U, 0x54U, 0x68U, 0x65U, 0x72U, 0x65U };

	qsc_memutils_set_value(key, sizeof(key), 0x0BU);
	qsc_hmac256_compute(output, message, sizeof(message), key, 20U);
	if (!check_bytes(output, rfc4231_256, 32U, "QSA-SHA2-KAT-001", 0U))
	{
		return false;
	}
	qsc_hmac384_compute(output, message, sizeof(message), key, 20U);
	if (!check_bytes(output, rfc4231_384, 48U, "QSA-SHA2-KAT-001", 1U))
	{
		return false;
	}
	qsc_hmac512_compute(output, message, sizeof(message), key, 20U);
	if (!check_bytes(output, rfc4231_512, 64U, "QSA-SHA2-KAT-001", 2U))
	{
		return false;
	}
	fixture(salt, sizeof(salt), 1U, 0U);
	fixture(info, sizeof(info), 1U, 0xF0U);
	qsc_hkdf256_extract(prk, sizeof(prk), key, sizeof(key), salt, sizeof(salt));
	if (!check_bytes(prk, rfc5869_prk, sizeof(prk), "QSA-SHA2-KAT-001", 3U))
	{
		return false;
	}
	qsc_hkdf256_expand(output, 42U, prk, sizeof(prk), info, sizeof(info));
	return check_bytes(output, rfc5869_okm, 42U, "QSA-SHA2-KAT-001", 4U);
}

/*! \brief Execute each named test directly; no interactive wait.
 * \return Zero when all groups pass, nonzero otherwise.
 */
int main(void)
{
	size_t failed = 0U;

	printf("QSC QSA-02 SHA-2 family assurance\n");
	if (standards_test())
	{
		printf("[PASS] QSA-SHA2-KAT-001\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-KAT-001\n");
		++failed;
	}

	if (sha256_test())
	{
		printf("[PASS] QSA-SHA2-FUNC-256\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-FUNC-256\n");
		++failed;
	}

	if (hmac256_test())
	{
		printf("[PASS] QSA-HMAC-FUNC-256\n");
	}
	else
	{
		printf("[FAIL] QSA-HMAC-FUNC-256\n");
		++failed;
	}

	if (hkdf256_test())
	{
		printf("[PASS] QSA-HKDF-FUNC-256\n");
	}
	else
	{
		printf("[FAIL] QSA-HKDF-FUNC-256\n");
		++failed;
	}

	if (pbmac256_test())
	{
		printf("[PASS] QSA-PBMAC1-FUNC-256\n");
	}
	else
	{
		printf("[FAIL] QSA-PBMAC1-FUNC-256\n");
		++failed;
	}

	if (sha384_test())
	{
		printf("[PASS] QSA-SHA2-FUNC-384\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-FUNC-384\n");
		++failed;
	}

	if (hmac384_test())
	{
		printf("[PASS] QSA-HMAC-FUNC-384\n");
	}
	else
	{
		printf("[FAIL] QSA-HMAC-FUNC-384\n");
		++failed;
	}

	if (hkdf384_test())
	{
		printf("[PASS] QSA-HKDF-FUNC-384\n");
	}
	else
	{
		printf("[FAIL] QSA-HKDF-FUNC-384\n");
		++failed;
	}

	if (pbmac384_test())
	{
		printf("[PASS] QSA-PBMAC1-FUNC-384\n");
	}
	else
	{
		printf("[FAIL] QSA-PBMAC1-FUNC-384\n");
		++failed;
	}

	if (sha512_test())
	{
		printf("[PASS] QSA-SHA2-FUNC-512\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-FUNC-512\n");
		++failed;
	}

	if (hmac512_test())
	{
		printf("[PASS] QSA-HMAC-FUNC-512\n");
	}
	else
	{
		printf("[FAIL] QSA-HMAC-FUNC-512\n");
		++failed;
	}

	if (hkdf512_test())
	{
		printf("[PASS] QSA-HKDF-FUNC-512\n");
	}
	else
	{
		printf("[FAIL] QSA-HKDF-FUNC-512\n");
		++failed;
	}

	if (pbmac512_test())
	{
		printf("[PASS] QSA-PBMAC1-FUNC-512\n");
	}
	else
	{
		printf("[FAIL] QSA-PBMAC1-FUNC-512\n");
		++failed;
	}

	printf("Summary: %s; %zu failed of 13 named groups\n", failed == 0U ? "PASS" : "FAIL", failed);
	return failed == 0U ? 0 : 1;
}
