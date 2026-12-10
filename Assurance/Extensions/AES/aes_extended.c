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

/** \file aes_extended.c
 * \brief Extended AES family differential, boundary, and known-answer qualification.
 * \details Named tests run sequentially; independent state and fixture buffers.
 */
#include "aes.h"
#include "memutils.h"
#include <stdio.h>
#include <string.h>

/* The profile runner selects exactly one expected compile-time backend. */
#if defined(QSA_EXPECT_SCALAR) && (defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS))
#	error Unexpected accelerated backend in scalar profile
#endif
#if defined(QSA_EXPECT_AESNI) && (!defined(QSC_SYSTEM_AESNI_ENABLED) || !defined(QSC_SYSTEM_HAS_PCLMUL))
#	error AES-NI/PCLMUL profile did not enable the expected backend
#endif
#if defined(QSA_EXPECT_VAES256) && (!defined(QSC_SYSTEM_AESNI_ENABLED) || !defined(__AVX2__) || !defined(__VAES__) || !defined(__VPCLMULQDQ__) || defined(QSC_SYSTEM_HAS_VAES512))
#	error VAES-256 profile did not enable the expected backend
#endif
#if defined(QSA_EXPECT_VAES512) && (!defined(QSC_SYSTEM_HAS_VAES512) || !defined(__VPCLMULQDQ__))
#	error VAES-512 profile did not enable the expected backend
#endif
#if defined(QSA_EXPECT_ARM_AES) && !defined(QSC_SYSTEM_ARM_AES_ENABLED)
#	error ARM AES profile did not enable the expected backend
#endif
#if defined(QSA_EXPECT_HKDF) && !defined(QSC_HBA_HKDF_EXTENSION)
#	error HBA HKDF profile did not select HKDF
#endif
#if defined(QSA_EXPECT_HKDF) && defined(QSC_HBA_KMAC_EXTENSION)
#	error HBA HKDF profile unexpectedly selected KMAC
#endif

/** \brief Read a public little-endian fixture length from two bytes.
 * \param input: Borrowed two-byte record field.
 * \return Decoded public size.
 */
static size_t length_field(const uint8_t* input)
{
	return (size_t)input[0U] + ((size_t)input[1U] << 8U);
}

/** \brief Verify a sequence of fixed-size byte values.
 * \param input: Borrowed buffer of length bytes.
 * \param length: Number of bytes.
 * \param value: Required byte value.
 * \return True if every byte matches.
 */
static bool filled(const uint8_t* input, size_t length, uint8_t value)
{
	bool res = true;

	for (size_t i = 0U; i < length; ++i)
	{
		res = (input[i] == value) && res;
	}

	return res;
}

/** \brief Verify post-operation CTR counter advancement independently of QSC.
 * \param initial: Borrowed 16-byte starting counter.
 * \param actual: Borrowed 16-byte resulting counter.
 * \param length: Number of bytes processed by the transform.
 * \param bigendian: True for CTR-BE, false for CTR-LE.
 * \return True if the resulting counter matches whole-block advancement.
 */
static bool counter_test(const uint8_t* initial, const uint8_t* actual, size_t length, bool bigendian)
{
	uint8_t reference[16U];
	size_t blocks;

	qsc_memutils_copy(reference, initial, sizeof(reference));
	blocks = length / 16U + ((length % 16U) != 0U ? 1U : 0U);

	for (size_t i = 0U; i < blocks; ++i)
	{
		for (size_t j = 0U; j < sizeof(reference); ++j)
		{
			const size_t index = bigendian ? sizeof(reference) - 1U - j : j;
			reference[index] = (uint8_t)(reference[index] + 1U);

			if (reference[index] != 0U)
			{
				break;
			}
		}
	}

	return memcmp(reference, actual, sizeof(reference)) == 0;
}

/**
 * \brief Exercise one public fixture against a registered AES API.
 * \param mode: 0 ECB, 1 CBC block, 2 padded CBC, 3 CTR-BE, 4 CTR-LE, 5 GCM, 6 HBA.
 * \param key: Borrowed key buffer of klen bytes.
 * \param klen: Key size, 16 or 32 bytes.
 * \param nonce: Borrowed IV of nlen bytes.
 * \param nlen: IV length.
 * \param aad: Borrowed associated data of alen bytes.
 * \param alen: Associated-data length.
 * \param msg: Borrowed message of mlen bytes.
 * \param mlen: Message length.
 * \param expected: Borrowed independent ciphertext of olen bytes.
 * \param olen: Ciphertext length including any tag or padding.
 * \return True if encryption, decryption and applicable rejection checks pass.
 */
static bool check_case(unsigned int mode, const uint8_t* key, size_t klen, const uint8_t* nonce, size_t nlen, const uint8_t* aad, size_t alen, const uint8_t* msg, size_t mlen, const uint8_t* expected, size_t olen)
{
	qsc_aes_state ctx = { 0U };
	uint8_t iv[32U] = { 0U };
	uint8_t* enc = qsc_memutils_malloc(olen == 0U ? 1U : olen);
	uint8_t* dec = qsc_memutils_malloc(olen == 0U ? 1U : olen);
	const qsc_aes_cipher_type type = klen == 16U ? qsc_aes_cipher_128 : qsc_aes_cipher_256;
	qsc_aes_keyparams kp = { .key = key, .keylen = klen, .nonce = iv, .noncelen = nlen };
	bool res = enc != NULL && dec != NULL;
	size_t outlen = 0U;

	if (res)
	{
		qsc_memutils_copy(iv, nonce, nlen);

		if (mode <= 4U)
		{
			qsc_aes_initialize(&ctx, &kp, true, type);

			if (mode == 0U)
			{
				qsc_aes_ecb_encrypt_blocks(&ctx, enc, msg, mlen);
			}
			else if (mode == 1U)
			{
				for (size_t i = 0U; i < mlen; i += 16U)
				{
					qsc_aes_cbc_encrypt_block(&ctx, enc + i, msg + i);
				}
			}
			else if (mode == 2U)
			{
				qsc_aes_cbc_encrypt(&ctx, enc, msg, mlen);
			}
			else if (mode == 3U)
			{
				qsc_aes_ctrbe_transform(&ctx, enc, msg, mlen);
			}
			else
			{
				qsc_aes_ctrle_transform(&ctx, enc, msg, mlen);
			}

			res = memcmp(enc, expected, olen) == 0;

			if (mode == 3U || mode == 4U)
			{
				res = counter_test(nonce, iv, mlen, mode == 3U) && res;
			}

			qsc_aes_dispose(&ctx);
			res = filled((const uint8_t*)ctx.roundkeys, sizeof(ctx.roundkeys), 0U) && ctx.roundkeylen == 0U && ctx.nonce == NULL && res;
			qsc_memutils_copy(iv, nonce, nlen);
			qsc_aes_initialize(&ctx, &kp, mode >= 3U, type);

			if (mode == 0U)
			{
				qsc_aes_ecb_decrypt_blocks(&ctx, dec, enc, olen);
			}
			else if (mode == 1U)
			{
				for (size_t i = 0U; i < olen; i += 16U)
				{
					qsc_aes_cbc_decrypt_block(&ctx, dec + i, enc + i);
				}
			}
			else if (mode == 2U)
			{
				qsc_aes_cbc_decrypt(&ctx, dec, &outlen, enc, olen);
				res = outlen == mlen && res;
			}
			else if (mode == 3U)
			{
				qsc_aes_ctrbe_transform(&ctx, dec, enc, olen);
			}
			else
			{
				qsc_aes_ctrle_transform(&ctx, dec, enc, olen);
			}

			res = memcmp(dec, msg, mlen) == 0 && res;
			qsc_aes_dispose(&ctx);

			if (mode == 0U && mlen == 16U)
			{
				qsc_aes_initialize(&ctx, &kp, true, type);
				qsc_aes_ecb_encrypt_block(&ctx, enc, msg);
				res = memcmp(enc, expected, 16U) == 0 && res;
				qsc_aes_initialize(&ctx, &kp, false, type);
				qsc_aes_ecb_decrypt_block(&ctx, dec, enc);
				res = memcmp(dec, msg, 16U) == 0 && res;
				qsc_aes_dispose(&ctx);
			}
		}
		else if (mode == 5U && klen == 16U)
		{
			qsc_aes_gcm128_state gc = { 0U };

			qsc_aes_gcm128_initialize(&gc, &kp, true);
			qsc_aes_gcm128_set_associated(&gc, aad, alen);
			res = qsc_aes_gcm128_transform(&gc, enc, msg, mlen);
			res = memcmp(enc, expected, olen) == 0 && res;
			qsc_aes_gcm128_dispose(&gc);
			qsc_aes_gcm128_initialize(&gc, &kp, false);
			qsc_aes_gcm128_set_associated(&gc, aad, alen / 2U);
			qsc_aes_gcm128_set_associated(&gc, aad + alen / 2U, alen - alen / 2U);
			res = qsc_aes_gcm128_transform(&gc, dec, enc, mlen) && res;
			res = memcmp(dec, msg, mlen) == 0 && res;
			qsc_aes_gcm128_dispose(&gc);
			qsc_aes_gcm128_initialize(&gc, &kp, false);
			qsc_aes_gcm128_set_associated(&gc, aad, alen);
			enc[olen - 1U] ^= 1U;
			qsc_memutils_set_value(dec, olen, 0xA5U);
			res = !qsc_aes_gcm128_decrypt(&gc, dec, enc, olen) && res;
			res = filled(dec, mlen, 0U) && res;
			qsc_aes_gcm128_dispose(&gc);
		}
		else if (mode == 5U && klen == 32U)
		{
			qsc_aes_gcm256_state gc = { 0U };

			qsc_aes_gcm256_initialize(&gc, &kp, true);
			qsc_aes_gcm256_set_associated(&gc, aad, alen);
			res = qsc_aes_gcm256_transform(&gc, enc, msg, mlen);
			res = memcmp(enc, expected, olen) == 0 && res;
			qsc_aes_gcm256_dispose(&gc);
			qsc_aes_gcm256_initialize(&gc, &kp, false);
			qsc_aes_gcm256_set_associated(&gc, aad, alen / 2U);
			qsc_aes_gcm256_set_associated(&gc, aad + alen / 2U, alen - alen / 2U);
			res = qsc_aes_gcm256_transform(&gc, dec, enc, mlen) && res;
			res = memcmp(dec, msg, mlen) == 0 && res;
			qsc_aes_gcm256_dispose(&gc);
			qsc_aes_gcm256_initialize(&gc, &kp, false);
			qsc_aes_gcm256_set_associated(&gc, aad, alen);
			enc[olen - 1U] ^= 1U;
			qsc_memutils_set_value(dec, olen, 0xA5U);
			res = !qsc_aes_gcm256_decrypt(&gc, dec, enc, olen) && res;
			res = filled(dec, mlen, 0U) && res;
			qsc_aes_gcm256_dispose(&gc);
		}
		else if (mode == 6U)
		{
			qsc_aes_hba256_state hc = { 0U };

			qsc_aes_hba256_initialize(&hc, &kp, true);
			qsc_aes_hba256_set_associated(&hc, aad, alen);
			res = qsc_aes_hba256_transform(&hc, enc, msg, mlen);
			res = memcmp(enc, expected, olen) == 0 && res;
			qsc_aes_hba256_dispose(&hc);
			qsc_memutils_copy(iv, nonce, nlen);
			qsc_aes_hba256_initialize(&hc, &kp, false);
			qsc_aes_hba256_set_associated(&hc, aad, alen);
			res = qsc_aes_hba256_transform(&hc, dec, enc, mlen) && res;
			res = memcmp(dec, msg, mlen) == 0 && res;
			qsc_aes_hba256_dispose(&hc);
			qsc_memutils_copy(iv, nonce, nlen);
			qsc_aes_hba256_initialize(&hc, &kp, false);
			qsc_aes_hba256_set_associated(&hc, aad, alen);
			enc[olen - 1U] ^= 1U;
			qsc_memutils_set_value(dec, olen, 0xA5U);
			res = !qsc_aes_hba256_transform(&hc, dec, enc, mlen) && res;
			res = filled(dec, mlen, 0xA5U) && res;
			qsc_aes_hba256_dispose(&hc);
		}
		else
		{
			res = false;
		}
	}

	if (enc != NULL)
	{
		qsc_memutils_alloc_free(enc);
	}

	if (dec != NULL)
	{
		qsc_memutils_alloc_free(dec);
	}

	return res;
}

/**
 * \brief Read and qualify all records from one independent fixture file.
 * \param filename: Borrowed NUL-terminated fixture path.
 * \param mode: Registered API selector.
 * \param klen: Key length, 16 or 32 bytes.
 * \return True if every complete record passes and I/O succeeds.
 */
static bool vector_test(const char* filename, unsigned int mode, size_t klen)
{
	uint8_t header[8U];
	uint8_t key[32U];
	uint8_t iv[32U];
	uint8_t aad[256U];
	uint8_t msg[4096U];
	uint8_t expected[4128U];
	FILE* fp = fopen(filename, "rb");
	size_t count = 0U;
	bool res = fp != NULL;

	if (!res)
	{
		printf("Cannot open %s\n", filename);
	}

	while (res)
	{
		const size_t got = fread(header, 1U, sizeof(header), fp);

		if (got == 0U)
		{
			res = feof(fp) != 0 && ferror(fp) == 0;
			break;
		}

		if (got != sizeof(header))
		{
			res = false;
			break;
		}

		const size_t ml = length_field(header);
		const size_t nl = length_field(header + 2U);
		const size_t al = length_field(header + 4U);
		const size_t ol = length_field(header + 6U);

		if (ml > sizeof(msg) || nl > sizeof(iv) || al > sizeof(aad) || ol > sizeof(expected) ||
			fread(key, 1U, klen, fp) != klen || fread(iv, 1U, nl, fp) != nl ||
			fread(aad, 1U, al, fp) != al || fread(msg, 1U, ml, fp) != ml ||
			fread(expected, 1U, ol, fp) != ol)
		{
			res = false;
			break;
		}

		++count;
		res = check_case(mode, key, klen, iv, nl, aad, al, msg, ml, expected, ol);

		if (!res)
		{
			printf("Mismatch %s record=%zu message=%zu nonce=%zu aad=%zu output=%zu\n", filename, count, ml, nl, al, ol);
		}
	}

	if (fp != NULL && fclose(fp) != 0)
	{
		res = false;
	}

	printf("Records %s: %zu\n", filename, count);
	return res && count != 0U;
}

/** \brief Check every legal PKCS#7 padding count and public invalid fixtures.
 * \return True when all valid and invalid outcomes match the contract.
 */
static bool padding_test(void)
{
	uint8_t block[16U];
	bool res = true;

	for (size_t n = 1U; n <= sizeof(block); ++n)
	{
		qsc_memutils_set_value(block, sizeof(block), 0xA5U);
		qsc_pkcs7_add_padding(block, n);
		res = qsc_pkcs7_padding_length(block) == n && res;
	}

	qsc_memutils_clear(block, sizeof(block));
	res = qsc_pkcs7_padding_length(block) == 0U && res;
	qsc_memutils_set_value(block, sizeof(block), 17U);
	res = qsc_pkcs7_padding_length(block) == 0U && res;

	if (!res)
	{
		printf("PKCS#7 validation mismatch\n");
	}

	return res;
}

/** \brief Verify AES-128 ecb independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes128_ecb_test(void)
{
	return vector_test("ecb128.bin", 0U, 16U);
}

/** \brief Verify AES-128 cbcblock independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes128_cbcblock_test(void)
{
	return vector_test("cbcblock128.bin", 1U, 16U);
}

/** \brief Verify AES-128 cbc independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes128_cbc_test(void)
{
	return vector_test("cbc128.bin", 2U, 16U);
}

/** \brief Verify AES-128 ctrbe independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes128_ctrbe_test(void)
{
	return vector_test("ctrbe128.bin", 3U, 16U);
}

/** \brief Verify AES-128 ctrle independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes128_ctrle_test(void)
{
	return vector_test("ctrle128.bin", 4U, 16U);
}

/** \brief Verify AES-128 gcm independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes128_gcm_test(void)
{
	return vector_test("gcm128.bin", 5U, 16U);
}

/** \brief Verify AES-256 ecb independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes256_ecb_test(void)
{
	return vector_test("ecb256.bin", 0U, 32U);
}

/** \brief Verify AES-256 cbcblock independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes256_cbcblock_test(void)
{
	return vector_test("cbcblock256.bin", 1U, 32U);
}

/** \brief Verify AES-256 cbc independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes256_cbc_test(void)
{
	return vector_test("cbc256.bin", 2U, 32U);
}

/** \brief Verify AES-256 ctrbe independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes256_ctrbe_test(void)
{
	return vector_test("ctrbe256.bin", 3U, 32U);
}

/** \brief Verify AES-256 ctrle independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes256_ctrle_test(void)
{
	return vector_test("ctrle256.bin", 4U, 32U);
}

/** \brief Verify AES-256 gcm independent reference.
 * \return True on successful comparison of all records.
 */
static bool aes256_gcm_test(void)
{
	return vector_test("gcm256.bin", 5U, 32U);
}

/** \brief Verify retained HBA-256 CEX known-answer fixtures.
 * \return True when all reference and authentication checks pass.
 */
static bool hba_test(void)
{
	return vector_test("hba256.bin", 6U, 32U);
}

/** \brief Verify HBA associated-data limit and sticky rejection.
 * \return True when 256 bytes are accepted and excess AAD rejects the operation.
 */
static bool hba_aad_boundary_test(void)
{
	uint8_t key[32U] = { 0U };
	uint8_t nonce[16U] = { 0U };
	uint8_t aad[257U] = { 0U };
	uint8_t msg[17U] = { 0U };
	uint8_t output[49U];
	qsc_aes_hba256_state ctx = { 0U };
	qsc_aes_keyparams kp = { .key = key, .keylen = sizeof(key), .nonce = nonce, .noncelen = sizeof(nonce) };
	bool res;

	qsc_aes_hba256_initialize(&ctx, &kp, true);
	qsc_aes_hba256_set_associated(&ctx, aad, 256U);
	res = qsc_aes_hba256_transform(&ctx, output, msg, sizeof(msg));
	qsc_aes_hba256_dispose(&ctx);
	qsc_memutils_clear(nonce, sizeof(nonce));
	qsc_aes_hba256_initialize(&ctx, &kp, true);
	qsc_aes_hba256_set_associated(&ctx, aad, 256U);
	qsc_aes_hba256_set_associated(&ctx, aad + 256U, 1U);
	qsc_memutils_set_value(output, sizeof(output), 0xA5U);
	res = !qsc_aes_hba256_transform(&ctx, output, msg, sizeof(msg)) && res;
	res = filled(output, sizeof(output), 0xA5U) && res;
	qsc_aes_hba256_dispose(&ctx);

	if (!res)
	{
		printf("HBA AAD-limit or rejected-output mismatch\n");
	}

	return res;
}

/** \brief Verify GCM-256 truncated-tag rejection and output preservation.
 * \return True when every input shorter than a complete tag is rejected.
 */
static bool gcm_tag_boundary_test(void)
{
	uint8_t key[32U] = { 0U };
	uint8_t nonce[12U] = { 0U };
	uint8_t input[16U] = { 0U };
	uint8_t output[16U];
	qsc_aes_keyparams kp = { .key = key, .keylen = sizeof(key), .nonce = nonce, .noncelen = sizeof(nonce) };
	qsc_aes_gcm256_state ctx = { 0U };
	bool res = true;

	for (size_t n = 0U; n < QSC_GCM256_MAC_SIZE; ++n)
	{
		qsc_aes_gcm256_initialize(&ctx, &kp, false);
		qsc_memutils_set_value(output, sizeof(output), 0xA5U);
		res = !qsc_aes_gcm256_decrypt(&ctx, output, input, n) && res;
		res = filled(output, sizeof(output), 0xA5U) && res;
		qsc_aes_gcm256_dispose(&ctx);
	}

	if (!res)
	{
		printf("GCM truncated-tag rejection mismatch\n");
	}

	return res;
}

/** \brief Emit one named qualification outcome.
 * \param id: Borrowed stable identifier.
 * \param name: Borrowed descriptive name.
 * \param passed: Actual result.
 * \return The actual result.
 */
static bool report(const char* id, const char* name, bool passed)
{
	printf("[%s] %s %s\n", passed ? "PASS" : "FAIL", id, name);
	return passed;
}

/** \brief Run every test sequentially.
 * \return Zero on success, otherwise one.
 */
int main(void)
{
	bool res = true;
	printf("QRCS QSA-03B AES extended qualification\n");
	res = report("QSC-AES-FUNC-001", "AES-128 ecb independent reference", aes128_ecb_test()) && res;
	res = report("QSC-AES-FUNC-002", "AES-128 cbcblock independent reference", aes128_cbcblock_test()) && res;
	res = report("QSC-AES-FUNC-003", "AES-128 cbc independent reference", aes128_cbc_test()) && res;
	res = report("QSC-AES-FUNC-004", "AES-128 ctrbe independent reference", aes128_ctrbe_test()) && res;
	res = report("QSC-AES-FUNC-005", "AES-128 ctrle independent reference", aes128_ctrle_test()) && res;
	res = report("QSC-AES-FUNC-006", "AES-128 gcm independent reference", aes128_gcm_test()) && res;
	res = report("QSC-AES-FUNC-007", "AES-256 ecb independent reference", aes256_ecb_test()) && res;
	res = report("QSC-AES-FUNC-008", "AES-256 cbcblock independent reference", aes256_cbcblock_test()) && res;
	res = report("QSC-AES-FUNC-009", "AES-256 cbc independent reference", aes256_cbc_test()) && res;
	res = report("QSC-AES-FUNC-010", "AES-256 ctrbe independent reference", aes256_ctrbe_test()) && res;
	res = report("QSC-AES-FUNC-011", "AES-256 ctrle independent reference", aes256_ctrle_test()) && res;
	res = report("QSC-AES-FUNC-012", "AES-256 gcm independent reference", aes256_gcm_test()) && res;
	res = report("QSC-AES-FUNC-013", "HBA-256 reference and authentication", hba_test()) && res;
	res = report("QSC-AES-FUNC-014", "PKCS#7 valid and invalid padding", padding_test()) && res;
	res = report("QSC-AES-EXT-001", "HBA cumulative associated-data boundary", hba_aad_boundary_test()) && res;
	res = report("QSC-AES-EXT-002", "GCM truncated-tag boundary", gcm_tag_boundary_test()) && res;
	printf("Summary: %s\n", res ? "PASS" : "FAIL");
	return res ? 0 : 1;
}
