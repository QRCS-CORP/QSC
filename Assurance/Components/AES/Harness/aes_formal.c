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

/** \file aes_formal.c
 * \brief CBMC bounds, arithmetic and state contracts for AES.
 * \details Independent entry points, exact-sized valid buffers, arbitrary input bytes.
 */
#include "aes.h"

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected scalar configuration
#endif

/** \brief Positive control for counterexample detection. */
void qsa_cbmc_positive(void)
{
	uint64_t value;

	__CPROVER_havoc_object(&value);
	__CPROVER_assert(value == 0U, "positive control must fail");
}

/** \brief Negative control for valid property verification. */
void qsa_cbmc_negative(void)
{
	uint64_t value;

	__CPROVER_havoc_object(&value);
	__CPROVER_assert((value ^ value) == 0U, "negative control identity");
}




/** \brief Check AES128 key expansion and encrypt block; fixed public lengths and arbitrary fixture bytes. */
void qsa_cbmc_enc128(void)
{
	uint8_t input[112U];
	uint8_t output[128U];

	__CPROVER_havoc_object(&input);
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = input, .keylen = 16U, .nonce = iv, .noncelen = 16U };
	qsc_aes_state ctx = { 0U };

	qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_128);
	qsc_aes_ecb_encrypt_block(&ctx, output, input + 32U);
	qsc_aes_dispose(&ctx);
	__CPROVER_assert(ctx.roundkeylen == 0U, "disposed key length cleared");
	__CPROVER_assert(ctx.nonce == NULL, "disposed nonce cleared");
}

/** \brief Check AES256 key expansion and encrypt block; fixed public lengths and arbitrary fixture bytes. */
void qsa_cbmc_enc256(void)
{
	uint8_t input[112U];
	uint8_t output[128U];

	__CPROVER_havoc_object(&input);
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = input, .keylen = 32U, .nonce = iv, .noncelen = 16U };
	qsc_aes_state ctx = { 0U };

	qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_256);
	qsc_aes_ecb_encrypt_block(&ctx, output, input + 32U);
	qsc_aes_dispose(&ctx);
	__CPROVER_assert(ctx.roundkeylen == 0U, "disposed key length cleared");
	__CPROVER_assert(ctx.nonce == NULL, "disposed nonce cleared");
}

/** \brief Check AES256 CTR-LE bulk and partial block; fixed public lengths and arbitrary fixture bytes. */
void qsa_cbmc_ctr256(void)
{
	uint8_t input[112U];
	uint8_t output[128U];

	__CPROVER_havoc_object(&input);
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = input, .keylen = 32U, .nonce = iv, .noncelen = 16U };
	qsc_aes_state ctx = { 0U };

	qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_256);
	qsc_aes_ctrle_transform(&ctx, output, input + 32U, 65U);
	qsc_aes_dispose(&ctx);
	__CPROVER_assert(ctx.roundkeylen == 0U, "disposed key length cleared");
	__CPROVER_assert(ctx.nonce == NULL, "disposed nonce cleared");
}

/** \brief Check AES256 CBC padded encryption; fixed public lengths and arbitrary fixture bytes. */
void qsa_cbmc_cbc256(void)
{
	uint8_t input[112U];
	uint8_t output[128U];

	__CPROVER_havoc_object(&input);
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = input, .keylen = 32U, .nonce = iv, .noncelen = 16U };
	qsc_aes_state ctx = { 0U };

	qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_256);
	qsc_aes_cbc_encrypt(&ctx, output, input + 32U, 17U);
	qsc_aes_dispose(&ctx);
	__CPROVER_assert(ctx.roundkeylen == 0U, "disposed key length cleared");
	__CPROVER_assert(ctx.nonce == NULL, "disposed nonce cleared");
}

/** \brief Check AES256 GCM encryption and GHASH; fixed public lengths and arbitrary fixture bytes. */
void qsa_cbmc_gcm256(void)
{
	uint8_t input[112U];
	uint8_t output[128U];

	__CPROVER_havoc_object(&input);
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = input, .keylen = 32U, .nonce = iv, .noncelen = 12U };
	qsc_aes_gcm256_state ctx = { 0U };

	qsc_aes_gcm256_initialize(&ctx, &kp, true);
	qsc_aes_gcm256_set_associated(&ctx, input + 96U, 7U);
	qsc_aes_gcm256_encrypt(&ctx, output, input + 32U, 17U);
	qsc_aes_gcm256_dispose(&ctx);
}

/** \brief Check HBA256 KMAC-mode encryption; fixed public lengths and arbitrary fixture bytes. */
void qsa_cbmc_hba256(void)
{
	uint8_t input[112U];
	uint8_t output[128U];

	__CPROVER_havoc_object(&input);
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = input, .keylen = 32U, .nonce = iv, .noncelen = 16U };
	qsc_aes_hba256_state ctx = { 0U };

	qsc_aes_hba256_initialize(&ctx, &kp, true);
	qsc_aes_hba256_set_associated(&ctx, input + 96U, 7U);
	(void)qsc_aes_hba256_transform(&ctx, output, input + 32U, 17U);
	qsc_aes_hba256_dispose(&ctx);
}

/** \brief Check the valid-result range of PKCS#7 padding inspection. */
void qsa_cbmc_padding(void)
{
	uint8_t block[16U];

	__CPROVER_havoc_object(&block);
	const size_t n = qsc_pkcs7_padding_length(block);
	__CPROVER_assert(n <= sizeof(block), "padding result bounded");
}
