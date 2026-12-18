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

/** \file aes_ct.c
 * \brief Relational binary verification entry points for AES.
 * \details Fixed public lengths and disjoint buffers; key, message and customization
 * bytes are symbolic secret data.
 */
#include "aes.h"

#if defined(QSC_SYSTEM_AVX_INTRINSICS) || defined(QSC_SYSTEM_ARM_INTRINSICS) || defined(QSC_SYSTEM_AESNI_ENABLED) || defined(QSC_KECCAK_UNROLLED_PERMUTATION)
#	error Unexpected scalar configuration
#endif

#include <stdlib.h>

/** \brief Symbolic input bytes for all selected fixed-length fields. */
uint8_t qsa_input[112U] = { 0U };
/** \brief Separate writable output storage. */
uint8_t qsa_output[128U] = { 0U };
/** \brief Observable sink for qualification controls. */
volatile uint64_t qsa_sink;

/** \brief Named analysis halt point; never returns. */
__attribute__((noinline, noreturn)) void qsa_ct_done(void)
{
	exit(0);
}

/** \brief Deliberately secret-dependent control-flow qualification control. */
void qsa_ct_positive(void)
{
	if ((qsa_input[0U] & 1U) != 0U)
	{
		qsa_sink = 1U;
		qsa_sink = 2U;
	}
	else
	{
		qsa_sink = 3U;
	}

	qsa_ct_done();
}

/** \brief Fixed control-flow and addressing qualification control. */
void qsa_ct_negative(void)
{
	qsa_sink = qsa_input[0U] ^ qsa_input[1U];
	qsa_ct_done();
}



/** \brief Verify AES128 key expansion and encrypt block with symbolic public-fixture data classes. */
void qsa_ct_enc128(void)
{
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = qsa_input, .keylen = 16U, .nonce = iv, .noncelen = 16U };
	qsc_aes_state ctx = { 0U };

	qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_128);
	qsc_aes_ecb_encrypt_block(&ctx, qsa_output, qsa_input + 32U);
	qsc_aes_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Verify AES256 key expansion and encrypt block with symbolic public-fixture data classes. */
void qsa_ct_enc256(void)
{
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = qsa_input, .keylen = 32U, .nonce = iv, .noncelen = 16U };
	qsc_aes_state ctx = { 0U };

	qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_256);
	qsc_aes_ecb_encrypt_block(&ctx, qsa_output, qsa_input + 32U);
	qsc_aes_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Verify AES256 key expansion and decrypt block with symbolic public-fixture data classes. */
void qsa_ct_dec256(void)
{
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = qsa_input, .keylen = 32U, .nonce = iv, .noncelen = 16U };
	qsc_aes_state ctx = { 0U };

	qsc_aes_initialize(&ctx, &kp, false, qsc_aes_cipher_256);
	qsc_aes_ecb_decrypt_block(&ctx, qsa_output, qsa_input + 32U);
	qsc_aes_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Verify AES256 four-block bitsliced encryption with symbolic public-fixture data classes. */
void qsa_ct_bulk256(void)
{
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = qsa_input, .keylen = 32U, .nonce = iv, .noncelen = 16U };
	qsc_aes_state ctx = { 0U };

	qsc_aes_initialize(&ctx, &kp, true, qsc_aes_cipher_256);
	qsc_aes_ecb_encrypt_blocks(&ctx, qsa_output, qsa_input + 32U, 64U);
	qsc_aes_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Verify AES256 GCM encryption and GHASH with symbolic public-fixture data classes. */
void qsa_ct_gcm256(void)
{
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = qsa_input, .keylen = 32U, .nonce = iv, .noncelen = 12U };
	qsc_aes_gcm256_state ctx = { 0U };

	qsc_aes_gcm256_initialize(&ctx, &kp, true);
	qsc_aes_gcm256_set_associated(&ctx, qsa_input + 96U, 7U);
	qsc_aes_gcm256_encrypt(&ctx, qsa_output, qsa_input + 32U, 17U);
	qsc_aes_gcm256_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Verify HBA256 KMAC-mode encryption with symbolic public-fixture data classes. */
void qsa_ct_hba256(void)
{
	uint8_t iv[16U] = { 0U };
	qsc_aes_keyparams kp = { .key = qsa_input, .keylen = 32U, .nonce = iv, .noncelen = 16U };
	qsc_aes_hba256_state ctx = { 0U };

	qsc_aes_hba256_initialize(&ctx, &kp, true);
	qsc_aes_hba256_set_associated(&ctx, qsa_input + 96U, 7U);
	(void)qsc_aes_hba256_transform(&ctx, qsa_output, qsa_input + 32U, 17U);
	qsc_aes_hba256_dispose(&ctx);
	qsa_ct_done();
}

/** \brief Verify fixed-work PKCS#7 padding inspection; result is observable. */
void qsa_ct_padding(void)
{
	qsa_sink = qsc_pkcs7_padding_length(qsa_input);
	qsa_ct_done();
}

/** \brief Native entry point; named entries are selected by BINSEC.
 * \return Zero upon normal completion.
 */
int main(void)
{
	qsa_ct_enc128();
	return 0;
}
