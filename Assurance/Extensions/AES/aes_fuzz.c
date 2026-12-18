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

/** \file aes_fuzz.c
 * \brief Bounded public-input roundtrip and authentication-rejection qualification.
 * \details The callback owns only stack-local state; no persistent keys or shared state.
 */
#include "aes.h"
#include "memutils.h"
#include <stdlib.h>
#include <string.h>

/** \brief Exercise GCM and HBA with a bounded public fixture.
 * \param data: Borrowed libFuzzer input of size bytes.
 * \param size: Input length in bytes.
 * \return Zero after a successful test or a skipped short fixture.
 * \remarks Aborts on a correctness discrepancy. Not an application API.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	uint8_t key[32U];
	uint8_t nonce[16U];
	uint8_t output[4128U];
	uint8_t decoded[4096U];
	size_t aadlen;
	size_t length;
	qsc_aes_keyparams kp = { 0U };
	qsc_aes_gcm256_state gc = { 0U };
	qsc_aes_hba256_state hc = { 0U };

	if (size < 50U || size > 4145U)
	{
		return 0;
	}

	qsc_memutils_copy(key, data, sizeof(key));
	qsc_memutils_copy(nonce, data + sizeof(key), sizeof(nonce));
	aadlen = (size_t)data[48U] % (size - 49U);
	length = size - 49U - aadlen;

	if (length > sizeof(decoded))
	{
		return 0;
	}

	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
	kp.noncelen = 12U;

	qsc_aes_gcm256_initialize(&gc, &kp, true);
	qsc_aes_gcm256_set_associated(&gc, data + 49U, aadlen);

	if (!qsc_aes_gcm256_transform(&gc, output, data + 49U + aadlen, length))
	{
		abort();
	}

	qsc_aes_gcm256_dispose(&gc);
	qsc_aes_gcm256_initialize(&gc, &kp, false);
	qsc_aes_gcm256_set_associated(&gc, data + 49U, aadlen);

	if (!qsc_aes_gcm256_transform(&gc, decoded, output, length) ||
		memcmp(decoded, data + 49U + aadlen, length) != 0)
	{
		abort();
	}

	qsc_aes_gcm256_dispose(&gc);
	qsc_aes_gcm256_initialize(&gc, &kp, false);
	qsc_aes_gcm256_set_associated(&gc, data + 49U, aadlen);
	output[length + QSC_GCM256_MAC_SIZE - 1U] ^= 1U;

	if (qsc_aes_gcm256_transform(&gc, decoded, output, length))
	{
		abort();
	}

	qsc_aes_gcm256_dispose(&gc);
	kp.noncelen = sizeof(nonce);
	qsc_memutils_copy(nonce, data + sizeof(key), sizeof(nonce));

	qsc_aes_hba256_initialize(&hc, &kp, true);
	qsc_aes_hba256_set_associated(&hc, data + 49U, aadlen);

	if (!qsc_aes_hba256_transform(&hc, output, data + 49U + aadlen, length))
	{
		abort();
	}

	qsc_aes_hba256_dispose(&hc);
	qsc_memutils_copy(nonce, data + sizeof(key), sizeof(nonce));
	qsc_aes_hba256_initialize(&hc, &kp, false);
	qsc_aes_hba256_set_associated(&hc, data + 49U, aadlen);

	if (!qsc_aes_hba256_transform(&hc, decoded, output, length) ||
		memcmp(decoded, data + 49U + aadlen, length) != 0)
	{
		abort();
	}

	qsc_aes_hba256_dispose(&hc);
	qsc_memutils_copy(nonce, data + sizeof(key), sizeof(nonce));
	qsc_aes_hba256_initialize(&hc, &kp, false);
	qsc_aes_hba256_set_associated(&hc, data + 49U, aadlen);
	output[length + QSC_HBA256_MAC_SIZE - 1U] ^= 1U;

	if (qsc_aes_hba256_transform(&hc, decoded, output, length))
	{
		abort();
	}

	qsc_aes_hba256_dispose(&hc);
	qsc_memutils_secure_erase(key, sizeof(key));
	return 0;
}
