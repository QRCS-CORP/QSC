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

/*! \file fuzz.c
 * \brief Local synthetic AEAD round-trip qualification with bounded input sizes.
 * \details LibFuzzer callback; no network access or production key material.
 */
#include "chacha.h"
#include "memutils.h"
#include <stdlib.h>

/*! \brief Exercise valid record processing using exact-sized owned allocations.
 * \param data: Borrowed public fixture input, size readable bytes.
 * \param size: Fixture byte count; at most 8320 bytes processed.
 * \return Zero after a completed iteration; abort on a correctness failure.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	uint8_t key[32U] = { 0U };
	uint8_t nonce[12U] = { 0U };
	uint8_t empty = 0U;
	uint8_t* record;
	uint8_t* plain;
	qsc_chacha_keyparams kp = { key, sizeof(key), nonce };
	qsc_chacha_poly1305_state ctx;
	bool res;

	if (size > 8320U)
	{
		return 0;
	}
	record = (uint8_t*)qsc_memutils_malloc(size + 16U);
	plain = size == 0U ? &empty : (uint8_t*)qsc_memutils_malloc(size);
	if (record == NULL || plain == NULL)
	{
		if (record != NULL)
		{
			qsc_memutils_alloc_free(record);
		}
		if (size != 0U && plain != NULL)
		{
			qsc_memutils_alloc_free(plain);
		}
		abort();
	}
	qsc_chacha_poly1305_initialize(&ctx, &kp);
	res = qsc_chacha_poly1305_encrypt_checked(&ctx, record, data, size);
	qsc_chacha_poly1305_dispose(&ctx);
	qsc_chacha_poly1305_initialize(&ctx, &kp);
	res = res && qsc_chacha_poly1305_decrypt(&ctx, plain, record, size + 16U);
	res = res && (size == 0U || qsc_memutils_are_equal(plain, data, size));
	qsc_chacha_poly1305_dispose(&ctx);
	qsc_memutils_alloc_free(record);
	if (size != 0U)
	{
		qsc_memutils_alloc_free(plain);
	}
	if (!res)
	{
		abort();
	}
	return 0;
}
