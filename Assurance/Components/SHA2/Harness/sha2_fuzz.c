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

/*! \file sha2_fuzz.c
 * \brief Bounded public-fixture PBMAC1 and HKDF API fuzzing.
 */
#include "sha2.h"
#include "pbmac1.h"
#include "memutils.h"
#include <stdlib.h>

/*! \brief Compare test bytes independently of the implementation under test.
 * \param a: First readable buffer.
 * \param b: Second readable buffer.
 * \param length: Byte extent of both buffers.
 * \return True if equal.
 */
static bool same(const uint8_t* a, const uint8_t* b, size_t length)
{
	size_t i;

	for (i = 0U; i < length; ++i)
	{
		if (a[i] != b[i])
		{
			return false;
		}
	}
	return true;
}

/*! \brief Exercise the actual PBMAC1 API and independent streaming partition.
 * \param data: Fuzzer-owned public input.
 * \param size: Extent of data; bounded by the runner.
 * \return Zero to continue; aborts on an invariant violation.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	qsc_pbmac1_keyparams kp = { 0 };
	qsc_pbmac1_state ctx = { 0 };
	uint8_t a[66U];
	uint8_t b[66U];
	uint8_t key[66U];
	size_t plen;
	size_t slen;
	size_t mlen;
	size_t taglen;
	size_t split;
	const uint8_t* message;

	if (size < 5U)
	{
		return 0;
	}

	plen = (size_t)data[0U] % (size - 4U);
	slen = (size_t)data[1U] % (size - 4U - plen);
	mlen = size - 4U - plen - slen;
	message = data + 4U + plen + slen;
	split = mlen / 2U;
	kp.password = data + 4U;
	kp.passwordlen = plen;
	kp.salt = data + 4U + plen;
	kp.saltlen = slen;
	kp.iterations = (uint64_t)(data[2U] % 4U) + 1U;
	kp.hash = (qsc_pbmac1_hash_type)((data[3U] % 3U) + 1U);
	kp.keylen = (size_t)(data[2U] % 65U);
	taglen = qsc_pbmac1_mac_size(kp.hash);

	qsc_memutils_set_value(a, sizeof(a), 0xA5U);
	qsc_memutils_set_value(b, sizeof(b), 0xA5U);
	qsc_memutils_set_value(key, sizeof(key), 0xA5U);
	if (!qsc_pbmac1_derive_key(key + 1U, 64U, &kp) || key[0U] != 0xA5U || key[65U] != 0xA5U)
	{
		abort();
	}
	if (!qsc_pbmac1_compute(a + 1U, &kp, message, mlen) ||
		!qsc_pbmac1_initialize(&ctx, &kp) ||
		!qsc_pbmac1_update(&ctx, message, split) ||
		!qsc_pbmac1_update(&ctx, message + split, mlen - split) ||
		!qsc_pbmac1_finalize(&ctx, b + 1U) ||
		!same(a, b, sizeof(a)) || a[0U] != 0xA5U || a[taglen + 1U] != 0xA5U ||
		!qsc_pbmac1_verify(a + 1U, taglen, &kp, message, mlen))
	{
		abort();
	}
	a[1U] ^= 1U;
	if (qsc_pbmac1_verify(a + 1U, taglen, &kp, message, mlen) ||
		qsc_pbmac1_verify(b + 1U, taglen - 1U, &kp, message, mlen))
	{
		abort();
	}

	/* Derivation prefix property at fixed public lengths. */
	qsc_hkdf256_extract(key + 1U, 32U, kp.password, plen, kp.salt, slen);
	qsc_hkdf256_expand(a + 1U, 32U, key + 1U, 32U, message, mlen);
	qsc_hkdf256_expand(b + 1U, 64U, key + 1U, 32U, message, mlen);
	if (!same(a + 1U, b + 1U, 32U))
	{
		abort();
	}
	return 0;
}
