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

/** \file rcs_fuzz.c
 * \brief Bounded public-input functional qualification.
 */
#include "rcs.h"
#include "memutils.h"
#include <stdlib.h>
#include <string.h>

/** \brief Qualify round trips and nonce bookkeeping over public fixtures.
 * \param data: Borrowed input of size bytes.
 * \param size: Public fixture size, bounded by the runner.
 * \return Zero on success or short input. Aborts on disagreement.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	uint8_t key[64U];
	uint8_t nonce[32U] = { 0U };
	uint8_t enc[1088U];
	uint8_t dec[1024U];
	uint8_t stored[32U];
	qsc_rcs_state es = { 0U };
	qsc_rcs_state ds = { 0U };
	qsc_rcs_keyparams kp = { 0U };
	size_t keylen;
	size_t aadlen;
	size_t length;
	size_t blocks;
	bool res;

	if (size < 66U || size > 1090U)
	{
		return 0;
	}

	keylen = (data[0U] & 1U) != 0U ? 64U : 32U;
	aadlen = (size_t)data[65U] % (size - 65U);
	length = size - 66U - aadlen;
	blocks = length / 32U + (length % 32U != 0U ? 1U : 0U);
	qsc_memutils_copy(key, data + 1U, keylen);
	kp.key = key;
	kp.keylen = keylen;
	kp.nonce = nonce;
	qsc_rcs_initialize(&es, &kp, true);
	qsc_rcs_set_associated(&es, data + 66U, aadlen);
	res = qsc_rcs_transform(&es, enc, data + 66U + aadlen, length);
	qsc_rcs_store_nonce(&es, stored);
	res = res && stored[0U] == (uint8_t)blocks;
	qsc_rcs_initialize(&ds, &kp, false);
	qsc_rcs_set_associated(&ds, data + 66U, aadlen);
	res = qsc_rcs_transform(&ds, dec, enc, length) && res;
	res = res && memcmp(dec, data + 66U + aadlen, length) == 0;
	qsc_rcs_dispose(&ds);
	qsc_rcs_dispose(&es);
	qsc_memutils_secure_erase(key, sizeof(key));

	if (!res)
	{
		abort();
	}

	return 0;
}
