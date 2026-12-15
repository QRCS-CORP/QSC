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
 * \brief Bounded synthetic public-input streaming equivalence test.
 */
#include "qmac.h"
#include "memutils.h"
#include <stdlib.h>

/*! \brief LibFuzzer callback for public synthetic message and split lengths.
 * \param data: Borrowed readable size-byte fixture, not retained.
 * \param size: Public fixture length, bounded to 1024 bytes.
 * \return Zero on success; abort on a correctness invariant failure.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	uint8_t key[32U] = { 1U };
	uint8_t nonce[32U] = { 2U };
	uint8_t first[32U];
	uint8_t second[32U];
	qsc_qmac_keyparams kp = { 0U };
	qsc_qmac_state ctx = { 0U };
	size_t split;
	if (size == 0U || size > 1024U)
	{
		return 0;
	}
	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
	kp.noncelen = sizeof(nonce);
	/* Synthetic deterministic equivalence only; not operational tag generation. */
	qsc_qmac_compute(first, &kp, data, size);
	qsc_qmac_initialize(&ctx, &kp);
	split = (size_t)data[0U] % size;
	if (split != 0U)
	{
		qsc_qmac_update(&ctx, data, split);
	}
	qsc_qmac_update(&ctx, data + split, size - split);
	qsc_qmac_finalize(&ctx, second);
	if (ctx.initialized || !qsc_memutils_are_equal(first, second, sizeof(first)))
	{
		abort();
	}
	return 0;
}
