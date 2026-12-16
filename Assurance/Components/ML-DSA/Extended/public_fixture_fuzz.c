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

/*! \file public_fixture_fuzz.c
 * \brief Instrumented public-message signing and verification fixtures.
 */
#include "dilithium.h"
#include "intutils.h"
#include "memutils.h"
#include <stdlib.h>

/*! \brief Execute an isolated public synthetic fixture.
 * \param data Borrowed input buffer.
 * \param size Input length.
 * \return Zero for processed or out-of-scope input; abort on a correctness failure.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	uint8_t seed[32U] = { 0U };
	uint8_t pk[QSC_DILITHIUM87_PUBLICKEY_SIZE];
	uint8_t sk[QSC_DILITHIUM87_PRIVATEKEY_SIZE];
	uint8_t sm[QSC_DILITHIUM87_SIGNATURE_SIZE + 128U];
	uint8_t output[128U];
	size_t smlen;
	size_t outlen;
	size_t msglen;
	bool res;

	if (size < 1U || size > 129U)
	{
		return 0;
	}

	msglen = size - 1U;
	seed[0U] = data[0U];
	smlen = 0U;

	switch (data[0U] % 3U)
	{
		case 0U:
		{
			qsc_dilithium44_seeded_generate_keypair(pk, sk, seed);
			res = qsc_dilithium44_sign(sm, &smlen, data + 1U, msglen, sk, NULL);

			if (res == true && smlen == QSC_DILITHIUM44_SIGNATURE_SIZE + msglen)
			{
				res = qsc_dilithium44_verify(output, &outlen, sm, smlen, pk);
				res = res && outlen == msglen && (msglen == 0U || qsc_intutils_are_equal8(output, data + 1U, msglen));
				sm[0U] ^= 1U;
				res = !qsc_dilithium44_verify(output, &outlen, sm, smlen, pk) && outlen == 0U && res;
			}
			else
			{
				res = false;
			}

			break;
		}
		case 1U:
		{
			qsc_dilithium65_seeded_generate_keypair(pk, sk, seed);
			res = qsc_dilithium65_sign(sm, &smlen, data + 1U, msglen, sk, NULL);

			if (res == true && smlen == QSC_DILITHIUM65_SIGNATURE_SIZE + msglen)
			{
				res = qsc_dilithium65_verify(output, &outlen, sm, smlen, pk);
				res = res && outlen == msglen && (msglen == 0U || qsc_intutils_are_equal8(output, data + 1U, msglen));
				sm[0U] ^= 1U;
				res = !qsc_dilithium65_verify(output, &outlen, sm, smlen, pk) && outlen == 0U && res;
			}
			else
			{
				res = false;
			}

			break;
		}
		default:
		{
			qsc_dilithium87_seeded_generate_keypair(pk, sk, seed);
			res = qsc_dilithium87_sign(sm, &smlen, data + 1U, msglen, sk, NULL);

			if (res == true && smlen == QSC_DILITHIUM87_SIGNATURE_SIZE + msglen)
			{
				res = qsc_dilithium87_verify(output, &outlen, sm, smlen, pk);
				res = res && outlen == msglen && (msglen == 0U || qsc_intutils_are_equal8(output, data + 1U, msglen));
				sm[0U] ^= 1U;
				res = !qsc_dilithium87_verify(output, &outlen, sm, smlen, pk) && outlen == 0U && res;
			}
			else
			{
				res = false;
			}

			break;
		}
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));

	if (res == false)
	{
		abort();
	}

	return 0;
}
