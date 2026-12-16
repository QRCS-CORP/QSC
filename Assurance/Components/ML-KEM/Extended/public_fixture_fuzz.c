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
 * \brief Coverage-guided valid-fixture KEM regression.
 */
#include "kyber512.h"
#include "kyber768.h"
#include "kyber1024.h"
#include "kyber1280.h"
#include "intutils.h"
#include "memutils.h"
#include <stdlib.h>

/*! \brief Check one valid public deterministic fixture.
 * \param data Borrowed public input.
 * \param size Input length.
 * \return Zero after a successful test or an unsupported fixture size.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	uint8_t d[32U];
	uint8_t z[32U];
	uint8_t m[32U];
	uint8_t pk[QSC_KYBER1280_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER1280_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER1280_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t actual[32U];
	bool res;

	if (size != 97U)
	{
		return 0;
	}

	qsc_memutils_copy(d, data + 1U, sizeof(d));
	qsc_memutils_copy(z, data + 33U, sizeof(z));
	qsc_memutils_copy(m, data + 65U, sizeof(m));

	switch (data[0U] & 3U)
	{
		case 0U:
		{
			qsc_kyber512_generate_seeded_keypair(pk, sk, d, z);
			qsc_kyber512_seeded_encapsulate(ss, ct, pk, m);
			res = qsc_kyber512_decapsulate(actual, ct, sk);
			break;
		}
		case 1U:
		{
			qsc_kyber768_generate_seeded_keypair(pk, sk, d, z);
			qsc_kyber768_seeded_encapsulate(ss, ct, pk, m);
			res = qsc_kyber768_decapsulate(actual, ct, sk);
			break;
		}
		case 2U:
		{
			qsc_kyber1024_generate_seeded_keypair(pk, sk, d, z);
			qsc_kyber1024_seeded_encapsulate(ss, ct, pk, m);
			res = qsc_kyber1024_decapsulate(actual, ct, sk);
			break;
		}
		default:
		{
			qsc_kyber1280_generate_seeded_keypair(pk, sk, d, z);
			qsc_kyber1280_seeded_encapsulate(ss, ct, pk, m);
			res = qsc_kyber1280_decapsulate(actual, ct, sk);
			break;
		}
	}

	if (res == false || qsc_intutils_are_equal8(ss, actual, sizeof(ss)) == false)
	{
		abort();
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(actual, sizeof(actual));

	return 0;
}
