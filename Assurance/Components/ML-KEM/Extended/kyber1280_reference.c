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

/*! \file kyber1280_reference.c
 * \brief Compare the parameter-qualified extension with public independent fixtures.
 * \details All fixture data is public. The binary file contains fixed-size
 * fields in the order d, z, m, public key, private key, ciphertext, shared secret.
 */
#include "kyber1280.h"
#include "intutils.h"
#include "memutils.h"
#include <stdio.h>

/*! \brief Read one exact-length field from a trusted fixture.
 * \param stream Borrowed readable stream.
 * \param output Writable buffer of length bytes.
 * \param length Expected field size.
 * \return True on an exact read.
 */
static bool read_field(FILE* stream, uint8_t* output, size_t length)
{
	return fread(output, 1U, length, stream) == length;
}

/*! \brief Compare 16 independent deterministic reference cases.
 * \return True when all outputs match and the fixture is consumed exactly.
 * \note Serial execution. Owns the fixture stream and all temporary buffers.
 */
static bool reference_test(void)
{
	uint8_t d[32U];
	uint8_t z[32U];
	uint8_t m[32U];
	uint8_t pk[QSC_KYBER1280_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER1280_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER1280_CIPHERTEXT_SIZE];
	uint8_t ss[QSC_KYBER1280_SHAREDSECRET_SIZE];
	uint8_t actual[QSC_KYBER1280_SHAREDSECRET_SIZE];
	uint8_t epk[QSC_KYBER1280_PUBLICKEY_SIZE];
	uint8_t esk[QSC_KYBER1280_PRIVATEKEY_SIZE];
	uint8_t ect[QSC_KYBER1280_CIPHERTEXT_SIZE];
	uint8_t ess[QSC_KYBER1280_SHAREDSECRET_SIZE];
	FILE* stream;
	bool res;

	stream = fopen("kyber1280-reference.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 16U && res; ++i)
		{
			res = read_field(stream, d, sizeof(d)) && read_field(stream, z, sizeof(z)) && read_field(stream, m, sizeof(m));
			res = res && read_field(stream, epk, sizeof(epk)) && read_field(stream, esk, sizeof(esk));
			res = res && read_field(stream, ect, sizeof(ect)) && read_field(stream, ess, sizeof(ess));

			if (res == true)
			{
				qsc_kyber1280_generate_seeded_keypair(pk, sk, d, z);
				res = qsc_intutils_are_equal8(pk, epk, sizeof(pk)) && qsc_intutils_are_equal8(sk, esk, sizeof(sk));
				qsc_kyber1280_seeded_encapsulate(ss, ct, epk, m);
				res = qsc_intutils_are_equal8(ct, ect, sizeof(ct)) && qsc_intutils_are_equal8(ss, ess, sizeof(ss)) && res;
				res = qsc_kyber1280_decapsulate(actual, ect, esk) && res;
				res = qsc_intutils_are_equal8(actual, ess, sizeof(actual)) && res;
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-1280-REF-001: case %zu\n", i + 1U);
			}
		}

		res = res && fgetc(stream) == EOF && feof(stream) != 0 && ferror(stream) == 0;
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(esk, sizeof(esk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(actual, sizeof(actual));
	qsc_memutils_secure_erase(ess, sizeof(ess));

	return res;
}

/*! \brief Execute the named independent-reference group.
 * \return Zero on success; one on failure.
 */
int main(void)
{
	bool res;

	puts("QRCS QSA-07A Kyber-1280 independent public-fixture comparison");
	res = reference_test();
	printf("%s QSA-MLKEM-1280-REF-001 16\n", res ? "PASS" : "FAIL");
	printf("SUMMARY %u failed\n", res ? 0U : 1U);

	return res ? 0 : 1;
}
