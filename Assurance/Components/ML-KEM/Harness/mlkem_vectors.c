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

/*! \file mlkem_vectors.c
 * \brief QSA-07A deterministic public-vector and round-trip qualification.
 * \details All input files are public, source-pinned qualification fixtures.
 * No production keys or secrets are collected. Run serially in an isolated
 * fixture directory. Each selected group is called directly.
 */
#include "kyber.h"
#include "kyber512.h"
#include "kyber768.h"
#include "kyber1024.h"
#include "kyber1280.h"
#include "memutils.h"
#include "intutils.h"
#include <stdio.h>
#include <time.h>

/*! \brief In selected-only builds, map each selected test to the corresponding native API. */
#if defined(QSA_SELECTED_512)
#undef QSC_KYBER512_PUBLICKEY_SIZE
/*! \brief Map the selected profile's publickey size to the native selected interface. */
#define QSC_KYBER512_PUBLICKEY_SIZE QSC_KYBER_PUBLICKEY_SIZE
#undef QSC_KYBER512_PRIVATEKEY_SIZE
/*! \brief Map the selected profile's privatekey size to the native selected interface. */
#define QSC_KYBER512_PRIVATEKEY_SIZE QSC_KYBER_PRIVATEKEY_SIZE
#undef QSC_KYBER512_CIPHERTEXT_SIZE
/*! \brief Map the selected profile's ciphertext size to the native selected interface. */
#define QSC_KYBER512_CIPHERTEXT_SIZE QSC_KYBER_CIPHERTEXT_SIZE
/*! \brief Map the selected profile's generate seeded keypair to the native selected interface. */
#define qsc_kyber512_generate_seeded_keypair qsc_kyber_generate_seeded_keypair
/*! \brief Map the selected profile's seeded encapsulate to the native selected interface. */
#define qsc_kyber512_seeded_encapsulate qsc_kyber_seeded_encapsulate
/*! \brief Map the selected profile's encapsulate to the native selected interface. */
#define qsc_kyber512_encapsulate qsc_kyber_encapsulate
/*! \brief Map the selected profile's decapsulate to the native selected interface. */
#define qsc_kyber512_decapsulate qsc_kyber_decapsulate
#endif
#if defined(QSA_SELECTED_768)
#undef QSC_KYBER768_PUBLICKEY_SIZE
/*! \brief Map the selected profile's publickey size to the native selected interface. */
#define QSC_KYBER768_PUBLICKEY_SIZE QSC_KYBER_PUBLICKEY_SIZE
#undef QSC_KYBER768_PRIVATEKEY_SIZE
/*! \brief Map the selected profile's privatekey size to the native selected interface. */
#define QSC_KYBER768_PRIVATEKEY_SIZE QSC_KYBER_PRIVATEKEY_SIZE
#undef QSC_KYBER768_CIPHERTEXT_SIZE
/*! \brief Map the selected profile's ciphertext size to the native selected interface. */
#define QSC_KYBER768_CIPHERTEXT_SIZE QSC_KYBER_CIPHERTEXT_SIZE
/*! \brief Map the selected profile's generate seeded keypair to the native selected interface. */
#define qsc_kyber768_generate_seeded_keypair qsc_kyber_generate_seeded_keypair
/*! \brief Map the selected profile's seeded encapsulate to the native selected interface. */
#define qsc_kyber768_seeded_encapsulate qsc_kyber_seeded_encapsulate
/*! \brief Map the selected profile's encapsulate to the native selected interface. */
#define qsc_kyber768_encapsulate qsc_kyber_encapsulate
/*! \brief Map the selected profile's decapsulate to the native selected interface. */
#define qsc_kyber768_decapsulate qsc_kyber_decapsulate
#endif
#if defined(QSA_SELECTED_1024)
#undef QSC_KYBER1024_PUBLICKEY_SIZE
/*! \brief Map the selected profile's publickey size to the native selected interface. */
#define QSC_KYBER1024_PUBLICKEY_SIZE QSC_KYBER_PUBLICKEY_SIZE
#undef QSC_KYBER1024_PRIVATEKEY_SIZE
/*! \brief Map the selected profile's privatekey size to the native selected interface. */
#define QSC_KYBER1024_PRIVATEKEY_SIZE QSC_KYBER_PRIVATEKEY_SIZE
#undef QSC_KYBER1024_CIPHERTEXT_SIZE
/*! \brief Map the selected profile's ciphertext size to the native selected interface. */
#define QSC_KYBER1024_CIPHERTEXT_SIZE QSC_KYBER_CIPHERTEXT_SIZE
/*! \brief Map the selected profile's generate seeded keypair to the native selected interface. */
#define qsc_kyber1024_generate_seeded_keypair qsc_kyber_generate_seeded_keypair
/*! \brief Map the selected profile's seeded encapsulate to the native selected interface. */
#define qsc_kyber1024_seeded_encapsulate qsc_kyber_seeded_encapsulate
/*! \brief Map the selected profile's encapsulate to the native selected interface. */
#define qsc_kyber1024_encapsulate qsc_kyber_encapsulate
/*! \brief Map the selected profile's decapsulate to the native selected interface. */
#define qsc_kyber1024_decapsulate qsc_kyber_decapsulate
#endif


/*! \brief Public synthetic RNG for API correctness only; not an entropy source.
 * \param output Writable buffer of length bytes.
 * \param length Requested bytes.
 * \return True after filling the public fixture.
 * \note Stateless, deterministic, and unsuitable for production use.
 */
static bool public_rng(uint8_t* output, size_t length)
{
	for (size_t i = 0U; i < length; ++i)
	{
		output[i] = (uint8_t)(i + 17U);
	}

	return true;
}

/*! \brief Read an exact public-fixture field.
 * \param stream Borrowed readable binary stream.
 * \param output Writable buffer of length bytes.
 * \param length Expected field length.
 * \return True only for an exact read.
 */
static bool read_field(FILE* stream, uint8_t* output, size_t length)
{
	return fread(output, 1U, length, stream) == length;
}

/*! \brief Confirm the trusted fixture contains no unprocessed bytes.
 * \param stream Borrowed binary stream.
 * \return True at a clean end of file.
 */
static bool fixture_end(FILE* stream)
{
	return fgetc(stream) == EOF && feof(stream) != 0 && ferror(stream) == 0;
}

/*! \brief Report the named group and record a failure.
 * \param id Stable test identifier.
 * \param status Group outcome.
 * \param count Expected vector or operation count.
 * \param failures Writable failure counter.
 */
static void report(const char* id, bool status, size_t count, unsigned int* failures)
{
	if (status == true)
	{
		printf("PASS %s %zu\n", id, count);
	}
	else
	{
		printf("FAIL %s %zu\n", id, count);
		++(*failures);
	}
}

#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_512)

/*! \brief Compare both deterministic key-generation outputs for ML-KEM-512.
 * \return True when all 25 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem512_keygen_test(void)
{
	uint8_t d[32U];
	uint8_t z[32U];
	uint8_t pk[QSC_KYBER512_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER512_PRIVATEKEY_SIZE];
	uint8_t epk[QSC_KYBER512_PUBLICKEY_SIZE];
	uint8_t esk[QSC_KYBER512_PRIVATEKEY_SIZE];
	FILE* stream;
	bool res;

	stream = fopen("512-keygen.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 25U && res; ++i)
		{
			res = read_field(stream, d, sizeof(d)) && read_field(stream, z, sizeof(z)) && read_field(stream, epk, sizeof(epk)) && read_field(stream, esk, sizeof(esk));

			if (res == true)
			{
				qsc_kyber512_generate_seeded_keypair(pk, sk, d, z);
				res = qsc_intutils_are_equal8(pk, epk, sizeof(pk)) && qsc_intutils_are_equal8(sk, esk, sizeof(sk));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-512-ACVP-001: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(esk, sizeof(esk));

	return res;
}

/*! \brief Compare deterministic encapsulation ciphertext and shared secret for ML-KEM-512.
 * \return True when all 25 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem512_encap_test(void)
{
	uint8_t pk[QSC_KYBER512_PUBLICKEY_SIZE];
	uint8_t m[32U];
	uint8_t ct[QSC_KYBER512_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t ect[QSC_KYBER512_CIPHERTEXT_SIZE];
	uint8_t ess[32U];
	FILE* stream;
	bool res;

	stream = fopen("512-encap.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 25U && res; ++i)
		{
			res = read_field(stream, pk, sizeof(pk)) && read_field(stream, m, sizeof(m)) && read_field(stream, ect, sizeof(ect)) && read_field(stream, ess, sizeof(ess));

			if (res == true)
			{
				qsc_kyber512_seeded_encapsulate(ss, ct, pk, m);
				res = qsc_intutils_are_equal8(ct, ect, sizeof(ct)) && qsc_intutils_are_equal8(ss, ess, sizeof(ss));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-512-ACVP-002: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(ess, sizeof(ess));

	return res;
}

/*! \brief Compare decapsulation against the public NIST expected shared secret for ML-KEM-512.
 * \return True when all 10 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem512_decap_test(void)
{
	uint8_t sk[QSC_KYBER512_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER512_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t ess[32U];
	FILE* stream;
	bool res;

	stream = fopen("512-decap.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 10U && res; ++i)
		{
			res = read_field(stream, sk, sizeof(sk)) && read_field(stream, ct, sizeof(ct)) && read_field(stream, ess, sizeof(ess));

			if (res == true)
			{
				res = qsc_kyber512_decapsulate(ss, ct, sk);
				res = res && qsc_intutils_are_equal8(ss, ess, sizeof(ss));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-512-ACVP-003: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(ess, sizeof(ess));

	return res;
}

/*! \brief Check public NIST encapsulation-key validation outcomes for ML-KEM-512.
 * \return True when all 10 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem512_ekcheck_test(void)
{
	uint8_t pk[QSC_KYBER512_PUBLICKEY_SIZE];
	uint8_t ct[QSC_KYBER512_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t expected[1U];
	FILE* stream;
	bool res;

	stream = fopen("512-ekcheck.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 10U && res; ++i)
		{
			res = read_field(stream, pk, sizeof(pk)) && read_field(stream, expected, sizeof(expected));

			if (res == true)
			{
				res = (qsc_kyber512_encapsulate(ss, ct, pk, public_rng) == (expected[0U] != 0U));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-512-ACVP-004: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(ss, sizeof(ss));

	return res;
}

/*! \brief Check public NIST decapsulation-key validation outcomes for ML-KEM-512.
 * \return True when all 10 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem512_dkcheck_test(void)
{
	uint8_t sk[QSC_KYBER512_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER512_CIPHERTEXT_SIZE] = { 0U };
	uint8_t ss[32U];
	uint8_t expected[1U];
	FILE* stream;
	bool res;

	stream = fopen("512-dkcheck.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 10U && res; ++i)
		{
			res = read_field(stream, sk, sizeof(sk)) && read_field(stream, expected, sizeof(expected));

			if (res == true)
			{
				res = (qsc_kyber512_decapsulate(ss, ct, sk) == (expected[0U] != 0U));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-512-ACVP-005: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));

	return res;
}

/*! \brief Verify deterministic public-fixture round trips for profile 512.
 * \return True when generation, encapsulation and decapsulation agree.
 * \note Uses public test seeds; no independent reference is asserted by this group.
 */
static bool mlkem512_roundtrip_test(void)
{
	uint8_t d[32U] = { 0U };
	uint8_t z[32U] = { 0U };
	uint8_t m[32U] = { 0U };
	uint8_t pk[QSC_KYBER512_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER512_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER512_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t actual[32U];
	bool res = true;

	for (size_t i = 0U; i < 64U && res; ++i)
	{
		d[0U] = (uint8_t)i;
		z[0U] = (uint8_t)(i + 64U);
		m[0U] = (uint8_t)(i + 128U);
		qsc_kyber512_generate_seeded_keypair(pk, sk, d, z);
		qsc_kyber512_seeded_encapsulate(ss, ct, pk, m);
		res = qsc_kyber512_decapsulate(actual, ct, sk);
		res = res && qsc_intutils_are_equal8(ss, actual, sizeof(ss));

		if (res == false)
		{
			printf("Diagnostic QSA-MLKEM-512-FUNC-001: round trip %zu\n", i + 1U);
		}
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(actual, sizeof(actual));

	return res;
}
#endif

#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_768)

/*! \brief Compare both deterministic key-generation outputs for ML-KEM-768.
 * \return True when all 25 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem768_keygen_test(void)
{
	uint8_t d[32U];
	uint8_t z[32U];
	uint8_t pk[QSC_KYBER768_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER768_PRIVATEKEY_SIZE];
	uint8_t epk[QSC_KYBER768_PUBLICKEY_SIZE];
	uint8_t esk[QSC_KYBER768_PRIVATEKEY_SIZE];
	FILE* stream;
	bool res;

	stream = fopen("768-keygen.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 25U && res; ++i)
		{
			res = read_field(stream, d, sizeof(d)) && read_field(stream, z, sizeof(z)) && read_field(stream, epk, sizeof(epk)) && read_field(stream, esk, sizeof(esk));

			if (res == true)
			{
				qsc_kyber768_generate_seeded_keypair(pk, sk, d, z);
				res = qsc_intutils_are_equal8(pk, epk, sizeof(pk)) && qsc_intutils_are_equal8(sk, esk, sizeof(sk));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-768-ACVP-001: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(esk, sizeof(esk));

	return res;
}

/*! \brief Compare deterministic encapsulation ciphertext and shared secret for ML-KEM-768.
 * \return True when all 25 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem768_encap_test(void)
{
	uint8_t pk[QSC_KYBER768_PUBLICKEY_SIZE];
	uint8_t m[32U];
	uint8_t ct[QSC_KYBER768_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t ect[QSC_KYBER768_CIPHERTEXT_SIZE];
	uint8_t ess[32U];
	FILE* stream;
	bool res;

	stream = fopen("768-encap.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 25U && res; ++i)
		{
			res = read_field(stream, pk, sizeof(pk)) && read_field(stream, m, sizeof(m)) && read_field(stream, ect, sizeof(ect)) && read_field(stream, ess, sizeof(ess));

			if (res == true)
			{
				qsc_kyber768_seeded_encapsulate(ss, ct, pk, m);
				res = qsc_intutils_are_equal8(ct, ect, sizeof(ct)) && qsc_intutils_are_equal8(ss, ess, sizeof(ss));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-768-ACVP-002: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(ess, sizeof(ess));

	return res;
}

/*! \brief Compare decapsulation against the public NIST expected shared secret for ML-KEM-768.
 * \return True when all 10 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem768_decap_test(void)
{
	uint8_t sk[QSC_KYBER768_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER768_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t ess[32U];
	FILE* stream;
	bool res;

	stream = fopen("768-decap.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 10U && res; ++i)
		{
			res = read_field(stream, sk, sizeof(sk)) && read_field(stream, ct, sizeof(ct)) && read_field(stream, ess, sizeof(ess));

			if (res == true)
			{
				res = qsc_kyber768_decapsulate(ss, ct, sk);
				res = res && qsc_intutils_are_equal8(ss, ess, sizeof(ss));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-768-ACVP-003: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(ess, sizeof(ess));

	return res;
}

/*! \brief Check public NIST encapsulation-key validation outcomes for ML-KEM-768.
 * \return True when all 10 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem768_ekcheck_test(void)
{
	uint8_t pk[QSC_KYBER768_PUBLICKEY_SIZE];
	uint8_t ct[QSC_KYBER768_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t expected[1U];
	FILE* stream;
	bool res;

	stream = fopen("768-ekcheck.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 10U && res; ++i)
		{
			res = read_field(stream, pk, sizeof(pk)) && read_field(stream, expected, sizeof(expected));

			if (res == true)
			{
				res = (qsc_kyber768_encapsulate(ss, ct, pk, public_rng) == (expected[0U] != 0U));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-768-ACVP-004: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(ss, sizeof(ss));

	return res;
}

/*! \brief Check public NIST decapsulation-key validation outcomes for ML-KEM-768.
 * \return True when all 10 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem768_dkcheck_test(void)
{
	uint8_t sk[QSC_KYBER768_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER768_CIPHERTEXT_SIZE] = { 0U };
	uint8_t ss[32U];
	uint8_t expected[1U];
	FILE* stream;
	bool res;

	stream = fopen("768-dkcheck.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 10U && res; ++i)
		{
			res = read_field(stream, sk, sizeof(sk)) && read_field(stream, expected, sizeof(expected));

			if (res == true)
			{
				res = (qsc_kyber768_decapsulate(ss, ct, sk) == (expected[0U] != 0U));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-768-ACVP-005: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));

	return res;
}

/*! \brief Verify deterministic public-fixture round trips for profile 768.
 * \return True when generation, encapsulation and decapsulation agree.
 * \note Uses public test seeds; no independent reference is asserted by this group.
 */
static bool mlkem768_roundtrip_test(void)
{
	uint8_t d[32U] = { 0U };
	uint8_t z[32U] = { 0U };
	uint8_t m[32U] = { 0U };
	uint8_t pk[QSC_KYBER768_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER768_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER768_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t actual[32U];
	bool res = true;

	for (size_t i = 0U; i < 64U && res; ++i)
	{
		d[0U] = (uint8_t)i;
		z[0U] = (uint8_t)(i + 64U);
		m[0U] = (uint8_t)(i + 128U);
		qsc_kyber768_generate_seeded_keypair(pk, sk, d, z);
		qsc_kyber768_seeded_encapsulate(ss, ct, pk, m);
		res = qsc_kyber768_decapsulate(actual, ct, sk);
		res = res && qsc_intutils_are_equal8(ss, actual, sizeof(ss));

		if (res == false)
		{
			printf("Diagnostic QSA-MLKEM-768-FUNC-001: round trip %zu\n", i + 1U);
		}
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(actual, sizeof(actual));

	return res;
}
#endif

#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_1024)

/*! \brief Compare both deterministic key-generation outputs for ML-KEM-1024.
 * \return True when all 25 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem1024_keygen_test(void)
{
	uint8_t d[32U];
	uint8_t z[32U];
	uint8_t pk[QSC_KYBER1024_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER1024_PRIVATEKEY_SIZE];
	uint8_t epk[QSC_KYBER1024_PUBLICKEY_SIZE];
	uint8_t esk[QSC_KYBER1024_PRIVATEKEY_SIZE];
	FILE* stream;
	bool res;

	stream = fopen("1024-keygen.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 25U && res; ++i)
		{
			res = read_field(stream, d, sizeof(d)) && read_field(stream, z, sizeof(z)) && read_field(stream, epk, sizeof(epk)) && read_field(stream, esk, sizeof(esk));

			if (res == true)
			{
				qsc_kyber1024_generate_seeded_keypair(pk, sk, d, z);
				res = qsc_intutils_are_equal8(pk, epk, sizeof(pk)) && qsc_intutils_are_equal8(sk, esk, sizeof(sk));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-1024-ACVP-001: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(esk, sizeof(esk));

	return res;
}

/*! \brief Compare deterministic encapsulation ciphertext and shared secret for ML-KEM-1024.
 * \return True when all 25 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem1024_encap_test(void)
{
	uint8_t pk[QSC_KYBER1024_PUBLICKEY_SIZE];
	uint8_t m[32U];
	uint8_t ct[QSC_KYBER1024_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t ect[QSC_KYBER1024_CIPHERTEXT_SIZE];
	uint8_t ess[32U];
	FILE* stream;
	bool res;

	stream = fopen("1024-encap.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 25U && res; ++i)
		{
			res = read_field(stream, pk, sizeof(pk)) && read_field(stream, m, sizeof(m)) && read_field(stream, ect, sizeof(ect)) && read_field(stream, ess, sizeof(ess));

			if (res == true)
			{
				qsc_kyber1024_seeded_encapsulate(ss, ct, pk, m);
				res = qsc_intutils_are_equal8(ct, ect, sizeof(ct)) && qsc_intutils_are_equal8(ss, ess, sizeof(ss));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-1024-ACVP-002: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(ess, sizeof(ess));

	return res;
}

/*! \brief Compare decapsulation against the public NIST expected shared secret for ML-KEM-1024.
 * \return True when all 10 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem1024_decap_test(void)
{
	uint8_t sk[QSC_KYBER1024_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER1024_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t ess[32U];
	FILE* stream;
	bool res;

	stream = fopen("1024-decap.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 10U && res; ++i)
		{
			res = read_field(stream, sk, sizeof(sk)) && read_field(stream, ct, sizeof(ct)) && read_field(stream, ess, sizeof(ess));

			if (res == true)
			{
				res = qsc_kyber1024_decapsulate(ss, ct, sk);
				res = res && qsc_intutils_are_equal8(ss, ess, sizeof(ss));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-1024-ACVP-003: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(ess, sizeof(ess));

	return res;
}

/*! \brief Check public NIST encapsulation-key validation outcomes for ML-KEM-1024.
 * \return True when all 10 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem1024_ekcheck_test(void)
{
	uint8_t pk[QSC_KYBER1024_PUBLICKEY_SIZE];
	uint8_t ct[QSC_KYBER1024_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t expected[1U];
	FILE* stream;
	bool res;

	stream = fopen("1024-ekcheck.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 10U && res; ++i)
		{
			res = read_field(stream, pk, sizeof(pk)) && read_field(stream, expected, sizeof(expected));

			if (res == true)
			{
				res = (qsc_kyber1024_encapsulate(ss, ct, pk, public_rng) == (expected[0U] != 0U));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-1024-ACVP-004: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(ss, sizeof(ss));

	return res;
}

/*! \brief Check public NIST decapsulation-key validation outcomes for ML-KEM-1024.
 * \return True when all 10 exact public fixtures match.
 * \note Serial test; fixture file is owned by the test until closed.
 */
static bool mlkem1024_dkcheck_test(void)
{
	uint8_t sk[QSC_KYBER1024_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER1024_CIPHERTEXT_SIZE] = { 0U };
	uint8_t ss[32U];
	uint8_t expected[1U];
	FILE* stream;
	bool res;

	stream = fopen("1024-dkcheck.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 10U && res; ++i)
		{
			res = read_field(stream, sk, sizeof(sk)) && read_field(stream, expected, sizeof(expected));

			if (res == true)
			{
				res = (qsc_kyber1024_decapsulate(ss, ct, sk) == (expected[0U] != 0U));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLKEM-1024-ACVP-005: vector ordinal %zu\n", i + 1U);
			}
		}

		res = res && fixture_end(stream);
		(void)fclose(stream);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));

	return res;
}

/*! \brief Verify deterministic public-fixture round trips for profile 1024.
 * \return True when generation, encapsulation and decapsulation agree.
 * \note Uses public test seeds; no independent reference is asserted by this group.
 */
static bool mlkem1024_roundtrip_test(void)
{
	uint8_t d[32U] = { 0U };
	uint8_t z[32U] = { 0U };
	uint8_t m[32U] = { 0U };
	uint8_t pk[QSC_KYBER1024_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER1024_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER1024_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t actual[32U];
	bool res = true;

	for (size_t i = 0U; i < 64U && res; ++i)
	{
		d[0U] = (uint8_t)i;
		z[0U] = (uint8_t)(i + 64U);
		m[0U] = (uint8_t)(i + 128U);
		qsc_kyber1024_generate_seeded_keypair(pk, sk, d, z);
		qsc_kyber1024_seeded_encapsulate(ss, ct, pk, m);
		res = qsc_kyber1024_decapsulate(actual, ct, sk);
		res = res && qsc_intutils_are_equal8(ss, actual, sizeof(ss));

		if (res == false)
		{
			printf("Diagnostic QSA-MLKEM-1024-FUNC-001: round trip %zu\n", i + 1U);
		}
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(actual, sizeof(actual));

	return res;
}
#endif

#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_1280)

/*! \brief Verify deterministic public-fixture round trips for profile 1280.
 * \return True when generation, encapsulation and decapsulation agree.
 * \note Uses public test seeds; no independent reference is asserted by this group.
 */
static bool mlkem1280_roundtrip_test(void)
{
	uint8_t d[32U] = { 0U };
	uint8_t z[32U] = { 0U };
	uint8_t m[32U] = { 0U };
	uint8_t pk[QSC_KYBER1280_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER1280_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER1280_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t actual[32U];
	bool res = true;

	for (size_t i = 0U; i < 64U && res; ++i)
	{
		d[0U] = (uint8_t)i;
		z[0U] = (uint8_t)(i + 64U);
		m[0U] = (uint8_t)(i + 128U);
		qsc_kyber1280_generate_seeded_keypair(pk, sk, d, z);
		qsc_kyber1280_seeded_encapsulate(ss, ct, pk, m);
		res = qsc_kyber1280_decapsulate(actual, ct, sk);
		res = res && qsc_intutils_are_equal8(ss, actual, sizeof(ss));

		if (res == false)
		{
			printf("Diagnostic QSA-MLKEM-1280-FUNC-001: round trip %zu\n", i + 1U);
		}
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(actual, sizeof(actual));

	return res;
}
#endif

#if defined(QSA_PERFORMANCE)
/*! \brief Report the portable CPU-clock benchmark for public test operations.
 * \param profile Public parameter label.
 * \param operation Operation label.
 * \param elapsed Aggregate clock ticks.
 * \param count Number of completed operations.
 */
static void report_performance(unsigned int profile, const char* operation, clock_t elapsed, size_t count)
{
	if (elapsed > 0)
	{
		printf("PERF %u %s %zu %.3f\n", profile, operation, count, (double)elapsed * 1000000.0 / ((double)CLOCKS_PER_SEC * (double)count));
	}
	else
	{
		printf("PERF_UNAVAILABLE %u %s\n", profile, operation);
	}
}

#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_512)
/*! \brief Measure public-fixture operations for parameter profile 512.
 * \return True when the measured operations complete and the final round trip agrees.
 * \note C clock() measurement; not a statistical timing-leakage test.
 */
static bool mlkem512_performance_test(void)
{
	uint8_t d[32U] = { 0U };
	uint8_t z[32U] = { 0U };
	uint8_t m[32U] = { 0U };
	uint8_t pk[QSC_KYBER512_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER512_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER512_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t actual[32U];
	clock_t start;
	clock_t stop;
	bool res = true;

	qsc_kyber512_generate_seeded_keypair(pk, sk, d, z);
	qsc_kyber512_seeded_encapsulate(ss, ct, pk, m);
	res = qsc_kyber512_decapsulate(actual, ct, sk);

	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		d[0U] = (uint8_t)i;
		qsc_kyber512_generate_seeded_keypair(pk, sk, d, z);
	}

	stop = clock();
	report_performance(512U, "keygen", stop - start, 256U);
	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		m[0U] = (uint8_t)i;
		qsc_kyber512_seeded_encapsulate(ss, ct, pk, m);
	}

	stop = clock();
	report_performance(512U, "encap", stop - start, 256U);
	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		res = qsc_kyber512_decapsulate(actual, ct, sk) && res;
	}

	stop = clock();
	report_performance(512U, "decap", stop - start, 256U);
	res = res && qsc_intutils_are_equal8(ss, actual, sizeof(ss));

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(actual, sizeof(actual));

	return res;
}
#endif

#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_768)
/*! \brief Measure public-fixture operations for parameter profile 768.
 * \return True when the measured operations complete and the final round trip agrees.
 * \note C clock() measurement; not a statistical timing-leakage test.
 */
static bool mlkem768_performance_test(void)
{
	uint8_t d[32U] = { 0U };
	uint8_t z[32U] = { 0U };
	uint8_t m[32U] = { 0U };
	uint8_t pk[QSC_KYBER768_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER768_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER768_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t actual[32U];
	clock_t start;
	clock_t stop;
	bool res = true;

	qsc_kyber768_generate_seeded_keypair(pk, sk, d, z);
	qsc_kyber768_seeded_encapsulate(ss, ct, pk, m);
	res = qsc_kyber768_decapsulate(actual, ct, sk);

	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		d[0U] = (uint8_t)i;
		qsc_kyber768_generate_seeded_keypair(pk, sk, d, z);
	}

	stop = clock();
	report_performance(768U, "keygen", stop - start, 256U);
	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		m[0U] = (uint8_t)i;
		qsc_kyber768_seeded_encapsulate(ss, ct, pk, m);
	}

	stop = clock();
	report_performance(768U, "encap", stop - start, 256U);
	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		res = qsc_kyber768_decapsulate(actual, ct, sk) && res;
	}

	stop = clock();
	report_performance(768U, "decap", stop - start, 256U);
	res = res && qsc_intutils_are_equal8(ss, actual, sizeof(ss));

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(actual, sizeof(actual));

	return res;
}
#endif

#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_1024)
/*! \brief Measure public-fixture operations for parameter profile 1024.
 * \return True when the measured operations complete and the final round trip agrees.
 * \note C clock() measurement; not a statistical timing-leakage test.
 */
static bool mlkem1024_performance_test(void)
{
	uint8_t d[32U] = { 0U };
	uint8_t z[32U] = { 0U };
	uint8_t m[32U] = { 0U };
	uint8_t pk[QSC_KYBER1024_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER1024_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER1024_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t actual[32U];
	clock_t start;
	clock_t stop;
	bool res = true;

	qsc_kyber1024_generate_seeded_keypair(pk, sk, d, z);
	qsc_kyber1024_seeded_encapsulate(ss, ct, pk, m);
	res = qsc_kyber1024_decapsulate(actual, ct, sk);

	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		d[0U] = (uint8_t)i;
		qsc_kyber1024_generate_seeded_keypair(pk, sk, d, z);
	}

	stop = clock();
	report_performance(1024U, "keygen", stop - start, 256U);
	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		m[0U] = (uint8_t)i;
		qsc_kyber1024_seeded_encapsulate(ss, ct, pk, m);
	}

	stop = clock();
	report_performance(1024U, "encap", stop - start, 256U);
	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		res = qsc_kyber1024_decapsulate(actual, ct, sk) && res;
	}

	stop = clock();
	report_performance(1024U, "decap", stop - start, 256U);
	res = res && qsc_intutils_are_equal8(ss, actual, sizeof(ss));

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(actual, sizeof(actual));

	return res;
}
#endif

#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_1280)
/*! \brief Measure public-fixture operations for parameter profile 1280.
 * \return True when the measured operations complete and the final round trip agrees.
 * \note C clock() measurement; not a statistical timing-leakage test.
 */
static bool mlkem1280_performance_test(void)
{
	uint8_t d[32U] = { 0U };
	uint8_t z[32U] = { 0U };
	uint8_t m[32U] = { 0U };
	uint8_t pk[QSC_KYBER1280_PUBLICKEY_SIZE];
	uint8_t sk[QSC_KYBER1280_PRIVATEKEY_SIZE];
	uint8_t ct[QSC_KYBER1280_CIPHERTEXT_SIZE];
	uint8_t ss[32U];
	uint8_t actual[32U];
	clock_t start;
	clock_t stop;
	bool res = true;

	qsc_kyber1280_generate_seeded_keypair(pk, sk, d, z);
	qsc_kyber1280_seeded_encapsulate(ss, ct, pk, m);
	res = qsc_kyber1280_decapsulate(actual, ct, sk);

	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		d[0U] = (uint8_t)i;
		qsc_kyber1280_generate_seeded_keypair(pk, sk, d, z);
	}

	stop = clock();
	report_performance(1280U, "keygen", stop - start, 256U);
	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		m[0U] = (uint8_t)i;
		qsc_kyber1280_seeded_encapsulate(ss, ct, pk, m);
	}

	stop = clock();
	report_performance(1280U, "encap", stop - start, 256U);
	start = clock();

	for (size_t i = 0U; i < 256U; ++i)
	{
		res = qsc_kyber1280_decapsulate(actual, ct, sk) && res;
	}

	stop = clock();
	report_performance(1280U, "decap", stop - start, 256U);
	res = res && qsc_intutils_are_equal8(ss, actual, sizeof(ss));

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(ss, sizeof(ss));
	qsc_memutils_secure_erase(actual, sizeof(actual));

	return res;
}
#endif

#endif

/*! \brief Execute named groups sequentially in CI.
 * \return Zero when every applicable group succeeds; one otherwise.
 */
int main(void)
{
	unsigned int failures = 0U;

	puts("QRCS QSA-07A ML-KEM public vector qualification");
#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_512)
	report("QSA-MLKEM-512-ACVP-001", mlkem512_keygen_test(), 25U, &failures);
	report("QSA-MLKEM-512-ACVP-002", mlkem512_encap_test(), 25U, &failures);
	report("QSA-MLKEM-512-ACVP-003", mlkem512_decap_test(), 10U, &failures);
	report("QSA-MLKEM-512-ACVP-004", mlkem512_ekcheck_test(), 10U, &failures);
	report("QSA-MLKEM-512-ACVP-005", mlkem512_dkcheck_test(), 10U, &failures);
	report("QSA-MLKEM-512-FUNC-001", mlkem512_roundtrip_test(), 64U, &failures);
#if defined(QSA_PERFORMANCE)
	report("QSA-MLKEM-512-PERF-001", mlkem512_performance_test(), 768U, &failures);
#endif
#endif
#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_768)
	report("QSA-MLKEM-768-ACVP-001", mlkem768_keygen_test(), 25U, &failures);
	report("QSA-MLKEM-768-ACVP-002", mlkem768_encap_test(), 25U, &failures);
	report("QSA-MLKEM-768-ACVP-003", mlkem768_decap_test(), 10U, &failures);
	report("QSA-MLKEM-768-ACVP-004", mlkem768_ekcheck_test(), 10U, &failures);
	report("QSA-MLKEM-768-ACVP-005", mlkem768_dkcheck_test(), 10U, &failures);
	report("QSA-MLKEM-768-FUNC-001", mlkem768_roundtrip_test(), 64U, &failures);
#if defined(QSA_PERFORMANCE)
	report("QSA-MLKEM-768-PERF-001", mlkem768_performance_test(), 768U, &failures);
#endif
#endif
#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_1024)
	report("QSA-MLKEM-1024-ACVP-001", mlkem1024_keygen_test(), 25U, &failures);
	report("QSA-MLKEM-1024-ACVP-002", mlkem1024_encap_test(), 25U, &failures);
	report("QSA-MLKEM-1024-ACVP-003", mlkem1024_decap_test(), 10U, &failures);
	report("QSA-MLKEM-1024-ACVP-004", mlkem1024_ekcheck_test(), 10U, &failures);
	report("QSA-MLKEM-1024-ACVP-005", mlkem1024_dkcheck_test(), 10U, &failures);
	report("QSA-MLKEM-1024-FUNC-001", mlkem1024_roundtrip_test(), 64U, &failures);
#if defined(QSA_PERFORMANCE)
	report("QSA-MLKEM-1024-PERF-001", mlkem1024_performance_test(), 768U, &failures);
#endif
#endif
#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_1280)
	report("QSA-MLKEM-1280-FUNC-001", mlkem1280_roundtrip_test(), 64U, &failures);
#if defined(QSA_PERFORMANCE)
	report("QSA-MLKEM-1280-PERF-001", mlkem1280_performance_test(), 768U, &failures);
#endif
#endif
	printf("SUMMARY %u failed\n", failures);

	return failures == 0U ? 0 : 1;
}
