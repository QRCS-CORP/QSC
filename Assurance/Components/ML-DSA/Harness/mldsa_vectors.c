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

/*! \file mldsa_vectors.c
 * \brief Native pure ML-DSA public-vector qualification.
 * \details Serial tests; all inputs are public fixtures. Each named group is
 * directly invoked. The fixture RNG is not a production entropy source.
 */
#include "dilithium.h"
#include "memutils.h"
#include "intutils.h"
#include <stdio.h>
#include <time.h>

/*! \brief Maximum supported public fixture message length. */
#define QSA_MESSAGE_SIZE 8192U
/*! \brief Maximum supported context length. */
#define QSA_CONTEXT_SIZE 255U

/*! \brief Public fixture randomness used only by this serial harness. */
static uint8_t fixture_rnd[32U];

/*! \brief Supply one public fixture randomness value.
 * \param output Writable buffer of length bytes.
 * \param length Requested byte count.
 * \return True for an exact 32-byte request.
 */
static bool fixture_rng(uint8_t* output, size_t length)
{
	if (length != sizeof(fixture_rnd))
	{
		return false;
	}

	qsc_memutils_copy(output, fixture_rnd, length);

	return true;
}

/*! \brief Read an exact fixture field.
 * \param stream Borrowed readable stream.
 * \param output Writable buffer of length bytes.
 * \param length Expected field size.
 * \return True on an exact read.
 */
static bool read_field(FILE* stream, uint8_t* output, size_t length)
{
	return fread(output, 1U, length, stream) == length;
}

/*! \brief Read bounded message and context lengths and their bytes.
 * \param stream Borrowed readable stream.
 * \param msg Writable QSA_MESSAGE_SIZE-byte buffer.
 * \param msglen Writable message length.
 * \param ctx Writable QSA_CONTEXT_SIZE-byte buffer.
 * \param ctxlen Writable context length.
 * \return True on exact valid fields.
 */
static bool read_message(FILE* stream, uint8_t* msg, size_t* msglen, uint8_t* ctx, size_t* ctxlen)
{
	uint8_t lengths[8U];
	bool res;

	res = read_field(stream, lengths, sizeof(lengths));

	if (res == true)
	{
		*msglen = qsc_intutils_le8to32(lengths);
		*ctxlen = qsc_intutils_le8to32(lengths + 4U);
		res = *msglen <= QSA_MESSAGE_SIZE && *ctxlen <= QSA_CONTEXT_SIZE;

		if (res == true)
		{
			res = read_field(stream, msg, *msglen) && read_field(stream, ctx, *ctxlen);
		}
	}

	return res;
}

/*! \brief Close owned fixture stream after checking exact consumption.
 * \param stream Owned readable stream.
 * \param status Existing result.
 * \return True for successful result, exact end and close.
 */
static bool finish_fixture(FILE* stream, bool status)
{
	bool res;

	res = status && fgetc(stream) == EOF && feof(stream) != 0 && ferror(stream) == 0;
	res = (fclose(stream) == 0) && res;

	return res;
}

/*! \brief Report a named qualification group.
 * \param id Stable group identifier.
 * \param res Group result.
 * \param count Expected number of cases.
 * \param failures Writable aggregate failure count.
 */
static void report(const char* id, bool res, size_t count, unsigned int* failures)
{
	printf("%s %s %zu\n", res ? "PASS" : "FAIL", id, count);

	if (res == false)
	{
		++(*failures);
	}
}

#if defined(QSA_SELECTED_44)
/*! \brief Selected-interface size alias. */
#undef QSC_DILITHIUM44_PUBLICKEY_SIZE
#define QSC_DILITHIUM44_PUBLICKEY_SIZE QSC_DILITHIUM_PUBLICKEY_SIZE
/*! \brief Selected-interface size alias. */
#undef QSC_DILITHIUM44_PRIVATEKEY_SIZE
#define QSC_DILITHIUM44_PRIVATEKEY_SIZE QSC_DILITHIUM_PRIVATEKEY_SIZE
/*! \brief Selected-interface size alias. */
#undef QSC_DILITHIUM44_SIGNATURE_SIZE
#define QSC_DILITHIUM44_SIGNATURE_SIZE QSC_DILITHIUM_SIGNATURE_SIZE
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium44_seeded_generate_keypair qsc_dilithium_seeded_generate_keypair
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium44_sign_ex qsc_dilithium_sign_ex
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium44_verify_ex qsc_dilithium_verify_ex
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium44_sign qsc_dilithium_sign
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium44_verify qsc_dilithium_verify
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium44_generate_keypair qsc_dilithium_generate_keypair
#endif

#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_44)

/*! \brief Compare ML-DSA-44 keygen public fixtures.
 * \return True when all 25 cases match and the file is consumed exactly.
 */
static bool mldsa44_keygen_test(void)
{
	uint8_t seed[32U];
	uint8_t pk[QSC_DILITHIUM44_PUBLICKEY_SIZE];
	uint8_t sk[QSC_DILITHIUM44_PRIVATEKEY_SIZE];
	uint8_t epk[QSC_DILITHIUM44_PUBLICKEY_SIZE];
	uint8_t esk[QSC_DILITHIUM44_PRIVATEKEY_SIZE];
	FILE* stream;
	bool res;

	stream = fopen("44-keygen.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 25U && res; ++i)
		{
			res = read_field(stream, seed, sizeof(seed)) && read_field(stream, epk, sizeof(epk)) && read_field(stream, esk, sizeof(esk));

			if (res == true)
			{
				qsc_dilithium44_seeded_generate_keypair(pk, sk, seed);
				res = qsc_intutils_are_equal8(pk, epk, sizeof(pk)) && qsc_intutils_are_equal8(sk, esk, sizeof(sk));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLDSA-44-ACVP-001: case %zu\n", i + 1U);
			}
		}

		res = finish_fixture(stream, res);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(esk, sizeof(esk));

	return res;
}

/*! \brief Compare ML-DSA-44 sign public fixtures.
 * \return True when all 15 cases match and the file is consumed exactly.
 */
static bool mldsa44_sign_test(void)
{
	uint8_t sk[QSC_DILITHIUM44_PRIVATEKEY_SIZE];
	uint8_t msg[QSA_MESSAGE_SIZE];
	uint8_t ctx[QSA_CONTEXT_SIZE];
	uint8_t sm[QSC_DILITHIUM44_SIGNATURE_SIZE + QSA_MESSAGE_SIZE];
	uint8_t sig[QSC_DILITHIUM44_SIGNATURE_SIZE];
	size_t msglen;
	size_t ctxlen;
	size_t smlen;
	FILE* stream;
	bool res;

#if defined(QSC_DILITHIUM_RANDOMIZED_SIGNING)
	stream = fopen("44-sign-hedged.bin", "rb");
#else
	stream = fopen("44-sign-det.bin", "rb");
#endif
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 15U && res; ++i)
		{
			res = read_message(stream, msg, &msglen, ctx, &ctxlen) && read_field(stream, sk, sizeof(sk)) && read_field(stream, fixture_rnd, sizeof(fixture_rnd)) && read_field(stream, sig, sizeof(sig));

			if (res == true)
			{
				smlen = 0U;
				res = qsc_dilithium44_sign_ex(sm, &smlen, msg, msglen, ctx, ctxlen, sk, fixture_rng);
				res = res && smlen == sizeof(sig) + msglen && qsc_intutils_are_equal8(sm, sig, sizeof(sig)) && qsc_intutils_are_equal8(sm + sizeof(sig), msg, msglen);
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLDSA-44-ACVP-002: case %zu\n", i + 1U);
			}
		}

		res = finish_fixture(stream, res);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));

	return res;
}

/*! \brief Compare ML-DSA-44 verify public fixtures.
 * \return True when all 15 cases match and the file is consumed exactly.
 */
static bool mldsa44_verify_test(void)
{
	uint8_t pk[QSC_DILITHIUM44_PUBLICKEY_SIZE];
	uint8_t msg[QSA_MESSAGE_SIZE];
	uint8_t ctx[QSA_CONTEXT_SIZE];
	uint8_t sm[QSC_DILITHIUM44_SIGNATURE_SIZE + QSA_MESSAGE_SIZE];
	uint8_t output[QSA_MESSAGE_SIZE];
	uint8_t expected[1U];
	size_t msglen;
	size_t ctxlen;
	size_t outlen;
	bool valid;
	FILE* stream;
	bool res;

	stream = fopen("44-verify.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 15U && res; ++i)
		{
			res = read_message(stream, msg, &msglen, ctx, &ctxlen) && read_field(stream, pk, sizeof(pk)) && read_field(stream, sm, QSC_DILITHIUM44_SIGNATURE_SIZE) && read_field(stream, expected, sizeof(expected));

			if (res == true)
			{
				qsc_memutils_copy(sm + QSC_DILITHIUM44_SIGNATURE_SIZE, msg, msglen);
				outlen = 0U;
				valid = qsc_dilithium44_verify_ex(output, &outlen, ctx, ctxlen, sm, QSC_DILITHIUM44_SIGNATURE_SIZE + msglen, pk);
				res = valid == (expected[0U] != 0U);
				res = res && (valid ? (outlen == msglen && qsc_intutils_are_equal8(output, msg, msglen)) : outlen == 0U);
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLDSA-44-ACVP-003: case %zu\n", i + 1U);
			}
		}

		res = finish_fixture(stream, res);
	}

	

	return res;
}

/*! \brief Exercise ML-DSA-44 round trips, context and signature integrity.
 * \return True on every valid recovery and required rejection.
 */
static bool mldsa44_functional_test(void)
{
	uint8_t seed[32U] = { 0U };
	uint8_t pk[QSC_DILITHIUM44_PUBLICKEY_SIZE];
	uint8_t sk[QSC_DILITHIUM44_PRIVATEKEY_SIZE];
	uint8_t msg[64U] = { 0U };
	uint8_t ctx[256U] = { 0U };
	uint8_t sm[QSC_DILITHIUM44_SIGNATURE_SIZE + sizeof(msg)];
	uint8_t output[sizeof(msg)];
	size_t smlen;
	size_t outlen;
	size_t ctxlen;
	bool res = true;

	for (size_t i = 0U; i < 16U && res; ++i)
	{
		seed[0U] = (uint8_t)i;
		msg[0U] = (uint8_t)(i + 1U);
		ctxlen = i % 2U == 0U ? 0U : 255U;
		qsc_dilithium44_seeded_generate_keypair(pk, sk, seed);
		smlen = 0U;
		res = qsc_dilithium44_sign_ex(sm, &smlen, msg, sizeof(msg), ctx, ctxlen, sk, fixture_rng);

		if (res == true && smlen == sizeof(sm))
		{
			res = qsc_dilithium44_verify_ex(output, &outlen, ctx, ctxlen, sm, smlen, pk);
			res = res && outlen == sizeof(msg) && qsc_intutils_are_equal8(output, msg, sizeof(msg));

			if (res == true)
			{
				sm[0U] ^= 1U;
				res = !qsc_dilithium44_verify_ex(output, &outlen, ctx, ctxlen, sm, smlen, pk) && outlen == 0U;
				sm[0U] ^= 1U;
				res = !qsc_dilithium44_verify_ex(output, &outlen, ctx, ctxlen == 0U ? 1U : 0U, sm, smlen, pk) && outlen == 0U && res;
				res = !qsc_dilithium44_verify_ex(output, &outlen, ctx, ctxlen, sm, QSC_DILITHIUM44_SIGNATURE_SIZE - 1U, pk) && outlen == 0U && res;
				res = !qsc_dilithium44_sign_ex(sm, &smlen, msg, sizeof(msg), ctx, sizeof(ctx), sk, fixture_rng) && res;
			}
		}
		else
		{
			res = false;
		}

		if (res == false)
		{
			printf("Diagnostic QSA-MLDSA-44-FUNC-001: case %zu\n", i + 1U);
		}
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));

	return res;
}
#endif

#if defined(QSA_SELECTED_65)
/*! \brief Selected-interface size alias. */
#undef QSC_DILITHIUM65_PUBLICKEY_SIZE
#define QSC_DILITHIUM65_PUBLICKEY_SIZE QSC_DILITHIUM_PUBLICKEY_SIZE
/*! \brief Selected-interface size alias. */
#undef QSC_DILITHIUM65_PRIVATEKEY_SIZE
#define QSC_DILITHIUM65_PRIVATEKEY_SIZE QSC_DILITHIUM_PRIVATEKEY_SIZE
/*! \brief Selected-interface size alias. */
#undef QSC_DILITHIUM65_SIGNATURE_SIZE
#define QSC_DILITHIUM65_SIGNATURE_SIZE QSC_DILITHIUM_SIGNATURE_SIZE
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium65_seeded_generate_keypair qsc_dilithium_seeded_generate_keypair
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium65_sign_ex qsc_dilithium_sign_ex
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium65_verify_ex qsc_dilithium_verify_ex
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium65_sign qsc_dilithium_sign
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium65_verify qsc_dilithium_verify
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium65_generate_keypair qsc_dilithium_generate_keypair
#endif

#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_65)

/*! \brief Compare ML-DSA-65 keygen public fixtures.
 * \return True when all 25 cases match and the file is consumed exactly.
 */
static bool mldsa65_keygen_test(void)
{
	uint8_t seed[32U];
	uint8_t pk[QSC_DILITHIUM65_PUBLICKEY_SIZE];
	uint8_t sk[QSC_DILITHIUM65_PRIVATEKEY_SIZE];
	uint8_t epk[QSC_DILITHIUM65_PUBLICKEY_SIZE];
	uint8_t esk[QSC_DILITHIUM65_PRIVATEKEY_SIZE];
	FILE* stream;
	bool res;

	stream = fopen("65-keygen.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 25U && res; ++i)
		{
			res = read_field(stream, seed, sizeof(seed)) && read_field(stream, epk, sizeof(epk)) && read_field(stream, esk, sizeof(esk));

			if (res == true)
			{
				qsc_dilithium65_seeded_generate_keypair(pk, sk, seed);
				res = qsc_intutils_are_equal8(pk, epk, sizeof(pk)) && qsc_intutils_are_equal8(sk, esk, sizeof(sk));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLDSA-65-ACVP-001: case %zu\n", i + 1U);
			}
		}

		res = finish_fixture(stream, res);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(esk, sizeof(esk));

	return res;
}

/*! \brief Compare ML-DSA-65 sign public fixtures.
 * \return True when all 15 cases match and the file is consumed exactly.
 */
static bool mldsa65_sign_test(void)
{
	uint8_t sk[QSC_DILITHIUM65_PRIVATEKEY_SIZE];
	uint8_t msg[QSA_MESSAGE_SIZE];
	uint8_t ctx[QSA_CONTEXT_SIZE];
	uint8_t sm[QSC_DILITHIUM65_SIGNATURE_SIZE + QSA_MESSAGE_SIZE];
	uint8_t sig[QSC_DILITHIUM65_SIGNATURE_SIZE];
	size_t msglen;
	size_t ctxlen;
	size_t smlen;
	FILE* stream;
	bool res;

#if defined(QSC_DILITHIUM_RANDOMIZED_SIGNING)
	stream = fopen("65-sign-hedged.bin", "rb");
#else
	stream = fopen("65-sign-det.bin", "rb");
#endif
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 15U && res; ++i)
		{
			res = read_message(stream, msg, &msglen, ctx, &ctxlen) && read_field(stream, sk, sizeof(sk)) && read_field(stream, fixture_rnd, sizeof(fixture_rnd)) && read_field(stream, sig, sizeof(sig));

			if (res == true)
			{
				smlen = 0U;
				res = qsc_dilithium65_sign_ex(sm, &smlen, msg, msglen, ctx, ctxlen, sk, fixture_rng);
				res = res && smlen == sizeof(sig) + msglen && qsc_intutils_are_equal8(sm, sig, sizeof(sig)) && qsc_intutils_are_equal8(sm + sizeof(sig), msg, msglen);
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLDSA-65-ACVP-002: case %zu\n", i + 1U);
			}
		}

		res = finish_fixture(stream, res);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));

	return res;
}

/*! \brief Compare ML-DSA-65 verify public fixtures.
 * \return True when all 15 cases match and the file is consumed exactly.
 */
static bool mldsa65_verify_test(void)
{
	uint8_t pk[QSC_DILITHIUM65_PUBLICKEY_SIZE];
	uint8_t msg[QSA_MESSAGE_SIZE];
	uint8_t ctx[QSA_CONTEXT_SIZE];
	uint8_t sm[QSC_DILITHIUM65_SIGNATURE_SIZE + QSA_MESSAGE_SIZE];
	uint8_t output[QSA_MESSAGE_SIZE];
	uint8_t expected[1U];
	size_t msglen;
	size_t ctxlen;
	size_t outlen;
	bool valid;
	FILE* stream;
	bool res;

	stream = fopen("65-verify.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 15U && res; ++i)
		{
			res = read_message(stream, msg, &msglen, ctx, &ctxlen) && read_field(stream, pk, sizeof(pk)) && read_field(stream, sm, QSC_DILITHIUM65_SIGNATURE_SIZE) && read_field(stream, expected, sizeof(expected));

			if (res == true)
			{
				qsc_memutils_copy(sm + QSC_DILITHIUM65_SIGNATURE_SIZE, msg, msglen);
				outlen = 0U;
				valid = qsc_dilithium65_verify_ex(output, &outlen, ctx, ctxlen, sm, QSC_DILITHIUM65_SIGNATURE_SIZE + msglen, pk);
				res = valid == (expected[0U] != 0U);
				res = res && (valid ? (outlen == msglen && qsc_intutils_are_equal8(output, msg, msglen)) : outlen == 0U);
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLDSA-65-ACVP-003: case %zu\n", i + 1U);
			}
		}

		res = finish_fixture(stream, res);
	}

	

	return res;
}

/*! \brief Exercise ML-DSA-65 round trips, context and signature integrity.
 * \return True on every valid recovery and required rejection.
 */
static bool mldsa65_functional_test(void)
{
	uint8_t seed[32U] = { 0U };
	uint8_t pk[QSC_DILITHIUM65_PUBLICKEY_SIZE];
	uint8_t sk[QSC_DILITHIUM65_PRIVATEKEY_SIZE];
	uint8_t msg[64U] = { 0U };
	uint8_t ctx[256U] = { 0U };
	uint8_t sm[QSC_DILITHIUM65_SIGNATURE_SIZE + sizeof(msg)];
	uint8_t output[sizeof(msg)];
	size_t smlen;
	size_t outlen;
	size_t ctxlen;
	bool res = true;

	for (size_t i = 0U; i < 16U && res; ++i)
	{
		seed[0U] = (uint8_t)i;
		msg[0U] = (uint8_t)(i + 1U);
		ctxlen = i % 2U == 0U ? 0U : 255U;
		qsc_dilithium65_seeded_generate_keypair(pk, sk, seed);
		smlen = 0U;
		res = qsc_dilithium65_sign_ex(sm, &smlen, msg, sizeof(msg), ctx, ctxlen, sk, fixture_rng);

		if (res == true && smlen == sizeof(sm))
		{
			res = qsc_dilithium65_verify_ex(output, &outlen, ctx, ctxlen, sm, smlen, pk);
			res = res && outlen == sizeof(msg) && qsc_intutils_are_equal8(output, msg, sizeof(msg));

			if (res == true)
			{
				sm[0U] ^= 1U;
				res = !qsc_dilithium65_verify_ex(output, &outlen, ctx, ctxlen, sm, smlen, pk) && outlen == 0U;
				sm[0U] ^= 1U;
				res = !qsc_dilithium65_verify_ex(output, &outlen, ctx, ctxlen == 0U ? 1U : 0U, sm, smlen, pk) && outlen == 0U && res;
				res = !qsc_dilithium65_verify_ex(output, &outlen, ctx, ctxlen, sm, QSC_DILITHIUM65_SIGNATURE_SIZE - 1U, pk) && outlen == 0U && res;
				res = !qsc_dilithium65_sign_ex(sm, &smlen, msg, sizeof(msg), ctx, sizeof(ctx), sk, fixture_rng) && res;
			}
		}
		else
		{
			res = false;
		}

		if (res == false)
		{
			printf("Diagnostic QSA-MLDSA-65-FUNC-001: case %zu\n", i + 1U);
		}
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));

	return res;
}
#endif

#if defined(QSA_SELECTED_87)
/*! \brief Selected-interface size alias. */
#undef QSC_DILITHIUM87_PUBLICKEY_SIZE
#define QSC_DILITHIUM87_PUBLICKEY_SIZE QSC_DILITHIUM_PUBLICKEY_SIZE
/*! \brief Selected-interface size alias. */
#undef QSC_DILITHIUM87_PRIVATEKEY_SIZE
#define QSC_DILITHIUM87_PRIVATEKEY_SIZE QSC_DILITHIUM_PRIVATEKEY_SIZE
/*! \brief Selected-interface size alias. */
#undef QSC_DILITHIUM87_SIGNATURE_SIZE
#define QSC_DILITHIUM87_SIGNATURE_SIZE QSC_DILITHIUM_SIGNATURE_SIZE
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium87_seeded_generate_keypair qsc_dilithium_seeded_generate_keypair
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium87_sign_ex qsc_dilithium_sign_ex
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium87_verify_ex qsc_dilithium_verify_ex
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium87_sign qsc_dilithium_sign
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium87_verify qsc_dilithium_verify
/*! \brief Selected-interface operation alias. */
#define qsc_dilithium87_generate_keypair qsc_dilithium_generate_keypair
#endif

#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_87)

/*! \brief Compare ML-DSA-87 keygen public fixtures.
 * \return True when all 25 cases match and the file is consumed exactly.
 */
static bool mldsa87_keygen_test(void)
{
	uint8_t seed[32U];
	uint8_t pk[QSC_DILITHIUM87_PUBLICKEY_SIZE];
	uint8_t sk[QSC_DILITHIUM87_PRIVATEKEY_SIZE];
	uint8_t epk[QSC_DILITHIUM87_PUBLICKEY_SIZE];
	uint8_t esk[QSC_DILITHIUM87_PRIVATEKEY_SIZE];
	FILE* stream;
	bool res;

	stream = fopen("87-keygen.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 25U && res; ++i)
		{
			res = read_field(stream, seed, sizeof(seed)) && read_field(stream, epk, sizeof(epk)) && read_field(stream, esk, sizeof(esk));

			if (res == true)
			{
				qsc_dilithium87_seeded_generate_keypair(pk, sk, seed);
				res = qsc_intutils_are_equal8(pk, epk, sizeof(pk)) && qsc_intutils_are_equal8(sk, esk, sizeof(sk));
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLDSA-87-ACVP-001: case %zu\n", i + 1U);
			}
		}

		res = finish_fixture(stream, res);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(esk, sizeof(esk));

	return res;
}

/*! \brief Compare ML-DSA-87 sign public fixtures.
 * \return True when all 15 cases match and the file is consumed exactly.
 */
static bool mldsa87_sign_test(void)
{
	uint8_t sk[QSC_DILITHIUM87_PRIVATEKEY_SIZE];
	uint8_t msg[QSA_MESSAGE_SIZE];
	uint8_t ctx[QSA_CONTEXT_SIZE];
	uint8_t sm[QSC_DILITHIUM87_SIGNATURE_SIZE + QSA_MESSAGE_SIZE];
	uint8_t sig[QSC_DILITHIUM87_SIGNATURE_SIZE];
	size_t msglen;
	size_t ctxlen;
	size_t smlen;
	FILE* stream;
	bool res;

#if defined(QSC_DILITHIUM_RANDOMIZED_SIGNING)
	stream = fopen("87-sign-hedged.bin", "rb");
#else
	stream = fopen("87-sign-det.bin", "rb");
#endif
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 15U && res; ++i)
		{
			res = read_message(stream, msg, &msglen, ctx, &ctxlen) && read_field(stream, sk, sizeof(sk)) && read_field(stream, fixture_rnd, sizeof(fixture_rnd)) && read_field(stream, sig, sizeof(sig));

			if (res == true)
			{
				smlen = 0U;
				res = qsc_dilithium87_sign_ex(sm, &smlen, msg, msglen, ctx, ctxlen, sk, fixture_rng);
				res = res && smlen == sizeof(sig) + msglen && qsc_intutils_are_equal8(sm, sig, sizeof(sig)) && qsc_intutils_are_equal8(sm + sizeof(sig), msg, msglen);
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLDSA-87-ACVP-002: case %zu\n", i + 1U);
			}
		}

		res = finish_fixture(stream, res);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));

	return res;
}

/*! \brief Compare ML-DSA-87 verify public fixtures.
 * \return True when all 15 cases match and the file is consumed exactly.
 */
static bool mldsa87_verify_test(void)
{
	uint8_t pk[QSC_DILITHIUM87_PUBLICKEY_SIZE];
	uint8_t msg[QSA_MESSAGE_SIZE];
	uint8_t ctx[QSA_CONTEXT_SIZE];
	uint8_t sm[QSC_DILITHIUM87_SIGNATURE_SIZE + QSA_MESSAGE_SIZE];
	uint8_t output[QSA_MESSAGE_SIZE];
	uint8_t expected[1U];
	size_t msglen;
	size_t ctxlen;
	size_t outlen;
	bool valid;
	FILE* stream;
	bool res;

	stream = fopen("87-verify.bin", "rb");
	res = (stream != NULL);

	if (res == true)
	{
		for (size_t i = 0U; i < 15U && res; ++i)
		{
			res = read_message(stream, msg, &msglen, ctx, &ctxlen) && read_field(stream, pk, sizeof(pk)) && read_field(stream, sm, QSC_DILITHIUM87_SIGNATURE_SIZE) && read_field(stream, expected, sizeof(expected));

			if (res == true)
			{
				qsc_memutils_copy(sm + QSC_DILITHIUM87_SIGNATURE_SIZE, msg, msglen);
				outlen = 0U;
				valid = qsc_dilithium87_verify_ex(output, &outlen, ctx, ctxlen, sm, QSC_DILITHIUM87_SIGNATURE_SIZE + msglen, pk);
				res = valid == (expected[0U] != 0U);
				res = res && (valid ? (outlen == msglen && qsc_intutils_are_equal8(output, msg, msglen)) : outlen == 0U);
			}

			if (res == false)
			{
				printf("Diagnostic QSA-MLDSA-87-ACVP-003: case %zu\n", i + 1U);
			}
		}

		res = finish_fixture(stream, res);
	}

	

	return res;
}

/*! \brief Exercise ML-DSA-87 round trips, context and signature integrity.
 * \return True on every valid recovery and required rejection.
 */
static bool mldsa87_functional_test(void)
{
	uint8_t seed[32U] = { 0U };
	uint8_t pk[QSC_DILITHIUM87_PUBLICKEY_SIZE];
	uint8_t sk[QSC_DILITHIUM87_PRIVATEKEY_SIZE];
	uint8_t msg[64U] = { 0U };
	uint8_t ctx[256U] = { 0U };
	uint8_t sm[QSC_DILITHIUM87_SIGNATURE_SIZE + sizeof(msg)];
	uint8_t output[sizeof(msg)];
	size_t smlen;
	size_t outlen;
	size_t ctxlen;
	bool res = true;

	for (size_t i = 0U; i < 16U && res; ++i)
	{
		seed[0U] = (uint8_t)i;
		msg[0U] = (uint8_t)(i + 1U);
		ctxlen = i % 2U == 0U ? 0U : 255U;
		qsc_dilithium87_seeded_generate_keypair(pk, sk, seed);
		smlen = 0U;
		res = qsc_dilithium87_sign_ex(sm, &smlen, msg, sizeof(msg), ctx, ctxlen, sk, fixture_rng);

		if (res == true && smlen == sizeof(sm))
		{
			res = qsc_dilithium87_verify_ex(output, &outlen, ctx, ctxlen, sm, smlen, pk);
			res = res && outlen == sizeof(msg) && qsc_intutils_are_equal8(output, msg, sizeof(msg));

			if (res == true)
			{
				sm[0U] ^= 1U;
				res = !qsc_dilithium87_verify_ex(output, &outlen, ctx, ctxlen, sm, smlen, pk) && outlen == 0U;
				sm[0U] ^= 1U;
				res = !qsc_dilithium87_verify_ex(output, &outlen, ctx, ctxlen == 0U ? 1U : 0U, sm, smlen, pk) && outlen == 0U && res;
				res = !qsc_dilithium87_verify_ex(output, &outlen, ctx, ctxlen, sm, QSC_DILITHIUM87_SIGNATURE_SIZE - 1U, pk) && outlen == 0U && res;
				res = !qsc_dilithium87_sign_ex(sm, &smlen, msg, sizeof(msg), ctx, sizeof(ctx), sk, fixture_rng) && res;
			}
		}
		else
		{
			res = false;
		}

		if (res == false)
		{
			printf("Diagnostic QSA-MLDSA-87-FUNC-001: case %zu\n", i + 1U);
		}
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));

	return res;
}
#endif

/*! \brief Run all applicable named groups in order.
 * \return Zero if all groups pass; one otherwise.
 */
int main(void)
{
	unsigned int failures = 0U;

	puts("QRCS QSA-08A ML-DSA Native Qualification");
#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_44)
	report("QSA-MLDSA-44-ACVP-001", mldsa44_keygen_test(), 25U, &failures);
	report("QSA-MLDSA-44-ACVP-002", mldsa44_sign_test(), 15U, &failures);
	report("QSA-MLDSA-44-ACVP-003", mldsa44_verify_test(), 15U, &failures);
	report("QSA-MLDSA-44-FUNC-001", mldsa44_functional_test(), 16U, &failures);
#endif
#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_65)
	report("QSA-MLDSA-65-ACVP-001", mldsa65_keygen_test(), 25U, &failures);
	report("QSA-MLDSA-65-ACVP-002", mldsa65_sign_test(), 15U, &failures);
	report("QSA-MLDSA-65-ACVP-003", mldsa65_verify_test(), 15U, &failures);
	report("QSA-MLDSA-65-FUNC-001", mldsa65_functional_test(), 16U, &failures);
#endif
#if !defined(QSA_SELECTED_ONLY) || defined(QSA_SELECTED_87)
	report("QSA-MLDSA-87-ACVP-001", mldsa87_keygen_test(), 25U, &failures);
	report("QSA-MLDSA-87-ACVP-002", mldsa87_sign_test(), 15U, &failures);
	report("QSA-MLDSA-87-ACVP-003", mldsa87_verify_test(), 15U, &failures);
	report("QSA-MLDSA-87-FUNC-001", mldsa87_functional_test(), 16U, &failures);
#endif
	printf("SUMMARY %u failed\n", failures);

	return failures == 0U ? 0 : 1;
}
