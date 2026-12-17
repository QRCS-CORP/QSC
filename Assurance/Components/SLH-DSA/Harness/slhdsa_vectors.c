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

#include "sphincsplus.h"
#include "memutils.h"
#include "intutils.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/*! \def QSA_CAT_INNER
 * \brief Concatenate the configured qualified API prefix and suffix.
 */
#define QSA_CAT_INNER(a, b) a##b
/*! \def QSA_CAT
 * \brief Expand the API prefix before concatenation.
 */
#define QSA_CAT(a, b) QSA_CAT_INNER(a, b)
/*! \def QSA_API
 * \brief Select a parameter-qualified API at compile time.
 */
#define QSA_API(s) QSA_CAT(QSA_PREFIX, s)
/*! \def QSA_MAX_MESSAGE
 * \brief Maximum retained public fixture message length.
 */
#define QSA_MAX_MESSAGE 8192U
/*! \def QSA_GUARD
 * \brief Size of the output sentinel.
 */
#define QSA_GUARD 16U

/*! \brief Public deterministic fixture state; process-local and sequential. */
static uint8_t randomizer[3U * QSA_N];
/*! \brief Requested deterministic fixture randomizer length. */
static size_t randomizer_length;
/*! \brief Key-generation seed buffer. */
static uint8_t seeds[3U * QSA_N];
/*! \brief Public fixture signing key. */
static uint8_t sk[4U * QSA_N];
/*! \brief Public fixture public key. */
static uint8_t pk[2U * QSA_N];
/*! \brief Expected signing key from public corpus. */
static uint8_t expected_sk[4U * QSA_N];
/*! \brief Expected public key from public corpus. */
static uint8_t expected_pk[2U * QSA_N];
/*! \brief Signature output with trailing sentinel and attached-message space. */
static uint8_t sig[QSA_SIG + QSA_MAX_MESSAGE + QSA_GUARD];
/*! \brief Expected signature from public corpus. */
static uint8_t expected_sig[QSA_SIG];
/*! \brief Public variable-length fixture message. */
static uint8_t msg[QSA_MAX_MESSAGE];
/*! \brief Public context including one invalid-length position. */
static uint8_t ctx[256U];
/*! \brief Recovered attached message and sentinel. */
static uint8_t recovered[QSA_MAX_MESSAGE + QSA_GUARD];

/*! \brief Supply exact synthetic random bytes. \param output Destination. \param length Requested size. \return True only for the registered size. */
static bool fixture_rng(uint8_t* output, size_t length)
{
	if (output == NULL || length != randomizer_length)
	{
		return false;
	}

	qsc_memutils_copy(output, randomizer, length);

	return true;
}

/*! \brief Simulate RNG failure. \param output Ignored destination. \param length Ignored size. \return False. */
static bool rejected_rng(uint8_t* output, size_t length)
{
	(void)output;
	(void)length;

	return false;
}

/*! \brief Read exact bytes from a fixture. \param stream Open input file. \param output Writable array. \param size Number of bytes. \return True on exact read. */
static bool read_bytes(FILE* stream, uint8_t* output, size_t size)
{
	return size == 0U || fread(output, 1U, size, stream) == size;
}

/*! \brief Read a 32-bit little-endian fixture integer. \param stream Open input file. \param value Destination. \return True on exact read. */
static bool read_u32(FILE* stream, uint32_t* value)
{
	uint8_t buf[4U];

	if (!read_bytes(stream, buf, sizeof(buf)))
	{
		return false;
	}

	*value = qsc_intutils_le8to32(buf);

	return true;
}

/*! \brief Check a trailing sentinel. \param output Sentinel address. \return True if all bytes are unchanged. */
static bool check_guard(const uint8_t* output)
{
	for (size_t i = 0U; i < QSA_GUARD; ++i)
	{
		if (output[i] != 0xA5U)
		{
			return false;
		}
	}

	return true;
}

/*! \brief Report one named test group. \param name Stable suffix. \param count Executed cases. \param success Outcome. \return True on success. */
static bool report(const char* name, size_t count, bool success)
{
	printf("%s QSA-SLHDSA-%s-%s %zu\n", success ? "PASS" : "FAIL", QSA_LABEL, name, count);
	fflush(stdout);

	return success;
}

#if !defined(QSA_SELECTED)
/*! \brief Compare seeded key generation with public FIPS 205 vectors. \return True on all byte-exact comparisons. */
static bool keygen_test(void)
{
	FILE* stream;
	uint32_t count;
	uint32_t tc;
	size_t completed;
	bool res;

	stream = fopen("keygen.bin", "rb");
	completed = 0U;
	res = stream != NULL && read_u32(stream, &count) && count != 0U;

	if (res)
	{
		for (uint32_t i = 0U; i < count; ++i)
		{
			res = read_u32(stream, &tc) && read_bytes(stream, seeds, sizeof(seeds)) && read_bytes(stream, expected_pk, sizeof(expected_pk)) && read_bytes(stream, expected_sk, sizeof(expected_sk));

			if (res)
			{
				res = QSA_API(_generate_seeded_keypair)(pk, sk, seeds) &&
					qsc_memutils_are_equal(pk, expected_pk, sizeof(pk)) && qsc_memutils_are_equal(sk, expected_sk, sizeof(sk));
			}

			if (!res)
			{
				printf("Keygen fixture index %u failed\n", (unsigned int)i);
				break;
			}

			++completed;
		}

		res = res && fgetc(stream) == EOF;
	}

	if (stream != NULL)
	{
		fclose(stream);
	}

	return report("ACVP-KEYGEN-001", completed, res);
}

/*! \brief Compare external pure or prehash signatures with public vectors. \return True on exact signature and length matches. */
static bool signature_test(void)
{
	FILE* stream;
	uint32_t count;
	uint32_t tc;
	uint32_t alg;
	uint32_t det;
	uint32_t mlen;
	uint32_t clen;
	size_t slen;
	size_t completed;
	bool res;
	bool policy;

	stream = fopen("sign.bin", "rb");
	completed = 0U;
	res = stream != NULL && read_u32(stream, &count) && count != 0U;

	if (res)
	{
		for (uint32_t i = 0U; i < count; ++i)
		{
			res = read_u32(stream, &tc) && read_u32(stream, &alg) && read_u32(stream, &det) &&
				read_u32(stream, &mlen) && read_u32(stream, &clen) && mlen <= sizeof(msg) && clen <= 255U &&
				read_bytes(stream, sk, sizeof(sk)) && read_bytes(stream, randomizer, QSA_N) &&
				read_bytes(stream, msg, mlen) && read_bytes(stream, ctx, clen) && read_bytes(stream, expected_sig, QSA_SIG);
			policy = res && QSA_N > 16U && (alg == 1U || alg == 3U);
			if (!res)
			{
				printf("Signature fixture read failed at index %u\n", (unsigned int)i);
				break;
			}

			randomizer_length = QSA_N;
			slen = 0U;
			qsc_memutils_set_value(sig + QSA_SIG, QSA_GUARD, 0xA5U);

			if (res && alg == 0U)
			{
				if (det == 1U)
				{
					res = QSA_API(_sign_detached_deterministic)(sig, &slen, msg, mlen, ctx, clen, sk);
				}
				else
				{
					res = QSA_API(_sign_detached)(sig, &slen, msg, mlen, ctx, clen, sk, fixture_rng);
				}
			}
#if QSA_PREHASH
			else if (res && alg >= 1U && alg <= 4U)
			{
				if (det == 1U)
				{
					res = QSA_API(_sign_prehash_deterministic)(sig, &slen, msg, mlen, ctx, clen, (qsc_sphincsplus_prehash_algorithm)alg, sk);
				}
				else
				{
					res = QSA_API(_sign_prehash)(sig, &slen, msg, mlen, ctx, clen, (qsc_sphincsplus_prehash_algorithm)alg, sk, fixture_rng);
				}
			}
#endif
			else
			{
				res = false;
			}

			if (policy)
			{
				res = !res && slen == 0U && check_guard(sig + QSA_SIG);
				printf("PREHASH-POLICY %s SIGN fixture %u algorithm %u deterministic %u expected rejection\n",
					res ? "PASS" : "FAIL", (unsigned int)tc, (unsigned int)alg, (unsigned int)det);
			}
			else
			{
				res = res && slen == QSA_SIG && check_guard(sig + QSA_SIG) && qsc_memutils_are_equal(sig, expected_sig, QSA_SIG);
			}

			if (!res)
			{
				printf("Signature fixture %u index %u algorithm %u deterministic %u length %zu failed\n", (unsigned int)tc, (unsigned int)i, (unsigned int)alg, (unsigned int)det, slen);
				break;
			}

			++completed;
		}

		res = res && fgetc(stream) == EOF;
	}

	if (stream != NULL)
	{
		fclose(stream);
	}

	return report("SIGN-FIXTURES-001", completed, res);
}

/*! \brief Compare external verification with public positive and negative fixtures. \return True when all decisions agree. */
static bool verification_test(void)
{
	FILE* stream;
	uint32_t count;
	uint32_t tc;
	uint32_t alg;
	uint32_t passed;
	uint32_t mlen;
	uint32_t clen;
	size_t completed;
	bool res;
	bool actual;
	bool policy;

	stream = fopen("verify.bin", "rb");
	completed = 0U;
	res = stream != NULL && read_u32(stream, &count) && count != 0U;

	if (res)
	{
		for (uint32_t i = 0U; i < count; ++i)
		{
			res = read_u32(stream, &tc) && read_u32(stream, &alg) && read_u32(stream, &passed) &&
				read_u32(stream, &mlen) && read_u32(stream, &clen) && mlen <= sizeof(msg) && clen <= 255U &&
				read_bytes(stream, pk, sizeof(pk)) && read_bytes(stream, msg, mlen) &&
				read_bytes(stream, ctx, clen) && read_bytes(stream, sig, QSA_SIG);
			policy = res && QSA_N > 16U && (alg == 1U || alg == 3U);
			if (!res)
			{
				printf("Verification fixture read failed at index %u\n", (unsigned int)i);
				break;
			}

			actual = false;

			if (res && alg == 0U)
			{
				actual = QSA_API(_verify_detached)(sig, QSA_SIG, msg, mlen, ctx, clen, pk);
			}
#if QSA_PREHASH
			else if (res && alg >= 1U && alg <= 4U)
			{
				actual = QSA_API(_verify_prehash)(sig, QSA_SIG, msg, mlen, ctx, clen, (qsc_sphincsplus_prehash_algorithm)alg, pk);
			}
#endif
			else
			{
				res = false;
			}

			res = res && actual == (!policy && passed != 0U);

			if (policy)
			{
				printf("PREHASH-POLICY %s VERIFY fixture %u algorithm %u corpus decision %u expected rejection\n",
					res ? "PASS" : "FAIL", (unsigned int)tc, (unsigned int)alg, (unsigned int)passed);
			}

			if (!res)
			{
				printf("Verification fixture %u index %u algorithm %u expected %u actual %u failed\n", (unsigned int)tc, (unsigned int)i, (unsigned int)alg, (unsigned int)passed, (unsigned int)actual);
				break;
			}

			++completed;
		}

		res = res && fgetc(stream) == EOF;
	}

	if (stream != NULL)
	{
		fclose(stream);
	}

	return report("VERIFY-FIXTURES-001", completed, res);
}
#endif

/*! \brief Exercise seeded/random key generation, attached signatures, context and output bounds. \return True on the registered lifecycle checks. */
static bool lifecycle_test(void)
{
	const uint8_t input[9U] = { 1U, 7U, 5U, 2U, 3U, 9U, 8U, 0U, 4U };
	size_t slen;
	size_t mlen;
	bool res;

	for (size_t i = 0U; i < sizeof(seeds); ++i)
	{
		seeds[i] = (uint8_t)(i + 1U);
	}

	qsc_memutils_copy(randomizer, seeds, sizeof(seeds));
	randomizer_length = sizeof(seeds);
	res = QSA_API(_generate_keypair)(pk, sk, fixture_rng);
	qsc_memutils_copy(expected_pk, pk, sizeof(pk));
	qsc_memutils_copy(expected_sk, sk, sizeof(sk));
	res = QSA_API(_generate_seeded_keypair)(pk, sk, seeds) && res;
	res = qsc_memutils_are_equal(pk, expected_pk, sizeof(pk)) && qsc_memutils_are_equal(sk, expected_sk, sizeof(sk)) && res;

	qsc_memutils_set_value(ctx, sizeof(ctx), 0x36U);
	qsc_memutils_set_value(randomizer, QSA_N, 0x71U);
	randomizer_length = QSA_N;
	qsc_memutils_set_value(sig + QSA_SIG + sizeof(input), QSA_GUARD, 0xA5U);
	slen = 0U;
	res = QSA_API(_seeded_sign_ex)(sig, &slen, input, sizeof(input), ctx, 255U, sk, randomizer) && res;
	res = slen == QSA_SIG + sizeof(input) && check_guard(sig + QSA_SIG + sizeof(input)) && res;

	if (slen == QSA_SIG + sizeof(input))
	{
		mlen = 0U;
		qsc_memutils_set_value(recovered + sizeof(input), QSA_GUARD, 0xA5U);
		res = QSA_API(_verify_ex)(recovered, &mlen, ctx, 255U, sig, slen, pk) && res;
		res = mlen == sizeof(input) && qsc_memutils_are_equal(recovered, input, sizeof(input)) && check_guard(recovered + sizeof(input)) && res;
		ctx[0U] ^= 1U;
		mlen = 0U;
		res = !QSA_API(_verify_ex)(recovered, &mlen, ctx, 255U, sig, slen, pk) && res;
		ctx[0U] ^= 1U;
		sig[0U] ^= 1U;
		res = !QSA_API(_verify_ex)(recovered, &mlen, ctx, 255U, sig, slen, pk) && res;
		sig[0U] ^= 1U;
	}

#if !defined(QSA_SELECTED)
	slen = 0U;
	res = !QSA_API(_sign_detached)(sig, &slen, input, sizeof(input), ctx, 256U, sk, fixture_rng) && slen == 0U && res;
	res = !QSA_API(_sign_detached)(sig, &slen, input, sizeof(input), ctx, 1U, sk, rejected_rng) && slen == 0U && res;
	res = !QSA_API(_verify_detached)(sig, QSA_SIG - 1U, input, sizeof(input), ctx, 1U, pk) && res;
#if QSA_PREHASH
	res = !QSA_API(_sign_prehash_deterministic)(sig, &slen, input, sizeof(input), ctx, 1U, (qsc_sphincsplus_prehash_algorithm)0, sk) && res;
#endif
#endif

	return report("LIFECYCLE-001", 1U, res);
}

/*! \brief Measure signing and verification of a public empty message and check attached compatibility. \return True on round trip. */
static bool attached_test(void)
{
	const uint8_t empty = 0U;
	clock_t start;
	clock_t mid;
	clock_t end;
	size_t slen;
	size_t mlen;
	bool res;

	randomizer_length = QSA_N;
	slen = 0U;
	mlen = 1U;
	start = clock();
	res = QSA_API(_sign)(sig, &slen, &empty, 0U, sk, fixture_rng);
	mid = clock();
	res = res && slen == QSA_SIG && QSA_API(_verify)(recovered, &mlen, sig, slen, pk) && mlen == 0U;
	end = clock();
	printf("PERF %s sign_ms %.3f verify_ms %.3f\n", QSA_LABEL, 1000.0 * (double)(mid - start) / CLOCKS_PER_SEC, 1000.0 * (double)(end - mid) / CLOCKS_PER_SEC);

	return report("ATTACHED-001", 1U, res);
}

/*! \brief Run each named test directly. \return Zero when all applicable groups pass. */
int main(void)
{
	size_t failed;

	failed = 0U;
	printf("QRCS QSA-08B SLH-DSA qualification %s\n", QSA_LABEL);

#if !defined(QSA_SELECTED) && QSA_PREHASH
	if (!keygen_test())
	{
		++failed;
	}

	if (!signature_test())
	{
		++failed;
	}

	if (!verification_test())
	{
		++failed;
	}
#endif

	if (!lifecycle_test())
	{
		++failed;
	}

	if (!attached_test())
	{
		++failed;
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(expected_sk, sizeof(expected_sk));
	qsc_memutils_secure_erase(seeds, sizeof(seeds));
	qsc_memutils_secure_erase(randomizer, sizeof(randomizer));
	printf("SUMMARY %zu failed\n", failed);

	return failed == 0U ? EXIT_SUCCESS : EXIT_FAILURE;
}
