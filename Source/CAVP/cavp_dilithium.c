/* 2026 Quantum Resistant Cryptographic Solutions Corporation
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

#include "cavp_dilithium.h"
#include "cavp_signature_kat.h"
#include "dilithium.h"

/*! \brief Maximum message size represented in the supplied signature vectors. */
#define CAVP_DILITHIUM_MESSAGE_MAX 8192U
/*! \brief Maximum FIPS context size in bytes. */
#define CAVP_DILITHIUM_CONTEXT_MAX 255U

/*! \brief Seeded key generation callback for a single parameter set.
 * \param pk: Output of the selected public-key size.
 * \param sk: Output of the selected private-key size.
 * \param seed: Input of the selected key-generation seed size.
 */
typedef void (*cavp_dilithium_keygen_fn)(uint8_t* pk, uint8_t* sk, const uint8_t* seed);

/*! \brief Attached signature callback with context and explicit randomness provider.
 * \param sm: Output of signature size plus message length.
 * \param smlen: Receives output length.
 * \param msg: Message input.
 * \param msglen: Message length.
 * \param ctx: Context input.
 * \param ctxlen: Context length.
 * \param sk: Private key of selected parameter size.
 * \param rng: Randomness callback, NULL for deterministic KATs.
 * \return True on successful signing.
 */
typedef bool (*cavp_dilithium_sign_fn)(uint8_t* sm, size_t* smlen, const uint8_t* msg, size_t msglen, const uint8_t* ctx, size_t ctxlen, const uint8_t* sk, bool (*rng)(uint8_t*, size_t));

/*! \brief Attached signature verification callback.
 * \param msg: Output buffer for recovered message.
 * \param msglen: Receives recovered length.
 * \param ctx: Context input.
 * \param ctxlen: Context length.
 * \param sm: Signed-message input.
 * \param smlen: Signed-message length.
 * \param pk: Public key of selected parameter size.
 * \return True on successful verification.
 */
typedef bool (*cavp_dilithium_verify_fn)(uint8_t* msg, size_t* msglen, const uint8_t* ctx, size_t ctxlen, const uint8_t* sm, size_t smlen, const uint8_t* pk);

/*! \brief Compare every seeded key pair in a supplied parameter-specific file.
 * \param path: Vector file relative to CAVP working directory.
 * \param first: First expected test identifier.
 * \param count: Exact number of expected vectors.
 * \param pklen: Public key size.
 * \param sklen: Private key size.
 * \param seedlen: Key generation seed size.
 * \param generate: Matching parameter-specific or configured callback.
 * \return True if every vector matches and no additional records remain.
 */
static bool dilithium_keygen_kat(const char* path, size_t first, size_t count, size_t pklen, size_t sklen, size_t seedlen, cavp_dilithium_keygen_fn generate)
{
	FILE* fp;
	uint8_t pk[QSC_DILITHIUM87_PUBLICKEY_SIZE] = { 0U };
	uint8_t sk[QSC_DILITHIUM87_PRIVATEKEY_SIZE] = { 0U };
	uint8_t expectedpk[QSC_DILITHIUM87_PUBLICKEY_SIZE] = { 0U };
	uint8_t expectedsk[QSC_DILITHIUM87_PRIVATEKEY_SIZE] = { 0U };
	uint8_t seed[QSC_DILITHIUM_SEED_SIZE] = { 0U };
	bool res;

	fp = qsc_fileutils_open(path, qsc_fileutils_mode_read, false);
	res = fp != NULL;

	if (res == true)
	{
		for (size_t i = 0U; i < count && res == true; ++i)
		{
			res = cavp_signature_read_id(fp, first + i) && cavp_signature_read_exact(fp, "Seed = ", seed, seedlen) &&
				cavp_signature_read_exact(fp, "Pubkey = ", expectedpk, pklen) && cavp_signature_read_exact(fp, "Prikey = ", expectedsk, sklen);

			if (res == true)
			{
				generate(pk, sk, seed);
				res = res && qsc_memutils_are_equal(pk, expectedpk, pklen) && qsc_memutils_are_equal(sk, expectedsk, sklen);
			}

			if (res == false)
			{
				cavp_signature_diagnostic(path, first + i);
			}
		}

		if (res == true)
		{
			res = cavp_signature_read_id(fp, 0U);
		}

		qsc_fileutils_close(fp);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(expectedsk, sizeof(expectedsk));
	qsc_memutils_secure_erase(seed, sizeof(seed));

	return res;
}

/*! \brief Compare every signature and verify recovered messages in one vector file.
 * \param path: Vector file relative to CAVP working directory.
 * \param first: First expected test identifier.
 * \param count: Exact number of expected vectors.
 * \param pklen: Public key size.
 * \param sklen: Private key size.
 * \param siglen: Exact signature size.
 * \param sign: Matching attached signing callback.
 * \param verify: Matching attached verification callback.
 * \return True if all signatures match, messages recover, and EOF is clean.
 */
static bool dilithium_siggen_kat(const char* path, size_t first, size_t count, size_t pklen, size_t sklen, size_t siglen, cavp_dilithium_sign_fn sign, cavp_dilithium_verify_fn verify)
{
	FILE* fp;
	uint8_t pk[QSC_DILITHIUM87_PUBLICKEY_SIZE] = { 0U };
	uint8_t sk[QSC_DILITHIUM87_PRIVATEKEY_SIZE] = { 0U };
	uint8_t msg[CAVP_DILITHIUM_MESSAGE_MAX] = { 0U };
	uint8_t recovered[CAVP_DILITHIUM_MESSAGE_MAX] = { 0U };
	uint8_t ctx[CAVP_DILITHIUM_CONTEXT_MAX] = { 0U };
	uint8_t* sm;
	uint8_t* expected;
	size_t mlen;
	size_t clen;
	size_t rlen;
	size_t smlen;
	bool res;

	sm = (uint8_t*)qsc_memutils_malloc(siglen + sizeof(msg));
	expected = (uint8_t*)qsc_memutils_malloc(siglen);
	fp = qsc_fileutils_open(path, qsc_fileutils_mode_read, false);
	res = sm != NULL && expected != NULL && fp != NULL;

	if (res == true)
	{
		for (size_t i = 0U; i < count && res == true; ++i)
		{
			smlen = 0U;
			rlen = 0U;
			res = cavp_signature_read_id(fp, first + i) &&
				cavp_signature_read_hex(fp, "Message = ", msg, sizeof(msg), &mlen) && cavp_signature_read_exact(fp, "Pubkey = ", pk, pklen) &&
				cavp_signature_read_exact(fp, "Prikey = ", sk, sklen) &&
				cavp_signature_read_hex(fp, "Context = ", ctx, sizeof(ctx), &clen) && cavp_signature_read_exact(fp, "Signature = ", expected, siglen);

			if (res == true)
			{
				res = sign(sm, &smlen, msg, mlen, ctx, clen, sk, NULL) && smlen == siglen + mlen &&
					qsc_memutils_are_equal(sm, expected, siglen) && verify(recovered, &rlen, ctx, clen, sm, smlen, pk) &&
					rlen == mlen && (mlen == 0U || qsc_memutils_are_equal(recovered, msg, mlen));
			}

			if (res == false)
			{
				cavp_signature_diagnostic(path, first + i);
			}
		}

		if (res == true)
		{
			res = cavp_signature_read_id(fp, 0U);
		}
	}

	if (fp != NULL)
	{
		qsc_fileutils_close(fp);
	}

	if (sm != NULL)
	{
		qsc_memutils_alloc_free(sm);
	}

	if (expected != NULL)
	{
		qsc_memutils_alloc_free(expected);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));

	return res;
}

/*! \brief Run the ML-DSA-44 keygen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool dilithium_44_keygen_test(void)
{
	return dilithium_keygen_kat(CAVP_MLDSA_KEYGEN_44_KAT, 1U, 25U, QSC_DILITHIUM44_PUBLICKEY_SIZE, QSC_DILITHIUM44_PRIVATEKEY_SIZE, QSC_DILITHIUM_SEED_SIZE, qsc_dilithium44_seeded_generate_keypair);
}

/*! \brief Run the ML-DSA-44 siggen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool dilithium_44_siggen_test(void)
{
	return dilithium_siggen_kat(CAVP_MLDSA_SIGGEN_44_KAT, 1U, 15U, QSC_DILITHIUM44_PUBLICKEY_SIZE, QSC_DILITHIUM44_PRIVATEKEY_SIZE, QSC_DILITHIUM44_SIGNATURE_SIZE, qsc_dilithium44_sign_ex, qsc_dilithium44_verify_ex);
}

/*! \brief Run the ML-DSA-65 keygen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool dilithium_65_keygen_test(void)
{
	return dilithium_keygen_kat(CAVP_MLDSA_KEYGEN_65_KAT, 26U, 25U, QSC_DILITHIUM65_PUBLICKEY_SIZE, QSC_DILITHIUM65_PRIVATEKEY_SIZE, QSC_DILITHIUM_SEED_SIZE, qsc_dilithium65_seeded_generate_keypair);
}

/*! \brief Run the ML-DSA-65 siggen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool dilithium_65_siggen_test(void)
{
	return dilithium_siggen_kat(CAVP_MLDSA_SIGGEN_65_KAT, 31U, 15U, QSC_DILITHIUM65_PUBLICKEY_SIZE, QSC_DILITHIUM65_PRIVATEKEY_SIZE, QSC_DILITHIUM65_SIGNATURE_SIZE, qsc_dilithium65_sign_ex, qsc_dilithium65_verify_ex);
}

/*! \brief Run the ML-DSA-87 keygen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool dilithium_87_keygen_test(void)
{
	return dilithium_keygen_kat(CAVP_MLDSA_KEYGEN_87_KAT, 51U, 25U, QSC_DILITHIUM87_PUBLICKEY_SIZE, QSC_DILITHIUM87_PRIVATEKEY_SIZE, QSC_DILITHIUM_SEED_SIZE, qsc_dilithium87_seeded_generate_keypair);
}

/*! \brief Run the ML-DSA-87 siggen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool dilithium_87_siggen_test(void)
{
	return dilithium_siggen_kat(CAVP_MLDSA_SIGGEN_87_KAT, 61U, 15U, QSC_DILITHIUM87_PUBLICKEY_SIZE, QSC_DILITHIUM87_PRIVATEKEY_SIZE, QSC_DILITHIUM87_SIGNATURE_SIZE, qsc_dilithium87_sign_ex, qsc_dilithium87_verify_ex);
}

/*! \brief Check the existing configured keygen interface.
 * \return True if every selected parameter vector passes.
 */
static bool dilithium_configured_keygen_test(void)
{
#if defined(QSC_DILITHIUM_S1P44)
	return dilithium_keygen_kat(CAVP_MLDSA_KEYGEN_44_KAT, 1U, 25U, QSC_DILITHIUM_PUBLICKEY_SIZE, QSC_DILITHIUM_PRIVATEKEY_SIZE, QSC_DILITHIUM_GENERATE_SEED_SIZE, qsc_dilithium_seeded_generate_keypair);
#elif defined(QSC_DILITHIUM_S3P65)
	return dilithium_keygen_kat(CAVP_MLDSA_KEYGEN_65_KAT, 26U, 25U, QSC_DILITHIUM_PUBLICKEY_SIZE, QSC_DILITHIUM_PRIVATEKEY_SIZE, QSC_DILITHIUM_GENERATE_SEED_SIZE, qsc_dilithium_seeded_generate_keypair);
#elif defined(QSC_DILITHIUM_S5P87)
	return dilithium_keygen_kat(CAVP_MLDSA_KEYGEN_87_KAT, 51U, 25U, QSC_DILITHIUM_PUBLICKEY_SIZE, QSC_DILITHIUM_PRIVATEKEY_SIZE, QSC_DILITHIUM_GENERATE_SEED_SIZE, qsc_dilithium_seeded_generate_keypair);
#else
	return false;
#endif
}

/*! \brief Check the existing configured siggen interface.
 * \return True if every selected parameter vector passes.
 */
static bool dilithium_configured_siggen_test(void)
{
#if defined(QSC_DILITHIUM_S1P44)
	return dilithium_siggen_kat(CAVP_MLDSA_SIGGEN_44_KAT, 1U, 15U, QSC_DILITHIUM_PUBLICKEY_SIZE, QSC_DILITHIUM_PRIVATEKEY_SIZE, QSC_DILITHIUM_SIGNATURE_SIZE, qsc_dilithium_sign_ex, qsc_dilithium_verify_ex);
#elif defined(QSC_DILITHIUM_S3P65)
	return dilithium_siggen_kat(CAVP_MLDSA_SIGGEN_65_KAT, 31U, 15U, QSC_DILITHIUM_PUBLICKEY_SIZE, QSC_DILITHIUM_PRIVATEKEY_SIZE, QSC_DILITHIUM_SIGNATURE_SIZE, qsc_dilithium_sign_ex, qsc_dilithium_verify_ex);
#elif defined(QSC_DILITHIUM_S5P87)
	return dilithium_siggen_kat(CAVP_MLDSA_SIGGEN_87_KAT, 61U, 15U, QSC_DILITHIUM_PUBLICKEY_SIZE, QSC_DILITHIUM_PRIVATEKEY_SIZE, QSC_DILITHIUM_SIGNATURE_SIZE, qsc_dilithium_sign_ex, qsc_dilithium_verify_ex);
#else
	return false;
#endif
}

/*! \brief Execute configured and independent ML-DSA qualification tests in order. */
void cavp_dilithium_run(void)
{
	cavp_print_line("Running the NIST ACVP ML-DSA tests, including independent parameter sets.");
	cavp_print_line("Known-answer comparisons use the supplied vectors; self-consistency tests are separately identified.");

	if (dilithium_configured_keygen_test() == true)
	{
		cavp_print_line("Success! Passed the ML-DSA ACVP key generation KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the ML-DSA ACVP key generation KAT tests.");
	}

	if (dilithium_configured_siggen_test() == true)
	{
		cavp_print_line("Success! Passed the ML-DSA ACVP signature generation KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the ML-DSA ACVP signature generation KAT tests.");
	}

	if (dilithium_44_keygen_test() == true)
	{
		cavp_print_line("Success! Passed the ML-DSA-44 independent key generation KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the ML-DSA-44 independent key generation KAT tests.");
	}

	if (dilithium_44_siggen_test() == true)
	{
		cavp_print_line("Success! Passed the ML-DSA-44 independent signature generation and verification KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the ML-DSA-44 independent signature generation and verification KAT tests.");
	}

	if (dilithium_65_keygen_test() == true)
	{
		cavp_print_line("Success! Passed the ML-DSA-65 independent key generation KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the ML-DSA-65 independent key generation KAT tests.");
	}

	if (dilithium_65_siggen_test() == true)
	{
		cavp_print_line("Success! Passed the ML-DSA-65 independent signature generation and verification KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the ML-DSA-65 independent signature generation and verification KAT tests.");
	}

	if (dilithium_87_keygen_test() == true)
	{
		cavp_print_line("Success! Passed the ML-DSA-87 independent key generation KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the ML-DSA-87 independent key generation KAT tests.");
	}

	if (dilithium_87_siggen_test() == true)
	{
		cavp_print_line("Success! Passed the ML-DSA-87 independent signature generation and verification KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the ML-DSA-87 independent signature generation and verification KAT tests.");
	}
}
