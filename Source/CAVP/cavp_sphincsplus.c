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

#include "cavp_sphincsplus.h"
#include "cavp_signature_kat.h"
#include "sphincsplus.h"

/*! \brief Maximum message size represented in the supplied signature vectors. */
#define CAVP_SPHINCSPLUS_MESSAGE_MAX 8192U
/*! \brief Maximum FIPS context size in bytes. */
#define CAVP_SPHINCSPLUS_CONTEXT_MAX 255U

/*! \brief Seeded key generation callback for a single parameter set.
 * \param pk: Output of the selected public-key size.
 * \param sk: Output of the selected private-key size.
 * \param seed: Input of the selected key-generation seed size.
 * \return True on success.
 */
typedef bool (*cavp_sphincsplus_keygen_fn)(uint8_t* pk, uint8_t* sk, const uint8_t* seed);

/*! \brief Attached signature callback with context and explicit randomizer.
 * \param sm: Output of signature size plus message length.
 * \param smlen: Receives output length.
 * \param msg: Message input.
 * \param msglen: Message length.
 * \param ctx: Context input.
 * \param ctxlen: Context length.
 * \param sk: Private key of selected parameter size.
 * \param seed: Explicit signing randomizer.
 * \return True on successful signing.
 */
typedef bool (*cavp_sphincsplus_sign_fn)(uint8_t* sm, size_t* smlen, const uint8_t* msg, size_t msglen, const uint8_t* ctx, size_t ctxlen, const uint8_t* sk, const uint8_t* seed);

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
typedef bool (*cavp_sphincsplus_verify_fn)(uint8_t* msg, size_t* msglen, const uint8_t* ctx, size_t ctxlen, const uint8_t* sm, size_t smlen, const uint8_t* pk);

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
static bool sphincsplus_keygen_kat(const char* path, size_t first, size_t count, size_t pklen, size_t sklen, size_t seedlen, cavp_sphincsplus_keygen_fn generate)
{
	FILE* fp;
	uint8_t pk[QSC_SPHINCSPLUS_SHAKE512S_PUBLICKEY_SIZE] = { 0U };
	uint8_t sk[QSC_SPHINCSPLUS_SHAKE512S_PRIVATEKEY_SIZE] = { 0U };
	uint8_t expectedpk[QSC_SPHINCSPLUS_SHAKE512S_PUBLICKEY_SIZE] = { 0U };
	uint8_t expectedsk[QSC_SPHINCSPLUS_SHAKE512S_PRIVATEKEY_SIZE] = { 0U };
	uint8_t seed[QSC_SPHINCSPLUS_SHAKE512S_KEYGEN_SEED_SIZE] = { 0U };
	bool res;

	fp = qsc_fileutils_open(path, qsc_fileutils_mode_read, false);
	res = fp != NULL;

	if (res == true)
	{
		for (size_t i = 0U; i < count && res == true; ++i)
		{
			res = cavp_signature_read_id(fp, first + i) && cavp_signature_read_exact(fp, "Seed = ", seed, seedlen) &&
				cavp_signature_read_exact(fp, "Prikey = ", expectedsk, sklen) && cavp_signature_read_exact(fp, "Pubkey = ", expectedpk, pklen);

			if (res == true)
			{
				res = generate(pk, sk, seed);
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
 * \param seedlen: Explicit signing randomizer size.
 * \param sign: Matching attached signing callback.
 * \param verify: Matching attached verification callback.
 * \return True if all signatures match, messages recover, and EOF is clean.
 */
static bool sphincsplus_siggen_kat(const char* path, size_t first, size_t count, size_t pklen, size_t sklen, size_t siglen, size_t seedlen, cavp_sphincsplus_sign_fn sign, cavp_sphincsplus_verify_fn verify)
{
	FILE* fp;
	uint8_t pk[QSC_SPHINCSPLUS_SHAKE512S_PUBLICKEY_SIZE] = { 0U };
	uint8_t sk[QSC_SPHINCSPLUS_SHAKE512S_PRIVATEKEY_SIZE] = { 0U };
	uint8_t msg[CAVP_SPHINCSPLUS_MESSAGE_MAX] = { 0U };
	uint8_t recovered[CAVP_SPHINCSPLUS_MESSAGE_MAX] = { 0U };
	uint8_t ctx[CAVP_SPHINCSPLUS_CONTEXT_MAX] = { 0U };
	uint8_t seed[QSC_SPHINCSPLUS_SHAKE512S_SIGN_RANDOM_SIZE] = { 0U };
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
				cavp_signature_read_exact(fp, "Prikey = ", sk, sklen) && cavp_signature_read_exact(fp, "Pubkey = ", pk, pklen) &&
				cavp_signature_read_exact(fp, "Seed = ", seed, seedlen) && cavp_signature_read_hex(fp, "Message = ", msg, sizeof(msg), &mlen) &&
				cavp_signature_read_hex(fp, "Context = ", ctx, sizeof(ctx), &clen) && cavp_signature_read_exact(fp, "Signature = ", expected, siglen);

			if (res == true)
			{
				res = sign(sm, &smlen, msg, mlen, ctx, clen, sk, seed) && smlen == siglen + mlen &&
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
	qsc_memutils_secure_erase(seed, sizeof(seed));

	return res;
}

/*! \brief Run the SLH-DSA-SHAKE-128s keygen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool sphincsplus_128s_keygen_test(void)
{
	return sphincsplus_keygen_kat(CAVP_SLHDSA_KEYGEN_SHAKE128_KAT, 11U, 10U, QSC_SPHINCSPLUS_SHAKE128S_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_SHAKE128S_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SHAKE128S_KEYGEN_SEED_SIZE, qsc_sphincsplus_shake128s_generate_seeded_keypair);
}

/*! \brief Run the SLH-DSA-SHAKE-128s siggen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool sphincsplus_128s_siggen_test(void)
{
	return sphincsplus_siggen_kat(CAVP_SLHDSA_SIGGEN_SHAKE128_KAT, 526U, 7U, QSC_SPHINCSPLUS_SHAKE128S_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_SHAKE128S_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE, QSC_SPHINCSPLUS_SHAKE128S_SIGN_RANDOM_SIZE, qsc_sphincsplus_shake128s_seeded_sign_ex, qsc_sphincsplus_shake128s_verify_ex);
}

/*! \brief Run the SLH-DSA-SHAKE-192s keygen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool sphincsplus_192s_keygen_test(void)
{
	return sphincsplus_keygen_kat(CAVP_SLHDSA_KEYGEN_SHAKE192_KAT, 51U, 10U, QSC_SPHINCSPLUS_SHAKE192S_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_SHAKE192S_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SHAKE192S_KEYGEN_SEED_SIZE, qsc_sphincsplus_shake192s_generate_seeded_keypair);
}

/*! \brief Run the SLH-DSA-SHAKE-192s siggen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool sphincsplus_192s_siggen_test(void)
{
	return sphincsplus_siggen_kat(CAVP_SLHDSA_SIGGEN_SHAKE192_KAT, 545U, 7U, QSC_SPHINCSPLUS_SHAKE192S_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_SHAKE192S_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE, QSC_SPHINCSPLUS_SHAKE192S_SIGN_RANDOM_SIZE, qsc_sphincsplus_shake192s_seeded_sign_ex, qsc_sphincsplus_shake192s_verify_ex);
}

/*! \brief Run the SLH-DSA-SHAKE-256s keygen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool sphincsplus_256s_keygen_test(void)
{
	return sphincsplus_keygen_kat(CAVP_SLHDSA_KEYGEN_SHAKE256_KAT, 91U, 10U, QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SHAKE256S_KEYGEN_SEED_SIZE, qsc_sphincsplus_shake256s_generate_seeded_keypair);
}

/*! \brief Run the SLH-DSA-SHAKE-256s siggen known-answer file.
 * \return True if every supplied vector passes.
 */
static bool sphincsplus_256s_siggen_test(void)
{
	return sphincsplus_siggen_kat(CAVP_SLHDSA_SIGGEN_SHAKE256_KAT, 564U, 7U, QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE, QSC_SPHINCSPLUS_SHAKE256S_SIGN_RANDOM_SIZE, qsc_sphincsplus_shake256s_seeded_sign_ex, qsc_sphincsplus_shake256s_verify_ex);
}

/*! \brief Check the existing configured keygen interface.
 * \return True if every selected parameter vector passes.
 */
static bool sphincsplus_configured_keygen_test(void)
{
#if defined(QSC_SPHINCSPLUS_S1S128SHAKERS)
	return sphincsplus_keygen_kat(CAVP_SLHDSA_KEYGEN_SHAKE128_KAT, 11U, 10U, QSC_SPHINCSPLUS_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_GENERATE_SEED_SIZE, qsc_sphincsplus_generate_seeded_keypair);
#elif defined(QSC_SPHINCSPLUS_S3S192SHAKERS)
	return sphincsplus_keygen_kat(CAVP_SLHDSA_KEYGEN_SHAKE192_KAT, 51U, 10U, QSC_SPHINCSPLUS_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_GENERATE_SEED_SIZE, qsc_sphincsplus_generate_seeded_keypair);
#elif defined(QSC_SPHINCSPLUS_S5S256SHAKERS)
	return sphincsplus_keygen_kat(CAVP_SLHDSA_KEYGEN_SHAKE256_KAT, 91U, 10U, QSC_SPHINCSPLUS_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_GENERATE_SEED_SIZE, qsc_sphincsplus_generate_seeded_keypair);
#else
	return false;
#endif
}

/*! \brief Check the existing configured siggen interface.
 * \return True if every selected parameter vector passes.
 */
static bool sphincsplus_configured_siggen_test(void)
{
#if defined(QSC_SPHINCSPLUS_S1S128SHAKERS)
	return sphincsplus_siggen_kat(CAVP_SLHDSA_SIGGEN_SHAKE128_KAT, 526U, 7U, QSC_SPHINCSPLUS_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SIGNATURE_SIZE, QSC_SPHINCSPLUS_SIGN_SEED_SIZE, qsc_sphincsplus_seeded_sign_ex, qsc_sphincsplus_verify_ex);
#elif defined(QSC_SPHINCSPLUS_S3S192SHAKERS)
	return sphincsplus_siggen_kat(CAVP_SLHDSA_SIGGEN_SHAKE192_KAT, 545U, 7U, QSC_SPHINCSPLUS_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SIGNATURE_SIZE, QSC_SPHINCSPLUS_SIGN_SEED_SIZE, qsc_sphincsplus_seeded_sign_ex, qsc_sphincsplus_verify_ex);
#elif defined(QSC_SPHINCSPLUS_S5S256SHAKERS)
	return sphincsplus_siggen_kat(CAVP_SLHDSA_SIGGEN_SHAKE256_KAT, 564U, 7U, QSC_SPHINCSPLUS_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SIGNATURE_SIZE, QSC_SPHINCSPLUS_SIGN_SEED_SIZE, qsc_sphincsplus_seeded_sign_ex, qsc_sphincsplus_verify_ex);
#else
	return false;
#endif
}

/*! \brief Check an independent SHAKE variant where no CAVP vectors are supplied.
 * \param pklen: Public key size.
 * \param sklen: Private key size.
 * \param siglen: Signature size.
 * \param seedlen: Key generation seed size.
 * \param randomlen: Explicit signing randomizer size.
 * \param generate: Parameter-specific seeded generator.
 * \param sign: Parameter-specific seeded attached signer.
 * \param verify: Parameter-specific attached verifier.
 * \return True if the signature roundtrip and negative verification checks pass.
 */
static bool sphincsplus_independent_smoke(size_t pklen, size_t sklen, size_t siglen, size_t seedlen, size_t randomlen, cavp_sphincsplus_keygen_fn generate, cavp_sphincsplus_sign_fn sign, cavp_sphincsplus_verify_fn verify)
{
	uint8_t pk[QSC_SPHINCSPLUS_SHAKE512S_PUBLICKEY_SIZE] = { 0U };
	uint8_t sk[QSC_SPHINCSPLUS_SHAKE512S_PRIVATEKEY_SIZE] = { 0U };
	uint8_t seed[QSC_SPHINCSPLUS_SHAKE512S_KEYGEN_SEED_SIZE] = { 0U };
	uint8_t random[QSC_SPHINCSPLUS_SHAKE512S_SIGN_RANDOM_SIZE] = { 0U };
	const uint8_t msg[] = { 0x51U, 0x53U, 0x43U };
	const uint8_t ctx[] = { 0x01U };
	const uint8_t wrongctx[] = { 0x02U };
	uint8_t recovered[sizeof(msg)] = { 0U };
	uint8_t* sm;
	size_t smlen;
	size_t rlen;
	bool res;

	smlen = 0U;
	rlen = 0U;
	sm = (uint8_t*)qsc_memutils_malloc(siglen + sizeof(msg));
	res = sm != NULL && pklen <= sizeof(pk) && sklen <= sizeof(sk) && seedlen <= sizeof(seed) && randomlen <= sizeof(random);

	if (res == true)
	{
		for (size_t i = 0U; i < seedlen; ++i)
		{
			seed[i] = (uint8_t)i;
		}

		for (size_t i = 0U; i < randomlen; ++i)
		{
			random[i] = (uint8_t)(i + 1U);
		}

		res = generate(pk, sk, seed) && sign(sm, &smlen, msg, sizeof(msg), ctx, sizeof(ctx), sk, random) &&
			smlen == siglen + sizeof(msg) && verify(recovered, &rlen, ctx, sizeof(ctx), sm, smlen, pk) &&
			rlen == sizeof(msg) && qsc_memutils_are_equal(recovered, msg, sizeof(msg));

		if (res == true)
		{
			res = verify(recovered, &rlen, wrongctx, sizeof(wrongctx), sm, smlen, pk) == false;
			sm[0U] ^= 1U;
			res = res && verify(recovered, &rlen, ctx, sizeof(ctx), sm, smlen, pk) == false;
		}
	}

	if (sm != NULL)
	{
		qsc_memutils_alloc_free(sm);
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(seed, sizeof(seed));
	qsc_memutils_secure_erase(random, sizeof(random));

	return res;
}

/*! \brief Run SLH-DSA-SHAKE-128f independent self-consistency checks.
 * \return True if all checks pass.
 */
static bool sphincsplus_128f_smoke_test(void)
{
	return sphincsplus_independent_smoke(QSC_SPHINCSPLUS_SHAKE128F_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_SHAKE128F_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE, QSC_SPHINCSPLUS_SHAKE128F_KEYGEN_SEED_SIZE, QSC_SPHINCSPLUS_SHAKE128F_SIGN_RANDOM_SIZE, qsc_sphincsplus_shake128f_generate_seeded_keypair, qsc_sphincsplus_shake128f_seeded_sign_ex, qsc_sphincsplus_shake128f_verify_ex);
}

/*! \brief Run SLH-DSA-SHAKE-192f independent self-consistency checks.
 * \return True if all checks pass.
 */
static bool sphincsplus_192f_smoke_test(void)
{
	return sphincsplus_independent_smoke(QSC_SPHINCSPLUS_SHAKE192F_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_SHAKE192F_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE, QSC_SPHINCSPLUS_SHAKE192F_KEYGEN_SEED_SIZE, QSC_SPHINCSPLUS_SHAKE192F_SIGN_RANDOM_SIZE, qsc_sphincsplus_shake192f_generate_seeded_keypair, qsc_sphincsplus_shake192f_seeded_sign_ex, qsc_sphincsplus_shake192f_verify_ex);
}

/*! \brief Run SLH-DSA-SHAKE-256f independent self-consistency checks.
 * \return True if all checks pass.
 */
static bool sphincsplus_256f_smoke_test(void)
{
	return sphincsplus_independent_smoke(QSC_SPHINCSPLUS_SHAKE256F_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_SHAKE256F_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE, QSC_SPHINCSPLUS_SHAKE256F_KEYGEN_SEED_SIZE, QSC_SPHINCSPLUS_SHAKE256F_SIGN_RANDOM_SIZE, qsc_sphincsplus_shake256f_generate_seeded_keypair, qsc_sphincsplus_shake256f_seeded_sign_ex, qsc_sphincsplus_shake256f_verify_ex);
}

/*! \brief Run QRCS-SHAKE-512s independent self-consistency checks.
 * \return True if all checks pass.
 */
static bool sphincsplus_512s_smoke_test(void)
{
	return sphincsplus_independent_smoke(QSC_SPHINCSPLUS_SHAKE512S_PUBLICKEY_SIZE, QSC_SPHINCSPLUS_SHAKE512S_PRIVATEKEY_SIZE, QSC_SPHINCSPLUS_SHAKE512S_SIGNATURE_SIZE, QSC_SPHINCSPLUS_SHAKE512S_KEYGEN_SEED_SIZE, QSC_SPHINCSPLUS_SHAKE512S_SIGN_RANDOM_SIZE, qsc_sphincsplus_shake512s_generate_seeded_keypair, qsc_sphincsplus_shake512s_seeded_sign_ex, qsc_sphincsplus_shake512s_verify_ex);
}

/*! \brief Execute configured and independent SLH-DSA qualification tests in order. */
void cavp_sphincsplus_run(void)
{
	cavp_print_line("Running the NIST CAVP SLH-DSA tests, including independent parameter sets.");
	cavp_print_line("Known-answer comparisons use the supplied vectors; self-consistency tests are separately identified.");

	if (sphincsplus_configured_keygen_test() == true)
	{
		cavp_print_line("Success! Passed the SLH-DSA ACVP key generation KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the SLH-DSA ACVP key generation KAT tests.");
	}

	if (sphincsplus_configured_siggen_test() == true)
	{
		cavp_print_line("Success! Passed the SLH-DSA ACVP signature generation KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the SLH-DSA ACVP signature generation KAT tests.");
	}

	if (sphincsplus_128s_keygen_test() == true)
	{
		cavp_print_line("Success! Passed the SLH-DSA-SHAKE-128s independent key generation KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the SLH-DSA-SHAKE-128s independent key generation KAT tests.");
	}

	if (sphincsplus_128s_siggen_test() == true)
	{
		cavp_print_line("Success! Passed the SLH-DSA-SHAKE-128s independent signature generation and verification KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the SLH-DSA-SHAKE-128s independent signature generation and verification KAT tests.");
	}

	if (sphincsplus_192s_keygen_test() == true)
	{
		cavp_print_line("Success! Passed the SLH-DSA-SHAKE-192s independent key generation KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the SLH-DSA-SHAKE-192s independent key generation KAT tests.");
	}

	if (sphincsplus_192s_siggen_test() == true)
	{
		cavp_print_line("Success! Passed the SLH-DSA-SHAKE-192s independent signature generation and verification KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the SLH-DSA-SHAKE-192s independent signature generation and verification KAT tests.");
	}

	if (sphincsplus_256s_keygen_test() == true)
	{
		cavp_print_line("Success! Passed the SLH-DSA-SHAKE-256s independent key generation KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the SLH-DSA-SHAKE-256s independent key generation KAT tests.");
	}

	if (sphincsplus_256s_siggen_test() == true)
	{
		cavp_print_line("Success! Passed the SLH-DSA-SHAKE-256s independent signature generation and verification KAT tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the SLH-DSA-SHAKE-256s independent signature generation and verification KAT tests.");
	}

	if (sphincsplus_128f_smoke_test() == true)
	{
		cavp_print_line("Success! Passed the SLH-DSA-SHAKE-128f independent self-consistency tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the SLH-DSA-SHAKE-128f independent self-consistency tests.");
	}

	if (sphincsplus_192f_smoke_test() == true)
	{
		cavp_print_line("Success! Passed the SLH-DSA-SHAKE-192f independent self-consistency tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the SLH-DSA-SHAKE-192f independent self-consistency tests.");
	}

	if (sphincsplus_256f_smoke_test() == true)
	{
		cavp_print_line("Success! Passed the SLH-DSA-SHAKE-256f independent self-consistency tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the SLH-DSA-SHAKE-256f independent self-consistency tests.");
	}

	if (sphincsplus_512s_smoke_test() == true)
	{
		cavp_print_line("Success! Passed the QRCS-SHAKE-512s independent self-consistency tests.");
	}
	else
	{
		cavp_print_line("Failure! Failed the QRCS-SHAKE-512s independent self-consistency tests.");
	}
}
