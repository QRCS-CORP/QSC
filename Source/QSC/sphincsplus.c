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
#include "sphincsplusbase.h"
#include "slhdsa.h"
#include "memutils.h"

/* \cond DOXYGEN_NO_DOCUMENT */

bool qsc_sphincsplus_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	QSC_ASSERT(publickey != NULL);
	QSC_ASSERT(privatekey != NULL);
	QSC_ASSERT(rng_generate != NULL);
	
	bool res;

	res = false;

	if (publickey != NULL && privatekey != NULL && rng_generate != NULL)
	{
		res = sphincsplus_ref_generate_keypair(publickey, privatekey, rng_generate);
	}

	return res;
}

bool qsc_sphincsplus_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_GENERATE_SEED_SIZE])
{
	QSC_ASSERT(publickey != NULL);
	QSC_ASSERT(privatekey != NULL);
	QSC_ASSERT(seed != NULL);
	
	bool res;

	res = false;

	if (publickey != NULL && privatekey != NULL && seed != NULL)
	{
		res = sphincsplus_ref_generate_seeded_keypair(publickey, privatekey, seed);
	}

	return res;
}

bool qsc_sphincsplus_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	QSC_ASSERT(signedmsg != NULL);
	QSC_ASSERT(smsglen != NULL);
	QSC_ASSERT(message != NULL);
	QSC_ASSERT(privatekey != NULL);
	QSC_ASSERT(rng_generate != NULL);
	
	uint8_t seed[QSC_SPHINCSPLUS_SIGN_SEED_SIZE] = { 0 };
	bool res;

	res = false;

	if (signedmsg != NULL && smsglen != NULL && message != NULL && privatekey != NULL && rng_generate != NULL)
	{
		if (rng_generate(seed, sizeof(seed)))
		{
			res = sphincsplus_ref_sign(signedmsg, smsglen, message, msglen, NULL, 0U, privatekey, seed);
		}
	}

	qsc_memutils_secure_erase(seed, sizeof(seed));
	return res;
}

bool qsc_sphincsplus_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t cxtlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	QSC_ASSERT(signedmsg != NULL);
	QSC_ASSERT(smsglen != NULL);
	QSC_ASSERT(message != NULL);
	QSC_ASSERT(privatekey != NULL);
	QSC_ASSERT(context != NULL || cxtlen == 0U);
	QSC_ASSERT(rng_generate != NULL);
	
	uint8_t seed[QSC_SPHINCSPLUS_SIGN_SEED_SIZE] = { 0 };
	bool res;

	res = false;

	if (signedmsg != NULL && smsglen != NULL && message != NULL && privatekey != NULL && rng_generate != NULL && (context != NULL || cxtlen == 0U))
	{
		if (rng_generate(seed, sizeof(seed)))
		{
			res = sphincsplus_ref_sign(signedmsg, smsglen, message, msglen, context, cxtlen, privatekey, seed);
		}
	}
	
	qsc_memutils_secure_erase(seed, sizeof(seed));
	return res;
}

bool qsc_sphincsplus_seeded_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t cxtlen, const uint8_t* privatekey, const uint8_t* seed)
{
	QSC_ASSERT(signedmsg != NULL);
	QSC_ASSERT(smsglen != NULL);
	QSC_ASSERT(message != NULL);
	QSC_ASSERT(privatekey != NULL);
	QSC_ASSERT(seed != NULL);
	
	bool res;

	res = false;

	if (signedmsg != NULL && smsglen != NULL && message != NULL && privatekey != NULL && seed != NULL)
	{
		res = sphincsplus_ref_sign(signedmsg, smsglen, message, msglen, context, cxtlen, privatekey, seed);
	}
	
	return res;
}

bool qsc_sphincsplus_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	QSC_ASSERT(message != NULL);
	QSC_ASSERT(msglen != NULL);
	QSC_ASSERT(signedmsg != NULL);
	QSC_ASSERT(publickey != NULL);

	bool res;

	res = false;

	if (message != NULL && msglen != NULL && signedmsg != NULL && publickey != NULL)
	{
		res = sphincsplus_ref_open(message, msglen, NULL, 0U, signedmsg, smsglen, publickey);
	}

	return res;
}


bool qsc_sphincsplus_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t cxtlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	QSC_ASSERT(message != NULL);
	QSC_ASSERT(msglen != NULL);
	QSC_ASSERT(signedmsg != NULL);
	QSC_ASSERT(publickey != NULL);

	bool res;

	res = false;

	if (message != NULL && msglen != NULL && signedmsg != NULL && publickey != NULL)
	{
		res = sphincsplus_ref_open(message, msglen, context, cxtlen, signedmsg, smsglen, publickey);
	}

	return res;
}

/* \endcond DOXYGEN_NO_DOCUMENT */

/*! \brief Translate a public prehash identifier into the internal implementation identifier.
 * \param algorithm: Public prehash selector.
 * \return Internal selector, or an unsupported zero value for an invalid selector.
 * \note No allocation or shared mutable state.
 */
static qsc_slhdsa_prehash_algorithm sphincsplus_prehash_convert(qsc_sphincsplus_prehash_algorithm algorithm)
{
	qsc_slhdsa_prehash_algorithm res;

	switch (algorithm)
	{
		case qsc_sphincsplus_prehash_sha256:
		{
			res = qsc_slhdsa_prehash_sha256;
			break;
		}
		case qsc_sphincsplus_prehash_sha512:
		{
			res = qsc_slhdsa_prehash_sha512;
			break;
		}
		case qsc_sphincsplus_prehash_shake128:
		{
			res = qsc_slhdsa_prehash_shake128;
			break;
		}
		case qsc_sphincsplus_prehash_shake256:
		{
			res = qsc_slhdsa_prehash_shake256;
			break;
		}
		default:
		{
			res = (qsc_slhdsa_prehash_algorithm)0;
			break;
		}
	}

	return res;
}

/*! \brief Parameter-specific detached signer, with a fixed-size output, optional context and RNG. */
typedef bool (*sphincsplus_detached_sign)(uint8_t*, size_t*, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, bool (*)(uint8_t*, size_t));

/*! \brief Parameter-specific detached verifier, with a fixed-size signature, message, context and public key. */
typedef bool (*sphincsplus_detached_verify)(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);

/*! \brief Produce signature || message using the selected detached signer.
 * \param signedmsg: Output of sigsize + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Input message, may overlap signedmsg; NULL only for zero length.
 * \param msglen: Message length in bytes.
 * \param context: Input context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Parameter-sized signing key.
 * \param rng_generate: Secure randomizer callback.
 * \param sigsize: Fixed signature length of the selected parameter set.
 * \param signer: Matching detached signer.
 * \return True on success, false otherwise; output invalid on failure.
 * \note No allocation. Caller supplies capacity. Reentrant with a safe RNG.
 */
static bool sphincsplus_sign_attached(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t), size_t sigsize, sphincsplus_detached_sign signer)
{
	size_t siglen;
	bool res;

	res = false;

	if (smsglen != NULL)
	{
		*smsglen = 0U;
	}

	if (signedmsg != NULL && smsglen != NULL && privatekey != NULL && rng_generate != NULL &&
		(message != NULL || msglen == 0U) && (context != NULL || ctxlen == 0U) && ctxlen <= 255U && msglen <= SIZE_MAX - sigsize)
	{
		if (msglen != 0U)
		{
			qsc_memutils_move(signedmsg + sigsize, message, msglen);
		}

		siglen = 0U;
		res = signer(signedmsg, &siglen, signedmsg + sigsize, msglen, context, ctxlen, privatekey, rng_generate);
		res = res && siglen == sigsize;

		if (res == true)
		{
			*smsglen = sigsize + msglen;
		}
	}

	return res;
}

/*! \brief Authenticate an attached message before recovering it.
 * \param message: Output of at least smsglen - sigsize bytes, may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param context: Input context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param signedmsg: Input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Parameter-sized verification key.
 * \param sigsize: Fixed signature length of the selected parameter set.
 * \param verifier: Matching detached verifier.
 * \return True on authentication success, false otherwise; no message copied on failure.
 * \note No allocation. Caller supplies capacity. Reentrant with independent outputs.
 */
static bool sphincsplus_verify_attached(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey, size_t sigsize, sphincsplus_detached_verify verifier)
{
	size_t length;
	bool res;

	res = false;

	if (msglen != NULL)
	{
		*msglen = 0U;
	}

	if (message != NULL && msglen != NULL && signedmsg != NULL && publickey != NULL && smsglen >= sigsize &&
		(context != NULL || ctxlen == 0U) && ctxlen <= 255U)
	{
		length = smsglen - sigsize;
		res = verifier(signedmsg, sigsize, signedmsg + sigsize, length, context, ctxlen, publickey);

		if (res == true)
		{
			if (length != 0U)
			{
				qsc_memutils_move(message, signedmsg + sigsize, length);
			}

			*msglen = length;
		}
	}

	return res;
}

/*! \copydoc qsc_sphincsplus_shake128s_generate_keypair */
bool qsc_sphincsplus_shake128s_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake128s_generate_keypair(publickey, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake128s_generate_seeded_keypair */
bool qsc_sphincsplus_shake128s_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE128S_KEYGEN_SEED_SIZE])
{
	return qsc_slhdsa_shake128s_generate_seeded_keypair(publickey, privatekey, seed);
}

/*! \copydoc qsc_sphincsplus_shake128s_sign_detached */
bool qsc_sphincsplus_shake128s_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake128s_sign(signature, siglen, message, msglen, context, ctxlen, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake128s_sign_detached_deterministic */
bool qsc_sphincsplus_shake128s_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake128s_sign_deterministic(signature, siglen, message, msglen, context, ctxlen, privatekey);
}

/*! \copydoc qsc_sphincsplus_shake128s_sign_prehash */
bool qsc_sphincsplus_shake128s_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake128s_sign_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake128s_sign_prehash_deterministic */
bool qsc_sphincsplus_shake128s_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake128s_sign_prehash_deterministic(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey);
}

/*! \copydoc qsc_sphincsplus_shake128s_verify_prehash */
bool qsc_sphincsplus_shake128s_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey)
{
	return qsc_slhdsa_shake128s_verify_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), publickey);
}

/*! \copydoc qsc_sphincsplus_shake128s_verify_detached */
bool qsc_sphincsplus_shake128s_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey)
{
	return qsc_slhdsa_shake128s_verify(signature, siglen, message, msglen, context, ctxlen, publickey);
}

/*! \copydoc qsc_sphincsplus_shake128s_sign */
bool qsc_sphincsplus_shake128s_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, NULL, 0U, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE, qsc_slhdsa_shake128s_sign);
}

/*! \copydoc qsc_sphincsplus_shake128s_sign_ex */
bool qsc_sphincsplus_shake128s_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, context, ctxlen, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE, qsc_slhdsa_shake128s_sign);
}

/*! \copydoc qsc_sphincsplus_shake128s_verify */
bool qsc_sphincsplus_shake128s_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, NULL, 0U, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE, qsc_slhdsa_shake128s_verify);
}

/*! \copydoc qsc_sphincsplus_shake128s_verify_ex */
bool qsc_sphincsplus_shake128s_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, context, ctxlen, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE, qsc_slhdsa_shake128s_verify);
}

/*! \copydoc qsc_sphincsplus_shake128f_generate_keypair */
bool qsc_sphincsplus_shake128f_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake128f_generate_keypair(publickey, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake128f_generate_seeded_keypair */
bool qsc_sphincsplus_shake128f_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE128F_KEYGEN_SEED_SIZE])
{
	return qsc_slhdsa_shake128f_generate_seeded_keypair(publickey, privatekey, seed);
}

/*! \copydoc qsc_sphincsplus_shake128f_sign_detached */
bool qsc_sphincsplus_shake128f_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake128f_sign(signature, siglen, message, msglen, context, ctxlen, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake128f_sign_detached_deterministic */
bool qsc_sphincsplus_shake128f_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake128f_sign_deterministic(signature, siglen, message, msglen, context, ctxlen, privatekey);
}

/*! \copydoc qsc_sphincsplus_shake128f_sign_prehash */
bool qsc_sphincsplus_shake128f_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake128f_sign_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake128f_sign_prehash_deterministic */
bool qsc_sphincsplus_shake128f_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake128f_sign_prehash_deterministic(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey);
}

/*! \copydoc qsc_sphincsplus_shake128f_verify_prehash */
bool qsc_sphincsplus_shake128f_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey)
{
	return qsc_slhdsa_shake128f_verify_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), publickey);
}

/*! \copydoc qsc_sphincsplus_shake128f_verify_detached */
bool qsc_sphincsplus_shake128f_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey)
{
	return qsc_slhdsa_shake128f_verify(signature, siglen, message, msglen, context, ctxlen, publickey);
}

/*! \copydoc qsc_sphincsplus_shake128f_sign */
bool qsc_sphincsplus_shake128f_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, NULL, 0U, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE, qsc_slhdsa_shake128f_sign);
}

/*! \copydoc qsc_sphincsplus_shake128f_sign_ex */
bool qsc_sphincsplus_shake128f_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, context, ctxlen, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE, qsc_slhdsa_shake128f_sign);
}

/*! \copydoc qsc_sphincsplus_shake128f_verify */
bool qsc_sphincsplus_shake128f_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, NULL, 0U, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE, qsc_slhdsa_shake128f_verify);
}

/*! \copydoc qsc_sphincsplus_shake128f_verify_ex */
bool qsc_sphincsplus_shake128f_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, context, ctxlen, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE, qsc_slhdsa_shake128f_verify);
}

/*! \copydoc qsc_sphincsplus_shake192s_generate_keypair */
bool qsc_sphincsplus_shake192s_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake192s_generate_keypair(publickey, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake192s_generate_seeded_keypair */
bool qsc_sphincsplus_shake192s_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE192S_KEYGEN_SEED_SIZE])
{
	return qsc_slhdsa_shake192s_generate_seeded_keypair(publickey, privatekey, seed);
}

/*! \copydoc qsc_sphincsplus_shake192s_sign_detached */
bool qsc_sphincsplus_shake192s_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake192s_sign(signature, siglen, message, msglen, context, ctxlen, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake192s_sign_detached_deterministic */
bool qsc_sphincsplus_shake192s_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake192s_sign_deterministic(signature, siglen, message, msglen, context, ctxlen, privatekey);
}

/*! \copydoc qsc_sphincsplus_shake192s_sign_prehash */
bool qsc_sphincsplus_shake192s_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake192s_sign_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake192s_sign_prehash_deterministic */
bool qsc_sphincsplus_shake192s_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake192s_sign_prehash_deterministic(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey);
}

/*! \copydoc qsc_sphincsplus_shake192s_verify_prehash */
bool qsc_sphincsplus_shake192s_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey)
{
	return qsc_slhdsa_shake192s_verify_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), publickey);
}

/*! \copydoc qsc_sphincsplus_shake192s_verify_detached */
bool qsc_sphincsplus_shake192s_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey)
{
	return qsc_slhdsa_shake192s_verify(signature, siglen, message, msglen, context, ctxlen, publickey);
}

/*! \copydoc qsc_sphincsplus_shake192s_sign */
bool qsc_sphincsplus_shake192s_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, NULL, 0U, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE, qsc_slhdsa_shake192s_sign);
}

/*! \copydoc qsc_sphincsplus_shake192s_sign_ex */
bool qsc_sphincsplus_shake192s_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, context, ctxlen, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE, qsc_slhdsa_shake192s_sign);
}

/*! \copydoc qsc_sphincsplus_shake192s_verify */
bool qsc_sphincsplus_shake192s_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, NULL, 0U, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE, qsc_slhdsa_shake192s_verify);
}

/*! \copydoc qsc_sphincsplus_shake192s_verify_ex */
bool qsc_sphincsplus_shake192s_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, context, ctxlen, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE, qsc_slhdsa_shake192s_verify);
}

/*! \copydoc qsc_sphincsplus_shake192f_generate_keypair */
bool qsc_sphincsplus_shake192f_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake192f_generate_keypair(publickey, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake192f_generate_seeded_keypair */
bool qsc_sphincsplus_shake192f_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE192F_KEYGEN_SEED_SIZE])
{
	return qsc_slhdsa_shake192f_generate_seeded_keypair(publickey, privatekey, seed);
}

/*! \copydoc qsc_sphincsplus_shake192f_sign_detached */
bool qsc_sphincsplus_shake192f_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake192f_sign(signature, siglen, message, msglen, context, ctxlen, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake192f_sign_detached_deterministic */
bool qsc_sphincsplus_shake192f_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake192f_sign_deterministic(signature, siglen, message, msglen, context, ctxlen, privatekey);
}

/*! \copydoc qsc_sphincsplus_shake192f_sign_prehash */
bool qsc_sphincsplus_shake192f_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake192f_sign_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake192f_sign_prehash_deterministic */
bool qsc_sphincsplus_shake192f_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake192f_sign_prehash_deterministic(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey);
}

/*! \copydoc qsc_sphincsplus_shake192f_verify_prehash */
bool qsc_sphincsplus_shake192f_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey)
{
	return qsc_slhdsa_shake192f_verify_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), publickey);
}

/*! \copydoc qsc_sphincsplus_shake192f_verify_detached */
bool qsc_sphincsplus_shake192f_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey)
{
	return qsc_slhdsa_shake192f_verify(signature, siglen, message, msglen, context, ctxlen, publickey);
}

/*! \copydoc qsc_sphincsplus_shake192f_sign */
bool qsc_sphincsplus_shake192f_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, NULL, 0U, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE, qsc_slhdsa_shake192f_sign);
}

/*! \copydoc qsc_sphincsplus_shake192f_sign_ex */
bool qsc_sphincsplus_shake192f_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, context, ctxlen, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE, qsc_slhdsa_shake192f_sign);
}

/*! \copydoc qsc_sphincsplus_shake192f_verify */
bool qsc_sphincsplus_shake192f_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, NULL, 0U, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE, qsc_slhdsa_shake192f_verify);
}

/*! \copydoc qsc_sphincsplus_shake192f_verify_ex */
bool qsc_sphincsplus_shake192f_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, context, ctxlen, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE, qsc_slhdsa_shake192f_verify);
}

/*! \copydoc qsc_sphincsplus_shake256s_generate_keypair */
bool qsc_sphincsplus_shake256s_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake256s_generate_keypair(publickey, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake256s_generate_seeded_keypair */
bool qsc_sphincsplus_shake256s_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE256S_KEYGEN_SEED_SIZE])
{
	return qsc_slhdsa_shake256s_generate_seeded_keypair(publickey, privatekey, seed);
}

/*! \copydoc qsc_sphincsplus_shake256s_sign_detached */
bool qsc_sphincsplus_shake256s_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake256s_sign(signature, siglen, message, msglen, context, ctxlen, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake256s_sign_detached_deterministic */
bool qsc_sphincsplus_shake256s_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake256s_sign_deterministic(signature, siglen, message, msglen, context, ctxlen, privatekey);
}

/*! \copydoc qsc_sphincsplus_shake256s_sign_prehash */
bool qsc_sphincsplus_shake256s_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake256s_sign_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake256s_sign_prehash_deterministic */
bool qsc_sphincsplus_shake256s_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake256s_sign_prehash_deterministic(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey);
}

/*! \copydoc qsc_sphincsplus_shake256s_verify_prehash */
bool qsc_sphincsplus_shake256s_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey)
{
	return qsc_slhdsa_shake256s_verify_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), publickey);
}

/*! \copydoc qsc_sphincsplus_shake256s_verify_detached */
bool qsc_sphincsplus_shake256s_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey)
{
	return qsc_slhdsa_shake256s_verify(signature, siglen, message, msglen, context, ctxlen, publickey);
}

/*! \copydoc qsc_sphincsplus_shake256s_sign */
bool qsc_sphincsplus_shake256s_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, NULL, 0U, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE, qsc_slhdsa_shake256s_sign);
}

/*! \copydoc qsc_sphincsplus_shake256s_sign_ex */
bool qsc_sphincsplus_shake256s_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, context, ctxlen, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE, qsc_slhdsa_shake256s_sign);
}

/*! \copydoc qsc_sphincsplus_shake256s_verify */
bool qsc_sphincsplus_shake256s_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, NULL, 0U, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE, qsc_slhdsa_shake256s_verify);
}

/*! \copydoc qsc_sphincsplus_shake256s_verify_ex */
bool qsc_sphincsplus_shake256s_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, context, ctxlen, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE, qsc_slhdsa_shake256s_verify);
}

/*! \copydoc qsc_sphincsplus_shake256f_generate_keypair */
bool qsc_sphincsplus_shake256f_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake256f_generate_keypair(publickey, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake256f_generate_seeded_keypair */
bool qsc_sphincsplus_shake256f_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE256F_KEYGEN_SEED_SIZE])
{
	return qsc_slhdsa_shake256f_generate_seeded_keypair(publickey, privatekey, seed);
}

/*! \copydoc qsc_sphincsplus_shake256f_sign_detached */
bool qsc_sphincsplus_shake256f_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake256f_sign(signature, siglen, message, msglen, context, ctxlen, privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake256f_sign_detached_deterministic */
bool qsc_sphincsplus_shake256f_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake256f_sign_deterministic(signature, siglen, message, msglen, context, ctxlen, privatekey);
}

/*! \copydoc qsc_sphincsplus_shake256f_sign_prehash */
bool qsc_sphincsplus_shake256f_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return qsc_slhdsa_shake256f_sign_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey, rng_generate);
}

/*! \copydoc qsc_sphincsplus_shake256f_sign_prehash_deterministic */
bool qsc_sphincsplus_shake256f_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey)
{
	return qsc_slhdsa_shake256f_sign_prehash_deterministic(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), privatekey);
}

/*! \copydoc qsc_sphincsplus_shake256f_verify_prehash */
bool qsc_sphincsplus_shake256f_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey)
{
	return qsc_slhdsa_shake256f_verify_prehash(signature, siglen, message, msglen, context, ctxlen, sphincsplus_prehash_convert(algorithm), publickey);
}

/*! \copydoc qsc_sphincsplus_shake256f_verify_detached */
bool qsc_sphincsplus_shake256f_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey)
{
	return qsc_slhdsa_shake256f_verify(signature, siglen, message, msglen, context, ctxlen, publickey);
}

/*! \copydoc qsc_sphincsplus_shake256f_sign */
bool qsc_sphincsplus_shake256f_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, NULL, 0U, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE, qsc_slhdsa_shake256f_sign);
}

/*! \copydoc qsc_sphincsplus_shake256f_sign_ex */
bool qsc_sphincsplus_shake256f_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return sphincsplus_sign_attached(signedmsg, smsglen, message, msglen, context, ctxlen, privatekey, rng_generate, QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE, qsc_slhdsa_shake256f_sign);
}

/*! \copydoc qsc_sphincsplus_shake256f_verify */
bool qsc_sphincsplus_shake256f_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, NULL, 0U, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE, qsc_slhdsa_shake256f_verify);
}

/*! \copydoc qsc_sphincsplus_shake256f_verify_ex */
bool qsc_sphincsplus_shake256f_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey)
{
	return sphincsplus_verify_attached(message, msglen, context, ctxlen, signedmsg, smsglen, publickey, QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE, qsc_slhdsa_shake256f_verify);
}
