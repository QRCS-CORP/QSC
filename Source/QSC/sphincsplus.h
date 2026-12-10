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

#ifndef QSC_SPHINCSPLUS_H
#define QSC_SPHINCSPLUS_H

#include "qsccommon.h"

QSC_CPLUSPLUS_ENABLED_START

/**
 * \file sphincsplus.h
 * \brief The FIPS 205 implementation of the Sphincs+ Asymmetric Signature Scheme.
 *
 * \details
 * This header defines the primary public API for the FIPS 205 Sphincs+ asymmetric signature scheme implementation.
 * It provides functions for generating key pairs, signing messages, and verifying signatures.
 * The implementation is based on the C reference branch of SPHINCS+ from the FIPS 205 implementation.
 *
 * \code
 * // Example usage:
 * #define MSGLEN 32
 * uint8_t pk[QSC_SPHINCSPLUS_PUBLICKEY_SIZE];
 * uint8_t sk[QSC_SPHINCSPLUS_PRIVATEKEY_SIZE];
 * uint8_t msg[MSGLEN];
 * uint8_t smsg[QSC_SPHINCSPLUS_SIGNATURE_SIZE + MSGLEN];
 * uint8_t rmsg[MSGLEN];
 * uint32_t smsglen = 0;
 * uint32_t rmsglen = 0;
 *
 * // Generate the key pair
 * qsc_sphincsplus_generate_keypair(pk, sk, rng_generate);
 *
 * // Sign the message
 * qsc_sphincsplus_sign(smsg, &smsglen, msg, MSGLEN, sk, rng_generate);
 *
 * // Verify the signature and recover the message
 * if (!qsc_sphincsplus_verify(rmsg, &rmsglen, smsg, smsglen, pk))
 * {
 *     // Signature verification failed; handle error.
 * }
 * \endcode
 *
 * \section sphincs_links Reference Links:
 * <a href="https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf">NIST FIPS-205 SPHINCS+ Specification</a>
 * <a href="https://sphincs.org/">SPHINCS+ Website</a>
 */

#if defined(QSC_SPHINCSPLUS_S1S128SHAKERS)
	/*!
	* \def QSC_SPHINCSPLUS_GENERATE_SEED_SIZE
	* \brief The byte size of the key generation seed
	*/
#	define QSC_SPHINCSPLUS_GENERATE_SEED_SIZE 48

	/*!
	* \def QSC_SPHINCSPLUS_SIGN_SEED_SIZE
	* \brief The byte size of the signing key array
	*/
#	define QSC_SPHINCSPLUS_SIGN_SEED_SIZE 16

	/*!
	* \def QSC_SPHINCSPLUS_SIGNATURE_SIZE
	* \brief The byte size of the signature array
	*/
#	define QSC_SPHINCSPLUS_SIGNATURE_SIZE 7856

	/*!
	* \def QSC_SPHINCSPLUS_PRIVATEKEY_SIZE
	* \brief The byte size of the secret private-key array
	*/
#	define QSC_SPHINCSPLUS_PRIVATEKEY_SIZE 64

	/*!
	* \def QSC_SPHINCSPLUS_PUBLICKEY_SIZE
	* \brief The byte size of the public-key array
	*/
#	define QSC_SPHINCSPLUS_PUBLICKEY_SIZE 32

	/*!
	* \def QSC_SPHINCSPLUS_ALGNAME
	* \brief The formal algorithm name
	*/
#	define QSC_SPHINCSPLUS_ALGNAME "SPHINCSPLUS-S1S128SHAKERS"

#elif defined(QSC_SPHINCSPLUS_S3S192SHAKERS)

	/*!
	* \def QSC_SPHINCSPLUS_GENERATE_SEED_SIZE
	* \brief The byte size of the key generation seed
	*/
#	define QSC_SPHINCSPLUS_GENERATE_SEED_SIZE 72

	/*!
	* \def QSC_SPHINCSPLUS_SIGN_SEED_SIZE
	* \brief The byte size of the signing key array
	*/
#	define QSC_SPHINCSPLUS_SIGN_SEED_SIZE 24

	/*!
	* \def QSC_SPHINCSPLUS_SIGNATURE_SIZE
	* \brief The byte size of the signature array
	*/
#	define QSC_SPHINCSPLUS_SIGNATURE_SIZE 16224

	/*!
	* \def QSC_SPHINCSPLUS_PRIVATEKEY_SIZE
	* \brief The byte size of the secret private-key array
	*/
#	define QSC_SPHINCSPLUS_PRIVATEKEY_SIZE 96

	/*!
	* \def QSC_SPHINCSPLUS_PUBLICKEY_SIZE
	* \brief The byte size of the public-key array
	*/
#	define QSC_SPHINCSPLUS_PUBLICKEY_SIZE 48

	/*!
	* \def QSC_SPHINCSPLUS_ALGNAME
	* \brief The formal algorithm name
	*/
#	define QSC_SPHINCSPLUS_ALGNAME "SPHINCSPLUS-S3S192SHAKERS"

#elif defined(QSC_SPHINCSPLUS_S5S256SHAKERS)

	/*!
	* \def QSC_SPHINCSPLUS_GENERATE_SEED_SIZE
	* \brief The byte size of the key generation seed
	*/
#	define QSC_SPHINCSPLUS_GENERATE_SEED_SIZE 96

	/*!
	* \def QSC_SPHINCSPLUS_SIGN_SEED_SIZE
	* \brief The byte size of the signing key array
	*/
#	define QSC_SPHINCSPLUS_SIGN_SEED_SIZE 32

	/*!
	* \def QSC_SPHINCSPLUS_SIGNATURE_SIZE
	* \brief The byte size of the signature array
	*/
#	define QSC_SPHINCSPLUS_SIGNATURE_SIZE 29792

	/*!
	* \def QSC_SPHINCSPLUS_PRIVATEKEY_SIZE
	* \brief The byte size of the secret private-key array
	*/
#	define QSC_SPHINCSPLUS_PRIVATEKEY_SIZE 128

	/*!
	* \def QSC_SPHINCSPLUS_PUBLICKEY_SIZE
	* \brief The byte size of the public-key array
	*/
#	define QSC_SPHINCSPLUS_PUBLICKEY_SIZE 64

	/*!
	* \def QSC_SPHINCSPLUS_ALGNAME
	* \brief The formal algorithm name
	*/
#	define QSC_SPHINCSPLUS_ALGNAME "SPHINCSPLUS-S5S256SHAKERS"

#elif defined(QSC_SPHINCSPLUS_S6S512SHAKERS)

	/*!
	* \def QSC_SPHINCSPLUS_GENERATE_SEED_SIZE
	* \brief The byte size of the key generation seed
	*/
#	define QSC_SPHINCSPLUS_GENERATE_SEED_SIZE 192

	/*!
	* \def QSC_SPHINCSPLUS_SIGN_SEED_SIZE
	* \brief The byte size of the signing key array
	*/
#	define QSC_SPHINCSPLUS_SIGN_SEED_SIZE 64

	/*!
	* \def QSC_SPHINCSPLUS_EXTENDED
	* \brief The hash is 512-bit extended
	*/
#	define QSC_SPHINCSPLUS_EXTENDED

	/*!
	* \def QSC_SPHINCSPLUS_SIGNATURE_SIZE
	* \brief The byte size of the signature array
	*/
#	define QSC_SPHINCSPLUS_SIGNATURE_SIZE 113344

	/*!
	* \def QSC_SPHINCSPLUS_PRIVATEKEY_SIZE
	* \brief The byte size of the secret private-key array
	*/
#	define QSC_SPHINCSPLUS_PRIVATEKEY_SIZE 256

	/*!
	* \def QSC_SPHINCSPLUS_PUBLICKEY_SIZE
	* \brief The byte size of the public-key array
	*/
#	define QSC_SPHINCSPLUS_PUBLICKEY_SIZE 128

	/*!
	* \def QSC_SPHINCSPLUS_ALGNAME
	* \brief The formal algorithm name
	*/
#	define QSC_SPHINCSPLUS_ALGNAME "SPHINCSPLUS-S6S512SHAKERS"

#else
#	error "The SPHINCS+ parameter set is invalid!"
#endif

/**
* \brief Generates a Sphincs+ public/private key-pair.
*
* \warning Arrays must be sized to QSC_SPHINCSPLUS_PUBLICKEY_SIZE and QSC_SPHINCSPLUS_SECRETKEY_SIZE.
*
* \param publickey: [uint8_t*] Pointer to the public verification-key array
* \param privatekey: [uint8_t*] Pointer to the private signature-key array
* \param rng_generate: [(uint8_t*, size_t)] Pointer to the random generator
* 
* \return [bool] Returns true for success
*/
QSC_EXPORT_API bool qsc_sphincsplus_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/**
* \brief Generates a Sphincs+ public/private key-pair using a seed.
*
* \warning Arrays must be sized to QSC_SPHINCSPLUS_PUBLICKEY_SIZE and QSC_SPHINCSPLUS_SECRETKEY_SIZE, seed to QSC_SPHINCSPLUS_GENERATE_SEED_SIZE.
*
* \param publickey: [uint8_t*] Pointer to the public verification-key array
* \param privatekey: [uint8_t*] Pointer to the private signature-key array
* \param seed: [const uint8_t*] Pointer to the random generator
* 
* \return [bool] Returns true for success
*/
QSC_EXPORT_API bool qsc_sphincsplus_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_GENERATE_SEED_SIZE]);

/**
* \brief Takes the message as input and returns an array containing the signature followed by the message.
*
* \warning Signature array must be sized to the size of the message plus QSC_SPHINCSPLUS_SIGNATURE_SIZE.
*
* \param signedmsg: [uint8_t*] Pointer to the signed-message array
* \param smsglen: [size_t*] Pointer to the signed message length
* \param message: [const uint8_t*] Pointer to the message array
* \param msglen: [size_t] The message length
* \param privatekey: [const uint8_t*] Pointer to the private signature-key array
* \param rng_generate: [(uint8_t*, size_t)] Pointer to the random generator
* 
* \return [bool] Returns true for success
*/
QSC_EXPORT_API bool qsc_sphincsplus_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/**
 * \brief Takes the message as input with the additional context parameter and returns an array containing the signature followed by the message.
 *
 * \warning The signed-message array must be sized to the size of the message plus QSC_SPHINCSPLUS_SIGNATURE_SIZE.
 *
 * \param signedmsg: [uint8_t*] Pointer to the signed-message array.
 * \param smsglen: [size_t*] Pointer to the signed message length.
 * \param message: [const uint8_t*] Pointer to the message array.
 * \param msglen: [size_t] The message array length.
 * \param context: [const uint8_t*] Pointer to the context array.
 * \param ctxlen: [size_t] The context array length.
 * \param privatekey: [const uint8_t*] Pointer to the private signature-key.
 * \param rng_generate: [const uint8_t*] Pointer to the random generator.
 * 
 * \return [bool] Returns true if the message was signed successfully.
 */
QSC_EXPORT_API bool qsc_sphincsplus_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/**
* \brief Takes the message and a seed as input and returns an array containing the signature followed by the message.
*
* \warning Signature array must be sized to the size of the message plus QSC_SPHINCSPLUS_SIGNATURE_SIZE.
*
* \param signedmsg: [uint8_t*] Pointer to the signed-message array
* \param smsglen: [size_t*] Pointer to the signed message length
* \param message: [const uint8_t*] Pointer to the message array
* \param msglen: [size_t] The message length
* \param context: [const uint8_t*] Pointer to the context array.
* \param ctxlen: [size_t] The context array length.
* \param privatekey: [const uint8_t*] Pointer to the private signature-key array
* \param seed: [const uint8_t*] Pointer to the random seed
* 
* \return [bool] Returns true for success
*/
QSC_EXPORT_API bool qsc_sphincsplus_seeded_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, const uint8_t* seed);

/**
* \brief Verifies a signature-message pair with the public key.
*
* \param message: [uint8_t*] Pointer to the message array to be signed
* \param msglen: [size_t*] Pointer to the message length
* \param signedmsg: [const uint8_t*] Pointer to the signed message array
* \param smsglen: [size_t] The signed message length
* \param publickey: [const uint8_t*] Pointer to the public verification-key array
* 
* \return [bool] Returns true for success
*/
QSC_EXPORT_API bool qsc_sphincsplus_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);

/**
 * \brief Verifies a signature-message pair and context parameter with the public key.
 *
 * \param message: [uint8_t*] Pointer to the message output array.
 * \param msglen: [size_t*] Pointer to the length of the message array.
 * \param context: [const uint8_t*] Pointer to the context array.
 * \param ctxlen: [size_t] The context array length.
 * \param signedmsg: [const uint8_t*] Pointer to the signed message array.
 * \param smsglen: [size_t] The signed message length.
 * \param publickey: [const uint8_t*] Pointer to the public verification-key array.
 * 
 * \return [bool] Returns true if the signature is valid.
 */
QSC_EXPORT_API bool qsc_sphincsplus_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);


/** \brief Supported prehash algorithms for independent SPHINCS+ FIPS 205 interfaces.
 * \note The numeric identifiers are stable. The SHAKE functions produce 32 and 64 bytes respectively.
 * SHA-256 and SHAKE-128 are supported only by the 128-bit profiles.
 * SHA-512 and SHAKE-256 are supported by all six standardized profiles.
 */
typedef enum qsc_sphincsplus_prehash_algorithm
{
	qsc_sphincsplus_prehash_sha256 = 1,   /*!< SHA-256, 32-byte digest. */
	qsc_sphincsplus_prehash_sha512 = 2,   /*!< SHA-512, 64-byte digest. */
	qsc_sphincsplus_prehash_shake128 = 3, /*!< SHAKE-128, 32-byte digest. */
	qsc_sphincsplus_prehash_shake256 = 4  /*!< SHAKE-256, 64-byte digest. */
} qsc_sphincsplus_prehash_algorithm;

/** \name Independent SHAKE parameter interfaces
 * \details All six standardized FIPS 205 SHAKE profiles are available concurrently,
 * irrespective of the selected legacy SPHINCS+ profile. The generic functions above
 * retain their existing contracts. New sign/verify and sign_ex/verify_ex operations
 * use attached messages; explicitly named detached and prehash operations do not.
 * All buffers are caller-owned. No output, key, context or length buffers may overlap
 * unless explicitly permitted by the function documentation. Callers must provide
 * the documented output capacity and serialize access to shared writable buffers.
 * @{
 */

/** \def QSC_SPHINCSPLUS_SHAKE128S_PUBLICKEY_SIZE
 * \brief Public key size, bytes for SLH-DSA-SHAKE-128s.
 */
#define QSC_SPHINCSPLUS_SHAKE128S_PUBLICKEY_SIZE 32U

/** \def QSC_SPHINCSPLUS_SHAKE128S_PRIVATEKEY_SIZE
 * \brief Private key size, bytes for SLH-DSA-SHAKE-128s.
 */
#define QSC_SPHINCSPLUS_SHAKE128S_PRIVATEKEY_SIZE 64U

/** \def QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE
 * \brief Detached signature size, bytes for SLH-DSA-SHAKE-128s.
 */
#define QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE 7856U

/** \def QSC_SPHINCSPLUS_SHAKE128S_KEYGEN_SEED_SIZE
 * \brief Deterministic key-generation seed size, bytes for SLH-DSA-SHAKE-128s.
 */
#define QSC_SPHINCSPLUS_SHAKE128S_KEYGEN_SEED_SIZE 48U

/** \def QSC_SPHINCSPLUS_SHAKE128S_SIGN_RANDOM_SIZE
 * \brief Hedged signing randomizer size, bytes for SLH-DSA-SHAKE-128s.
 */
#define QSC_SPHINCSPLUS_SHAKE128S_SIGN_RANDOM_SIZE 16U

/** \brief Generates the SLH-DSA-SHAKE-128s key pair with a random generator.
 * \param publickey Output buffer, at least 32 bytes.
 * \param privatekey Output buffer, at least 64 bytes; contains secret material.
 * \param rng_generate Cryptographically secure generator, return true on success.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Generates a repeatable SLH-DSA-SHAKE-128s key pair from 3*n bytes.
 * \param publickey Output buffer, at least 32 bytes.
 * \param privatekey Output buffer, at least 64 bytes.
 * \param seed Exactly 48 bytes, caller-owned and not modified.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE128S_KEYGEN_SEED_SIZE]);

/** \brief Creates a FIPS 205 pure hedged detached signature with RNG-supplied randomizer.
 * \param signature Output buffer, at least 7856 bytes.
 * \param siglen Receives 7856 on success, zero on failure.
 * \param message Message pointer; NULL allowed only if msglen is zero.
 * \param msglen Message length in bytes.
 * \param context Optional context, at most 255 bytes; NULL iff ctxlen is zero.
 * \param ctxlen Context length in bytes.
 * \param privatekey Input 64-byte secret key.
 * \param rng_generate Secure randomizer generator, must return true.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Creates a FIPS 205 pure deterministic detached signature using PK.seed as randomizer.
 * \param signature Output buffer, at least 7856 bytes.
 * \param siglen Receives 7856 on success, zero on failure.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Context pointer; NULL permitted only when ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param privatekey Input 64-byte secret key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey);

/** \brief HashSLH-DSA-SHAKE-128s hedged signing with FIPS 205 prehash domain.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned plaintext, NULL only for zero length.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only if ctxlen zero.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \param rng_generate Secure n-byte randomizer generator.
 * \return True only when signing succeeds.
 * \note Reentrant; internal prehash/digest and randomizer securely erased.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief HashSLH-DSA-SHAKE-128s deterministic prehash signing.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned input, NULL only when msglen zero.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only for empty context.
 * \param ctxlen Context length, at most 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \return True on success, false on invalid inputs or signing failure.
 * \note Reentrant; deterministic signing uses private key's PK.seed.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey);

/** \brief Verify a FIPS 205 HashSLH-DSA-SHAKE-128s signature.
 * \param signature Fixed-size caller-owned detached signature.
 * \param siglen Signature length; must match the selected parameter set.
 * \param message Caller-owned message; NULL only for empty message.
 * \param msglen Input message length.
 * \param context Caller-owned context; NULL only for empty context.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Hash function used by signer to construct digest and OID.
 * \param publickey Caller-owned public key.
 * \return True only if the prehash-mode signature verifies.
 * \note Reentrant; pure-mode signatures are never accepted as prehash signatures.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey);

/** \brief Verifies an exactly 7856-byte pure detached SLH-DSA-SHAKE-128s signature.
 * \param signature Exactly 7856 bytes, caller-owned.
 * \param siglen Must equal 7856.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Optional context; NULL iff ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param publickey Input 32-byte public key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey);

/*! \brief Sign a 128s attached message with an empty FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE128S_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Sign a 128s attached message with an explicit FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE128S_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Create an attached signature with caller-supplied signing randomness.
 * \param signedmsg: Caller-owned output of QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE + msglen bytes; may overlap message.
 * \param smsglen: Receives total length, zero on failure.
 * \param message: Caller-owned input; NULL only for zero length.
 * \param msglen: Message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE128S_PRIVATEKEY_SIZE-byte signing key.
 * \param seed: Caller-owned QSC_SPHINCSPLUS_SHAKE128S_SIGN_RANDOM_SIZE-byte additional randomizer; not retained.
 * \return True on success, false on invalid inputs or signing failure; output invalid on failure.
 * \note No allocation or shared mutable state. Only message and signedmsg may overlap.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_seeded_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, const uint8_t* seed);

/*! \brief Verify and recover a 128s attached message with an empty FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE128S_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);

/*! \brief Verify and recover a 128s attached message with an explicit FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE128S_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128s_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);


/** \def QSC_SPHINCSPLUS_SHAKE128F_PUBLICKEY_SIZE
 * \brief Public key size, bytes for SLH-DSA-SHAKE-128f.
 */
#define QSC_SPHINCSPLUS_SHAKE128F_PUBLICKEY_SIZE 32U

/** \def QSC_SPHINCSPLUS_SHAKE128F_PRIVATEKEY_SIZE
 * \brief Private key size, bytes for SLH-DSA-SHAKE-128f.
 */
#define QSC_SPHINCSPLUS_SHAKE128F_PRIVATEKEY_SIZE 64U

/** \def QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE
 * \brief Detached signature size, bytes for SLH-DSA-SHAKE-128f.
 */
#define QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE 17088U

/** \def QSC_SPHINCSPLUS_SHAKE128F_KEYGEN_SEED_SIZE
 * \brief Deterministic key-generation seed size, bytes for SLH-DSA-SHAKE-128f.
 */
#define QSC_SPHINCSPLUS_SHAKE128F_KEYGEN_SEED_SIZE 48U

/** \def QSC_SPHINCSPLUS_SHAKE128F_SIGN_RANDOM_SIZE
 * \brief Hedged signing randomizer size, bytes for SLH-DSA-SHAKE-128f.
 */
#define QSC_SPHINCSPLUS_SHAKE128F_SIGN_RANDOM_SIZE 16U

/** \brief Generates the SLH-DSA-SHAKE-128f key pair with a random generator.
 * \param publickey Output buffer, at least 32 bytes.
 * \param privatekey Output buffer, at least 64 bytes; contains secret material.
 * \param rng_generate Cryptographically secure generator, return true on success.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Generates a repeatable SLH-DSA-SHAKE-128f key pair from 3*n bytes.
 * \param publickey Output buffer, at least 32 bytes.
 * \param privatekey Output buffer, at least 64 bytes.
 * \param seed Exactly 48 bytes, caller-owned and not modified.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE128F_KEYGEN_SEED_SIZE]);

/** \brief Creates a FIPS 205 pure hedged detached signature with RNG-supplied randomizer.
 * \param signature Output buffer, at least 17088 bytes.
 * \param siglen Receives 17088 on success, zero on failure.
 * \param message Message pointer; NULL allowed only if msglen is zero.
 * \param msglen Message length in bytes.
 * \param context Optional context, at most 255 bytes; NULL iff ctxlen is zero.
 * \param ctxlen Context length in bytes.
 * \param privatekey Input 64-byte secret key.
 * \param rng_generate Secure randomizer generator, must return true.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Creates a FIPS 205 pure deterministic detached signature using PK.seed as randomizer.
 * \param signature Output buffer, at least 17088 bytes.
 * \param siglen Receives 17088 on success, zero on failure.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Context pointer; NULL permitted only when ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param privatekey Input 64-byte secret key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey);

/** \brief HashSLH-DSA-SHAKE-128f hedged signing with FIPS 205 prehash domain.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned plaintext, NULL only for zero length.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only if ctxlen zero.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \param rng_generate Secure n-byte randomizer generator.
 * \return True only when signing succeeds.
 * \note Reentrant; internal prehash/digest and randomizer securely erased.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief HashSLH-DSA-SHAKE-128f deterministic prehash signing.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned input, NULL only when msglen zero.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only for empty context.
 * \param ctxlen Context length, at most 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \return True on success, false on invalid inputs or signing failure.
 * \note Reentrant; deterministic signing uses private key's PK.seed.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey);

/** \brief Verify a FIPS 205 HashSLH-DSA-SHAKE-128f signature.
 * \param signature Fixed-size caller-owned detached signature.
 * \param siglen Signature length; must match the selected parameter set.
 * \param message Caller-owned message; NULL only for empty message.
 * \param msglen Input message length.
 * \param context Caller-owned context; NULL only for empty context.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Hash function used by signer to construct digest and OID.
 * \param publickey Caller-owned public key.
 * \return True only if the prehash-mode signature verifies.
 * \note Reentrant; pure-mode signatures are never accepted as prehash signatures.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey);

/** \brief Verifies an exactly 17088-byte pure detached SLH-DSA-SHAKE-128f signature.
 * \param signature Exactly 17088 bytes, caller-owned.
 * \param siglen Must equal 17088.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Optional context; NULL iff ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param publickey Input 32-byte public key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey);

/*! \brief Sign a 128f attached message with an empty FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE128F_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Sign a 128f attached message with an explicit FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE128F_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Create an attached signature with caller-supplied signing randomness.
 * \param signedmsg: Caller-owned output of QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE + msglen bytes; may overlap message.
 * \param smsglen: Receives total length, zero on failure.
 * \param message: Caller-owned input; NULL only for zero length.
 * \param msglen: Message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE128F_PRIVATEKEY_SIZE-byte signing key.
 * \param seed: Caller-owned QSC_SPHINCSPLUS_SHAKE128F_SIGN_RANDOM_SIZE-byte additional randomizer; not retained.
 * \return True on success, false on invalid inputs or signing failure; output invalid on failure.
 * \note No allocation or shared mutable state. Only message and signedmsg may overlap.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_seeded_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, const uint8_t* seed);

/*! \brief Verify and recover a 128f attached message with an empty FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE128F_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);

/*! \brief Verify and recover a 128f attached message with an explicit FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE128F_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake128f_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);


/** \def QSC_SPHINCSPLUS_SHAKE192S_PUBLICKEY_SIZE
 * \brief Public key size, bytes for SLH-DSA-SHAKE-192s.
 */
#define QSC_SPHINCSPLUS_SHAKE192S_PUBLICKEY_SIZE 48U

/** \def QSC_SPHINCSPLUS_SHAKE192S_PRIVATEKEY_SIZE
 * \brief Private key size, bytes for SLH-DSA-SHAKE-192s.
 */
#define QSC_SPHINCSPLUS_SHAKE192S_PRIVATEKEY_SIZE 96U

/** \def QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE
 * \brief Detached signature size, bytes for SLH-DSA-SHAKE-192s.
 */
#define QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE 16224U

/** \def QSC_SPHINCSPLUS_SHAKE192S_KEYGEN_SEED_SIZE
 * \brief Deterministic key-generation seed size, bytes for SLH-DSA-SHAKE-192s.
 */
#define QSC_SPHINCSPLUS_SHAKE192S_KEYGEN_SEED_SIZE 72U

/** \def QSC_SPHINCSPLUS_SHAKE192S_SIGN_RANDOM_SIZE
 * \brief Hedged signing randomizer size, bytes for SLH-DSA-SHAKE-192s.
 */
#define QSC_SPHINCSPLUS_SHAKE192S_SIGN_RANDOM_SIZE 24U

/** \brief Generates the SLH-DSA-SHAKE-192s key pair with a random generator.
 * \param publickey Output buffer, at least 48 bytes.
 * \param privatekey Output buffer, at least 96 bytes; contains secret material.
 * \param rng_generate Cryptographically secure generator, return true on success.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Generates a repeatable SLH-DSA-SHAKE-192s key pair from 3*n bytes.
 * \param publickey Output buffer, at least 48 bytes.
 * \param privatekey Output buffer, at least 96 bytes.
 * \param seed Exactly 72 bytes, caller-owned and not modified.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE192S_KEYGEN_SEED_SIZE]);

/** \brief Creates a FIPS 205 pure hedged detached signature with RNG-supplied randomizer.
 * \param signature Output buffer, at least 16224 bytes.
 * \param siglen Receives 16224 on success, zero on failure.
 * \param message Message pointer; NULL allowed only if msglen is zero.
 * \param msglen Message length in bytes.
 * \param context Optional context, at most 255 bytes; NULL iff ctxlen is zero.
 * \param ctxlen Context length in bytes.
 * \param privatekey Input 96-byte secret key.
 * \param rng_generate Secure randomizer generator, must return true.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Creates a FIPS 205 pure deterministic detached signature using PK.seed as randomizer.
 * \param signature Output buffer, at least 16224 bytes.
 * \param siglen Receives 16224 on success, zero on failure.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Context pointer; NULL permitted only when ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param privatekey Input 96-byte secret key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey);

/** \brief HashSLH-DSA-SHAKE-192s hedged signing with FIPS 205 prehash domain.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned plaintext, NULL only for zero length.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only if ctxlen zero.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \param rng_generate Secure n-byte randomizer generator.
 * \return True only when signing succeeds.
 * \note Reentrant; internal prehash/digest and randomizer securely erased.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief HashSLH-DSA-SHAKE-192s deterministic prehash signing.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned input, NULL only when msglen zero.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only for empty context.
 * \param ctxlen Context length, at most 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \return True on success, false on invalid inputs or signing failure.
 * \note Reentrant; deterministic signing uses private key's PK.seed.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey);

/** \brief Verify a FIPS 205 HashSLH-DSA-SHAKE-192s signature.
 * \param signature Fixed-size caller-owned detached signature.
 * \param siglen Signature length; must match the selected parameter set.
 * \param message Caller-owned message; NULL only for empty message.
 * \param msglen Input message length.
 * \param context Caller-owned context; NULL only for empty context.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Hash function used by signer to construct digest and OID.
 * \param publickey Caller-owned public key.
 * \return True only if the prehash-mode signature verifies.
 * \note Reentrant; pure-mode signatures are never accepted as prehash signatures.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey);

/** \brief Verifies an exactly 16224-byte pure detached SLH-DSA-SHAKE-192s signature.
 * \param signature Exactly 16224 bytes, caller-owned.
 * \param siglen Must equal 16224.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Optional context; NULL iff ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param publickey Input 48-byte public key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey);

/*! \brief Sign a 192s attached message with an empty FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE192S_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Sign a 192s attached message with an explicit FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE192S_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Create an attached signature with caller-supplied signing randomness.
 * \param signedmsg: Caller-owned output of QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE + msglen bytes; may overlap message.
 * \param smsglen: Receives total length, zero on failure.
 * \param message: Caller-owned input; NULL only for zero length.
 * \param msglen: Message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE192S_PRIVATEKEY_SIZE-byte signing key.
 * \param seed: Caller-owned QSC_SPHINCSPLUS_SHAKE192S_SIGN_RANDOM_SIZE-byte additional randomizer; not retained.
 * \return True on success, false on invalid inputs or signing failure; output invalid on failure.
 * \note No allocation or shared mutable state. Only message and signedmsg may overlap.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_seeded_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, const uint8_t* seed);

/*! \brief Verify and recover a 192s attached message with an empty FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE192S_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);

/*! \brief Verify and recover a 192s attached message with an explicit FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE192S_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192s_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);


/** \def QSC_SPHINCSPLUS_SHAKE192F_PUBLICKEY_SIZE
 * \brief Public key size, bytes for SLH-DSA-SHAKE-192f.
 */
#define QSC_SPHINCSPLUS_SHAKE192F_PUBLICKEY_SIZE 48U

/** \def QSC_SPHINCSPLUS_SHAKE192F_PRIVATEKEY_SIZE
 * \brief Private key size, bytes for SLH-DSA-SHAKE-192f.
 */
#define QSC_SPHINCSPLUS_SHAKE192F_PRIVATEKEY_SIZE 96U

/** \def QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE
 * \brief Detached signature size, bytes for SLH-DSA-SHAKE-192f.
 */
#define QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE 35664U

/** \def QSC_SPHINCSPLUS_SHAKE192F_KEYGEN_SEED_SIZE
 * \brief Deterministic key-generation seed size, bytes for SLH-DSA-SHAKE-192f.
 */
#define QSC_SPHINCSPLUS_SHAKE192F_KEYGEN_SEED_SIZE 72U

/** \def QSC_SPHINCSPLUS_SHAKE192F_SIGN_RANDOM_SIZE
 * \brief Hedged signing randomizer size, bytes for SLH-DSA-SHAKE-192f.
 */
#define QSC_SPHINCSPLUS_SHAKE192F_SIGN_RANDOM_SIZE 24U

/** \brief Generates the SLH-DSA-SHAKE-192f key pair with a random generator.
 * \param publickey Output buffer, at least 48 bytes.
 * \param privatekey Output buffer, at least 96 bytes; contains secret material.
 * \param rng_generate Cryptographically secure generator, return true on success.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Generates a repeatable SLH-DSA-SHAKE-192f key pair from 3*n bytes.
 * \param publickey Output buffer, at least 48 bytes.
 * \param privatekey Output buffer, at least 96 bytes.
 * \param seed Exactly 72 bytes, caller-owned and not modified.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE192F_KEYGEN_SEED_SIZE]);

/** \brief Creates a FIPS 205 pure hedged detached signature with RNG-supplied randomizer.
 * \param signature Output buffer, at least 35664 bytes.
 * \param siglen Receives 35664 on success, zero on failure.
 * \param message Message pointer; NULL allowed only if msglen is zero.
 * \param msglen Message length in bytes.
 * \param context Optional context, at most 255 bytes; NULL iff ctxlen is zero.
 * \param ctxlen Context length in bytes.
 * \param privatekey Input 96-byte secret key.
 * \param rng_generate Secure randomizer generator, must return true.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Creates a FIPS 205 pure deterministic detached signature using PK.seed as randomizer.
 * \param signature Output buffer, at least 35664 bytes.
 * \param siglen Receives 35664 on success, zero on failure.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Context pointer; NULL permitted only when ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param privatekey Input 96-byte secret key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey);

/** \brief HashSLH-DSA-SHAKE-192f hedged signing with FIPS 205 prehash domain.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned plaintext, NULL only for zero length.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only if ctxlen zero.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \param rng_generate Secure n-byte randomizer generator.
 * \return True only when signing succeeds.
 * \note Reentrant; internal prehash/digest and randomizer securely erased.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief HashSLH-DSA-SHAKE-192f deterministic prehash signing.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned input, NULL only when msglen zero.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only for empty context.
 * \param ctxlen Context length, at most 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \return True on success, false on invalid inputs or signing failure.
 * \note Reentrant; deterministic signing uses private key's PK.seed.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey);

/** \brief Verify a FIPS 205 HashSLH-DSA-SHAKE-192f signature.
 * \param signature Fixed-size caller-owned detached signature.
 * \param siglen Signature length; must match the selected parameter set.
 * \param message Caller-owned message; NULL only for empty message.
 * \param msglen Input message length.
 * \param context Caller-owned context; NULL only for empty context.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Hash function used by signer to construct digest and OID.
 * \param publickey Caller-owned public key.
 * \return True only if the prehash-mode signature verifies.
 * \note Reentrant; pure-mode signatures are never accepted as prehash signatures.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey);

/** \brief Verifies an exactly 35664-byte pure detached SLH-DSA-SHAKE-192f signature.
 * \param signature Exactly 35664 bytes, caller-owned.
 * \param siglen Must equal 35664.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Optional context; NULL iff ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param publickey Input 48-byte public key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey);

/*! \brief Sign a 192f attached message with an empty FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE192F_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Sign a 192f attached message with an explicit FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE192F_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Create an attached signature with caller-supplied signing randomness.
 * \param signedmsg: Caller-owned output of QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE + msglen bytes; may overlap message.
 * \param smsglen: Receives total length, zero on failure.
 * \param message: Caller-owned input; NULL only for zero length.
 * \param msglen: Message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE192F_PRIVATEKEY_SIZE-byte signing key.
 * \param seed: Caller-owned QSC_SPHINCSPLUS_SHAKE192F_SIGN_RANDOM_SIZE-byte additional randomizer; not retained.
 * \return True on success, false on invalid inputs or signing failure; output invalid on failure.
 * \note No allocation or shared mutable state. Only message and signedmsg may overlap.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_seeded_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, const uint8_t* seed);

/*! \brief Verify and recover a 192f attached message with an empty FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE192F_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);

/*! \brief Verify and recover a 192f attached message with an explicit FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE192F_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake192f_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);


/** \def QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE
 * \brief Public key size, bytes for SLH-DSA-SHAKE-256s.
 */
#define QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE 64U

/** \def QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE
 * \brief Private key size, bytes for SLH-DSA-SHAKE-256s.
 */
#define QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE 128U

/** \def QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE
 * \brief Detached signature size, bytes for SLH-DSA-SHAKE-256s.
 */
#define QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE 29792U

/** \def QSC_SPHINCSPLUS_SHAKE256S_KEYGEN_SEED_SIZE
 * \brief Deterministic key-generation seed size, bytes for SLH-DSA-SHAKE-256s.
 */
#define QSC_SPHINCSPLUS_SHAKE256S_KEYGEN_SEED_SIZE 96U

/** \def QSC_SPHINCSPLUS_SHAKE256S_SIGN_RANDOM_SIZE
 * \brief Hedged signing randomizer size, bytes for SLH-DSA-SHAKE-256s.
 */
#define QSC_SPHINCSPLUS_SHAKE256S_SIGN_RANDOM_SIZE 32U

/** \brief Generates the SLH-DSA-SHAKE-256s key pair with a random generator.
 * \param publickey Output buffer, at least 64 bytes.
 * \param privatekey Output buffer, at least 128 bytes; contains secret material.
 * \param rng_generate Cryptographically secure generator, return true on success.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Generates a repeatable SLH-DSA-SHAKE-256s key pair from 3*n bytes.
 * \param publickey Output buffer, at least 64 bytes.
 * \param privatekey Output buffer, at least 128 bytes.
 * \param seed Exactly 96 bytes, caller-owned and not modified.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE256S_KEYGEN_SEED_SIZE]);

/** \brief Creates a FIPS 205 pure hedged detached signature with RNG-supplied randomizer.
 * \param signature Output buffer, at least 29792 bytes.
 * \param siglen Receives 29792 on success, zero on failure.
 * \param message Message pointer; NULL allowed only if msglen is zero.
 * \param msglen Message length in bytes.
 * \param context Optional context, at most 255 bytes; NULL iff ctxlen is zero.
 * \param ctxlen Context length in bytes.
 * \param privatekey Input 128-byte secret key.
 * \param rng_generate Secure randomizer generator, must return true.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Creates a FIPS 205 pure deterministic detached signature using PK.seed as randomizer.
 * \param signature Output buffer, at least 29792 bytes.
 * \param siglen Receives 29792 on success, zero on failure.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Context pointer; NULL permitted only when ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param privatekey Input 128-byte secret key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey);

/** \brief HashSLH-DSA-SHAKE-256s hedged signing with FIPS 205 prehash domain.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned plaintext, NULL only for zero length.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only if ctxlen zero.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \param rng_generate Secure n-byte randomizer generator.
 * \return True only when signing succeeds.
 * \note Reentrant; internal prehash/digest and randomizer securely erased.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief HashSLH-DSA-SHAKE-256s deterministic prehash signing.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned input, NULL only when msglen zero.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only for empty context.
 * \param ctxlen Context length, at most 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \return True on success, false on invalid inputs or signing failure.
 * \note Reentrant; deterministic signing uses private key's PK.seed.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey);

/** \brief Verify a FIPS 205 HashSLH-DSA-SHAKE-256s signature.
 * \param signature Fixed-size caller-owned detached signature.
 * \param siglen Signature length; must match the selected parameter set.
 * \param message Caller-owned message; NULL only for empty message.
 * \param msglen Input message length.
 * \param context Caller-owned context; NULL only for empty context.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Hash function used by signer to construct digest and OID.
 * \param publickey Caller-owned public key.
 * \return True only if the prehash-mode signature verifies.
 * \note Reentrant; pure-mode signatures are never accepted as prehash signatures.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey);

/** \brief Verifies an exactly 29792-byte pure detached SLH-DSA-SHAKE-256s signature.
 * \param signature Exactly 29792 bytes, caller-owned.
 * \param siglen Must equal 29792.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Optional context; NULL iff ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param publickey Input 64-byte public key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey);

/*! \brief Sign a 256s attached message with an empty FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Sign a 256s attached message with an explicit FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Create an attached signature with caller-supplied signing randomness.
 * \param signedmsg: Caller-owned output of QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE + msglen bytes; may overlap message.
 * \param smsglen: Receives total length, zero on failure.
 * \param message: Caller-owned input; NULL only for zero length.
 * \param msglen: Message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE-byte signing key.
 * \param seed: Caller-owned QSC_SPHINCSPLUS_SHAKE256S_SIGN_RANDOM_SIZE-byte additional randomizer; not retained.
 * \return True on success, false on invalid inputs or signing failure; output invalid on failure.
 * \note No allocation or shared mutable state. Only message and signedmsg may overlap.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_seeded_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, const uint8_t* seed);

/*! \brief Verify and recover a 256s attached message with an empty FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);

/*! \brief Verify and recover a 256s attached message with an explicit FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256s_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);


/** \def QSC_SPHINCSPLUS_SHAKE256F_PUBLICKEY_SIZE
 * \brief Public key size, bytes for SLH-DSA-SHAKE-256f.
 */
#define QSC_SPHINCSPLUS_SHAKE256F_PUBLICKEY_SIZE 64U

/** \def QSC_SPHINCSPLUS_SHAKE256F_PRIVATEKEY_SIZE
 * \brief Private key size, bytes for SLH-DSA-SHAKE-256f.
 */
#define QSC_SPHINCSPLUS_SHAKE256F_PRIVATEKEY_SIZE 128U

/** \def QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE
 * \brief Detached signature size, bytes for SLH-DSA-SHAKE-256f.
 */
#define QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE 49856U

/** \def QSC_SPHINCSPLUS_SHAKE256F_KEYGEN_SEED_SIZE
 * \brief Deterministic key-generation seed size, bytes for SLH-DSA-SHAKE-256f.
 */
#define QSC_SPHINCSPLUS_SHAKE256F_KEYGEN_SEED_SIZE 96U

/** \def QSC_SPHINCSPLUS_SHAKE256F_SIGN_RANDOM_SIZE
 * \brief Hedged signing randomizer size, bytes for SLH-DSA-SHAKE-256f.
 */
#define QSC_SPHINCSPLUS_SHAKE256F_SIGN_RANDOM_SIZE 32U

/** \brief Generates the SLH-DSA-SHAKE-256f key pair with a random generator.
 * \param publickey Output buffer, at least 64 bytes.
 * \param privatekey Output buffer, at least 128 bytes; contains secret material.
 * \param rng_generate Cryptographically secure generator, return true on success.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Generates a repeatable SLH-DSA-SHAKE-256f key pair from 3*n bytes.
 * \param publickey Output buffer, at least 64 bytes.
 * \param privatekey Output buffer, at least 128 bytes.
 * \param seed Exactly 96 bytes, caller-owned and not modified.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE256F_KEYGEN_SEED_SIZE]);

/** \brief Creates a FIPS 205 pure hedged detached signature with RNG-supplied randomizer.
 * \param signature Output buffer, at least 49856 bytes.
 * \param siglen Receives 49856 on success, zero on failure.
 * \param message Message pointer; NULL allowed only if msglen is zero.
 * \param msglen Message length in bytes.
 * \param context Optional context, at most 255 bytes; NULL iff ctxlen is zero.
 * \param ctxlen Context length in bytes.
 * \param privatekey Input 128-byte secret key.
 * \param rng_generate Secure randomizer generator, must return true.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Creates a FIPS 205 pure deterministic detached signature using PK.seed as randomizer.
 * \param signature Output buffer, at least 49856 bytes.
 * \param siglen Receives 49856 on success, zero on failure.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Context pointer; NULL permitted only when ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param privatekey Input 128-byte secret key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey);

/** \brief HashSLH-DSA-SHAKE-256f hedged signing with FIPS 205 prehash domain.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned plaintext, NULL only for zero length.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only if ctxlen zero.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \param rng_generate Secure n-byte randomizer generator.
 * \return True only when signing succeeds.
 * \note Reentrant; internal prehash/digest and randomizer securely erased.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_sign_prehash(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief HashSLH-DSA-SHAKE-256f deterministic prehash signing.
 * \param signature Output buffer of the set's signature size.
 * \param siglen Output signature length or zero on error.
 * \param message Caller-owned input, NULL only when msglen zero.
 * \param msglen Input message length.
 * \param context Caller-owned context, NULL only for empty context.
 * \param ctxlen Context length, at most 255 bytes.
 * \param algorithm Supported prehash function.
 * \param privatekey Caller-owned private key.
 * \return True on success, false on invalid inputs or signing failure.
 * \note Reentrant; deterministic signing uses private key's PK.seed.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_sign_prehash_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* privatekey);

/** \brief Verify a FIPS 205 HashSLH-DSA-SHAKE-256f signature.
 * \param signature Fixed-size caller-owned detached signature.
 * \param siglen Signature length; must match the selected parameter set.
 * \param message Caller-owned message; NULL only for empty message.
 * \param msglen Input message length.
 * \param context Caller-owned context; NULL only for empty context.
 * \param ctxlen Context length, maximum 255 bytes.
 * \param algorithm Hash function used by signer to construct digest and OID.
 * \param publickey Caller-owned public key.
 * \return True only if the prehash-mode signature verifies.
 * \note Reentrant; pure-mode signatures are never accepted as prehash signatures.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_verify_prehash(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, qsc_sphincsplus_prehash_algorithm algorithm, const uint8_t* publickey);

/** \brief Verifies an exactly 49856-byte pure detached SLH-DSA-SHAKE-256f signature.
 * \param signature Exactly 49856 bytes, caller-owned.
 * \param siglen Must equal 49856.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Optional context; NULL iff ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param publickey Input 64-byte public key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey);

/*! \brief Sign a 256f attached message with an empty FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE256F_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Sign a 256f attached message with an explicit FIPS 205 context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE256F_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Create an attached signature with caller-supplied signing randomness.
 * \param signedmsg: Caller-owned output of QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE + msglen bytes; may overlap message.
 * \param smsglen: Receives total length, zero on failure.
 * \param message: Caller-owned input; NULL only for zero length.
 * \param msglen: Message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE256F_PRIVATEKEY_SIZE-byte signing key.
 * \param seed: Caller-owned QSC_SPHINCSPLUS_SHAKE256F_SIGN_RANDOM_SIZE-byte additional randomizer; not retained.
 * \return True on success, false on invalid inputs or signing failure; output invalid on failure.
 * \note No allocation or shared mutable state. Only message and signedmsg may overlap.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_seeded_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, const uint8_t* seed);

/*! \brief Verify and recover a 256f attached message with an empty FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE256F_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);

/*! \brief Verify and recover a 256f attached message with an explicit FIPS 205 context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE256F_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake256f_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);

/*! \name QRCS independent SHAKE-512s extension
 * \details Preserves the configured extended construction and its parameter sizes.
 * This profile is distinct from the six standardized FIPS 205 profiles.
 */

/** \def QSC_SPHINCSPLUS_SHAKE512S_PUBLICKEY_SIZE
 * \brief Public key size, bytes for QRCS SHAKE-512s.
 */
#define QSC_SPHINCSPLUS_SHAKE512S_PUBLICKEY_SIZE 128U

/** \def QSC_SPHINCSPLUS_SHAKE512S_PRIVATEKEY_SIZE
 * \brief Private key size, bytes for QRCS SHAKE-512s.
 */
#define QSC_SPHINCSPLUS_SHAKE512S_PRIVATEKEY_SIZE 256U

/** \def QSC_SPHINCSPLUS_SHAKE512S_SIGNATURE_SIZE
 * \brief Detached signature size, bytes for QRCS SHAKE-512s.
 */
#define QSC_SPHINCSPLUS_SHAKE512S_SIGNATURE_SIZE 113344U

/** \def QSC_SPHINCSPLUS_SHAKE512S_KEYGEN_SEED_SIZE
 * \brief Deterministic key-generation seed size, bytes for QRCS SHAKE-512s.
 */
#define QSC_SPHINCSPLUS_SHAKE512S_KEYGEN_SEED_SIZE 192U

/** \def QSC_SPHINCSPLUS_SHAKE512S_SIGN_RANDOM_SIZE
 * \brief Hedged signing randomizer size, bytes for QRCS SHAKE-512s.
 */
#define QSC_SPHINCSPLUS_SHAKE512S_SIGN_RANDOM_SIZE 64U

/** \brief Generates the QRCS SHAKE-512s key pair with a random generator.
 * \param publickey Output buffer, at least 128 bytes.
 * \param privatekey Output buffer, at least 256 bytes; contains secret material.
 * \param rng_generate Cryptographically secure generator, return true on success.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake512s_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Generates a repeatable QRCS SHAKE-512s key pair from 3*n bytes.
 * \param publickey Output buffer, at least 128 bytes.
 * \param privatekey Output buffer, at least 256 bytes.
 * \param seed Exactly 192 bytes, caller-owned and not modified.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake512s_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t seed[QSC_SPHINCSPLUS_SHAKE512S_KEYGEN_SEED_SIZE]);

/** \brief Creates a QRCS extended pure hedged detached signature with RNG-supplied randomizer.
 * \param signature Output buffer, at least 113344 bytes.
 * \param siglen Receives 113344 on success, zero on failure.
 * \param message Message pointer; NULL allowed only if msglen is zero.
 * \param msglen Message length in bytes.
 * \param context Optional context, at most 255 bytes; NULL iff ctxlen is zero.
 * \param ctxlen Context length in bytes.
 * \param privatekey Input 256-byte secret key.
 * \param rng_generate Secure randomizer generator, must return true.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake512s_sign_detached(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/** \brief Creates a QRCS extended pure deterministic detached signature using PK.seed as randomizer.
 * \param signature Output buffer, at least 113344 bytes.
 * \param siglen Receives 113344 on success, zero on failure.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Context pointer; NULL permitted only when ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param privatekey Input 256-byte secret key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. Signing reads secret material; never share writable buffers across calls.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake512s_sign_detached_deterministic(uint8_t* signature, size_t* siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey);

/** \brief Verifies an exactly 113344-byte pure detached QRCS SHAKE-512s signature.
 * \param signature Exactly 113344 bytes, caller-owned.
 * \param siglen Must equal 113344.
 * \param message Message pointer; NULL permitted only when msglen is zero.
 * \param msglen Message length.
 * \param context Optional context; NULL iff ctxlen is zero.
 * \param ctxlen Context length, at most 255 bytes.
 * \param publickey Input 128-byte public key.
 * \return True on success, false on invalid input or cryptographic failure.
 * \note Reentrant. All buffers are caller-owned. No shared mutable state.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake512s_verify_detached(const uint8_t* signature, size_t siglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* publickey);

/*! \brief Sign a 512s attached message with an empty QRCS context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE512S_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE512S_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake512s_sign(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Sign a 512s attached message with an explicit QRCS context.
 * \param signedmsg: Writable QSC_SPHINCSPLUS_SHAKE512S_SIGNATURE_SIZE + msglen bytes.
 * \param smsglen: Writable total length, zero on failure.
 * \param message: Caller-owned input, NULL only for zero length; may overlap signedmsg.
 * \param msglen: Input message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE512S_PRIVATEKEY_SIZE-byte signing key.
 * \param rng_generate: Caller-supplied secure randomizer callback.
 * \return True on success, false otherwise; signedmsg may change on failure and must be discarded.
 * \note No allocation; caller supplies capacity. Reentrant with a thread-safe RNG and independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake512s_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Create an attached signature with caller-supplied signing randomness.
 * \param signedmsg: Caller-owned output of QSC_SPHINCSPLUS_SHAKE512S_SIGNATURE_SIZE + msglen bytes; may overlap message.
 * \param smsglen: Receives total length, zero on failure.
 * \param message: Caller-owned input; NULL only for zero length.
 * \param msglen: Message length in bytes.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param privatekey: Caller-owned QSC_SPHINCSPLUS_SHAKE512S_PRIVATEKEY_SIZE-byte signing key.
 * \param seed: Caller-owned QSC_SPHINCSPLUS_SHAKE512S_SIGN_RANDOM_SIZE-byte additional randomizer; not retained.
 * \return True on success, false on invalid inputs or signing failure; output invalid on failure.
 * \note No allocation or shared mutable state. Only message and signedmsg may overlap.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake512s_seeded_sign_ex(uint8_t* signedmsg, size_t* smsglen, const uint8_t* message, size_t msglen, const uint8_t* context, size_t ctxlen, const uint8_t* privatekey, const uint8_t* seed);

/*! \brief Verify and recover a 512s attached message with an empty QRCS context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE512S_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE512S_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake512s_verify(uint8_t* message, size_t* msglen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);

/*! \brief Verify and recover a 512s attached message with an explicit QRCS context.
 * \param message: Non-NULL output of at least smsglen - QSC_SPHINCSPLUS_SHAKE512S_SIGNATURE_SIZE bytes for valid input; may overlap signedmsg.
 * \param msglen: Writable recovered length, zero on failure.
 * \param context: Caller-owned context, NULL only for zero length.
 * \param ctxlen: Context length, at most 255 bytes.
 * \param signedmsg: Caller-owned signed input of smsglen bytes.
 * \param smsglen: Total signature and message length.
 * \param publickey: Caller-owned QSC_SPHINCSPLUS_SHAKE512S_PUBLICKEY_SIZE-byte verification key.
 * \return True on authentication success; no message copied on failure.
 * \note No allocation; caller supplies capacity. Reentrant with independent outputs.
 */
QSC_EXPORT_API bool qsc_sphincsplus_shake512s_verify_ex(uint8_t* message, size_t* msglen, const uint8_t* context, size_t ctxlen, const uint8_t* signedmsg, size_t smsglen, const uint8_t* publickey);


/** @} */

QSC_CPLUSPLUS_ENABLED_END

#endif
