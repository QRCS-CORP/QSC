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

/*! \file frodo_multi.h
 * \brief Parameter-qualified APIs for salted FrodoKEM-SHAKE.
 * \details Statement of sizes and explicit APIs for FrodoKEM-640-SHAKE,
 * FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE. No AES or ephemeral profiles.
 * All key and ciphertext encodings are the standard expanded wire formats.
 * The 976 and 1344 profiles are included in ISO/IEC 18033-2:2006/Amd 2:2026;
 * 640 is an additional compatibility profile. The public algorithm draft is
 * https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/03/.
 */

/*! \def QSC_FRODO_MULTI_H
 * \brief FrodoKEM parameter-qualified interface include guard.
 */
#ifndef QSC_FRODO_MULTI_H
#define QSC_FRODO_MULTI_H

#include "qsccommon.h"

QSC_CPLUSPLUS_ENABLED_START

/*! \def QSC_FRODO640_PUBLICKEY_SIZE
 * \brief FrodoKEM-640-SHAKE public key length in bytes.
 */
#define QSC_FRODO640_PUBLICKEY_SIZE 9616U

/*! \def QSC_FRODO640_PRIVATEKEY_SIZE
 * \brief FrodoKEM-640-SHAKE expanded private key length in bytes.
 */
#define QSC_FRODO640_PRIVATEKEY_SIZE 19888U

/*! \def QSC_FRODO640_CIPHERTEXT_SIZE
 * \brief FrodoKEM-640-SHAKE salted ciphertext length in bytes.
 */
#define QSC_FRODO640_CIPHERTEXT_SIZE 9752U

/*! \def QSC_FRODO640_SHAREDSECRET_SIZE
 * \brief FrodoKEM-640-SHAKE shared secret length in bytes.
 */
#define QSC_FRODO640_SHAREDSECRET_SIZE 16U

/*! \def QSC_FRODO640_KEYGEN_SEED_SIZE
 * \brief FrodoKEM-640-SHAKE raw key generation randomness length in bytes.
 */
#define QSC_FRODO640_KEYGEN_SEED_SIZE 64U

/*! \def QSC_FRODO640_ENCAP_SEED_SIZE
 * \brief FrodoKEM-640-SHAKE raw encapsulation randomness length in bytes.
 */
#define QSC_FRODO640_ENCAP_SEED_SIZE 48U

/*! \def QSC_FRODO640_ALGNAME
 * \brief FrodoKEM-640-SHAKE algorithm identifier.
 */
#define QSC_FRODO640_ALGNAME "FrodoKEM-640-SHAKE"

/*! \brief Generate a FrodoKEM key pair using fresh random bytes.
 * \param publickey: Caller-owned public-key output of QSC_FRODO640_PUBLICKEY_SIZE bytes.
 * \param privatekey: Caller-owned expanded private-key output of QSC_FRODO640_PRIVATEKEY_SIZE bytes.
 * \param rng_generate: Cryptographically secure RNG callback; must fill the requested bytes and return true, or return false. Called once for QSC_FRODO640_KEYGEN_SEED_SIZE bytes. Thread safety depends on the callback.
 * \return True on success; false on null arguments, RNG failure or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo640_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Generate a deterministic FrodoKEM key pair from standard raw randomness.
 * \param publickey: Caller-owned public-key output of QSC_FRODO640_PUBLICKEY_SIZE bytes.
 * \param privatekey: Caller-owned expanded private-key output of QSC_FRODO640_PRIVATEKEY_SIZE bytes.
 * \param seed: Read-only raw randomness of QSC_FRODO640_KEYGEN_SEED_SIZE bytes (s || seedSE || z); must be fresh and uniform outside testing.
 * \return True on success; false on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo640_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t* seed);

/*! \brief Encapsulate a shared secret using fresh random bytes.
 * \param secret: Caller-owned output of QSC_FRODO640_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Caller-owned output of QSC_FRODO640_CIPHERTEXT_SIZE bytes.
 * \param publickey: Read-only public key of QSC_FRODO640_PUBLICKEY_SIZE bytes.
 * \param rng_generate: Cryptographically secure RNG callback; must fill the requested bytes and return true, or return false. Called once for QSC_FRODO640_ENCAP_SEED_SIZE bytes. Thread safety depends on the callback.
 * \return True on success; false on null arguments, RNG failure or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo640_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Deterministically encapsulate from standard raw randomness.
 * \param secret: Caller-owned output of QSC_FRODO640_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Caller-owned output of QSC_FRODO640_CIPHERTEXT_SIZE bytes.
 * \param publickey: Read-only public key of QSC_FRODO640_PUBLICKEY_SIZE bytes.
 * \param seed: Read-only raw randomness of QSC_FRODO640_ENCAP_SEED_SIZE bytes (mu || salt); must be fresh and uniform outside testing.
 * \return True on success; false on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo640_seeded_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, const uint8_t* seed);

/*! \brief Decapsulate using the expanded FrodoKEM private key.
 * \param secret: Caller-owned output of QSC_FRODO640_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Read-only ciphertext of QSC_FRODO640_CIPHERTEXT_SIZE bytes, including salt.
 * \param privatekey: Read-only expanded private key of QSC_FRODO640_PRIVATEKEY_SIZE bytes.
 * \return True if decapsulation completes, including implicit rejection of an invalid ciphertext; false only on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo640_decapsulate(uint8_t* secret, const uint8_t* ciphertext, const uint8_t* privatekey);

/*! \def QSC_FRODO976_PUBLICKEY_SIZE
 * \brief FrodoKEM-976-SHAKE public key length in bytes.
 */
#define QSC_FRODO976_PUBLICKEY_SIZE 15632U

/*! \def QSC_FRODO976_PRIVATEKEY_SIZE
 * \brief FrodoKEM-976-SHAKE expanded private key length in bytes.
 */
#define QSC_FRODO976_PRIVATEKEY_SIZE 31296U

/*! \def QSC_FRODO976_CIPHERTEXT_SIZE
 * \brief FrodoKEM-976-SHAKE salted ciphertext length in bytes.
 */
#define QSC_FRODO976_CIPHERTEXT_SIZE 15792U

/*! \def QSC_FRODO976_SHAREDSECRET_SIZE
 * \brief FrodoKEM-976-SHAKE shared secret length in bytes.
 */
#define QSC_FRODO976_SHAREDSECRET_SIZE 24U

/*! \def QSC_FRODO976_KEYGEN_SEED_SIZE
 * \brief FrodoKEM-976-SHAKE raw key generation randomness length in bytes.
 */
#define QSC_FRODO976_KEYGEN_SEED_SIZE 88U

/*! \def QSC_FRODO976_ENCAP_SEED_SIZE
 * \brief FrodoKEM-976-SHAKE raw encapsulation randomness length in bytes.
 */
#define QSC_FRODO976_ENCAP_SEED_SIZE 72U

/*! \def QSC_FRODO976_ALGNAME
 * \brief FrodoKEM-976-SHAKE algorithm identifier.
 */
#define QSC_FRODO976_ALGNAME "FrodoKEM-976-SHAKE"

/*! \brief Generate a FrodoKEM key pair using fresh random bytes.
 * \param publickey: Caller-owned public-key output of QSC_FRODO976_PUBLICKEY_SIZE bytes.
 * \param privatekey: Caller-owned expanded private-key output of QSC_FRODO976_PRIVATEKEY_SIZE bytes.
 * \param rng_generate: Cryptographically secure RNG callback; must fill the requested bytes and return true, or return false. Called once for QSC_FRODO976_KEYGEN_SEED_SIZE bytes. Thread safety depends on the callback.
 * \return True on success; false on null arguments, RNG failure or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo976_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Generate a deterministic FrodoKEM key pair from standard raw randomness.
 * \param publickey: Caller-owned public-key output of QSC_FRODO976_PUBLICKEY_SIZE bytes.
 * \param privatekey: Caller-owned expanded private-key output of QSC_FRODO976_PRIVATEKEY_SIZE bytes.
 * \param seed: Read-only raw randomness of QSC_FRODO976_KEYGEN_SEED_SIZE bytes (s || seedSE || z); must be fresh and uniform outside testing.
 * \return True on success; false on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo976_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t* seed);

/*! \brief Encapsulate a shared secret using fresh random bytes.
 * \param secret: Caller-owned output of QSC_FRODO976_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Caller-owned output of QSC_FRODO976_CIPHERTEXT_SIZE bytes.
 * \param publickey: Read-only public key of QSC_FRODO976_PUBLICKEY_SIZE bytes.
 * \param rng_generate: Cryptographically secure RNG callback; must fill the requested bytes and return true, or return false. Called once for QSC_FRODO976_ENCAP_SEED_SIZE bytes. Thread safety depends on the callback.
 * \return True on success; false on null arguments, RNG failure or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo976_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Deterministically encapsulate from standard raw randomness.
 * \param secret: Caller-owned output of QSC_FRODO976_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Caller-owned output of QSC_FRODO976_CIPHERTEXT_SIZE bytes.
 * \param publickey: Read-only public key of QSC_FRODO976_PUBLICKEY_SIZE bytes.
 * \param seed: Read-only raw randomness of QSC_FRODO976_ENCAP_SEED_SIZE bytes (mu || salt); must be fresh and uniform outside testing.
 * \return True on success; false on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo976_seeded_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, const uint8_t* seed);

/*! \brief Decapsulate using the expanded FrodoKEM private key.
 * \param secret: Caller-owned output of QSC_FRODO976_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Read-only ciphertext of QSC_FRODO976_CIPHERTEXT_SIZE bytes, including salt.
 * \param privatekey: Read-only expanded private key of QSC_FRODO976_PRIVATEKEY_SIZE bytes.
 * \return True if decapsulation completes, including implicit rejection of an invalid ciphertext; false only on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo976_decapsulate(uint8_t* secret, const uint8_t* ciphertext, const uint8_t* privatekey);

/*! \def QSC_FRODO1344_PUBLICKEY_SIZE
 * \brief FrodoKEM-1344-SHAKE public key length in bytes.
 */
#define QSC_FRODO1344_PUBLICKEY_SIZE 21520U

/*! \def QSC_FRODO1344_PRIVATEKEY_SIZE
 * \brief FrodoKEM-1344-SHAKE expanded private key length in bytes.
 */
#define QSC_FRODO1344_PRIVATEKEY_SIZE 43088U

/*! \def QSC_FRODO1344_CIPHERTEXT_SIZE
 * \brief FrodoKEM-1344-SHAKE salted ciphertext length in bytes.
 */
#define QSC_FRODO1344_CIPHERTEXT_SIZE 21696U

/*! \def QSC_FRODO1344_SHAREDSECRET_SIZE
 * \brief FrodoKEM-1344-SHAKE shared secret length in bytes.
 */
#define QSC_FRODO1344_SHAREDSECRET_SIZE 32U

/*! \def QSC_FRODO1344_KEYGEN_SEED_SIZE
 * \brief FrodoKEM-1344-SHAKE raw key generation randomness length in bytes.
 */
#define QSC_FRODO1344_KEYGEN_SEED_SIZE 112U

/*! \def QSC_FRODO1344_ENCAP_SEED_SIZE
 * \brief FrodoKEM-1344-SHAKE raw encapsulation randomness length in bytes.
 */
#define QSC_FRODO1344_ENCAP_SEED_SIZE 96U

/*! \def QSC_FRODO1344_ALGNAME
 * \brief FrodoKEM-1344-SHAKE algorithm identifier.
 */
#define QSC_FRODO1344_ALGNAME "FrodoKEM-1344-SHAKE"

/*! \brief Generate a FrodoKEM key pair using fresh random bytes.
 * \param publickey: Caller-owned public-key output of QSC_FRODO1344_PUBLICKEY_SIZE bytes.
 * \param privatekey: Caller-owned expanded private-key output of QSC_FRODO1344_PRIVATEKEY_SIZE bytes.
 * \param rng_generate: Cryptographically secure RNG callback; must fill the requested bytes and return true, or return false. Called once for QSC_FRODO1344_KEYGEN_SEED_SIZE bytes. Thread safety depends on the callback.
 * \return True on success; false on null arguments, RNG failure or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo1344_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Generate a deterministic FrodoKEM key pair from standard raw randomness.
 * \param publickey: Caller-owned public-key output of QSC_FRODO1344_PUBLICKEY_SIZE bytes.
 * \param privatekey: Caller-owned expanded private-key output of QSC_FRODO1344_PRIVATEKEY_SIZE bytes.
 * \param seed: Read-only raw randomness of QSC_FRODO1344_KEYGEN_SEED_SIZE bytes (s || seedSE || z); must be fresh and uniform outside testing.
 * \return True on success; false on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo1344_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t* seed);

/*! \brief Encapsulate a shared secret using fresh random bytes.
 * \param secret: Caller-owned output of QSC_FRODO1344_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Caller-owned output of QSC_FRODO1344_CIPHERTEXT_SIZE bytes.
 * \param publickey: Read-only public key of QSC_FRODO1344_PUBLICKEY_SIZE bytes.
 * \param rng_generate: Cryptographically secure RNG callback; must fill the requested bytes and return true, or return false. Called once for QSC_FRODO1344_ENCAP_SEED_SIZE bytes. Thread safety depends on the callback.
 * \return True on success; false on null arguments, RNG failure or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo1344_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Deterministically encapsulate from standard raw randomness.
 * \param secret: Caller-owned output of QSC_FRODO1344_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Caller-owned output of QSC_FRODO1344_CIPHERTEXT_SIZE bytes.
 * \param publickey: Read-only public key of QSC_FRODO1344_PUBLICKEY_SIZE bytes.
 * \param seed: Read-only raw randomness of QSC_FRODO1344_ENCAP_SEED_SIZE bytes (mu || salt); must be fresh and uniform outside testing.
 * \return True on success; false on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo1344_seeded_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, const uint8_t* seed);

/*! \brief Decapsulate using the expanded FrodoKEM private key.
 * \param secret: Caller-owned output of QSC_FRODO1344_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Read-only ciphertext of QSC_FRODO1344_CIPHERTEXT_SIZE bytes, including salt.
 * \param privatekey: Read-only expanded private key of QSC_FRODO1344_PRIVATEKEY_SIZE bytes.
 * \return True if decapsulation completes, including implicit rejection of an invalid ciphertext; false only on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo1344_decapsulate(uint8_t* secret, const uint8_t* ciphertext, const uint8_t* privatekey);

QSC_CPLUSPLUS_ENABLED_END

#endif
