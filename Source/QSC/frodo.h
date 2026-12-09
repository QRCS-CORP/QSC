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

/*! \file frodo.h
 * \brief Compile-time selected FrodoKEM-SHAKE interface.
 * \details Define one of QSC_FRODO_S1N640, QSC_FRODO_S3N976 or
 * QSC_FRODO_S5N1344 consistently in the library and all callers.
 * If none is defined, the default is FrodoKEM-1344-SHAKE.
 * The fixed-size parameter-qualified interfaces remain available in every build.
 */

/*! \def QSC_FRODO_H
 * \brief FrodoKEM interface include guard.
 */
#ifndef QSC_FRODO_H
#define QSC_FRODO_H

#include "frodo_multi.h"

QSC_CPLUSPLUS_ENABLED_START

/*! \def QSC_FRODO_S1N640
 * \brief Select FrodoKEM-640-SHAKE for the generic API when defined externally.
 */
/*! \def QSC_FRODO_S3N976
 * \brief Select FrodoKEM-976-SHAKE for the generic API when defined externally.
 */
/*! \def QSC_FRODO_S5N1344
 * \brief Select FrodoKEM-1344-SHAKE for the generic API; default.
 */
#if !defined(QSC_FRODO_S1N640) && !defined(QSC_FRODO_S3N976) && !defined(QSC_FRODO_S5N1344)
#	define QSC_FRODO_S5N1344
#endif

#if (defined(QSC_FRODO_S1N640) + defined(QSC_FRODO_S3N976) + defined(QSC_FRODO_S5N1344)) != 1
#	error Select exactly one FrodoKEM-SHAKE parameter set.
#endif

#if defined(QSC_FRODO_S1N640)

/*! \def QSC_FRODO_PUBLICKEY_SIZE
 * \brief Public key length in bytes.
 */
#define QSC_FRODO_PUBLICKEY_SIZE QSC_FRODO640_PUBLICKEY_SIZE

/*! \def QSC_FRODO_PRIVATEKEY_SIZE
 * \brief Expanded private key length in bytes.
 */
#define QSC_FRODO_PRIVATEKEY_SIZE QSC_FRODO640_PRIVATEKEY_SIZE

/*! \def QSC_FRODO_CIPHERTEXT_SIZE
 * \brief Salted ciphertext length in bytes.
 */
#define QSC_FRODO_CIPHERTEXT_SIZE QSC_FRODO640_CIPHERTEXT_SIZE

/*! \def QSC_FRODO_SHAREDSECRET_SIZE
 * \brief Shared secret length in bytes.
 */
#define QSC_FRODO_SHAREDSECRET_SIZE QSC_FRODO640_SHAREDSECRET_SIZE

/*! \def QSC_FRODO_KEYGEN_SEED_SIZE
 * \brief Raw key generation randomness length in bytes.
 */
#define QSC_FRODO_KEYGEN_SEED_SIZE QSC_FRODO640_KEYGEN_SEED_SIZE

/*! \def QSC_FRODO_ENCAP_SEED_SIZE
 * \brief Raw encapsulation randomness length in bytes.
 */
#define QSC_FRODO_ENCAP_SEED_SIZE QSC_FRODO640_ENCAP_SEED_SIZE

/*! \def QSC_FRODO_ALGNAME
 * \brief Algorithm identifier.
 */
#define QSC_FRODO_ALGNAME QSC_FRODO640_ALGNAME

#elif defined(QSC_FRODO_S3N976)

/*! \def QSC_FRODO_PUBLICKEY_SIZE
 * \brief Public key length in bytes.
 */
#define QSC_FRODO_PUBLICKEY_SIZE QSC_FRODO976_PUBLICKEY_SIZE

/*! \def QSC_FRODO_PRIVATEKEY_SIZE
 * \brief Expanded private key length in bytes.
 */
#define QSC_FRODO_PRIVATEKEY_SIZE QSC_FRODO976_PRIVATEKEY_SIZE

/*! \def QSC_FRODO_CIPHERTEXT_SIZE
 * \brief Salted ciphertext length in bytes.
 */
#define QSC_FRODO_CIPHERTEXT_SIZE QSC_FRODO976_CIPHERTEXT_SIZE

/*! \def QSC_FRODO_SHAREDSECRET_SIZE
 * \brief Shared secret length in bytes.
 */
#define QSC_FRODO_SHAREDSECRET_SIZE QSC_FRODO976_SHAREDSECRET_SIZE

/*! \def QSC_FRODO_KEYGEN_SEED_SIZE
 * \brief Raw key generation randomness length in bytes.
 */
#define QSC_FRODO_KEYGEN_SEED_SIZE QSC_FRODO976_KEYGEN_SEED_SIZE

/*! \def QSC_FRODO_ENCAP_SEED_SIZE
 * \brief Raw encapsulation randomness length in bytes.
 */
#define QSC_FRODO_ENCAP_SEED_SIZE QSC_FRODO976_ENCAP_SEED_SIZE

/*! \def QSC_FRODO_ALGNAME
 * \brief Algorithm identifier.
 */
#define QSC_FRODO_ALGNAME QSC_FRODO976_ALGNAME

#elif defined(QSC_FRODO_S5N1344)

/*! \def QSC_FRODO_PUBLICKEY_SIZE
 * \brief Public key length in bytes.
 */
#define QSC_FRODO_PUBLICKEY_SIZE QSC_FRODO1344_PUBLICKEY_SIZE

/*! \def QSC_FRODO_PRIVATEKEY_SIZE
 * \brief Expanded private key length in bytes.
 */
#define QSC_FRODO_PRIVATEKEY_SIZE QSC_FRODO1344_PRIVATEKEY_SIZE

/*! \def QSC_FRODO_CIPHERTEXT_SIZE
 * \brief Salted ciphertext length in bytes.
 */
#define QSC_FRODO_CIPHERTEXT_SIZE QSC_FRODO1344_CIPHERTEXT_SIZE

/*! \def QSC_FRODO_SHAREDSECRET_SIZE
 * \brief Shared secret length in bytes.
 */
#define QSC_FRODO_SHAREDSECRET_SIZE QSC_FRODO1344_SHAREDSECRET_SIZE

/*! \def QSC_FRODO_KEYGEN_SEED_SIZE
 * \brief Raw key generation randomness length in bytes.
 */
#define QSC_FRODO_KEYGEN_SEED_SIZE QSC_FRODO1344_KEYGEN_SEED_SIZE

/*! \def QSC_FRODO_ENCAP_SEED_SIZE
 * \brief Raw encapsulation randomness length in bytes.
 */
#define QSC_FRODO_ENCAP_SEED_SIZE QSC_FRODO1344_ENCAP_SEED_SIZE

/*! \def QSC_FRODO_ALGNAME
 * \brief Algorithm identifier.
 */
#define QSC_FRODO_ALGNAME QSC_FRODO1344_ALGNAME

#endif

/*! \brief Generate a FrodoKEM key pair using fresh random bytes.
 * \param publickey: Caller-owned public-key output of QSC_FRODO_PUBLICKEY_SIZE bytes.
 * \param privatekey: Caller-owned expanded private-key output of QSC_FRODO_PRIVATEKEY_SIZE bytes.
 * \param rng_generate: Cryptographically secure RNG callback; must fill the requested bytes and return true, or return false. Called once for QSC_FRODO_KEYGEN_SEED_SIZE bytes. Thread safety depends on the callback.
 * \return True on success; false on null arguments, RNG failure or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Generate a deterministic FrodoKEM key pair from standard raw randomness.
 * \param publickey: Caller-owned public-key output of QSC_FRODO_PUBLICKEY_SIZE bytes.
 * \param privatekey: Caller-owned expanded private-key output of QSC_FRODO_PRIVATEKEY_SIZE bytes.
 * \param seed: Read-only raw randomness of QSC_FRODO_KEYGEN_SEED_SIZE bytes (s || seedSE || z); must be fresh and uniform outside testing.
 * \return True on success; false on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t* seed);

/*! \brief Encapsulate a shared secret using fresh random bytes.
 * \param secret: Caller-owned output of QSC_FRODO_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Caller-owned output of QSC_FRODO_CIPHERTEXT_SIZE bytes.
 * \param publickey: Read-only public key of QSC_FRODO_PUBLICKEY_SIZE bytes.
 * \param rng_generate: Cryptographically secure RNG callback; must fill the requested bytes and return true, or return false. Called once for QSC_FRODO_ENCAP_SEED_SIZE bytes. Thread safety depends on the callback.
 * \return True on success; false on null arguments, RNG failure or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, bool (*rng_generate)(uint8_t*, size_t));

/*! \brief Deterministically encapsulate from standard raw randomness.
 * \param secret: Caller-owned output of QSC_FRODO_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Caller-owned output of QSC_FRODO_CIPHERTEXT_SIZE bytes.
 * \param publickey: Read-only public key of QSC_FRODO_PUBLICKEY_SIZE bytes.
 * \param seed: Read-only raw randomness of QSC_FRODO_ENCAP_SEED_SIZE bytes (mu || salt); must be fresh and uniform outside testing.
 * \return True on success; false on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo_seeded_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, const uint8_t* seed);

/*! \brief Decapsulate using the expanded FrodoKEM private key.
 * \param secret: Caller-owned output of QSC_FRODO_SHAREDSECRET_SIZE bytes.
 * \param ciphertext: Read-only ciphertext of QSC_FRODO_CIPHERTEXT_SIZE bytes, including salt.
 * \param privatekey: Read-only expanded private key of QSC_FRODO_PRIVATEKEY_SIZE bytes.
 * \return True if decapsulation completes, including implicit rejection of an invalid ciphertext; false only on null arguments or allocation failure.
 * \note Buffers must have the documented capacities and must not overlap. All are caller-owned.
 * Non-null output buffers are cleared on failure. The caller must erase secret material after use.
 * Reentrant with disjoint buffers and a thread-safe RNG, where applicable.
 */
QSC_EXPORT_API bool qsc_frodo_decapsulate(uint8_t* secret, const uint8_t* ciphertext, const uint8_t* privatekey);

QSC_CPLUSPLUS_ENABLED_END

#endif
