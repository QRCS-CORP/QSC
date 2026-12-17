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

/*! \file functional.c
 * \brief QSA-10A prime-field native regression and synthetic interoperability driver.
 */
#include "ecdhp256.h"
#include "ecdhp384.h"
#include "ecdhp521.h"
#include "ecdsap256.h"
#include "ecdsap384.h"
#include "ecdsap521.h"
#include "eddh25519.h"
#include "eddh448.h"
#include "eddsa25519.h"
#include "eddsa448.h"
#include "ed25519.h"
#include "ed448.h"
#include "memutils.h"
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
/*! \brief Independently generated public P256 agreement fixture. */
static const uint8_t QSA_PEER_P256[64U] = { 0x8EU, 0x53U, 0x3BU, 0x6FU, 0xA0U, 0xBFU, 0x7BU, 0x46U, 0x25U, 0xBBU, 0x30U, 0x66U, 0x7CU, 0x01U, 0xFBU, 0x60U, 0x7EU, 0xF9U, 0xF8U, 0xB8U, 0xA8U, 0x0FU, 0xEFU, 0x5BU, 0x30U, 0x06U, 0x28U, 0x70U, 0x31U, 0x87U, 0xB2U, 0xA3U, 0x73U, 0xEBU, 0x1DU, 0xBDU, 0xE0U, 0x33U, 0x18U, 0x36U, 0x6DU, 0x06U, 0x9FU, 0x83U, 0xA6U, 0xF5U, 0x90U, 0x00U, 0x53U, 0xC7U, 0x36U, 0x33U, 0xCBU, 0x04U, 0x1BU, 0x21U, 0xC5U, 0x5EU, 0x1AU, 0x86U, 0xC1U, 0xF4U, 0x00U, 0xB4U };

/*! \brief Independently generated public P384 agreement fixture. */
static const uint8_t QSA_PEER_P384[96U] = { 0x28U, 0x3CU, 0x1DU, 0x73U, 0x65U, 0xCEU, 0x47U, 0x88U, 0xF2U, 0x9FU, 0x8EU, 0xBFU, 0x23U, 0x4EU, 0xDFU, 0xFEU, 0xADU, 0x6FU, 0xE9U, 0x97U, 0xFBU, 0xEAU, 0x5FU, 0xFAU, 0x2DU, 0x58U, 0xCCU, 0x9DU, 0xFAU, 0x7BU, 0x1CU, 0x50U, 0x8BU, 0x05U, 0x52U, 0x6FU, 0x55U, 0xB9U, 0xEBU, 0xB2U, 0x04U, 0x0FU, 0x05U, 0xB4U, 0x8FU, 0xB6U, 0xD0U, 0xE1U, 0x94U, 0x75U, 0xC9U, 0x90U, 0x61U, 0xE4U, 0x1BU, 0x88U, 0xBAU, 0x52U, 0xEFU, 0xDBU, 0x8CU, 0x16U, 0x90U, 0x47U, 0x1AU, 0x61U, 0xD8U, 0x67U, 0xEDU, 0x79U, 0x97U, 0x29U, 0xD9U, 0xC9U, 0x2CU, 0xD0U, 0x1DU, 0xBDU, 0x22U, 0x56U, 0x30U, 0xD8U, 0x4EU, 0xDEU, 0x32U, 0xA7U, 0x8FU, 0x9EU, 0x64U, 0x66U, 0x4CU, 0xDAU, 0xC5U, 0x12U, 0xEFU, 0x8CU };

/*! \brief Independently generated public P521 agreement fixture. */
static const uint8_t QSA_PEER_P521[132U] = { 0x00U, 0x56U, 0xD5U, 0xD1U, 0xD9U, 0x9DU, 0x5BU, 0x7FU, 0x63U, 0x46U, 0xEEU, 0xB6U, 0x5FU, 0xDAU, 0x0BU, 0x07U, 0x3AU, 0x0CU, 0x5FU, 0x22U, 0xE0U, 0xE8U, 0xF5U, 0x48U, 0x32U, 0x28U, 0xF0U, 0x18U, 0xD2U, 0xC2U, 0xF7U, 0x11U, 0x4CU, 0x5DU, 0x8CU, 0x30U, 0x8DU, 0x0AU, 0xBFU, 0xC6U, 0x98U, 0xD8U, 0xC9U, 0xA6U, 0xDFU, 0x30U, 0xDCU, 0xE3U, 0xBBU, 0xC4U, 0x6FU, 0x95U, 0x3FU, 0x50U, 0xFDU, 0xC2U, 0x61U, 0x9AU, 0x01U, 0xCEU, 0xADU, 0x88U, 0x28U, 0x16U, 0xECU, 0xD4U, 0x00U, 0x3DU, 0x2DU, 0x1BU, 0x7DU, 0x9BU, 0xAAU, 0xA2U, 0xA1U, 0x10U, 0xD1U, 0xD8U, 0x31U, 0x7AU, 0x39U, 0xD6U, 0x84U, 0x78U, 0xB5U, 0xC5U, 0x82U, 0xD0U, 0x28U, 0x24U, 0xF0U, 0xDDU, 0x71U, 0xDBU, 0xD9U, 0x8AU, 0x26U, 0xCBU, 0xDEU, 0x55U, 0x6BU, 0xD0U, 0xF2U, 0x93U, 0xCDU, 0xECU, 0x9EU, 0x2BU, 0x95U, 0x23U, 0xA3U, 0x45U, 0x91U, 0xCEU, 0x1AU, 0x5FU, 0x9EU, 0x76U, 0x71U, 0x2AU, 0x5DU, 0xDEU, 0xFCU, 0x7BU, 0x5CU, 0x6BU, 0x8BU, 0xC9U, 0x05U, 0x25U, 0x25U, 0x1BU };

/*! \brief Independently generated public X25519 agreement fixture. */
static const uint8_t QSA_PEER_X25519[32U] = { 0x07U, 0xA3U, 0x7CU, 0xBCU, 0x14U, 0x20U, 0x93U, 0xC8U, 0xB7U, 0x55U, 0xDCU, 0x1BU, 0x10U, 0xE8U, 0x6CU, 0xB4U, 0x26U, 0x37U, 0x4AU, 0xD1U, 0x6AU, 0xA8U, 0x53U, 0xEDU, 0x0BU, 0xDFU, 0xC0U, 0xB2U, 0xB8U, 0x6DU, 0x1CU, 0x7CU };

/*! \brief Independently generated public X448 agreement fixture. */
static const uint8_t QSA_PEER_X448[56U] = { 0xBDU, 0xA7U, 0x36U, 0x5BU, 0xA1U, 0xBDU, 0x9AU, 0x66U, 0xF2U, 0xEFU, 0x38U, 0xDBU, 0x6EU, 0xC5U, 0xACU, 0x5FU, 0xADU, 0x54U, 0x52U, 0xE9U, 0x90U, 0xD8U, 0xB2U, 0xF8U, 0x8FU, 0x72U, 0x1FU, 0xD5U, 0x33U, 0x63U, 0x23U, 0x7EU, 0x77U, 0x5FU, 0x65U, 0x20U, 0x5DU, 0x1DU, 0x46U, 0x67U, 0xD4U, 0x73U, 0xF0U, 0xE1U, 0xF4U, 0xC5U, 0x76U, 0x94U, 0xD2U, 0xD8U, 0x02U, 0xE8U, 0xDFU, 0xF0U, 0x60U, 0x26U };

/*! \brief Fixed public signing message. */
static const uint8_t QSA_MESSAGE[7U] = { 0x51U, 0x53U, 0x43U, 0x20U, 0x45U, 0x43U, 0x43U };

/*! \brief Symbolic synthetic scalar/seed input. Never populated with real secrets. */
uint8_t qsa_symbolic_input[66U] = { 0U };
/*! \brief Fixed-size synthetic output sink, retaining cryptographic operations. */
uint8_t qsa_public_output[256U] = { 0U };
/*! \brief Observable completion marker for the proof region. */
volatile uint32_t qsa_completed;

/*! \brief Mark the end of the isolated proof region. */
__attribute__((noinline,used)) void qsa_proof_end(void)
{
	qsa_completed = 1U;
}

/*! \brief Whole API call carrier for QSA-ECDH-P256-BIN-FULL-PUBLIC-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdh_p256_public(void)
{
	(void)qsc_ecdhp256_publickey_from_privatekey(qsa_public_output, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ECDH-P256-BIN-FULL-AGREE-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdh_p256_agree(void)
{
	(void)qsc_ecdhp256_key_exchange(qsa_public_output, QSA_PEER_P256, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ECDSA-P256-BIN-FULL-PUBLIC-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdsa_p256_public(void)
{
	(void)qsc_ecdsap256_publickey_from_privatekey(qsa_public_output, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ECDSA-P256-BIN-FULL-SIGN-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdsa_p256_sign(void)
{
	size_t length = 0U;
	(void)qsc_ecdsap256_sign_scalar(qsa_public_output, &length, QSA_MESSAGE, sizeof(QSA_MESSAGE), qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ECDH-P384-BIN-FULL-PUBLIC-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdh_p384_public(void)
{
	(void)qsc_ecdhp384_publickey_from_privatekey(qsa_public_output, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ECDH-P384-BIN-FULL-AGREE-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdh_p384_agree(void)
{
	(void)qsc_ecdhp384_key_exchange(qsa_public_output, QSA_PEER_P384, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ECDSA-P384-BIN-FULL-PUBLIC-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdsa_p384_public(void)
{
	(void)qsc_ecdsap384_publickey_from_privatekey(qsa_public_output, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ECDSA-P384-BIN-FULL-SIGN-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdsa_p384_sign(void)
{
	size_t length = 0U;
	(void)qsc_ecdsap384_sign_scalar(qsa_public_output, &length, QSA_MESSAGE, sizeof(QSA_MESSAGE), qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ECDH-P521-BIN-FULL-PUBLIC-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdh_p521_public(void)
{
	(void)qsc_ecdhp521_publickey_from_privatekey(qsa_public_output, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ECDH-P521-BIN-FULL-AGREE-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdh_p521_agree(void)
{
	(void)qsc_ecdhp521_key_exchange(qsa_public_output, QSA_PEER_P521, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ECDSA-P521-BIN-FULL-PUBLIC-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdsa_p521_public(void)
{
	(void)qsc_ecdsap521_publickey_from_privatekey(qsa_public_output, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ECDSA-P521-BIN-FULL-SIGN-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ecdsa_p521_sign(void)
{
	size_t length = 0U;
	(void)qsc_ecdsap521_sign_scalar(qsa_public_output, &length, QSA_MESSAGE, sizeof(QSA_MESSAGE), qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-X25519-BIN-FULL-PUBLIC-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_x25519_public(void)
{
	qsc_x25519_public_from_private(qsa_public_output, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-X25519-BIN-FULL-AGREE-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_x25519_agree(void)
{
	(void)qsc_x25519_key_exchange(qsa_public_output, QSA_PEER_X25519, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ED25519-BIN-FULL-KEYGEN-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ed25519_keygen(void)
{
	qsc_ed25519_generate_seeded_keypair(qsa_public_output, qsa_public_output + 32U, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ED25519-BIN-FULL-SIGN-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ed25519_sign(void)
{
	uint8_t publickey[32U] = { 0U };
	uint8_t privatekey[64U] = { 0U };
	size_t length = 0U;

	qsc_ed25519_generate_seeded_keypair(publickey, privatekey, qsa_symbolic_input);
	(void)qsc_ed25519_sign(qsa_public_output, &length, QSA_MESSAGE, sizeof(QSA_MESSAGE), privatekey);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-X448-BIN-FULL-PUBLIC-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_x448_public(void)
{
	qsc_x448_public_from_private(qsa_public_output, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-X448-BIN-FULL-AGREE-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_x448_agree(void)
{
	(void)qsc_x448_key_exchange(qsa_public_output, QSA_PEER_X448, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ED448-BIN-FULL-KEYGEN-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ed448_keygen(void)
{
	qsc_ed448_generate_seeded_keypair(qsa_public_output, qsa_public_output + 57U, qsa_symbolic_input);
	qsa_proof_end();
}

/*! \brief Whole API call carrier for QSA-ED448-BIN-FULL-SIGN-001.
 * \note Fixed public fixture, synthetic symbolic input; analyzer stops at completion marker.
 */
__attribute__((noinline,used)) void qsa_bin_ed448_sign(void)
{
	uint8_t publickey[57U] = { 0U };
	uint8_t privatekey[114U] = { 0U };
	size_t length = 0U;

	qsc_ed448_generate_seeded_keypair(publickey, privatekey, qsa_symbolic_input);
	(void)qsc_ed448_sign(qsa_public_output, &length, QSA_MESSAGE, sizeof(QSA_MESSAGE), privatekey);
	qsa_proof_end();
}

/*! \brief Retain all proof entry points in the static executable.
 * \return Zero. Proof execution begins at a selected function symbol, not main.
 */
int main(void)
{
	qsa_bin_ecdh_p256_public();
	qsa_bin_ecdh_p256_agree();
	qsa_bin_ecdsa_p256_public();
	qsa_bin_ecdsa_p256_sign();
	qsa_bin_ecdh_p384_public();
	qsa_bin_ecdh_p384_agree();
	qsa_bin_ecdsa_p384_public();
	qsa_bin_ecdsa_p384_sign();
	qsa_bin_ecdh_p521_public();
	qsa_bin_ecdh_p521_agree();
	qsa_bin_ecdsa_p521_public();
	qsa_bin_ecdsa_p521_sign();
	qsa_bin_x25519_public();
	qsa_bin_x25519_agree();
	qsa_bin_ed25519_keygen();
	qsa_bin_ed25519_sign();
	qsa_bin_x448_public();
	qsa_bin_x448_agree();
	qsa_bin_ed448_keygen();
	qsa_bin_ed448_sign();
	return 0;
}
