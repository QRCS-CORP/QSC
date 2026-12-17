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

/*! \brief CBMC intrinsic; nondeterministically initialize the complete object. */
extern void __CPROVER_havoc_object(void* object);
/*! \brief CBMC intrinsic; restrict symbolic inputs to the stated contract. */
extern void __CPROVER_assume(bool condition);
/*! \brief CBMC intrinsic; assert an explicit proof property. */
extern void __CPROVER_assert(bool condition, const char* message);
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

/*! \brief Standard subgroup order in canonical big-endian encoding. */
static const uint8_t QSA_ORDER_P256[32U] = { 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x00U, 0x00U, 0x00U, 0x00U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xBCU, 0xE6U, 0xFAU, 0xADU, 0xA7U, 0x17U, 0x9EU, 0x84U, 0xF3U, 0xB9U, 0xCAU, 0xC2U, 0xFCU, 0x63U, 0x25U, 0x51U };

/*! \brief Standard subgroup order in canonical big-endian encoding. */
static const uint8_t QSA_ORDER_P384[48U] = { 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xC7U, 0x63U, 0x4DU, 0x81U, 0xF4U, 0x37U, 0x2DU, 0xDFU, 0x58U, 0x1AU, 0x0DU, 0xB2U, 0x48U, 0xB0U, 0xA7U, 0x7AU, 0xECU, 0xECU, 0x19U, 0x6AU, 0xCCU, 0xC5U, 0x29U, 0x73U };

/*! \brief Standard subgroup order in canonical big-endian encoding. */
static const uint8_t QSA_ORDER_P521[66U] = { 0x01U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFAU, 0x51U, 0x86U, 0x87U, 0x83U, 0xBFU, 0x2FU, 0x96U, 0x6BU, 0x7FU, 0xCCU, 0x01U, 0x48U, 0xF7U, 0x09U, 0xA5U, 0xD0U, 0x3BU, 0xB5U, 0xC9U, 0xB8U, 0x89U, 0x9CU, 0x47U, 0xAEU, 0xBBU, 0x6FU, 0xB7U, 0x1EU, 0x91U, 0x38U, 0x64U, 0x09U };

/*! \brief Test independently whether a big-endian scalar lies in [1, n-1].
 * \param scalar Non-null caller-owned byte array of length bytes.
 * \param order Non-null public group order, same length.
 * \param length Number of bytes in both buffers.
 * \return True for a valid scalar.
 */
static bool qsa_valid_scalar(const uint8_t* scalar, const uint8_t* order, size_t length)
{
	size_t i;
	uint8_t nonzero;
	int32_t relation;

	nonzero = 0U;
	relation = 0;

	for (i = 0U; i < length; ++i)
	{
		nonzero |= scalar[i];

		if (relation == 0)
		{
			if (scalar[i] < order[i])
			{
				relation = -1;
			}
			else if (scalar[i] > order[i])
			{
				relation = 1;
			}
		}
	}

	return nonzero != 0U && relation < 0;
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDH-P256-CBMC-PUBLIC-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdh_p256_public(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t output[64U] = { 0U };
	int32_t result;

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P256, sizeof(scalar)));
	result = qsc_ecdhp256_publickey_from_privatekey(output, scalar);
	__CPROVER_assert(result == 0 || result == -1, "documented status range");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDH-P256-CBMC-AGREE-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdh_p256_agree(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t secret[32U] = { 0U };

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P256, sizeof(scalar)));
	(void)qsc_ecdhp256_key_exchange(secret, QSA_PEER_P256, scalar);
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDSA-P256-CBMC-PUBLIC-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdsa_p256_public(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t output[64U] = { 0U };
	int32_t result;

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P256, sizeof(scalar)));
	result = qsc_ecdsap256_publickey_from_privatekey(output, scalar);
	__CPROVER_assert(result == 0 || result == -1, "documented status range");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDSA-P256-CBMC-SIGN-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdsa_p256_sign(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t signedmsg[71U] = { 0U };
	size_t length;
	int32_t result;

	length = 0U;
	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P256, sizeof(scalar)));
	result = qsc_ecdsap256_sign_scalar(signedmsg, &length, QSA_MESSAGE, sizeof(QSA_MESSAGE), scalar);
	__CPROVER_assert(result != 0 || length == sizeof(signedmsg), "successful signature length");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDSA-P256-CBMC-VERIFY-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdsa_p256_verify(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t publickey[64U] = { 0U };
	uint8_t signedmsg[71U] = { 0U };
	uint8_t message[7U] = { 0U };
	size_t length;
	int32_t result;

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P256, sizeof(scalar)));
	__CPROVER_havoc_object(signedmsg);
	qsc_memutils_copy(publickey, QSA_PEER_P256, sizeof(publickey));
	length = 0U;
	result = qsc_ecdsap256_verify(message, &length, signedmsg, sizeof(signedmsg), publickey);
	__CPROVER_assert(result == 0 || length == sizeof(message), "successful verification length");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDH-P384-CBMC-PUBLIC-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdh_p384_public(void)
{
	uint8_t scalar[48U] = { 0U };
	uint8_t output[96U] = { 0U };
	int32_t result;

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P384, sizeof(scalar)));
	result = qsc_ecdhp384_publickey_from_privatekey(output, scalar);
	__CPROVER_assert(result == 0 || result == -1, "documented status range");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDH-P384-CBMC-AGREE-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdh_p384_agree(void)
{
	uint8_t scalar[48U] = { 0U };
	uint8_t secret[48U] = { 0U };

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P384, sizeof(scalar)));
	(void)qsc_ecdhp384_key_exchange(secret, QSA_PEER_P384, scalar);
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDSA-P384-CBMC-PUBLIC-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdsa_p384_public(void)
{
	uint8_t scalar[48U] = { 0U };
	uint8_t output[96U] = { 0U };
	int32_t result;

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P384, sizeof(scalar)));
	result = qsc_ecdsap384_publickey_from_privatekey(output, scalar);
	__CPROVER_assert(result == 0 || result == -1, "documented status range");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDSA-P384-CBMC-SIGN-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdsa_p384_sign(void)
{
	uint8_t scalar[48U] = { 0U };
	uint8_t signedmsg[103U] = { 0U };
	size_t length;
	int32_t result;

	length = 0U;
	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P384, sizeof(scalar)));
	result = qsc_ecdsap384_sign_scalar(signedmsg, &length, QSA_MESSAGE, sizeof(QSA_MESSAGE), scalar);
	__CPROVER_assert(result != 0 || length == sizeof(signedmsg), "successful signature length");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDSA-P384-CBMC-VERIFY-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdsa_p384_verify(void)
{
	uint8_t scalar[48U] = { 0U };
	uint8_t publickey[96U] = { 0U };
	uint8_t signedmsg[103U] = { 0U };
	uint8_t message[7U] = { 0U };
	size_t length;
	int32_t result;

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P384, sizeof(scalar)));
	__CPROVER_havoc_object(signedmsg);
	qsc_memutils_copy(publickey, QSA_PEER_P384, sizeof(publickey));
	length = 0U;
	result = qsc_ecdsap384_verify(message, &length, signedmsg, sizeof(signedmsg), publickey);
	__CPROVER_assert(result == 0 || length == sizeof(message), "successful verification length");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDH-P521-CBMC-PUBLIC-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdh_p521_public(void)
{
	uint8_t scalar[66U] = { 0U };
	uint8_t output[132U] = { 0U };
	int32_t result;

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P521, sizeof(scalar)));
	result = qsc_ecdhp521_publickey_from_privatekey(output, scalar);
	__CPROVER_assert(result == 0 || result == -1, "documented status range");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDH-P521-CBMC-AGREE-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdh_p521_agree(void)
{
	uint8_t scalar[66U] = { 0U };
	uint8_t secret[66U] = { 0U };

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P521, sizeof(scalar)));
	(void)qsc_ecdhp521_key_exchange(secret, QSA_PEER_P521, scalar);
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDSA-P521-CBMC-PUBLIC-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdsa_p521_public(void)
{
	uint8_t scalar[66U] = { 0U };
	uint8_t output[132U] = { 0U };
	int32_t result;

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P521, sizeof(scalar)));
	result = qsc_ecdsap521_publickey_from_privatekey(output, scalar);
	__CPROVER_assert(result == 0 || result == -1, "documented status range");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDSA-P521-CBMC-SIGN-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdsa_p521_sign(void)
{
	uint8_t scalar[66U] = { 0U };
	uint8_t signedmsg[139U] = { 0U };
	size_t length;
	int32_t result;

	length = 0U;
	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P521, sizeof(scalar)));
	result = qsc_ecdsap521_sign_scalar(signedmsg, &length, QSA_MESSAGE, sizeof(QSA_MESSAGE), scalar);
	__CPROVER_assert(result != 0 || length == sizeof(signedmsg), "successful signature length");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ECDSA-P521-CBMC-VERIFY-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ecdsa_p521_verify(void)
{
	uint8_t scalar[66U] = { 0U };
	uint8_t publickey[132U] = { 0U };
	uint8_t signedmsg[139U] = { 0U };
	uint8_t message[7U] = { 0U };
	size_t length;
	int32_t result;

	__CPROVER_havoc_object(scalar);
	__CPROVER_assume(qsa_valid_scalar(scalar, QSA_ORDER_P521, sizeof(scalar)));
	__CPROVER_havoc_object(signedmsg);
	qsc_memutils_copy(publickey, QSA_PEER_P521, sizeof(publickey));
	length = 0U;
	result = qsc_ecdsap521_verify(message, &length, signedmsg, sizeof(signedmsg), publickey);
	__CPROVER_assert(result == 0 || length == sizeof(message), "successful verification length");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-X25519-CBMC-PUBLIC-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_x25519_public(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t output[32U] = { 0U };

	__CPROVER_havoc_object(scalar);
	qsc_x25519_public_from_private(output, scalar);
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-X25519-CBMC-AGREE-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_x25519_agree(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t secret[32U] = { 0U };

	__CPROVER_havoc_object(scalar);
	(void)qsc_x25519_key_exchange(secret, QSA_PEER_X25519, scalar);
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ED25519-CBMC-KEYGEN-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ed25519_keygen(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t publickey[32U] = { 0U };
	uint8_t privatekey[64U] = { 0U };

	__CPROVER_havoc_object(scalar);
	qsc_ed25519_generate_seeded_keypair(publickey, privatekey, scalar);
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ED25519-CBMC-SIGN-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ed25519_sign(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t publickey[32U] = { 0U };
	uint8_t privatekey[64U] = { 0U };
	uint8_t signedmsg[71U] = { 0U };
	size_t length;
	bool result;

	length = 0U;
	__CPROVER_havoc_object(scalar);
	qsc_ed25519_generate_seeded_keypair(publickey, privatekey, scalar);
	result = qsc_ed25519_sign(signedmsg, &length, QSA_MESSAGE, sizeof(QSA_MESSAGE), privatekey);
	__CPROVER_assert(result == false || length == sizeof(signedmsg), "successful signature length");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ED25519-CBMC-VERIFY-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ed25519_verify(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t publickey[32U] = { 0U };
	uint8_t privatekey[64U] = { 0U };
	uint8_t signedmsg[71U] = { 0U };
	uint8_t message[7U] = { 0U };
	size_t length;
	bool result;

	__CPROVER_havoc_object(scalar);
	__CPROVER_havoc_object(signedmsg);
	qsc_ed25519_generate_seeded_keypair(publickey, privatekey, scalar);
	length = 0U;
	result = qsc_ed25519_verify(message, &length, signedmsg, sizeof(signedmsg), publickey);
	__CPROVER_assert(result == false || length == sizeof(message), "successful verification length");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-X448-CBMC-PUBLIC-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_x448_public(void)
{
	uint8_t scalar[56U] = { 0U };
	uint8_t output[56U] = { 0U };

	__CPROVER_havoc_object(scalar);
	qsc_x448_public_from_private(output, scalar);
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-X448-CBMC-AGREE-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_x448_agree(void)
{
	uint8_t scalar[56U] = { 0U };
	uint8_t secret[56U] = { 0U };

	__CPROVER_havoc_object(scalar);
	(void)qsc_x448_key_exchange(secret, QSA_PEER_X448, scalar);
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ED448-CBMC-KEYGEN-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ed448_keygen(void)
{
	uint8_t scalar[57U] = { 0U };
	uint8_t publickey[57U] = { 0U };
	uint8_t privatekey[114U] = { 0U };

	__CPROVER_havoc_object(scalar);
	qsc_ed448_generate_seeded_keypair(publickey, privatekey, scalar);
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ED448-CBMC-SIGN-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ed448_sign(void)
{
	uint8_t scalar[57U] = { 0U };
	uint8_t publickey[57U] = { 0U };
	uint8_t privatekey[114U] = { 0U };
	uint8_t signedmsg[121U] = { 0U };
	size_t length;
	bool result;

	length = 0U;
	__CPROVER_havoc_object(scalar);
	qsc_ed448_generate_seeded_keypair(publickey, privatekey, scalar);
	result = qsc_ed448_sign(signedmsg, &length, QSA_MESSAGE, sizeof(QSA_MESSAGE), privatekey);
	__CPROVER_assert(result == false || length == sizeof(signedmsg), "successful signature length");
}

/*! \brief Attempt actual API bounds, pointer, undefined-behavior and stated contract checks for QSA-ED448-CBMC-VERIFY-001.
 * \note Symbolic synthetic buffers, fixed public operation lengths. Solver completion is required for proof.
 */
void qsa_cbmc_ed448_verify(void)
{
	uint8_t scalar[57U] = { 0U };
	uint8_t publickey[57U] = { 0U };
	uint8_t privatekey[114U] = { 0U };
	uint8_t signedmsg[121U] = { 0U };
	uint8_t message[7U] = { 0U };
	size_t length;
	bool result;

	__CPROVER_havoc_object(scalar);
	__CPROVER_havoc_object(signedmsg);
	qsc_ed448_generate_seeded_keypair(publickey, privatekey, scalar);
	length = 0U;
	result = qsc_ed448_verify(message, &length, signedmsg, sizeof(signedmsg), publickey);
	__CPROVER_assert(result == false || length == sizeof(message), "successful verification length");
}

/*! \brief Verify the complete actual 32-byte scalar-clamp function and frame. */
void qsa_cbmc_clamp25519(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t original[32U] = { 0U };
	size_t i;

	__CPROVER_havoc_object(scalar);
	qsc_memutils_copy(original, scalar, sizeof(scalar));
	qsc_sc25519_clamp(scalar);
	__CPROVER_assert((scalar[0U] & 7U) == 0U, "low bits cleared");
	__CPROVER_assert((scalar[31U] & 0xC0U) == 0x40U, "high bits set and cleared");

	for (i = 1U; i < 31U; ++i)
	{
		__CPROVER_assert(scalar[i] == original[i], "unchanged middle bytes");
	}
}

/*! \brief Verify the complete actual 56-byte scalar-clamp function and frame. */
void qsa_cbmc_clamp448(void)
{
	uint8_t scalar[56U] = { 0U };
	uint8_t original[56U] = { 0U };
	size_t i;

	__CPROVER_havoc_object(scalar);
	qsc_memutils_copy(original, scalar, sizeof(scalar));
	qsc_sc448_clamp(scalar);
	__CPROVER_assert((scalar[0U] & 3U) == 0U, "low bits cleared");
	__CPROVER_assert((scalar[55U] & 0x80U) == 0x80U, "high bit set");

	for (i = 1U; i < 55U; ++i)
	{
		__CPROVER_assert(scalar[i] == original[i], "unchanged middle bytes");
	}
}

/*! \brief Unused executable entry point; CBMC selects a named proof function explicitly.
 * \return Zero.
 */
int main(void)
{
	return 0;
}
