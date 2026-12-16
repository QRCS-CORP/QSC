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

/*! \file public_fixture_fuzz.c
 * \brief Instrumented malformed verification for SHAKE-128f.
 */
#include "sphincsplus.h"
#include "memutils.h"
#include <stdlib.h>

/*! \brief Fixed public message fixture. */
static const uint8_t message[32U] = { 1U, 2U, 3U };
/*! \brief Public context fixture. */
static const uint8_t context[4U] = { 5U, 6U, 7U, 8U };
/*! \brief Public key generated from a deterministic fixture. */
static uint8_t pk[QSC_SPHINCSPLUS_SHAKE128F_PUBLICKEY_SIZE];
/*! \brief Valid signature fixture. */
static uint8_t signature[QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE];
/*! \brief Mutable signature input. No concurrent invocations. */
static uint8_t trial[QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE];

/*! \brief Generate and validate a public fixture before fuzzing.
 * \param argc: Borrowed argument count.
 * \param argv: Borrowed argument vector.
 * \return Zero on success; abort on invalid fixture.
 */
int LLVMFuzzerInitialize(int* argc, char*** argv)
{
	uint8_t seed[QSC_SPHINCSPLUS_SHAKE128F_KEYGEN_SEED_SIZE] = { 1U };
	uint8_t sk[QSC_SPHINCSPLUS_SHAKE128F_PRIVATEKEY_SIZE];
	size_t len = 0U;

	(void)argc;
	(void)argv;

	if (!qsc_sphincsplus_shake128f_generate_seeded_keypair(pk, sk, seed) ||
		!qsc_sphincsplus_shake128f_sign_detached_deterministic(signature, &len, message, sizeof(message), context, sizeof(context), sk) ||
		len != sizeof(signature) ||
		!qsc_sphincsplus_shake128f_verify_detached(signature, len, message, sizeof(message), context, sizeof(context), pk))
	{
		abort();
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));

	return 0;
}

/*! \brief Mutate a signature, its length, message, or context.
 * \param data: Borrowed input of size bytes.
 * \param size: Input length.
 * \return Zero after rejecting the invalid input; abort on unexpected acceptance.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	uint8_t msg[sizeof(message)];
	uint8_t ctx[sizeof(context)];
	size_t len = sizeof(signature);
	size_t pos;

	if (size < 3U)
	{
		return 0;
	}

	qsc_memutils_copy(trial, signature, sizeof(signature));
	qsc_memutils_copy(msg, message, sizeof(message));
	qsc_memutils_copy(ctx, context, sizeof(context));
	pos = ((size_t)data[1U] << 8U) | data[2U];

	switch (data[0U] & 3U)
	{
		case 0U:
		{
			trial[pos % sizeof(trial)] ^= 1U;
			break;
		}
		case 1U:
		{
			len = pos % sizeof(trial);
			break;
		}
		case 2U:
		{
			msg[pos % sizeof(msg)] ^= 1U;
			break;
		}
		default:
		{
			ctx[pos % sizeof(ctx)] ^= 1U;
			break;
		}
	}

	if (qsc_sphincsplus_shake128f_verify_detached(trial, len, msg, sizeof(msg), ctx, sizeof(ctx), pk))
	{
		abort();
	}

	return 0;
}
