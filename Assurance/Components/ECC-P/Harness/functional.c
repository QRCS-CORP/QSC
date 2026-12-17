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
#include "ecdh_test.h"
#include "ecdsa_test.h"
#include "ecdh.h"
#include "ecdsa.h"
#include "ecdhp256.h"
#include "ecdhp384.h"
#include "ecdhp521.h"
#include "ecdsap256.h"
#include "ecdsap384.h"
#include "ecdsap521.h"
#include "memutils.h"
#include "intutils.h"
#include "sha2.h"
#include <stdio.h>

/*! \brief Print a public synthetic fixture field as lowercase hexadecimal.
 * \param data: Public test data; caller retains ownership.
 * \param length: Exact number of input bytes.
 * \note Only test fixtures are emitted; no deployment key material is used.
 */
static void qsa_print_hex(const uint8_t* data, size_t length)
{
	size_t i;

	for (i = 0U; i < length; ++i)
	{
		printf("%02x", (unsigned int)data[i]);
	}
}

/*! \brief Check generic ECDSA SEC1 uncompressed public-key conversion.
 * \return True if a valid synthetic key round trips with the correct prefix.
 */
static bool qsa_ecdsa_sec1_test(void)
{
	uint8_t scalar[QSC_ECDSA_SEED_SIZE] = { 0U };
	uint8_t pk[QSC_ECDSA_PUBLICKEY_SIZE] = { 0U };
	uint8_t restored[QSC_ECDSA_PUBLICKEY_SIZE] = { 0U };
	uint8_t sec1[QSC_ECDSA_SEC1_PUBLICKEY_SIZE] = { 0U };
	bool res;

	scalar[sizeof(scalar) - 1U] = 2U;
	res = (qsc_ecdsa_publickey_from_privatekey(pk, scalar) == 0);

	if (res == true)
	{
		qsc_ecdsa_publickey_to_sec1(sec1, pk);
		res = (sec1[0U] == 0x04U && qsc_ecdsa_publickey_from_sec1(restored, sec1) == true && qsc_intutils_are_equal8(pk, restored, sizeof(pk)) == true);
	}

	qsc_memutils_secure_erase(scalar, sizeof(scalar));
	return res;
}

/*! \brief Emit and check a fixed P-256 ECDH public-key and agreement fixture.
 * \return True if both local agreements match; reference comparison follows independently.
 */
static bool qsa_ecdh_p256_reference(void)
{
	uint8_t ska[32U] = { 0U };
	uint8_t skb[32U] = { 0U };
	uint8_t pka[64U] = { 0U };
	uint8_t pkb[64U] = { 0U };
	uint8_t sa[32U] = { 0U };
	uint8_t sb[32U] = { 0U };
	bool res;

	ska[sizeof(ska) - 1U] = 2U;
	skb[sizeof(skb) - 1U] = 3U;
	qsc_p256_public_from_private(pka, ska);
	qsc_p256_public_from_private(pkb, skb);
	res = (qsc_p256_key_exchange(sa, pkb, ska) == true && qsc_p256_key_exchange(sb, pka, skb) == true && qsc_intutils_are_equal8(sa, sb, sizeof(sa)) == true);

	if (res == true)
	{
		printf("REF ECDH-P256");
		printf(" ");
		qsa_print_hex(pka, sizeof(pka));
		printf(" ");
		qsa_print_hex(pkb, sizeof(pkb));
		printf(" ");
		qsa_print_hex(sa, sizeof(sa));
		printf("\n");
	}

	qsc_memutils_secure_erase(ska, sizeof(ska));
	qsc_memutils_secure_erase(skb, sizeof(skb));
	qsc_memutils_secure_erase(sa, sizeof(sa));
	qsc_memutils_secure_erase(sb, sizeof(sb));
	return res;
}

/*! \brief Check P-256 signing, prehashed and reusable verification paths.
 * \return True if the positive fixture passes each applicable verification interface.
 * \note Fixed public test scalar; signature is emitted for independent reference verification.
 */
static bool qsa_ecdsa_p256_reference(void)
{
	uint8_t scalar[32U] = { 0U };
	uint8_t pk[64U] = { 0U };
	const uint8_t msg[] = { 0x51U, 0x53U, 0x43U, 0x20U, 0x45U, 0x43U, 0x43U };
	uint8_t signedmsg[64U + sizeof(msg)] = { 0U };
	uint8_t recovered[sizeof(msg)] = { 0U };
	uint8_t digest[32U] = { 0U };
	size_t slen;
	size_t mlen;
	bool res;
	qsc_p256_comb_verify_context context_comb = { 0U };
	qsc_p256_verify_context context_standard = { 0U };
	qsc_p256_joint_verify_context context_joint = { 0U };

	scalar[sizeof(scalar) - 1U] = 2U;
	slen = 0U;
	mlen = 0U;
	qsc_sha256_compute(digest, msg, sizeof(msg));
	res = (qsc_p256_publickey_from_privatekey(pk, scalar) == 0 && qsc_p256_sign_scalar(signedmsg, &slen, msg, sizeof(msg), scalar) == 0 && slen == sizeof(signedmsg));

	if (res == true)
	{
		res = (qsc_p256_verify(recovered, &mlen, signedmsg, slen, pk) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
	}

	if (res == true)
	{
		mlen = 0U;
		res = (qsc_p256_verify_prehashed(recovered, &mlen, signedmsg, slen, pk, digest, sizeof(digest)) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
	}

	if (res == true)
	{
		res = qsc_p256_comb_verify_context_initialize(&context_comb, pk);

		if (res == true)
		{
			mlen = 0U;
			res = (qsc_p256_verify_with_comb_context(recovered, &mlen, signedmsg, slen, &context_comb) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);

			if (res == true)
			{
				mlen = 0U;
				res = (qsc_p256_verify_prehashed_with_comb_context(recovered, &mlen, signedmsg, slen, &context_comb, digest, sizeof(digest)) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
			}
			qsc_p256_comb_verify_context_clear(&context_comb);
		}
	}

	if (res == true)
	{
		res = qsc_p256_verify_context_initialize(&context_standard, pk);

		if (res == true)
		{
			mlen = 0U;
			res = (qsc_p256_verify_with_context(recovered, &mlen, signedmsg, slen, &context_standard) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
			qsc_p256_verify_context_clear(&context_standard);
		}
	}

	if (res == true)
	{
		res = qsc_p256_joint_verify_context_initialize(&context_joint, pk);

		if (res == true)
		{
			mlen = 0U;
			res = (qsc_p256_verify_with_joint_context(recovered, &mlen, signedmsg, slen, &context_joint) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
			qsc_p256_joint_verify_context_clear(&context_joint);
		}
	}

	if (res == true)
	{
		printf("REF ECDSA-P256");
		printf(" ");
		qsa_print_hex(pk, sizeof(pk));
		printf(" ");
		qsa_print_hex(signedmsg, sizeof(signedmsg));
		printf("\n");
	}

	qsc_memutils_secure_erase(scalar, sizeof(scalar));
	return res;
}

/*! \brief Emit and check a fixed P-384 ECDH public-key and agreement fixture.
 * \return True if both local agreements match; reference comparison follows independently.
 */
static bool qsa_ecdh_p384_reference(void)
{
	uint8_t ska[48U] = { 0U };
	uint8_t skb[48U] = { 0U };
	uint8_t pka[96U] = { 0U };
	uint8_t pkb[96U] = { 0U };
	uint8_t sa[48U] = { 0U };
	uint8_t sb[48U] = { 0U };
	bool res;

	ska[sizeof(ska) - 1U] = 2U;
	skb[sizeof(skb) - 1U] = 3U;
	qsc_p384_public_from_private(pka, ska);
	qsc_p384_public_from_private(pkb, skb);
	res = (qsc_p384_key_exchange(sa, pkb, ska) == true && qsc_p384_key_exchange(sb, pka, skb) == true && qsc_intutils_are_equal8(sa, sb, sizeof(sa)) == true);

	if (res == true)
	{
		printf("REF ECDH-P384");
		printf(" ");
		qsa_print_hex(pka, sizeof(pka));
		printf(" ");
		qsa_print_hex(pkb, sizeof(pkb));
		printf(" ");
		qsa_print_hex(sa, sizeof(sa));
		printf("\n");
	}

	qsc_memutils_secure_erase(ska, sizeof(ska));
	qsc_memutils_secure_erase(skb, sizeof(skb));
	qsc_memutils_secure_erase(sa, sizeof(sa));
	qsc_memutils_secure_erase(sb, sizeof(sb));
	return res;
}

/*! \brief Check P-384 signing, prehashed and reusable verification paths.
 * \return True if the positive fixture passes each applicable verification interface.
 * \note Fixed public test scalar; signature is emitted for independent reference verification.
 */
static bool qsa_ecdsa_p384_reference(void)
{
	uint8_t scalar[48U] = { 0U };
	uint8_t pk[96U] = { 0U };
	const uint8_t msg[] = { 0x51U, 0x53U, 0x43U, 0x20U, 0x45U, 0x43U, 0x43U };
	uint8_t signedmsg[96U + sizeof(msg)] = { 0U };
	uint8_t recovered[sizeof(msg)] = { 0U };
	uint8_t digest[48U] = { 0U };
	size_t slen;
	size_t mlen;
	bool res;
	qsc_p384_comb_verify_context context_comb = { 0U };
	qsc_p384_verify_context context_standard = { 0U };

	scalar[sizeof(scalar) - 1U] = 2U;
	slen = 0U;
	mlen = 0U;
	qsc_sha384_compute(digest, msg, sizeof(msg));
	res = (qsc_p384_publickey_from_privatekey(pk, scalar) == 0 && qsc_p384_sign_scalar(signedmsg, &slen, msg, sizeof(msg), scalar) == 0 && slen == sizeof(signedmsg));

	if (res == true)
	{
		res = (qsc_p384_verify(recovered, &mlen, signedmsg, slen, pk) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
	}

	if (res == true)
	{
		mlen = 0U;
		res = (qsc_p384_verify_prehashed(recovered, &mlen, signedmsg, slen, pk, digest, sizeof(digest)) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
	}

	if (res == true)
	{
		res = qsc_p384_comb_verify_context_initialize(&context_comb, pk);

		if (res == true)
		{
			mlen = 0U;
			res = (qsc_p384_verify_with_comb_context(recovered, &mlen, signedmsg, slen, &context_comb) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);

			if (res == true)
			{
				mlen = 0U;
				res = (qsc_p384_verify_prehashed_with_comb_context(recovered, &mlen, signedmsg, slen, &context_comb, digest, sizeof(digest)) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
			}
			qsc_p384_comb_verify_context_clear(&context_comb);
		}
	}

	if (res == true)
	{
		res = qsc_p384_verify_context_initialize(&context_standard, pk);

		if (res == true)
		{
			mlen = 0U;
			res = (qsc_p384_verify_with_context(recovered, &mlen, signedmsg, slen, &context_standard) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);

			if (res == true)
			{
				mlen = 0U;
				res = (qsc_p384_verify_prehashed_with_context(recovered, &mlen, signedmsg, slen, &context_standard, digest, sizeof(digest)) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
			}
			qsc_p384_verify_context_clear(&context_standard);
		}
	}

	if (res == true)
	{
		printf("REF ECDSA-P384");
		printf(" ");
		qsa_print_hex(pk, sizeof(pk));
		printf(" ");
		qsa_print_hex(signedmsg, sizeof(signedmsg));
		printf("\n");
	}

	qsc_memutils_secure_erase(scalar, sizeof(scalar));
	return res;
}

/*! \brief Emit and check a fixed P-521 ECDH public-key and agreement fixture.
 * \return True if both local agreements match; reference comparison follows independently.
 */
static bool qsa_ecdh_p521_reference(void)
{
	uint8_t ska[66U] = { 0U };
	uint8_t skb[66U] = { 0U };
	uint8_t pka[132U] = { 0U };
	uint8_t pkb[132U] = { 0U };
	uint8_t sa[66U] = { 0U };
	uint8_t sb[66U] = { 0U };
	bool res;

	ska[sizeof(ska) - 1U] = 2U;
	skb[sizeof(skb) - 1U] = 3U;
	qsc_p521_public_from_private(pka, ska);
	qsc_p521_public_from_private(pkb, skb);
	res = (qsc_p521_key_exchange(sa, pkb, ska) == true && qsc_p521_key_exchange(sb, pka, skb) == true && qsc_intutils_are_equal8(sa, sb, sizeof(sa)) == true);

	if (res == true)
	{
		printf("REF ECDH-P521");
		printf(" ");
		qsa_print_hex(pka, sizeof(pka));
		printf(" ");
		qsa_print_hex(pkb, sizeof(pkb));
		printf(" ");
		qsa_print_hex(sa, sizeof(sa));
		printf("\n");
	}

	qsc_memutils_secure_erase(ska, sizeof(ska));
	qsc_memutils_secure_erase(skb, sizeof(skb));
	qsc_memutils_secure_erase(sa, sizeof(sa));
	qsc_memutils_secure_erase(sb, sizeof(sb));
	return res;
}

/*! \brief Check P-521 signing, prehashed and reusable verification paths.
 * \return True if the positive fixture passes each applicable verification interface.
 * \note Fixed public test scalar; signature is emitted for independent reference verification.
 */
static bool qsa_ecdsa_p521_reference(void)
{
	uint8_t scalar[66U] = { 0U };
	uint8_t pk[132U] = { 0U };
	const uint8_t msg[] = { 0x51U, 0x53U, 0x43U, 0x20U, 0x45U, 0x43U, 0x43U };
	uint8_t signedmsg[132U + sizeof(msg)] = { 0U };
	uint8_t recovered[sizeof(msg)] = { 0U };
	uint8_t digest[64U] = { 0U };
	size_t slen;
	size_t mlen;
	bool res;
	qsc_p521_comb_verify_context context_comb = { 0U };

	scalar[sizeof(scalar) - 1U] = 2U;
	slen = 0U;
	mlen = 0U;
	qsc_sha512_compute(digest, msg, sizeof(msg));
	res = (qsc_p521_publickey_from_privatekey(pk, scalar) == 0 && qsc_p521_sign_scalar(signedmsg, &slen, msg, sizeof(msg), scalar) == 0 && slen == sizeof(signedmsg));

	if (res == true)
	{
		res = (qsc_p521_verify(recovered, &mlen, signedmsg, slen, pk) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
	}

	if (res == true)
	{
		mlen = 0U;
		res = (qsc_p521_verify_prehashed(recovered, &mlen, signedmsg, slen, pk, digest, sizeof(digest)) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
	}

	if (res == true)
	{
		res = qsc_p521_comb_verify_context_initialize(&context_comb, pk);

		if (res == true)
		{
			mlen = 0U;
			res = (qsc_p521_verify_with_comb_context(recovered, &mlen, signedmsg, slen, &context_comb) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);

			if (res == true)
			{
				mlen = 0U;
				res = (qsc_p521_verify_prehashed_with_comb_context(recovered, &mlen, signedmsg, slen, &context_comb, digest, sizeof(digest)) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
			}
			qsc_p521_comb_verify_context_clear(&context_comb);
		}
	}

	if (res == true)
	{
		printf("REF ECDSA-P521");
		printf(" ");
		qsa_print_hex(pk, sizeof(pk));
		printf(" ");
		qsa_print_hex(signedmsg, sizeof(signedmsg));
		printf("\n");
	}

	qsc_memutils_secure_erase(scalar, sizeof(scalar));
	return res;
}

/*! \brief Execute every named regression and positive comparison test directly.
 * \return Zero when all named groups succeed; otherwise one.
 * \note Unattended, single-threaded driver with no interactive pause.
 */
int main(void)
{
	unsigned int failures;

	failures = 0U;
	printf("QSA-10A prime-field elliptic curves | %s | %s\n", QSC_ECDH_ALGNAME, QSC_ECDSA_ALGNAME);

	if (qsctest_ecdh_kat_test() == true)
	{
		printf("PASS QSA-ECDH-GENERIC-KAT-001 selected KAT\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-GENERIC-KAT-001 selected KAT\n");
		++failures;
	}

	if (qsctest_ecdh_operations_test() == true)
	{
		printf("PASS QSA-ECDH-GENERIC-OPER-001 selected agreement\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-GENERIC-OPER-001 selected agreement\n");
		++failures;
	}

	if (qsctest_ecdh_privatekey_integrity() == true)
	{
		printf("PASS QSA-ECDH-GENERIC-PRIV-001 selected private key integrity\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-GENERIC-PRIV-001 selected private key integrity\n");
		++failures;
	}

	if (qsctest_ecdh_publickey_integrity() == true)
	{
		printf("PASS QSA-ECDH-GENERIC-PUB-001 selected public key integrity\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-GENERIC-PUB-001 selected public key integrity\n");
		++failures;
	}

	if (qsctest_ecdsa_kat_test() == true)
	{
		printf("PASS QSA-ECDSA-GENERIC-KAT-001 selected RFC 6979 KAT\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-GENERIC-KAT-001 selected RFC 6979 KAT\n");
		++failures;
	}

	if (qsctest_ecdsa_privatekey_integrity() == true)
	{
		printf("PASS QSA-ECDSA-GENERIC-PRIV-001 selected private key integrity\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-GENERIC-PRIV-001 selected private key integrity\n");
		++failures;
	}

	if (qsctest_ecdsa_publickey_integrity() == true)
	{
		printf("PASS QSA-ECDSA-GENERIC-PUB-001 selected public key integrity\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-GENERIC-PUB-001 selected public key integrity\n");
		++failures;
	}

	if (qsctest_ecdsa_signature_integrity() == true)
	{
		printf("PASS QSA-ECDSA-GENERIC-SIG-001 selected signature integrity\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-GENERIC-SIG-001 selected signature integrity\n");
		++failures;
	}

	if (qsctest_ecdsa_stress_test() == true)
	{
		printf("PASS QSA-ECDSA-GENERIC-STRESS-001 selected signing stress\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-GENERIC-STRESS-001 selected signing stress\n");
		++failures;
	}

	if (qsctest_ecdh_p256_kat_test() == true)
	{
		printf("PASS QSA-ECDH-P256-KAT-001 P-256 pinned CDH vector\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P256-KAT-001 P-256 pinned CDH vector\n");
		++failures;
	}

	if (qsctest_ecdh_p256_agreement_test() == true)
	{
		printf("PASS QSA-ECDH-P256-AGREE-001 P-256 agreement and seeded reproduction\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P256-AGREE-001 P-256 agreement and seeded reproduction\n");
		++failures;
	}

	if (qsctest_ecdh_p256_invalidkey_test() == true)
	{
		printf("PASS QSA-ECDH-P256-INVALID-001 P-256 invalid key validation\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P256-INVALID-001 P-256 invalid key validation\n");
		++failures;
	}

	if (qsctest_ecdsap256_kat_test() == true)
	{
		printf("PASS QSA-ECDSA-P256-KAT-001 P-256 RFC 6979 known-answer\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-P256-KAT-001 P-256 RFC 6979 known-answer\n");
		++failures;
	}

	if (qsctest_ecdsap256_api_test() == true)
	{
		printf("PASS QSA-ECDSA-P256-API-001 P-256 seeded key and signature regression\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-P256-API-001 P-256 seeded key and signature regression\n");
		++failures;
	}

	if (qsctest_ecdh_p384_kat_test() == true)
	{
		printf("PASS QSA-ECDH-P384-KAT-001 P-384 pinned CDH vector\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P384-KAT-001 P-384 pinned CDH vector\n");
		++failures;
	}

	if (qsctest_ecdh_p384_agreement_test() == true)
	{
		printf("PASS QSA-ECDH-P384-AGREE-001 P-384 agreement and seeded reproduction\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P384-AGREE-001 P-384 agreement and seeded reproduction\n");
		++failures;
	}

	if (qsctest_ecdh_p384_invalidkey_test() == true)
	{
		printf("PASS QSA-ECDH-P384-INVALID-001 P-384 invalid key validation\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P384-INVALID-001 P-384 invalid key validation\n");
		++failures;
	}

	if (qsctest_ecdsap384_kat_test() == true)
	{
		printf("PASS QSA-ECDSA-P384-KAT-001 P-384 RFC 6979 known-answer\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-P384-KAT-001 P-384 RFC 6979 known-answer\n");
		++failures;
	}

	if (qsctest_ecdsap384_api_test() == true)
	{
		printf("PASS QSA-ECDSA-P384-API-001 P-384 seeded key and signature regression\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-P384-API-001 P-384 seeded key and signature regression\n");
		++failures;
	}

	if (qsctest_ecdh_p521_kat_test() == true)
	{
		printf("PASS QSA-ECDH-P521-KAT-001 P-521 pinned CDH vector\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P521-KAT-001 P-521 pinned CDH vector\n");
		++failures;
	}

	if (qsctest_ecdh_p521_agreement_test() == true)
	{
		printf("PASS QSA-ECDH-P521-AGREE-001 P-521 agreement and seeded reproduction\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P521-AGREE-001 P-521 agreement and seeded reproduction\n");
		++failures;
	}

	if (qsctest_ecdh_p521_invalidkey_test() == true)
	{
		printf("PASS QSA-ECDH-P521-INVALID-001 P-521 invalid key validation\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P521-INVALID-001 P-521 invalid key validation\n");
		++failures;
	}

	if (qsctest_ecdsap521_kat_test() == true)
	{
		printf("PASS QSA-ECDSA-P521-KAT-001 P-521 RFC 6979 known-answer\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-P521-KAT-001 P-521 RFC 6979 known-answer\n");
		++failures;
	}

	if (qsctest_ecdsap521_api_test() == true)
	{
		printf("PASS QSA-ECDSA-P521-API-001 P-521 seeded key and signature regression\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-P521-API-001 P-521 seeded key and signature regression\n");
		++failures;
	}

	if (qsa_ecdsa_sec1_test() == true)
	{
		printf("PASS QSA-ECDSA-GENERIC-SEC1-001 selected public key serialization\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-GENERIC-SEC1-001 selected public key serialization\n");
		++failures;
	}

	if (qsa_ecdh_p256_reference() == true)
	{
		printf("PASS QSA-ECDH-P256-REF-FIXTURE-001 P-256 synthetic agreement fixture\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P256-REF-FIXTURE-001 P-256 synthetic agreement fixture\n");
		++failures;
	}

	if (qsa_ecdsa_p256_reference() == true)
	{
		printf("PASS QSA-ECDSA-P256-REF-MODES-001 P-256 signature and verification contexts\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-P256-REF-MODES-001 P-256 signature and verification contexts\n");
		++failures;
	}

	if (qsa_ecdh_p384_reference() == true)
	{
		printf("PASS QSA-ECDH-P384-REF-FIXTURE-001 P-384 synthetic agreement fixture\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P384-REF-FIXTURE-001 P-384 synthetic agreement fixture\n");
		++failures;
	}

	if (qsa_ecdsa_p384_reference() == true)
	{
		printf("PASS QSA-ECDSA-P384-REF-MODES-001 P-384 signature and verification contexts\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-P384-REF-MODES-001 P-384 signature and verification contexts\n");
		++failures;
	}

	if (qsa_ecdh_p521_reference() == true)
	{
		printf("PASS QSA-ECDH-P521-REF-FIXTURE-001 P-521 synthetic agreement fixture\n");
	}
	else
	{
		printf("FAIL QSA-ECDH-P521-REF-FIXTURE-001 P-521 synthetic agreement fixture\n");
		++failures;
	}

	if (qsa_ecdsa_p521_reference() == true)
	{
		printf("PASS QSA-ECDSA-P521-REF-MODES-001 P-521 signature and verification contexts\n");
	}
	else
	{
		printf("FAIL QSA-ECDSA-P521-REF-MODES-001 P-521 signature and verification contexts\n");
		++failures;
	}

	printf("SUMMARY %u failed\n", failures);

	return (failures == 0U) ? 0 : 1;
}
