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
 * \brief QSA-10B Edwards and Montgomery native regression and interoperability driver.
 */
#include "eddh_test.h"
#include "eddsa_test.h"
#include "eddh.h"
#include "eddsa.h"
#include "eddh25519.h"
#include "eddh448.h"
#include "eddsa25519.h"
#include "eddsa448.h"
#include "memutils.h"
#include "intutils.h"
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

/*! \brief Exercise synthetic X25519 positive key agreement for independent comparison.
 * \return True when both fixed test endpoints agree.
 */
static bool qsa_x25519_reference(void)
{
	uint8_t ska[32U] = { 0U };
	uint8_t skb[32U] = { 0U };
	uint8_t pka[32U] = { 0U };
	uint8_t pkb[32U] = { 0U };
	uint8_t sa[32U] = { 0U };
	uint8_t sb[32U] = { 0U };
	size_t i;
	bool res;

	for (i = 0U; i < sizeof(ska); ++i)
	{
		ska[i] = (uint8_t)i;
		skb[i] = (uint8_t)(i + 64U);
	}

	qsc_x25519_public_from_private(pka, ska);
	qsc_x25519_public_from_private(pkb, skb);
	res = (qsc_x25519_key_exchange(sa, pkb, ska) == true && qsc_x25519_key_exchange(sb, pka, skb) == true && qsc_intutils_are_equal8(sa, sb, sizeof(sa)) == true);

	if (res == true)
	{
		printf("REF X25519");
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

/*! \brief Exercise synthetic Ed25519 pure-message signing.
 * \return True when the fixed fixture is generated, signed and recovered successfully.
 */
static bool qsa_ed25519_reference(void)
{
	uint8_t seed[32U] = { 0U };
	uint8_t pk[32U] = { 0U };
	uint8_t sk[64U] = { 0U };
	const uint8_t msg[] = { 0x51U, 0x53U, 0x43U, 0x20U, 0x45U, 0x43U, 0x43U };
	uint8_t signedmsg[64U + sizeof(msg)] = { 0U };
	uint8_t recovered[sizeof(msg)] = { 0U };
	size_t i;
	size_t slen;
	size_t mlen;
	bool res;

	for (i = 0U; i < sizeof(seed); ++i)
	{
		seed[i] = (uint8_t)i;
	}

	slen = 0U;
	mlen = 0U;
	qsc_ed25519_generate_seeded_keypair(pk, sk, seed);
	res = (qsc_ed25519_sign(signedmsg, &slen, msg, sizeof(msg), sk) == true && slen == sizeof(signedmsg));

	if (res == true)
	{
		res = (qsc_ed25519_verify(recovered, &mlen, signedmsg, slen, pk) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
	}

	if (res == true)
	{
		printf("REF Ed25519");
		printf(" ");
		qsa_print_hex(pk, sizeof(pk));
		printf(" ");
		qsa_print_hex(signedmsg, sizeof(signedmsg));
		printf("\n");
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(seed, sizeof(seed));
	return res;
}

/*! \brief Exercise synthetic X448 positive key agreement for independent comparison.
 * \return True when both fixed test endpoints agree.
 */
static bool qsa_x448_reference(void)
{
	uint8_t ska[56U] = { 0U };
	uint8_t skb[56U] = { 0U };
	uint8_t pka[56U] = { 0U };
	uint8_t pkb[56U] = { 0U };
	uint8_t sa[56U] = { 0U };
	uint8_t sb[56U] = { 0U };
	size_t i;
	bool res;

	for (i = 0U; i < sizeof(ska); ++i)
	{
		ska[i] = (uint8_t)i;
		skb[i] = (uint8_t)(i + 64U);
	}

	qsc_x448_public_from_private(pka, ska);
	qsc_x448_public_from_private(pkb, skb);
	res = (qsc_x448_key_exchange(sa, pkb, ska) == true && qsc_x448_key_exchange(sb, pka, skb) == true && qsc_intutils_are_equal8(sa, sb, sizeof(sa)) == true);

	if (res == true)
	{
		printf("REF X448");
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

/*! \brief Exercise synthetic Ed448 pure-message signing.
 * \return True when the fixed fixture is generated, signed and recovered successfully.
 */
static bool qsa_ed448_reference(void)
{
	uint8_t seed[57U] = { 0U };
	uint8_t pk[57U] = { 0U };
	uint8_t sk[114U] = { 0U };
	const uint8_t msg[] = { 0x51U, 0x53U, 0x43U, 0x20U, 0x45U, 0x43U, 0x43U };
	uint8_t signedmsg[114U + sizeof(msg)] = { 0U };
	uint8_t recovered[sizeof(msg)] = { 0U };
	size_t i;
	size_t slen;
	size_t mlen;
	bool res;

	for (i = 0U; i < sizeof(seed); ++i)
	{
		seed[i] = (uint8_t)i;
	}

	slen = 0U;
	mlen = 0U;
	qsc_ed448_generate_seeded_keypair(pk, sk, seed);
	res = (qsc_ed448_sign(signedmsg, &slen, msg, sizeof(msg), sk) == true && slen == sizeof(signedmsg));

	if (res == true)
	{
		res = (qsc_ed448_verify(recovered, &mlen, signedmsg, slen, pk) == true && mlen == sizeof(msg) && qsc_intutils_are_equal8(recovered, msg, sizeof(msg)) == true);
	}

	if (res == true)
	{
		printf("REF Ed448");
		printf(" ");
		qsa_print_hex(pk, sizeof(pk));
		printf(" ");
		qsa_print_hex(signedmsg, sizeof(signedmsg));
		printf("\n");
	}

	qsc_memutils_secure_erase(sk, sizeof(sk));
	qsc_memutils_secure_erase(seed, sizeof(seed));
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
	printf("QSA-10B Edwards and Montgomery curves | %s | %s\n", QSC_EDDH_ALGNAME, QSC_EDDSA_ALGNAME);

	if (qsctest_eddh_kat_test() == true)
	{
		printf("PASS QSA-EDDH-GENERIC-KAT-001 selected key agreement vector\n");
	}
	else
	{
		printf("FAIL QSA-EDDH-GENERIC-KAT-001 selected key agreement vector\n");
		++failures;
	}

	if (qsctest_eddh_operations_test() == true)
	{
		printf("PASS QSA-EDDH-GENERIC-OPER-001 selected agreement operations\n");
	}
	else
	{
		printf("FAIL QSA-EDDH-GENERIC-OPER-001 selected agreement operations\n");
		++failures;
	}

	if (qsctest_eddh_privatekey_integrity() == true)
	{
		printf("PASS QSA-EDDH-GENERIC-PRIV-001 selected private key integrity\n");
	}
	else
	{
		printf("FAIL QSA-EDDH-GENERIC-PRIV-001 selected private key integrity\n");
		++failures;
	}

	if (qsctest_eddh_publickey_integrity() == true)
	{
		printf("PASS QSA-EDDH-GENERIC-PUB-001 selected public key integrity\n");
	}
	else
	{
		printf("FAIL QSA-EDDH-GENERIC-PUB-001 selected public key integrity\n");
		++failures;
	}

	if (qsctest_eddsa_kat_test() == true)
	{
		printf("PASS QSA-EDDSA-GENERIC-KAT-001 selected RFC 8032 KAT\n");
	}
	else
	{
		printf("FAIL QSA-EDDSA-GENERIC-KAT-001 selected RFC 8032 KAT\n");
		++failures;
	}

	if (qsctest_eddsa_privatekey_integrity() == true)
	{
		printf("PASS QSA-EDDSA-GENERIC-PRIV-001 selected private key integrity\n");
	}
	else
	{
		printf("FAIL QSA-EDDSA-GENERIC-PRIV-001 selected private key integrity\n");
		++failures;
	}

	if (qsctest_eddsa_publickey_integrity() == true)
	{
		printf("PASS QSA-EDDSA-GENERIC-PUB-001 selected public key integrity\n");
	}
	else
	{
		printf("FAIL QSA-EDDSA-GENERIC-PUB-001 selected public key integrity\n");
		++failures;
	}

	if (qsctest_eddsa_signature_integrity() == true)
	{
		printf("PASS QSA-EDDSA-GENERIC-SIG-001 selected signature integrity\n");
	}
	else
	{
		printf("FAIL QSA-EDDSA-GENERIC-SIG-001 selected signature integrity\n");
		++failures;
	}

	if (qsctest_eddsa_stress_test() == true)
	{
		printf("PASS QSA-EDDSA-GENERIC-STRESS-001 selected signing stress\n");
	}
	else
	{
		printf("FAIL QSA-EDDSA-GENERIC-STRESS-001 selected signing stress\n");
		++failures;
	}

	if (qsctest_eddh_x25519_kat_test() == true)
	{
		printf("PASS QSA-EDDH-X25519-KAT-001 X25519 fixed agreement vector\n");
	}
	else
	{
		printf("FAIL QSA-EDDH-X25519-KAT-001 X25519 fixed agreement vector\n");
		++failures;
	}

	if (qsctest_eddh_x25519_operations_test() == true)
	{
		printf("PASS QSA-EDDH-X25519-OPER-001 X25519 agreement and invalid peer checks\n");
	}
	else
	{
		printf("FAIL QSA-EDDH-X25519-OPER-001 X25519 agreement and invalid peer checks\n");
		++failures;
	}

	if (qsctest_eddsa25519_kat_test() == true)
	{
		printf("PASS QSA-EDDSA-ED25519-KAT-001 Ed25519 RFC 8032 vector\n");
	}
	else
	{
		printf("FAIL QSA-EDDSA-ED25519-KAT-001 Ed25519 RFC 8032 vector\n");
		++failures;
	}

	if (qsctest_eddsa25519_empty_kat_test() == true)
	{
		printf("PASS QSA-EDDSA-ED25519-EMPTY-001 Ed25519 empty-message RFC 8032 vector\n");
	}
	else
	{
		printf("FAIL QSA-EDDSA-ED25519-EMPTY-001 Ed25519 empty-message RFC 8032 vector\n");
		++failures;
	}

	if (qsctest_eddh_x448_kat_test() == true)
	{
		printf("PASS QSA-EDDH-X448-KAT-001 X448 fixed agreement vector\n");
	}
	else
	{
		printf("FAIL QSA-EDDH-X448-KAT-001 X448 fixed agreement vector\n");
		++failures;
	}

	if (qsctest_eddh_x448_operations_test() == true)
	{
		printf("PASS QSA-EDDH-X448-OPER-001 X448 agreement and invalid peer checks\n");
	}
	else
	{
		printf("FAIL QSA-EDDH-X448-OPER-001 X448 agreement and invalid peer checks\n");
		++failures;
	}

	if (qsctest_eddsa448_kat_test() == true)
	{
		printf("PASS QSA-EDDSA-ED448-KAT-001 Ed448 RFC 8032 vector\n");
	}
	else
	{
		printf("FAIL QSA-EDDSA-ED448-KAT-001 Ed448 RFC 8032 vector\n");
		++failures;
	}

	if (qsctest_eddsa448_empty_kat_test() == true)
	{
		printf("PASS QSA-EDDSA-ED448-EMPTY-001 Ed448 empty-message RFC 8032 vector\n");
	}
	else
	{
		printf("FAIL QSA-EDDSA-ED448-EMPTY-001 Ed448 empty-message RFC 8032 vector\n");
		++failures;
	}

	if (qsctest_eddh_field_mul_positive_bounds_test() == true)
	{
		printf("PASS QSA-ED448-FIELD-POSITIVE-MUL-001 positive field multiplication bounds\n");
	}
	else
	{
		printf("FAIL QSA-ED448-FIELD-POSITIVE-MUL-001 positive field multiplication bounds\n");
		++failures;
	}

	if (qsctest_eddh_field_mul_negative_bounds_test() == true)
	{
		printf("PASS QSA-ED448-FIELD-NEGATIVE-MUL-001 negative field multiplication bounds\n");
	}
	else
	{
		printf("FAIL QSA-ED448-FIELD-NEGATIVE-MUL-001 negative field multiplication bounds\n");
		++failures;
	}

	if (qsctest_eddh_field_negative_carry_test() == true)
	{
		printf("PASS QSA-ED448-FIELD-CARRY-CARRY-001 negative carry normalization\n");
	}
	else
	{
		printf("FAIL QSA-ED448-FIELD-CARRY-CARRY-001 negative carry normalization\n");
		++failures;
	}

	if (qsa_x25519_reference() == true)
	{
		printf("PASS QSA-EDDH-X25519-REF-FIXTURE-001 X25519 synthetic agreement fixture\n");
	}
	else
	{
		printf("FAIL QSA-EDDH-X25519-REF-FIXTURE-001 X25519 synthetic agreement fixture\n");
		++failures;
	}

	if (qsa_ed25519_reference() == true)
	{
		printf("PASS QSA-EDDSA-ED25519-REF-FIXTURE-001 Ed25519 synthetic pure-message signature\n");
	}
	else
	{
		printf("FAIL QSA-EDDSA-ED25519-REF-FIXTURE-001 Ed25519 synthetic pure-message signature\n");
		++failures;
	}

	if (qsa_x448_reference() == true)
	{
		printf("PASS QSA-EDDH-X448-REF-FIXTURE-001 X448 synthetic agreement fixture\n");
	}
	else
	{
		printf("FAIL QSA-EDDH-X448-REF-FIXTURE-001 X448 synthetic agreement fixture\n");
		++failures;
	}

	if (qsa_ed448_reference() == true)
	{
		printf("PASS QSA-EDDSA-ED448-REF-FIXTURE-001 Ed448 synthetic pure-message signature\n");
	}
	else
	{
		printf("FAIL QSA-EDDSA-ED448-REF-FIXTURE-001 Ed448 synthetic pure-message signature\n");
		++failures;
	}

	printf("SUMMARY %u failed\n", failures);

	return (failures == 0U) ? 0 : 1;
}
