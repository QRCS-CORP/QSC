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

/*! \file address_contract.c
 * \brief Bounded address serialization and copy contracts for SHAKE-128f.
 */
#include "sphincsplus_shake128f.c"
#include <stdlib.h>

#if defined(__CPROVER__)
/*! \brief Arbitrary 32-bit verification input. \return Symbolic word. */
extern uint32_t nondet_uint32(void);
/*! \brief Arbitrary 64-bit verification input. \return Symbolic word. */
extern uint64_t nondet_uint64(void);

/*! \brief Verify counterexample detection. */
void qsa_cbmc_positive(void)
{
	__CPROVER_assert(false, "positive control must fail");
}

/*! \brief Verify a valid identity. */
void qsa_cbmc_negative(void)
{
	__CPROVER_assert(true, "negative control identity");
}

/*! \brief Prove exact big-endian address serialization and untouched bytes. */
void qsa_cbmc_encoding(void)
{
	uint32_t addr[8U] = { 0U };
	uint8_t* bytes = (uint8_t*)addr;
	const uint64_t tree = nondet_uint64();
	const uint32_t key = nondet_uint32();
	const uint32_t node = nondet_uint32();
	const uint32_t layer = nondet_uint32();
	const uint32_t type = nondet_uint32();
	const uint32_t height = nondet_uint32();

	__CPROVER_assume(layer < 22U && type < 7U && height < 7U);
	sphincsplus_set_layer_addr(addr, layer);
	sphincsplus_set_tree_addr(addr, tree);
	sphincsplus_set_type(addr, type);
	sphincsplus_set_keypair_addr(addr, key);
	sphincsplus_set_tree_height(addr, height);
	sphincsplus_set_tree_index(addr, node);
	__CPROVER_assert(bytes[3U] == layer && bytes[19U] == type && bytes[27U] == height, "single-byte fields");

	for (size_t i = 0U; i < 8U; ++i)
	{
		__CPROVER_assert(bytes[8U + i] == (uint8_t)(tree >> (56U - (8U * i))), "tree big endian");
	}

	for (size_t i = 0U; i < 4U; ++i)
	{
		__CPROVER_assert(bytes[20U + i] == (uint8_t)(key >> (24U - (8U * i))), "keypair big endian");
		__CPROVER_assert(bytes[28U + i] == (uint8_t)(node >> (24U - (8U * i))), "index big endian");
	}

	__CPROVER_assert(bytes[0U] == 0U && bytes[1U] == 0U && bytes[2U] == 0U &&
		bytes[4U] == 0U && bytes[5U] == 0U && bytes[6U] == 0U && bytes[7U] == 0U &&
		bytes[16U] == 0U && bytes[17U] == 0U && bytes[18U] == 0U &&
		bytes[24U] == 0U && bytes[25U] == 0U && bytes[26U] == 0U, "reserved bytes preserved");
}

/*! \brief Prove keypair address copy respects field ownership. */
void qsa_cbmc_copy(void)
{
	uint32_t in[8U];
	uint32_t out[8U];
	uint32_t before[8U];
	const uint8_t* a = (const uint8_t*)in;
	const uint8_t* b = (const uint8_t*)before;
	const uint8_t* c = (const uint8_t*)out;

	for (size_t i = 0U; i < 8U; ++i)
	{
		in[i] = nondet_uint32();
		out[i] = nondet_uint32();
		before[i] = out[i];
	}

	sphincsplus_copy_keypair_addr(out, in);

	for (size_t i = 0U; i < 32U; ++i)
	{
		__CPROVER_assert(c[i] == ((i < 16U || (i >= 20U && i < 24U)) ? a[i] : b[i]), "keypair copy field isolation");
	}
}
#else
/*! \brief Synthetic symbolic inputs to the address encoders. */
uint32_t qsa_input[4U] = { 0U };
/*! \brief Observable encoded address. */
uint32_t qsa_output[8U];
/*! \brief Observable checker control. */
volatile uint32_t qsa_sink;

/*! \brief Relational checker halt point. */
__attribute__((noinline, noreturn)) void qsa_ct_done(void)
{
	exit(0);
}

/*! \brief Deliberate data-dependent control flow. */
void qsa_ct_positive(void)
{
	if ((qsa_input[0U] & 1U) != 0U)
	{
		qsa_sink = 1U;
		qsa_sink = 2U;
	}
	else
	{
		qsa_sink = 3U;
	}

	qsa_ct_done();
}

/*! \brief Fixed control flow checker control. */
void qsa_ct_negative(void)
{
	qsa_sink = qsa_input[0U] ^ qsa_input[1U];
	qsa_ct_done();
}

/*! \brief Fixed-dimension address serialization; synthetic input classified as secret. */
void qsa_ct_encoding(void)
{
	sphincsplus_set_tree_addr(qsa_output, ((uint64_t)qsa_input[0U] << 32U) | qsa_input[1U]);
	sphincsplus_set_keypair_addr(qsa_output, qsa_input[2U]);
	sphincsplus_set_tree_index(qsa_output, qsa_input[3U]);
	qsa_ct_done();
}

/*! \brief Native test entry point. \return Zero on completion. */
int main(void)
{
	qsa_ct_encoding();

	return 0;
}
#endif
