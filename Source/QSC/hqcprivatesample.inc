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

/*! \file hqcprivatesample.inc
 * \brief Shared private-support expansion for the reference and AVX2 HQC implementations.
 * \details Included after the parameter-specific vector writer and XOF helpers.
 */

/*!
 * \brief Expand the two HQC private supports from a single canonical XOF stream.
 * \param ctx Initialized private XOF, exclusively owned and discarded after expansion.
 * \param y Zeroed first vector of VEC_N_SIZE_64 words, exclusively owned by the caller.
 * \param x Zeroed second vector of the same size, disjoint from y.
 * \details Preserve the reference candidate order, threshold, and duplicate rejection independently
 * for each vector. Scan and update every slot for each candidate in a public-sized batch. The
 * additional 128 draws absorb ordinary rejections. A whole additional batch is used only if
 * needed to preserve the key mapping for an exceptionally long rejection sequence.
 */
static void hqc_expand_private_vectors(qsc_keccak_state* ctx, uint64_t* y, uint64_t* x)
{
	uint32_t support[2U * PARAM_OMEGA];
	uint8_t draws[3U * (2U * PARAM_OMEGA + 128U)];
	uint32_t count;

	count = 0U;
	qsc_memutils_set_value(support, sizeof(support), 0xFFU);

	do
	{
		xof_get_bytes(ctx, draws, (uint32_t)sizeof(draws));

		for (size_t i = 0U; i < sizeof(draws); i += 3U)
		{
			const uint32_t raw = (uint32_t)draws[i] | ((uint32_t)draws[i + 1U] << 8U) | ((uint32_t)draws[i + 2U] << 16U);
			const uint32_t candidate = barrett_reduce(raw);
			const uint32_t first = (count - PARAM_OMEGA) >> 31U;
			uint32_t duplicate;
			uint32_t accept;

			duplicate = 0U;

			for (size_t j = 0U; j < PARAM_OMEGA; ++j)
			{
				duplicate |= first & compare_u32(support[j], candidate);
				duplicate |= (first ^ 1U) & compare_u32(support[PARAM_OMEGA + j], candidate);
			}

			accept = ((raw - UTILS_REJECTION_THRESHOLD) >> 31U) & (duplicate ^ 1U);
			accept &= (count - (2U * PARAM_OMEGA)) >> 31U;

			for (uint32_t j = 0U; j < 2U * PARAM_OMEGA; ++j)
			{
				const uint32_t mask = 0U - (accept & compare_u32(count, j));
				support[j] ^= mask & (support[j] ^ candidate);
			}

			count += accept;
		}
	}
	while (count != 2U * PARAM_OMEGA);

	vect_write_support_to_vector(y, support, PARAM_OMEGA);
	vect_write_support_to_vector(x, support + PARAM_OMEGA, PARAM_OMEGA);
	qsc_memutils_secure_erase(support, sizeof(support));
	qsc_memutils_secure_erase(draws, sizeof(draws));
}
