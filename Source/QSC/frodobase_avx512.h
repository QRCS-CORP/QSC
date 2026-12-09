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

/*! \file frodobase_avx512.h
 * \brief Internal AVX512 matrix interface for the salted FrodoKEM-SHAKE implementation.
 * \details This is not a public KEM API. Compile all QSC translation units with
 * the same ISA settings. The AVX512 backend requires little-endian x86 and the
 * QSC AVX512 feature guard and AVX512BW; other builds retain the AVX2 or portable matrix implementation.
 */

/*! \def QSC_FRODOBASE_AVX512_H
 * \brief Internal FrodoKEM AVX512 interface include guard.
 */
#ifndef QSC_FRODOBASE_AVX512_H
#define QSC_FRODOBASE_AVX512_H

#include "qsccommon.h"

#if defined(QSC_SYSTEM_HAS_AVX512) && defined(__AVX512BW__) && defined(QSC_SYSTEM_IS_LITTLE_ENDIAN)

/*! \def QSC_FRODO_AVX512_ENABLED
 * \brief Enable the internal eight-row AVX512 backend in this compilation target.
 */
#define QSC_FRODO_AVX512_ENABLED

/*! \def QSC_FRODO_AVX512_TILE_ROWS
 * \brief Number of consecutive public matrix rows generated and consumed together.
 */
#define QSC_FRODO_AVX512_TILE_ROWS 8U

QSC_CPLUSPLUS_ENABLED_START

/*! \brief Generate eight consecutive public matrix rows with parallel SHAKE128.
 * \param n: Public dimension, exactly 640, 976 or 1344.
 * \param rows: Caller-owned output of 8 * n uint16_t coefficients, with row stride n.
 * \param seed: Read-only 16-byte public matrix seed.
 * \param index: First public row index, a multiple of eight and at most n - 8.
 * \note No additional alignment is required beyond uint16_t alignment.
 * Buffers must be disjoint. Coefficients are interpreted modulo 2^16; reduction
 * modulo 2^15 is deferred for FrodoKEM-640. Reentrant for independent buffers.
 * Internal preconditions apply; this function has no failure return.
 */
void qsc_frodo_avx512_matrix_rows(size_t n, uint16_t* rows, const uint8_t* seed, size_t index);

/*! \brief Accumulate A*S into E using eight-row AVX512 dot products.
 * \param n: Public dimension, exactly 640, 976 or 1344.
 * \param e: In/out n-by-8 row-major error matrix (8 * n uint16_t coefficients).
 * \param st: Read-only transposed 8-by-n secret matrix (8 * n coefficients).
 * \param seed: Read-only 16-byte public matrix seed.
 * \param rows: Caller-owned scratch of 8 * n uint16_t coefficients.
 * \note Arithmetic wraps modulo 2^16. Buffers must be disjoint; no special
 * alignment is required. The scratch holds public data only. Reentrant for
 * independent buffers. Internal preconditions apply; no failure return.
 */
void qsc_frodo_avx512_mul_as(size_t n, uint16_t* e, const uint16_t* st, const uint8_t* seed, uint16_t* rows);

/*! \brief Accumulate S'*A into E' using eight-row AVX512 multiply-add tiles.
 * \param n: Public dimension, exactly 640, 976 or 1344.
 * \param e: In/out 8-by-n row-major error matrix (8 * n uint16_t coefficients).
 * \param s: Read-only 8-by-n row-major secret matrix (8 * n coefficients).
 * \param seed: Read-only 16-byte public matrix seed.
 * \param rows: Caller-owned scratch of 8 * n uint16_t coefficients.
 * \note Arithmetic wraps modulo 2^16. Buffers must be disjoint; no special
 * alignment is required. The scratch holds public data only. Reentrant for
 * independent buffers. Internal preconditions apply; no failure return.
 */
void qsc_frodo_avx512_mul_sa(size_t n, uint16_t* e, const uint16_t* s, const uint8_t* seed, uint16_t* rows);

/*! \brief Accumulate S'*B into the small error matrix E''.
 * \param n: Public dimension, exactly 640, 976 or 1344.
 * \param e: In/out 8-by-8 row-major error matrix (64 uint16_t coefficients).
 * \param s: Read-only 8-by-n row-major secret matrix (8 * n coefficients).
 * \param b: Read-only n-by-8 row-major public-key matrix (8 * n coefficients).
 * \note Arithmetic wraps modulo 2^16. Buffers must be disjoint; no special
 * alignment is required. Reentrant for independent buffers.
 * Internal preconditions apply; no failure return.
 */
void qsc_frodo_avx512_mul_sb(size_t n, uint16_t* e, const uint16_t* s, const uint16_t* b);

/*! \brief Subtract B'*S from the decoded small ciphertext matrix C.
 * \param n: Public dimension, exactly 640, 976 or 1344.
 * \param c: In/out 8-by-8 row-major matrix (64 uint16_t coefficients).
 * \param b: Read-only 8-by-n row-major ciphertext matrix (8 * n coefficients).
 * \param st: Read-only transposed 8-by-n secret matrix (8 * n coefficients).
 * \note Arithmetic wraps modulo 2^16. Buffers must be disjoint; no special
 * alignment is required. Reentrant for independent buffers.
 * Internal preconditions apply; no failure return.
 */
void qsc_frodo_avx512_sub_bs(size_t n, uint16_t* c, const uint16_t* b, const uint16_t* st);

QSC_CPLUSPLUS_ENABLED_END

#endif

#endif
