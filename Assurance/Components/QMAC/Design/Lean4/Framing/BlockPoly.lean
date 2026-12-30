/-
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
-/

import FieldProof

/-!
QMAC-02. A formal polynomial in the field of QMAC-01.
For a k-block sequence, the first block occupies exponent k and the last
occupies exponent 1. A zero block contributes zero at its assigned exponent.
-/

set_option autoImplicit false
open Polynomial

namespace QRCS.QMAC

/-- Place each encoded block in its positive-power coefficient slot. -/
noncomputable def blockPoly : List Block → Polynomial (AdjoinRoot modulus)
  | [] => 0
  | b :: bs => monomial (bs.length + 1) (encode b) + blockPoly bs

/-- The block count bounds the degree even when leading blocks are zero. -/
theorem blockPoly_above (bs : List Block) (j : Nat) (hj : bs.length < j) :
    (blockPoly bs).coeff j = 0 := by
  induction bs with
  | nil => exact Polynomial.coeff_zero j
  | cons b bs ih =>
    rw [List.length_cons] at hj
    rw [blockPoly, coeff_add, coeff_monomial_of_ne _ (by omega), ih (by omega), zero_add]

/-- QMAC reserves no constant term for a framed message. -/
theorem blockPoly_zero (bs : List Block) : (blockPoly bs).coeff 0 = 0 := by
  induction bs with
  | nil => exact Polynomial.coeff_zero 0
  | cons b bs ih =>
    rw [blockPoly, coeff_add, coeff_monomial_of_ne _ (by omega), ih, zero_add]

/-- Recover every block coefficient by position, with no nonzero assumption. -/
theorem blockPoly_coeff (bs : List Block) (i : Nat) (hi : i < bs.length) :
    (blockPoly bs).coeff (bs.length - i) = encode (bs[i]'hi) := by
  induction bs generalizing i with
  | nil => simp at hi
  | cons b bs ih =>
    cases i with
    | zero =>
      rw [List.getElem_cons_zero, List.length_cons, Nat.sub_zero, blockPoly, coeff_add,
        coeff_monomial_same, blockPoly_above bs _ (by omega), add_zero]
    | succ i =>
      rw [List.getElem_cons_succ]
      rw [List.length_cons] at hi
      rw [List.length_cons, Nat.succ_sub_succ_eq_sub, blockPoly, coeff_add,
        coeff_monomial_of_ne _ (by omega), zero_add, ih i (by omega)]

/-- The coefficient at exponent one records the final block, at any length. -/
theorem coeff_one_append (bs : List Block) (b : Block) :
    (blockPoly (bs ++ [b])).coeff 1 = encode b := by
  have h := blockPoly_coeff (bs ++ [b]) bs.length (by simp)
  rw [List.getElem_append_right (by omega), List.getElem_singleton (by omega),
    List.length_append, List.length_singleton, Nat.add_sub_cancel_left] at h
  exact h

/-- Equal block counts allow coefficientwise recovery, including leading zeros.
The framing theorem obtains this count from the length block. -/
theorem blockPoly_injective (as bs : List Block) (len : as.length = bs.length)
    (he : blockPoly as = blockPoly bs) : as = bs := by
  apply List.ext_getElem len
  intro i ha hb
  apply block_bijection.1
  rw [← blockPoly_coeff as i ha, ← blockPoly_coeff bs i hb, len, he]

end QRCS.QMAC
