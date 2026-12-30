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

import Arith
import Bits
import Mathlib.RingTheory.AdjoinRoot
import Mathlib.Algebra.CharP.Two
import Mathlib.Tactic.Ring

/-!
QMAC-01. The arithmetic here takes place in a quotient *ring*.
Nothing in the reduction argument presupposes irreducibility.
-/

set_option autoImplicit false
set_option exponentiation.threshold 512
open Polynomial

namespace QRCS.QMAC

/-- Low terms of the QMAC modulus, in increasing bit order. -/
noncomputable def low : Polynomial (ZMod 2) := 1 + X^2 + X^5 + X^10

/-- The exact binary polynomial in Source/QSC/qmac.c. -/
noncomputable def modulus : Polynomial (ZMod 2) := X^256 + low

theorem modulus_eq :
    modulus = X^256 + X^10 + X^5 + X^2 + 1 := by
  unfold modulus low
  ring

theorem low_lt : low.degree < (↑(256 : ℕ) : WithBot ℕ) := by
  have h : bits (1 ^^^ 2^2 ^^^ 2^5 ^^^ 2^10) = low := by
    simp only [bits_xor, bits_one, bits_pow, low]
  rw [← h, ← bits_lt]
  decide

theorem monic : modulus.Monic := monic_X_pow_add low_lt

theorem degree_modulus : modulus.degree = (↑(256 : ℕ) : WithBot ℕ) := by
  unfold modulus
  rw [degree_add_eq_left_of_degree_lt, degree_X_pow]
  rw [degree_X_pow]
  exact low_lt

/-- The natural map from a binary word of any width to its polynomial residue. -/
noncomputable def residue (n : ℕ) : AdjoinRoot modulus :=
  AdjoinRoot.mk modulus (bits n)

/-- One fold changes the polynomial by exactly the high part times the modulus. -/
theorem fold_identity (n : ℕ) :
    bits n - bits (foldHigh n) = bits (n >>> 256) * modulus := by
  rw [CharTwo.sub_eq_add, bits_split n 256]
  simp only [foldHigh, bits_xor, bits_shift, modulus, low]
  generalize bits (n % 2^256) = l
  generalize bits (n >>> 256) = h
  rw [show l + h * X^256 + (l + h + h * X^2 + h * X^5 + h * X^10) =
    (l + l) + h * (X^256 + (1 + X^2 + X^5 + X^10)) by ring,
    CharTwo.add_self_eq_zero, zero_add]

theorem fold_residue (n : ℕ) : residue (foldHigh n) = residue n := by
  symm
  unfold residue
  rw [AdjoinRoot.mk_eq_mk, fold_identity]
  exact dvd_mul_left _ _

theorem reduce_residue (n : ℕ) : residue (reduce n) = residue n := by
  rw [reduce, fold_residue, fold_residue]

/-- A canonical representative is fixed by division with remainder. -/
theorem small_rep (n : ℕ) (hn : n < 2^256) :
    AdjoinRoot.modByMonicHom monic (residue n) = bits n := by
  rw [residue, AdjoinRoot.modByMonicHom_mk, modByMonic_eq_self_iff monic, degree_modulus]
  exact (bits_lt n 256).mp hn

/-- The output equals the canonical polynomial remainder, including the zero case. -/
theorem remainder (n : ℕ) (hn : n < 2^512) : bits (reduce n) = bits n %ₘ modulus := by
  rw [← small_rep _ (reduce_lt n hn), reduce_residue, residue, AdjoinRoot.modByMonicHom_mk]

/-- The quotient has a unique 256-bit representative for every residue. -/
theorem canonical : Function.Bijective (fun n : Fin (2^256) => residue n.val) := by
  constructor
  · intro a b h
    have he := congrArg (AdjoinRoot.modByMonicHom monic) h
    change AdjoinRoot.modByMonicHom monic (residue a.val) =
      AdjoinRoot.modByMonicHom monic (residue b.val) at he
    rw [small_rep _ a.isLt, small_rep _ b.isLt] at he
    exact Fin.ext (bits_injective he)
  · intro x
    obtain ⟨f, rfl⟩ := AdjoinRoot.mk_surjective x
    obtain ⟨n, hn⟩ := bits_surjective (f %ₘ modulus)
    have hw : n < 2^256 := by
      rw [bits_lt, hn, ← degree_modulus]
      exact degree_modByMonic_lt f monic
    refine ⟨⟨n, hw⟩, ?_⟩
    change AdjoinRoot.mk modulus (bits n) = _
    rw [hn, ← AdjoinRoot.modByMonicHom_mk monic]
    exact AdjoinRoot.mk_leftInverse monic _

end QRCS.QMAC
