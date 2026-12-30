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

import Mathlib.Algebra.Polynomial.Coeff
import Mathlib.Algebra.Polynomial.Degree.Defs
import Mathlib.Data.ZMod.Basic

/-!
# QMAC bit and polynomial representation

Bit zero is the constant coefficient. All statements include the zero polynomial.
-/

set_option autoImplicit false
open Polynomial

namespace QRCS.QMAC

/-- Interpret a natural number as a binary coefficient vector in ascending order. -/
noncomputable def bits (n : ℕ) : Polynomial (ZMod 2) :=
  ∑ i ∈ Finset.range (n.log2 + 1), monomial i (if n.testBit i then 1 else 0)

/-- Every bit position reads back exactly, including implicit high zeros. -/
theorem coeff_bits (n i : ℕ) : (bits n).coeff i = if n.testBit i then 1 else 0 := by
  rw [bits, finsetSum_coeff, Finset.sum_eq_single i]
  · exact coeff_monomial_same i _
  · intro j _ h
    exact coeff_monomial_of_ne _ (Ne.symm h)
  · intro h
    have hi : n.log2 + 1 ≤ i := Nat.le_of_not_lt (fun h' => h (Finset.mem_range.mpr h'))
    have hb : n.testBit i = false := Nat.testBit_lt_two_pow
      (lt_of_lt_of_le Nat.lt_log2_self (Nat.pow_le_pow_right (by decide) hi))
    rw [coeff_monomial_same, hb]
    rfl

/-- No set coefficients encode zero. -/
theorem bits_zero : bits 0 = 0 := by
  apply AddMonoidAlgebra.ext
  apply Finsupp.ext
  intro i
  simp [coeff_bits]

/-- A single set bit encodes the corresponding monomial. -/
theorem bits_pow (k : ℕ) : bits (2 ^ k) = X ^ k := by
  apply AddMonoidAlgebra.ext
  apply Finsupp.ext
  intro i
  rw [coeff_bits, Nat.testBit_two_pow, coeff_X_pow]
  simp [eq_comm]

/-- The lowest bit represents the unit. -/
theorem bits_one : bits 1 = 1 := by
  simpa using bits_pow 0

/-- XOR is coefficientwise addition over the binary field. -/
theorem bits_xor (a b : ℕ) : bits (a ^^^ b) = bits a + bits b := by
  apply AddMonoidAlgebra.ext
  apply Finsupp.ext
  intro i
  rw [coeff_bits, Nat.testBit_xor, coeff_add, coeff_bits, coeff_bits]
  cases a.testBit i <;> cases b.testBit i <;> decide

/-- Shifting the coefficient vector by k appends k low zeros. -/
theorem bits_shift (a k : ℕ) : bits (a <<< k) = bits a * X ^ k := by
  apply AddMonoidAlgebra.ext
  apply Finsupp.ext
  intro i
  rw [coeff_bits, Nat.testBit_shiftLeft, coeff_mul_X_pow', coeff_bits]
  by_cases h : k ≤ i <;> simp [h]

/-- Split a word at k into its low coefficients and its shifted high polynomial. -/
theorem bits_split (a k : ℕ) : bits a = bits (a % 2 ^ k) + bits (a >>> k) * X ^ k := by
  rw [← bits_shift, ← bits_xor]
  apply congrArg bits
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_xor, Nat.testBit_shiftLeft, Nat.testBit_shiftRight, Nat.testBit_mod_two_pow]
  by_cases h : k ≤ i
  · simp [h, Nat.not_lt.mpr h, Nat.add_sub_of_le h]
  · simp [h, Nat.lt_of_not_ge h]

/-- The bit-width bound is equivalent to the polynomial degree bound. -/
theorem bits_lt (a k : ℕ) : a < 2 ^ k ↔ (bits a).degree < (k : WithBot ℕ) := by
  rw [degree_lt_iff_coeff_zero]
  constructor
  · intro h i hi
    have hb := Nat.testBit_lt_two_pow (lt_of_lt_of_le h (Nat.pow_le_pow_right (by decide) hi))
    rw [coeff_bits, hb]
    rfl
  · intro h
    by_contra! ha
    obtain ⟨i, hi, hb⟩ := Nat.exists_ge_and_testBit_of_ge_two_pow ha
    have e := h i hi
    rw [coeff_bits, hb, ite_eq_left rfl] at e
    exact one_ne_zero e

/-- Equal binary polynomials imply equal underlying bit vectors. -/
theorem bits_injective : Function.Injective bits := by
  intro a b h
  apply Nat.eq_of_testBit_eq
  intro i
  have e : (bits a).coeff i = (bits b).coeff i :=
    congrArg (fun p : Polynomial (ZMod 2) => p.coeff i) h
  rw [coeff_bits, coeff_bits] at e
  cases ha : a.testBit i <;> cases hb : b.testBit i <;> first | rfl | simp [ha, hb] at e

/-- Each polynomial is a finite XOR of monomial encodings. -/
theorem bits_surjective : Function.Surjective bits := by
  intro p
  induction p using Polynomial.induction_on' with
  | add p q hp hq =>
    obtain ⟨a, rfl⟩ := hp
    obtain ⟨b, rfl⟩ := hq
    exact ⟨a ^^^ b, bits_xor a b⟩
  | monomial n a =>
    have binary : ∀ x : ZMod 2, x = 0 ∨ x = 1 := by decide
    rcases binary a with rfl | rfl
    · exact ⟨0, by rw [bits_zero, map_zero]⟩
    · exact ⟨2 ^ n, by rw [bits_pow, monomial_one_right_eq_X_pow]⟩

/-- Binary words and canonical representatives correspond for every width k. -/
noncomputable def bitsEquiv (k : ℕ) :
    Fin (2 ^ k) ≃ {p : Polynomial (ZMod 2) // p.degree < (k : WithBot ℕ)} :=
  Equiv.ofBijective (fun a => ⟨bits a.val, (bits_lt a.val k).mp a.isLt⟩) (by
    constructor
    · intro a b h
      exact Fin.ext (bits_injective (congrArg Subtype.val h))
    · rintro ⟨p, hp⟩
      obtain ⟨a, rfl⟩ := bits_surjective p
      exact ⟨⟨a, (bits_lt a k).mpr hp⟩, rfl⟩)

/-- The forward map is the concrete coefficient interpretation. -/
theorem bitsEquiv_apply (k : ℕ) (a : Fin (2 ^ k)) : (bitsEquiv k a).val = bits a.val := rfl

end QRCS.QMAC
